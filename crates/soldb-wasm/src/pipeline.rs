//! The in-memory trace handle behind the WebAssembly exports.
//!
//! Every export takes the node's or the compiler's output as a string and returns a
//! string, but the trace itself is parsed once and then read in place: stepping and
//! summaries borrow it, so a large trace is never serialized and parsed again on the way
//! to a result. Serialization happens exactly once per output the host asks for. That matters because a mainnet transaction is easily hundreds of
//! thousands of steps, each carrying a stack and all of memory.
//!
//! Nothing here depends on a `wasm-bindgen` type, so the same code runs natively under
//! `cargo test`, which is where its behavior is covered, and the bindings in the crate
//! root stay thin.
//!
//! A WebAssembly host has neither network nor filesystem, and the node is the execution
//! oracle, so the host fetches the JSON-RPC responses and the ETHDebug artifacts itself
//! and hands them over. What comes out is the same [`TransactionTrace`] the CLI produces
//! from the same inputs.
//!
//! How values are shown is the host's to choose, with the same `type format` and
//! `type summary` commands the REPL takes: a host reads a project's `.soldbinit` and
//! passes its text to [`Trace::format_commands`].

use std::collections::BTreeMap;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use soldb_core::{SoldbError, SoldbResult, TraceCapabilities, TransactionTrace};
use soldb_debugger::{
    code_from_hex, context_state_variables, state_variables, ContractDebugInfo, DebugSession,
    DebugValue, DebugValueStatus, FormatterAnswer, FormatterCommand, FormatterKind, Formatters,
    KnownCode, StateSource, StateVariable, StepMap, StorageTape,
};
use soldb_ethdebug::{read_compilation_source, EthdebugInfo, Resources, StorageLayout};
use soldb_evm::{DebugTraceResult, RpcReceipt, RpcTransaction, SimulateCallRequest};

/// One contract's compiler output, as the host supplies it.
///
/// This is the JSON shape behind every export that takes debug info, attached to a
/// [`Trace`] so its steps carry source spans and variables.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct ContractArtifacts {
    /// The contract name, as in `<name>_ethdebug-runtime.json`.
    pub name: String,
    /// The parsed global ETHDebug resource file: `ethdebug.json` from older compilers,
    /// `ethdebug_resources.json` from modern ones.
    pub metadata: Value,
    /// The separate `ethdebug_compilation.json`. Older artifacts can leave this out
    /// and keep the compilation record in `metadata`.
    #[serde(default)]
    pub compilation: Option<Value>,
    /// The parsed program artifact the trace executed, normally
    /// `<name>_ethdebug-runtime.json`.
    pub program: Value,
    /// Source id to file contents. Ids left out fall back to the sources embedded in
    /// the compilation record, when the compiler inlined them.
    #[serde(default)]
    pub sources: BTreeMap<u64, String>,
    /// The contract ABI, copied into the web document when present.
    #[serde(default)]
    pub abi: Option<Value>,
    /// The address the contract is deployed at, whose code holds its immutables. Without
    /// it, the code of the account whose storage a step runs in is used.
    #[serde(default)]
    pub address: Option<String>,
    /// The parsed `<name>_storage.json`, when the contract was compiled with
    /// `--storage-layout`. The state view falls back to it for a compiler that does not
    /// list the state variables in the program-level context, and takes its spelling of
    /// the types.
    #[serde(default, rename = "storageLayout")]
    pub storage_layout: Option<Value>,
}

/// The state of the contract at a step, as [`Trace::state_json`] gives it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "camelCase")]
pub struct StateDocument {
    /// What the variables were read through: `ethdebug` for the pointers of the
    /// program-level context, `storageLayout` for the layout, or `None` when neither is
    /// attached.
    pub origin: Option<String>,
    pub variables: Vec<StateEntry>,
}

/// One state variable with its value at a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "camelCase")]
pub struct StateEntry {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// The slot, as `0x`-prefixed hex without leading zeros, or the offset of the value
    /// in the code when `in_code` is set.
    pub slot: String,
    /// The byte offset within the slot, from its least significant byte.
    pub offset: u64,
    /// Whether the value is in the deployed code, as an immutable's is.
    pub in_code: bool,
    pub value: String,
    pub status: DebugValueStatus,
    /// Whether the value came from the trace or was supplied for an untouched slot:
    /// `trace` or `chain`.
    pub source: String,
}

impl From<StateVariable> for StateEntry {
    fn from(variable: StateVariable) -> Self {
        Self {
            name: variable.name,
            ty: variable.ty,
            slot: variable.slot,
            offset: variable.offset,
            in_code: variable.in_code,
            value: variable.value.display,
            status: variable.value.status,
            source: match variable.source {
                StateSource::Trace => "trace",
                StateSource::Chain => "chain",
            }
            .to_owned(),
        }
    }
}

/// What a host can learn about a trace without walking its steps.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "camelCase")]
pub struct TraceSummary {
    pub tx_hash: Option<String>,
    pub from: String,
    pub to: Option<String>,
    pub value: String,
    pub input_data: String,
    pub gas_used: u64,
    pub output: String,
    pub success: bool,
    pub error: Option<String>,
    pub backend: Option<String>,
    pub capabilities: TraceCapabilities,
    pub step_count: usize,
    /// Present once debug info is attached.
    pub debug_info: Option<DebugInfoSummary>,
}

/// The debug info attached to a trace, summarized so a host can tell what it will get.
///
/// `pcs_with_variables` is the number of program counters the artifact declares
/// variables at. Compilers that do not emit variable locations yet leave it at zero, in
/// which case every step's `variables` list is empty by design rather than by fault.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(test, derive(Deserialize))]
#[serde(rename_all = "camelCase")]
pub struct DebugInfoSummary {
    pub contract: String,
    pub sources: BTreeMap<u64, String>,
    pub instructions: usize,
    pub pcs_with_variables: usize,
}

/// The debug info and source contents a set of artifacts describes.
struct LoadedArtifacts {
    info: EthdebugInfo,
    sources: BTreeMap<u64, String>,
    /// The type and pointer tables of the resources; tables a debugger cannot read leave
    /// the state to the storage layout.
    resources: Option<Resources>,
    storage_layout: Option<StorageLayout>,
    address: Option<String>,
}

/// What the state view reads once debug info is attached: the contract with its resource
/// tables and layout, and the storage the trace recorded, by step.
#[derive(Debug, Clone, PartialEq, Eq)]
struct StateView {
    contract: ContractDebugInfo,
    map: StepMap,
    tape: StorageTape,
}

/// A trace held in memory, with debug info attached on request.
///
/// Construct it once from the node's responses, a simulated call, or saved trace JSON;
/// every other operation borrows the trace rather than copying it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Trace {
    session: DebugSession,
    /// How the variables of a step are shown: what [`Trace::format_commands`] set.
    formatters: Formatters,
    state: Option<StateView>,
    /// Deployed code the host supplied, which holds the values of the immutables.
    known_code: KnownCode,
}

/// Parses one JSON argument, naming it in the error so a caller with several string
/// arguments can tell which one was malformed.
pub(crate) fn parse_json<T: DeserializeOwned>(what: &str, input: &str) -> SoldbResult<T> {
    serde_json::from_str(input)
        .map_err(|error| SoldbError::Message(format!("invalid {what} JSON: {error}")))
}

pub(crate) fn to_json<T: Serialize>(value: &T) -> SoldbResult<String> {
    serde_json::to_string(value).map_err(|error| SoldbError::Message(error.to_string()))
}

fn load_artifacts(artifacts: ContractArtifacts) -> SoldbResult<LoadedArtifacts> {
    let ContractArtifacts {
        name,
        metadata,
        compilation,
        program,
        mut sources,
        abi: _,
        address,
        storage_layout,
    } = artifacts;
    let info = EthdebugInfo::from_artifacts(
        &name,
        "runtime",
        compilation.as_ref().unwrap_or(&metadata),
        &program,
    )?;
    let resources = Resources::parse(&metadata).ok();
    let storage_layout = storage_layout
        .as_ref()
        .map(StorageLayout::parse)
        .transpose()?;
    for source_id in info.sources.keys() {
        if sources.contains_key(source_id) {
            continue;
        }
        if let Some(contents) = read_compilation_source(&info.compilation, *source_id) {
            sources.insert(*source_id, contents);
        }
    }
    Ok(LoadedArtifacts {
        info,
        sources,
        resources,
        storage_layout,
        address,
    })
}

impl Trace {
    /// Builds a `debug-rpc` trace from the `result` fields of the node's responses to
    /// `debug_traceTransaction`, `eth_getTransactionByHash`, and
    /// `eth_getTransactionReceipt`.
    pub fn from_transaction(
        debug_trace_json: &str,
        transaction_json: &str,
        receipt_json: &str,
    ) -> SoldbResult<Self> {
        let debug_result =
            parse_json::<DebugTraceResult>("`debug_traceTransaction` result", debug_trace_json)?;
        let transaction =
            parse_json::<RpcTransaction>("`eth_getTransactionByHash` result", transaction_json)?;
        let receipt = parse_json::<RpcReceipt>("`eth_getTransactionReceipt` result", receipt_json)?;
        let trace = soldb_evm::debug_rpc_transaction_trace(transaction, receipt, debug_result)?;
        Ok(Self::from_trace(trace))
    }

    /// Builds the trace of a simulated call from the call that was sent and the `result`
    /// field of the node's `debug_traceCall` response.
    ///
    /// `value` accepts the same forms as `soldb simulate --value`: a hex quantity, a
    /// decimal wei amount, or an ether amount with a unit suffix.
    pub fn from_simulation(
        from: &str,
        to: &str,
        calldata: &str,
        value: &str,
        debug_trace_json: &str,
    ) -> SoldbResult<Self> {
        let debug_result =
            parse_json::<DebugTraceResult>("`debug_traceCall` result", debug_trace_json)?;
        let request = SimulateCallRequest {
            from_addr: from.to_owned(),
            to_addr: to.to_owned(),
            calldata: calldata.to_owned(),
            value: value.to_owned(),
            block: None,
            tx_index: None,
        };
        let trace = soldb_evm::debug_rpc_simulation_trace(&request, debug_result)?;
        Ok(Self::from_trace(trace))
    }

    /// Loads a trace serialized by [`Trace::to_json`] or saved by the native CLI.
    pub fn from_json(trace_json: &str) -> SoldbResult<Self> {
        let trace = parse_json::<TransactionTrace>("trace", trace_json)?;
        Ok(Self::from_trace(trace))
    }

    pub(crate) fn from_trace(trace: TransactionTrace) -> Self {
        Self {
            session: DebugSession::new(trace),
            formatters: Formatters::new(),
            state: None,
            known_code: KnownCode::default(),
        }
    }

    /// Attaches one contract's [`ContractArtifacts`], replacing any attached before.
    ///
    /// The trace stays in place; only the debug info changes.
    pub fn attach_ethdebug(&mut self, artifacts_json: &str) -> SoldbResult<()> {
        let artifacts = parse_json::<ContractArtifacts>("contract artifacts", artifacts_json)?;
        let loaded = load_artifacts(artifacts)?;
        let contract = ContractDebugInfo::new(
            loaded.address.as_deref(),
            &loaded.info.contract_name,
            loaded.info.clone(),
            loaded.sources.clone(),
        )
        .with_resources(loaded.resources)
        .with_storage_layout(loaded.storage_layout);
        let map = StepMap::new(&self.session.trace, vec![contract.clone()]);
        let tape = StorageTape::new(&self.session.trace, &map);
        self.state = Some(StateView {
            contract,
            map,
            tape,
        });
        self.session.attach_ethdebug(loaded.info, loaded.sources);
        Ok(())
    }

    /// Supplies the deployed code of `address` as the node's `eth_getCode` gives it, so
    /// the state view can read the immutables it holds.
    pub fn provide_code(&mut self, address: &str, code: &str) -> SoldbResult<()> {
        let code = code_from_hex(code)
            .ok_or_else(|| SoldbError::Message(format!("invalid code for `{address}`: not hex")))?;
        self.known_code = std::mem::take(&mut self.known_code).with(address, code);
        Ok(())
    }

    /// The state of the attached contract at a step, or `None` past the end of the trace:
    /// its state variables with their values, read through the pointers of the
    /// program-level context when the compiler gave one and through the storage layout
    /// otherwise. Storage is what the trace recorded in the storage context the step runs
    /// in, so a slot the transaction never touched is unknown; immutables are read from
    /// the code supplied with [`Trace::provide_code`].
    #[must_use]
    pub fn state(&self, index: usize) -> Option<StateDocument> {
        if index >= self.session.trace.steps.len() {
            return None;
        }
        let Some(view) = &self.state else {
            return Some(StateDocument {
                origin: None,
                variables: Vec::new(),
            });
        };
        let words = view
            .tape
            .at_step(&view.map, index)
            .with_known_code(Some(&self.known_code));
        let (origin, variables) = match context_state_variables(&view.contract, &words) {
            Some(variables) => (Some("ethdebug"), variables),
            None => match &view.contract.storage_layout {
                Some(layout) => (Some("storageLayout"), state_variables(layout, &words)),
                None => (None, Vec::new()),
            },
        };
        Some(StateDocument {
            origin: origin.map(str::to_owned),
            variables: variables.into_iter().map(StateEntry::from).collect(),
        })
    }

    /// [`Trace::state`] as JSON.
    pub fn state_json(&self, index: usize) -> SoldbResult<Option<String>> {
        self.state(index).map(|state| to_json(&state)).transpose()
    }

    #[must_use]
    pub fn has_ethdebug(&self) -> bool {
        self.session.ethdebug.is_some()
    }

    #[must_use]
    pub fn step_count(&self) -> usize {
        self.session.trace.steps.len()
    }

    /// Serializes one step, or returns `None` past the end of the trace.
    ///
    /// With debug info attached the step carries its source span, enclosing function,
    /// and decoded variables, shown with the formats [`Trace::format_commands`] set;
    /// without it, opcode-level state only.
    pub fn step_json(&self, index: usize) -> SoldbResult<Option<String>> {
        let Some(mut step) = self.session.step(index) else {
            return Ok(None);
        };
        if !self.formatters.is_empty() {
            let contract = self
                .session
                .ethdebug
                .as_ref()
                .map(|info| info.contract_name.as_str());
            let view = self.formatters.view(contract, &no_state);
            for variable in &mut step.variables {
                let rendered = view.render(&variable.name, &variable.value);
                variable.value.display = rendered.text;
                variable.format = rendered.format;
            }
        }
        to_json(&step).map(Some)
    }

    /// Runs `type format` and `type summary` commands, one per line, as a `.soldbinit`
    /// holds them: blank lines and lines starting with `#` are skipped.
    ///
    /// The answer is a JSON array with one object per command, tagged by `kind` the way
    /// the CLI's `--json` answers are (`formatter`, `formatters`, or a `message` saying
    /// what went wrong), with the `line` it came from. The formats apply to every step
    /// serialized after.
    pub fn format_commands(&mut self, commands: &str) -> SoldbResult<String> {
        let mut answers = Vec::new();
        for (index, line) in commands.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let answer = match line
                .strip_prefix("type")
                .filter(|rest| rest.is_empty() || rest.starts_with(char::is_whitespace))
            {
                Some(rest) => match FormatterCommand::parse(rest) {
                    Ok(command) => self.formatters.run(command),
                    Err(reason) => Err(format!("Cannot set the format: {reason}")),
                },
                None => Err(format!(
                    "`{line}` is not a `type format` or `type summary` command"
                )),
            };
            answers.push(Answer::new(answer, index + 1));
        }
        to_json(&answers)
    }

    #[must_use]
    pub fn summary(&self) -> TraceSummary {
        let trace = &self.session.trace;
        TraceSummary {
            tx_hash: trace.tx_hash.clone(),
            from: trace.from_addr.clone(),
            to: trace.to_addr.clone(),
            value: trace.value.clone(),
            input_data: trace.input_data.clone(),
            gas_used: trace.gas_used,
            output: trace.output.clone(),
            success: trace.success,
            error: trace.error.clone(),
            backend: trace.backend.clone(),
            capabilities: trace.capabilities.clone(),
            step_count: trace.steps.len(),
            debug_info: self.session.ethdebug.as_ref().map(|info| DebugInfoSummary {
                contract: info.contract_name.clone(),
                sources: info.sources.clone(),
                instructions: info.instructions.len(),
                pcs_with_variables: info.variable_locations.len(),
            }),
        }
    }

    pub fn summary_json(&self) -> SoldbResult<String> {
        to_json(&self.summary())
    }

    /// The trace as JSON: the input [`Trace::from_json`] accepts, and the shape the
    /// native CLI reads and writes as a trace file.
    pub fn to_json(&self) -> SoldbResult<String> {
        to_json(&self.session.trace)
    }

    /// The underlying session, for callers that want the typed model.
    #[must_use]
    pub fn session(&self) -> &DebugSession {
        &self.session
    }
}

/// What a `decimals:@<name>` format reads here: nothing, since a host hands over no
/// storage layout.
fn no_state(path: &str) -> Result<DebugValue, String> {
    Err(format!(
        "the WebAssembly bindings do not read state variables such as `{path}`"
    ))
}

/// A formatter command's answer, in the shape of the CLI's `--json` answers, with the
/// line of the input it answers.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
enum Answer {
    Formatter {
        event: &'static str,
        formatter: FormatterKind,
        id: u32,
        label: String,
        line: usize,
    },
    Formatters {
        formatter: FormatterKind,
        rules: Vec<Rule>,
        line: usize,
    },
    Message {
        level: &'static str,
        text: String,
        line: usize,
    },
}

#[derive(Serialize)]
struct Rule {
    id: u32,
    label: String,
}

impl Answer {
    fn new(answer: Result<FormatterAnswer, String>, line: usize) -> Self {
        match answer {
            Ok(FormatterAnswer::Added { kind, id, label }) => Self::Formatter {
                event: "added",
                formatter: kind,
                id,
                label,
                line,
            },
            Ok(FormatterAnswer::Deleted { kind, id }) => Self::Formatter {
                event: "deleted",
                formatter: kind,
                id,
                label: String::new(),
                line,
            },
            Ok(FormatterAnswer::Listed { kind, rules }) => Self::Formatters {
                formatter: kind,
                rules: rules
                    .into_iter()
                    .map(|(id, label)| Rule { id, label })
                    .collect(),
                line,
            },
            Ok(FormatterAnswer::Cleared { kind, count }) => Self::Message {
                level: "info",
                text: format!("Deleted {}", kind.counted(count)),
                line,
            },
            Err(text) => Self::Message {
                level: "warning",
                text,
                line,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::{json, Value};
    use soldb_core::TransactionTrace;
    use soldb_debugger::{DebugStep, DebugValueStatus};

    use super::{StateDocument, Trace, TraceSummary};

    const SOURCE: &str = "contract Counter {\n    uint256 public count;\n\n    function increment() public {\n        count += 1;\n    }\n}\n";
    const SENDER: &str = "0x1111111111111111111111111111111111111111";

    fn debug_trace_json() -> String {
        json!({
            "gas": 21000,
            "returnValue": "",
            "structLogs": [
                {"pc": 0, "op": "PUSH1", "gas": 100, "gasCost": 3, "depth": 1, "stack": []},
                {"pc": 2, "op": "MSTORE", "gas": 97, "gasCost": 3, "depth": 1, "stack": ["0x80", "0x40"], "memory": ["aa", "bb"]},
                {"pc": 3, "op": "STOP", "gas": 94, "gasCost": 0, "depth": 1}
            ]
        })
        .to_string()
    }

    fn transaction_json() -> String {
        json!({
            "hash": "0xabc",
            "from": "0x1",
            "to": "0x2",
            "value": "0x0",
            // `increment()` selector followed by one ABI word holding `SENDER`.
            "input": format!("0xd09de08a000000000000000000000000{}", &SENDER[2..])
        })
        .to_string()
    }

    fn receipt_json() -> String {
        json!({
            "gasUsed": "0x5208",
            "status": "0x1",
            "contractAddress": null,
            "logs": [{
                "address": "0x2",
                "topics": ["0x3cf8b50771c17d723f2cb711ca7dadde485b222e13c84ba0730a14093fad6d5c"],
                "data": format!("0x{}", "0".repeat(64))
            }]
        })
        .to_string()
    }

    fn metadata(embed_source: bool) -> Value {
        let mut source = json!({"id": 0, "path": "Counter.sol"});
        if embed_source {
            source["contents"] = Value::String(SOURCE.to_owned());
        }
        json!({"compilation": {"sources": [source]}, "types": {}, "pointers": {}})
    }

    fn program() -> Value {
        let statement = SOURCE.find("count += 1").expect("statement offset");
        json!({
            "environment": "runtime",
            "instructions": [
                {
                    "offset": 0,
                    "operation": {"mnemonic": "PUSH1", "arguments": ["0x80"]},
                    "context": {"code": {"source": {"id": 0}, "range": {"offset": 0, "length": SOURCE.len()}}}
                },
                {
                    "offset": 2,
                    "operation": {"mnemonic": "MSTORE"},
                    "context": {
                        "code": {"source": {"id": 0}, "range": {"offset": statement, "length": 10}},
                        "variables": [
                            {"name": "count", "type": "uint256", "location": {"type": "stack", "offset": 1}},
                            {"name": "sender", "type": "address", "location": {"type": "calldata", "offset": 4}}
                        ]
                    }
                },
                {"offset": 3, "operation": {"mnemonic": "STOP"}}
            ]
        })
    }

    /// The artifacts object a host would build for the counter contract.
    fn artifacts(embed_source: bool, sources: Option<Value>) -> Value {
        let mut artifacts = json!({
            "name": "Counter",
            "metadata": metadata(embed_source),
            "program": program(),
            "abi": [{"type": "function", "name": "increment", "inputs": [], "outputs": []}]
        });
        if let Some(sources) = sources {
            artifacts["sources"] = sources;
        }
        artifacts
    }

    fn counter_artifacts() -> String {
        artifacts(false, Some(json!({"0": SOURCE}))).to_string()
    }

    fn trace() -> Trace {
        Trace::from_transaction(&debug_trace_json(), &transaction_json(), &receipt_json())
            .expect("trace")
    }

    fn step_at(trace: &Trace, index: usize) -> DebugStep {
        serde_json::from_str(&trace.step_json(index).expect("step").expect("in range"))
            .expect("step JSON")
    }

    fn document(json: &str) -> Value {
        serde_json::from_str(json).expect("document")
    }

    #[test]
    fn from_transaction_assembles_the_node_responses() {
        let trace = trace();
        let inner = &trace.session().trace;

        assert_eq!(inner.tx_hash.as_deref(), Some("0xabc"));
        assert_eq!(inner.from_addr, "0x1");
        assert_eq!(inner.to_addr.as_deref(), Some("0x2"));
        assert!(inner.input_data.starts_with("0xd09de08a"));
        assert_eq!(inner.gas_used, 21000);
        assert!(inner.success);
        assert_eq!(inner.error, None);
        assert_eq!(inner.backend.as_deref(), Some("debug-rpc"));
        assert!(inner.capabilities.opcode_steps);
        assert!(inner.capabilities.stack);
        assert!(inner.capabilities.memory);
        assert!(inner.capabilities.gas_details);
        assert_eq!(inner.steps.len(), 3);
        assert_eq!(
            inner.steps.step(1).memory().as_deref(),
            Some(&[0xaa, 0xbb][..])
        );
        assert_eq!(trace.step_count(), 3);
        assert!(!trace.has_ethdebug());
    }

    #[test]
    fn from_transaction_takes_logs_from_the_receipt() {
        let trace = trace();
        let inner = &trace.session().trace;

        // `debug_traceTransaction` never returns logs, so the receipt supplies them.
        assert!(inner.capabilities.logs);
        assert_eq!(inner.artifacts.logs.len(), 1);
        assert_eq!(inner.artifacts.logs[0].address, "0x2");
    }

    #[test]
    fn from_transaction_reports_a_reverted_receipt() {
        let receipt = json!({"gasUsed": "0x5208", "status": "0x0"}).to_string();
        let trace = Trace::from_transaction(&debug_trace_json(), &transaction_json(), &receipt)
            .expect("trace");

        assert!(!trace.summary().success);
        assert!(!trace.session().trace.capabilities.logs);
    }

    #[test]
    fn from_transaction_rejects_a_malformed_gas_quantity() {
        let receipt = json!({"gasUsed": "lots", "status": "0x1"}).to_string();
        let error = Trace::from_transaction(&debug_trace_json(), &transaction_json(), &receipt)
            .expect_err("gas quantity");
        assert!(error.to_string().contains("lots"), "{error}");
    }

    #[test]
    fn from_simulation_carries_the_call_and_its_result() {
        let debug_trace = json!({
            "gas": 42000,
            "returnValue": "2a",
            "failed": false,
            "structLogs": [
                {"pc": 0, "op": "PUSH1", "gas": 100, "gasCost": 3, "depth": 1, "stack": []},
                {"pc": 2, "op": "STOP", "gas": 95, "gasCost": 0, "depth": 1}
            ]
        })
        .to_string();

        let trace =
            Trace::from_simulation("0x1", "0x2", "0xd09de08a", "0x0", &debug_trace).expect("trace");
        let summary = trace.summary();

        assert_eq!(summary.tx_hash, None);
        assert_eq!(summary.from, "0x1");
        assert_eq!(summary.to.as_deref(), Some("0x2"));
        assert_eq!(summary.input_data, "0xd09de08a");
        assert_eq!(summary.output, "0x2a");
        assert_eq!(summary.gas_used, 42000);
        assert!(summary.success);
        assert_eq!(summary.backend.as_deref(), Some("debug-rpc"));
        assert_eq!(summary.step_count, 2);
        assert_eq!(
            trace
                .session()
                .trace
                .artifacts
                .gas
                .as_ref()
                .map(|gas| gas.used),
            Some(42000)
        );
    }

    #[test]
    fn from_simulation_normalizes_every_value_form() {
        let debug_trace = json!({"structLogs": []}).to_string();
        for (value, expected) in [
            ("0x0", "0x0"),
            ("42", "0x2a"),
            ("0x2a", "0x2a"),
            ("1ether", "0xde0b6b3a7640000"),
            ("0.5 ether", "0x6f05b59d3b20000"),
        ] {
            let trace =
                Trace::from_simulation("0x1", "0x2", "0x", value, &debug_trace).expect(value);
            assert_eq!(trace.summary().value, expected, "{value}");
        }
        assert!(Trace::from_simulation("0x1", "0x2", "0x", "many", &debug_trace).is_err());
    }

    #[test]
    fn from_simulation_surfaces_the_failure_message() {
        let debug_trace = json!({
            "failed": true,
            "returnValue": "",
            "structLogs": [
                {"pc": 0, "op": "REVERT", "gas": 100, "gasCost": 0, "depth": 1, "error": "execution reverted"}
            ]
        })
        .to_string();

        let trace = Trace::from_simulation("0x1", "0x2", "0x", "0x0", &debug_trace).expect("trace");
        let summary = trace.summary();

        assert!(!summary.success);
        assert!(summary.error.is_some(), "failure must be reported");
        assert_eq!(summary.gas_used, 0);
    }

    #[test]
    fn to_json_round_trips_through_from_json() {
        let original = trace();
        let json = original.to_json().expect("json");
        let reloaded = Trace::from_json(&json).expect("reloaded");

        assert_eq!(reloaded, original);
        assert_eq!(reloaded.to_json().expect("json"), json);
        // Compact on purpose: this crosses the host boundary as one string.
        assert!(!json.contains('\n'));
    }

    #[test]
    fn to_json_is_the_trace_file_format() {
        let trace = trace();
        let parsed: TransactionTrace =
            serde_json::from_str(&trace.to_json().expect("json")).expect("trace file");
        assert_eq!(&parsed, &trace.session().trace);

        // The pretty-printed file the native CLI writes (`--save-trace`) loads the same way.
        let pretty = serde_json::to_string_pretty(&trace.session().trace).expect("pretty");
        assert_eq!(Trace::from_json(&pretty).expect("from pretty"), trace);
    }

    #[test]
    fn steps_without_debug_info_carry_machine_state_only() {
        let trace = trace();

        let step = step_at(&trace, 1);
        assert_eq!(step.index, 1);
        assert_eq!(step.pc, 2);
        assert_eq!(step.op, "MSTORE");
        assert_eq!(step.gas, 97);
        assert_eq!(step.gas_cost, 3);
        assert_eq!(step.depth, 1);
        assert_eq!(step.source, None);
        assert_eq!(step.function, None);
        assert_eq!(
            step.snapshot
                .stack
                .iter()
                .map(|word| &**word)
                .collect::<Vec<_>>(),
            ["0x80", "0x40"]
        );
        assert_eq!(step.snapshot.memory.as_deref(), Some(&[0xaa, 0xbb][..]));
        assert!(step.variables.is_empty());

        let pcs: Vec<u64> = (0..trace.step_count())
            .map(|index| step_at(&trace, index).pc)
            .collect();
        assert_eq!(pcs, [0, 2, 3]);
    }

    const RESOURCES: &str =
        include_str!("../../../test/fixtures/ethdebug-resources/ethdebug_resources.json");
    const RESOURCES_PROGRAM: &str =
        include_str!("../../../test/fixtures/ethdebug-resources/Resources_ethdebug-runtime.json");

    /// A storage word as `structLogs` spell slots and values: 64 hex digits, no prefix.
    fn word(value: u64) -> String {
        format!("{value:064x}")
    }

    #[test]
    fn the_state_is_read_through_the_program_context() {
        // The fixture's `Resources` contract, which keeps `total` at slot 1, read once.
        let debug_trace = json!({
            "gas": 21000,
            "returnValue": "",
            "structLogs": [
                {"pc": 0, "op": "SLOAD", "gas": 3000, "gasCost": 2100, "depth": 1, "stack": [], "storage": {word(1): word(7)}},
                {"pc": 1, "op": "STOP", "gas": 900, "gasCost": 0, "depth": 1}
            ]
        })
        .to_string();
        let mut trace = Trace::from_transaction(&debug_trace, &transaction_json(), &receipt_json())
            .expect("trace");
        let state = |trace: &Trace, index: usize| -> StateDocument {
            serde_json::from_str(&trace.state_json(index).expect("state").expect("step"))
                .expect("document")
        };
        // Nothing to read the state through before the artifacts are attached.
        assert!(state(&trace, 1).origin.is_none());

        let program: Value = serde_json::from_str(RESOURCES_PROGRAM).expect("program");
        let artifacts = json!({
            "name": "Resources",
            "metadata": serde_json::from_str::<Value>(RESOURCES).expect("resources"),
            "program": program,
            "address": "0x2"
        });
        trace
            .attach_ethdebug(&artifacts.to_string())
            .expect("attach");
        let document = state(&trace, 1);
        assert_eq!(document.origin.as_deref(), Some("ethdebug"));
        let variable = |document: &StateDocument, name: &str| {
            document
                .variables
                .iter()
                .find(|variable| variable.name == name)
                .unwrap_or_else(|| panic!("{name}"))
                .clone()
        };
        let total = variable(&document, "total");
        assert_eq!(
            (total.value.as_str(), total.slot.as_str(), total.ty.as_str()),
            ("7", "0x1", "uint256")
        );
        // The immutable is in the code, which the host has not supplied yet.
        let created_at = variable(&document, "createdAt");
        assert_eq!(created_at.status, DebugValueStatus::Unavailable);
        assert!(created_at.in_code);

        // With the deployed code, it is read from the copy of its value the code holds.
        let offset = program["context"]["variables"]
            .as_array()
            .expect("variables")
            .iter()
            .find(|variable| variable["identifier"] == "createdAt")
            .and_then(|variable| variable["pointer"]["offset"].as_str())
            .map(|offset| usize::from_str_radix(offset.trim_start_matches("0x"), 16).expect("hex"))
            .expect("offset");
        let mut code = "00".repeat(offset + 32);
        code.replace_range((offset + 30) * 2..(offset + 32) * 2, "04d2");
        trace
            .provide_code("0x2", &format!("0x{code}"))
            .expect("code");
        let created_at = variable(&state(&trace, 1), "createdAt");
        assert_eq!(
            (created_at.value.as_str(), created_at.status),
            ("1234", DebugValueStatus::Decoded)
        );

        assert!(trace.state_json(2).expect("state").is_none());
        assert!(trace.provide_code("0x2", "0xzz").is_err());
    }

    #[test]
    fn step_past_the_end_is_none() {
        let trace = trace();
        assert_eq!(trace.step_json(3).expect("step"), None);
        assert_eq!(trace.step_json(usize::MAX).expect("step"), None);
    }

    #[test]
    fn attaching_ethdebug_adds_source_spans_and_functions() {
        let mut trace = trace();
        trace.attach_ethdebug(&counter_artifacts()).expect("attach");
        assert!(trace.has_ethdebug());

        let step = step_at(&trace, 1);
        let span = step.source.expect("source span");
        assert_eq!(span.source_id, 0);
        assert_eq!(span.path, "Counter.sol");
        assert_eq!(
            span.offset as usize,
            SOURCE.find("count += 1").expect("offset")
        );
        assert_eq!(span.length, 10);
        assert_eq!(span.line, 5);
        assert_eq!(span.column, 9);
        assert_eq!(
            step.function
                .as_ref()
                .map(|function| function.name.as_str()),
            Some("increment")
        );

        // The whole-file span on the preamble resolves to line 1 and no function.
        let step = step_at(&trace, 0);
        assert_eq!(step.source.map(|span| span.line), Some(1));
        assert_eq!(step.function, None);

        // An instruction without a location reports none rather than guessing.
        assert_eq!(step_at(&trace, 2).source, None);
    }

    #[test]
    fn attaching_ethdebug_decodes_variables_from_the_declared_locations() {
        let mut trace = trace();
        trace.attach_ethdebug(&counter_artifacts()).expect("attach");

        let step = step_at(&trace, 1);
        assert_eq!(step.variables.len(), 2);
        assert_eq!(step.variables[0].name, "count");
        assert_eq!(step.variables[0].value.display, "64");
        assert_eq!(step.variables[0].value.status, DebugValueStatus::Decoded);
        assert_eq!(step.variables[1].name, "sender");
        assert_eq!(step.variables[1].value.display, SENDER);
        assert_eq!(step.variables[1].value.status, DebugValueStatus::Decoded);

        // Variables are scoped to the program counter they were declared at.
        assert!(step_at(&trace, 0).variables.is_empty());
        assert!(step_at(&trace, 2).variables.is_empty());
    }

    #[test]
    fn format_commands_set_how_step_variables_are_shown() {
        let mut trace = trace();
        trace.attach_ethdebug(&counter_artifacts()).expect("attach");
        let answers: Value = serde_json::from_str(
            &trace
                .format_commands(
                    "# Counter.sol\n\
                     type format add -f decimals:@decimals uint256\n\
                     type format add -f hex --var count\n\
                     \n\
                     type summary add -s \"${var} wei\" --var count --contract Counter\n\
                     type format add -f nope uint256\n\
                     next\n\
                     type format list\n",
                )
                .expect("answers"),
        )
        .expect("JSON");
        assert_eq!(
            answers[1],
            json!({"kind": "formatter", "event": "added", "formatter": "format", "id": 2, "label": "hex for --var count", "line": 3})
        );
        assert_eq!(answers[2]["formatter"], "summary");
        assert_eq!(answers[2]["line"], 5);
        assert_eq!(answers[3]["kind"], "message");
        assert!(answers[3]["text"]
            .as_str()
            .expect("text")
            .starts_with("Cannot add the format: unknown format `nope`"));
        assert_eq!(
            answers[4]["text"],
            "`next` is not a `type format` or `type summary` command"
        );
        assert_eq!(
            answers[5]["rules"][0]["label"],
            "decimals:@decimals for uint256"
        );

        // The summary wins for `count`, and writes the value itself in the format added
        // last of those that match it.
        let step = step_at(&trace, 1);
        assert_eq!(step.variables[0].value.display, "0x40 wei");
        assert_eq!(step.variables[0].value.raw.as_deref(), Some("0x40"));
        assert_eq!(step.variables[0].format.as_deref(), Some("summary"));
        assert_eq!(step.variables[1].format, None);
        assert_eq!(step.variables[1].value.display, SENDER);

        // Without the summary, the decimals format reads the contract's state, which these
        // bindings do not have, and says so beside the value.
        trace.format_commands("type summary clear").expect("clear");
        trace
            .format_commands("type format delete 2")
            .expect("delete");
        assert_eq!(
            step_at(&trace, 1).variables[0].value.display,
            "64 <decimals unknown: the WebAssembly bindings do not read state variables such as `decimals`>"
        );
    }

    #[test]
    fn attaching_ethdebug_falls_back_to_sources_embedded_in_the_metadata() {
        let mut trace = trace();
        trace
            .attach_ethdebug(&artifacts(true, None).to_string())
            .expect("attach");

        assert_eq!(trace.session().source_contents[&0], SOURCE);
        assert_eq!(step_at(&trace, 1).source.map(|span| span.line), Some(5));
    }

    #[test]
    fn attaching_ethdebug_reads_a_separate_compilation() {
        let mut trace = trace();
        let mut input = artifacts(true, None);
        let compilation = input["metadata"]
            .as_object_mut()
            .expect("metadata")
            .remove("compilation")
            .expect("compilation");
        input["compilation"] = compilation;
        trace
            .attach_ethdebug(&input.to_string())
            .expect("attach separate artifacts");

        assert_eq!(trace.session().source_contents[&0], SOURCE);
        assert_eq!(step_at(&trace, 1).source.map(|span| span.line), Some(5));
    }

    #[test]
    fn attaching_ethdebug_prefers_explicit_sources_over_embedded_ones() {
        let mut trace = trace();
        let artifacts = artifacts(true, Some(json!({"0": "contract Other {}"}))).to_string();
        trace.attach_ethdebug(&artifacts).expect("attach");

        assert_eq!(trace.session().source_contents[&0], "contract Other {}");
        assert_eq!(step_at(&trace, 1).function, None);
    }

    #[test]
    fn attaching_ethdebug_without_sources_still_maps_offsets() {
        let mut trace = trace();
        trace
            .attach_ethdebug(&artifacts(false, None).to_string())
            .expect("attach");

        let span = step_at(&trace, 1).source.expect("span");
        assert_eq!(span.path, "Counter.sol");
        // Without the file contents there is no line to compute, and none is invented.
        assert_eq!(span.line, 0);
        assert_eq!(span.column, 0);
    }

    #[test]
    fn attaching_ethdebug_again_replaces_the_previous_artifacts() {
        let mut trace = trace();
        trace.attach_ethdebug(&counter_artifacts()).expect("attach");
        assert_eq!(step_at(&trace, 1).source.map(|span| span.line), Some(5));

        let other = json!({"name": "Other", "metadata": {}, "program": {}}).to_string();
        trace.attach_ethdebug(&other).expect("attach again");

        assert!(trace.has_ethdebug());
        assert_eq!(
            trace.summary().debug_info.map(|info| info.contract),
            Some("Other".to_owned())
        );
        assert_eq!(step_at(&trace, 1).source, None);
        assert!(step_at(&trace, 1).variables.is_empty());
    }

    #[test]
    fn attaching_ethdebug_leaves_the_trace_untouched() {
        let mut trace = trace();
        let before = trace.to_json().expect("json");
        let count = trace.step_count();

        trace.attach_ethdebug(&counter_artifacts()).expect("attach");

        assert_eq!(trace.to_json().expect("json"), before);
        assert_eq!(trace.step_count(), count);
        assert_eq!(
            step_at(&trace, 1)
                .snapshot
                .stack
                .iter()
                .map(|word| &**word)
                .collect::<Vec<_>>(),
            ["0x80", "0x40"]
        );
    }

    #[test]
    fn attaching_ethdebug_names_what_is_malformed() {
        let mut trace = trace();

        let error = trace.attach_ethdebug("not json").expect_err("malformed");
        assert!(
            error
                .to_string()
                .contains("invalid contract artifacts JSON"),
            "{error}"
        );
        assert!(!trace.has_ethdebug());

        let error = trace
            .attach_ethdebug(&json!({"name": "Counter"}).to_string())
            .expect_err("missing fields");
        assert!(
            error
                .to_string()
                .contains("invalid contract artifacts JSON"),
            "{error}"
        );

        let error = trace
            .attach_ethdebug(&artifacts(false, Some(json!([1, 2]))).to_string())
            .expect_err("sources not a map");
        assert!(
            error
                .to_string()
                .contains("invalid contract artifacts JSON"),
            "{error}"
        );

        let broken = json!({"name": "Broken", "metadata": {}, "program": {"instructions": [{"operation": {}}]}});
        let error = trace
            .attach_ethdebug(&broken.to_string())
            .expect_err("malformed program");
        assert!(error.to_string().contains("`instructions`"), "{error}");
        assert!(
            !trace.has_ethdebug(),
            "a failed attach leaves nothing behind"
        );
    }

    #[test]
    fn summary_reflects_the_trace_and_the_attached_debug_info() {
        let mut trace = trace();
        let summary = trace.summary();

        assert_eq!(summary.tx_hash.as_deref(), Some("0xabc"));
        assert_eq!(summary.from, "0x1");
        assert_eq!(summary.to.as_deref(), Some("0x2"));
        assert_eq!(summary.value, "0x0");
        assert_eq!(summary.gas_used, 21000);
        assert_eq!(summary.output, "0x");
        assert!(summary.success);
        assert_eq!(summary.error, None);
        assert_eq!(summary.backend.as_deref(), Some("debug-rpc"));
        assert_eq!(summary.capabilities, trace.session().trace.capabilities);
        assert_eq!(summary.step_count, 3);
        assert_eq!(summary.debug_info, None);

        trace.attach_ethdebug(&counter_artifacts()).expect("attach");
        let info = trace.summary().debug_info.expect("debug info");
        assert_eq!(info.contract, "Counter");
        assert_eq!(
            info.sources,
            BTreeMap::from([(0, "Counter.sol".to_owned())])
        );
        assert_eq!(info.instructions, 3);
        assert_eq!(info.pcs_with_variables, 1);
    }

    #[test]
    fn summary_json_uses_camel_case_and_round_trips() {
        let mut trace = trace();
        trace.attach_ethdebug(&counter_artifacts()).expect("attach");

        let json = trace.summary_json().expect("summary");
        let value = document(&json);
        assert_eq!(value["txHash"], "0xabc");
        assert_eq!(value["gasUsed"], 21000);
        assert_eq!(value["stepCount"], 3);
        assert_eq!(value["inputData"], trace.session().trace.input_data);
        assert_eq!(value["debugInfo"]["contract"], "Counter");
        assert_eq!(value["debugInfo"]["pcsWithVariables"], 1);
        assert_eq!(value["capabilities"]["opcode_steps"], true);

        let parsed: TraceSummary = serde_json::from_str(&json).expect("summary round trip");
        assert_eq!(parsed, trace.summary());
    }

    #[test]
    fn names_the_malformed_constructor_argument() {
        let error = Trace::from_transaction("{", &transaction_json(), &receipt_json())
            .expect_err("malformed debug trace");
        assert!(
            error
                .to_string()
                .contains("`debug_traceTransaction` result"),
            "{error}"
        );

        let error = Trace::from_transaction(&debug_trace_json(), "[]", &receipt_json())
            .expect_err("malformed transaction");
        assert!(
            error
                .to_string()
                .contains("`eth_getTransactionByHash` result"),
            "{error}"
        );

        let error = Trace::from_transaction(&debug_trace_json(), &transaction_json(), "null")
            .expect_err("malformed receipt");
        assert!(
            error
                .to_string()
                .contains("`eth_getTransactionReceipt` result"),
            "{error}"
        );

        let error = Trace::from_simulation("0x1", "0x2", "0x", "0x0", "nope")
            .expect_err("malformed call trace");
        assert!(
            error.to_string().contains("`debug_traceCall` result"),
            "{error}"
        );

        let error = Trace::from_json("not json").expect_err("malformed trace");
        assert!(error.to_string().contains("invalid trace JSON"), "{error}");
    }
}
