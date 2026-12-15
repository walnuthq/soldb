//! The call tree of a trace read all the way: what each call is, what it was passed,
//! what it returned, what it emitted, and which call every step belongs to.
//!
//! [`StepMap::call_tree`] finds the frames. This module reads them the one way every
//! frontend shows them, so a summary's `Call Stack:` block, the `calltree` command, and
//! the `steps` command cannot disagree: they are the same values, worded or serialized.
//! Nothing here names an error or an event, which takes an ABI a frontend holds; a
//! revert's data and a log's topics are handed over as they were recorded.

use rustc_hash::FxHashMap;

use soldb_core::{opcode, EvmWord, TransactionTrace};
use soldb_ethdebug::EventEmitter;

use super::{
    CallExit, CallNode, ContractDebugInfo, FunctionId, LocationRef, PlacedLog, StepLocation,
    StepMap,
};
use crate::calldata::{decode_calldata_word, decode_return_word, DecodedWord};
use crate::plugins::languages::language;
use crate::roots::{root_index, RootRecord};
use crate::{DebugValueStatus, FrameArgument, SourceFunction};

/// What a call in the tree is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallKind {
    /// A `CALL`, or a transaction's own call.
    Call,
    StaticCall,
    DelegateCall,
    CallCode,
    /// A `CREATE`, or a transaction that deploys.
    Create,
    Create2,
    /// A Solidity function a jump called, or the one an external call's calldata selected.
    Internal,
    /// A modifier, which runs in line around the function that names it.
    Modifier,
    /// Code of a function the compiler laid out in line in its caller: not a call, and
    /// listed once in the frame it ran in. See [`CallNode::inlined`].
    Inlined,
}

impl CallKind {
    /// The name a frontend shows and serializes.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Call => "call",
            Self::StaticCall => "staticcall",
            Self::DelegateCall => "delegatecall",
            Self::CallCode => "callcode",
            Self::Create => "create",
            Self::Create2 => "create2",
            Self::Internal => "internal",
            Self::Modifier => "modifier",
            Self::Inlined => "inlined",
        }
    }

    /// Whether the EVM entered the call, with a call or creation instruction or as a
    /// transaction.
    #[must_use]
    pub const fn external(self) -> bool {
        !matches!(self, Self::Internal | Self::Modifier | Self::Inlined)
    }

    /// The kind of the call or creation instruction `op`.
    const fn from_opcode(op: u8) -> Option<Self> {
        match op {
            opcode::CALL => Some(Self::Call),
            opcode::STATICCALL => Some(Self::StaticCall),
            opcode::DELEGATECALL => Some(Self::DelegateCall),
            opcode::CALLCODE => Some(Self::CallCode),
            opcode::CREATE => Some(Self::Create),
            opcode::CREATE2 => Some(Self::Create2),
            _ => None,
        }
    }
}

/// One argument or return value of a call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallValue {
    /// The declared name; empty for an unnamed return value.
    pub name: String,
    pub ty: String,
    /// The value as shown. `None` when the recording does not prove where it is: the
    /// parameter is declared and nothing more is known.
    pub value: Option<String>,
    /// `Raw` when `value` is the word as recorded, because its type is not decoded here;
    /// `Unavailable` when there is no value, or when `value` only says why it could not
    /// be read.
    pub status: DebugValueStatus,
}

impl CallValue {
    fn unavailable(name: &str, ty: &str) -> Self {
        Self {
            name: name.to_owned(),
            ty: ty.to_owned(),
            value: None,
            status: DebugValueStatus::Unavailable,
        }
    }

    fn decoded(name: &str, ty: &str, word: Option<DecodedWord>) -> Self {
        match word {
            Some(word) => Self {
                name: name.to_owned(),
                ty: ty.to_owned(),
                value: Some(word.value),
                status: if word.raw {
                    DebugValueStatus::Raw
                } else {
                    DebugValueStatus::Decoded
                },
            },
            None => Self::unavailable(name, ty),
        }
    }

    fn from_frame(argument: &FrameArgument) -> Self {
        Self {
            name: argument.name.clone(),
            ty: argument.ty.clone(),
            value: Some(argument.value.display.clone()),
            status: argument.value.status,
        }
    }
}

/// The arguments `input` holds for `function`, which it selected: read by the contract's
/// language plugin where the language has an ABI of its own, as Solidity lays calldata
/// out where the language shares that layout, and left unknown otherwise.
fn calldata_arguments(
    contract: &ContractDebugInfo,
    function: &SourceFunction,
    input: &str,
) -> Vec<CallValue> {
    let plugin = language(Some(contract.language));
    let unknown = || {
        function
            .params
            .iter()
            .map(|param| CallValue::unavailable(&param.name, &param.ty))
            .collect()
    };
    let by_language = plugin
        .external_call(&contract.info.compilation, input)
        .filter(|call| call.name == function.name);
    match by_language {
        Some(call) if call.arguments.is_empty() => unknown(),
        Some(call) => call.arguments.iter().map(CallValue::from_frame).collect(),
        None if plugin.uses_solidity_layouts() => function
            .params
            .iter()
            .enumerate()
            .map(|(position, param)| {
                let word = decode_calldata_word(input, position, &param.ty);
                CallValue::decoded(&param.name, &param.ty, word)
            })
            .collect(),
        None => unknown(),
    }
}

/// What the recording says about one call of a [`CallTree`], beside its frame.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallDetails {
    pub kind: CallKind,
    /// The calls it made and the functions laid out in line in it, in the order entered.
    pub callees: Vec<usize>,
    /// For an external call, the function its dispatcher handed it to: its only callee,
    /// when that is a function of its own code. A summary shows the two as one line.
    pub selected: Option<usize>,
    /// The input an external call was made with; see [`StepMap::call_input`].
    pub input: Option<String>,
    /// The value an external call carried, as minimal `0x` hex. `None` for a call that
    /// carries none of its own (`DELEGATECALL`, `STATICCALL`), for an internal function,
    /// and when the recording does not show it.
    pub value: Option<String>,
    /// What the call was passed, one entry per declared parameter. For an external call
    /// these are read from its calldata against the function it selected, and are empty
    /// when that function is unknown; for a function, modifier, or code laid out in line
    /// they are the frame's, read off the stack where the trace proved the layout.
    pub arguments: Vec<CallValue>,
    /// What the call returned, one entry per declared return value: decoded from the
    /// return data of an external call that returned and whose function is known, read
    /// off the caller's stack for an internal function that returned. Empty otherwise.
    pub returns: Vec<CallValue>,
    /// Whether `returns` were read by the contract's language plugin from an ABI of its
    /// own, rather than as Solidity lays out the declared return values.
    pub language_returns: bool,
    /// How the call ended. For an internal function, `Returned(None)` when it returned to
    /// its caller and `None` when it did not: it ended with the external call it ran in.
    pub exit: Option<CallExit>,
    /// The logs it emitted itself, as indexes into [`CallTree::logs`], in the order
    /// emitted.
    pub logs: Vec<usize>,
}

/// Every call of a trace with what the recording says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallTree {
    /// The frames, as [`StepMap::call_tree`] lists them.
    pub nodes: Vec<CallNode>,
    /// What is known about each, parallel to `nodes`.
    pub calls: Vec<CallDetails>,
    /// Every log of the run; see [`StepMap::logs`].
    pub logs: Vec<PlacedLog>,
    /// The logs nothing places in a call, as indexes into `logs`.
    pub unplaced_logs: Vec<usize>,
    /// The step a failed transaction's revert started at; see [`StepMap::revert_origin`].
    pub revert_origin: Option<usize>,
    /// The call `revert_origin` is in.
    pub revert_call: Option<usize>,
}

impl CallTree {
    /// The parsed declaration of the function call `index` runs, with its contract.
    #[must_use]
    pub fn source_function<'a>(
        &self,
        map: &'a StepMap,
        index: usize,
    ) -> Option<(&'a ContractDebugInfo, &'a SourceFunction)> {
        map.source_function(self.nodes.get(index)?.function?)
    }
}

/// The deepest call of `nodes` that `step` ran in.
#[must_use]
pub fn innermost_call(nodes: &[CallNode], step: usize) -> Option<usize> {
    nodes
        .iter()
        .enumerate()
        // Code laid out in line has no steps of its own: they are its frame's.
        .filter(|(_, node)| !node.inlined)
        .filter(|(_, node)| node.frame.entry_step <= step && step <= node.end_step)
        .max_by_key(|(_, node)| node.frame.depth)
        .map(|(index, _)| index)
}

/// A run of consecutive steps in one call at one source location.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StepRange {
    pub first: usize,
    pub last: usize,
    /// The innermost call the steps ran in, as an index into the tree's calls.
    pub call: Option<usize>,
    /// Where the steps are in the source, as an index into [`StepRanges::locations`];
    /// `None` for steps without source.
    pub location: Option<usize>,
}

/// Where every step of a trace is: which call it ran in and its source location.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StepRanges {
    /// Every distinct location some step is at, in the order first reached. Each is what
    /// [`StepMap::location`] answers for the steps of a range that names it.
    pub locations: Vec<StepLocation>,
    /// Every step, in order, in runs that share a call and a location.
    pub ranges: Vec<StepRange>,
}

impl StepMap {
    /// The parsed declaration of `function`, with the contract it is in.
    #[must_use]
    pub fn source_function(
        &self,
        function: FunctionId,
    ) -> Option<(&ContractDebugInfo, &SourceFunction)> {
        let contract = self.contracts.get(function.contract)?;
        Some((contract, contract.functions.get(function.function)?))
    }

    /// The call tree of `trace` with what each call was passed, returned, and emitted.
    #[must_use]
    pub fn decoded_call_tree(&self, trace: &TransactionTrace) -> CallTree {
        let nodes = self.call_tree(trace);
        let mut callees = vec![Vec::new(); nodes.len()];
        for (index, node) in nodes.iter().enumerate() {
            if let Some(parent) = node.parent {
                callees[parent].push(index);
            }
        }
        let mut calls = (0..nodes.len())
            .map(|index| self.call_details(trace, &nodes, &callees, index))
            .collect::<Vec<_>>();
        for (call, callees) in calls.iter_mut().zip(callees) {
            call.callees = callees;
        }
        let logs = self.logs(trace);
        let mut unplaced_logs = Vec::new();
        for (index, log) in logs.iter().enumerate() {
            match log.step.and_then(|step| innermost_call(&nodes, step)) {
                Some(call) => calls[call].logs.push(index),
                None => unplaced_logs.push(index),
            }
        }
        let revert_origin = self.revert_origin(trace, &nodes);
        let revert_call = revert_origin.and_then(|step| innermost_call(&nodes, step));
        CallTree {
            nodes,
            calls,
            logs,
            unplaced_logs,
            revert_origin,
            revert_call,
        }
    }

    /// Everything about call `index` but its callees and logs, which need the whole tree.
    fn call_details(
        &self,
        trace: &TransactionTrace,
        nodes: &[CallNode],
        callees: &[Vec<usize>],
        index: usize,
    ) -> CallDetails {
        let node = &nodes[index];
        let declared = |index: usize| {
            nodes[index]
                .function
                .and_then(|id| self.source_function(id))
        };
        let mut details = CallDetails {
            kind: self.call_kind(trace, node),
            callees: Vec::new(),
            selected: None,
            input: None,
            value: None,
            arguments: Vec::new(),
            returns: Vec::new(),
            language_returns: false,
            exit: None,
            logs: Vec::new(),
        };
        if !node.frame.external {
            let function = declared(index);
            details.arguments = match function {
                Some((_, function)) if node.frame.arguments.is_empty() => function
                    .params
                    .iter()
                    .map(|param| CallValue::unavailable(&param.name, &param.ty))
                    .collect(),
                _ => node
                    .frame
                    .arguments
                    .iter()
                    .map(CallValue::from_frame)
                    .collect(),
            };
            // Nothing in the recording says where code laid out in line ends.
            let returned = (!node.inlined)
                .then(|| self.returned_values(trace, node))
                .flatten();
            if let (Some(values), Some((contract, function))) = (&returned, function) {
                details.returns = if values.len() == function.returns.len() {
                    values.iter().map(CallValue::from_frame).collect()
                } else {
                    function
                        .returns
                        .iter()
                        .map(|value| {
                            let name = contract.return_name(function, value).unwrap_or_default();
                            CallValue::unavailable(name, &value.ty)
                        })
                        .collect()
                };
            }
            details.exit = returned.map(|_| CallExit::Returned(None));
            return details;
        }

        // The function the dispatcher handed the call to: the frame's only callee, when
        // that is a function of its own code. Code laid out in line is not a callee.
        let mut called = callees[index]
            .iter()
            .copied()
            .filter(|callee| !nodes[*callee].inlined);
        details.selected = called
            .next()
            .filter(|_| called.next().is_none())
            .filter(|only| !nodes[*only].frame.external && declared(*only).is_some());
        details.input = self.call_input(trace, node);
        details.value = self.call_value(trace, node);
        let exit = self.call_exit(trace, node);
        if let Some((contract, function)) = details.selected.and_then(declared) {
            details.arguments = match (&details.input, details.selected) {
                (Some(input), _) => calldata_arguments(contract, function, input),
                // Without the input, the selected function's own frame is what is known.
                (None, Some(selected)) => {
                    self.call_details(trace, nodes, callees, selected).arguments
                }
                (None, None) => Vec::new(),
            };
            if let CallExit::Returned(data) = &exit {
                let data = data.as_deref().unwrap_or_default();
                // A language with an ABI of its own reads its output; the declared return
                // values are read as Solidity lays them out otherwise.
                let by_language = details
                    .input
                    .as_deref()
                    .and_then(|input| {
                        language(Some(contract.language)).external_returns(
                            &contract.info.compilation,
                            &function.name,
                            input,
                            data,
                        )
                    })
                    .filter(|values| !values.is_empty());
                details.language_returns = by_language.is_some();
                details.returns = match by_language {
                    Some(values) => values.iter().map(CallValue::from_frame).collect(),
                    None => function
                        .returns
                        .iter()
                        .enumerate()
                        .map(|(position, value)| {
                            let name = contract.return_name(function, value).unwrap_or_default();
                            let word = decode_return_word(data, position, &value.ty);
                            CallValue::decoded(name, &value.ty, word)
                        })
                        .collect(),
                };
            }
        }
        details.exit = Some(exit);
        details
    }

    /// Whose code emitted `log`: the contract the `LOG` step runs, which under a
    /// `DELEGATECALL` is not the account the log is emitted for, or the address of code
    /// without debug info. A log the recording does not place has only its account.
    #[must_use]
    pub fn log_emitter<'a>(&'a self, log: &'a PlacedLog) -> EventEmitter<'a> {
        let Some(step) = log.step else {
            return EventEmitter::Address(&log.log.address);
        };
        match (self.contract_at_step(step), self.executing_address(step)) {
            (Some(contract), _) => EventEmitter::Contract {
                name: &contract.name,
                address: contract.address.as_deref(),
            },
            (None, Some(address)) => EventEmitter::Address(address),
            (None, None) => EventEmitter::Unknown,
        }
    }

    /// What `node` is: the instruction that made an external call, or what its function
    /// is to the frame it ran in.
    fn call_kind(&self, trace: &TransactionTrace, node: &CallNode) -> CallKind {
        if !node.frame.external {
            return if node.inlined {
                CallKind::Inlined
            } else if self.is_modifier(node.function) {
                CallKind::Modifier
            } else {
                CallKind::Internal
            };
        }
        let entry = node.frame.entry_step;
        if node.parent.is_none() {
            let creation = self
                .roots
                .get(root_index(&self.roots, entry))
                .is_some_and(|root| root.creation(trace));
            return if creation {
                CallKind::Create
            } else {
                CallKind::Call
            };
        }
        self.calling_step(node)
            .and_then(|step| trace.steps.get(step))
            .and_then(|step| CallKind::from_opcode(step.op()))
            .unwrap_or(CallKind::Call)
    }

    /// The step of the instruction that made the external call `node`; `None` for a
    /// top-level call, which no instruction made.
    fn calling_step(&self, node: &CallNode) -> Option<usize> {
        node.parent?;
        if node.codeless {
            Some(node.frame.entry_step)
        } else {
            node.frame.entry_step.checked_sub(1)
        }
    }

    /// The value an external call carried, as minimal `0x` hex.
    fn call_value(&self, trace: &TransactionTrace, node: &CallNode) -> Option<String> {
        let Some(step) = self.calling_step(node) else {
            let root = self
                .roots
                .get(root_index(&self.roots, node.frame.entry_step))?;
            let value = match root.record {
                RootRecord::Trace => trace.value.as_str(),
                RootRecord::Call(index) => trace.artifacts.calls.get(index)?.value.as_str(),
                RootRecord::Creation(index) => trace.artifacts.creations.get(index)?.value.as_str(),
            };
            // One spelling whatever the backend wrote; text that is no word is not a value.
            return EvmWord::parse(value).ok().map(|word| word.to_string());
        };
        let step = trace.steps.get(step)?;
        let stack = step.stack();
        let word = match step.op() {
            opcode::CALL | opcode::CALLCODE => stack.peek(2)?,
            opcode::CREATE | opcode::CREATE2 => stack.peek(0)?,
            _ => return None,
        };
        Some(word.to_string())
    }

    /// Which call every step ran in and where it is in the source, in runs of consecutive
    /// steps that share both. `nodes` is this map's [`StepMap::call_tree`].
    ///
    /// A step's call is the innermost one whose steps include it: a call instruction
    /// into an account without code belongs to the caller, and code laid out in line to
    /// the frame it runs in, as `backtrace` shows both. The location is the one
    /// [`StepMap::location`] answers for each step of the range.
    #[must_use]
    pub fn step_ranges(&self, nodes: &[CallNode]) -> StepRanges {
        let mut result = StepRanges::default();
        let mut indexes = FxHashMap::<(LocationRef, bool), usize>::default();
        // The calls open at the step being visited, outermost first.
        let mut open = Vec::<usize>::new();
        let mut next = 0;
        let mut current = None::<(Option<usize>, Option<(LocationRef, bool)>)>;
        for (step, info) in self.steps.iter().enumerate() {
            if open.last().is_some_and(|top| nodes[*top].end_step < step) {
                open.retain(|call| nodes[*call].end_step >= step);
            }
            while let Some(node) = nodes.get(next).filter(|node| node.frame.entry_step <= step) {
                if !node.inlined && !node.codeless && node.end_step >= step {
                    open.push(next);
                }
                next += 1;
            }
            let key = (
                open.last().copied(),
                info.location.map(|location| (location, info.generated)),
            );
            if current == Some(key) {
                if let Some(range) = result.ranges.last_mut() {
                    range.last = step;
                }
                continue;
            }
            current = Some(key);
            let location = key.1.and_then(|(location, generated)| {
                if let Some(index) = indexes.get(&(location, generated)) {
                    return Some(*index);
                }
                let described = self.describe(&location, generated)?;
                result.locations.push(described);
                indexes.insert((location, generated), result.locations.len() - 1);
                Some(result.locations.len() - 1)
            });
            result.ranges.push(StepRange {
                first: step,
                last: step,
                call: key.0,
                location,
            });
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use soldb_core::{ExecutionCall, TransactionTrace};

    use super::{innermost_call, CallKind, CallTree};
    use crate::stepping::calls::fixtures::{
        guarded_contract, guarded_trace, hex, map, pay_trace, run_calldata, CALLEE, FAILURE, ROOT,
    };
    use crate::{CallExit, DebugValueStatus, StepMap};

    fn tree(trace: &TransactionTrace) -> (StepMap, CallTree) {
        let map = map(trace);
        let tree = map.decoded_call_tree(trace);
        (map, tree)
    }

    /// `name type = value` for each value, `?` for one that is not known.
    fn shown(values: &[super::CallValue]) -> Vec<String> {
        values
            .iter()
            .map(|value| {
                format!(
                    "{} {} = {}",
                    value.ty,
                    value.name,
                    value.value.as_deref().unwrap_or("?")
                )
            })
            .collect()
    }

    #[test]
    fn every_call_says_what_it_is_and_what_it_was_passed() {
        let word = [0x2a; 32];
        let trace = pay_trace(Some(("RETURN", &word)), ("RETURN", &word));
        let (_, tree) = tree(&trace);
        let kinds = tree.calls.iter().map(|call| call.kind).collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [
                CallKind::Call,
                CallKind::Internal,
                CallKind::Internal,
                CallKind::Call,
                CallKind::Internal
            ]
        );
        assert!(kinds[0].external() && !kinds[1].external());
        // The root selected `run`, which called `fee` and then the callee.
        assert_eq!(tree.calls[0].selected, Some(1));
        assert_eq!(tree.calls[0].callees, [1]);
        assert_eq!(tree.calls[1].callees, [2, 3]);
        assert_eq!(tree.calls[3].selected, Some(4));
        assert_eq!(tree.calls[1].selected, None);
        // An external call's arguments are its calldata's; a function's are its frame's.
        assert_eq!(shown(&tree.calls[0].arguments), ["uint256 a = 100"]);
        assert_eq!(shown(&tree.calls[2].arguments), ["uint256 a = 100"]);
        assert_eq!(shown(&tree.calls[3].arguments), ["uint256 a = 7"]);
        assert_eq!(
            tree.calls[3].input.as_deref(),
            Some(hex(&run_calldata(7)).as_str())
        );
        assert_eq!(tree.calls[1].input, None);
        // The value: the transaction's for the root, the `CALL`'s third word below it.
        assert_eq!(tree.calls[0].value.as_deref(), Some("0x0"));
        assert_eq!(tree.calls[3].value.as_deref(), Some("0x0"));
        assert_eq!(tree.calls[2].value, None);
        // What each returned: `fee` to its caller, the calls in their return data.
        assert_eq!(shown(&tree.calls[2].returns), ["uint256 f = 1"]);
        assert_eq!(tree.calls[2].exit, Some(CallExit::Returned(None)));
        let returned = format!("uint256  = 0x{}", "2a".repeat(32));
        assert_eq!(shown(&tree.calls[3].returns), [returned.as_str()]);
        assert_eq!(shown(&tree.calls[0].returns), [returned.as_str()]);
        assert_eq!(
            tree.calls[3].exit,
            Some(CallExit::Returned(Some(hex(&word))))
        );
        // `run` in the callee ended with its call, which is not a return to a caller.
        assert_eq!(tree.calls[4].exit, None);
        assert!(tree.calls[4].returns.is_empty());
        assert_eq!((tree.revert_origin, tree.revert_call), (None, None));
    }

    #[test]
    fn a_revert_names_the_call_it_started_in_and_returns_nothing() {
        let trace = pay_trace(Some(("REVERT", FAILURE)), ("REVERT", FAILURE));
        let (_, tree) = tree(&trace);
        assert_eq!(
            tree.calls[3].exit,
            Some(CallExit::Reverted(Some(hex(FAILURE))))
        );
        assert!(tree.calls[3].returns.is_empty());
        assert!(tree.calls[0].returns.is_empty());
        assert_eq!(tree.revert_origin, Some(13));
        assert_eq!(tree.revert_call, Some(4));
    }

    #[test]
    fn calls_without_debug_info_keep_their_address_and_input() {
        let word = [0x2a; 32];
        let trace = pay_trace(Some(("RETURN", &word)), ("RETURN", &word));
        let map = StepMap::new(&trace, Vec::new());
        let tree = map.decoded_call_tree(&trace);
        let shape = tree
            .nodes
            .iter()
            .zip(&tree.calls)
            .map(|(node, call)| (node.frame.address.as_deref(), call.kind, node.parent))
            .collect::<Vec<_>>();
        assert_eq!(
            shape,
            [
                (Some(ROOT), CallKind::Call, None),
                (Some(CALLEE), CallKind::Call, Some(0)),
            ]
        );
        for (call, argument) in tree.calls.iter().zip([100, 7]) {
            assert_eq!(call.selected, None);
            assert!(call.arguments.is_empty() && call.returns.is_empty());
            assert_eq!(
                call.input.as_deref(),
                Some(hex(&run_calldata(argument)).as_str())
            );
        }
        // Every step is in one of the two calls, and none has a location.
        let ranges = map.step_ranges(&tree.nodes);
        assert!(ranges.locations.is_empty());
        let calls = ranges
            .ranges
            .iter()
            .map(|range| (range.first, range.last, range.call, range.location))
            .collect::<Vec<_>>();
        assert_eq!(
            calls,
            [
                (0, 9, Some(0), None),
                (10, 13, Some(1), None),
                (14, 15, Some(0), None)
            ]
        );
    }

    #[test]
    fn the_instruction_that_made_a_call_names_its_kind_and_value() {
        for (op, kind, value) in [
            ("DELEGATECALL", CallKind::DelegateCall, None),
            ("STATICCALL", CallKind::StaticCall, None),
            ("CALLCODE", CallKind::CallCode, Some("0x5")),
            ("CALL", CallKind::Call, Some("0x5")),
        ] {
            let word = [0; 32];
            let mut steps = pay_trace(Some(("RETURN", &word)), ("STOP", &[]))
                .steps
                .to_steps();
            // The instruction with the stack it takes: a value only where it has one.
            let address = format!("0x{}", CALLEE.trim_start_matches("0x"));
            let mut stack = vec!["0x0", "0x0", "0x24", "0x0"];
            if value.is_some() {
                stack.push("0x5");
            }
            stack.extend([address.as_str(), "0xffff"]);
            let memory = steps[9].snapshot.memory.clone();
            steps[9] = crate::stepping::calls::fixtures::step(14, 1, op, &stack);
            steps[9].snapshot.memory = memory;
            let mut trace = pay_trace(Some(("RETURN", &word)), ("STOP", &[]));
            trace.steps = steps.into();
            let (_, tree) = tree(&trace);
            assert_eq!(tree.calls[3].kind, kind, "{op}");
            assert_eq!(tree.calls[3].value.as_deref(), value, "{op}");
            assert_eq!(shown(&tree.calls[3].arguments), ["uint256 a = 7"], "{op}");
        }
    }

    #[test]
    fn a_top_level_call_takes_its_kind_and_value_from_its_record() {
        let mut trace = pay_trace(None, ("STOP", &[]));
        trace.value = "0x00de".to_owned();
        let (_, tree) = tree(&trace);
        assert_eq!(tree.calls[0].value.as_deref(), Some("0xde"));
        // A value that is no number is not passed on as one.
        trace.value = "much".to_owned();
        assert_eq!(map(&trace).decoded_call_tree(&trace).calls[0].value, None);
        // A deployment is a creation, and has no calldata to read arguments from.
        trace.contract_address = trace.to_addr.take();
        let (_, deployed) = self::tree(&trace);
        assert_eq!(deployed.calls[0].kind, CallKind::Create);
        assert_eq!(deployed.calls[0].input, None);
        // A recorded top-level call carries its own value.
        let mut recorded = pay_trace(None, ("STOP", &[]));
        recorded.artifacts.calls = vec![ExecutionCall {
            id: 0,
            parent_id: None,
            depth: 0,
            entry_step: Some(0),
            exit_step: None,
            call_type: "call".to_owned(),
            from: "0x1".to_owned(),
            to: ROOT.to_owned(),
            bytecode_address: ROOT.to_owned(),
            value: "0x7".to_owned(),
            input: hex(&run_calldata(100)),
            gas_limit: 0,
            gas_used: None,
            output: None,
            success: None,
            error: None,
            code_hash: None,
        }];
        let (_, tree) = self::tree(&recorded);
        assert_eq!(tree.calls[0].value.as_deref(), Some("0x7"));
    }

    #[test]
    fn a_call_into_an_account_without_code_has_no_steps_of_its_own() {
        let trace = pay_trace(None, ("STOP", &[]));
        let (map, tree) = tree(&trace);
        let codeless = tree
            .nodes
            .iter()
            .position(|node| node.codeless)
            .expect("leaf");
        assert_eq!(tree.calls[codeless].kind, CallKind::Call);
        assert_eq!(tree.calls[codeless].selected, None);
        assert_eq!(
            tree.calls[codeless].exit,
            Some(CallExit::Returned(Some("0x2a".to_owned())))
        );
        // The call instruction is a step of the caller.
        let ranges = map.step_ranges(&tree.nodes);
        assert!(ranges
            .ranges
            .iter()
            .all(|range| range.call != Some(codeless)));
        let call_step = tree.nodes[codeless].frame.entry_step;
        let range = ranges
            .ranges
            .iter()
            .find(|range| range.first <= call_step && call_step <= range.last)
            .expect("covered");
        assert_eq!(range.call, tree.nodes[codeless].parent);
    }

    #[test]
    fn parameters_nothing_proves_are_listed_without_values() {
        // The modifier's check, the body, the modifier's tail, laid out in line: the
        // modifier is entered by no call, so no entry stack holds what it was passed.
        let trace = guarded_trace(&[0, 11, 12, 13], &run_calldata(7));
        let map = StepMap::new(&trace, vec![guarded_contract()]);
        let tree = map.decoded_call_tree(&trace);
        let kinds = tree.calls.iter().map(|call| call.kind).collect::<Vec<_>>();
        assert_eq!(
            kinds,
            [CallKind::Call, CallKind::Internal, CallKind::Modifier]
        );
        assert_eq!(shown(&tree.calls[0].arguments), ["uint256 a = 7"]);
        // `run` was not entered at its entry point, so its frame proves nothing.
        assert_eq!(shown(&tree.calls[1].arguments), ["uint256 a = ?"]);
        assert_eq!(
            tree.calls[1].arguments[0].status,
            DebugValueStatus::Unavailable
        );
        assert_eq!(tree.calls[2].exit, None);
        // The modifier's step is its own; the rest of the frame is the function's.
        let ranges = map.step_ranges(&tree.nodes);
        let calls = ranges
            .ranges
            .iter()
            .map(|range| (range.first, range.last, range.call))
            .collect::<Vec<_>>();
        assert_eq!(
            calls,
            [
                (0, 0, Some(0)),
                (1, 1, Some(2)),
                (2, 2, Some(1)),
                (3, 3, Some(1))
            ]
        );
    }

    #[test]
    fn every_step_is_in_one_range_at_the_location_the_map_gives_it() {
        let word = [0x2a; 32];
        for trace in [
            pay_trace(Some(("RETURN", &word)), ("RETURN", &word)),
            pay_trace(Some(("REVERT", FAILURE)), ("REVERT", FAILURE)),
            pay_trace(None, ("STOP", &[])),
        ] {
            let (map, tree) = tree(&trace);
            let ranges = map.step_ranges(&tree.nodes);
            let mut covered = 0;
            for range in &ranges.ranges {
                assert_eq!(range.first, covered, "ranges are contiguous");
                assert!(range.last >= range.first);
                for step in range.first..=range.last {
                    let location = range.location.map(|index| &ranges.locations[index]);
                    assert_eq!(location, map.location(step).as_ref(), "step {step}");
                    // The call is the innermost one whose steps include this one, and
                    // one of the frames `backtrace` shows there.
                    let codeless = tree
                        .nodes
                        .iter()
                        .any(|node| node.codeless && node.frame.entry_step == step);
                    if !codeless {
                        assert_eq!(range.call, innermost_call(&tree.nodes, step), "step {step}");
                    }
                    let call = &tree.nodes[range.call.expect("a call")];
                    assert!(map
                        .frames(step)
                        .iter()
                        .any(|frame| frame.entry_step == call.frame.entry_step
                            && frame.depth == call.frame.depth));
                }
                covered = range.last + 1;
            }
            assert_eq!(covered, trace.steps.len());
            // A location is listed once however many ranges are at it.
            for (index, location) in ranges.locations.iter().enumerate() {
                assert!(!ranges.locations[..index].contains(location));
            }
        }
        // A trace without steps has no ranges.
        let mut empty = pay_trace(None, ("STOP", &[]));
        empty.steps = Vec::new().into();
        let map = map(&empty);
        assert_eq!(map.step_ranges(&map.call_tree(&empty)).ranges, []);
    }

    #[test]
    fn logs_are_listed_in_the_call_that_emitted_them() {
        const TOPIC: &str = "0x00000000000000000000000000000000000000000000000000000000000000a1";
        let word = [0x2a; 32];
        let mut steps = pay_trace(Some(("RETURN", &word)), ("RETURN", &word))
            .steps
            .to_steps();
        // The callee's `run` emits one log: offset, size, and the topic from the top.
        let mut log = crate::stepping::calls::fixtures::step(11, 2, "LOG1", &[TOPIC, "0x0", "0x0"]);
        log.snapshot.memory = Some(soldb_core::Bytes::new());
        steps.insert(13, log);
        let mut trace = pay_trace(Some(("RETURN", &word)), ("RETURN", &word));
        trace.steps = steps.into();
        let (_, tree) = tree(&trace);
        assert_eq!(tree.logs.len(), 1);
        assert_eq!(tree.logs[0].log.topics, [TOPIC]);
        let emitters = tree
            .calls
            .iter()
            .map(|call| call.logs.clone())
            .collect::<Vec<_>>();
        assert_eq!(emitters, [vec![], vec![], vec![], vec![], vec![0]]);
        assert!(tree.unplaced_logs.is_empty());
    }
}
