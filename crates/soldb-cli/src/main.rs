//! The `soldb` command-line interface.
//!
//! This binary owns argument parsing, command dispatch, and every piece of
//! human-readable formatting in the project: the library crates return data and this
//! layer decides how it looks. That split is what lets the DAP server and the JSON
//! output reuse the same logic without inheriting terminal behavior.
//!
//! Output conventions worth preserving when editing this file:
//!
//! - Colors go through the `paint` helpers, which honor `NO_COLOR`, `CLICOLOR_FORCE`,
//!   and whether the stream being written to is a terminal — stdout for the result,
//!   stderr for warnings, decided separately so a redirected log never collects escape
//!   codes and a warning on a terminal keeps its color when the result is piped away.
//!   Emitting escapes directly breaks the lit tests.
//! - A debugging session under `--json`, and `--json-events`, print only JSON, so the
//!   output stays pipeable into `jq`. Progress lines must stay gated on those flags.
//! - A command that has already rendered a failure returns
//!   [`soldb_core::SoldbError::AlreadyReported`] so the exit path does not print it
//!   twice. Failures exit with code 2.

mod call_tree;
mod debug_diff;
mod profile;

use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use serde_json::json;
use soldb_compiler::plugins::languages::{
    select_language, CompileRequest, BUILTIN_LANGUAGES, SOLIDITY,
};
use soldb_core::{
    encode_hex, opcode, EvmWord, ExecutionLog, SoldbResult, StepView, TransactionTrace,
};
use soldb_debugger::{
    code_from_hex, CachedChain, ChainRead, ChainStorage, CodeRead, ContractDebugInfo, KnownCode,
    SourceFunction, SourceParam, StepMap,
};
use soldb_ethdebug::{
    encode_function_call, event_abis, find_ethdebug_metadata, function_selector, load_abi,
    load_debug_program_with_sources, load_error_abis, load_ethdebug_metadata,
    parse_contract_mapping, parse_ethdebug_spec, parse_signature, DecodedEvent, ErrorRegistry,
    EthdebugMetadata, EventEmitter, EventRegistry, SourceMapEnvironment,
};
use soldb_repl::{
    command_spec, CommandSpec, DebuggerCommand, DebuggerInfoCommand, DebuggerState, Level, Output,
    Renderer, Session, COMMANDS,
};
use soldb_rpc::{RpcLog, TraceBackend};
use std::collections::BTreeSet;
use std::env;
use std::fmt::Display;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::{Mutex, OnceLock};

use call_tree::{call_tree_lines, CallTreeContext};
use debug_diff::DebugDiffArgs;
use profile::ProfileArgs;

const VERSION: &str = env!("CARGO_PKG_VERSION");
static COLORS_ENABLED: OnceLock<bool> = OnceLock::new();

fn colors_enabled() -> bool {
    // Unit tests compare the text itself, whether or not they run in a terminal.
    if cfg!(test) {
        return false;
    }
    *COLORS_ENABLED.get_or_init(|| colors_enabled_on(io::stdout().is_terminal()))
}

/// Whether to color what goes to stderr, which is warnings and the final error.
///
/// Decided separately from stdout: piping a trace into a file should not take the color
/// off a warning still being read on the terminal, and redirecting the warnings into a
/// log should not fill it with escape codes.
fn stderr_colors_enabled() -> bool {
    static ENABLED: OnceLock<bool> = OnceLock::new();
    *ENABLED.get_or_init(|| colors_enabled_on(io::stderr().is_terminal()))
}

fn colors_enabled_on(is_terminal: bool) -> bool {
    if let Some(force) = env::var_os("CLICOLOR_FORCE") {
        return force.to_string_lossy() != "0";
    }
    if env::var_os("NO_COLOR").is_some() {
        return false;
    }
    is_terminal && env::var("TERM").map_or(true, |term| term != "dumb")
}

/// Writes a failure to stderr: the first line as the error, and a following `note:` line
/// styled like the notes `report_once` writes, so the two read the same way.
fn report_error(message: &str) {
    let mut lines = message.split('\n');
    if let Some(first) = lines.next() {
        eprintln!("{} {first}", paint_stderr("error:", "91"));
    }
    for line in lines {
        match line.strip_prefix("note:") {
            Some(rest) => eprintln!("{}{rest}", paint_stderr("note:", "2")),
            None => eprintln!("{line}"),
        }
    }
}

fn paint(value: impl Display, code: &str) -> String {
    paint_when(colors_enabled(), value, code)
}

/// The same, for text written to stderr.
fn paint_stderr(value: impl Display, code: &str) -> String {
    paint_when(stderr_colors_enabled(), value, code)
}

fn paint_when(enabled: bool, value: impl Display, code: &str) -> String {
    let text = value.to_string();
    if enabled {
        format!("\x1b[{code}m{text}\x1b[0m")
    } else {
        text
    }
}

fn bold(value: impl Display) -> String {
    paint(value, "1")
}

fn dim(value: impl Display) -> String {
    paint(value, "2")
}

fn info(value: impl Display) -> String {
    paint(value, "96")
}

fn success(value: impl Display) -> String {
    paint(value, "92")
}

fn warning(value: impl Display) -> String {
    paint(value, "93")
}

fn error_color(value: impl Display) -> String {
    paint(value, "91")
}

fn opcode_color(value: impl Display) -> String {
    paint(value, "94")
}

fn address_color(value: impl Display) -> String {
    paint(value, "95")
}

fn number_color(value: impl Display) -> String {
    paint(value, "93")
}

fn function_color(value: impl Display) -> String {
    paint(value, "95")
}

fn event_color(value: impl Display) -> String {
    paint(value, "32")
}

fn separator(width: usize) -> String {
    dim("-".repeat(width))
}

#[derive(Debug, Parser)]
#[command(
    name = "soldb",
    version = VERSION,
    about = "SolDB - Ethereum transaction analysis tool",
    after_help = DEBUGGER_POINTER,
    disable_version_flag = true
)]
struct Cli {
    #[arg(
        short = 'v',
        long = "version",
        action = clap::ArgAction::Version,
        help = "Print version"
    )]
    _version: Option<bool>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
#[allow(clippy::large_enum_variant)]
enum Command {
    #[command(about = "Run the cross-environment (Stylus) debug bridge server")]
    Bridge(BridgeArgs),
    #[command(about = "List the debugger commands that `-i`, `-x`, and `--tui` sessions accept")]
    Commands(CommandsArgs),
    #[command(about = "Compile contracts with source-level debug artifacts")]
    Compile(CompileArgs),
    #[command(about = "Compare two source-level debugging experiences")]
    DebugDiff(DebugDiffArgs),
    #[command(about = "Inspect compiler debug metadata")]
    Info(InfoArgs),
    #[command(name = "list-contracts", about = "List all contracts in the project")]
    ListContracts(ListContractsArgs),
    #[command(
        name = "list-events",
        about = "Decode and display events from transaction logs"
    )]
    ListEvents(ListEventsArgs),
    #[command(
        about = "Trace and debug an Ethereum transaction",
        after_help = debugger_help()
    )]
    Trace(TraceArgs),
    #[command(
        about = "Replay a transaction or call from a file written by --save-replay, with no node",
        after_help = debugger_help()
    )]
    Replay(ReplayArgs),
    #[command(
        about = "Run bytecode on a local chain that exists only for this run, with no node",
        after_help = debugger_help()
    )]
    Run(RunArgs),
    #[command(about = "Profile gas by contract, function, and source line")]
    Profile(ProfileArgs),
    #[command(
        about = "Simulate and debug an Ethereum transaction",
        after_help = debugger_help()
    )]
    Simulate(SimulateArgs),
}

/// What the top-level `--help` says about the debugger: its commands belong to a session,
/// so the subcommand list alone gives no hint that they exist or where they are listed.
const DEBUGGER_POINTER: &str = "\
`trace`, `replay`, `simulate`, and `run` open a debugger with `-i`, or run debugger \
commands with `-x`.
`soldb commands` lists the debugger commands; `soldb commands <command>` describes one.";

/// What `--help` prints after the options of a command that opens a debugger: every
/// debugger command, from the table the debugger's own `help` is built from. `-x` takes
/// these commands, and a reader of `--help` has no session yet in which to type `help`.
fn debugger_help() -> String {
    let mut lines =
        vec!["Debugger commands, for `-i`, `-x '<command>'`, and `--init` files:".to_owned()];
    lines.extend(debugger_help_lines(None));
    lines.push(
        "Example: -x 'break Counter.sol:12' -x continue -x vars --batch; \
         `soldb commands <command>` describes one command."
            .to_owned(),
    );
    lines.join("\n")
}

/// The debugger's answer to `help`, or to `help <topic>`, as lines.
fn debugger_help_lines(topic: Option<&str>) -> Vec<String> {
    match Session::help(topic) {
        Output::Help { lines } => lines,
        _ => Vec::new(),
    }
}

#[derive(Debug, Args)]
struct CommandsArgs {
    /// A debugger command or alias to describe in full, such as `break`; every command
    /// when omitted.
    #[arg(value_name = "COMMAND")]
    command: Option<String>,
    /// Print the commands as a JSON array: name, aliases, usage, summary, details, group.
    #[arg(long)]
    json: bool,
}

/// `soldb commands`: the debugger's command list without a session, for a reader who is
/// about to script one with `-x` and has no trace loaded to ask `help` in.
fn commands_command(args: &CommandsArgs) -> SoldbResult<()> {
    let topic = args.command.as_deref().map(str::trim);
    let specs: Vec<&CommandSpec> = match topic {
        Some(word) => vec![command_spec(word).ok_or_else(|| {
            soldb_core::SoldbError::Message(format!(
                "no debugger command `{word}`; `soldb commands` lists them"
            ))
        })?],
        None => COMMANDS.iter().collect(),
    };
    if args.json {
        let commands: Vec<_> = specs
            .iter()
            .map(|spec| {
                json!({
                    "name": spec.name,
                    "aliases": spec.aliases,
                    "usage": spec.usage,
                    "summary": spec.summary,
                    "details": spec.details,
                    "group": spec.group.title(),
                })
            })
            .collect();
        println!("{}", serde_json::Value::Array(commands));
    } else {
        for line in debugger_help_lines(topic) {
            println!("{line}");
        }
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum TraceBackendArg {
    Auto,
    DebugRpc,
    Replay,
}

impl From<TraceBackendArg> for TraceBackend {
    fn from(value: TraceBackendArg) -> Self {
        match value {
            TraceBackendArg::Auto => Self::Auto,
            TraceBackendArg::DebugRpc => Self::DebugRpc,
            TraceBackendArg::Replay => Self::Replay,
        }
    }
}

#[derive(Debug, Args)]
struct BridgeArgs {
    #[arg(long, default_value = "127.0.0.1")]
    host: String,
    #[arg(long, default_value_t = 8765)]
    port: u16,
    #[arg(long = "config")]
    config_file: Option<String>,
    #[arg(long)]
    quiet: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct CompileArgs {
    contract_file: Option<String>,
    /// Source language. If omitted, inferred from the input file extension.
    #[arg(long)]
    language: Option<String>,
    /// Path to the selected language's compiler executable.
    #[arg(long, conflicts_with = "solc_path")]
    compiler: Option<String>,
    /// Path to the Solidity compiler (defaults to solc).
    #[arg(long = "solc", alias = "solc-path", short = 's')]
    solc_path: Option<String>,
    #[arg(long = "output-dir", short = 'o', default_value = "./out")]
    output_dir: String,
    #[arg(long)]
    dual_compile: bool,
    /// Compile for debugging without ETHDebug, with any solc: `combined.json` with the
    /// legacy pipeline's source maps and storage layout. Lines, functions, frames, and
    /// state variables come from those; locals are read off the stack.
    #[arg(long, conflicts_with = "verify_version")]
    legacy: bool,
    /// The directory relative imports resolve against. Found from the project the
    /// contract is in when not given.
    #[arg(long)]
    base_path: Option<String>,
    /// Where non-relative imports are looked up, such as a `lib` directory. Repeatable.
    #[arg(long = "include-path")]
    include_paths: Vec<String>,
    /// An import remapping, as `prefix=target`. Repeatable, and added to the ones the
    /// project declares.
    #[arg(long = "remapping")]
    remappings: Vec<String>,
    /// Ignore the project's own layout and remappings.
    #[arg(long)]
    no_project: bool,
    #[arg(long, default_value = "./build/contracts")]
    production_dir: String,
    #[arg(long)]
    verify_version: bool,
    #[arg(long)]
    save_config: bool,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct InfoArgs {
    #[command(subcommand)]
    command: InfoCommand,
}

#[derive(Debug, Subcommand)]
enum InfoCommand {
    #[command(about = "Print ETHDebug resources metadata")]
    Resources(InfoResourcesArgs),
}

#[derive(Debug, Args)]
struct InfoResourcesArgs {
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(long)]
    json: bool,
}

#[derive(Debug, Args)]
struct ListContractsArgs {
    tx_hash: String,
    #[arg(
        long = "rpc-url",
        alias = "rpc",
        short = 'r',
        default_value = "http://localhost:8545"
    )]
    rpc_url: String,
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(long)]
    multi_contract: bool,
}

#[derive(Debug, Args)]
struct ListEventsArgs {
    tx_hash: String,
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(
        long = "rpc-url",
        alias = "rpc",
        short = 'r',
        default_value = "http://localhost:8545"
    )]
    rpc_url: String,
    #[arg(long)]
    multi_contract: bool,
    #[arg(long)]
    json_events: bool,
}

/// Where a debugging session reads the commands it starts with.
#[derive(Debug, Clone, Default, Args)]
struct InitArgs {
    /// Debugger commands to run when the session starts, one per line, such as
    /// `type format add -f decimals:6 --var balances`; without it, `.soldbinit` in the
    /// current directory is read when there is one.
    #[arg(long, value_name = "FILE", conflicts_with = "no_init")]
    init: Option<PathBuf>,
    /// Do not read `.soldbinit`.
    #[arg(long)]
    no_init: bool,
}

#[derive(Debug, Args)]
struct TraceArgs {
    tx_hash: String,
    /// Record everything the replay backend reads into FILE, so `soldb replay FILE`
    /// reproduces this trace with no node. Implies `--backend replay`.
    #[arg(long, value_name = "FILE")]
    save_replay: Option<PathBuf>,
    #[arg(long, value_enum, default_value_t = TraceBackendArg::Auto)]
    backend: TraceBackendArg,
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(long)]
    multi_contract: bool,
    #[arg(long, short = 'r', default_value = "http://localhost:8545")]
    rpc: String,
    #[arg(long, short = 'm', default_value_t = 50)]
    max_steps: i64,
    #[arg(long, short = 'i')]
    interactive: bool,
    #[arg(long)]
    raw: bool,
    /// Answer every debugger command as JSON, one object per line; needs `-i`, `-x`, or
    /// `--tui`.
    #[arg(long)]
    json: bool,
    /// Save the complete trace as JSON for offline `debug-diff` and `profile`.
    #[arg(long, value_name = "FILE")]
    save_trace: Option<PathBuf>,
    /// A debugger command to run before any is read from stdin, such as
    /// `-x 'break Counter.sol:12' -x continue -x vars`; repeatable, and implies `-i`.
    #[arg(short = 'x', long = "command", value_name = "COMMAND")]
    commands: Vec<String>,
    /// Leave the debugger after the `-x` commands instead of reading more from stdin.
    #[arg(long, requires = "commands")]
    batch: bool,
    /// Start the debugger in the full-screen view (the `tui` command opens it later).
    #[arg(long)]
    tui: bool,
    #[command(flatten)]
    init: InitArgs,
    #[arg(long)]
    cross_env_bridge: Option<String>,
    #[arg(long)]
    stylus_contracts: Option<String>,
}

/// What presenting a traced transaction needs, whichever command produced the trace.
///
/// `trace` and `replay` share every output path; they differ in where the trace comes
/// from, so the presentation helpers take this view rather than either command's
/// arguments.
#[derive(Debug, Clone)]
struct TraceView {
    tx_hash: String,
    /// The node the transaction was traced through, or `None` for a trace read from a
    /// replay file, which has no chain to ask.
    rpc_url: Option<String>,
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the artifacts are, when they are not next to them.
    source_path: Vec<String>,
    contracts: Option<String>,
    max_steps: i64,
    interactive: bool,
    json: bool,
    raw: bool,
    session: SessionOptions,
    /// Where to save the trace as JSON, for offline `debug-diff` and `profile`.
    save_trace: Option<PathBuf>,
}

impl TraceView {
    fn for_trace(args: &TraceArgs) -> Self {
        Self {
            tx_hash: args.tx_hash.clone(),
            rpc_url: Some(args.rpc.clone()),
            ethdebug_dir: args.ethdebug_dir.clone(),
            source_path: args.source_path.clone(),
            contracts: args.contracts.clone(),
            max_steps: args.max_steps,
            interactive: args.interactive,
            json: args.json,
            raw: args.raw,
            session: SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
                .with_init(&args.init),
            save_trace: args.save_trace.clone(),
        }
    }

    fn for_replay(args: &ReplayArgs, tx_hash: &str) -> Self {
        Self {
            tx_hash: tx_hash.to_owned(),
            rpc_url: None,
            ethdebug_dir: args.ethdebug_dir.clone(),
            source_path: args.source_path.clone(),
            contracts: args.contracts.clone(),
            max_steps: args.max_steps,
            interactive: args.interactive,
            json: args.json,
            raw: args.raw,
            session: SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
                .with_init(&args.init),
            save_trace: args.save_trace.clone(),
        }
    }

    /// The chain the traced transaction started from, for reading slots it never touched.
    fn chain_storage(&self) -> Option<ChainReader> {
        NodeStorage::before_transaction(self.rpc_url.as_deref()?, &self.tx_hash)
    }
}

impl SimulationView {
    /// The chain the call ran on top of, for reading slots it never touched.
    fn chain_storage(&self) -> Option<ChainReader> {
        NodeStorage::at_block(self.rpc_url.as_deref()?, self.chain_block?)
    }
}

/// What presenting a simulated call needs, whichever command produced it.
///
/// `simulate` and `run` share every output path: source mapping, the interactive
/// debugger, the JSON document, the raw view. They differ in how the trace is obtained,
/// so the presentation helpers take this view rather than either command's arguments.
#[derive(Debug, Clone)]
struct SimulationView {
    /// The node the call ran against, or `None` for a chain that exists only for the run.
    rpc_url: Option<String>,
    /// The replay file the call came from, when it did not run against a node or a
    /// local chain.
    replayed_from: Option<PathBuf>,
    contract_address: String,
    function_signature: Option<String>,
    function_args: Vec<String>,
    raw_data: Option<String>,
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the artifacts are, when they are not next to them.
    source_path: Vec<String>,
    contracts: Option<String>,
    interactive: bool,
    json: bool,
    raw: bool,
    max_steps: i64,
    session: SessionOptions,
    /// Where to save the trace as JSON, for offline `debug-diff` and `profile`.
    save_trace: Option<PathBuf>,
    /// The block the call ran on top of, when it ran on a node and the block is fixed:
    /// its end state is exactly what the call started from. `None` when the call ran at a
    /// position inside a block, where neither that block nor its parent is that state.
    chain_block: Option<Option<u64>>,
    /// The deployed code of a local run's contract, which holds its immutables: there is
    /// no chain to read it from.
    known_code: Option<KnownCode>,
}

impl SimulationView {
    fn for_simulate(args: &SimulateArgs, contract_address: &str) -> Self {
        Self {
            rpc_url: Some(args.rpc_url.clone()),
            replayed_from: None,
            // A call placed inside a block runs after the transactions before it, so
            // neither that block's end state nor its parent's is what it started from.
            chain_block: args
                .tx_index
                .is_none_or(|index| index == 0)
                .then_some(args.block),
            known_code: None,
            contract_address: contract_address.to_owned(),
            function_signature: args.function_signature.clone(),
            function_args: args.function_args.clone(),
            raw_data: args.raw_data.clone(),
            ethdebug_dir: args.ethdebug_dir.clone(),
            source_path: args.source_path.clone(),
            contracts: args.contracts.clone(),
            interactive: args.interactive,
            json: args.json,
            raw: args.raw,
            max_steps: args.max_steps,
            session: SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
                .with_init(&args.init),
            save_trace: args.save_trace.clone(),
        }
    }

    fn for_run(args: &RunArgs, contract_address: &str) -> Self {
        Self {
            rpc_url: None,
            replayed_from: None,
            chain_block: None,
            known_code: None,
            contract_address: contract_address.to_owned(),
            function_signature: args.function_signature.clone(),
            function_args: args.function_args.clone(),
            // A run with neither a signature nor data calls the contract with empty
            // calldata, which is what plain bytecode without a dispatcher expects.
            raw_data: args
                .raw_data
                .clone()
                .or_else(|| args.function_signature.is_none().then(|| "0x".to_owned())),
            ethdebug_dir: args.ethdebug_dir.clone(),
            source_path: args.source_path.clone(),
            contracts: args.contracts.clone(),
            interactive: args.interactive,
            json: args.json,
            raw: args.raw,
            max_steps: args.max_steps,
            session: SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
                .with_init(&args.init),
            save_trace: args.save_trace.clone(),
        }
    }

    /// A call replayed from a recording: the request carries the calldata, and the
    /// presentation flags come from `replay`.
    fn for_replay(
        args: &ReplayArgs,
        request: &soldb_rpc::SimulateCallRequest,
        file: &Path,
    ) -> Self {
        Self {
            rpc_url: None,
            replayed_from: Some(file.to_path_buf()),
            chain_block: None,
            known_code: None,
            contract_address: request.to_addr.clone(),
            function_signature: None,
            function_args: Vec::new(),
            raw_data: Some(request.calldata.clone()),
            ethdebug_dir: args.ethdebug_dir.clone(),
            source_path: args.source_path.clone(),
            contracts: args.contracts.clone(),
            interactive: args.interactive,
            json: args.json,
            raw: args.raw,
            max_steps: args.max_steps,
            session: SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
                .with_init(&args.init),
            save_trace: args.save_trace.clone(),
        }
    }
}

/// Arguments of `soldb replay`: a file written by `--save-replay`, and how to show it.
#[derive(Debug, Args)]
struct ReplayArgs {
    /// A replay file written by `trace --save-replay` or `simulate --save-replay`.
    file: PathBuf,
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(long)]
    multi_contract: bool,
    #[arg(long, short = 'm', default_value_t = 50)]
    max_steps: i64,
    #[arg(long, short = 'i')]
    interactive: bool,
    #[arg(long)]
    raw: bool,
    /// Answer every debugger command as JSON, one object per line; needs `-i`, `-x`, or
    /// `--tui`.
    #[arg(long)]
    json: bool,
    /// Save the complete trace as JSON for offline `debug-diff` and `profile`.
    #[arg(long, value_name = "FILE")]
    save_trace: Option<PathBuf>,
    /// A debugger command to run before any is read from stdin, such as
    /// `-x 'break Counter.sol:12' -x continue -x vars`; repeatable, and implies `-i`.
    #[arg(short = 'x', long = "command", value_name = "COMMAND")]
    commands: Vec<String>,
    /// Leave the debugger after the `-x` commands instead of reading more from stdin.
    #[arg(long, requires = "commands")]
    batch: bool,
    /// Start the debugger in the full-screen view (the `tui` command opens it later).
    #[arg(long)]
    tui: bool,
    #[command(flatten)]
    init: InitArgs,
}

#[derive(Debug, Args)]
struct RunArgs {
    /// Bytecode to run: a file such as `out/Counter.bin`, or a hex string. Creation code
    /// unless `--runtime`; it is deployed locally first, so the constructor's state is
    /// what the call sees.
    bytecode: String,
    /// Save the complete TransactionTrace for offline debug-diff and profiling.
    #[arg(long, value_name = "FILE")]
    save_trace: Option<PathBuf>,
    function_signature: Option<String>,
    function_args: Vec<String>,
    /// The caller. Defaults to the first Anvil account, so a deployment lands at the
    /// address Anvil would give it.
    #[arg(
        long = "from",
        default_value = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
    )]
    from_addr: String,
    /// The bytecode is runtime code: install it at `--address` instead of deploying.
    #[arg(long)]
    runtime: bool,
    /// Trace the constructor and stop.
    #[arg(long)]
    deploy: bool,
    /// Where `--runtime` code lives; defaults to the first Anvil deployment address. A
    /// deployment lands at the CREATE address of `--from` at nonce zero instead.
    #[arg(long, requires = "runtime")]
    address: Option<String>,
    /// Value sent with the call, or with the deployment under `--deploy`.
    #[arg(long, default_value = "0")]
    value: String,
    /// Value sent to the constructor when creation code is deployed before the call.
    #[arg(long, default_value = "0")]
    constructor_value: String,
    #[arg(long)]
    raw_data: Option<String>,
    /// Constructor arguments, encoded against the ABI found through `--ethdebug-dir`.
    #[arg(long)]
    constructor_args: Vec<String>,
    /// A storage slot to set on the contract before the run, as `slot=value`.
    #[arg(long = "storage")]
    storage: Vec<String>,
    /// The caller's balance.
    #[arg(long, default_value = "10000ether")]
    balance: String,
    #[arg(long, default_value_t = 31_337)]
    chain_id: u64,
    #[arg(long, default_value_t = 1)]
    block_number: u64,
    #[arg(long, default_value_t = 0)]
    timestamp: u64,
    #[arg(long, default_value_t = 30_000_000)]
    gas_limit: u64,
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(long)]
    multi_contract: bool,
    #[arg(long, short = 'i')]
    interactive: bool,
    /// Answer every debugger command as JSON, one object per line; needs `-i`, `-x`, or
    /// `--tui`.
    #[arg(long)]
    json: bool,
    #[arg(long)]
    raw: bool,
    /// A debugger command to run before any is read from stdin, such as
    /// `-x 'break Counter.sol:12' -x continue -x vars`; repeatable, and implies `-i`.
    #[arg(short = 'x', long = "command", value_name = "COMMAND")]
    commands: Vec<String>,
    /// Leave the debugger after the `-x` commands instead of reading more from stdin.
    #[arg(long, requires = "commands")]
    batch: bool,
    /// Start the debugger in the full-screen view (the `tui` command opens it later).
    #[arg(long)]
    tui: bool,
    #[command(flatten)]
    init: InitArgs,
    #[arg(long, short = 'm', default_value_t = 50)]
    max_steps: i64,
}

#[derive(Debug, Args)]
struct SimulateArgs {
    #[arg(long = "from", required = true)]
    from_addr: String,
    #[arg(long, short = 'i')]
    interactive: bool,
    contract_address: String,
    function_signature: Option<String>,
    function_args: Vec<String>,
    #[arg(long)]
    block: Option<u64>,
    #[arg(long)]
    tx_index: Option<u64>,
    /// Where the call runs: `debug_traceCall` on the node, or a local `replay` over the
    /// node's state, which works on a node that cannot trace.
    #[arg(long, value_enum, default_value_t = TraceBackendArg::DebugRpc)]
    backend: TraceBackendArg,
    /// Record everything the replay backend reads into FILE, so `soldb replay FILE`
    /// reproduces this simulation with no node. Implies `--backend replay`.
    #[arg(long, value_name = "FILE")]
    save_replay: Option<PathBuf>,
    #[arg(long, default_value = "0")]
    value: String,
    #[arg(long = "ethdebug-dir", short = 'e')]
    ethdebug_dir: Vec<String>,
    /// Where the sources named by the debug artifacts are, when they are not next to
    /// them: the directory the contract was compiled in. Repeatable.
    #[arg(long = "source-path")]
    source_path: Vec<String>,
    #[arg(long, short = 'c')]
    contracts: Option<String>,
    #[arg(long)]
    multi_contract: bool,
    #[arg(
        long = "rpc-url",
        alias = "rpc",
        short = 'r',
        default_value = "http://localhost:8545"
    )]
    rpc_url: String,

    /// Answer every debugger command as JSON, one object per line; needs `-i`, `-x`, or
    /// `--tui`.
    #[arg(long)]
    json: bool,
    #[arg(long)]
    raw: bool,
    /// Save the complete trace as JSON for offline `debug-diff` and `profile`.
    #[arg(long, value_name = "FILE")]
    save_trace: Option<PathBuf>,
    /// A debugger command to run before any is read from stdin, such as
    /// `-x 'break Counter.sol:12' -x continue -x vars`; repeatable, and implies `-i`.
    #[arg(short = 'x', long = "command", value_name = "COMMAND")]
    commands: Vec<String>,
    /// Leave the debugger after the `-x` commands instead of reading more from stdin.
    #[arg(long, requires = "commands")]
    batch: bool,
    /// Start the debugger in the full-screen view (the `tui` command opens it later).
    #[arg(long)]
    tui: bool,
    #[command(flatten)]
    init: InitArgs,
    #[arg(long, short = 'm', default_value_t = 50)]
    max_steps: i64,
    #[arg(long)]
    raw_data: Option<String>,
    #[arg(long)]
    constructor_args: Vec<String>,
    #[arg(long = "solc-path", short = 's', default_value = "solc")]
    solc_path: String,
    #[arg(long)]
    dual_compile: bool,
    #[arg(long)]
    keep_build: bool,
    #[arg(long, short = 'o', default_value = "./out")]
    output_dir: String,
    #[arg(long, default_value = "./build/contracts")]
    production_dir: String,
    #[arg(long)]
    save_config: bool,
    #[arg(long)]
    verify_version: bool,
    #[arg(long)]
    no_cache: bool,
    #[arg(long, default_value = ".soldb_cache")]
    cache_dir: String,
    #[arg(long)]
    fork_url: Option<String>,
    #[arg(long)]
    fork_block: Option<u64>,
    #[arg(long, default_value_t = 8545)]
    fork_port: u16,
    #[arg(long)]
    keep_fork: bool,
    #[arg(long)]
    reuse_fork: bool,
    #[arg(long)]
    no_snapshot: bool,
    #[arg(long)]
    cross_env_bridge: Option<String>,
    #[arg(long)]
    stylus_contracts: Option<String>,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Trace(args) => trace_command(&args),
        Command::Replay(args) => replay_command(&args),
        Command::DebugDiff(args) => debug_diff::command(&args),
        Command::Profile(args) => profile::command(&args),
        Command::Simulate(args) => simulate_command(&args),
        Command::Run(args) => run_command(&args),
        Command::ListEvents(args) => list_events_command(&args),
        Command::ListContracts(args) => list_contracts_command(&args),
        Command::Bridge(args) => bridge_command(&args),
        Command::Compile(args) => compile_command(&args),
        Command::Commands(args) => commands_command(&args),
        Command::Info(args) => info_command(&args),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        // `AlreadyReported` means the command has already rendered the failure, so printing
        // here would duplicate it.
        Err(soldb_core::SoldbError::AlreadyReported) => ExitCode::from(2),
        Err(error) => {
            report_error(&error.to_string());
            ExitCode::from(2)
        }
    }
}

fn info_command(args: &InfoArgs) -> SoldbResult<()> {
    match &args.command {
        InfoCommand::Resources(resources) => info_resources_command(resources),
    }
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InfoResourcesJson {
    contracts: Vec<InfoResourcesContractJson>,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
struct InfoResourcesContractJson {
    address: Option<String>,
    name: String,
    debug_dir: String,
    resources: serde_json::Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    compilation: Option<serde_json::Value>,
}

fn info_resources_command(args: &InfoResourcesArgs) -> SoldbResult<()> {
    let specs = resolve_contract_specs(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    )?;
    if specs.is_empty() {
        return Err(soldb_core::SoldbError::Message(
            "No ETHDebug contract specs provided".to_owned(),
        ));
    }

    let contracts = specs
        .iter()
        .map(|spec| {
            let metadata = ethdebug_metadata_for_spec(spec)?;
            Ok(InfoResourcesContractJson {
                address: spec.address.clone(),
                name: spec.name.clone(),
                debug_dir: spec.debug_dir.display().to_string(),
                resources: metadata.resources,
                compilation: metadata.compilation,
            })
        })
        .collect::<SoldbResult<Vec<_>>>()?;

    if args.json {
        print_json(&InfoResourcesJson { contracts })?;
    } else {
        print_info_resources(&contracts);
    }
    Ok(())
}

fn print_info_resources(contracts: &[InfoResourcesContractJson]) {
    for contract in contracts {
        println!("Contract: {}", contract.name);
        if let Some(address) = &contract.address {
            println!("Address: {address}");
        }
        println!("Debug directory: {}", contract.debug_dir);
        if let Some(compiler) = contract
            .compilation
            .as_ref()
            .and_then(|compilation| compilation.get("compiler"))
        {
            let name = compiler
                .get("name")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("<unknown>");
            let version = compiler
                .get("version")
                .and_then(serde_json::Value::as_str)
                .unwrap_or("<unknown>");
            println!("Compiler: {name} {version}");
        }
        let source_count = contract
            .compilation
            .as_ref()
            .and_then(|compilation| compilation.get("sources"))
            .and_then(serde_json::Value::as_array)
            .map(Vec::len);
        match source_count {
            Some(count) => println!("Sources: {count}"),
            None => println!("Sources: unavailable (no compilation record)"),
        }
        println!();
    }
}

/// How the compile command resolves imports: what the user passed, over what the
/// contract's own project declares.
fn compile_project_layout(args: &CompileArgs) -> soldb_compiler::ProjectLayout {
    let mut project = match (&args.contract_file, args.no_project) {
        (Some(file), false) => soldb_compiler::ProjectLayout::detect(Path::new(file)),
        _ => soldb_compiler::ProjectLayout::default(),
    };
    if let Some(base_path) = &args.base_path {
        project.base_path = Some(PathBuf::from(base_path));
    }
    project
        .include_paths
        .extend(args.include_paths.iter().map(PathBuf::from));
    project.remappings.extend(args.remappings.iter().cloned());
    project
}

fn compile_command(args: &CompileArgs) -> SoldbResult<()> {
    let plugin = select_language(
        BUILTIN_LANGUAGES,
        args.language
            .as_deref()
            .or_else(|| args.contract_file.is_none().then_some(SOLIDITY)),
        Path::new(args.contract_file.as_deref().unwrap_or_default()),
    )?;
    let solidity = plugin.name() == SOLIDITY;
    if !solidity
        && (args.solc_path.is_some()
            || args.legacy
            || args.dual_compile
            || args.verify_version
            || args.save_config
            || args.base_path.is_some()
            || !args.include_paths.is_empty()
            || !args.remappings.is_empty()
            || args.no_project)
    {
        return Err(soldb_core::SoldbError::WithHelp {
            message: format!(
                "Solidity-specific compile options cannot be used with `{}`",
                plugin.name()
            ),
            help: "use `--compiler` to select the compiler executable".to_owned(),
        });
    }
    let mut config = soldb_compiler::CompilerConfig::with_paths(
        args.compiler
            .as_deref()
            .or(args.solc_path.as_deref())
            .unwrap_or("solc"),
        &args.output_dir,
        &args.production_dir,
    );
    if solidity {
        config.project = compile_project_layout(args);
    }

    if args.verify_version {
        let info = config.verify_solc_version();
        if args.json {
            print_json(&info)?;
        } else if info.supported {
            println!(
                "Solidity {} supports ETHDebug",
                info.version.as_deref().unwrap_or("<unknown>")
            );
        } else {
            println!(
                "{}",
                info.error
                    .as_deref()
                    .unwrap_or("Solidity compiler does not support ETHDebug")
            );
        }
        if !info.supported {
            return Err(soldb_core::SoldbError::Message(
                info.error
                    .unwrap_or_else(|| "Unsupported solc version".to_owned()),
            ));
        }
        return Ok(());
    }

    if args.save_config {
        config.save_to_soldb_config("soldb.config.yaml")?;
        if !args.json {
            println!("Configuration saved to soldb.config.yaml");
        }
    }

    let contract_file = args
        .contract_file
        .as_deref()
        .ok_or_else(|| soldb_core::SoldbError::Message("Contract file is required".to_owned()))?;
    if !Path::new(contract_file).exists() {
        return Err(soldb_core::SoldbError::Message(format!(
            "Contract file '{contract_file}' not found"
        )));
    }

    if !args.json && !config.project.is_empty() {
        // Say what the imports resolve against: a wrong root is the difference between a
        // contract that compiles and one that does not, and it should not be a mystery.
        if let Some(base_path) = &config.project.base_path {
            println!("{} {}", info("Project root:"), base_path.display());
        }
        if !config.project.remappings.is_empty() {
            println!(
                "{} {}",
                info("Remappings:"),
                config.project.remappings.join(", ")
            );
        }
    }

    if args.dual_compile {
        let result = if args.legacy {
            soldb_compiler::DualCompileResult {
                production: config
                    .compile_for_production(contract_file, None)
                    .map_err(|error| error.to_string()),
                debug: config
                    .compile_with_source_maps(contract_file, None)
                    .map_err(|error| error.to_string()),
            }
        } else {
            soldb_compiler::dual_compile(contract_file, &config)
        };
        if args.json {
            print_json(&result)?;
        } else {
            match &result.production {
                Ok(production) => {
                    println!(
                        "Production build created in {}",
                        production.output_dir.display()
                    )
                }
                Err(error) => println!("Production build failed: {error}"),
            }
            match &result.debug {
                Ok(debug) => print_compile_result(debug, true),
                Err(error) => {
                    let build = if args.legacy {
                        "Source map"
                    } else {
                        "ETHDebug"
                    };
                    println!("{build} build failed: {error}");
                    return Err(soldb_core::SoldbError::Message(error.clone()));
                }
            }
        }
        return Ok(());
    }

    let result = if args.legacy {
        config.compile_with_source_maps(contract_file, None)?
    } else {
        plugin.compile(CompileRequest {
            source: Path::new(contract_file),
            compiler: args.compiler.as_deref().or(args.solc_path.as_deref()),
            output_dir: &config.debug_output_dir,
            project: &config.project,
        })?
    };
    if args.json {
        print_json(&result)?;
    } else {
        if !solidity && !result.stderr.trim().is_empty() {
            eprint!("{}", result.stderr);
        }
        print_compile_result(&result, solidity);
    }
    Ok(())
}

fn print_compile_result(result: &soldb_compiler::CompilationResult, native_ethdebug: bool) {
    if !native_ethdebug || result.files.combined_json.is_some() {
        println!("Source map compilation successful");
    } else {
        println!("ETHDebug compilation successful");
    }
    println!("Output directory: {}", result.output_dir.display());
    if let Some(path) = &result.files.ethdebug {
        println!("  - {}", path.display());
    }
    if let Some(path) = &result.files.combined_json {
        println!("  - {}", path.display());
    }
    for (contract_name, files) in &result.files.contracts {
        println!("Contract: {contract_name}");
        if let Some(path) = &files.bytecode {
            println!("  - {}", path.display());
        }
        if let Some(path) = &files.abi {
            println!("  - {}", path.display());
        }
        if let Some(path) = &files.ethdebug {
            println!("  - {}", path.display());
        }
        if let Some(path) = &files.ethdebug_runtime {
            println!("  - {}", path.display());
        }
    }
    if !result.stderr.trim().is_empty() {
        println!("Compiler warnings:");
        println!("{}", result.stderr.trim());
    }
}

fn bridge_command(args: &BridgeArgs) -> SoldbResult<()> {
    let verbose = !args.quiet;
    if verbose {
        println!("Cross-Environment Debug Bridge");
        println!("URL: http://{}:{}", args.host, args.port);
        println!(
            "Starting SolDB Cross-Environment Bridge on {}:{}...",
            args.host, args.port
        );
    }

    soldb_bridge::run_bridge_server(&args.host, args.port, verbose, args.config_file.as_deref())
        .map_err(|error| {
            soldb_core::SoldbError::Message(format!("Error starting bridge server: {error}"))
        })
}

fn trace_command(args: &TraceArgs) -> SoldbResult<()> {
    SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
        .check_json(args.interactive)?;
    let traced = match &args.save_replay {
        Some(file) => {
            if matches!(args.backend, TraceBackendArg::DebugRpc) {
                return Err(soldb_core::SoldbError::Message(
                    "`--save-replay` records the replay backend; drop `--backend debug-rpc`"
                        .to_owned(),
                ));
            }
            soldb_rpc::record_replay(&args.rpc, &args.tx_hash).and_then(|(trace, bundle)| {
                write_replay_bundle(file, &bundle)?;
                if !args.json {
                    println!(
                        "{} {} to {}",
                        info("Saved"),
                        bundle.describe(),
                        file.display()
                    );
                }
                Ok(trace)
            })
        }
        None => soldb_rpc::trace_transaction_with_resolved_backend(
            &args.rpc,
            &args.tx_hash,
            args.backend.into(),
        )
        .map(|resolved| resolved.trace),
    };
    let trace = traced?;
    present_trace(&TraceView::for_trace(args), trace)
}

/// Shows a traced transaction the way the user asked: in a debugging session, as raw
/// steps, or as the summary. Shared by `trace` and `replay`.
fn present_trace(view: &TraceView, trace: TransactionTrace) -> SoldbResult<()> {
    save_trace(view.save_trace.as_deref(), &trace)?;
    if view.session.wanted(view.interactive) {
        let source_indexes = interactive_trace_source_indexes(view, &trace);
        run_debugger_session(
            trace,
            source_indexes,
            view.chain_storage(),
            None,
            &view.session,
        )?;
    } else if view.json {
        return Err(json_needs_session());
    } else if view.raw {
        print_raw_trace(&trace, view);
    } else {
        print_trace_summary(&trace, view);
    }

    Ok(())
}

/// Replays a recording with no node and shows it as `trace` or `simulate` would have.
fn replay_command(args: &ReplayArgs) -> SoldbResult<()> {
    let bundle = read_replay_bundle(&args.file)?;
    if !args.json {
        println!(
            "{} {} from {}; no node involved",
            info("Replaying"),
            bundle.describe(),
            args.file.display()
        );
    }
    let trace = bundle.replay()?;
    match &bundle.target {
        soldb_rpc::ReplayBundleTarget::Transaction { transaction, .. } => {
            present_trace(&TraceView::for_replay(args, &transaction.hash), trace)
        }
        soldb_rpc::ReplayBundleTarget::Call { request, .. } => {
            let view = SimulationView::for_replay(args, request, &args.file);
            present_simulation(&view, trace, None, &request.calldata)
        }
    }
}

fn write_replay_bundle(path: &Path, bundle: &soldb_rpc::ReplayBundle) -> SoldbResult<()> {
    let json = serde_json::to_string_pretty(bundle)
        .map_err(|error| soldb_core::SoldbError::Message(error.to_string()))?;
    fs::write(path, json).map_err(|error| {
        soldb_core::SoldbError::Message(format!(
            "could not write the replay file `{}`: {error}",
            path.display()
        ))
    })
}

fn read_replay_bundle(path: &Path) -> SoldbResult<soldb_rpc::ReplayBundle> {
    let content = fs::read_to_string(path).map_err(|error| {
        soldb_core::SoldbError::Message(format!(
            "could not read the replay file `{}`: {error}",
            path.display()
        ))
    })?;
    serde_json::from_str(&content).map_err(|error| {
        soldb_core::SoldbError::Message(format!(
            "`{}` is not a replay file written by `--save-replay`: {error}",
            path.display()
        ))
    })
}

fn simulate_command(args: &SimulateArgs) -> SoldbResult<()> {
    SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
        .check_json(args.interactive)?;
    let auto_deploy = maybe_auto_deploy(args)?;
    let contract_address = auto_deploy.as_ref().map_or_else(
        || args.contract_address.clone(),
        |deploy| deploy.contract_address.clone(),
    );
    let contract_name = auto_deploy
        .as_ref()
        .map(|deploy| deploy.contract_name.clone());
    let view = SimulationView::for_simulate(args, &contract_address);
    let calldata = simulate_calldata(&view)?;
    if let Err(message) = validate_simulate_value(&args.value) {
        return Err(soldb_core::SoldbError::Message(message));
    }

    let request = soldb_rpc::SimulateCallRequest {
        from_addr: args.from_addr.clone(),
        to_addr: contract_address.clone(),
        calldata: calldata.clone(),
        value: args.value.clone(),
        block: args.block,
        tx_index: args.tx_index,
    };
    let trace = match &args.save_replay {
        // Recording means replaying, whatever backend the flag names: a call has no
        // mined result, so replay is the only backend that can be recorded.
        Some(file) => {
            let (trace, bundle) = soldb_rpc::record_simulation_replay(&args.rpc_url, &request)?;
            write_replay_bundle(file, &bundle)?;
            if !args.json {
                println!(
                    "{} {} to {}",
                    info("Saved"),
                    bundle.describe(),
                    file.display()
                );
            }
            trace
        }
        None => {
            soldb_rpc::simulate_call_with_backend(&args.rpc_url, &request, args.backend.into())?
        }
    };
    present_simulation(&view, trace, contract_name.as_deref(), &calldata)
}

/// Shows a simulated call the way the user asked: in a debugging session, as raw steps,
/// or as the summary. Shared by `simulate` and `run`.
fn present_simulation(
    view: &SimulationView,
    trace: TransactionTrace,
    contract_name: Option<&str>,
    calldata: &str,
) -> SoldbResult<()> {
    save_trace(view.save_trace.as_deref(), &trace)?;
    let contract_address = view.contract_address.as_str();
    let display_function_name = simulate_display_function_name(view, calldata);

    if view.session.wanted(view.interactive) {
        if !view.session.json {
            print_simulation_interactive_prelude(
                view,
                contract_address,
                contract_name,
                calldata,
                &display_function_name,
            );
        }
        let source_indexes = interactive_simulation_source_indexes(view, &trace);
        run_debugger_session(
            trace,
            source_indexes,
            view.chain_storage(),
            view.known_code.clone(),
            &view.session,
        )?;
    } else if view.json {
        return Err(json_needs_session());
    } else if view.raw {
        print_raw_simulation(&trace, view, contract_address);
    } else {
        print_simulation_summary(
            &trace,
            view,
            contract_address,
            contract_name,
            calldata,
            &display_function_name,
        );
    }

    Ok(())
}

/// Runs bytecode on a chain that exists only for this run.
///
/// Creation code is deployed first, from the caller at nonce zero, and the call runs in
/// the same synthetic block right after it, so whatever the constructor stored is what
/// the call sees. `--runtime` installs the bytes as they are instead, and `--deploy`
/// traces the constructor and stops. Everything after execution is `simulate`'s: the same
/// ETHDebug mapping, REPL, and raw view.
fn run_command(args: &RunArgs) -> SoldbResult<()> {
    SessionOptions::new(&args.commands, args.batch, args.json, args.tui)
        .check_json(args.interactive)?;
    let bytecode = load_bytecode(&args.bytecode)?;
    let mut chain = soldb_rpc::LocalChain::new()
        .with_chain_id(args.chain_id)
        .with_block_number(args.block_number)
        .with_timestamp(args.timestamp)
        .with_gas_limit(args.gas_limit)
        .with_account(&args.from_addr, &args.balance, 0, "0x")?;

    let (contract_address, prefix) = if args.runtime {
        let address = args
            .address
            .clone()
            .unwrap_or_else(|| "0x5FbDB2315678afecB367f032d93F642f64180aa3".to_owned());
        chain = chain.with_account(&address, "0", 1, &bytecode)?;
        (normalize_contract_address_key(&address), Vec::new())
    } else {
        let created = soldb_rpc::LocalChain::created_address(&args.from_addr, 0)?;
        let init_code = format!("{bytecode}{}", run_constructor_args(args)?);
        // Under `--deploy` the constructor is the whole run, so `--value` is its value.
        let deployment_value = if args.deploy {
            &args.value
        } else {
            &args.constructor_value
        };
        let deployment = chain.deployment(&args.from_addr, &init_code, deployment_value, 0)?;
        (created, vec![deployment])
    };
    for entry in &args.storage {
        let Some((slot, value)) = entry.split_once('=') else {
            return Err(soldb_core::SoldbError::Message(format!(
                "invalid `--storage` entry `{entry}`; expected `<slot>=<value>`"
            )));
        };
        chain = chain.with_storage(&contract_address, slot.trim(), value.trim())?;
    }

    // The deployed code holds the values of the immutables: the bytes installed as they
    // are, or what the constructor returned.
    let mut deployed_code = if args.runtime {
        code_from_hex(&bytecode)
    } else {
        None
    };
    // Before saying the contract is there: a constructor that reverted leaves no code,
    // and the call would run against an empty account. The constructor runs again as the
    // call's prefix, which for a local run costs less than reporting a deployment that
    // did not happen.
    if !args.runtime && !args.deploy {
        if let Some(deployment) = prefix.first() {
            let deployed = chain.deploy(deployment)?;
            deployed_code = code_from_hex(&deployed.output);
            if !deployed.success {
                let errors = error_registry_reporting(&resolve_contract_specs_reporting(
                    &args.ethdebug_dir,
                    args.contracts.as_deref(),
                    &args.source_path,
                ));
                let reason = deployed
                    .artifacts
                    .revert_data
                    .as_deref()
                    .and_then(|data| errors.decode(data))
                    .or_else(|| deployed.error.clone())
                    .unwrap_or_else(|| "the constructor reverted".to_owned());
                return Err(soldb_core::SoldbError::Message(format!(
                    "the contract was not deployed: {reason}\nnote: pass the constructor's arguments with `--constructor-args`, one per argument"
                )));
            }
        }
    }

    let mut view = SimulationView::for_run(args, &contract_address);
    view.known_code = deployed_code.map(|code| KnownCode::default().with(&contract_address, code));
    let contract_name = simulate_contract_name(&view);
    if !args.json {
        let what = if args.runtime {
            "Installed runtime code at"
        } else if args.deploy {
            "Deploying locally to"
        } else {
            "Deployed locally at"
        };
        println!("{} {}", info(what), address_color(&contract_address));
    }

    if args.deploy {
        let deployment = prefix.first().ok_or_else(|| {
            soldb_core::SoldbError::Message(
                "`--deploy` traces creation code; drop `--runtime` or pass creation bytecode"
                    .to_owned(),
            )
        })?;
        let trace = chain.deploy(deployment)?;
        let calldata = deployment.input_data.clone();
        return present_simulation(&view, trace, contract_name.as_deref(), &calldata);
    }

    let calldata = simulate_calldata(&view)?;
    let request = soldb_rpc::SimulateCallRequest {
        from_addr: args.from_addr.clone(),
        to_addr: contract_address.clone(),
        calldata: calldata.clone(),
        value: args.value.clone(),
        block: None,
        tx_index: None,
    };
    let trace = chain.call(&prefix, &request)?;
    if trace.steps.is_empty() {
        // The code is there — the deployment was checked — so the call reached nothing:
        // an address with no code, or runtime bytes that are not a contract.
        return Err(soldb_core::SoldbError::Message(format!(
            "the call executed no instructions; there is no code at `{contract_address}`\nnote: pass creation code, or `--runtime` with the deployed code"
        )));
    }
    present_simulation(&view, trace, contract_name.as_deref(), &calldata)
}

/// Writes the trace as JSON, the format `debug-diff` and `profile` read offline, whatever
/// the display mode.
fn save_trace(path: Option<&Path>, trace: &TransactionTrace) -> SoldbResult<()> {
    let Some(path) = path else {
        return Ok(());
    };
    let output = serde_json::to_string_pretty(trace)
        .map_err(|error| soldb_core::SoldbError::Message(error.to_string()))?;
    fs::write(path, output).map_err(|error| {
        soldb_core::SoldbError::Message(format!(
            "failed to save trace `{}`: {error}",
            path.display()
        ))
    })
}

/// `--json` outside a debugging session: there is no document to print any more.
fn json_needs_session() -> soldb_core::SoldbError {
    soldb_core::SoldbError::Message(
        "`--json` formats the answers of a debugging session; add `-i`, `-x <command>`, or \
         `--tui`, or `--save-trace <FILE>` to write the trace as JSON"
            .to_owned(),
    )
}

/// Reads bytecode from a file when `source` names one, otherwise treats it as hex.
fn load_bytecode(source: &str) -> SoldbResult<String> {
    let path = Path::new(source);
    let text = if path.is_file() {
        fs::read_to_string(path).map_err(|error| {
            soldb_core::SoldbError::Message(format!("failed to read `{}`: {error}", path.display()))
        })?
    } else {
        source.to_owned()
    };
    let hex = text.trim().trim_start_matches("0x");
    if hex.is_empty() {
        return Err(soldb_core::SoldbError::Message(format!(
            "`{source}` holds no bytecode"
        )));
    }
    if hex.len() % 2 != 0 || !hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Err(soldb_core::SoldbError::Message(format!(
            "`{source}` is not hex bytecode; pass a `.bin` file or a hex string"
        )));
    }
    Ok(hex.to_ascii_lowercase())
}

/// ABI-encodes `--constructor-args` against the constructor found through
/// `--ethdebug-dir`, or reports that no ABI was found to encode them with.
fn run_constructor_args(args: &RunArgs) -> SoldbResult<String> {
    if args.constructor_args.is_empty() {
        return Ok(String::new());
    }
    let abi = resolve_contract_specs_reporting(&args.ethdebug_dir, args.contracts.as_deref(), &args.source_path)
        .iter()
        .find_map(abi_value_for_spec)
        .and_then(|abi| abi.as_array().cloned())
        .ok_or_else(|| {
            soldb_core::SoldbError::Message(
                "`--constructor-args` need the contract ABI; pass `--ethdebug-dir <address>:<name>:<dir>` with a `<name>.abi` in it"
                    .to_owned(),
            )
        })?;
    let encoded = soldb_compiler::encode_constructor_args(&abi, &args.constructor_args)?;
    Ok(encoded.trim_start_matches("0x").to_owned())
}

fn maybe_auto_deploy(args: &SimulateArgs) -> SoldbResult<Option<soldb_compiler::AutoDeployResult>> {
    let path = Path::new(&args.contract_address);
    if path.extension().and_then(|extension| extension.to_str()) != Some("sol") || !path.exists() {
        return Ok(None);
    }

    let mut config = soldb_compiler::AutoDeployConfig::new(path, args.rpc_url.clone());
    config.compiler = soldb_compiler::CompilerConfig::with_paths(
        args.solc_path.clone(),
        &args.output_dir,
        &args.production_dir,
    );
    config.dual_compile = args.dual_compile;
    config.verify_version = args.verify_version;
    config.save_config = args.save_config;
    config.constructor_args = args.constructor_args.clone();

    let result = soldb_compiler::auto_deploy(&config)?;
    println!(
        "Deployed {} at {}",
        result.contract_name, result.contract_address
    );
    println!("Deployment transaction: {}", result.transaction_hash);
    Ok(Some(result))
}

fn print_simulation_interactive_prelude(
    args: &SimulationView,
    contract_address: &str,
    auto_contract_name: Option<&str>,
    calldata: &str,
    function_name: &str,
) {
    let contract_name = auto_contract_name
        .map(str::to_owned)
        .or_else(|| simulate_contract_name(args))
        .unwrap_or_else(|| contract_address.to_owned());
    println!("{} {}", info("Contract:"), function_color(&contract_name));
    println!(
        "{} {}",
        info("Simulating"),
        function_color(format_simulated_call(args, function_name))
    );
    if let Some(source_file) = simulation_source_file(args, &contract_name) {
        println!("{}", dim(source_file));
    }
    println!("{} {}", dim("=> contract"), function_color(&contract_name));
    if !args.function_args.is_empty() {
        println!("{}", info("Parameters:"));
        let params = resolve_contract_specs_reporting(
            &args.ethdebug_dir,
            args.contracts.as_deref(),
            &args.source_path,
        )
        .into_iter()
        .find_map(|spec| call_descriptor_for_calldata(&spec, calldata))
        .map(|descriptor| descriptor.params)
        .unwrap_or_else(|| {
            args.function_args
                .iter()
                .enumerate()
                .map(|(index, value)| DecodedCallParam {
                    name: format!("arg{index}"),
                    ty: None,
                    value: value.clone(),
                    raw: false,
                })
                .collect()
        });
        for param in params {
            println!(
                "{} {}",
                info(format!("{}:", param.name)),
                number_color(param.value)
            );
        }
    }
}

fn interactive_trace_source_indexes(
    args: &TraceView,
    trace: &TransactionTrace,
) -> Vec<TraceSourceIndex> {
    let contract_address = trace.to_addr.as_ref().or(trace.contract_address.as_ref());
    source_indexes_for_specs(
        resolve_contract_specs_reporting(
            &args.ethdebug_dir,
            args.contracts.as_deref(),
            &args.source_path,
        ),
        contract_address.map(String::as_str),
        is_deployment(trace),
    )
}

fn interactive_simulation_source_indexes(
    args: &SimulationView,
    trace: &TransactionTrace,
) -> Vec<TraceSourceIndex> {
    source_indexes_for_specs(
        resolve_contract_specs_reporting(
            &args.ethdebug_dir,
            args.contracts.as_deref(),
            &args.source_path,
        ),
        Some(&args.contract_address),
        is_deployment(trace),
    )
}

fn is_deployment(trace: &TransactionTrace) -> bool {
    trace.to_addr.is_none() && trace.contract_address.is_some()
}

/// Loads every contract's debug info, the one deployed at `contract_address` first so it
/// is the default wherever a single contract is needed. A deployment's root
/// executes creation bytecode, not the runtime code at the resulting address.
fn source_indexes_for_specs(
    specs: Vec<ResolvedContractSpec>,
    contract_address: Option<&str>,
    creation: bool,
) -> Vec<TraceSourceIndex> {
    let constructor = if creation {
        spec_for_address(&specs, contract_address)
    } else {
        None
    };
    let mut indexes = specs
        .iter()
        .filter_map(|spec| {
            if constructor == Some(spec) {
                report_source_index(
                    spec,
                    TraceSourceIndex::load_required(spec, SourceMapEnvironment::Creation),
                )
            } else {
                load_source_index(spec)
            }
        })
        .collect::<Vec<_>>();
    if let Some(contract_address) = contract_address {
        if let Some(position) = indexes.iter().position(|index| {
            index
                .spec
                .address
                .as_deref()
                .is_some_and(|address| address.eq_ignore_ascii_case(contract_address))
        }) {
            let target = indexes.remove(position);
            indexes.insert(0, target);
        }
    }
    indexes
}

/// The chain a debugging session reads storage slots from, for slots the transaction
/// never touched.
///
/// The block is fixed when the session starts, so every answer is the state at one point
/// in history. The caching and the labelling are [`soldb_debugger::CachedChain`]'s; what
/// is here is which block to ask about and the reading itself.
struct NodeStorage;

impl NodeStorage {
    /// The state the traced transaction started from: the end of its parent block.
    ///
    /// A transaction that is not the first in its block ran after its neighbours, so a
    /// slot one of them wrote reads here as it was before the block. That is why the
    /// value is labelled with the block it came from rather than presented as the
    /// transaction's own starting state.
    fn before_transaction(rpc_url: &str, tx_hash: &str) -> Option<ChainReader> {
        let (block, _index) = match soldb_rpc::transaction_block(rpc_url, tx_hash) {
            Ok(found) => found,
            Err(error) => {
                report_once(
                    format!("chain-storage-block:{rpc_url}"),
                    &format!("could not find the block of the traced transaction: {error}"),
                    "state variables this transaction never touched stay unknown",
                    None,
                );
                return None;
            }
        };
        let number = u64::from_str_radix(block.trim_start_matches("0x"), 16).ok()?;
        let parent = number.checked_sub(1)?;
        Some(Self::reader(
            rpc_url,
            format!("0x{parent:x}"),
            format!("the chain at block {parent}, before this transaction's block"),
        ))
    }

    /// The state a call was simulated on: the end of the block it ran on top of.
    fn at_block(rpc_url: &str, block: Option<u64>) -> Option<ChainReader> {
        let number = match block {
            Some(number) => number,
            None => match soldb_rpc::latest_block(rpc_url) {
                Ok(latest) => u64::from_str_radix(latest.trim_start_matches("0x"), 16).ok()?,
                Err(error) => {
                    report_once(
                        format!("chain-storage-latest:{rpc_url}"),
                        &format!("could not resolve the latest block: {error}"),
                        "state variables this call never touched stay unknown",
                        None,
                    );
                    return None;
                }
            },
        };
        Some(Self::reader(
            rpc_url,
            format!("0x{number:x}"),
            format!("the chain at block {number}"),
        ))
    }

    fn reader(rpc_url: &str, block: String, label: String) -> ChainReader {
        // Immutables live in the deployed code, read at the same block as the storage.
        let read_code: CodeRead = {
            let rpc_url = rpc_url.to_owned();
            let block = block.clone();
            Box::new(move |address: &str| {
                soldb_rpc::code_at(&rpc_url, address, &block)
                    .ok()
                    .as_deref()
                    .and_then(code_from_hex)
            })
        };
        let rpc_url = rpc_url.to_owned();
        let read: ChainRead = Box::new(move |address: &str, slot: &[u8; 32]| {
            match soldb_rpc::storage_at(&rpc_url, address, &soldb_ethdebug::word_hex(slot), &block)
            {
                Ok(value) => soldb_ethdebug::parse_word(&value).ok(),
                Err(error) => {
                    report_once(
                        format!("chain-storage-read:{rpc_url}"),
                        &format!("could not read storage from the node: {error}"),
                        "state variables the transaction never touched stay unknown",
                        None,
                    );
                    None
                }
            }
        });
        CachedChain::new(label, read).with_code(read_code)
    }
}

/// What a session reads untouched slots through.
type ChainReader = CachedChain<ChainRead>;

/// The init file a session reads when `--init` names none.
const DEFAULT_INIT_FILE: &str = ".soldbinit";

/// The commands a session starts with, before the `-x` ones.
#[derive(Debug, Clone, Default)]
enum InitFile {
    /// `.soldbinit` in the current directory, when there is one.
    #[default]
    Default,
    /// The file `--init` names, which must exist.
    Named(PathBuf),
    /// `--no-init`.
    Skipped,
}

/// How a debugging session is driven, from the flags of `trace`, `replay`, `simulate`,
/// and `run`.
#[derive(Debug, Clone, Default)]
struct SessionOptions {
    /// Where the commands the session starts with are read from.
    init: InitFile,
    /// Commands to run before any are read from stdin (`-x`).
    commands: Vec<String>,
    /// Leave after the `-x` commands instead of reading stdin.
    batch: bool,
    /// Answer every command as JSON, one object per item, instead of text.
    json: bool,
    /// Start in the full-screen view.
    tui: bool,
}

impl SessionOptions {
    fn new(commands: &[String], batch: bool, json: bool, tui: bool) -> Self {
        Self {
            init: InitFile::Default,
            commands: commands.to_vec(),
            batch,
            json,
            tui,
        }
    }

    fn with_init(mut self, args: &InitArgs) -> Self {
        self.init = match (&args.init, args.no_init) {
            (Some(path), _) => InitFile::Named(path.clone()),
            (None, true) => InitFile::Skipped,
            (None, false) => InitFile::Default,
        };
        self
    }

    /// Whether the flags ask for a debugging session at all: `-i`, or anything that
    /// only makes sense inside one.
    fn wanted(&self, interactive: bool) -> bool {
        interactive || !self.commands.is_empty() || self.tui
    }

    /// `--json` prints a debugging session's answers, so it needs one. Checked before any
    /// tracing so `soldb trace X --json` fails without touching the node.
    fn check_json(&self, interactive: bool) -> SoldbResult<()> {
        if self.json && !self.wanted(interactive) {
            return Err(json_needs_session());
        }
        Ok(())
    }
}

/// What a command's answers asked the frontend to do next.
enum Flow {
    Continue,
    Tui,
    Quit,
}

/// Drives a debugging session over `trace`: the `-x` commands first, then the
/// full-screen view if asked for, then stdin line by line until `quit` or its end.
///
/// The prompt is printed only when stdin is a terminal, so a piped session's output is
/// the answers alone; with `--json` every answer is one JSON object per line.
fn run_debugger_session(
    trace: TransactionTrace,
    source_indexes: Vec<TraceSourceIndex>,
    chain: Option<ChainReader>,
    known_code: Option<KnownCode>,
    options: &SessionOptions,
) -> SoldbResult<()> {
    let mut state = DebuggerState::new();
    state.load_trace(trace)?;
    state.attach_debug_info(
        source_indexes
            .iter()
            .map(|index| index.debug.clone())
            .collect(),
    );
    let mut session = Session::new(state)
        .with_chain(chain.map(|chain| Box::new(chain) as Box<dyn ChainStorage>))
        .with_known_code(known_code);
    let renderer = Renderer::new(colors_enabled());
    let json = options.json;
    let terminal = io::stdin().is_terminal();

    let emit = |outputs: Vec<Output>| -> SoldbResult<Flow> {
        let mut flow = Flow::Continue;
        for output in outputs {
            match &output {
                Output::Quit => flow = Flow::Quit,
                Output::Tui => flow = Flow::Tui,
                _ => {}
            }
            if json {
                println!("{}", serde_json::to_string(&output).map_err(json_error)?);
            } else {
                print!("{}", renderer.render(&output));
            }
        }
        io::stdout().flush().map_err(io_error)?;
        Ok(flow)
    };
    let open_tui = |session: &mut Session| -> SoldbResult<Flow> {
        if json {
            println!(
                "{}",
                serde_json::json!({"kind": "message", "level": "warning", "text": "the full-screen view is not available with --json"})
            );
            return Ok(Flow::Continue);
        }
        match soldb_tui::run(session) {
            Ok(soldb_tui::Exit::Repl) => Ok(Flow::Continue),
            Ok(soldb_tui::Exit::Quit) => Ok(Flow::Quit),
            Err(error) if error.kind() == io::ErrorKind::Unsupported => {
                println!("{} {error}", warning("Cannot open the full-screen view:"));
                Ok(Flow::Continue)
            }
            Err(error) => Err(io_error(error)),
        }
    };

    run_init_file(&mut session, &options.init, json)?;
    emit(vec![session.loaded()])?;
    if !json && terminal {
        println!(
            "{}",
            dim("Type `help` for the command list, `tui` for the full-screen view.")
        );
    }
    emit(session.initial_stop())?;
    if options.tui && matches!(open_tui(&mut session)?, Flow::Quit) {
        return Ok(());
    }
    for command in &options.commands {
        let flow = emit(session.execute(DebuggerCommand::parse(command)))?;
        match flow {
            Flow::Quit => return Ok(()),
            Flow::Tui => {
                if matches!(open_tui(&mut session)?, Flow::Quit) {
                    return Ok(());
                }
            }
            Flow::Continue => {}
        }
    }
    if options.batch {
        return Ok(());
    }

    let stdin = io::stdin();
    let mut line = String::new();
    loop {
        if terminal && !json {
            print!("soldb> ");
            io::stdout().flush().map_err(io_error)?;
        }
        line.clear();
        if stdin.read_line(&mut line).map_err(io_error)? == 0 {
            if terminal && !json {
                println!();
            }
            break;
        }
        let command = DebuggerCommand::parse(&line);
        // The CLI loaded the artifacts, so it can say more about them than the session.
        if let DebuggerCommand::Info(DebuggerInfoCommand::Resources { json: as_json }) = &command {
            if let Some(index) = source_indexes.first() {
                print_debugger_resources(index, *as_json || json)?;
                continue;
            }
        }
        match emit(session.execute(command))? {
            Flow::Quit => break,
            Flow::Tui => {
                if matches!(open_tui(&mut session)?, Flow::Quit) {
                    break;
                }
            }
            Flow::Continue => {}
        }
    }
    Ok(())
}

/// Runs the commands of the session's init file, quietly: what they answer is not
/// printed, except a warning, which goes to stderr with the file and line it came from.
fn run_init_file(session: &mut Session, init: &InitFile, json: bool) -> SoldbResult<()> {
    let path = match init {
        InitFile::Skipped => return Ok(()),
        InitFile::Named(path) => path.clone(),
        InitFile::Default => {
            let path = PathBuf::from(DEFAULT_INIT_FILE);
            if !path.is_file() {
                return Ok(());
            }
            path
        }
    };
    let text = fs::read_to_string(&path).map_err(|error| {
        soldb_core::SoldbError::Message(format!(
            "cannot read the init file `{}`: {error}",
            path.display()
        ))
    })?;
    let mut count = 0;
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let at = format!("{}:{}:", path.display(), index + 1);
        let command = DebuggerCommand::parse(line);
        if matches!(command, DebuggerCommand::Quit | DebuggerCommand::Tui) {
            eprintln!("{at} `{line}` does not run from an init file");
            continue;
        }
        count += 1;
        for output in session.execute(command) {
            if let Output::Message {
                level: Level::Warning,
                text,
                note,
            } = output
            {
                eprintln!("{at} {text}");
                if let Some(note) = note {
                    eprintln!("{at} note: {note}");
                }
            }
        }
    }
    if !json && count > 0 {
        let noun = if count == 1 { "command" } else { "commands" };
        println!(
            "{}",
            dim(format!("Read {count} {noun} from `{}`", path.display()))
        );
    }
    Ok(())
}

/// The debug resources of the first loaded artifact, as `info resources` prints them
/// outside a session.
fn print_debugger_resources(source_index: &TraceSourceIndex, json_output: bool) -> SoldbResult<()> {
    let contract = InfoResourcesContractJson {
        address: source_index.spec.address.clone(),
        name: source_index.spec.name.clone(),
        debug_dir: source_index.spec.debug_dir.display().to_string(),
        resources: source_index.resources.clone(),
        compilation: Some(source_index.debug.info.compilation.clone()),
    };
    if json_output {
        print_json(&InfoResourcesJson {
            contracts: vec![contract],
        })
    } else {
        print_info_resources(&[contract]);
        Ok(())
    }
}

fn io_error(error: io::Error) -> soldb_core::SoldbError {
    soldb_core::SoldbError::Message(error.to_string())
}

fn json_error(error: serde_json::Error) -> soldb_core::SoldbError {
    soldb_core::SoldbError::Message(error.to_string())
}

fn list_events_command(args: &ListEventsArgs) -> SoldbResult<()> {
    let logs = match soldb_rpc::transaction_logs(&args.rpc_url, &args.tx_hash) {
        Ok(logs) => logs,
        Err(error) if args.json_events => {
            print_json_command_error("TransactionReceiptError", &error.to_string(), None)?;
            return Err(soldb_core::SoldbError::AlreadyReported);
        }
        Err(error) => return Err(error),
    };
    let events = load_event_registry(args)?;
    if args.json_events {
        println!("{}", events_to_json(&args.tx_hash, &logs, &events)?);
    } else {
        print_events(&logs, &events);
    }
    Ok(())
}

fn list_contracts_command(args: &ListContractsArgs) -> SoldbResult<()> {
    let trace = soldb_rpc::trace_transaction(&args.rpc_url, &args.tx_hash)?;
    println!(
        "Looking for contracts in transaction: {} on {}..",
        trace.tx_hash.as_deref().unwrap_or(&args.tx_hash),
        args.rpc_url
    );
    println!();
    println!("Contracts detected in transaction:");
    println!("{}", "-".repeat(80));

    let mut call_count = 0;
    for step in &trace.steps {
        if !matches!(
            step.op(),
            opcode::CALL | opcode::DELEGATECALL | opcode::STATICCALL
        ) {
            continue;
        }
        // The address is the second word from the top.
        let Some(address) = step.stack().peek(1).and_then(address_of_word) else {
            continue;
        };
        call_count += 1;
        println!("Contract Address: {address}");
        println!("Gas: {}", step.gas());
        println!("{}", "-".repeat(80));
    }

    if call_count == 0 {
        println!("No contract calls detected in this transaction.");
        println!("Please verify:");
        println!("  - The transaction hash is correct");
        println!("  - The RPC URL is correct");
    }

    Ok(())
}

fn print_trace_summary(trace: &TransactionTrace, args: &TraceView) {
    let specs = resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    );
    let errors = error_registry_reporting(&specs);
    let root_address = trace.to_addr.as_ref().or(trace.contract_address.as_ref());
    let map = summary_step_map(trace, &specs, root_address.map(String::as_str));
    let root_name = root_address.map_or("<unknown>", String::as_str);
    if specs.is_empty() {
        print_plain_trace_summary(trace, &errors);
        print_call_stack(
            trace,
            &map,
            &errors,
            None,
            root_name,
            &trace_event_registry(args),
        );
        return;
    }
    let spec = spec_for_address(&specs, root_address.map(String::as_str));

    println!(
        "{} {}",
        info("Loading transaction"),
        address_color(trace.tx_hash.as_deref().unwrap_or("<simulated>"))
    );
    let metadata = spec.map(trace_debug_metadata).unwrap_or_default();
    if metadata.is_legacy {
        println!("{} {}", info("Debug format:"), bold("srcmap-runtime"));
    }
    print_trace_backend_details(trace);
    let contract_name = spec.map_or(root_name, |spec| spec.name.as_str());
    println!("{} {}", info("Contract:"), function_color(contract_name));
    if let Some(version) = metadata.compiler_version {
        if let Some(name) = metadata.compiler_name {
            println!(
                "{} {} {}",
                info("Compiler:"),
                bold(name),
                number_color(version)
            );
        } else {
            println!("{} {}", info("Compiler version:"), number_color(version));
        }
    }
    println!("{} {}", info("Gas used:"), success(trace.gas_used));
    let status = if trace.success {
        success("SUCCESS")
    } else {
        error_color("REVERTED")
    };
    println!("{} {}", info("Status:"), status);
    print_trace_error(trace, &errors);
    let root_call = spec.and_then(|spec| abi_descriptor_for_calldata(spec, &trace.input_data));
    print_call_stack(
        trace,
        &map,
        &errors,
        root_call,
        contract_name,
        &trace_event_registry(args),
    );
}

/// The `Call Stack:` block that ends a summary.
fn print_call_stack(
    trace: &TransactionTrace,
    map: &StepMap,
    errors: &ErrorRegistry,
    root_call: Option<CallDescriptor>,
    root_name: &str,
    events: &EventRegistry,
) {
    println!();
    println!("{}", bold(info("Call Stack:")));
    println!("{}", separator(60));
    let context = CallTreeContext {
        errors,
        events,
        root_call,
        root_name,
    };
    for line in call_tree_lines(trace, map, &context) {
        println!("{line}");
    }
    println!("{}", separator(60));
    println!(
        "{}",
        dim("Use --raw flag to see detailed instruction trace")
    );
}

/// Maps the trace through every contract the user named, the one at `root_address`
/// first, for the call tree a summary prints.
fn summary_step_map(
    trace: &TransactionTrace,
    specs: &[ResolvedContractSpec],
    root_address: Option<&str>,
) -> StepMap {
    let contracts = source_indexes_for_specs(specs.to_vec(), root_address, is_deployment(trace))
        .into_iter()
        .map(|index| index.debug)
        .collect();
    StepMap::new(trace, contracts)
}

/// The spec describing the code at `address`: the one given for that address, or the
/// only one given when nothing says it describes other code, because it names no address
/// or `address` is unknown. A lone spec given for another address leaves the code at
/// `address` without debug info, which is how `StepMap` reads the trace too.
fn spec_for_address<'a>(
    specs: &'a [ResolvedContractSpec],
    address: Option<&str>,
) -> Option<&'a ResolvedContractSpec> {
    let at_address = address.and_then(|address| {
        specs.iter().find(|spec| {
            spec.address
                .as_deref()
                .is_some_and(|spec_address| spec_address.eq_ignore_ascii_case(address))
        })
    });
    match (at_address, specs) {
        (Some(spec), _) => Some(spec),
        (None, [only]) if only.address.is_none() || address.is_none() => Some(only),
        (None, _) => None,
    }
}

fn print_plain_trace_summary(trace: &TransactionTrace, errors: &ErrorRegistry) {
    println!(
        "{} {}",
        info("Transaction"),
        address_color(trace.tx_hash.as_deref().unwrap_or("<simulated>"))
    );
    print_trace_backend_details(trace);
    let status = if trace.success {
        success("SUCCESS")
    } else {
        error_color("REVERTED")
    };
    println!("{} {}", info("Status:"), status);
    println!("{} {}", info("Gas used:"), success(trace.gas_used));
    println!("{} {}", info("Steps:"), number_color(trace.steps.len()));
    print_trace_error(trace, errors);
}

fn print_trace_backend_details(trace: &TransactionTrace) {
    for note in &trace.capabilities.notes {
        println!("{} {}", warning("Capability note:"), note);
    }

    if let Some(gas) = &trace.artifacts.gas {
        let mut gas_parts = Vec::new();
        if let Some(spent) = gas.spent {
            gas_parts.push(format!("spent={spent}"));
        }
        if let Some(refunded) = gas.refunded {
            gas_parts.push(format!("refunded={refunded}"));
        }
        if !gas_parts.is_empty() {
            println!(
                "{} {}",
                info("Gas details:"),
                number_color(gas_parts.join(", "))
            );
        }
    }
}

fn print_raw_trace(trace: &TransactionTrace, args: &TraceView) {
    println!(
        "{} {}",
        info("Loading transaction"),
        address_color(&args.tx_hash)
    );
    let root_address = trace.to_addr.as_ref().or(trace.contract_address.as_ref());
    if let Some(contract_name) = trace_contract_name(args, root_address.map(String::as_str)) {
        println!("{} {}", info("Contract:"), function_color(contract_name));
    }
    print_trace_backend_details(trace);
    println!("{}", bold(info("Execution trace")));
    println!(
        "{} | {} | {} | {} | {} | {}",
        bold("Step"),
        bold("PC"),
        bold("Op"),
        bold("Gas"),
        bold("Stack"),
        bold("State")
    );

    let max_steps = if args.max_steps < 0 {
        trace.steps.len()
    } else {
        usize::try_from(args.max_steps).unwrap_or(trace.steps.len())
    };

    for (index, step) in trace.steps.iter().take(max_steps).enumerate() {
        println!(
            "{} | {} | {} | {} | {} | {}",
            number_color(format!("{index:>4}")),
            number_color(format!("{:>4}", step.pc())),
            opcode_color(format!("{:<14}", step.mnemonic())),
            success(format!("{:>8}", step.gas())),
            format_stack(&step.stack().to_vec()),
            format_step_state(step)
        );
    }
}

fn print_raw_simulation(trace: &TransactionTrace, args: &SimulationView, contract_address: &str) {
    println!(
        "{} {}",
        info("Simulating call to"),
        address_color(contract_address)
    );
    if let Some(contract_name) = simulate_contract_name(args) {
        println!("{} {}", info("Contract:"), function_color(contract_name));
    }
    print_trace_backend_details(trace);
    println!("{}", bold(info("Execution trace")));
    println!(
        "{} | {} | {} | {} | {} | {}",
        bold("Step"),
        bold("PC"),
        bold("Op"),
        bold("Gas"),
        bold("Stack"),
        bold("State")
    );

    let max_steps = if args.max_steps < 0 {
        trace.steps.len()
    } else {
        usize::try_from(args.max_steps).unwrap_or(trace.steps.len())
    };

    for (index, step) in trace.steps.iter().take(max_steps).enumerate() {
        println!(
            "{} | {} | {} | {} | {} | {}",
            number_color(format!("{index:>4}")),
            number_color(format!("{:>4}", step.pc())),
            opcode_color(format!("{:<14}", step.mnemonic())),
            success(format!("{:>8}", step.gas())),
            format_stack(&step.stack().to_vec()),
            format_step_state(step)
        );
    }
}

fn print_simulation_summary(
    trace: &TransactionTrace,
    args: &SimulationView,
    contract_address: &str,
    auto_contract_name: Option<&str>,
    raw_data: &str,
    function_name: &str,
) {
    let specs = resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    );
    let errors = error_registry_reporting(&specs);
    let map = summary_step_map(trace, &specs, Some(contract_address));
    let spec = spec_for_address(&specs, Some(contract_address));
    let contract_name = auto_contract_name
        .map(str::to_owned)
        .or_else(|| spec.map(|spec| spec.name.clone()))
        .unwrap_or_else(|| contract_address.to_owned());
    let has_debug_info = !args.ethdebug_dir.is_empty() || args.contracts.is_some();
    // Where the call ran is worth a line whenever no node was involved; the node's URL
    // is only interesting when nothing else identifies the session.
    match (&args.rpc_url, &args.replayed_from) {
        (Some(rpc_url), _) if !has_debug_info => {
            println!("{} {}", info("Connecting to RPC:"), address_color(rpc_url));
        }
        (Some(_), _) => {}
        (None, Some(file)) => println!(
            "{} {}; no node involved",
            info("Replayed from"),
            file.display()
        ),
        (None, None) => println!("{}", info("Running on a local chain; no node involved")),
    }
    if !has_debug_info {
        if let Some(signature) = &args.function_signature {
            println!(
                "{} {}",
                warning("No ABI files found. Proceeding with function signature:"),
                function_color(signature)
            );
        }
    }
    println!("{} {}", info("Contract:"), function_color(&contract_name));
    print_trace_backend_details(trace);
    println!("{} {}", info("Gas used:"), success(trace.gas_used));
    let status = if trace.success {
        success("SUCCESS")
    } else {
        error_color("REVERTED")
    };
    println!("{} {}", info("Status:"), status);
    print_trace_error(trace, &errors);
    let root_call = spec
        .and_then(|spec| abi_descriptor_for_calldata(spec, raw_data))
        .or_else(|| simulated_call_descriptor(args, raw_data, function_name));
    print_call_stack(
        trace,
        &map,
        &errors,
        root_call,
        &contract_name,
        &simulate_event_registry(args),
    );
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CallDescriptor {
    name: String,
    params: Vec<DecodedCallParam>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedCallParam {
    name: String,
    ty: Option<String>,
    value: String,
    raw: bool,
}

/// One contract's debug info as the CLI loads it: the spec it came from, the ETHDebug
/// resources record for `info resources`, and the prepared [`ContractDebugInfo`] the
/// debugger steps with.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TraceSourceIndex {
    spec: ResolvedContractSpec,
    resources: serde_json::Value,
    debug: ContractDebugInfo,
}

impl TraceSourceIndex {
    fn load(spec: &ResolvedContractSpec) -> SoldbResult<Self> {
        Self::load_required(spec, SourceMapEnvironment::Runtime)
    }

    fn load_required(
        spec: &ResolvedContractSpec,
        environment: SourceMapEnvironment,
    ) -> SoldbResult<Self> {
        Self::load_environment(spec, environment)?.ok_or_else(|| {
            let environment = match environment {
                SourceMapEnvironment::Creation => "creation",
                SourceMapEnvironment::Runtime => "runtime",
            };
            soldb_core::SoldbError::Message(format!(
                "no ETHDebug or legacy {environment} source map found in `{}`",
                spec.debug_dir.display()
            ))
        })
    }

    fn load_environment(
        spec: &ResolvedContractSpec,
        environment: SourceMapEnvironment,
    ) -> SoldbResult<Option<Self>> {
        let Some(program) = load_debug_program_with_sources(
            &spec.debug_dir,
            &spec.name,
            environment,
            &spec.source_paths,
        )?
        else {
            return Ok(None);
        };
        if !program.missing_sources.is_empty() {
            // The artifact names sources that are not where it says: source lines,
            // functions, and frames come from that text, so say it plainly rather than
            // showing an opcode view that looks like a contract compiled without debug
            // info.
            report_once(
                format!("sources:{}", spec.debug_dir.display()),
                &format!(
                    "could not read {} for `{}`: {}",
                    if program.missing_sources.len() == 1 {
                        "the source".to_owned()
                    } else {
                        format!("{} sources", program.missing_sources.len())
                    },
                    spec.name,
                    program.missing_sources.join(", ")
                ),
                "source lines and functions are unavailable for them; the paths are relative to the directory the contract was compiled in, so run soldb from there or keep the sources next to the artifacts",
                None,
            );
        }
        let code_generator = program.code_generator();
        // Tables a debugger cannot read leave the state to the storage layout.
        let resources_tables = program.resources_tables().ok();
        let debug = ContractDebugInfo::new(
            spec.address.as_deref(),
            &spec.name,
            program.info,
            program.source_contents,
        )
        .with_code_generator(Some(code_generator))
        .with_code_hash(spec.code_hash.as_deref())
        .with_storage_layout(program.storage_layout)
        .with_transient_storage_layout(program.transient_storage_layout)
        .with_resources(resources_tables)
        .with_errors(program.errors);
        Ok(Some(Self {
            spec: spec.clone(),
            resources: program.resources,
            debug,
        }))
    }

    fn descriptor_for_calldata(&self, calldata: &str) -> Option<CallDescriptor> {
        let plugin = soldb_debugger::plugins::languages::language(Some(self.debug.language));
        if let Some(call) = plugin.external_call(&self.debug.info.compilation, calldata) {
            return Some(CallDescriptor {
                name: call.name,
                params: call
                    .arguments
                    .into_iter()
                    .map(|argument| DecodedCallParam {
                        name: argument.name,
                        ty: Some(argument.ty),
                        raw: argument.value.status == soldb_debugger::DebugValueStatus::Raw,
                        value: argument.value.display,
                    })
                    .collect(),
            });
        }
        let selector = selector_from_calldata(calldata)?;
        self.debug.functions.iter().find_map(|function| {
            let signature = source_function_signature(function);
            let function_selector = selector_hex(function_selector(&signature).ok()?);
            (function_selector == selector)
                .then(|| descriptor_from_source_function(function, calldata))
        })
    }
}

/// One log as the call tree shows it, decoded with `emitter`'s declaration of the event
/// and under its name when it has one.
fn format_trace_event(
    log: &ExecutionLog,
    emitter: EventEmitter<'_>,
    events: &EventRegistry,
) -> String {
    if let Some(decoded) = events.decode_log_from(emitter, &log.topics, &log.data) {
        return format_decoded_event_inline(&decoded);
    }
    let topic = log.topics.first().map_or("<anonymous>", String::as_str);
    format!("{topic}(data = {})", normalize_hex(&log.data))
}

fn format_decoded_event_inline(decoded: &DecodedEvent) -> String {
    let name = decoded.contract_name.as_ref().map_or_else(
        || decoded.event.clone(),
        |contract| format!("{contract}::{}", decoded.event),
    );
    format!(
        "{}({})",
        name,
        decoded
            .args
            .iter()
            .map(|arg| {
                if arg.name.is_empty() {
                    display_json_value(&arg.value)
                } else {
                    format!("{} = {}", arg.name, display_json_value(&arg.value))
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn call_descriptor_for_calldata(
    spec: &ResolvedContractSpec,
    calldata: &str,
) -> Option<CallDescriptor> {
    load_source_index(spec)
        .and_then(|index| index.descriptor_for_calldata(calldata))
        .or_else(|| abi_descriptor_for_calldata(spec, calldata))
}

fn simulated_call_descriptor(
    args: &SimulationView,
    raw_data: &str,
    function_name: &str,
) -> Option<CallDescriptor> {
    if let Some(signature) = &args.function_signature {
        let parsed = parse_signature(signature)?;
        let has_debug_info = !args.ethdebug_dir.is_empty() || args.contracts.is_some();
        let params = parsed
            .arg_types
            .iter()
            .enumerate()
            .filter_map(|(index, _)| {
                args.function_args.get(index).map(|value| DecodedCallParam {
                    name: format!("arg{index}"),
                    ty: parsed.arg_types.get(index).cloned(),
                    value: value.clone(),
                    raw: false,
                })
            })
            .collect();
        return Some(CallDescriptor {
            name: if has_debug_info {
                parsed.name
            } else {
                signature.clone()
            },
            params,
        });
    }

    if function_name != "raw_data" {
        return Some(CallDescriptor {
            name: function_name.to_owned(),
            params: Vec::new(),
        });
    }

    resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    )
    .into_iter()
    .find_map(|spec| call_descriptor_for_calldata(&spec, raw_data))
}

#[derive(Debug, serde::Deserialize)]
struct FunctionAbiEntry {
    #[serde(rename = "type")]
    item_type: String,
    name: Option<String>,
    #[serde(default)]
    inputs: Vec<FunctionAbiInput>,
}

#[derive(Debug, serde::Deserialize)]
struct FunctionAbiInput {
    #[serde(default)]
    name: String,
    #[serde(rename = "type")]
    ty: String,
}

fn abi_descriptor_for_calldata(
    spec: &ResolvedContractSpec,
    calldata: &str,
) -> Option<CallDescriptor> {
    let selector = selector_from_calldata(calldata)?;
    let entries = abi_entries_for_spec(spec)?;
    entries
        .into_iter()
        .filter(|entry| entry.item_type == "function")
        .find_map(|entry| {
            let name = entry.name?;
            let signature = format!(
                "{}({})",
                name,
                entry
                    .inputs
                    .iter()
                    .map(|input| input.ty.as_str())
                    .collect::<Vec<_>>()
                    .join(",")
            );
            let function_selector = selector_hex(function_selector(&signature).ok()?);
            if function_selector != selector {
                return None;
            }
            let params = entry
                .inputs
                .iter()
                .enumerate()
                .filter_map(|(index, input)| {
                    let name = if input.name.is_empty() {
                        format!("arg{index}")
                    } else {
                        input.name.clone()
                    };
                    decode_calldata_word(calldata, index, &input.ty).map(|word| DecodedCallParam {
                        name,
                        ty: Some(input.ty.clone()),
                        value: word.value,
                        raw: word.raw,
                    })
                })
                .collect();
            Some(CallDescriptor { name, params })
        })
}

fn abi_entries_for_spec(spec: &ResolvedContractSpec) -> Option<Vec<FunctionAbiEntry>> {
    serde_json::from_value(abi_value_for_spec(spec)?).ok()
}

fn abi_value_for_spec(spec: &ResolvedContractSpec) -> Option<serde_json::Value> {
    // An unreadable ABI is reported where the events and errors are loaded from it; here
    // it only means the call shows undecoded.
    load_abi(&spec.debug_dir, &spec.name).ok().flatten()
}

fn descriptor_from_source_function(function: &SourceFunction, calldata: &str) -> CallDescriptor {
    let params = function
        .params
        .iter()
        .enumerate()
        .filter_map(|(index, param)| {
            decode_calldata_word(calldata, index, &param.ty).map(|word| DecodedCallParam {
                name: param.name.clone(),
                ty: Some(param.ty.clone()),
                value: word.value,
                raw: word.raw,
            })
        })
        .collect();
    CallDescriptor {
        name: function.name.clone(),
        params,
    }
}

fn source_function_signature(function: &SourceFunction) -> String {
    format!(
        "{}({})",
        function.name,
        function
            .params
            .iter()
            .map(|param| param.ty.as_str())
            .collect::<Vec<_>>()
            .join(",")
    )
}

fn selector_from_calldata(calldata: &str) -> Option<String> {
    let data = calldata.trim_start_matches("0x");
    let selector = data.get(..8)?;
    selector
        .bytes()
        .all(|byte| byte.is_ascii_hexdigit())
        .then(|| selector.to_ascii_lowercase())
}

fn selector_hex(selector: [u8; 4]) -> String {
    selector
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct DecodedWord {
    value: String,
    raw: bool,
}

fn decode_calldata_word(calldata: &str, index: usize, ty: &str) -> Option<DecodedWord> {
    let data = calldata.trim_start_matches("0x");
    let start = 8 + index * 64;
    let word = data.get(start..start + 64)?;
    if let Some(dynamic) = decode_dynamic_argument(data, word, ty) {
        return Some(dynamic);
    }
    decode_static_word(word, ty).map_or_else(
        || {
            Some(DecodedWord {
                value: format!("0x{}", word.to_ascii_lowercase()),
                raw: true,
            })
        },
        |value| Some(DecodedWord { value, raw: false }),
    )
}

/// A `string`, `bytes`, or dynamic array argument, whose head word is the offset of its
/// data: the text, the bytes, or the element count.
fn decode_dynamic_argument(data: &str, head: &str, ty: &str) -> Option<DecodedWord> {
    let ty = ty.trim();
    if ty != "string" && ty != "bytes" && !ty.ends_with("[]") {
        return None;
    }
    let offset = usize::from_str_radix(head.trim_start_matches('0'), 16)
        .ok()
        .or_else(|| head.bytes().all(|byte| byte == b'0').then_some(0))?;
    let length_start = 8 + offset * 2;
    let length = usize::from_str_radix(
        data.get(length_start..length_start + 64)?
            .trim_start_matches('0'),
        16,
    )
    .ok()
    .or_else(|| {
        data.get(length_start..length_start + 64)?
            .bytes()
            .all(|byte| byte == b'0')
            .then_some(0)
    })?;
    if ty.ends_with("[]") {
        return Some(DecodedWord {
            value: format!("[{length} element(s)]"),
            raw: false,
        });
    }
    let hex = data.get(length_start + 64..length_start + 64 + length * 2)?;
    let bytes = (0..length)
        .map(|index| u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16))
        .collect::<Result<Vec<_>, _>>()
        .ok()?;
    if ty == "string" {
        if let Ok(text) = String::from_utf8(bytes.clone()) {
            if text.chars().all(|character| !character.is_control()) {
                return Some(DecodedWord {
                    value: text,
                    raw: false,
                });
            }
        }
    }
    Some(DecodedWord {
        value: format!(
            "0x{}",
            bytes
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>()
        ),
        raw: false,
    })
}

fn decode_static_word(word: &str, ty: &str) -> Option<String> {
    let ty = ty.trim();
    if ty.starts_with("uint") {
        return Some(format_uint_word(word));
    }
    if ty == "address" {
        return Some(format!("0x{}", &word[word.len().saturating_sub(40)..]).to_ascii_lowercase());
    }
    if ty == "bool" {
        return Some((word.trim_start_matches('0') == "1").to_string());
    }
    if ty == "bytes32" {
        return Some(format!("0x{}", word.to_ascii_lowercase()));
    }
    None
}

fn format_uint_word(word: &str) -> String {
    let trimmed = word.trim_start_matches('0');
    if trimmed.is_empty() {
        return "0".to_owned();
    }
    if trimmed.len() <= 32 {
        return u128::from_str_radix(trimmed, 16)
            .map(|value| value.to_string())
            .unwrap_or_else(|_| format!("0x{}", trimmed.to_ascii_lowercase()));
    }
    format!("0x{}", trimmed.to_ascii_lowercase())
}

fn format_source_prototype(name: &str, params: &[SourceParam]) -> String {
    format!(
        "{}({})",
        name,
        params
            .iter()
            .map(|param| {
                if param.name.is_empty() {
                    param.ty.clone()
                } else {
                    format!("{} {}", param.ty, param.name)
                }
            })
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn format_decoded_call(name: &str, params: &[DecodedCallParam]) -> String {
    format!(
        "{}({})",
        name,
        params
            .iter()
            .map(format_decoded_call_param)
            .collect::<Vec<_>>()
            .join(", ")
    )
}

fn format_decoded_call_param(param: &DecodedCallParam) -> String {
    let value_label = if param.raw { "raw = " } else { "= " };
    match (param.ty.as_deref(), param.name.is_empty()) {
        (Some(ty), false) => format!("{ty} {} {value_label}{}", param.name, param.value),
        (Some(ty), true) => format!("{ty} {value_label}{}", param.value),
        (None, false) => format!("{} {value_label}{}", param.name, param.value),
        (None, true) => param.value.clone(),
    }
}

fn format_raw_stack(stack: &[EvmWord]) -> String {
    if stack.is_empty() {
        return "[empty]".to_owned();
    }
    stack
        .iter()
        .enumerate()
        .map(|(index, value)| format!("[{index}] 0x{}", encode_hex(value.as_bytes())))
        .collect::<Vec<_>>()
        .join(" ")
}

fn print_events(logs: &[RpcLog], events: &EventRegistry) {
    println!("{}", bold(info("Events emitted in Transaction:")));
    if logs.is_empty() {
        println!("{}", warning("No events emitted"));
        return;
    }

    for (index, log) in logs.iter().enumerate() {
        if let Some(decoded) = events.decode_log_from(receipt_emitter(log), &log.topics, &log.data)
        {
            print_decoded_event(index, &decoded);
            continue;
        }

        println!();
        println!(
            "{} {}: {} {}",
            info("Event"),
            number_color(format!("#{}", index + 1)),
            info("Contract Address:"),
            address_color(&log.address)
        );
        for topic in &log.topics {
            println!("    {} {}", info("topic:"), number_color(topic));
        }
        println!(
            "    {} {}",
            info("data:"),
            number_color(normalize_hex(&log.data))
        );
    }
}

/// Who emitted a log of a receipt. A receipt has the account a log was emitted for and
/// nothing about the code that ran, so the emitter is the contract loaded for that
/// account: for a proxy, whatever the user said is there.
fn receipt_emitter(log: &RpcLog) -> EventEmitter<'_> {
    EventEmitter::Address(&log.address)
}

fn print_decoded_event(index: usize, decoded: &DecodedEvent) {
    println!();
    print!(
        "{} {}: ",
        info("Event"),
        number_color(format!("#{}", index + 1))
    );
    if let Some(contract_name) = &decoded.contract_name {
        print!("{}::", function_color(contract_name));
    }
    println!("{}", function_color(&decoded.signature));
    for arg in &decoded.args {
        println!(
            "    {} {} {}",
            info(format!("{}:", arg.name)),
            number_color(display_json_value(&arg.value)),
            dim(format!("({})", arg.ty))
        );
    }
}

fn events_to_json(tx_hash: &str, logs: &[RpcLog], events: &EventRegistry) -> SoldbResult<String> {
    let event_items = logs
        .iter()
        .enumerate()
        .map(|(index, log)| {
            if let Some(decoded) =
                events.decode_log_from(receipt_emitter(log), &log.topics, &log.data)
            {
                return decoded_event_to_json(index, log, &decoded);
            }

            let data = normalize_hex(&log.data);
            let signature = log.topics.first().cloned().unwrap_or_default();
            EventJson {
                index,
                address: log.address.clone(),
                topics: log.topics.clone(),
                data: data.clone(),
                datas: raw_event_data_items(&data),
                event: String::new(),
                signature,
                contract_name: None,
            }
        })
        .collect::<Vec<_>>();

    #[derive(serde::Serialize)]
    struct EventsJson {
        transaction_hash: String,
        events: Vec<EventJson>,
        total_events: usize,
    }

    serde_json::to_string_pretty(&EventsJson {
        transaction_hash: tx_hash.to_owned(),
        events: event_items,
        total_events: logs.len(),
    })
    .map_err(|error| soldb_core::SoldbError::Message(error.to_string()))
}

fn decoded_event_to_json(index: usize, log: &RpcLog, decoded: &DecodedEvent) -> EventJson {
    let data = normalize_hex(&log.data);
    let datas = decoded
        .args
        .iter()
        .map(|arg| event_data_json(Some(&arg.name), &arg.ty, arg.value.clone()))
        .collect::<Vec<_>>();
    EventJson {
        index,
        address: log.address.clone(),
        topics: log.topics.clone(),
        data,
        datas,
        event: decoded.event.clone(),
        signature: decoded.signature.clone(),
        contract_name: decoded.contract_name.clone(),
    }
}

#[derive(serde::Serialize)]
struct EventJson {
    index: usize,
    address: String,
    topics: Vec<String>,
    data: String,
    datas: Vec<EventDataJson>,
    event: String,
    signature: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    contract_name: Option<String>,
}

#[derive(serde::Serialize)]
struct EventDataJson {
    name: Option<String>,
    #[serde(rename = "type")]
    ty: String,
    value: serde_json::Value,
}

fn raw_event_data_items(data: &str) -> Vec<EventDataJson> {
    let hex = data.trim_start_matches("0x");
    if hex.is_empty() {
        return vec![event_data_json(None, "hex", json!("0x"))];
    }
    hex.as_bytes()
        .chunks(64)
        .map(|chunk| {
            let value = std::str::from_utf8(chunk).unwrap_or_default();
            event_data_json(None, "hex", json!(format!("0x{value}")))
        })
        .collect()
}

fn event_data_json(name: Option<&str>, ty: &str, value: serde_json::Value) -> EventDataJson {
    EventDataJson {
        name: name.map(str::to_owned),
        ty: ty.to_owned(),
        value,
    }
}

fn load_event_registry(args: &ListEventsArgs) -> SoldbResult<EventRegistry> {
    if !should_decode_events(args) {
        return Ok(EventRegistry::default());
    }
    event_registry_for_specs(resolve_contract_specs(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    )?)
}

fn trace_event_registry(args: &TraceView) -> EventRegistry {
    event_registry_reporting(resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    ))
}

fn simulate_event_registry(args: &SimulationView) -> EventRegistry {
    event_registry_reporting(resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    ))
}

/// Builds the event registry, reporting a failure instead of decoding nothing in silence.
fn event_registry_reporting(specs: Vec<ResolvedContractSpec>) -> EventRegistry {
    match event_registry_for_specs(specs) {
        Ok(registry) => registry,
        Err(error) => {
            report_once(
                format!("events:{error}"),
                &format!("could not load event ABIs: {error}"),
                "logs are shown without decoded names or arguments",
                None,
            );
            EventRegistry::default()
        }
    }
}

fn event_registry_for_specs(specs: Vec<ResolvedContractSpec>) -> SoldbResult<EventRegistry> {
    let mut registry = EventRegistry::default();
    for spec in specs {
        let Some(abi) = load_abi(&spec.debug_dir, &spec.name)? else {
            continue;
        };
        for event in event_abis(&abi)? {
            registry.insert_at(spec.address.as_deref(), Some(spec.name.clone()), event)?;
        }
    }
    Ok(registry)
}

/// Solidity's own errors and those the ABIs of `specs` declare. An ABI that cannot be read
/// is reported once, and the errors it declares show as raw revert data.
fn error_registry_reporting(specs: &[ResolvedContractSpec]) -> ErrorRegistry {
    let mut registry = ErrorRegistry::default();
    for spec in specs {
        match load_error_abis(&spec.debug_dir, &spec.name) {
            Ok(errors) => registry.extend(errors),
            Err(error) => report_once(
                format!("errors:{error}"),
                &format!(
                    "could not read the errors `{}` declares: {error}",
                    spec.name
                ),
                "its custom errors are shown as raw revert data",
                None,
            ),
        }
    }
    registry
}

/// The `Error:` line: the decoded revert data with the raw data under it, else the
/// backend's text.
fn print_trace_error(trace: &TransactionTrace, errors: &ErrorRegistry) {
    let data = normalize_hex(&trace.output);
    let decoded = (!trace.success).then(|| errors.decode(&data)).flatten();
    match (decoded, &trace.error) {
        (Some(decoded), _) => {
            println!("{} {}", error_color("Error:"), error_color(&decoded));
            // `revert("…")` showed its text alone before; keep the hex for other errors.
            if !data.starts_with("0x08c379a0") {
                println!("       {}", dim(&data));
            }
        }
        (None, Some(error)) => println!("{} {}", error_color("Error:"), error_color(error)),
        (None, None) => {}
    }
}

fn should_decode_events(args: &ListEventsArgs) -> bool {
    args.multi_contract
        || args.contracts.is_some()
        || args.ethdebug_dir.len() > 1
        || args
            .ethdebug_dir
            .iter()
            .any(|spec| parse_ethdebug_spec(spec).name.is_none())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ResolvedContractSpec {
    address: Option<String>,
    name: String,
    debug_dir: PathBuf,
    /// Where to look for the sources the artifacts name, from `--source-path`.
    source_paths: Vec<PathBuf>,
    /// The hash of the code the artifacts describe, when the mapping file names it.
    code_hash: Option<String>,
}

/// Loads ETHDebug metadata for a contract spec, reporting a failure instead of hiding it.
///
/// The user asked for ETHDebug by naming a directory on the command line. Silently
/// dropping to a raw opcode view when that directory cannot be read is the worst failure
/// mode for a debugger whose whole premise is compiler-generated debug info: the symptom
/// (no source lines) looks identical to a contract that was simply compiled without it.
///
/// Reports go to stderr so `--json` output stays pipeable, and each spec is reported only
/// once because a single run resolves the same spec from several places.
fn load_source_index(spec: &ResolvedContractSpec) -> Option<TraceSourceIndex> {
    report_source_index(spec, TraceSourceIndex::load(spec))
}

fn report_source_index(
    spec: &ResolvedContractSpec,
    result: SoldbResult<TraceSourceIndex>,
) -> Option<TraceSourceIndex> {
    match result {
        Ok(index) => Some(index),
        Err(error) => {
            report_once(
                format!("ethdebug:{}:{}", spec.name, spec.debug_dir.display()),
                &format!(
                    "could not load debug metadata for `{}`\n  directory: `{}`\n  reason: {}",
                    spec.name,
                    spec.debug_dir.display(),
                    error.summary()
                ),
                "source lines, variables, and decoded parameters are unavailable for it",
                error.help(),
            );
            None
        }
    }
}

/// Resolves contract specs, reporting a bad spec instead of continuing without it.
///
/// Every caller degrades to "no debug info" on failure, so without this a typo in
/// `--ethdebug-dir` is indistinguishable from not passing it at all. A spec that does not
/// resolve is left out on its own: the contracts the others name still load.
fn resolve_contract_specs_reporting(
    ethdebug_dirs: &[String],
    contracts_file: Option<&str>,
    source_paths: &[String],
) -> Vec<ResolvedContractSpec> {
    let mut specs = Vec::new();
    for resolved in resolve_each_spec(ethdebug_dirs, contracts_file) {
        match resolved {
            Ok(resolved) => specs.extend(resolved),
            Err(error) => report_once(
                format!("specs:{error}"),
                &format!("could not resolve the requested contracts: {error}"),
                "continuing without source-level information for the contracts it names",
                None,
            ),
        }
    }
    with_source_paths(specs, source_paths)
}

/// Writes a warning and a follow-up note to stderr, at most once per `key`, with an
/// optional `help:` line after the note saying what to do next.
fn report_once(key: String, message: &str, note: &str, help: Option<&str>) {
    static REPORTED: OnceLock<Mutex<BTreeSet<String>>> = OnceLock::new();

    let mut reported = match REPORTED.get_or_init(|| Mutex::new(BTreeSet::new())).lock() {
        Ok(reported) => reported,
        // A poisoned lock only means another thread panicked while reporting. Losing
        // deduplication is better than losing the diagnostic.
        Err(poisoned) => poisoned.into_inner(),
    };
    if !reported.insert(key) {
        return;
    }
    // Blank lines set the report off from the progress lines around it.
    eprintln!();
    eprintln!("{} {message}", paint_stderr("warning:", "93"));
    eprintln!("{} {note}", paint_stderr("note:", "2"));
    if let Some(help) = help {
        eprintln!("{} {help}", paint_stderr("help:", "96"));
    }
    eprintln!();
}

fn resolve_contract_specs(
    ethdebug_dirs: &[String],
    contracts_file: Option<&str>,
    source_paths: &[String],
) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let mut specs = Vec::new();
    for resolved in resolve_each_spec(ethdebug_dirs, contracts_file) {
        specs.extend(resolved?);
    }
    Ok(with_source_paths(specs, source_paths))
}

/// The `--contracts` file and every `--ethdebug-dir` spec, each resolved on its own, in
/// the order they apply.
fn resolve_each_spec(
    ethdebug_dirs: &[String],
    contracts_file: Option<&str>,
) -> Vec<SoldbResult<Vec<ResolvedContractSpec>>> {
    contracts_file
        .map(|file| load_contract_mapping_file(Path::new(file)))
        .into_iter()
        .chain(ethdebug_dirs.iter().map(|spec| resolve_ethdebug_spec(spec)))
        .collect()
}

/// Where to look for sources is a property of this invocation, not of one contract, so
/// every spec gets what the user passed.
fn with_source_paths(
    mut specs: Vec<ResolvedContractSpec>,
    source_paths: &[String],
) -> Vec<ResolvedContractSpec> {
    let source_paths = source_paths.iter().map(PathBuf::from).collect::<Vec<_>>();
    for spec in &mut specs {
        spec.source_paths = source_paths.clone();
    }
    specs
}

fn resolve_ethdebug_spec(spec_text: &str) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let spec = parse_ethdebug_spec(spec_text);
    if let Some(name) = spec.name {
        return Ok(vec![ResolvedContractSpec {
            address: spec.address,
            name,
            debug_dir: PathBuf::from(spec.path),
            source_paths: Vec::new(),
            code_hash: None,
        }]);
    }

    let path = PathBuf::from(&spec.path);
    let mut loaded = if path.is_file() {
        load_contract_mapping_or_deployment(&path)?
    } else if path.join("deployment.json").exists() {
        load_deployment_file(&path.join("deployment.json"))?
    } else {
        infer_contract_specs_from_dir(&path)?
    };

    if let Some(address) = spec.address {
        loaded.retain(|candidate| {
            candidate
                .address
                .as_deref()
                .is_some_and(|candidate_address| candidate_address.eq_ignore_ascii_case(&address))
        });
        if loaded.is_empty() {
            return Ok(vec![ResolvedContractSpec {
                address: Some(address),
                name: infer_contract_name_from_dir(&path).unwrap_or_else(|| "Unknown".to_owned()),
                debug_dir: path,
                source_paths: Vec::new(),
                code_hash: None,
            }]);
        }
    }

    // Resolving nothing is a failure, not an empty result. The user named this on the
    // command line; returning zero contracts silently is indistinguishable from having
    // passed no `--ethdebug-dir` at all, and it is how a mistyped spec turns into a
    // confusing "no debug info" trace.
    if loaded.is_empty() {
        return Err(soldb_core::SoldbError::Message(format!(
            "no contracts found for `{spec_text}`; expected `<address>:<contract>:<dir>`, \
             a directory of ETHDebug artifacts, or a contract mapping file"
        )));
    }

    Ok(loaded)
}

fn load_contract_mapping_or_deployment(path: &Path) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let value = read_json_file(path)?;
    if value
        .get("contracts")
        .and_then(serde_json::Value::as_array)
        .is_some()
    {
        return parse_contract_mapping_array(path, &value);
    }
    parse_deployment_value(path, &value)
}

fn load_contract_mapping_file(path: &Path) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let value = read_json_file(path)?;
    if value
        .get("contracts")
        .and_then(serde_json::Value::as_array)
        .is_some()
    {
        return parse_contract_mapping_array(path, &value);
    }
    parse_deployment_value(path, &value)
}

fn load_deployment_file(path: &Path) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let value = read_json_file(path)?;
    parse_deployment_value(path, &value)
}

fn parse_contract_mapping_array(
    path: &Path,
    value: &serde_json::Value,
) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let mut specs = Vec::new();
    for contract in parse_contract_mapping(path, value)? {
        specs.push(ResolvedContractSpec {
            address: Some(contract.address),
            name: contract.name,
            debug_dir: contract.debug_dir,
            source_paths: Vec::new(),
            code_hash: contract.code_hash,
        });
    }
    Ok(specs)
}

fn parse_deployment_value(
    path: &Path,
    value: &serde_json::Value,
) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    if let (Some(address), Some(contract)) = (
        value.get("address").and_then(serde_json::Value::as_str),
        value.get("contract").and_then(serde_json::Value::as_str),
    ) {
        return Ok(vec![ResolvedContractSpec {
            address: Some(address.to_owned()),
            name: contract.to_owned(),
            debug_dir: base_dir.to_path_buf(),
            source_paths: Vec::new(),
            code_hash: None,
        }]);
    }

    let Some(contracts) = value
        .get("contracts")
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(Vec::new());
    };
    Ok(contracts
        .iter()
        .filter_map(|(name, contract)| {
            let address = contract.get("address")?.as_str()?.to_owned();
            Some(ResolvedContractSpec {
                address: Some(address),
                name: name.clone(),
                debug_dir: find_debug_dir_for_contract(base_dir, name),
                source_paths: Vec::new(),
                code_hash: None,
            })
        })
        .collect())
}

fn find_debug_dir_for_contract(base_dir: &Path, contract_name: &str) -> PathBuf {
    let candidates = [
        base_dir.join(format!("debug_{}", contract_name.to_ascii_lowercase())),
        base_dir.join("debug").join(contract_name),
        base_dir.join(contract_name).join("debug"),
        base_dir.to_path_buf(),
    ];
    candidates
        .into_iter()
        .find(|candidate| {
            find_ethdebug_metadata(candidate).is_some() || candidate.join("combined.json").exists()
        })
        .unwrap_or_else(|| base_dir.to_path_buf())
}

fn infer_contract_specs_from_dir(path: &Path) -> SoldbResult<Vec<ResolvedContractSpec>> {
    let Some(name) = infer_contract_name_from_dir(path) else {
        return Ok(Vec::new());
    };
    Ok(vec![ResolvedContractSpec {
        address: None,
        name,
        debug_dir: path.to_path_buf(),
        source_paths: Vec::new(),
        code_hash: None,
    }])
}

fn infer_contract_name_from_dir(path: &Path) -> Option<String> {
    let entries = fs::read_dir(path).ok()?;
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|extension| extension.to_str()) == Some("abi") {
            return path
                .file_stem()
                .and_then(|stem| stem.to_str())
                .map(str::to_owned);
        }
    }

    let combined = read_json_file(&path.join("combined.json")).ok()?;
    let contracts = combined.get("contracts")?.as_object()?;
    if contracts.len() != 1 {
        return None;
    }
    let contract = contracts.keys().next()?;
    Some(
        contract
            .rsplit_once(':')
            .map_or(contract.as_str(), |(_, name)| name)
            .to_owned(),
    )
}

fn read_json_file(path: &Path) -> SoldbResult<serde_json::Value> {
    let content = fs::read_to_string(path).map_err(|error| {
        soldb_core::SoldbError::Message(format!("Failed to read {}: {error}", path.display()))
    })?;
    serde_json::from_str(&content).map_err(|error| {
        soldb_core::SoldbError::Message(format!("Invalid JSON {}: {error}", path.display()))
    })
}

fn ethdebug_metadata_for_spec(spec: &ResolvedContractSpec) -> SoldbResult<EthdebugMetadata> {
    if let Some(metadata) = load_ethdebug_metadata(&spec.debug_dir)? {
        return Ok(metadata);
    }

    TraceSourceIndex::load(spec).map(|index| EthdebugMetadata {
        resources: index.resources,
        compilation: Some(index.debug.info.compilation),
    })
}

fn normalize_contract_address_key(address: &str) -> String {
    address.to_ascii_lowercase()
}

/// The name of the contract the transaction called, from the spec given for its address.
fn trace_contract_name(args: &TraceView, root_address: Option<&str>) -> Option<String> {
    let specs = resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    );
    spec_for_address(&specs, root_address).map(|spec| spec.name.clone())
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct TraceDebugMetadata {
    is_legacy: bool,
    compiler_name: Option<String>,
    compiler_version: Option<String>,
}

fn trace_debug_metadata(spec: &ResolvedContractSpec) -> TraceDebugMetadata {
    let combined_json = spec.debug_dir.join("combined.json");
    if find_ethdebug_metadata(&spec.debug_dir).is_none() && combined_json.exists() {
        let version = read_json_file(&combined_json)
            .ok()
            .and_then(|value| {
                value
                    .get("version")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
            .map(|version| {
                version
                    .split_once('+')
                    .map_or(version.as_str(), |(core, _)| core)
                    .to_owned()
            });
        return TraceDebugMetadata {
            is_legacy: true,
            compiler_name: None,
            compiler_version: version,
        };
    }

    // Artifact load errors are reported when the source index loads; this is only the
    // heading.
    let compiler = load_ethdebug_metadata(&spec.debug_dir)
        .ok()
        .flatten()
        .and_then(|metadata| metadata.compilation)
        .and_then(|compilation| compilation.get("compiler").cloned());
    let compiler_name = compiler
        .as_ref()
        .and_then(|compiler| compiler.get("name"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let compiler_version = compiler
        .as_ref()
        .and_then(|compiler| compiler.get("version"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned)
        .map(|version| {
            version
                .split_once('+')
                .map_or(version.as_str(), |(core, _)| core)
                .to_owned()
        });
    TraceDebugMetadata {
        is_legacy: false,
        compiler_name,
        compiler_version,
    }
}

/// The name of the contract the call goes to, from the spec given for its address.
fn simulate_contract_name(args: &SimulationView) -> Option<String> {
    let specs = resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    );
    spec_for_address(&specs, Some(&args.contract_address)).map(|spec| spec.name.clone())
}

fn simulate_calldata(args: &SimulationView) -> SoldbResult<String> {
    if let Some(raw_data) = &args.raw_data {
        if args.function_signature.is_some() || !args.function_args.is_empty() {
            return Err(soldb_core::SoldbError::Message(
                "Error: When using --raw-data, do not provide function_signature or function_args."
                    .to_owned(),
            ));
        }
        return Ok(raw_data.clone());
    }

    let Some(signature) = &args.function_signature else {
        return Err(soldb_core::SoldbError::Message(
            "Error: function_signature is required if --raw-data is not provided".to_owned(),
        ));
    };

    let parsed = parse_signature(signature).ok_or_else(|| {
        soldb_core::SoldbError::Message(format!("Invalid function signature: {signature}"))
    })?;
    if parsed.arg_types.len() != args.function_args.len() {
        return Err(soldb_core::SoldbError::Message(format!(
            "Function {signature} expects {} arguments, got {}",
            parsed.arg_types.len(),
            args.function_args.len()
        )));
    }

    encode_function_call(signature, &args.function_args)
}

fn validate_simulate_value(value: &str) -> Result<(), String> {
    let value = value.trim();
    let parsed = if let Some(hex) = value.strip_prefix("0x") {
        (!hex.is_empty() && hex.chars().all(|ch| ch.is_ascii_hexdigit())).then_some(())
    } else if let Some(ether) = strip_ether_value(value) {
        validate_ether_value(ether)
    } else {
        (!value.is_empty() && value.chars().all(|ch| ch.is_ascii_digit())).then_some(())
    };
    parsed.ok_or_else(|| format!("Invalid value for --value: {value}"))
}

fn strip_ether_value(value: &str) -> Option<&str> {
    value
        .get(..value.len().checked_sub("ether".len())?)
        .filter(|_| value.to_ascii_lowercase().ends_with("ether"))
        .map(str::trim)
}

fn validate_ether_value(value: &str) -> Option<()> {
    let (whole, fractional) = value.split_once('.').unwrap_or((value, ""));
    let valid_whole = whole.is_empty() || whole.chars().all(|ch| ch.is_ascii_digit());
    let valid_fractional =
        fractional.is_empty() || fractional.chars().all(|ch| ch.is_ascii_digit());
    (valid_whole
        && valid_fractional
        && !(whole.is_empty() && fractional.is_empty())
        && fractional.len() <= 18)
        .then_some(())
}

fn print_json_command_error(
    error_type: &str,
    message: &str,
    provided_value: Option<&str>,
) -> SoldbResult<()> {
    #[derive(serde::Serialize)]
    struct CommandErrorJson<'a> {
        error: bool,
        #[serde(rename = "type")]
        error_type: &'a str,
        message: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        provided_value: Option<&'a str>,
    }

    print_json(&CommandErrorJson {
        error: true,
        error_type,
        message,
        provided_value,
    })
}

fn format_simulated_call(args: &SimulationView, function_name: &str) -> String {
    if args.function_args.is_empty() {
        return args
            .function_signature
            .as_ref()
            .cloned()
            .unwrap_or_else(|| function_name.to_owned());
    }
    format!("{}({})", function_name, args.function_args.join(", "))
}

fn simulation_source_file(args: &SimulationView, contract_name: &str) -> Option<String> {
    resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    )
    .into_iter()
    .find(|spec| spec.name == contract_name)
    .and_then(|spec| {
        // Artifact load errors are reported when the source index loads; this is only
        // the heading.
        load_ethdebug_metadata(&spec.debug_dir)
            .ok()
            .flatten()
            .and_then(|metadata| metadata.compilation)
            .and_then(|compilation| {
                compilation
                    .get("sources")
                    .and_then(serde_json::Value::as_array)
                    .and_then(|sources| sources.first())
                    .and_then(|source| source.get("path"))
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned)
            })
    })
}

fn simulate_display_function_name(args: &SimulationView, calldata: &str) -> String {
    if let Some(signature) = &args.function_signature {
        if let Some(parsed) = parse_signature(signature) {
            return parsed.name;
        }
        return signature.clone();
    }

    resolve_contract_specs_reporting(
        &args.ethdebug_dir,
        args.contracts.as_deref(),
        &args.source_path,
    )
    .into_iter()
    .find_map(|spec| call_descriptor_for_calldata(&spec, calldata))
    .map_or_else(|| "raw_data".to_owned(), |descriptor| descriptor.name)
}

fn normalize_hex(value: &str) -> String {
    if value.starts_with("0x") {
        value.to_owned()
    } else {
        format!("0x{value}")
    }
}

fn display_json_value(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

fn print_json<T: serde::Serialize>(value: &T) -> SoldbResult<()> {
    let output = serde_json::to_string_pretty(value)
        .map_err(|error| soldb_core::SoldbError::Message(error.to_string()))?;
    println!("{output}");
    Ok(())
}

/// The address in the low 20 bytes of a stack word, or `None` for the zero address.
fn address_of_word(word: EvmWord) -> Option<String> {
    let address = &word.as_bytes()[12..];
    if address.iter().all(|byte| *byte == 0) {
        return None;
    }
    Some(format!("0x{}", encode_hex(address)))
}

fn format_stack(stack: &[EvmWord]) -> String {
    if stack.is_empty() {
        return dim("[empty]");
    }

    let mut items = stack
        .iter()
        .take(3)
        .enumerate()
        .map(|(index, value)| {
            format!(
                "{} {}",
                dim(format!("[{index}]")),
                number_color(shorten_hex(&value.to_string()))
            )
        })
        .collect::<Vec<_>>();
    if stack.len() > 3 {
        items.push(dim(format!("... +{} more", stack.len() - 3)));
    }
    items.join(" ")
}

fn format_step_state(step: StepView<'_>) -> String {
    let mut items = Vec::new();
    if let Some(memory) = step.memory() {
        if !memory.is_empty() {
            items.push(format!("mem={}b", memory.len()));
        }
    }
    if !step.storage().is_empty() {
        items.push(format!("storage={}", step.storage().len()));
    }
    if !step.storage_diff().is_empty() {
        items.push(format!("diff={}", step.storage_diff().len()));
    }
    if items.is_empty() {
        dim("[none]")
    } else {
        number_color(items.join(", "))
    }
}

fn shorten_hex(value: &str) -> String {
    // Stack and memory words come straight from the node, so they are not guaranteed to be
    // ASCII hex. Take characters rather than byte offsets: `&value[2..6]` panics when byte
    // 6 lands inside a multi-byte character.
    let Some(digits) = value.strip_prefix("0x") else {
        return value.to_owned();
    };
    if value.len() <= 10 {
        return value.to_owned();
    }
    let head = digits.chars().take(4).collect::<String>();
    format!("0x{head}...")
}

#[cfg(test)]
mod tests {

    #[test]
    fn paints_only_when_the_stream_is_a_terminal() {
        // `CLICOLOR_FORCE` and `NO_COLOR` are read from the environment, which the tests
        // share; the decision itself is what this pins.
        assert_eq!(super::paint_when(false, "warning:", "93"), "warning:");
        assert_eq!(
            super::paint_when(true, "warning:", "93"),
            "\u{1b}[93mwarning:\u{1b}[0m"
        );
    }
    #[test]
    fn help_of_every_command_that_opens_a_debugger_lists_the_debugger_commands() {
        use clap::CommandFactory;

        let mut cli = super::Cli::command();
        for name in ["trace", "replay", "simulate", "run"] {
            let help = cli
                .find_subcommand_mut(name)
                .expect("subcommand")
                .render_help()
                .to_string();
            for spec in super::COMMANDS {
                assert!(
                    help.contains(&format!("\n  {}", spec.usage)),
                    "`{name} --help` does not list `{}`",
                    spec.usage
                );
            }
            assert!(help.contains("soldb commands <command>"));
        }
        // A command without a debugger says nothing about one; the top level points at the list.
        let profile = cli
            .find_subcommand_mut("profile")
            .expect("subcommand")
            .render_help()
            .to_string();
        assert!(!profile.contains("Debugger commands"));
        assert!(cli.render_help().to_string().contains("soldb commands"));
    }

    #[test]
    fn commands_describes_one_command_by_name_or_alias_and_refuses_an_unknown_one() {
        let args = |command: &str, json| super::CommandsArgs {
            command: Some(command.to_owned()),
            json,
        };
        assert!(super::commands_command(&args("break", false)).is_ok());
        assert!(super::commands_command(&args("b", true)).is_ok());
        let error = super::commands_command(&args("nope", false)).expect_err("unknown command");
        assert!(error.to_string().contains("no debugger command `nope`"));
        assert_eq!(
            super::debugger_help_lines(Some("b")),
            super::debugger_help_lines(Some("break"))
        );
    }

    use soldb_ethdebug::{find_abi_file, parse_event_abis};

    use super::*;
    use serde_json::Value;
    use soldb_ethdebug::{source_range, EthdebugInfo, Instruction};
    use soldb_repl::{BreakpointTarget, SourceBreakpointTarget, StepOutcome};
    use std::collections::BTreeMap;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn temp_dir(label: &str) -> PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system time")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("soldb-cli-main-{label}-{unique}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    fn trace_step(pc: u64, stack: &[&str]) -> soldb_core::TraceStep {
        soldb_core::TraceStep {
            pc,
            op: "JUMPDEST".into(),
            gas: 100,
            gas_cost: 1,
            depth: 0,
            stack: stack
                .iter()
                .map(|value| soldb_core::Word::from(*value))
                .collect(),
            memory: None,
            storage: None,
            error: None,
            snapshot: Default::default(),
        }
    }

    fn transaction_trace(
        input_data: String,
        steps: Vec<soldb_core::TraceStep>,
    ) -> TransactionTrace {
        TransactionTrace {
            tx_hash: Some("0xabc".to_owned()),
            from_addr: "0x1".to_owned(),
            to_addr: Some("0x2".to_owned()),
            value: "0x0".to_owned(),
            input_data,
            gas_used: 100,
            output: "0x".to_owned(),
            success: true,
            error: None,
            debug_trace_available: true,
            contract_address: None,
            backend: Some("debug-rpc".to_owned()),
            capabilities: Default::default(),
            artifacts: Default::default(),
            steps: steps.into(),
        }
    }

    fn simulate_args() -> SimulateArgs {
        SimulateArgs {
            backend: TraceBackendArg::DebugRpc,
            save_replay: None,
            from_addr: "0x1".to_owned(),
            interactive: false,
            commands: Vec::new(),
            batch: false,
            tui: false,
            init: InitArgs::default(),
            save_trace: None,
            contract_address: "0x2".to_owned(),
            function_signature: None,
            function_args: Vec::new(),
            block: None,
            tx_index: None,
            value: "0".to_owned(),
            ethdebug_dir: Vec::new(),
            source_path: Vec::new(),
            contracts: None,
            multi_contract: false,
            rpc_url: "http://localhost:8545".to_owned(),
            json: false,
            raw: false,
            max_steps: 50,
            raw_data: None,
            constructor_args: Vec::new(),
            solc_path: "solc".to_owned(),
            dual_compile: false,
            keep_build: false,
            output_dir: "./out".to_owned(),
            production_dir: "./build/contracts".to_owned(),
            save_config: false,
            verify_version: false,
            no_cache: false,
            cache_dir: ".soldb_cache".to_owned(),
            fork_url: None,
            fork_block: None,
            fork_port: 8545,
            keep_fork: false,
            reuse_fork: false,
            no_snapshot: false,
            cross_env_bridge: None,
            stylus_contracts: None,
        }
    }

    fn list_events_args() -> ListEventsArgs {
        ListEventsArgs {
            tx_hash: "0xabc".to_owned(),
            ethdebug_dir: Vec::new(),
            source_path: Vec::new(),
            contracts: None,
            rpc_url: "http://localhost:8545".to_owned(),
            multi_contract: false,
            json_events: false,
        }
    }

    fn instruction_at(pc: u64, offset: u64, length: u64) -> Instruction {
        Instruction::new(
            pc,
            "JUMPDEST",
            Some(json!({"code": source_range(0, offset, length)})),
        )
    }

    #[test]
    fn source_breakpoints_prefer_the_span_generated_for_the_line() {
        // Three source lines; the statement for line 2 starts at byte 10.
        let source = "contract C {\n  uint x = 1;\n}\n";
        let line_two_offset = source.find("uint").expect("line two statement") as u64;

        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                // The dispatcher preamble solc attributes to the whole contract. Its span
                // intersects every line, so it used to win every source breakpoint.
                instruction_at(2, 0, source.len() as u64),
                instruction_at(4, 0, source.len() as u64),
                // The instruction actually generated for line 2.
                instruction_at(64, line_two_offset, 11),
            ],
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
            state_variables: Vec::new(),
        };
        let debug =
            ContractDebugInfo::new(None, "C", info, BTreeMap::from([(0, source.to_owned())]));

        let mut trace = TransactionTrace {
            tx_hash: None,
            from_addr: "0x1".to_owned(),
            to_addr: None,
            value: "0x0".to_owned(),
            input_data: "0x".to_owned(),
            gas_used: 0,
            output: "0x".to_owned(),
            success: true,
            error: None,
            debug_trace_available: true,
            contract_address: None,
            backend: None,
            capabilities: Default::default(),
            artifacts: Default::default(),
            steps: Default::default(),
        };
        for pc in [2, 4, 64] {
            trace.steps.push(soldb_core::TraceStep {
                pc,
                op: "JUMPDEST".into(),
                gas: 0,
                gas_cost: 0,
                depth: 0,
                stack: Vec::new(),
                memory: None,
                storage: None,
                error: None,
                snapshot: Default::default(),
            });
        }

        let mut state = DebuggerState::new();
        state
            .load_trace(trace)
            .expect("top-level calls must start at different steps");
        state.attach_debug_info(vec![debug]);
        let outcome =
            state.set_breakpoint_target(&BreakpointTarget::SourceLine(SourceBreakpointTarget {
                file: Some("C.sol".to_owned()),
                line: 2,
            }));
        let StepOutcome::BreakpointSet(breakpoint) = outcome else {
            panic!("{outcome:?}");
        };
        assert_eq!(breakpoint.label(), "C.sol:2");
        // The dispatcher steps belong to line 1; only the instruction generated for line 2
        // enters the line.
        assert!(matches!(
            state.continue_execution(),
            StepOutcome::BreakpointHit {
                step: 2,
                pc: 64,
                ..
            }
        ));
    }

    #[test]
    fn shortening_hex_handles_non_ascii_values() {
        // Trace values are whatever the node sent us. Slicing bytes 2..6 panicked when a
        // multi-byte character straddled byte 6.
        assert_eq!(
            shorten_hex("0x\u{20ac}\u{20ac}\u{20ac}\u{20ac}\u{20ac}"),
            "0x\u{20ac}\u{20ac}\u{20ac}\u{20ac}..."
        );
        assert_eq!(shorten_hex("0x1234"), "0x1234");
        assert_eq!(shorten_hex("not hex at all"), "not hex at all");
        assert_eq!(
            shorten_hex("0x00000000000000000000000000000000000000000000000000000000000000ff"),
            "0x0000..."
        );
    }

    #[test]
    fn summary_nests_internal_calls_from_ethdebug_source_metadata() {
        let dir = temp_dir("ethdebug-frames");
        let source = r#"
contract Counter {
    function set(uint256 amount) public {
        helper(amount, amount + 1);
    }

    function helper(uint256 amount, uint256 amount2) internal {
    }
}
"#;
        fs::write(dir.join("Counter.sol"), source).expect("write source");
        fs::write(
            dir.join("ethdebug.json"),
            json!({
                "compilation": {
                    "compiler": {"name": "solc", "version": "0.8.31+commit.test"},
                    "sources": [{"id": 0, "path": "Counter.sol"}]
                }
            })
            .to_string(),
        )
        .expect("write metadata");

        let set_offset = source.find("function set").expect("set offset");
        let helper_offset = source.find("function helper").expect("helper offset");
        fs::write(
            dir.join("Counter_ethdebug-runtime.json"),
            json!({
                "contract": {"name": "Counter"},
                "environment": "runtime",
                "instructions": [
                    {
                        "offset": 10,
                        "operation": {"mnemonic": "JUMPDEST"},
                        "context": {
                            "code": {
                                "source": {"id": 0},
                                "range": {"offset": set_offset, "length": 12}
                            }
                        }
                    },
                    {
                        "offset": 20,
                        "operation": {"mnemonic": "JUMPDEST"},
                        "context": {
                            "code": {
                                "source": {"id": 0},
                                "range": {"offset": helper_offset, "length": 18}
                            }
                        }
                    }
                ]
            })
            .to_string(),
        )
        .expect("write runtime");

        let spec = ResolvedContractSpec {
            address: Some("0x2".to_owned()),
            name: "Counter".to_owned(),
            debug_dir: dir,
            source_paths: Vec::new(),
            code_hash: None,
        };
        let calldata = encode_function_call("set(uint256)", &["4".to_owned()]).expect("calldata");
        let trace = transaction_trace(
            calldata,
            vec![
                // A jump from `set` onto the entry point of `helper`: a call.
                soldb_core::TraceStep {
                    op: "JUMP".into(),
                    ..trace_step(10, &["0x01", "0x02"])
                },
                trace_step(20, &["0xaa", "0xbb", "0x04"]),
            ],
        );

        let index = load_source_index(&spec).expect("load index");
        let map = StepMap::new(&trace, vec![index.debug]);
        let errors = ErrorRegistry::default();
        let lines = call_tree_lines(
            &trace,
            &map,
            &CallTreeContext {
                errors: &errors,
                events: &EventRegistry::default(),
                root_call: None,
                root_name: "Counter",
            },
        );
        // The helper `set` called is nested under it, and its arguments, which no frame
        // of this trace proved the order of, are shown as the entry stack.
        assert_eq!(
            lines,
            [
                "#0 Counter::runtime_dispatcher",
                "#1 set(uint256 amount = 4) at Counter.sol:3",
                "  #2 helper(uint256 amount, uint256 amount2) [internal] at Counter.sol:7",
                "    raw entry stack: [0] 0x00000000000000000000000000000000000000000000000000000000000000aa [1] 0x00000000000000000000000000000000000000000000000000000000000000bb [2] 0x0000000000000000000000000000000000000000000000000000000000000004",
                "  ← the recording ends inside this call",
            ]
        );
    }

    #[test]
    fn loads_legacy_source_maps_for_source_debugging() {
        let dir = temp_dir("legacy-source-debugging");
        let source = "contract Counter {\n    function set(uint256 value) external {}\n}\n";
        let set_offset = source.find("function set").expect("set offset");
        fs::write(dir.join("Counter.sol"), source).expect("write source");
        fs::write(
            dir.join("combined.json"),
            json!({
                "version": "0.8.36+commit.test",
                "sourceList": ["Counter.sol"],
                "contracts": {
                    "Counter.sol:Counter": {
                        "bin-runtime": "60015b",
                        "srcmap-runtime": format!(
                            "0:{}:0:-:0;{set_offset}:12:0",
                            source.len()
                        )
                    }
                }
            })
            .to_string(),
        )
        .expect("write combined JSON");
        let spec = ResolvedContractSpec {
            address: Some("0x2".to_owned()),
            name: "Counter".to_owned(),
            debug_dir: dir,
            source_paths: Vec::new(),
            code_hash: None,
        };

        let index = TraceSourceIndex::load(&spec).expect("load legacy source map");
        assert_eq!(
            index.debug.info.source_info(2),
            Some(("Counter.sol", set_offset as u64, 12))
        );
        // Legacy maps attribute steps to functions like ETHDebug does.
        assert_eq!(
            index
                .debug
                .function_at_pc(2)
                .map(|function| function.name.as_str()),
            Some("set")
        );

        let trace = transaction_trace(
            "0x".to_owned(),
            vec![trace_step(0, &[]), trace_step(2, &[])],
        );
        let mut state = DebuggerState::new();
        state
            .load_trace(trace)
            .expect("top-level calls must start at different steps");
        state.attach_debug_info(vec![index.debug.clone()]);
        let outcome =
            state.set_breakpoint_target(&BreakpointTarget::SourceLine(SourceBreakpointTarget {
                file: Some("Counter.sol".to_owned()),
                line: 2,
            }));
        assert!(
            matches!(&outcome, StepOutcome::BreakpointSet(breakpoint) if breakpoint.label() == "Counter.sol:2"),
            "{outcome:?}"
        );

        fs::write(
            spec.debug_dir.join("ethdebug.json"),
            json!({
                "compilation": {
                    "sources": [{"id": 0, "path": "Counter.sol"}]
                }
            })
            .to_string(),
        )
        .expect("write ETHDebug metadata");
        fs::write(
            spec.debug_dir.join("Counter_ethdebug-runtime.json"),
            json!({
                "instructions": [{
                    "offset": 7,
                    "operation": {"mnemonic": "STOP"},
                    "context": {
                        "code": {
                            "source": {"id": 0},
                            "range": {"offset": 0, "length": 1}
                        }
                    }
                }]
            })
            .to_string(),
        )
        .expect("write ETHDebug program");

        let preferred = TraceSourceIndex::load(&spec).expect("prefer ETHDebug");
        assert!(preferred.debug.info.instruction_at_pc(7).is_some());
        assert!(preferred.debug.info.instruction_at_pc(2).is_none());
    }

    #[test]
    fn decodes_abi_descriptors_from_abi_and_combined_json() {
        let abi_dir = temp_dir("abi");
        fs::write(
            abi_dir.join("Token.abi"),
            r#"[{"type":"function","name":"transfer","inputs":[{"name":"to","type":"address"},{"name":"amount","type":"uint256"}]}]"#,
        )
        .expect("write abi");
        let spec = ResolvedContractSpec {
            address: Some("0x2".to_owned()),
            name: "Token".to_owned(),
            debug_dir: abi_dir,
            source_paths: Vec::new(),
            code_hash: None,
        };
        let calldata = encode_function_call(
            "transfer(address,uint256)",
            &[
                "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266".to_owned(),
                "99".to_owned(),
            ],
        )
        .expect("calldata");
        let descriptor = abi_descriptor_for_calldata(&spec, &calldata).expect("descriptor");
        assert_eq!(descriptor.name, "transfer");
        assert_eq!(
            descriptor.params[0].value,
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"
        );
        assert_eq!(descriptor.params[1].value, "99");

        let combined_dir = temp_dir("combined");
        fs::write(
            combined_dir.join("combined.json"),
            json!({
                "version": "0.8.16+commit.test",
                "contracts": {
                    "Legacy.sol:Legacy": {
                        "abi": [
                            {
                                "type": "function",
                                "name": "set",
                                "inputs": [{"name": "value", "type": "string"}]
                            }
                        ]
                    }
                }
            })
            .to_string(),
        )
        .expect("write combined");
        let legacy = ResolvedContractSpec {
            address: None,
            name: "Legacy".to_owned(),
            debug_dir: combined_dir,
            source_paths: Vec::new(),
            code_hash: None,
        };
        let raw = encode_function_call("set(string)", &["hi".to_owned()]).expect("calldata");
        let descriptor = abi_descriptor_for_calldata(&legacy, &raw).expect("combined descriptor");
        assert_eq!(descriptor.name, "set");
        assert_eq!(descriptor.params[0].name, "value");
        // A dynamic argument is read from where its head word points, not shown as it.
        assert!(!descriptor.params[0].raw);
        assert_eq!(descriptor.params[0].value, "hi");
    }

    #[test]
    fn resolves_contract_specs_from_supported_file_shapes() {
        let dir = temp_dir("contracts");
        let debug_dir = dir.join("debug");
        fs::create_dir_all(&debug_dir).expect("create debug dir");
        fs::write(debug_dir.join("Token.abi"), "[]").expect("write abi");

        let mapping = dir.join("contracts.json");
        fs::write(
            &mapping,
            json!({
                "contracts": [
                    {"address": "0xabc", "name": "Token", "debug_dir": "debug"}
                ]
            })
            .to_string(),
        )
        .expect("write mapping");
        let specs = load_contract_mapping_file(&mapping).expect("mapping");
        assert_eq!(specs[0].address.as_deref(), Some("0xabc"));
        assert_eq!(specs[0].debug_dir, debug_dir);

        let deployment = dir.join("deployment.json");
        fs::write(
            &deployment,
            json!({"address": "0xdef", "contract": "Token"}).to_string(),
        )
        .expect("write deployment");
        let specs = load_deployment_file(&deployment).expect("deployment");
        assert_eq!(specs[0].name, "Token");
        assert_eq!(find_debug_dir_for_contract(&dir, "Token"), dir);
        assert_eq!(infer_contract_name_from_dir(&dir), None);
        assert_eq!(
            infer_contract_name_from_dir(&debug_dir).as_deref(),
            Some("Token")
        );

        let specs = resolve_ethdebug_spec(&format!("0xabc:{}", mapping.display()))
            .expect("resolve with address");
        assert_eq!(specs[0].name, "Token");

        let fallback =
            resolve_ethdebug_spec(&format!("0xmissing:{}", debug_dir.display())).expect("fallback");
        assert_eq!(fallback[0].name, "Token");
        assert_eq!(
            find_abi_file(&debug_dir, "Token").expect("abi path"),
            debug_dir.join("Token.abi")
        );
    }

    #[test]
    fn a_lone_spec_given_for_another_address_does_not_describe_the_root() {
        let spec = |address: Option<&str>| ResolvedContractSpec {
            address: address.map(str::to_owned),
            name: "Callee".to_owned(),
            debug_dir: PathBuf::from("out"),
            source_paths: Vec::new(),
            code_hash: None,
        };
        let callee = "0xD2869042E12a3506100af1D192b5b04D65137941";
        let root = "0x2df9c154fe24d081cfe568645fb4075d725431e0";
        let with_address = [spec(Some(callee))];
        assert!(spec_for_address(&with_address, Some(root)).is_none());
        // Its own address matches whatever the case, and an unknown one contradicts nothing.
        assert!(spec_for_address(&with_address, Some(&callee.to_ascii_lowercase())).is_some());
        assert!(spec_for_address(&with_address, None).is_some());
        // A spec that names no address is for the transaction it was passed with.
        assert!(spec_for_address(&[spec(None)], Some(root)).is_some());
        assert!(spec_for_address(&[spec(None), spec(None)], Some(root)).is_none());
    }

    #[test]
    fn a_spec_that_does_not_resolve_leaves_the_others_loaded() {
        let dir = temp_dir("specs-partial");
        let good = format!("0xabc:Token:{}", dir.display());
        let bad = dir.join("no-artifacts-here").display().to_string();
        let dirs = [good, bad];
        let sources = ["/src".to_owned()];

        assert!(resolve_contract_specs(&dirs, None, &sources).is_err());
        let specs = resolve_contract_specs_reporting(&dirs, None, &sources);
        assert_eq!(specs.len(), 1);
        assert_eq!(specs[0].name, "Token");
        assert_eq!(specs[0].source_paths, [PathBuf::from("/src")]);
    }

    #[test]
    fn events_and_calls_decode_from_a_legacy_combined_json() {
        let abi = json!([
            {"type": "function", "name": "set", "inputs": [{"name": "value", "type": "uint256"}]},
            {"type": "event", "name": "Updated", "inputs": [
                {"name": "value", "type": "uint256", "indexed": false}
            ]}
        ]);
        // solc writes the `abi` as an array; older releases wrote it as a JSON string.
        for (label, abi_entry) in [("array", abi.clone()), ("string", json!(abi.to_string()))] {
            let dir = temp_dir(&format!("combined-abi-{label}"));
            fs::write(
                dir.join("combined.json"),
                json!({"contracts": {"Token.sol:Token": {"abi": abi_entry}}}).to_string(),
            )
            .expect("write combined json");
            let spec = ResolvedContractSpec {
                address: Some("0xabc".to_owned()),
                name: "Token".to_owned(),
                debug_dir: dir,
                source_paths: Vec::new(),
                code_hash: None,
            };

            let calldata = encode_function_call("set(uint256)", &["7".to_owned()]).expect("call");
            let call = abi_descriptor_for_calldata(&spec, &calldata).expect("decoded call");
            assert_eq!(call.name, "set", "{label}");

            let registry = event_registry_for_specs(vec![spec]).expect("registry");
            let event = parse_event_abis(&abi.to_string())
                .expect("events")
                .remove(0);
            let decoded = registry
                .decode_log_from(
                    EventEmitter::Address("0xABC"),
                    &[soldb_ethdebug::event_topic(&event)],
                    &format!("0x{:064x}", 7),
                )
                .expect("decoded event");
            assert_eq!(decoded.event, "Updated", "{label}");
            assert_eq!(decoded.contract_name.as_deref(), Some("Token"), "{label}");
        }
    }

    #[test]
    fn listed_events_are_named_for_the_contract_at_their_address() {
        const DAI: &str = "0x6b175474e89094c44da98b954eedeac495271d0f";
        const DEBT: &str = "0x00000000000000000000000000000000000000d1";
        let transfer = |value: &str| {
            parse_event_abis(&format!(
                r#"[{{"type":"event","name":"Transfer","inputs":[{{"name":"{value}","type":"uint256","indexed":false}}]}}]"#
            ))
            .expect("event abi")
            .remove(0)
        };
        let topic = soldb_ethdebug::event_topic(&transfer("wad"));
        let mut registry = EventRegistry::default();
        for (address, name, value) in [(DAI, "Dai", "wad"), (DEBT, "DebtToken", "value")] {
            registry
                .insert_at(Some(address), Some(name.to_owned()), transfer(value))
                .expect("insert event");
        }
        // One log from each loaded contract, and one from a contract that is not loaded.
        let logs =
            [DAI, DEBT, "0x00000000000000000000000000000000000000ee"].map(|address| RpcLog {
                address: address.to_owned(),
                topics: vec![topic.clone()],
                data: format!("0x{:064x}", 30),
            });

        let output = events_to_json("0xabc", &logs, &registry).expect("events json");
        let document = serde_json::from_str::<serde_json::Value>(&output).expect("json");
        let events = document["events"].as_array().expect("events");
        assert_eq!(events[0]["contract_name"], "Dai");
        assert_eq!(events[0]["datas"][0]["name"], "wad");
        assert_eq!(events[1]["contract_name"], "DebtToken");
        assert_eq!(events[1]["datas"][0]["name"], "value");
        // A borrowed declaration decodes the log and names no contract.
        assert_eq!(events[2]["event"], "Transfer");
        assert_eq!(events[2]["datas"][0]["value"], 30);
        assert!(events[2].get("contract_name").is_none());
    }

    #[test]
    fn event_json_covers_raw_and_decoded_paths() {
        let event = parse_event_abis(
            r#"[{"type":"event","name":"Updated","inputs":[{"name":"value","type":"uint256","indexed":false}]}]"#,
        )
        .expect("event abi")
        .remove(0);
        let topic = soldb_ethdebug::event_topic(&event);
        let mut registry = EventRegistry::default();
        registry
            .insert(Some("Counter".to_owned()), event)
            .expect("insert event");
        let logs = vec![
            RpcLog {
                address: "0x2".to_owned(),
                topics: vec![topic],
                data: format!("0x{:064x}", 42),
            },
            RpcLog {
                address: "0x3".to_owned(),
                topics: vec!["0x1234".to_owned()],
                data: "04".to_owned(),
            },
        ];

        let output = events_to_json("0xabc", &logs, &registry).expect("events json");
        assert!(output.contains("\"event\": \"Updated\""));
        assert!(output.contains("\"value\": 42"));
        assert!(output.contains("\"data\": \"0x04\""));
        let raw_items = raw_event_data_items("0x");
        assert_eq!(raw_items.len(), 1);
        assert_eq!(
            serde_json::to_value(&raw_items[0]).expect("raw item")["value"],
            "0x"
        );

        let mut args = list_events_args();
        assert!(!should_decode_events(&args));
        args.multi_contract = true;
        assert!(should_decode_events(&args));
    }

    #[test]
    fn simulate_and_format_helpers_cover_error_paths() {
        let mut args = simulate_args();
        let view_of =
            |args: &SimulateArgs| SimulationView::for_simulate(args, &args.contract_address);
        assert!(maybe_auto_deploy(&args).expect("auto deploy").is_none());
        assert!(simulate_calldata(&view_of(&args)).is_err());

        args.function_signature = Some("increment(uint256)".to_owned());
        args.function_args = vec!["4".to_owned()];
        let calldata = simulate_calldata(&view_of(&args)).expect("encoded calldata");
        assert!(calldata.starts_with("0x7cf5dab0"));
        assert_eq!(
            simulate_display_function_name(&view_of(&args), &calldata),
            "increment"
        );
        let descriptor =
            simulated_call_descriptor(&view_of(&args), &calldata, "increment").expect("descriptor");
        assert_eq!(descriptor.name, "increment(uint256)");
        assert_eq!(descriptor.params[0].value, "4");
        assert_eq!(
            format_simulated_call(&view_of(&args), "increment"),
            "increment(4)"
        );

        args.raw_data = Some("0x1234".to_owned());
        assert!(simulate_calldata(&view_of(&args)).is_err());
        args.function_signature = None;
        args.function_args.clear();
        assert_eq!(
            simulate_calldata(&view_of(&args)).expect("raw calldata"),
            "0x1234"
        );

        assert!(validate_simulate_value("0x2a").is_ok());
        assert!(validate_simulate_value("42").is_ok());
        assert!(validate_simulate_value("1ether").is_ok());
        assert!(validate_simulate_value("0.1ether").is_ok());
        assert!(validate_simulate_value(".5ether").is_ok());
        assert!(validate_simulate_value("nope").is_err());
        assert!(validate_simulate_value("0.0000000000000000001ether").is_err());
        assert_eq!(normalize_hex("abcd"), "0xabcd");
        assert_eq!(normalize_hex("0xabcd"), "0xabcd");
        assert_eq!(display_json_value(&json!("hello")), "hello");
        assert_eq!(display_json_value(&json!({"a": 1})), "{\"a\":1}");
        assert_eq!(shorten_hex("0x1234567890"), "0x1234...");
        assert_eq!(shorten_hex("0x1234"), "0x1234");
        assert_eq!(format_stack(&[]), dim("[empty]"));
        assert!(format_stack(&[1, 2, 3, 4].map(EvmWord::from)).contains("... +1 more"));
        let word = |hex: &str| EvmWord::parse(hex).expect("word");
        assert_eq!(
            address_of_word(word("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")).as_deref(),
            Some("0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266")
        );
        // An address with leading zero bytes keeps them.
        assert_eq!(
            address_of_word(word("0x1234")).as_deref(),
            Some("0x0000000000000000000000000000000000001234")
        );
        assert!(address_of_word(EvmWord::ZERO).is_none());
    }

    #[test]
    fn metadata_and_summary_helpers_cover_legacy_and_plain_paths() {
        let dir = temp_dir("metadata");
        fs::write(
            dir.join("combined.json"),
            json!({"version": "0.8.16+commit.test", "contracts": {}}).to_string(),
        )
        .expect("write combined");
        let spec = ResolvedContractSpec {
            address: None,
            name: "Legacy".to_owned(),
            debug_dir: dir.clone(),
            source_paths: Vec::new(),
            code_hash: None,
        };
        let metadata = trace_debug_metadata(&spec);
        assert!(metadata.is_legacy);
        assert_eq!(metadata.compiler_version.as_deref(), Some("0.8.16"));

        fs::remove_file(dir.join("combined.json")).expect("remove combined");
        fs::write(
            dir.join("ethdebug.json"),
            json!({
                "compilation": {
                    "compiler": {"version": "0.8.31+commit.test"},
                    "sources": [{"id": 0, "path": "Missing.sol"}]
                }
            })
            .to_string(),
        )
        .expect("write ethdebug");
        let metadata = trace_debug_metadata(&spec);
        assert!(!metadata.is_legacy);
        assert_eq!(metadata.compiler_version.as_deref(), Some("0.8.31"));

        let trace_args = TraceView {
            tx_hash: "0xabc".to_owned(),
            rpc_url: None,
            ethdebug_dir: vec![format!("0x2:Legacy:{}", dir.display())],
            source_path: Vec::new(),
            contracts: None,
            max_steps: 1,
            interactive: false,
            json: false,
            raw: false,
            session: SessionOptions::default(),
            save_trace: None,
        };
        let trace = transaction_trace("0x".to_owned(), vec![trace_step(0, &[])]);
        print_plain_trace_summary(&trace, &ErrorRegistry::default());
        print_raw_trace(&trace, &trace_args);
        assert_eq!(
            trace_contract_name(&trace_args, Some("0x2")).as_deref(),
            Some("Legacy")
        );
    }

    #[test]
    fn decoded_word_helpers_keep_raw_fallbacks() {
        let raw = "0xabcdef120000000000000000000000000000000000000000000000000000000000000020";
        let word = decode_calldata_word(raw, 0, "string").expect("raw word");
        assert!(word.raw);
        assert_eq!(
            word.value,
            "0x0000000000000000000000000000000000000000000000000000000000000020"
        );
        assert_eq!(
            decode_static_word(
                "0000000000000000000000000000000000000000000000000000000000000001",
                "bool"
            )
            .as_deref(),
            Some("true")
        );
        assert_eq!(
            decode_static_word(
                "000000000000000000000000000000000000000000000000000000000000002a",
                "uint256"
            )
            .as_deref(),
            Some("42")
        );
        assert_eq!(
            decode_static_word(
                "000000000000000000000000000000000000000000000000000000000000002a",
                "bytes32"
            )
            .as_deref(),
            Some("0x000000000000000000000000000000000000000000000000000000000000002a")
        );
        assert!(selector_from_calldata("0xxyz").is_none());
        assert_eq!(selector_hex([0xab, 0xcd, 0xef, 0x12]), "abcdef12");
        assert_eq!(
            format_uint_word(&"f".repeat(64)),
            format!("0x{}", "f".repeat(64))
        );
    }

    #[test]
    fn json_printing_reports_serialization_errors() {
        let value: Value = serde_json::from_str(r#"{"ok":true}"#).expect("json");
        print_json(&value).expect("print json");
        assert!(read_json_file(Path::new("/definitely/missing/file.json")).is_err());
    }
}
