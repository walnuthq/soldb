//! What a command answers with, as data.
//!
//! A session never prints. It answers each command with [`Output`] values, which a
//! frontend renders as text ([`crate::Renderer`]), as JSON (every `Output` serializes,
//! one object per item, tagged by `kind`), or into the panes of a full-screen view.
//! The same data reaches the terminal, an editor, and a script, so they cannot
//! disagree about what happened.

use serde::Serialize;

use soldb_debugger::FormatterKind;

/// One item of a command's answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Output {
    /// What was loaded, said once when a session starts.
    Loaded {
        steps: usize,
        /// The contracts whose sources are loaded, name and address.
        contracts: Vec<LoadedContract>,
    },
    /// Where the debugger stopped, and why.
    Stop(Stop),
    /// A one-line message, with an optional note under it.
    Message {
        level: Level,
        text: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
    },
    /// A breakpoint was set or cleared.
    Breakpoint {
        event: BreakpointEvent,
        id: u32,
        label: String,
    },
    Breakpoints {
        breakpoints: Vec<BreakpointInfo>,
    },
    /// A format or a summary was added or deleted.
    Formatter {
        event: FormatterEvent,
        /// Whether it is a format or a summary.
        formatter: FormatterKind,
        id: u32,
        /// What it is and what it applies to, as `type … add` would set it again.
        label: String,
    },
    /// The formats or the summaries set, in the order they were added; of those that
    /// match a value, the last one is used.
    Formatters {
        formatter: FormatterKind,
        rules: Vec<FormatterInfo>,
    },
    Backtrace {
        /// Said once a session, when frames carry arguments read off the stack: a
        /// warning line and the note under it.
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        note: Option<String>,
        frames: Vec<FrameInfo>,
    },
    Listing {
        path: String,
        current_line: u64,
        lines: Vec<ListedLine>,
    },
    Stack {
        /// The whole stack, bottom first: index `i` is what `vars` calls `stack+i`.
        words: Vec<String>,
        /// How many words, from the top, the user asked to see.
        shown: usize,
    },
    Memory(MemoryInfo),
    Storage {
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<String>,
        slots: Vec<SlotInfo>,
    },
    /// The transient storage slots known at a step; every other slot is zero.
    TransientStorage {
        #[serde(skip_serializing_if = "Option::is_none")]
        address: Option<String>,
        slots: Vec<SlotInfo>,
    },
    Calldata {
        bytes: usize,
        data: String,
    },
    /// The return data buffer at a step, `0x`-prefixed.
    ReturnData {
        bytes: usize,
        data: String,
        /// The data decoded as an error, when the backend could.
        #[serde(skip_serializing_if = "Option::is_none")]
        decoded: Option<String>,
    },
    /// The variables in scope, and the state variables.
    Variables {
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
        pc: u64,
        locals: Vec<VariableInfo>,
        /// Why no locals could be read, when none could.
        #[serde(skip_serializing_if = "Option::is_none")]
        unavailable: Option<String>,
        state: StateInfo,
        /// The `transient` state variables, when the contract has a transient layout.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        transient: Vec<VariableInfo>,
    },
    /// One variable, from `print`.
    Variable {
        #[serde(skip_serializing_if = "Option::is_none")]
        warning: Option<String>,
        variable: VariableInfo,
    },
    /// Every call of the trace in the order entered, from `calltree`: the external
    /// calls, the functions and modifiers that ran in them, and the functions the
    /// compiler laid out in line. A call's `index` is its place in `calls`.
    CallTree {
        calls: Vec<CallInfo>,
        /// The logs the backend reported that the recording places in no call.
        #[serde(skip_serializing_if = "Vec::is_empty")]
        unplaced_events: Vec<EventInfo>,
        /// Where the revert of a failed transaction started.
        #[serde(skip_serializing_if = "Option::is_none")]
        revert_origin: Option<RevertOrigin>,
    },
    /// Where every step of the trace is, from `steps`: the call it ran in and its source
    /// location, in runs of consecutive steps that share both.
    Steps {
        /// How many steps the trace has; the ranges cover every one of them, in order.
        steps: usize,
        /// Every distinct location some step is at; a range names one by its index.
        locations: Vec<StepPosition>,
        ranges: Vec<StepRangeInfo>,
    },
    /// The contracts whose debug resources are loaded.
    Resources {
        contracts: Vec<ResourceInfo>,
        /// Whether the user asked for JSON, so a text renderer prints it as such.
        json: bool,
    },
    Help {
        lines: Vec<String>,
    },
    /// The user asked for the full-screen view.
    Tui,
    /// The user asked to leave.
    Quit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Warning,
    /// Something worth knowing about what a command did, said under it.
    Note,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LoadedContract {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// Why the debugger stopped where it did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum StopReason {
    /// The session started here.
    Initial,
    /// A stepping command ended here.
    Moved,
    Breakpoint {
        id: u32,
        label: String,
    },
    /// The end of the recording.
    End,
    /// The start of the recording, reached backward.
    Start,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Stop {
    #[serde(flatten)]
    pub reason: StopReason,
    pub step: usize,
    /// The last step of the recording.
    pub last_step: usize,
    pub pc: u64,
    pub op: String,
    pub gas: u64,
    /// Where the step is in the source, when the loaded sources say.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<StopLocation>,
    /// The address executing, said when there is no source for the step.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// Whether sources are loaded at all, so a step without one can be told from a
    /// session without any.
    pub has_source: bool,
    /// The stack, top first, when the display mode is assembly.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub stack: Option<Vec<String>>,
    /// Something the movement turned up: a condition that could not be evaluated, a
    /// breakpoint that can never be hit.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// The decoded error a `REVERT` step reverts with, when the backend could decode it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub revert: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StopLocation {
    pub path: String,
    pub line: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Compiler-generated code attributed to this line.
    pub generated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BreakpointEvent {
    Set,
    Cleared,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FormatterEvent {
    Added,
    Deleted,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FormatterInfo {
    pub id: u32,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BreakpointInfo {
    pub id: u32,
    pub label: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FrameInfo {
    pub index: usize,
    /// The function, or the contract or address executing.
    pub name: String,
    pub arguments: Vec<ArgumentInfo>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// The address, for an external frame whose function is named.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub step: usize,
    pub pc: u64,
    /// For a root frame, what its top-level call is, when the trace says.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ArgumentInfo {
    pub name: String,
    pub value: String,
    /// The formats or summary the value is written with, when any applied.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ListedLine {
    pub line: u64,
    pub text: String,
    pub current: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryInfo {
    /// The size of memory at the step.
    pub total: usize,
    pub start: usize,
    pub end: usize,
    /// Each word as its offset and its hex.
    pub words: Vec<MemoryWord>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemoryWord {
    pub offset: usize,
    pub hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SlotInfo {
    pub slot: String,
    pub value: String,
    /// The value before this step changed it, when it did.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub was: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VariableInfo {
    pub name: String,
    pub ty: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    pub status: ValueStatus,
    /// Where the value was read from: `stack+2`, `slot 0x0`, `slot 0x1 + 16, from the
    /// chain at block 42`. Absent when the value could not be read.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub place: Option<String>,
    /// The formats or summary `value` is written with, such as `decimals:6`, when any
    /// applied; `raw` is the word either way.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub format: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ValueStatus {
    Decoded,
    Raw,
    Unavailable,
}

/// The state variables at a step, or why there are none to show.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum StateInfo {
    Variables {
        variables: Vec<VariableInfo>,
    },
    /// The contract has a layout that declares no state variables.
    None,
    /// No storage layout is loaded for the contract.
    NoLayout,
    /// The backend recorded no storage to read them from.
    NoStorage,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ResourceInfo {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    pub environment: String,
    pub sources: Vec<String>,
}

/// What a call of the tree is: how the EVM entered it, or what its function is to the
/// frame it ran in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CallType {
    /// A `CALL`, or the transaction's own call.
    Call,
    #[serde(rename = "staticcall")]
    StaticCall,
    #[serde(rename = "delegatecall")]
    DelegateCall,
    #[serde(rename = "callcode")]
    CallCode,
    /// A `CREATE`, or a transaction that deploys.
    Create,
    Create2,
    /// A Solidity function a jump called, or the one an external call's calldata selected.
    Internal,
    /// A modifier, which runs in line around the function that names it.
    Modifier,
    /// Code of a function the compiler laid out in line in its caller: not a call, and
    /// listed once, with no steps of its own, no arguments, and no end.
    Inlined,
}

impl CallType {
    /// The name as it is serialized and shown in brackets.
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

    /// Whether the EVM entered the call, rather than a jump or the compiler's layout.
    #[must_use]
    pub const fn external(self) -> bool {
        !matches!(self, Self::Internal | Self::Modifier | Self::Inlined)
    }
}

/// One call of the tree.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallInfo {
    pub index: usize,
    /// The call that made this one; absent for a top-level call.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent: Option<usize>,
    /// The step the call was entered at. For a call into an account without code, the
    /// call instruction, which is a step of its caller.
    pub first_step: usize,
    /// The last step of the call and of everything it called.
    pub last_step: usize,
    pub call_type: CallType,
    /// True for a call into an account that ran no code, such as a precompile: it has no
    /// steps of its own.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub codeless: bool,
    /// For a top-level call, what it is, when the trace says, as `backtrace` shows it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<String>,
    /// The account whose code ran.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// The contract's name, when its debug info is loaded.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    /// The function: the one an external call's calldata selected, or the one a frame
    /// ran. Absent for code without debug info, which `selector` then names.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Where the function is declared, as `path:line`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared: Option<String>,
    /// The first four bytes of an external call's input.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selector: Option<String>,
    /// For an external call, the index of the function its calldata selected: its only
    /// callee, which a summary's `Call Stack:` shows on the call's own line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub selected: Option<usize>,
    /// The value an external call carried, as `0x` hex. Absent for a `DELEGATECALL` or a
    /// `STATICCALL`, which carry none of their own.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// The input an external call was made with; absent for a creation, and when the
    /// recording does not show it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<String>,
    /// One entry per declared parameter: an external call's are decoded from its
    /// calldata, a function's are the ones `backtrace` shows for its frame. Empty when
    /// the function is unknown.
    pub arguments: Vec<CallValueInfo>,
    /// One entry per declared return value, for a call that returned.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub returns: Vec<CallValueInfo>,
    /// How the call ended. Absent for a function that did not return to its caller: it
    /// ended with the external call it ran in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exit: Option<ExitInfo>,
    /// The events the call emitted itself, in the order emitted.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<EventInfo>,
}

/// An argument or a return value of a call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CallValueInfo {
    /// The declared name; empty for an unnamed return value.
    pub name: String,
    pub ty: String,
    /// Absent when the recording does not prove the value; `status` is then `unavailable`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    /// `raw` when `value` is the word as recorded, because its type is not decoded.
    pub status: ValueStatus,
}

/// How a call ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ExitInfo {
    Returned {
        /// What an external call returned, `0x`-prefixed, when the recording shows it.
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<String>,
    },
    Reverted {
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<String>,
        /// The data decoded as an error, when it is one of Solidity's own or one a loaded
        /// contract declares.
        #[serde(skip_serializing_if = "Option::is_none")]
        decoded: Option<String>,
    },
    /// An exceptional halt, such as running out of gas, as the backend named it.
    Failed { error: String },
    /// The recording ends inside the call.
    Unfinished,
}

/// One log, where it was emitted, and what it says when a loaded ABI declares it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventInfo {
    /// Its place among the logs of the run.
    pub index: usize,
    /// The `LOG` step that emitted it; absent when the recording cannot place it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub step: Option<usize>,
    /// The account that emitted it.
    pub address: String,
    pub topics: Vec<String>,
    pub data: String,
    /// True when a revert undid it.
    pub reverted: bool,
    /// The event's name, when a loaded contract's ABI declares it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// The contract whose ABI declares it.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub arguments: Vec<EventArgumentInfo>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct EventArgumentInfo {
    pub name: String,
    pub ty: String,
    pub value: String,
}

/// Where the revert of a failed transaction started: the innermost call whose revert
/// was passed up unchanged to the top.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RevertOrigin {
    pub step: usize,
    /// The call the step is in.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<usize>,
    /// The step's source position, as `path:line`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
}

/// A source location steps are at: what a stop at any of them reports, with the exact
/// range of the source the instruction was compiled from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StepPosition {
    pub path: String,
    pub line: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub function: Option<String>,
    /// Compiler-generated code attributed to this location.
    pub generated: bool,
    /// The byte offset in the source at `path` where the range begins.
    pub offset: u64,
    /// The length of the range in bytes.
    pub length: u64,
}

/// A run of consecutive steps in one call at one location.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct StepRangeInfo {
    pub first: usize,
    pub last: usize,
    /// The innermost call the steps ran in, as an index into `calltree`'s calls.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub call: Option<usize>,
    /// An index into `locations`; absent for steps without source.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<usize>,
}
