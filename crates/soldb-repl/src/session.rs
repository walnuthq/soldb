//! A debugging session: commands in, [`Output`] out.
//!
//! The session owns the [`DebuggerState`] and answers every command with data, never
//! text, so the terminal REPL, the full-screen view, an editor, and a script all run
//! the same commands and see the same answers. What is said once a session — that
//! locals are inferred, that frame arguments are read off the stack — is remembered
//! here, so it is said once whichever frontend asks first.

use soldb_core::encode_hex;
use soldb_debugger::{
    state_value, state_variables, CallExit, CallKind, CallValue, ChainStorage, DebugValue,
    DebugValueStatus, DebugVariable, EventEmitter, FormatterAnswer, FormatterCommand, Formatters,
    PlacedLog, Rendered, StateSource, StateVariable, StorageWords, ValueFormat, ValueFormatter,
    INFERRED_LOCALS_WARNING,
};

use crate::command::{command_spec, CommandGroup, COMMANDS};
use crate::response::{
    ArgumentInfo, BreakpointEvent, BreakpointInfo, CallInfo, CallType, CallValueInfo,
    EventArgumentInfo, EventInfo, ExitInfo, FormatterEvent, FormatterInfo, FrameInfo, Level,
    ListedLine, LoadedContract, MemoryInfo, MemoryWord, Output, ResourceInfo, RevertOrigin,
    SlotInfo, StateInfo, StepPosition, StepRangeInfo, Stop, StopLocation, StopReason, ValueStatus,
    VariableInfo,
};
use crate::{
    BreakpointKind, DebuggerCommand, DebuggerInfoCommand, DebuggerState, DisplayMode, StepOutcome,
    VariablesOrigin,
};

/// What `backtrace` says once about arguments read off the stack.
pub const FRAME_ARGUMENTS_WARNING: &str = "frame arguments are read off the stack, not from \
compiler-reported variable locations";

/// The note under [`FRAME_ARGUMENTS_WARNING`].
pub const FRAME_ARGUMENTS_NOTE: &str = "the calling convention was proved from this trace's \
calldata; ETHDebug variable locations will replace this once the compiler emits them";

/// How many lines `list` shows on each side of the current one.
pub const LISTING_RADIUS: u64 = 5;

/// A debugging session over one trace.
pub struct Session {
    state: DebuggerState,
    chain: Option<Box<dyn ChainStorage>>,
    locals_warning_shown: bool,
    arguments_warning_shown: bool,
}

impl std::fmt::Debug for Session {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Session")
            .field("step", &self.state.current_step)
            .field(
                "chain",
                &self.chain.as_ref().map(|chain| chain.label().to_owned()),
            )
            .finish_non_exhaustive()
    }
}

impl Session {
    #[must_use]
    pub fn new(state: DebuggerState) -> Self {
        Self {
            state,
            chain: None,
            locals_warning_shown: false,
            arguments_warning_shown: false,
        }
    }

    /// Reads storage slots the trace never touched from `chain`.
    #[must_use]
    pub fn with_chain(mut self, chain: Option<Box<dyn ChainStorage>>) -> Self {
        self.chain = chain;
        self
    }

    #[must_use]
    pub fn state(&self) -> &DebuggerState {
        &self.state
    }

    pub fn state_mut(&mut self) -> &mut DebuggerState {
        &mut self.state
    }

    /// The storage words known at the current step, read from the chain for slots the
    /// trace never touched when a chain is attached.
    #[must_use]
    pub fn storage_words(&self) -> Option<StorageWords<'_>> {
        self.state.storage_words_with_chain(self.chain.as_deref())
    }

    /// What was loaded: the trace's size and the contracts with sources.
    #[must_use]
    pub fn loaded(&self) -> Output {
        let mut contracts = Vec::<LoadedContract>::new();
        for contract in self.state.step_map().map_or(&[][..], |map| map.contracts()) {
            if contract.info.instructions.is_empty() && contract.source_contents.is_empty() {
                continue;
            }
            let entry = LoadedContract {
                name: contract.name.clone(),
                address: contract.address.clone(),
            };
            if !contracts.contains(&entry) {
                contracts.push(entry);
            }
        }
        Output::Loaded {
            steps: self.state.step_count(),
            contracts,
        }
    }

    /// Where the session is now, as the first stop.
    #[must_use]
    pub fn initial_stop(&self) -> Vec<Output> {
        match self.stop(StopReason::Initial) {
            Some(stop) => vec![Output::Stop(stop)],
            None => vec![message(Level::Warning, "No trace loaded.")],
        }
    }

    /// Runs one command and answers it.
    pub fn execute(&mut self, command: DebuggerCommand) -> Vec<Output> {
        match command {
            DebuggerCommand::Empty => Vec::new(),
            DebuggerCommand::Quit => vec![message(Level::Info, "Exiting debugger."), Output::Quit],
            DebuggerCommand::Tui => vec![Output::Tui],
            DebuggerCommand::Help(topic) => vec![Self::help(topic.as_deref())],
            DebuggerCommand::Mode(None) => vec![message(
                Level::Info,
                format!("Mode: {}", self.state.display_mode.as_str()),
            )],
            DebuggerCommand::Info(DebuggerInfoCommand::Resources { json }) => {
                vec![self.resources(json)]
            }
            DebuggerCommand::Info(DebuggerInfoCommand::Breakpoints) => vec![self.breakpoints()],
            DebuggerCommand::Info(DebuggerInfoCommand::Storage) => vec![self.storage()],
            DebuggerCommand::Info(DebuggerInfoCommand::TransientStorage) => {
                vec![self.transient_storage()]
            }
            DebuggerCommand::Vars => vec![self.variables(None)],
            DebuggerCommand::Print(name) => {
                let name = name.trim();
                if name.is_empty() {
                    vec![message(Level::Warning, "Usage: print <variable>")]
                } else {
                    vec![self.variables(Some(name))]
                }
            }
            DebuggerCommand::PrintAs { format, path } => {
                let path = path.trim();
                match ValueFormat::parse(&format) {
                    Err(reason) => vec![message(Level::Warning, format!("Cannot print: {reason}"))],
                    Ok(_) if path.is_empty() => {
                        vec![message(Level::Warning, "Usage: print/<format> <variable>")]
                    }
                    Ok(format) => vec![self.variables_as(Some(path), Some(&format))],
                }
            }
            DebuggerCommand::Type(Ok(command)) => {
                vec![type_command(self.state.formatters_mut(), command)]
            }
            DebuggerCommand::Type(Err(reason)) => vec![Output::Message {
                level: Level::Warning,
                text: format!("Cannot set the format: {reason}"),
                note: Some("type `help type` for the syntax".to_owned()),
            }],
            DebuggerCommand::Backtrace => vec![self.backtrace()],
            DebuggerCommand::CallTree => vec![self.call_tree()],
            DebuggerCommand::Steps => vec![self.steps()],
            DebuggerCommand::List => vec![self.listing(LISTING_RADIUS)],
            DebuggerCommand::Memory { offset, length } => vec![self.memory(offset, length)],
            DebuggerCommand::Calldata => vec![self.calldata()],
            DebuggerCommand::ReturnData => vec![self.return_data()],
            DebuggerCommand::Stack { limit } => vec![self.stack(limit)],
            DebuggerCommand::Unknown(text) => vec![message(
                Level::Warning,
                format!("Unknown command: {text}; type `help` for the list"),
            )],
            command => {
                let mut outputs = match self.state.apply_command(command) {
                    Some(outcome) => self.outcome(outcome),
                    None => Vec::new(),
                };
                if let Some(note) = self.state.take_note() {
                    match outputs.last_mut() {
                        Some(Output::Stop(stop)) => stop.note = Some(note),
                        _ => outputs.push(Output::Message {
                            level: Level::Note,
                            text: note,
                            note: None,
                        }),
                    }
                }
                outputs
            }
        }
    }

    /// What a movement or breakpoint command did.
    fn outcome(&self, outcome: StepOutcome) -> Vec<Output> {
        let stop = |reason: StopReason| -> Vec<Output> {
            match self.stop(reason) {
                Some(stop) => vec![Output::Stop(stop)],
                None => vec![message(Level::Warning, "No trace loaded.")],
            }
        };
        match outcome {
            StepOutcome::NoTrace => vec![message(Level::Warning, "No trace loaded.")],
            StepOutcome::Moved { .. } => stop(StopReason::Moved),
            StepOutcome::BreakpointHit { breakpoint, .. } => stop(StopReason::Breakpoint {
                id: breakpoint.id,
                label: breakpoint.label(),
            }),
            StepOutcome::AtEnd { .. } => stop(StopReason::End),
            StepOutcome::AtStart { .. } => stop(StopReason::Start),
            StepOutcome::InvalidStep {
                requested,
                max_step,
            } => vec![message(
                Level::Warning,
                match max_step {
                    Some(max_step) => format!("Invalid step {requested}; max step is {max_step}"),
                    None => format!("Invalid step {requested}; trace is empty"),
                },
            )],
            StepOutcome::ModeChanged(mode) => {
                vec![message(Level::Info, format!("Mode: {}", mode.as_str()))]
            }
            StepOutcome::BreakpointSet(breakpoint) => vec![Output::Breakpoint {
                event: BreakpointEvent::Set,
                id: breakpoint.id,
                label: breakpoint.label(),
            }],
            StepOutcome::BreakpointCleared(breakpoint) => vec![Output::Breakpoint {
                event: BreakpointEvent::Cleared,
                id: breakpoint.id,
                label: breakpoint.label(),
            }],
            StepOutcome::BreakpointMissing(label) => vec![message(
                Level::Warning,
                format!("No breakpoint set at {label}"),
            )],
            StepOutcome::BreakpointError(text) => vec![message(
                Level::Warning,
                format!("Could not set breakpoint: {text}"),
            )],
        }
    }

    /// The current step as a stop, or `None` without a trace.
    #[must_use]
    pub fn stop(&self, reason: StopReason) -> Option<Stop> {
        let step = self.state.current_step_data()?;
        let location = self.state.location().map(|location| StopLocation {
            text: self
                .state
                .step_map()
                .and_then(|map| map.contracts().get(location.key.contract))
                .and_then(|contract| contract.line_text(location.key.source_id, location.line))
                .map(str::to_owned),
            path: location.path,
            line: location.line,
            function: location.function_name,
            generated: location.generated,
        });
        let address = self
            .state
            .step_map()
            .and_then(|map| map.executing_address(self.state.current_step))
            .map(str::to_owned);
        let stack = (self.state.display_mode == DisplayMode::Assembly).then(|| {
            step.stack()
                .iter()
                .rev()
                .map(|word| word.to_string())
                .collect()
        });
        Some(Stop {
            reason,
            step: self.state.current_step,
            last_step: self.state.step_count().saturating_sub(1),
            pc: step.pc(),
            op: step.mnemonic().to_owned(),
            gas: step.gas(),
            location,
            address,
            has_source: self.state.has_source(),
            stack,
            note: None,
            revert: self.state.revert_reason(),
        })
    }

    #[must_use]
    pub fn breakpoints(&self) -> Output {
        Output::Breakpoints {
            breakpoints: self
                .state
                .breakpoints()
                .iter()
                .map(|breakpoint| BreakpointInfo {
                    id: breakpoint.id,
                    label: breakpoint.label(),
                })
                .collect(),
        }
    }

    /// The call structure at the current step, innermost frame first.
    pub fn backtrace(&mut self) -> Output {
        let frames = self.state.frames();
        if frames.is_empty() {
            return message(Level::Warning, "No trace loaded.");
        }
        let show_warning = !self.arguments_warning_shown
            && frames
                .iter()
                .any(|frame| !frame.arguments.is_empty() && !frame.arguments_from_calldata);
        let (warning, note) = if show_warning {
            self.arguments_warning_shown = true;
            (
                Some(FRAME_ARGUMENTS_WARNING.to_owned()),
                Some(FRAME_ARGUMENTS_NOTE.to_owned()),
            )
        } else {
            (None, None)
        };
        let words = self.storage_words();
        let current = self.state.contract_name();
        let read = |path: &str| self.read_state(words.as_ref(), path);
        let elsewhere = |path: &str| {
            Err(format!(
                "`{path}` is read only for the contract executing at this step"
            ))
        };
        let frames = frames
            .iter()
            .enumerate()
            .map(|(index, frame)| FrameInfo {
                index,
                name: frame
                    .function_name
                    .clone()
                    .or_else(|| frame.contract_name.clone())
                    .or_else(|| frame.address.clone())
                    .unwrap_or_else(|| "<unknown>".to_owned()),
                arguments: {
                    // A `decimals:@<name>` reads the state of the contract executing now,
                    // which is not the state of another frame's contract.
                    let contract = frame.contract_name.as_deref();
                    let state: &dyn Fn(&str) -> Result<DebugValue, String> =
                        if contract.is_some() && contract == current {
                            &read
                        } else {
                            &elsewhere
                        };
                    let view = self.state.formatters().view(contract, state);
                    frame
                        .arguments
                        .iter()
                        .map(|argument| {
                            let shown = view.render(&argument.name, &argument.value);
                            ArgumentInfo {
                                name: argument.name.clone(),
                                value: shown.text,
                                format: shown.format,
                            }
                        })
                        .collect()
                },
                location: frame
                    .location
                    .as_ref()
                    .map(|location| format!("{}:{}", location.path, location.line)),
                address: (frame.external && frame.function_name.is_some())
                    .then(|| frame.address.clone())
                    .flatten(),
                step: frame.step,
                pc: frame.pc,
                kind: frame.kind.clone(),
            })
            .collect();
        Output::Backtrace {
            warning,
            note,
            frames,
        }
    }

    /// Every call of the trace in the order entered, whatever the current step.
    ///
    /// The calls, their arguments, and their results are the ones a summary's
    /// `Call Stack:` block words, from the same reading of the trace; the frames are the
    /// ones `backtrace` shows at any step inside them. Values are shown as that block
    /// shows them, before any `type format` of the session.
    #[must_use]
    pub fn call_tree(&self) -> Output {
        let (Some(trace), Some(map)) = (self.state.trace(), self.state.step_map()) else {
            return message(Level::Warning, "No trace loaded.");
        };
        let tree = map.decoded_call_tree(trace);
        let event = |index: &usize| self.event_info(&tree.logs[*index]);
        let calls = tree
            .nodes
            .iter()
            .zip(&tree.calls)
            .enumerate()
            .map(|(index, (node, call))| {
                let external = call.kind.external();
                // An external call is named by the function its calldata selected; a
                // frame by the one it ran.
                let declared = if external {
                    call.selected
                        .and_then(|selected| tree.source_function(map, selected))
                } else {
                    tree.source_function(map, index)
                };
                let selector = call
                    .input
                    .as_deref()
                    .and_then(|input| input.trim_start_matches("0x").get(..8))
                    .filter(|selector| selector.bytes().all(|byte| byte.is_ascii_hexdigit()))
                    .map(|selector| format!("0x{}", selector.to_ascii_lowercase()));
                CallInfo {
                    index,
                    parent: node.parent,
                    first_step: node.frame.entry_step,
                    last_step: node.end_step,
                    call_type: call_type(call.kind),
                    codeless: node.codeless,
                    kind: node.frame.kind.clone(),
                    address: node.frame.address.clone(),
                    contract: node.frame.contract_name.clone(),
                    function: declared
                        .map(|(_, function)| function.name.clone())
                        .or_else(|| {
                            (!external)
                                .then(|| node.frame.function_name.clone())
                                .flatten()
                        }),
                    declared: declared.and_then(|(contract, function)| {
                        let path = contract.source_path(function.source_id)?;
                        Some(format!("{path}:{}", function.declaration_line))
                    }),
                    selector,
                    selected: call.selected,
                    value: call.value.clone(),
                    input: call.input.clone(),
                    arguments: call.arguments.iter().map(call_value).collect(),
                    returns: call.returns.iter().map(call_value).collect(),
                    exit: call.exit.as_ref().map(|exit| match exit {
                        CallExit::Returned(data) => ExitInfo::Returned { data: data.clone() },
                        CallExit::Reverted(data) => ExitInfo::Reverted {
                            decoded: data
                                .as_deref()
                                .and_then(|data| self.state.decode_error(data)),
                            data: data.clone(),
                        },
                        CallExit::Failed(error) => ExitInfo::Failed {
                            error: error.clone(),
                        },
                        CallExit::Unfinished => ExitInfo::Unfinished,
                    }),
                    events: call.logs.iter().map(event).collect(),
                }
            })
            .collect();
        Output::CallTree {
            calls,
            unplaced_events: tree.unplaced_logs.iter().map(event).collect(),
            revert_origin: tree.revert_origin.map(|step| RevertOrigin {
                step,
                call: tree.revert_call,
                location: map
                    .location(step)
                    .map(|location| format!("{}:{}", location.path, location.line)),
            }),
        }
    }

    /// A log as `calltree` lists it, decoded when a loaded contract declares its event.
    fn event_info(&self, placed: &PlacedLog) -> EventInfo {
        let log = &placed.log;
        let emitter = self
            .state
            .step_map()
            .map_or(EventEmitter::Address(&log.address), |map| {
                map.log_emitter(placed)
            });
        let decoded = self.state.decode_event(emitter, &log.topics, &log.data);
        let (name, contract, signature, arguments) = match decoded {
            Some(decoded) => (
                Some(decoded.event),
                decoded.contract_name,
                Some(decoded.signature),
                decoded
                    .args
                    .into_iter()
                    .map(|argument| EventArgumentInfo {
                        name: argument.name,
                        ty: argument.ty,
                        value: match argument.value {
                            serde_json::Value::String(text) => text,
                            other => other.to_string(),
                        },
                    })
                    .collect(),
            ),
            None => (None, None, None, Vec::new()),
        };
        EventInfo {
            index: log.index,
            step: placed.step,
            address: log.address.clone(),
            topics: log.topics.clone(),
            data: log.data.clone(),
            reverted: placed.reverted,
            name,
            contract,
            signature,
            arguments,
        }
    }

    /// The call and the source location of every step, in runs of consecutive steps that
    /// share both, whatever the current step.
    ///
    /// A range's call is the index `calltree` gives it, and its location is the one a
    /// stop at any of its steps reports.
    #[must_use]
    pub fn steps(&self) -> Output {
        let (Some(trace), Some(map)) = (self.state.trace(), self.state.step_map()) else {
            return message(Level::Warning, "No trace loaded.");
        };
        let ranges = map.step_ranges(&map.call_tree(trace));
        Output::Steps {
            steps: map.step_count(),
            locations: ranges
                .locations
                .into_iter()
                .map(|location| StepPosition {
                    path: location.path,
                    line: location.line,
                    function: location.function_name,
                    generated: location.generated,
                    offset: location.offset,
                    length: location.length,
                })
                .collect(),
            ranges: ranges
                .ranges
                .into_iter()
                .map(|range| StepRangeInfo {
                    first: range.first,
                    last: range.last,
                    call: range.call,
                    location: range.location,
                })
                .collect(),
        }
    }

    /// `radius` lines of source on each side of the current step's line.
    #[must_use]
    pub fn listing(&self, radius: u64) -> Output {
        let Some(listing) = self.state.source_listing(radius) else {
            return if self.state.has_source() {
                message(Level::Warning, "No source for this step.")
            } else {
                message(
                    Level::Warning,
                    "Cannot list source: no ETHDebug metadata is loaded; start the session with \
                     `--ethdebug-dir <address>:<contract>:<dir>`",
                )
            };
        };
        Output::Listing {
            path: listing.path,
            current_line: listing.current_line,
            lines: listing
                .lines
                .into_iter()
                .map(|(line, text)| ListedLine {
                    line,
                    text,
                    current: line == listing.current_line,
                })
                .collect(),
        }
    }

    /// Memory at the current step in 32-byte words, the whole of it or one range.
    #[must_use]
    pub fn memory(&self, offset: Option<u64>, length: Option<u64>) -> Output {
        let Some(step) = self.state.current_step_data() else {
            return message(Level::Warning, "No trace loaded.");
        };
        let Some(memory) = step.memory() else {
            let captured = self
                .state
                .trace()
                .is_some_and(|trace| trace.capabilities.memory);
            return if captured {
                message(Level::Info, "Memory is empty at this step.")
            } else {
                message(Level::Warning, "Memory was not captured by this backend.")
            };
        };
        if memory.is_empty() {
            return message(Level::Info, "Memory is empty at this step.");
        }
        let total = memory.len();
        let start = usize::try_from(offset.unwrap_or(0)).unwrap_or(usize::MAX);
        if start >= total {
            return message(
                Level::Warning,
                format!("Nothing to show: memory is {total} bytes; offset {start} is past the end"),
            );
        }
        let end = length
            .and_then(|length| usize::try_from(length).ok())
            .and_then(|length| start.checked_add(length))
            .map_or(total, |end| end.min(total));
        let words = memory[start..end]
            .chunks(32)
            .enumerate()
            .map(|(index, word)| MemoryWord {
                offset: start + index * 32,
                hex: encode_hex(word),
            })
            .collect();
        Output::Memory(MemoryInfo {
            total,
            start,
            end,
            words,
        })
    }

    /// Every slot whose value is known at the current step: what the transaction has read
    /// or written so far in this frame's storage.
    #[must_use]
    pub fn storage(&self) -> Output {
        let Some(step) = self.state.current_step_data() else {
            return message(Level::Warning, "No trace loaded.");
        };
        let captured = self
            .state
            .trace()
            .is_some_and(|trace| trace.capabilities.storage);
        if !captured {
            return message(
                Level::Warning,
                "Storage was not captured by this backend; no per-step storage was recorded.",
            );
        }
        let known = self
            .state
            .storage_words()
            .map(|words| words.known())
            .unwrap_or_default();
        // The slots this step itself changed, so a stop at an `SSTORE` shows what moved.
        let changed = step.storage_diff();
        let slots = known
            .into_iter()
            .map(|(slot, value)| {
                let slot = soldb_debugger::short_hex(&slot);
                let was = changed
                    .iter()
                    .find(|(candidate, _)| normalize_storage_slot(candidate) == slot)
                    .map(|(_, change)| change.before.clone().unwrap_or_else(|| "0x0".to_owned()));
                SlotInfo {
                    slot,
                    value: soldb_debugger::short_hex(&value),
                    was,
                }
            })
            .collect();
        Output::Storage {
            address: self.state.storage_address().map(str::to_owned),
            slots,
        }
    }

    /// Every transient storage slot whose value is known at the current step.
    #[must_use]
    pub fn transient_storage(&self) -> Output {
        if self.state.current_step_data().is_none() {
            return message(Level::Warning, "No trace loaded.");
        }
        let captured = self
            .state
            .trace()
            .is_some_and(|trace| trace.capabilities.transient_storage);
        if !captured {
            return message(
                Level::Warning,
                "Transient storage is not in this trace; it was recorded without `TLOAD` and `TSTORE` values.",
            );
        }
        let (Some(words), Some(address)) =
            (self.state.transient_words(), self.state.storage_address())
        else {
            return message(
                Level::Warning,
                "Transient storage unavailable: this frame's storage belongs to no known account.",
            );
        };
        let slots = words
            .known()
            .into_iter()
            .map(|(slot, value)| SlotInfo {
                slot: soldb_debugger::short_hex(&slot),
                value: soldb_debugger::short_hex(&value),
                was: None,
            })
            .collect();
        Output::TransientStorage {
            address: Some(address.to_owned()),
            slots,
        }
    }

    /// The return data buffer at the current step.
    #[must_use]
    pub fn return_data(&self) -> Output {
        let Some(step) = self.state.current_step_data() else {
            return message(Level::Warning, "No trace loaded.");
        };
        let captured = self
            .state
            .trace()
            .is_some_and(|trace| trace.capabilities.return_data);
        if !captured {
            return message(
                Level::Warning,
                "Return data is not in this trace; the backend did not record it per step.",
            );
        }
        let data = format!("0x{}", step.return_data().unwrap_or_default());
        let decoded = self.state.decode_error(&data);
        Output::ReturnData {
            bytes: (data.len() - 2) / 2,
            data,
            decoded,
        }
    }

    #[must_use]
    pub fn calldata(&self) -> Output {
        if self.state.trace().is_none() {
            return message(Level::Warning, "No trace loaded.");
        }
        match self.state.calldata() {
            Some(data) => Output::Calldata {
                bytes: data.trim_start_matches("0x").len() / 2,
                data,
            },
            None => message(
                Level::Warning,
                "Calldata for this frame was not recorded by the backend; only the root frame's \
                 is known.",
            ),
        }
    }

    /// The stack at the current step, all of it or the top `limit` words.
    #[must_use]
    pub fn stack(&self, limit: Option<usize>) -> Output {
        let Some(step) = self.state.current_step_data() else {
            return message(Level::Warning, "No trace loaded.");
        };
        let words = step
            .stack()
            .iter()
            .map(|word| word.to_string())
            .collect::<Vec<_>>();
        let shown = limit.map_or(words.len(), |limit| limit.min(words.len()));
        Output::Stack { words, shown }
    }

    /// The variables in scope at the current step, or the one named by `filter`, which
    /// may be a path into a local or a state variable.
    pub fn variables(&mut self, filter: Option<&str>) -> Output {
        self.variables_as(filter, None)
    }

    /// A state variable of the contract executing, as a `decimals:@<name>` format reads
    /// it, or why it cannot be read.
    fn read_state(
        &self,
        words: Option<&StorageWords<'_>>,
        path: &str,
    ) -> Result<DebugValue, String> {
        let Some(layout) = self.state.storage_layout() else {
            return Err("no storage layout is loaded".to_owned());
        };
        let Some(words) = words else {
            return Err("no storage was recorded".to_owned());
        };
        state_value(layout, words, path).map(|variable| variable.value)
    }

    /// [`Session::variables`], with every number written in `format` when one is given.
    fn variables_as(&mut self, filter: Option<&str>, format: Option<&ValueFormat>) -> Output {
        let Some(step) = self.state.current_step_data() else {
            return message(Level::Warning, "Cannot read variables: no trace is loaded");
        };
        let pc = step.pc();
        // No contract sources loaded at all: the same "load debug info" answer `list`
        // gives, rather than a per-step "no variables here".
        let no_metadata = self.state.step_map().is_none_or(|map| {
            map.contracts()
                .iter()
                .all(|c| c.info.instructions.is_empty())
        });
        if no_metadata {
            return message(
                Level::Warning,
                "Cannot read variables: no ETHDebug metadata is loaded; start the session with \
                 `--ethdebug-dir <address>:<contract>:<dir>`",
            );
        }
        let variables = self.state.variables();
        let warning = match &variables {
            Ok(step_variables)
                if step_variables.origin == VariablesOrigin::Inferred
                    && !self.locals_warning_shown =>
            {
                self.locals_warning_shown = true;
                Some(INFERRED_LOCALS_WARNING.to_owned())
            }
            _ => None,
        };
        let (locals, unavailable) = match variables {
            Ok(step_variables) => (step_variables.variables, None),
            Err(reason) => (Vec::new(), Some(reason)),
        };
        let words = self.storage_words();
        let layout = self.state.storage_layout();
        let chain_label = words.as_ref().and_then(StorageWords::chain_label);
        let transient_words = self.state.transient_words();
        let transient_layout = self.state.transient_storage_layout();
        let read = |path: &str| self.read_state(words.as_ref(), path);
        let view = self
            .state
            .formatters()
            .view(self.state.contract_name(), &read);
        let shown = Shown { view, format };

        if let Some(name) = filter {
            if let Some(variable) = locals.iter().find(|variable| variable.name == name) {
                return Output::Variable {
                    warning,
                    variable: local_info(variable, &shown),
                };
            }
            // A path through a local: `item.tags[1]`, `stored.owners[0xabc]`, `blob.length`.
            match self.state.local_path(name) {
                Some(Ok(variable)) => {
                    return Output::Variable {
                        warning,
                        variable: local_info(&variable, &shown),
                    }
                }
                Some(Err(reason)) => {
                    return message(Level::Warning, format!("Cannot read variable: {reason}"))
                }
                None => {}
            }
            // Names are unique across both spaces, so a transient variable is found by name.
            if let (Some(transient_layout), Some(transient_words)) =
                (transient_layout, transient_words.as_ref())
            {
                if let Ok(variable) = state_value(transient_layout, transient_words, name) {
                    return Output::Variable {
                        warning,
                        variable: transient_info(&variable, &shown),
                    };
                }
            }
            let (Some(layout), Some(words)) = (layout, words.as_ref()) else {
                return message(
                    Level::Warning,
                    format!(
                        "No such variable: `{name}` is not in scope at PC {pc}; state variables \
                         need a storage layout, compile with `--storage-layout`"
                    ),
                );
            };
            return match state_value(layout, words, name) {
                Ok(variable) => Output::Variable {
                    warning,
                    variable: state_info(&variable, chain_label, &shown),
                },
                Err(error) => Output::Message {
                    level: Level::Warning,
                    text: format!("No such variable: `{name}` is not in scope at PC {pc}; {error}"),
                    note: unavailable.map(|reason| {
                        format!(
                            "locals are unavailable here: {reason}, so a local of that name \
                             cannot be looked up"
                        )
                    }),
                },
            };
        }

        let state = match (layout, words.as_ref()) {
            (Some(layout), _) if layout.variables.is_empty() => StateInfo::None,
            (Some(layout), Some(words)) => StateInfo::Variables {
                variables: state_variables(layout, words)
                    .iter()
                    .map(|variable| state_info(variable, chain_label, &shown))
                    .collect(),
            },
            (Some(_), None) => StateInfo::NoStorage,
            (None, _) => StateInfo::NoLayout,
        };
        let transient = match (transient_layout, transient_words.as_ref()) {
            (Some(layout), Some(words)) => state_variables(layout, words)
                .iter()
                .map(|variable| transient_info(variable, &shown))
                .collect(),
            _ => Vec::new(),
        };
        Output::Variables {
            warning,
            pc,
            locals: locals
                .iter()
                .map(|variable| local_info(variable, &shown))
                .collect(),
            unavailable,
            state,
            transient,
        }
    }

    /// The contracts whose debug resources are loaded.
    #[must_use]
    pub fn resources(&self, json: bool) -> Output {
        let contracts = self
            .state
            .step_map()
            .map_or(&[][..], |map| map.contracts())
            .iter()
            .filter(|contract| !contract.info.instructions.is_empty())
            .map(|contract| ResourceInfo {
                name: contract.name.clone(),
                address: contract.address.clone(),
                environment: contract.info.environment.clone(),
                sources: contract.info.sources.values().cloned().collect(),
            })
            .collect();
        Output::Resources { contracts, json }
    }

    /// The command list, or one command's details.
    #[must_use]
    pub fn help(topic: Option<&str>) -> Output {
        let lines = match topic.map(str::trim).filter(|topic| !topic.is_empty()) {
            Some(topic) => match command_spec(topic) {
                Some(spec) => {
                    let mut lines = vec![format!("{}  {}", spec.usage, spec.summary)];
                    if !spec.aliases.is_empty() {
                        lines.push(format!("aliases: {}", spec.aliases.join(", ")));
                    }
                    lines.extend(spec.details.iter().map(|line| (*line).to_owned()));
                    lines
                }
                None => vec![format!("No help for `{topic}`; type `help` for the list")],
            },
            None => {
                let width = COMMANDS
                    .iter()
                    .map(|spec| spec.usage.len())
                    .max()
                    .unwrap_or(0);
                let mut lines = Vec::new();
                for group in CommandGroup::ALL {
                    lines.push(format!("{}:", group.title()));
                    for spec in COMMANDS.iter().filter(|spec| spec.group == group) {
                        lines.push(format!(
                            "  {:<width$}  {}",
                            spec.usage,
                            spec.summary,
                            width = width
                        ));
                    }
                }
                lines.push("Aliases: n s ni fin c | rn rs rni rfin rc | b d i | bt l mem | p | h q; `help <command>` says more.".to_owned());
                lines
            }
        };
        Output::Help { lines }
    }
}

/// Runs a `type format` or `type summary` command against a session's formatters.
pub fn type_command(formatters: &mut Formatters, command: FormatterCommand) -> Output {
    match formatters.run(command) {
        Ok(FormatterAnswer::Added { kind, id, label }) => Output::Formatter {
            event: FormatterEvent::Added,
            formatter: kind,
            id,
            label,
        },
        Ok(FormatterAnswer::Deleted { kind, id }) => Output::Formatter {
            event: FormatterEvent::Deleted,
            formatter: kind,
            id,
            label: String::new(),
        },
        Ok(FormatterAnswer::Listed { kind, rules }) => Output::Formatters {
            formatter: kind,
            rules: rules
                .into_iter()
                .map(|(id, label)| FormatterInfo { id, label })
                .collect(),
        },
        Ok(FormatterAnswer::Cleared { kind, count }) => {
            message(Level::Info, format!("Deleted {}", kind.counted(count)))
        }
        Err(reason) => message(Level::Warning, reason),
    }
}

/// How a command shows values: through the session's formats, or with every number in
/// one format, as `print/<format>` asks.
struct Shown<'a> {
    view: ValueFormatter<'a>,
    format: Option<&'a ValueFormat>,
}

impl Shown<'_> {
    fn value(&self, name: &str, value: &DebugValue) -> Rendered {
        match self.format {
            Some(format) => self.view.render_as(value, format),
            None => self.view.render(name, value),
        }
    }
}

fn message(level: Level, text: impl Into<String>) -> Output {
    Output::Message {
        level,
        text: text.into(),
        note: None,
    }
}

fn status(status: DebugValueStatus) -> ValueStatus {
    match status {
        DebugValueStatus::Decoded => ValueStatus::Decoded,
        DebugValueStatus::Raw => ValueStatus::Raw,
        DebugValueStatus::Unavailable => ValueStatus::Unavailable,
    }
}

fn call_type(kind: CallKind) -> CallType {
    match kind {
        CallKind::Call => CallType::Call,
        CallKind::StaticCall => CallType::StaticCall,
        CallKind::DelegateCall => CallType::DelegateCall,
        CallKind::CallCode => CallType::CallCode,
        CallKind::Create => CallType::Create,
        CallKind::Create2 => CallType::Create2,
        CallKind::Internal => CallType::Internal,
        CallKind::Modifier => CallType::Modifier,
        CallKind::Inlined => CallType::Inlined,
    }
}

fn call_value(value: &CallValue) -> CallValueInfo {
    CallValueInfo {
        name: value.name.clone(),
        ty: value.ty.clone(),
        // A value that could not be read is said by its status, not by a placeholder.
        value: (value.status != DebugValueStatus::Unavailable)
            .then(|| value.value.clone())
            .flatten(),
        status: status(value.status),
    }
}

/// A local, parameter, or return value with the stack slot it was read from, or without
/// one when it could not be read.
fn local_info(variable: &DebugVariable, shown: &Shown<'_>) -> VariableInfo {
    let rendered = shown.value(&variable.name, &variable.value);
    VariableInfo {
        name: variable.name.clone(),
        ty: variable.ty.clone(),
        value: rendered.text,
        format: rendered.format,
        raw: variable.value.raw.clone(),
        status: status(variable.value.status),
        place: (variable.value.status != DebugValueStatus::Unavailable)
            .then(|| format!("{}+{}", variable.location.kind, variable.location.offset)),
    }
}

fn state_info(
    variable: &StateVariable,
    chain_label: Option<&str>,
    shown: &Shown<'_>,
) -> VariableInfo {
    let mut place = if variable.offset == 0 {
        format!("slot {}", variable.slot)
    } else {
        format!("slot {} + {}", variable.slot, variable.offset)
    };
    if variable.source == StateSource::Chain {
        place.push_str(&format!(", from {}", chain_label.unwrap_or("the chain")));
    }
    let rendered = shown.value(&variable.name, &variable.value);
    VariableInfo {
        name: variable.name.clone(),
        ty: variable.ty.clone(),
        value: rendered.text,
        format: rendered.format,
        raw: variable.value.raw.clone(),
        status: status(variable.value.status),
        place: Some(place),
    }
}

/// A `transient` state variable, its place marked so it is not read as a storage slot.
fn transient_info(variable: &StateVariable, shown: &Shown<'_>) -> VariableInfo {
    let place = if variable.offset == 0 {
        format!("transient slot {}", variable.slot)
    } else {
        format!("transient slot {} + {}", variable.slot, variable.offset)
    };
    VariableInfo {
        place: Some(place),
        ..state_info(variable, None, shown)
    }
}

/// A recorded slot the way `storage` prints it: `0x`-prefixed, no leading zeros.
fn normalize_storage_slot(slot: &str) -> String {
    let digits = slot.trim_start_matches("0x").trim_start_matches('0');
    if digits.is_empty() {
        "0x0".to_owned()
    } else {
        format!("0x{}", digits.to_ascii_lowercase())
    }
}

/// Whether a breakpoint stops on a source line, for a view that marks lines.
#[must_use]
pub fn breakpoint_lines(state: &DebuggerState) -> Vec<(String, u64)> {
    state
        .breakpoints()
        .iter()
        .flat_map(|breakpoint| match &breakpoint.kind {
            BreakpointKind::Line(lines) => lines
                .iter()
                .map(|line| (line.path.clone(), line.key.line))
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use serde_json::json;

    use soldb_core::{Bytes, StepSnapshot, TraceStep, TransactionTrace};
    use soldb_debugger::{error_abis, event_abis, ContractDebugInfo};
    use soldb_ethdebug::{
        encode_function_call, event_topic, source_range, EthdebugInfo, Instruction,
    };

    use super::Session;
    use crate::response::{Level, Output, StopReason};
    use crate::{DebuggerCommand, DebuggerState, Renderer};

    const SOURCE: &str = "\
contract C {
    function run(uint256 a) public returns (uint256) {
        uint256 f = fee(a);
        return f;
    }
    function fee(uint256 a) internal pure returns (uint256 f) {
        f = a / 100;
    }
}
";
    const ROOT: &str = "0xaaaa000000000000000000000000000000000001";
    const CALLEE: &str = "0xbbbb000000000000000000000000000000000002";
    const ABI: &str = r#"[{"type":"event","name":"Paid","inputs":[]},
        {"type":"error","name":"Short","inputs":[{"name":"by","type":"uint256"}]}]"#;

    /// The span of `needle`, or of the whole function it begins when it is a declaration.
    fn span(needle: &str) -> (u64, u64) {
        let start = SOURCE.find(needle).expect(needle);
        let end = if needle.starts_with("function") {
            start + SOURCE[start..].find("\n    }").expect("function end") + 6
        } else {
            start + needle.len()
        };
        (start as u64, (end - start) as u64)
    }

    fn contract(address: &str) -> ContractDebugInfo {
        let whole = (0, SOURCE.len() as u64);
        let at = |pc: u64, (offset, length): (u64, u64)| {
            Instruction::new(
                pc,
                "JUMPDEST",
                Some(json!({"code": source_range(0, offset, length)})),
            )
        };
        let call_fee = span("uint256 f = fee(a);");
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                at(0, whole),
                at(1, whole),
                at(10, span("function run")),
                at(11, call_fee),
                at(12, call_fee),
                at(13, call_fee),
                at(14, span("return f;")),
                at(15, span("return f;")),
                at(20, span("function fee")),
                at(21, span("f = a / 100;")),
                at(22, span("f = a / 100;")),
            ],
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let abi = serde_json::from_str(ABI).expect("abi");
        ContractDebugInfo::new(
            Some(address),
            "C",
            info,
            BTreeMap::from([(0, SOURCE.to_owned())]),
        )
        .with_errors(error_abis(&abi).expect("errors"))
        .with_events(event_abis(&abi).expect("events"))
    }

    fn step(pc: u64, depth: u64, op: &str, stack: &[&str], memory: &[u8]) -> TraceStep {
        TraceStep::new(
            pc,
            Arc::from(op),
            0,
            0,
            depth,
            None,
            StepSnapshot::new(
                stack.iter().map(|word| Arc::from(*word)).collect(),
                Some(Bytes::copy_from_slice(memory)),
                BTreeMap::new(),
                BTreeMap::new(),
            ),
        )
    }

    fn bytes(hex: &str) -> Vec<u8> {
        hex.trim_start_matches("0x")
            .as_bytes()
            .chunks(2)
            .map(|pair| {
                u8::from_str_radix(std::str::from_utf8(pair).expect("ascii"), 16).expect("hex")
            })
            .collect()
    }

    /// The revert data of `Short(3)`.
    fn short() -> String {
        encode_function_call("Short(uint256)", &["3".to_owned()]).expect("error")
    }

    fn calldata(argument: &str) -> String {
        encode_function_call("run(uint256)", &[argument.to_owned()]).expect("calldata")
    }

    /// `run(100)` calls `fee(100)`, which returns 1, emits `Paid`, then calls `run(7)` on
    /// the callee, which reverts with `Short(3)`; the root passes the revert up.
    fn trace() -> TransactionTrace {
        let events = event_abis(&serde_json::from_str(ABI).expect("abi")).expect("events");
        let topic = event_topic(&events[0]);
        let reason = bytes(&short());
        let size = format!("{:#x}", reason.len());
        let address = format!("0x{}", CALLEE.trim_start_matches("0x"));
        let steps = vec![
            step(0, 1, "PUSH1", &[], &[]),
            step(1, 1, "JUMP", &["0xa"], &[]),
            step(10, 1, "JUMPDEST", &["0x64"], &[]),
            step(11, 1, "PUSH1", &["0x64"], &[]),
            // Into `fee`: the return address, the argument, then the target.
            step(12, 1, "JUMP", &["0x64", "0xd", "0x64", "0x14"], &[]),
            step(20, 1, "JUMPDEST", &["0x64", "0xd", "0x64"], &[]),
            step(21, 1, "DIV", &["0x64", "0xd", "0x64"], &[]),
            step(22, 1, "JUMP", &["0x64", "0x1", "0xd"], &[]),
            step(13, 1, "JUMPDEST", &["0x64", "0x1"], &[]),
            // The topic, the size, and the offset on top.
            step(14, 1, "LOG1", &["0x64", "0x1", &topic, "0x0", "0x0"], &[]),
            step(
                14,
                1,
                "CALL",
                &[
                    "0x64", "0x1", "0x0", "0x0", "0x24", "0x0", "0x5", &address, "0xffff",
                ],
                &bytes(&calldata("7")),
            ),
            step(0, 2, "PUSH1", &[], &[]),
            step(1, 2, "JUMP", &["0xa"], &[]),
            step(10, 2, "JUMPDEST", &["0x7"], &[]),
            step(14, 2, "REVERT", &[&size, "0x0"], &reason),
            step(15, 1, "POP", &["0x64", "0x1", "0x0"], &[]),
            step(15, 1, "REVERT", &[&size, "0x0"], &reason),
        ];
        TransactionTrace {
            tx_hash: None,
            from_addr: "0x1".to_owned(),
            to_addr: Some(ROOT.to_owned()),
            value: "0x0".to_owned(),
            input_data: calldata("100"),
            gas_used: 0,
            output: format!("0x{}", soldb_core::encode_hex(&reason)),
            success: false,
            error: None,
            debug_trace_available: true,
            contract_address: None,
            backend: None,
            capabilities: Default::default(),
            artifacts: Default::default(),
            steps: steps.into(),
        }
    }

    fn session(contracts: Vec<ContractDebugInfo>) -> Session {
        let mut state = DebuggerState::new();
        state
            .load_trace_with_debug_info(trace(), contracts)
            .expect("one top-level call");
        Session::new(state)
    }

    fn answer(session: &mut Session, line: &str) -> Output {
        let mut outputs = session.execute(DebuggerCommand::parse(line));
        assert_eq!(outputs.len(), 1, "{line}");
        outputs.remove(0)
    }

    #[test]
    fn calltree_lists_every_call_with_what_it_was_passed_and_how_it_ended() {
        let mut session = session(vec![contract(ROOT), contract(CALLEE)]);
        let document = serde_json::to_value(answer(&mut session, "calltree")).expect("json");
        assert_eq!(document["kind"], "call_tree");
        let calls = document["calls"].as_array().expect("calls");
        let shape = calls
            .iter()
            .map(|call| {
                (
                    call["call_type"].as_str().expect("type"),
                    call["function"].as_str().expect("function"),
                    call["parent"].as_u64(),
                    call["first_step"].as_u64().expect("first"),
                    call["last_step"].as_u64().expect("last"),
                )
            })
            .collect::<Vec<_>>();
        assert_eq!(
            shape,
            [
                ("call", "run", None, 0, 16),
                ("internal", "run", Some(0), 2, 16),
                ("internal", "fee", Some(1), 5, 7),
                ("call", "run", Some(1), 11, 14),
                ("internal", "run", Some(3), 13, 14),
            ]
        );
        let reason = json!({"status": "reverted", "data": short(), "decoded": "Short(3)"});
        // An internal function: the arguments `backtrace` shows, and what it returned.
        assert_eq!(
            calls[2],
            json!({
                "index": 2, "parent": 1, "first_step": 5, "last_step": 7,
                "call_type": "internal", "address": ROOT, "contract": "C",
                "function": "fee", "declared": "C.sol:6",
                "arguments": [{"name": "a", "ty": "uint256", "value": "100", "status": "decoded"}],
                "returns": [{"name": "f", "ty": "uint256", "value": "1", "status": "decoded"}],
                "exit": {"status": "returned"},
            })
        );
        // An external call: the function its calldata selected, its value, and its end.
        assert_eq!(
            calls[3],
            json!({
                "index": 3, "parent": 1, "first_step": 11, "last_step": 14,
                "call_type": "call", "address": CALLEE, "contract": "C",
                "function": "run", "declared": "C.sol:2",
                "selector": &calldata("7")[..10], "selected": 4, "value": "0x5",
                "input": calldata("7"),
                "arguments": [{"name": "a", "ty": "uint256", "value": "7", "status": "decoded"}],
                "exit": reason,
            })
        );
        assert_eq!(calls[0]["exit"], reason);
        assert_eq!(calls[0]["value"], "0x0");
        // A function that did not return to its caller has no end of its own.
        assert_eq!(calls[4].get("exit"), None);
        // The event is in the frame that emitted it, decoded, and undone by the revert.
        let event = &calls[1]["events"][0];
        assert_eq!(
            (
                &event["name"],
                &event["contract"],
                &event["step"],
                &event["reverted"]
            ),
            (&json!("Paid"), &json!("C"), &json!(9), &json!(true))
        );
        assert_eq!(event["address"], ROOT);
        assert_eq!(event["signature"], "Paid()");
        assert_eq!(calls[0].get("events"), None);
        assert_eq!(document.get("unplaced_events"), None);
        assert_eq!(
            document["revert_origin"],
            json!({"step": 14, "call": 4, "location": "C.sol:4"})
        );
    }

    #[test]
    fn calltree_reads_as_a_tree_on_a_terminal() {
        let mut session = session(vec![contract(ROOT), contract(CALLEE)]);
        let lines = Renderer::new(false).lines(&answer(&mut session, "calls"));
        assert_eq!(
            lines,
            [
                format!("#0 C::run(uint256 a = 100) [call] at C.sol:2 ({ROOT})  steps 0-16"),
                "  #1 run(uint256 a = 100) [internal] at C.sol:2  steps 2-16".to_owned(),
                "    #2 fee(uint256 a = 100) [internal] at C.sol:6  steps 5-7".to_owned(),
                "      ← return (uint256 f = 1)".to_owned(),
                "    C::Paid() [event]  step 9 (reverted)".to_owned(),
                format!(
                    "    #3 C::run(uint256 a = 7) [call] at C.sol:2 ({CALLEE}) value 0x5  steps 11-14"
                ),
                "      #4 run(uint256 a = 7) [internal] at C.sol:2  steps 13-14".to_owned(),
                "        ← revert started here at C.sol:4".to_owned(),
                "      ← revert Short(3)".to_owned(),
                "  ← revert Short(3)".to_owned(),
            ]
        );
    }

    #[test]
    fn calltree_without_debug_info_names_calls_by_address_and_selector() {
        let mut session = session(Vec::new());
        let output = answer(&mut session, "calltree");
        let document = serde_json::to_value(&output).expect("json");
        let calls = document["calls"].as_array().expect("calls");
        assert_eq!(calls.len(), 2);
        for (call, (address, argument)) in calls.iter().zip([(ROOT, "100"), (CALLEE, "7")]) {
            assert_eq!(call["address"], address);
            assert_eq!(call["selector"], calldata(argument)[..10]);
            assert_eq!(call["input"], calldata(argument));
            assert_eq!(call["arguments"], json!([]));
            for unknown in ["contract", "function", "declared", "selected", "returns"] {
                assert_eq!(call.get(unknown), None, "{unknown}");
            }
        }
        // The revert is raw data: no loaded contract declares the error.
        assert_eq!(calls[1]["exit"]["status"], "reverted");
        assert_eq!(calls[1]["exit"].get("decoded"), None);
        // The event is still placed, with its topic for a name.
        assert_eq!(calls[0]["events"][0].get("name"), None);
        let selector = &calldata("7")[..10];
        let lines = Renderer::new(false).lines(&output);
        assert_eq!(
            lines[0],
            format!("#0 {ROOT}::{} [call]  steps 0-16", &calldata("100")[..10])
        );
        assert!(
            lines[1].ends_with("(data = 0x) [event]  step 9 (reverted)"),
            "{}",
            lines[1]
        );
        assert_eq!(
            lines[2],
            format!("  #1 {CALLEE}::{selector} [call] value 0x5  steps 11-14")
        );
        assert_eq!(
            lines[3..],
            [
                "    ← revert started here".to_owned(),
                format!("    ← revert {}", short()),
                format!("  ← revert {}", short()),
            ]
        );
        // Every step is in one of the two calls, and none has a location.
        let steps = serde_json::to_value(answer(&mut session, "steps")).expect("json");
        assert_eq!(
            steps,
            json!({
                "kind": "steps", "steps": 17, "locations": [],
                "ranges": [
                    {"first": 0, "last": 10, "call": 0},
                    {"first": 11, "last": 14, "call": 1},
                    {"first": 15, "last": 16, "call": 0},
                ],
            })
        );
    }

    #[test]
    fn steps_groups_every_step_by_call_and_location() {
        let mut session = session(vec![contract(ROOT), contract(CALLEE)]);
        let output = answer(&mut session, "steps");
        let document = serde_json::to_value(&output).expect("json");
        assert_eq!(document["kind"], "steps");
        assert_eq!(document["steps"], 17);
        let (offset, length) = span("f = a / 100;");
        assert!(document["locations"]
            .as_array()
            .expect("locations")
            .contains(&json!({
                "path": "C.sol", "line": 7, "function": "fee", "generated": false,
                "offset": offset, "length": length,
            })));
        let ranges = document["ranges"].as_array().expect("ranges");
        assert_eq!(
            ranges[0],
            json!({"first": 0, "last": 1, "call": 0, "location": 0})
        );
        // `fee` ran in call 2, between two runs of `run`, which is call 1.
        let calls = ranges
            .iter()
            .map(|range| range["call"].as_u64().expect("call"))
            .collect::<Vec<_>>();
        assert_eq!(calls, [0, 1, 1, 2, 2, 1, 1, 3, 4, 4, 1]);
        let lines = Renderer::new(false).lines(&output);
        assert_eq!(lines[0], "Steps: 17 in 11 ranges");
        assert_eq!(
            lines[1],
            format!(" 0-1   #0    C.sol:1  source 0+{}", SOURCE.len())
        );
        assert_eq!(
            lines[5],
            format!(" 6-7   #2    C.sol:7 in fee  source {offset}+{length}")
        );
    }

    #[test]
    fn every_step_is_where_goto_and_backtrace_say_it_is() {
        for contracts in [vec![contract(ROOT), contract(CALLEE)], vec![contract(ROOT)]] {
            let mut session = session(contracts);
            let Output::Steps {
                steps,
                locations,
                ranges,
            } = answer(&mut session, "steps")
            else {
                panic!("steps answers with its ranges");
            };
            let Output::CallTree { calls, .. } = answer(&mut session, "calltree") else {
                panic!("calltree answers with its calls");
            };
            let mut covered = 0;
            for range in &ranges {
                assert_eq!(range.first, covered, "the ranges are contiguous");
                for step in range.first..=range.last {
                    let stop = match answer(&mut session, &format!("goto {step}")) {
                        Output::Stop(stop) => stop,
                        other => panic!("goto {step} answered {other:?}"),
                    };
                    assert_eq!(stop.step, step);
                    let position = range.location.map(|index| &locations[index]);
                    assert_eq!(position.is_some(), stop.location.is_some(), "step {step}");
                    if let (Some(position), Some(location)) = (position, &stop.location) {
                        assert_eq!(
                            (
                                &position.path,
                                position.line,
                                &position.function,
                                position.generated
                            ),
                            (
                                &location.path,
                                location.line,
                                &location.function,
                                location.generated
                            ),
                            "step {step}"
                        );
                        // The exact range is the instruction's own, on that line.
                        let text = &SOURCE[position.offset as usize..];
                        assert!(position.length as usize <= text.len());
                    }
                    // The call is one of the frames `backtrace` shows at the step, and the
                    // address a stop without source names is the call's.
                    let call = &calls[range.call.expect("every step is in a call")];
                    let frames = session.state().frames();
                    assert!(
                        frames
                            .iter()
                            .any(|frame| frame.entry_step == call.first_step),
                        "step {step}"
                    );
                    assert!(call.first_step <= step && step <= call.last_step);
                    if let Some(address) = &stop.address {
                        assert_eq!(call.address.as_ref(), Some(address), "step {step}");
                    }
                }
                covered = range.last + 1;
            }
            assert_eq!(covered, steps);
        }
    }

    #[test]
    fn the_whole_trace_commands_leave_the_current_step_alone() {
        let mut session = session(vec![contract(ROOT), contract(CALLEE)]);
        let Some(stop) = session.stop(StopReason::Initial) else {
            panic!("a trace is loaded");
        };
        assert_eq!(stop.step, 0);
        answer(&mut session, "goto 6");
        let before = answer(&mut session, "calltree");
        answer(&mut session, "steps");
        assert_eq!(session.state().current_step, 6);
        // The answers are about the trace, not the step: the same from anywhere.
        answer(&mut session, "goto 15");
        assert_eq!(answer(&mut session, "calltree"), before);
        assert_eq!(session.state().current_step, 15);
    }

    #[test]
    fn the_whole_trace_commands_need_a_trace() {
        let mut session = Session::new(DebuggerState::new());
        for line in ["calltree", "steps"] {
            let Output::Message { level, text, .. } = answer(&mut session, line) else {
                panic!("{line} without a trace is a message");
            };
            assert_eq!((level, text.as_str()), (Level::Warning, "No trace loaded."));
        }
        // Both are in the command table, so `help` lists them and explains them.
        for line in ["help calltree", "help steps"] {
            let Output::Help { lines } = answer(&mut session, line) else {
                panic!("{line} is help");
            };
            assert!(lines.len() > 2, "{line}");
        }
    }
}
