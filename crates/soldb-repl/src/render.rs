//! Text for a terminal, from [`Output`].
//!
//! One line says where the debugger is: the source position, then the step, program
//! counter, opcode, and gas in parentheses, so a person reads the location first and a
//! script finds the numbers in one place. Everything is plain text unless colors are
//! asked for, and nothing is printed twice.

use std::fmt::Write as _;

use soldb_debugger::FormatterKind;

use crate::response::{
    BreakpointEvent, CallInfo, CallType, CallValueInfo, EventInfo, ExitInfo, FormatterEvent, Level,
    Output, RevertOrigin, StateInfo, StepPosition, StepRangeInfo, Stop, StopReason, ValueStatus,
    VariableInfo,
};

/// Renders [`Output`] as lines of text.
#[derive(Debug, Clone, Copy, Default)]
pub struct Renderer {
    /// Whether to color the text with ANSI escapes.
    pub color: bool,
}

impl Renderer {
    #[must_use]
    pub const fn new(color: bool) -> Self {
        Self { color }
    }

    /// The text for one item, each line ended by a newline; empty for items that print
    /// nothing.
    #[must_use]
    pub fn render(&self, output: &Output) -> String {
        let mut text = String::new();
        for line in self.lines(output) {
            text.push_str(&line);
            text.push('\n');
        }
        text
    }

    /// The lines for one item.
    #[must_use]
    pub fn lines(&self, output: &Output) -> Vec<String> {
        match output {
            Output::Loaded { steps, contracts } => {
                let mut lines = vec![format!("Loaded trace with {} steps.", self.number(steps))];
                if contracts.is_empty() {
                    lines.push(self.dim(
                        "No sources matched the executed contracts; stepping is by instruction.",
                    ));
                } else {
                    let listed = contracts
                        .iter()
                        .map(|contract| match &contract.address {
                            Some(address) => {
                                format!("{} ({})", self.name(&contract.name), self.dim(address))
                            }
                            None => self.name(&contract.name),
                        })
                        .collect::<Vec<_>>();
                    lines.push(format!(
                        "{} {}",
                        self.info("Sources loaded for:"),
                        listed.join(", ")
                    ));
                }
                lines
            }
            Output::Stop(stop) => self.stop_lines(stop),
            Output::Message { level, text, note } => {
                let mut lines = vec![match level {
                    Level::Info => self.info_message(text),
                    Level::Warning => self.warning(text),
                    Level::Note => format!("{} {text}", self.warning("Note:")),
                }];
                if let Some(note) = note {
                    lines.push(format!("{} {note}", self.dim("note:")));
                }
                lines
            }
            Output::Breakpoint { event, id, label } => vec![match event {
                BreakpointEvent::Set => format!(
                    "{} {label}",
                    self.success(format!("Breakpoint #{id} set at"))
                ),
                BreakpointEvent::Cleared => format!(
                    "{} {label}",
                    self.info(format!("Breakpoint #{id} cleared at"))
                ),
            }],
            Output::Breakpoints { breakpoints } => {
                if breakpoints.is_empty() {
                    vec![self.dim("No breakpoints set.")]
                } else {
                    breakpoints
                        .iter()
                        .map(|breakpoint| {
                            format!("#{} {}", self.number(breakpoint.id), breakpoint.label)
                        })
                        .collect()
                }
            }
            Output::Formatter {
                event,
                formatter,
                id,
                label,
            } => {
                let title = match formatter {
                    FormatterKind::Format => "Format",
                    FormatterKind::Summary => "Summary",
                };
                vec![match event {
                    FormatterEvent::Added => {
                        format!("{} {label}", self.success(format!("{title} #{id} added:")))
                    }
                    FormatterEvent::Deleted => self.info(format!("{title} #{id} deleted")),
                }]
            }
            Output::Formatters { formatter, rules } => {
                if rules.is_empty() {
                    let noun = formatter.noun();
                    let hint = match formatter {
                        FormatterKind::Format => "type format add -f <format> <type>",
                        FormatterKind::Summary => "type summary add -s <template> <type>",
                    };
                    vec![self.dim(format!("No {noun} set; add one with `{hint}`"))]
                } else {
                    rules
                        .iter()
                        .map(|rule| format!("#{} {}", self.number(rule.id), rule.label))
                        .collect()
                }
            }
            Output::Backtrace {
                warning,
                note,
                frames,
            } => {
                let mut lines = Vec::new();
                if let Some(warning) = warning {
                    lines.push(self.warning(format!("warning: {warning}")));
                }
                if let Some(note) = note {
                    lines.push(format!("{} {note}", self.dim("note:")));
                }
                for frame in frames {
                    let mut line = format!("#{:<2} ", frame.index);
                    if let Some(kind) = &frame.kind {
                        let _ = write!(line, "[{kind}] ");
                    }
                    line.push_str(&self.name(&frame.name));
                    if !frame.arguments.is_empty() {
                        let arguments = frame
                            .arguments
                            .iter()
                            .map(|argument| match &argument.format {
                                Some(format) => format!(
                                    "{} = {} {}",
                                    argument.name,
                                    argument.value,
                                    self.dim(format!("[{format}]"))
                                ),
                                None => format!("{} = {}", argument.name, argument.value),
                            })
                            .collect::<Vec<_>>()
                            .join(", ");
                        let _ = write!(line, "({arguments})");
                    }
                    if let Some(location) = &frame.location {
                        let _ = write!(line, " at {location}");
                    }
                    if let Some(address) = &frame.address {
                        let _ = write!(line, " ({})", self.address(address));
                    }
                    line.push_str(&self.dim(format!("  step {}, PC {}", frame.step, frame.pc)));
                    lines.push(line);
                }
                lines
            }
            Output::Listing {
                path,
                current_line,
                lines,
            } => {
                let mut out = vec![format!("{}:{}", self.info(path), self.number(current_line))];
                for line in lines {
                    if line.current {
                        out.push(format!(
                            "{} {}",
                            self.bold(format!("=> {:>5} |", line.line)),
                            self.bold(&line.text)
                        ));
                    } else {
                        out.push(format!(
                            "{} {}",
                            self.dim(format!("   {:>5} |", line.line)),
                            line.text
                        ));
                    }
                }
                out
            }
            Output::Stack { words, shown } => {
                if words.is_empty() {
                    return vec![self.dim("Stack: empty")];
                }
                let mut lines = vec![format!(
                    "{} {} words, top first",
                    self.info("Stack:"),
                    self.number(words.len())
                )];
                for (index, word) in words.iter().enumerate().rev().take(*shown) {
                    lines.push(format!("  [{index}] {}", self.number(word)));
                }
                if *shown < words.len() {
                    lines.push(self.dim(format!("  ... {} more below", words.len() - shown)));
                }
                lines
            }
            Output::Memory(memory) => {
                let range = if memory.start > 0 || memory.end < memory.total {
                    format!(", showing bytes {}..{}", memory.start, memory.end)
                } else {
                    String::new()
                };
                let mut lines = vec![format!(
                    "{} {} bytes{range}",
                    self.info("Memory:"),
                    self.number(memory.total)
                )];
                for word in &memory.words {
                    lines.push(format!(
                        "{} {}",
                        self.dim(format!("0x{:04x}:", word.offset)),
                        word.hex
                    ));
                }
                lines
            }
            Output::Storage { address, slots } => {
                if slots.is_empty() {
                    return vec![self.dim("Storage: no slots read or written yet.")];
                }
                let mut lines = vec![match address {
                    Some(address) => {
                        format!(
                            "{} {}",
                            self.info("Storage:"),
                            self.dim(format!("of {address}"))
                        )
                    }
                    None => self.info("Storage:"),
                }];
                for slot in slots {
                    let was = slot
                        .was
                        .as_ref()
                        .map(|was| self.dim(format!("  (was {was})")))
                        .unwrap_or_default();
                    lines.push(format!("  {} = {}{was}", slot.slot, slot.value));
                }
                lines
            }
            Output::TransientStorage { address, slots } => {
                if slots.is_empty() {
                    return vec![self.dim(
                        "Transient storage: nothing read or written yet; every slot is zero.",
                    )];
                }
                let mut lines = vec![match address {
                    Some(address) => format!(
                        "{} {}",
                        self.info("Transient storage:"),
                        self.dim(format!("of {address}"))
                    ),
                    None => self.info("Transient storage:"),
                }];
                for slot in slots {
                    lines.push(format!("  {} = {}", slot.slot, slot.value));
                }
                lines
            }
            Output::Calldata { bytes, data } => vec![
                format!("{} {} bytes", self.info("Calldata:"), self.number(bytes)),
                data.clone(),
            ],
            Output::ReturnData { bytes: 0, .. } => vec![self.dim("Return data: empty.")],
            Output::ReturnData {
                bytes,
                data,
                decoded,
            } => {
                let mut lines = vec![
                    format!("{} {} bytes", self.info("Return data:"), self.number(bytes)),
                    data.clone(),
                ];
                if let Some(decoded) = decoded {
                    lines.push(format!("{} {decoded}", self.info("Decoded:")));
                }
                lines
            }
            Output::Variables {
                warning,
                pc,
                locals,
                unavailable,
                state,
                transient,
            } => {
                let mut lines = Vec::new();
                if let Some(warning) = warning {
                    lines.push(self.warning(format!("warning: {warning}")));
                }
                if locals.is_empty() {
                    // The difference matters: locals that cannot be read here at all is
                    // not the same as none being live at this program counter.
                    lines.push(match unavailable {
                        Some(reason) => format!(
                            "{} locals are unavailable here: {reason}",
                            self.dim("Variables:")
                        ),
                        None => format!(
                            "{} no variables in scope at PC {}",
                            self.dim("Variables:"),
                            self.number(pc)
                        ),
                    });
                }
                for variable in locals {
                    lines.push(self.variable(variable));
                }
                match state {
                    StateInfo::Variables { variables } => {
                        lines.push(self.dim("State:"));
                        for variable in variables {
                            lines.push(self.variable(variable));
                        }
                    }
                    // Transient variables are state variables too; they follow under `State:`.
                    StateInfo::None if !transient.is_empty() => lines.push(self.dim("State:")),
                    StateInfo::None => {
                        lines.push(self.dim("State: this contract declares no state variables"));
                    }
                    StateInfo::NoLayout => lines.push(self.dim(
                        "State: no storage layout loaded; compile with `--storage-layout` to \
                         read state variables",
                    )),
                    StateInfo::NoStorage => {
                        lines.push(self.dim("State: no storage was recorded for this step"));
                    }
                }
                for variable in transient {
                    lines.push(self.variable(variable));
                }
                lines
            }
            Output::Variable { warning, variable } => {
                let mut lines = Vec::new();
                if let Some(warning) = warning {
                    lines.push(self.warning(format!("warning: {warning}")));
                }
                lines.push(self.variable(variable));
                lines
            }
            Output::CallTree {
                calls,
                unplaced_events,
                revert_origin,
            } => self.call_tree_lines(calls, unplaced_events, revert_origin.as_ref()),
            Output::Steps {
                steps,
                locations,
                ranges,
            } => self.step_lines(*steps, locations, ranges),
            Output::Resources { contracts, json } => {
                if *json {
                    let document = serde_json::json!({ "contracts": contracts });
                    return serde_json::to_string_pretty(&document)
                        .unwrap_or_default()
                        .lines()
                        .map(str::to_owned)
                        .collect();
                }
                if contracts.is_empty() {
                    return vec![self.warning("No contract sources are loaded.")];
                }
                let mut lines = Vec::new();
                for contract in contracts {
                    lines.push(format!(
                        "{} {} {}",
                        self.name(&contract.name),
                        self.dim(contract.address.as_deref().unwrap_or("<any address>")),
                        self.dim(format!("[{}]", contract.environment))
                    ));
                    for path in &contract.sources {
                        lines.push(format!("  {path}"));
                    }
                }
                lines
            }
            Output::Help { lines } => lines.clone(),
            Output::Tui | Output::Quit => Vec::new(),
        }
    }

    /// The stop: the reason when there is one, then the location line and the source
    /// line, or the stack in assembly mode.
    fn stop_lines(&self, stop: &Stop) -> Vec<String> {
        let mut lines = Vec::new();
        match &stop.reason {
            StopReason::Initial | StopReason::Moved => {}
            StopReason::Breakpoint { id, label } => lines.push(format!(
                "{} {}, {label}",
                self.success(format!("Breakpoint #{id} hit at step")),
                self.number(stop.step)
            )),
            StopReason::End => lines.push(format!(
                "{} {}",
                self.info("End of trace at step"),
                self.number(stop.step)
            )),
            StopReason::Start => lines.push(format!(
                "{} {}",
                self.info("Start of trace at step"),
                self.number(stop.step)
            )),
        }
        let status = format!(
            "step {}/{}, pc {}, {}, gas {}",
            self.number(stop.step),
            self.number(stop.last_step),
            self.number(stop.pc),
            self.opcode(&stop.op),
            self.number(stop.gas)
        );
        match &stop.location {
            Some(location) => {
                let function = location
                    .function
                    .as_deref()
                    .map(|name| format!(" in {}", self.name(name)))
                    .unwrap_or_default();
                let generated = if location.generated {
                    self.dim("  (compiler-generated code for this line)")
                } else {
                    String::new()
                };
                lines.push(format!(
                    "{}:{}{function}{generated}  {}",
                    self.info(&location.path),
                    self.number(location.line),
                    self.dim(format!("({status})"))
                ));
                if stop.stack.is_none() {
                    if let Some(text) = &location.text {
                        lines.push(format!(
                            "{} {text}",
                            self.dim(format!("{:>5} |", location.line))
                        ));
                    }
                }
            }
            None if stop.has_source => {
                let address = stop
                    .address
                    .as_deref()
                    .map(|address| format!(" in {}", self.address(address)))
                    .unwrap_or_default();
                lines.push(format!(
                    "{}  {}",
                    self.dim(format!("no source for this step{address}")),
                    self.dim(format!("({status})"))
                ));
            }
            None => lines.push(status),
        }
        if let Some(revert) = &stop.revert {
            lines.push(format!("{} {revert}", self.warning("Reverts with:")));
        }
        if let Some(stack) = &stop.stack {
            lines.push(format!(
                "{} {}",
                self.info("Stack:"),
                self.stack_summary(stack)
            ));
        }
        if let Some(note) = &stop.note {
            lines.push(format!("{} {note}", self.warning("Note:")));
        }
        lines
    }

    /// The call tree: one line a call, numbered as `calltree` indexes it and indented
    /// under its caller, then what it emitted and called in the order it did, then how
    /// it ended.
    fn call_tree_lines(
        &self,
        calls: &[CallInfo],
        unplaced_events: &[EventInfo],
        revert_origin: Option<&RevertOrigin>,
    ) -> Vec<String> {
        if calls.is_empty() {
            return vec![self.dim("Call tree: the trace has no steps.")];
        }
        let mut callees = vec![Vec::new(); calls.len()];
        let mut roots = Vec::new();
        for call in calls {
            match call.parent.and_then(|parent| callees.get_mut(parent)) {
                Some(siblings) => siblings.push(call.index),
                None => roots.push(call.index),
            }
        }
        // A caller's line comes before its callees' and its end after them, so what is
        // still to print waits on a stack: a call to expand, or a line ready to print.
        // No recursion: a trace can nest calls as deep as its gas allows.
        let mut lines = Vec::new();
        let mut pending = roots
            .into_iter()
            .rev()
            .map(|root| Pending::Call(root, 0))
            .collect::<Vec<_>>();
        while let Some(next) = pending.pop() {
            let (index, level) = match next {
                Pending::Line(line) => {
                    lines.push(line);
                    continue;
                }
                Pending::Call(index, level) => (index, level),
            };
            let Some(call) = calls.get(index) else {
                continue;
            };
            let indent = "  ".repeat(level);
            lines.push(format!("{indent}{}", self.call_line(call)));
            // What the call did, in order: its callees, and the events it emitted
            // itself before, between, and after them.
            let mut body = Vec::new();
            let mut events = call.events.iter().peekable();
            for &callee in &callees[index] {
                let entered = calls.get(callee).map(|callee| callee.first_step);
                while let Some(event) = events.next_if(|event| event.step < entered) {
                    body.push(Pending::Line(format!(
                        "{indent}  {}",
                        self.event_line(event)
                    )));
                }
                body.push(Pending::Call(callee, level + 1));
            }
            body.extend(
                events.map(|event| Pending::Line(format!("{indent}  {}", self.event_line(event)))),
            );
            if let Some(origin) = revert_origin.filter(|origin| origin.call == Some(index)) {
                let location = origin
                    .location
                    .as_deref()
                    .map(|location| format!(" at {location}"))
                    .unwrap_or_default();
                body.push(Pending::Line(format!(
                    "{indent}  {}",
                    self.warning(format!("← revert started here{location}"))
                )));
            }
            if let Some(exit) = self.exit_line(call) {
                body.push(Pending::Line(format!("{indent}  {exit}")));
            }
            pending.extend(body.into_iter().rev());
        }
        lines.extend(unplaced_events.iter().map(|event| self.event_line(event)));
        lines
    }

    /// One call: its number, what it is and what it was passed, and the steps it spans.
    fn call_line(&self, call: &CallInfo) -> String {
        let arguments = call
            .arguments
            .iter()
            .map(labelled_value)
            .collect::<Vec<_>>()
            .join(", ");
        let account = call
            .contract
            .as_deref()
            .or(call.address.as_deref())
            .unwrap_or("<unknown>");
        let name = match (&call.function, call.call_type.external()) {
            (Some(function), true) => format!("{account}::{function}({arguments})"),
            (Some(function), false) => format!("{function}({arguments})"),
            // Code without debug info: the account and the selector it was called with.
            (None, true) => match (&call.selector, call.contract.is_some()) {
                (Some(selector), _) => format!("{account}::{selector}"),
                // A creation runs the contract's constructor, not its dispatcher.
                (None, true) if !matches!(call.call_type, CallType::Create | CallType::Create2) => {
                    format!("{account}::runtime_dispatcher")
                }
                (None, _) => account.to_owned(),
            },
            (None, false) => "<unknown>".to_owned(),
        };
        let mut tag = call.call_type.as_str().to_owned();
        if let Some(kind) = &call.kind {
            let _ = write!(tag, ", {kind}");
        }
        if call.codeless {
            tag.push_str(", no code");
        }
        let mut line = format!(
            "{} {} {}",
            self.dim(format!("#{}", call.index)),
            self.name(name),
            self.dim(format!("[{tag}]"))
        );
        if let Some(declared) = &call.declared {
            let _ = write!(line, " at {declared}");
        }
        // A named contract's address, and the value when the call carried any.
        if let (true, Some(address)) = (
            call.call_type.external() && call.contract.is_some(),
            &call.address,
        ) {
            let _ = write!(line, " ({})", self.address(address));
        }
        if let Some(value) = call.value.as_deref().filter(|value| *value != "0x0") {
            let _ = write!(line, " value {}", self.number(value));
        }
        let steps = match call.call_type {
            // Code laid out in line has no steps of its own.
            CallType::Inlined => String::new(),
            _ if call.first_step == call.last_step => format!("  step {}", call.first_step),
            _ => format!("  steps {}-{}", call.first_step, call.last_step),
        };
        line.push_str(&self.dim(steps));
        line
    }

    /// How a call ended, when there is something to say: what it returned, or why it
    /// did not.
    fn exit_line(&self, call: &CallInfo) -> Option<String> {
        let returned = || {
            call.returns
                .iter()
                .map(labelled_value)
                .collect::<Vec<_>>()
                .join(", ")
        };
        match call.exit.as_ref()? {
            ExitInfo::Returned { .. } if !call.returns.is_empty() => {
                Some(format!("← return ({})", returned()))
            }
            ExitInfo::Returned { data } => data
                .as_deref()
                .filter(|data| !data.trim_start_matches("0x").is_empty())
                .map(|data| format!("← return {data}")),
            ExitInfo::Reverted { data, decoded } => {
                let shown = decoded
                    .as_deref()
                    .or(data.as_deref())
                    .filter(|shown| !shown.trim_start_matches("0x").is_empty());
                Some(self.warning(match shown {
                    Some(shown) => format!("← revert {shown}"),
                    None => "← revert".to_owned(),
                }))
            }
            ExitInfo::Failed { error } => Some(self.warning(format!("← failed: {error}"))),
            ExitInfo::Unfinished => Some(self.dim("← the recording ends inside this call")),
        }
    }

    /// One event: its name and arguments when an ABI declares it, else its first topic
    /// and its data.
    fn event_line(&self, event: &EventInfo) -> String {
        let text = match &event.name {
            Some(name) => {
                let name = match &event.contract {
                    Some(contract) => format!("{contract}::{name}"),
                    None => name.clone(),
                };
                let arguments = event
                    .arguments
                    .iter()
                    .map(|argument| {
                        if argument.name.is_empty() {
                            argument.value.clone()
                        } else {
                            format!("{} = {}", argument.name, argument.value)
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(", ");
                format!("{name}({arguments})")
            }
            None => format!(
                "{}(data = {})",
                event.topics.first().map_or("<anonymous>", String::as_str),
                event.data
            ),
        };
        let mut line = format!("{} {}", self.success(text), self.dim("[event]"));
        if let Some(step) = event.step {
            line.push_str(&self.dim(format!("  step {step}")));
        }
        if event.reverted {
            let _ = write!(line, " {}", self.dim("(reverted)"));
        }
        line
    }

    /// Every range of steps on a line: the steps, the call, and where they are in the
    /// source.
    fn step_lines(
        &self,
        steps: usize,
        locations: &[StepPosition],
        ranges: &[StepRangeInfo],
    ) -> Vec<String> {
        let mut lines = vec![format!(
            "{} {} in {} ranges",
            self.info("Steps:"),
            self.number(steps),
            self.number(ranges.len())
        )];
        let width = steps.saturating_sub(1).to_string().len();
        for range in ranges {
            let mut line = format!("{:>width$}-{:<width$}  ", range.first, range.last);
            line.push_str(&match range.call {
                Some(call) => self.dim(format!("#{call:<4}")),
                None => self.dim("-    "),
            });
            match range.location.and_then(|index| locations.get(index)) {
                Some(location) => {
                    let _ = write!(
                        line,
                        " {}:{}",
                        self.info(&location.path),
                        self.number(location.line)
                    );
                    if let Some(function) = &location.function {
                        let _ = write!(line, " in {}", self.name(function));
                    }
                    line.push_str(
                        &self.dim(format!("  source {}+{}", location.offset, location.length)),
                    );
                    if location.generated {
                        line.push_str(&self.dim("  (compiler-generated code for this line)"));
                    }
                }
                None => line.push_str(&self.dim(" no source")),
            }
            lines.push(line);
        }
        lines
    }

    /// The top of the stack on one line, the words numbered from the bottom.
    fn stack_summary(&self, top_first: &[String]) -> String {
        if top_first.is_empty() {
            return self.dim("empty");
        }
        let total = top_first.len();
        let mut parts = top_first
            .iter()
            .take(4)
            .enumerate()
            .map(|(offset, word)| {
                format!(
                    "{} {}",
                    self.dim(format!("[{}]", total - 1 - offset)),
                    self.number(shorten_hex(word))
                )
            })
            .collect::<Vec<_>>();
        if total > 4 {
            parts.push(self.dim(format!("... +{} more", total - 4)));
        }
        parts.join(" ")
    }

    fn variable(&self, variable: &VariableInfo) -> String {
        let value = match variable.status {
            ValueStatus::Unavailable => self.warning(&variable.value),
            _ => self.success(&variable.value),
        };
        // Where the value was read from, and what it is written in when not as decoded, so
        // a scaled `1500` is not taken for the integer 1500.
        let place = match (&variable.place, &variable.format) {
            (Some(place), Some(format)) => self.dim(format!(" [{place}, {format}]")),
            (Some(place), None) => self.dim(format!(" [{place}]")),
            (None, Some(format)) => self.dim(format!(" [{format}]")),
            (None, None) => String::new(),
        };
        format!(
            "{} {} = {value}{place}",
            self.info(&variable.ty),
            self.bold(&variable.name)
        )
    }

    fn info_message(&self, text: &str) -> String {
        // `Label: rest` colors the label; a bare sentence is printed as it is.
        match text.split_once(": ") {
            Some((label, rest)) if !label.contains(' ') || label.starts_with("Mode") => {
                format!("{} {rest}", self.info(format!("{label}:")))
            }
            _ => self.info(text),
        }
    }

    fn paint(&self, text: impl std::fmt::Display, code: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_string()
        }
    }

    fn bold(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "1")
    }

    fn dim(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "2")
    }

    fn info(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "96")
    }

    fn success(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "92")
    }

    fn warning(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "93")
    }

    fn number(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "93")
    }

    fn opcode(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "94")
    }

    fn name(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "95")
    }

    fn address(&self, text: impl std::fmt::Display) -> String {
        self.paint(text, "95")
    }
}

/// What `calltree` has still to print: a call at a nesting level, or a finished line.
enum Pending {
    Call(usize, usize),
    Line(String),
}

/// `type name = value` as a call's line shows an argument or a return value: `raw =` for
/// a word shown undecoded, and the declaration alone for a value that is not known.
fn labelled_value(value: &CallValueInfo) -> String {
    let label = [value.ty.as_str(), value.name.as_str()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    match (&value.value, value.status) {
        (Some(shown), ValueStatus::Raw) => format!("{label} raw = {shown}"),
        (Some(shown), _) => format!("{label} = {shown}"),
        (None, _) => label,
    }
}

/// A long hex word as its first digits: `0x1234...`.
#[must_use]
pub fn shorten_hex(value: &str) -> String {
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
    use super::{shorten_hex, Renderer};
    use crate::response::{
        CallInfo, CallType, CallValueInfo, EventArgumentInfo, EventInfo, ExitInfo, Level, Output,
        RevertOrigin, SlotInfo, StateInfo, StepPosition, StepRangeInfo, Stop, StopLocation,
        StopReason, ValueStatus, VariableInfo,
    };

    /// A call of a tree with nothing known about it but what `call_type` says.
    fn call(index: usize, parent: Option<usize>, call_type: CallType) -> CallInfo {
        CallInfo {
            index,
            parent,
            first_step: index * 10,
            last_step: index * 10 + 5,
            call_type,
            codeless: false,
            kind: None,
            address: Some(format!("0x{index:040x}")),
            contract: None,
            function: None,
            declared: None,
            selector: None,
            selected: None,
            value: None,
            input: None,
            arguments: Vec::new(),
            returns: Vec::new(),
            exit: None,
            events: Vec::new(),
        }
    }

    fn value(name: &str, value: Option<&str>, status: ValueStatus) -> CallValueInfo {
        CallValueInfo {
            name: name.to_owned(),
            ty: "uint256".to_owned(),
            value: value.map(str::to_owned),
            status,
        }
    }

    fn event(step: Option<usize>, name: Option<&str>) -> EventInfo {
        EventInfo {
            index: 0,
            step,
            address: "0xaa".to_owned(),
            topics: name.map_or_else(Vec::new, |_| vec!["0x01".to_owned()]),
            data: "0x2a".to_owned(),
            reverted: false,
            name: name.map(str::to_owned),
            contract: None,
            signature: None,
            arguments: vec![
                EventArgumentInfo {
                    name: "to".to_owned(),
                    ty: "address".to_owned(),
                    value: "0xbb".to_owned(),
                },
                EventArgumentInfo {
                    name: String::new(),
                    ty: "uint256".to_owned(),
                    value: "7".to_owned(),
                },
            ],
        }
    }

    #[test]
    fn a_call_tree_says_what_each_call_is_and_how_it_ended() {
        let renderer = Renderer::new(false);
        let mut root = call(0, None, CallType::Create);
        root.kind = Some("setup".to_owned());
        root.contract = Some("Shop".to_owned());
        root.value = Some("0x10".to_owned());
        root.last_step = 60;
        root.exit = Some(ExitInfo::Unfinished);
        root.events = vec![event(Some(3), Some("Sold")), event(Some(45), None)];
        // A function whose arguments are decoded, shown raw, and not known.
        let mut function = call(1, Some(0), CallType::Internal);
        function.function = Some("buy".to_owned());
        function.declared = Some("Shop.sol:9".to_owned());
        function.arguments = vec![
            value("a", Some("1"), ValueStatus::Decoded),
            value("b", Some("0x02"), ValueStatus::Raw),
            value("c", None, ValueStatus::Unavailable),
        ];
        function.returns = vec![value("", Some("3"), ValueStatus::Decoded)];
        function.exit = Some(ExitInfo::Returned { data: None });
        let mut modifier = call(2, Some(1), CallType::Modifier);
        modifier.function = Some("guard".to_owned());
        let mut inlined = call(3, Some(1), CallType::Inlined);
        inlined.function = Some("fee".to_owned());
        inlined.last_step = inlined.first_step;
        // Calls into code without debug info, ending every way a call can.
        let mut codeless = call(4, Some(0), CallType::Call);
        codeless.codeless = true;
        codeless.last_step = codeless.first_step;
        codeless.selector = Some("0xa9059cbb".to_owned());
        codeless.exit = Some(ExitInfo::Returned {
            data: Some("0x01".to_owned()),
        });
        let mut failed = call(5, Some(0), CallType::StaticCall);
        failed.exit = Some(ExitInfo::Failed {
            error: "out of gas".to_owned(),
        });
        let mut reverted = call(6, Some(0), CallType::DelegateCall);
        reverted.contract = Some("Lib".to_owned());
        reverted.exit = Some(ExitInfo::Reverted {
            data: Some("0x".to_owned()),
            decoded: None,
        });
        let unknown = call(7, Some(6), CallType::Internal);
        let tree = Output::CallTree {
            calls: vec![
                root, function, modifier, inlined, codeless, failed, reverted, unknown,
            ],
            unplaced_events: vec![event(None, None)],
            revert_origin: Some(RevertOrigin {
                step: 62,
                call: Some(6),
                location: None,
            }),
        };
        let zero = "0".repeat(39);
        assert_eq!(
            renderer.lines(&tree),
            [
                format!("#0 Shop [create, setup] (0x{zero}0) value 0x10  steps 0-60"),
                "  Sold(to = 0xbb, 7) [event]  step 3".to_owned(),
                "  #1 buy(uint256 a = 1, uint256 b raw = 0x02, uint256 c) [internal] at Shop.sol:9  steps 10-15".to_owned(),
                "    #2 guard() [modifier]  steps 20-25".to_owned(),
                "    #3 fee() [inlined]".to_owned(),
                "    ← return (uint256 = 3)".to_owned(),
                format!("  #4 0x{zero}4::0xa9059cbb [call, no code]  step 40"),
                "    ← return 0x01".to_owned(),
                "  <anonymous>(data = 0x2a) [event]  step 45".to_owned(),
                format!("  #5 0x{zero}5 [staticcall]  steps 50-55"),
                "    ← failed: out of gas".to_owned(),
                format!("  #6 Lib::runtime_dispatcher [delegatecall] (0x{zero}6)  steps 60-65"),
                "    #7 <unknown> [internal]  steps 70-75".to_owned(),
                "    ← revert started here".to_owned(),
                "    ← revert".to_owned(),
                "  ← the recording ends inside this call".to_owned(),
                "<anonymous>(data = 0x2a) [event]".to_owned(),
            ]
        );
        let empty = Output::CallTree {
            calls: Vec::new(),
            unplaced_events: Vec::new(),
            revert_origin: None,
        };
        assert_eq!(
            renderer.lines(&empty),
            ["Call tree: the trace has no steps."]
        );
    }

    #[test]
    fn step_ranges_are_one_line_each_with_their_call_and_location() {
        let steps = Output::Steps {
            steps: 120,
            locations: vec![StepPosition {
                path: "Shop.sol".to_owned(),
                line: 9,
                function: None,
                generated: true,
                offset: 40,
                length: 12,
            }],
            ranges: vec![
                StepRangeInfo {
                    first: 0,
                    last: 99,
                    call: Some(0),
                    location: Some(0),
                },
                StepRangeInfo {
                    first: 100,
                    last: 119,
                    call: None,
                    location: None,
                },
            ],
        };
        assert_eq!(
            Renderer::new(false).lines(&steps),
            [
                "Steps: 120 in 2 ranges",
                "  0-99   #0    Shop.sol:9  source 40+12  (compiler-generated code for this line)",
                "100-119  -     no source",
            ]
        );
    }

    #[test]
    fn transient_storage_lists_its_slots_or_says_every_one_is_zero() {
        let renderer = Renderer::new(false);
        assert_eq!(
            renderer.render(&Output::TransientStorage {
                address: Some("0xabc".to_owned()),
                slots: vec![SlotInfo {
                    slot: "0x0".to_owned(),
                    value: "0x2".to_owned(),
                    was: None,
                }],
            }),
            "Transient storage: of 0xabc\n  0x0 = 0x2\n"
        );
        assert_eq!(
            renderer.render(&Output::TransientStorage {
                address: None,
                slots: Vec::new(),
            }),
            "Transient storage: nothing read or written yet; every slot is zero.\n"
        );
    }

    #[test]
    fn return_data_is_its_size_and_hex_or_says_it_is_empty() {
        let renderer = Renderer::new(false);
        assert_eq!(
            renderer.render(&Output::ReturnData {
                bytes: 1,
                data: "0x2a".to_owned(),
                decoded: None,
            }),
            "Return data: 1 bytes\n0x2a\n"
        );
        assert_eq!(
            renderer.render(&Output::ReturnData {
                bytes: 4,
                data: "0x31bad44c".to_owned(),
                decoded: Some("ZeroAmount()".to_owned()),
            }),
            "Return data: 4 bytes\n0x31bad44c\nDecoded: ZeroAmount()\n"
        );
        assert_eq!(
            renderer.render(&Output::ReturnData {
                bytes: 0,
                data: "0x".to_owned(),
                decoded: None,
            }),
            "Return data: empty.\n"
        );
    }

    #[test]
    fn transient_variables_follow_the_state_and_keep_its_reason() {
        let renderer = Renderer::new(false);
        let variables = |state| Output::Variables {
            warning: None,
            pc: 7,
            locals: vec![VariableInfo {
                name: "a".to_owned(),
                ty: "uint256".to_owned(),
                value: "1".to_owned(),
                raw: None,
                status: ValueStatus::Decoded,
                place: Some("stack+1".to_owned()),
                format: None,
            }],
            unavailable: None,
            state,
            transient: vec![VariableInfo {
                name: "locked".to_owned(),
                ty: "bool".to_owned(),
                value: "true".to_owned(),
                raw: None,
                status: ValueStatus::Decoded,
                place: Some("transient slot 0x0".to_owned()),
                format: None,
            }],
        };
        // A layout with no storage variables does not say the contract has none.
        assert_eq!(
            renderer.render(&variables(StateInfo::None)),
            "uint256 a = 1 [stack+1]\nState:\nbool locked = true [transient slot 0x0]\n"
        );
        // A missing storage layout is still reported.
        assert!(renderer
            .render(&variables(StateInfo::NoLayout))
            .contains("no storage layout loaded"));
    }

    #[test]
    fn a_formatted_value_says_its_format_beside_its_place() {
        let renderer = Renderer::new(false);
        let variable = |place: Option<&str>, format: Option<&str>| Output::Variable {
            warning: None,
            variable: VariableInfo {
                name: "amount".to_owned(),
                ty: "uint256".to_owned(),
                value: "1500".to_owned(),
                raw: Some("0x59682f00".to_owned()),
                status: ValueStatus::Decoded,
                place: place.map(str::to_owned),
                format: format.map(str::to_owned),
            },
        };
        assert_eq!(
            renderer.render(&variable(Some("stack+4"), Some("decimals:6"))),
            "uint256 amount = 1500 [stack+4, decimals:6]\n"
        );
        assert_eq!(
            renderer.render(&variable(None, Some("decimals:6"))),
            "uint256 amount = 1500 [decimals:6]\n"
        );
        assert_eq!(
            renderer.render(&variable(Some("stack+4"), None)),
            "uint256 amount = 1500 [stack+4]\n"
        );
    }

    #[test]
    fn a_stop_is_one_location_line_and_the_source_line() {
        let renderer = Renderer::new(false);
        let stop = Stop {
            reason: StopReason::Breakpoint {
                id: 1,
                label: "Counter.sol:7".to_owned(),
            },
            step: 12,
            last_step: 99,
            pc: 34,
            op: "PUSH1".to_owned(),
            gas: 5000,
            location: Some(StopLocation {
                path: "Counter.sol".to_owned(),
                line: 7,
                function: Some("increment".to_owned()),
                generated: false,
                text: Some("        count += 1;".to_owned()),
            }),
            address: None,
            has_source: true,
            stack: None,
            note: Some("something".to_owned()),
            revert: Some("ZeroAmount()".to_owned()),
        };
        assert_eq!(
            renderer.render(&Output::Stop(stop)),
            "Breakpoint #1 hit at step 12, Counter.sol:7\n\
             Counter.sol:7 in increment  (step 12/99, pc 34, PUSH1, gas 5000)\n    \
             7 |         count += 1;\n\
             Reverts with: ZeroAmount()\n\
             Note: something\n"
        );
        let bare = Stop {
            reason: StopReason::Moved,
            step: 0,
            last_step: 3,
            pc: 0,
            op: "PUSH1".to_owned(),
            gas: 1,
            location: None,
            address: Some("0xabc".to_owned()),
            has_source: false,
            stack: Some(vec!["0x2".to_owned(), "0x1".to_owned()]),
            note: None,
            revert: None,
        };
        assert_eq!(
            renderer.render(&Output::Stop(bare)),
            "step 0/3, pc 0, PUSH1, gas 1\nStack: [1] 0x2 [0] 0x1\n"
        );
    }

    #[test]
    fn messages_and_hex_are_plain_without_color() {
        let renderer = Renderer::new(false);
        assert_eq!(
            renderer.render(&Output::Message {
                level: Level::Warning,
                text: "Unknown command: x".to_owned(),
                note: Some("try help".to_owned()),
            }),
            "Unknown command: x\nnote: try help\n"
        );
        assert_eq!(shorten_hex("0x1234"), "0x1234");
        assert_eq!(shorten_hex("0x123456789abcdef0"), "0x1234...");
        assert_eq!(shorten_hex("plain"), "plain");
        assert!(Renderer::new(true)
            .render(&Output::Help {
                lines: vec!["x".to_owned()]
            })
            .starts_with('x'));
    }
}
