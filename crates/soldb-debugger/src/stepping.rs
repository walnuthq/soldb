//! Source-level stepping over a recorded trace.
//!
//! A trace is a list of EVM instructions. A source-level debugger needs to know, for each
//! of them, which source line it belongs to and how deep in the call structure it runs,
//! and then answer questions such as "where does the next line start?" in both
//! directions. [`StepMap`] computes that once, in one pass over the trace, and every
//! frontend asks it the same questions, so `next` means the same thing in the terminal
//! and in an editor.
//!
//! Depth has two parts. The EVM depth changes on `CALL` and friends; the code address a
//! frame executes is read off the caller's stack at the call, which is how steps inside
//! another contract map through that contract's debug info. Inside one contract,
//! Solidity's internal calls are plain jumps, so the map keeps a virtual stack of the
//! source functions a frame passes through. A jump is a call when the artifact marks it
//! as one (legacy source maps mark calls and returns; ETHDebug's `invoke` and `return`
//! context does the same once a compiler emits it) or when it lands on a parsed
//! function's entry point, and that holds even when the function is already active, so
//! recursion and mutual recursion count. A marked return pops the frame. Otherwise the
//! function a span lands in decides: one not on the stack is entered, one on the stack
//! is returned to.
//!
//! Two habits of solc's output shape the model. Generated helpers (checked arithmetic,
//! `require` reverts, storage updates) carry the whole-contract span, the same one the
//! dispatcher has, so a step outside every function is read as generated code belonging
//! to the statement that was executing, unless no function follows it in its frame, in
//! which case it is the dispatcher finishing up and the frame's functions have returned.
//! A frame that reverts has no such ending: the revert after its last statement is that
//! statement's.
//! Interactive stepping also folds brief excursions to earlier lines when they are
//! part of the surrounding statement.
//!
//! Everything here is a search over the recording. Nothing re-executes.

mod calls;
mod logs;

use std::collections::BTreeMap;
use std::num::NonZeroU32;
use std::sync::Arc;

use rustc_hash::{FxHashMap, FxHashSet};
use soldb_core::{opcode, EvmWord, StepView, TransactionTrace};
use soldb_ethdebug::{
    function_selector, parse_path, CodeGenerator, ErrorAbi, EthdebugInfo, FunctionExit,
    Instruction, PathSegment, SourceLocation, StorageLayout,
};

use crate::condition::Value;
use crate::decode::{Place, ValueReader};
use crate::plugins::languages::{language, program_language, source_languages, DebugLanguage};
use crate::roots::{root_calls, root_index, RootCall};
use crate::state::StorageWords;
use crate::types::SourceTypes;
use crate::{
    decode_arguments, is_value_type, readable_parameter, ArgumentLayout, ArgumentOrder, ByteRange,
    DebugLocation, DebugValue, DebugValueStatus, DebugVariable, FrameArgument, FrameState,
    SourceFunction, SourceLocal, SourceParam,
};

pub use calls::{CallExit, CallNode};
pub use logs::PlacedLog;

/// The warning a frontend shows once when it presents inferred local variables.
pub const INFERRED_LOCALS_WARNING: &str = "local variables are inferred from the legacy source \
map and the stack layout of solc's legacy code generator, not from compiler-reported \
variable locations";

/// The note that accompanies [`INFERRED_LOCALS_WARNING`].
pub const INFERRED_LOCALS_NOTE: &str = "values can be wrong under the optimizer, and a \
variable whose frame could not be placed shows as unavailable; ETHDebug variable \
information will replace this once compilers emit it";

/// One contract's debug information, prepared for stepping: the ETHDebug metadata, the
/// source text, the functions parsed from it, and the indexes that make per-step lookups
/// constant time.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractDebugInfo {
    /// The deployed address this info describes, lowercase, when known.
    pub address: Option<String>,
    /// The keccak-256 hash of the code this info describes, lowercase, when known. A frame
    /// that records the hash of the code it runs only takes info with the same hash, so two
    /// programs run at one address map to their own sources.
    pub code_hash: Option<String>,
    pub name: String,
    pub info: EthdebugInfo,
    pub source_contents: BTreeMap<u64, String>,
    pub functions: Vec<SourceFunction>,
    /// The struct, enum, and user-defined value type declarations of the sources, which
    /// say how a variable of such a type is shown.
    pub types: SourceTypes,
    /// Where the contract's state variables live, when it was compiled with
    /// `--storage-layout`.
    pub storage_layout: Option<StorageLayout>,
    /// Where its `transient` state variables live, from `--transient-storage-layout`.
    pub transient_storage_layout: Option<StorageLayout>,
    /// The errors its ABI declares, which revert data is decoded against.
    pub errors: Vec<ErrorAbi>,
    /// Which code generator produced the program, when the artifact or the host says.
    /// Decides whether local variables can be inferred from the stack; see
    /// [`StepMap::locals_at`].
    pub code_generator: Option<CodeGenerator>,
    /// The debugger language plugin that understands this program's declarations.
    pub language: &'static str,
    /// Byte offsets at which each line of each source starts.
    line_starts: BTreeMap<u64, Vec<usize>>,
    /// Instruction index by program counter.
    pc_index: PcIndex,
    /// What each instruction says, parallel to `info.instructions` as it was given. Like
    /// the line and PC indexes, these are derived once in [`ContractDebugInfo::new`], so
    /// mapping a step reads them rather than walking the instruction's JSON again.
    facts: Vec<InstructionFacts>,
}

/// What one instruction's debug info says, as stepping reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct InstructionFacts {
    /// The source span the compiler attached, when it attached exactly one.
    location: Option<SourceLocation>,
    /// The line `location` starts on, when the source text is loaded.
    line: Option<u64>,
    /// The narrowest parsed function whose declaration contains `location`.
    function: Option<usize>,
    /// The function whose entry point this instruction's program counter is: the first
    /// `JUMPDEST` carrying the declaration's span.
    entry: Option<usize>,
    /// What the artifact says about the jump the instruction makes.
    marker: JumpMarker,
    jumpdest: bool,
}

/// Instruction index by program counter: a table over the program's code, which every
/// step of a trace looks up, and a map for offsets beyond any real code.
#[derive(Debug, Clone, PartialEq, Eq)]
struct PcIndex {
    /// Indexed by program counter: the instruction's index plus one, or `None` where no
    /// instruction starts.
    dense: Vec<Option<NonZeroU32>>,
    /// Offsets past `dense`.
    sparse: FxHashMap<u64, usize>,
}

impl PcIndex {
    /// Indexes the instructions by offset. A later instruction at an offset replaces an
    /// earlier one, as collecting them into a map does.
    fn new(instructions: &[Instruction]) -> Self {
        // No instruction is longer than 33 bytes (`PUSH32` and its operand), so real code
        // has every offset below this bound. Offsets past it come from an artifact that
        // does not describe real code, and go to the map so they cannot size the table.
        let bound = instructions.len().saturating_mul(33);
        let dense_len = instructions
            .iter()
            .filter_map(|instruction| usize::try_from(instruction.offset).ok())
            .filter(|offset| *offset < bound)
            .max()
            .map_or(0, |offset| offset + 1);
        let mut dense = vec![None; dense_len];
        let mut sparse = FxHashMap::default();
        for (index, instruction) in instructions.iter().enumerate() {
            let slot = usize::try_from(instruction.offset)
                .ok()
                .and_then(|offset| dense.get_mut(offset));
            let entry = u32::try_from(index + 1).ok().and_then(NonZeroU32::new);
            match (slot, entry) {
                (Some(slot), Some(entry)) => *slot = Some(entry),
                (slot, _) => {
                    if let Some(slot) = slot {
                        *slot = None;
                    }
                    sparse.insert(instruction.offset, index);
                }
            }
        }
        Self { dense, sparse }
    }

    fn get(&self, pc: u64) -> Option<usize> {
        let dense = usize::try_from(pc)
            .ok()
            .and_then(|pc| self.dense.get(pc).copied().flatten());
        match dense {
            Some(entry) => Some(entry.get() as usize - 1),
            None => self.sparse.get(&pc).copied(),
        }
    }
}

/// Which of a contract's two programs a frame executes: the creation code, run once by a
/// `CREATE`, or the deployed code, run by every call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CodeEnvironment {
    Create,
    Call,
}

/// What an artifact says about the jump an instruction makes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JumpMarker {
    None,
    /// The jump enters a function.
    Call,
    /// The jump returns from one.
    Return,
}

/// What stepping reads from the source text: its functions, type declarations, and
/// line starts. Contracts compiled together share most of their sources, so a host that
/// prepares several of them passes one cache to
/// [`ContractDebugInfo::with_source_cache`] and each source is read once.
#[derive(Debug, Default)]
pub struct SourceCache {
    /// The sources read so far, by id; the same id can name different text in
    /// different compilations.
    sources: FxHashMap<u64, Vec<Arc<ReadSource>>>,
}

#[derive(Debug)]
struct ReadSource {
    text: String,
    language: &'static str,
    functions: Vec<SourceFunction>,
    types: SourceTypes,
    line_starts: Vec<usize>,
}

impl SourceCache {
    /// Source `source_id` with `text`, read now unless it was before.
    fn read(&mut self, source_id: u64, text: &str, plugin: &dyn DebugLanguage) -> Arc<ReadSource> {
        let language = plugin.name();
        let read = self.sources.entry(source_id).or_default();
        if let Some(source) = read
            .iter()
            .find(|source| source.text == text && source.language == language)
        {
            return Arc::clone(source);
        }
        let (functions, types) = plugin.scan_source(source_id, text);
        let source = Arc::new(ReadSource {
            text: text.to_owned(),
            language,
            functions,
            types,
            line_starts: line_starts(text),
        });
        read.push(Arc::clone(&source));
        source
    }
}

impl ContractDebugInfo {
    /// Prepares one contract's debug info. Functions are parsed from the source text,
    /// which serves ETHDebug and legacy source maps alike: both attach byte ranges of the
    /// same sources to instructions.
    #[must_use]
    pub fn new(
        address: Option<&str>,
        name: &str,
        info: EthdebugInfo,
        source_contents: BTreeMap<u64, String>,
    ) -> Self {
        Self::with_source_cache(
            address,
            name,
            info,
            source_contents,
            &mut SourceCache::default(),
        )
    }

    /// Prepares one contract's debug info as [`ContractDebugInfo::new`] does, reading
    /// each source through `cache` so that the contracts sharing it read it once.
    #[must_use]
    pub fn with_source_cache(
        address: Option<&str>,
        name: &str,
        info: EthdebugInfo,
        source_contents: BTreeMap<u64, String>,
        cache: &mut SourceCache,
    ) -> Self {
        let main_language = program_language(&info);
        let declared_languages = source_languages(&info).collect::<FxHashMap<_, _>>();
        let read = source_contents
            .iter()
            .map(|(source_id, text)| {
                let plugin = declared_languages
                    .get(source_id)
                    .map_or(main_language, |name| language(Some(name)));
                (*source_id, cache.read(*source_id, text, plugin))
            })
            .collect::<Vec<_>>();
        let parsed_functions = read
            .iter()
            .flat_map(|(_, source)| source.functions.iter().cloned());
        #[cfg(feature = "vyper")]
        let functions = parsed_functions
            .chain(main_language.artifact_functions(&info.compilation))
            .collect::<Vec<_>>();
        #[cfg(not(feature = "vyper"))]
        let functions = parsed_functions.collect::<Vec<_>>();
        let mut types = SourceTypes::default();
        for (_, source) in &read {
            types.extend_from(&source.types);
        }
        let line_starts = read
            .iter()
            .map(|(source_id, source)| (*source_id, source.line_starts.clone()))
            .collect();
        let pc_index = PcIndex::new(&info.instructions);
        let locations = info
            .instructions
            .iter()
            .map(Instruction::source_location)
            .collect::<Vec<_>>();
        let jumpdests = info
            .instructions
            .iter()
            .map(|instruction| instruction.mnemonic() == Some("JUMPDEST"))
            .collect::<Vec<_>>();
        // The earliest `JUMPDEST` at each span start, in one pass, so that finding a
        // function's entry point is one lookup and not a scan of every instruction.
        let mut earliest_jumpdests = FxHashMap::<(u64, u64), u64>::default();
        for (index, instruction) in info.instructions.iter().enumerate() {
            if !jumpdests[index] {
                continue;
            }
            let Some(location) = &locations[index] else {
                continue;
            };
            let earliest = earliest_jumpdests
                .entry((location.source_id, location.offset))
                .or_insert(instruction.offset);
            *earliest = (*earliest).min(instruction.offset);
        }
        // A later function with the same entry point replaces an earlier one.
        let function_entries = functions
            .iter()
            .enumerate()
            .filter(|_| main_language.uses_solidity_layouts())
            .filter_map(|(function_index, function)| {
                earliest_jumpdests
                    .get(&(function.source_id, function.declaration_start))
                    .map(|pc| (*pc, function_index))
            })
            .collect::<FxHashMap<_, _>>();
        let mut contract = Self {
            address: address.map(normalize_address),
            code_hash: None,
            name: name.to_owned(),
            info,
            source_contents,
            functions,
            types,
            storage_layout: None,
            transient_storage_layout: None,
            errors: Vec::new(),
            code_generator: None,
            language: main_language.name(),
            line_starts,
            pc_index,
            facts: Vec::new(),
        };
        contract.facts = contract.instruction_facts(locations, &jumpdests, &function_entries);
        contract
    }

    /// Derives what each instruction says, from its parsed span, whether it is a
    /// `JUMPDEST`, and the prepared line index and functions.
    fn instruction_facts(
        &self,
        locations: Vec<Option<SourceLocation>>,
        jumpdests: &[bool],
        function_entries: &FxHashMap<u64, usize>,
    ) -> Vec<InstructionFacts> {
        // The function a span is in is one of its own source's.
        let mut by_source = FxHashMap::<u64, Vec<usize>>::default();
        for (index, function) in self.functions.iter().enumerate() {
            by_source.entry(function.source_id).or_default().push(index);
        }
        // The instructions of a statement share its span, so each span start's line and
        // function are found once.
        let mut found = FxHashMap::<(u64, u64), (Option<u64>, Option<usize>)>::default();
        let mut line_and_function = |location: &SourceLocation| {
            *found
                .entry((location.source_id, location.offset))
                .or_insert_with(|| {
                    let function = by_source.get(&location.source_id).and_then(|candidates| {
                        narrowest_function(&self.functions, candidates, location.offset)
                    });
                    (self.line_of(location.source_id, location.offset), function)
                })
        };
        self.info
            .instructions
            .iter()
            .zip(locations)
            .zip(jumpdests)
            .map(|((instruction, location), jumpdest)| {
                let (line, function) = location
                    .as_ref()
                    .map_or((None, None), &mut line_and_function);
                InstructionFacts {
                    line,
                    function,
                    entry: function_entries.get(&instruction.offset).copied(),
                    marker: jump_marker(instruction),
                    jumpdest: *jumpdest,
                    location,
                }
            })
            .collect()
    }

    /// What the instruction at `pc` says, using the prepared index.
    fn facts_at_pc(&self, pc: u64) -> Option<&InstructionFacts> {
        self.facts.get(self.pc_index.get(pc)?)
    }

    /// Records which code generator produced the program.
    #[must_use]
    pub const fn with_code_generator(mut self, code_generator: Option<CodeGenerator>) -> Self {
        self.code_generator = code_generator;
        self
    }

    /// Records the hash of the code this info describes, so frames that record the hash
    /// of the code they run only map through matching info.
    #[must_use]
    pub fn with_code_hash(mut self, code_hash: Option<&str>) -> Self {
        self.code_hash = code_hash.map(normalize_address);
        self
    }

    /// Adds only the types from `sources`. Functions, source text, and paths do not change, so
    /// breakpoints do not stop in these files. Call it before `with_storage_layout`, because
    /// that copies the enums from `types`.
    #[must_use]
    pub fn with_declaration_sources<'a>(
        mut self,
        sources: impl IntoIterator<Item = (u64, &'a str)>,
        cache: &mut SourceCache,
    ) -> Self {
        for (source_id, text) in sources {
            self.types.extend_from(
                &cache
                    .read(source_id, text, language(Some(self.language)))
                    .types,
            );
        }
        self
    }

    /// Attaches the contract's storage layout, so state variables can be read by name.
    #[must_use]
    pub fn with_storage_layout(mut self, storage_layout: Option<StorageLayout>) -> Self {
        self.storage_layout = self.with_enum_variants(storage_layout);
        self
    }

    /// Attaches the layout of the contract's `transient` state variables.
    #[must_use]
    pub fn with_transient_storage_layout(mut self, layout: Option<StorageLayout>) -> Self {
        self.transient_storage_layout = self.with_enum_variants(layout);
        self
    }

    /// Attaches the errors the contract's ABI declares, so its revert data is decoded.
    #[must_use]
    pub fn with_errors(mut self, errors: Vec<ErrorAbi>) -> Self {
        self.errors = errors;
        self
    }

    /// Hands the sources' enum and user-defined value type declarations to a layout, so
    /// an enum shows by variant name and a value type is read as the type it wraps.
    fn with_enum_variants(&self, layout: Option<StorageLayout>) -> Option<StorageLayout> {
        layout.map(|mut layout| {
            layout.enum_variants = self.types.enum_variants_by_name();
            layout.value_types = self.types.value_types_by_name();
            layout
        })
    }

    /// The program this info describes, when the artifact says: ETHDebug programs and legacy
    /// source maps name their environment `create` or `call`. `None` describes either.
    fn code_environment(&self) -> Option<CodeEnvironment> {
        match self.info.environment.as_str() {
            "create" => Some(CodeEnvironment::Create),
            "call" => Some(CodeEnvironment::Call),
            _ => None,
        }
    }

    /// The function whose entry point `pc` is, when it is one.
    #[must_use]
    pub fn function_entry_at_pc(&self, pc: u64) -> Option<usize> {
        self.facts_at_pc(pc).and_then(|facts| facts.entry)
    }

    /// Whether the instruction at `pc` is a `JUMPDEST`.
    #[must_use]
    pub fn is_jumpdest(&self, pc: u64) -> bool {
        self.facts_at_pc(pc).is_some_and(|facts| facts.jumpdest)
    }

    /// What the artifact says about the jump the instruction at `pc` makes.
    #[must_use]
    pub fn jump_marker_at_pc(&self, pc: u64) -> JumpMarker {
        self.facts_at_pc(pc)
            .map_or(JumpMarker::None, |facts| facts.marker)
    }

    #[must_use]
    pub fn source_path(&self, source_id: u64) -> Option<&str> {
        self.info.sources.get(&source_id).map(String::as_str)
    }

    /// The one-based line a byte offset falls on, when the source text is available.
    #[must_use]
    pub fn line_of(&self, source_id: u64, offset: u64) -> Option<u64> {
        let starts = self.line_starts.get(&source_id)?;
        let offset = usize::try_from(offset).ok()?;
        Some(starts.partition_point(|start| *start <= offset) as u64)
    }

    #[must_use]
    pub fn column_of(&self, source_id: u64, offset: u64) -> Option<u64> {
        let starts = self.line_starts.get(&source_id)?;
        let line = self.line_of(source_id, offset)?;
        let line_start = *starts.get(usize::try_from(line).ok()?.checked_sub(1)?)?;
        Some(offset.saturating_sub(line_start as u64) + 1)
    }

    #[must_use]
    pub fn line_count(&self, source_id: u64) -> Option<u64> {
        self.line_starts
            .get(&source_id)
            .map(|starts| starts.len() as u64)
    }

    /// The text of one line, without its line ending.
    #[must_use]
    pub fn line_text(&self, source_id: u64, line: u64) -> Option<&str> {
        let source = self.source_contents.get(&source_id)?;
        let index = usize::try_from(line).ok()?.checked_sub(1)?;
        source.lines().nth(index)
    }

    /// The name a return parameter of `function` is written with; `None` for one left
    /// unnamed, which the parser calls `retN`.
    #[must_use]
    pub fn return_name<'a>(
        &self,
        function: &SourceFunction,
        value: &'a SourceLocal,
    ) -> Option<&'a str> {
        let source = self.source_contents.get(&function.source_id)?;
        let start = usize::try_from(value.declaration.start).ok()?;
        let end = usize::try_from(value.declaration.end).ok()?;
        let written = source.get(start..end)?;
        written
            .trim_end()
            .ends_with(value.name.as_str())
            .then_some(value.name.as_str())
    }

    /// The source span the compiler attached to the instruction at `pc`.
    #[must_use]
    pub fn location_at_pc(&self, pc: u64) -> Option<SourceLocation> {
        self.facts_at_pc(pc)?.location.clone()
    }

    /// The compiler's instruction at `pc`, using the prepared index.
    #[must_use]
    pub fn instruction_at_pc(&self, pc: u64) -> Option<&Instruction> {
        self.info.instructions.get(self.pc_index.get(pc)?)
    }

    /// Legacy source-map modifier depth at `pc`, when the artifact carries it.
    #[must_use]
    pub fn modifier_depth_at_pc(&self, pc: u64) -> Option<i64> {
        self.instruction_at_pc(pc)?.modifier_depth()
    }

    /// The narrowest parsed function whose declaration contains the span.
    #[must_use]
    pub fn function_for_location(&self, location: &SourceLocation) -> Option<usize> {
        let candidates = (0..self.functions.len())
            .filter(|index| self.functions[*index].source_id == location.source_id)
            .collect::<Vec<_>>();
        narrowest_function(&self.functions, &candidates, location.offset)
    }

    #[must_use]
    pub fn function_at_pc(&self, pc: u64) -> Option<&SourceFunction> {
        self.functions.get(self.facts_at_pc(pc)?.function?)
    }

    /// The line a breakpoint on `line` of `source_id` resolves to: the line itself when
    /// the compiler generated code that begins there, otherwise the first line of the
    /// narrowest statement that contains it, or nothing when no code maps to the line.
    ///
    /// Ranking matters because solc attaches the whole-contract span to the dispatcher,
    /// and that span intersects every line in the file.
    #[must_use]
    pub fn effective_line(&self, source_id: u64, line: u64) -> Option<u64> {
        if line == 0 || line > self.line_count(source_id)? {
            return None;
        }
        let mut narrowest = None::<(u64, u64)>;
        for instruction in &self.info.instructions {
            let Some(location) = instruction.source_location() else {
                continue;
            };
            if location.source_id != source_id {
                continue;
            }
            let start = self.line_of(source_id, location.offset)?;
            let end = self.line_of(
                source_id,
                location
                    .offset
                    .saturating_add(location.length.saturating_sub(1)),
            )?;
            if start > line || line > end {
                continue;
            }
            if start == line {
                return Some(line);
            }
            if narrowest.is_none_or(|(length, _)| location.length < length) {
                narrowest = Some((location.length, start));
            }
        }
        narrowest.map(|(_, start)| start)
    }
}

/// Lowercases an address and gives it a `0x` prefix, so addresses from the command line,
/// from a manifest, and from the stack compare equal.
#[must_use]
pub fn normalize_address(value: &str) -> String {
    let hex = value.trim_start_matches("0x").trim_start_matches("0X");
    format!("0x{}", hex.to_ascii_lowercase())
}

/// Whether a source path from the compiler matches what a user or an editor asked for:
/// the whole path, a trailing part of either (an editor sends absolute paths where the
/// compiler recorded relative ones), or just the file name.
#[must_use]
pub fn source_path_matches(source_path: &str, requested: &str) -> bool {
    source_path_matches_by_path(source_path, requested)
        || source_file_names_match(source_path, requested)
}

/// Whether a source path and a requested path end in the same file name.
fn source_file_names_match(source_path: &str, requested: &str) -> bool {
    fn file_name(path: &str) -> &str {
        path.rsplit('/').next().unwrap_or(path)
    }
    !requested.is_empty() && file_name(source_path) == file_name(requested)
}

/// Whether a source path matches by more than its file name: the whole path, or a trailing
/// part of either.
fn source_path_matches_by_path(source_path: &str, requested: &str) -> bool {
    fn ends_with_path(longer: &str, shorter: &str) -> bool {
        longer.ends_with(shorter)
            && longer
                .as_bytes()
                .get(longer.len() - shorter.len() - 1)
                .is_none_or(|byte| *byte == b'/')
    }
    source_path == requested
        || ends_with_path(source_path, requested)
        || ends_with_path(requested, source_path)
}

/// The narrowest of the `candidates` among `functions` whose declaration contains
/// `offset`; the first of them when several are as narrow.
fn narrowest_function(
    functions: &[SourceFunction],
    candidates: &[usize],
    offset: u64,
) -> Option<usize> {
    candidates
        .iter()
        .copied()
        .filter(|index| {
            let function = &functions[*index];
            function.declaration_start <= offset && offset <= function.body_end
        })
        .min_by_key(|index| {
            let function = &functions[*index];
            function.body_end.saturating_sub(function.declaration_start)
        })
}

fn line_starts(source: &str) -> Vec<usize> {
    let mut starts = vec![0];
    starts.extend(
        source
            .bytes()
            .enumerate()
            .filter(|(_, byte)| *byte == b'\n')
            .map(|(index, _)| index + 1),
    );
    starts
}

/// What an instruction's context says about the jump it makes.
fn jump_marker(instruction: &Instruction) -> JumpMarker {
    if !instruction.function_invocations().is_empty() {
        JumpMarker::Call
    } else if instruction.function_exit() == Some(FunctionExit::Return) {
        JumpMarker::Return
    } else {
        JumpMarker::None
    }
}

/// Identifies a source line across every contract in a [`StepMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LineKey {
    pub contract: usize,
    pub source_id: u64,
    pub line: u64,
}

/// Identifies a parsed source function across every contract in a [`StepMap`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FunctionId {
    pub contract: usize,
    pub function: usize,
}

/// Where one step is in the source, as a frontend shows it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepLocation {
    pub key: LineKey,
    /// True when the instruction itself is compiler-generated helper code and the
    /// location shown is the statement it was generated for.
    pub generated: bool,
    pub contract_name: String,
    pub path: String,
    pub offset: u64,
    pub length: u64,
    pub line: u64,
    pub column: u64,
    pub function: Option<FunctionId>,
    pub function_name: Option<String>,
}

/// A line breakpoint target resolved against the loaded sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLine {
    pub key: LineKey,
    pub path: String,
    /// The line the user asked for, which may sit inside the statement that `key` names.
    pub requested_line: u64,
}

/// A function breakpoint target resolved against the parsed sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedFunction {
    pub id: FunctionId,
    pub name: String,
    pub contract_name: String,
    pub path: String,
    pub line: u64,
}

/// One frame of the call structure at a step, innermost first in [`StepMap::frames`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Frame {
    /// Zero for the transaction's root frame.
    pub depth: u32,
    /// True for a frame the EVM entered with a call or a creation.
    pub external: bool,
    pub address: Option<String>,
    pub contract_name: Option<String>,
    pub function_name: Option<String>,
    /// The step the frame was entered at.
    pub entry_step: usize,
    /// The step the frame is at: the current step for the innermost frame, the call site
    /// for every frame above it.
    pub step: usize,
    pub pc: u64,
    pub location: Option<StepLocation>,
    /// The arguments the function was entered with, when the frame was entered at its
    /// entry point and the contract's argument order is known. Filled in by
    /// [`StepMap::frame_arguments`]; empty otherwise.
    pub arguments: Vec<FrameArgument>,
    /// True when the external call's arguments came from calldata, not the stack.
    pub arguments_from_calldata: bool,
    /// For a root frame, what its top-level call is, when the trace says.
    pub kind: Option<String>,
}

/// A frame while the steps are walked: where it was entered, the last step it has run
/// itself, and whether the EVM entered it with a call or a creation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct FrameRecord {
    pub(crate) entry_step: usize,
    pub(crate) last_step: usize,
    pub(crate) external: bool,
}

/// Lines of source around a step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceListing {
    pub path: String,
    pub current_line: u64,
    /// One-based line numbers with their text.
    pub lines: Vec<(u64, String)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LocationRef {
    key: LineKey,
    offset: u64,
    length: u64,
    function: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct StepInfo {
    /// The location shown for the step: its own span, or the statement generated code
    /// belongs to.
    location: Option<LocationRef>,
    /// True when `location` is inherited from the executing statement.
    generated: bool,
    /// The line the step counts as for stepping and breakpoints. `None` for steps without
    /// source and for the dispatcher, which belongs to no line a user steps through.
    key: Option<LineKey>,
    /// Which contract's code this step executes, when known.
    contract: Option<usize>,
    /// Index into the address table, when the executing address is known.
    address: Option<usize>,
    /// Index into the address table of the account whose storage this step reads and
    /// writes: the executing address, or the caller's for a `DELEGATECALL`.
    storage: Option<usize>,
    /// EVM depth, zero at the root.
    evm_depth: u32,
    /// True when this step starts a top-level call after the first.
    starts_root: bool,
    /// EVM depth plus the inferred internal-function depth, zero at the root.
    frame_depth: u32,
    /// True when this step enters a frame: an external call, or an internal function.
    frame_entry: bool,
    /// True when this step begins a run of one source line at its depth, skipping over
    /// deeper frames it calls into.
    line_start: bool,
}

/// The line of the nearest step at each frame depth, for a walk over the steps in one
/// direction. A step hides every deeper depth from the steps after it; a step without a
/// line does not hide the line at its own depth. A line is anything that stands for one:
/// its key, or the index of the step it is the line of.
#[derive(Debug)]
struct NearestLines<T> {
    /// Depths with a line, shallowest first. A depth that is missing has none.
    lines: Vec<(u32, T)>,
}

impl<T> Default for NearestLines<T> {
    fn default() -> Self {
        Self { lines: Vec::new() }
    }
}

impl<T: Copy> NearestLines<T> {
    /// Returns the line of the nearest step at `depth` walked past so far, or `None` when
    /// a shallower step or no step at that depth comes first.
    fn peek(&mut self, depth: u32) -> Option<T> {
        while self.lines.last().is_some_and(|(level, _)| *level > depth) {
            self.lines.pop();
        }
        match self.lines.last() {
            Some((level, line)) if *level == depth => Some(*line),
            _ => None,
        }
    }

    /// Walks past a step and returns the line of the nearest step before it at the same
    /// depth, or `None` when a shallower step or no step at that depth comes first.
    fn visit(&mut self, depth: u32, key: Option<T>) -> Option<T> {
        let nearest = self.peek(depth);
        if let Some(key) = key {
            if nearest.is_some() {
                self.lines.pop();
            }
            self.lines.push((depth, key));
        }
        nearest
    }

    /// Forgets every step walked past so far.
    fn clear(&mut self) {
        self.lines.clear();
    }
}

/// Per-step source locations and frame depths over one trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StepMap {
    contracts: Vec<ContractDebugInfo>,
    steps: Vec<StepInfo>,
    addresses: Vec<String>,
    pcs: Vec<u64>,
    /// Every EVM frame that reverted, as the step it was entered at and the step it
    /// reverted on, innermost first.
    reverted: Vec<(usize, usize)>,
    /// What this trace proved about where each contract's compiler leaves function
    /// parameters on the stack.
    argument_layouts: Vec<Evidence>,
    /// Per contract, whether local variables can be inferred, or why not.
    locals_support: Vec<Result<(), &'static str>>,
    /// Every distinct variable layout some step has, so a run of steps sharing one holds
    /// an index rather than a copy.
    variable_layouts: Vec<Vec<InferredVariable>>,
    /// Per step, the index into `variable_layouts`, or `NO_LAYOUT`.
    step_variables: Vec<u32>,
    /// The top-level calls, in execution order. Never empty.
    roots: Vec<RootCall>,
}

const NO_LAYOUT: u32 = u32::MAX;
/// The layout of a frame the optimizer inlined: its variables have no slots of their own.
const INLINED_LAYOUT: u32 = u32::MAX - 1;

/// What a variable is to the function whose frame holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VariableKind {
    Parameter,
    Return,
    Local,
}

/// A variable of the executing function, with the stack slot inferred for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InferredVariable {
    pub name: String,
    /// The declared type, with its data location.
    pub ty: String,
    pub kind: VariableKind,
    /// The slot, counted from the bottom of the stack, of the variable's first word;
    /// `None` when the variable is in scope but its frame could not be placed.
    pub slot: Option<usize>,
    /// How many stack words the variable takes: two for a `calldata` slice, whose words
    /// are its offset and its length, one for everything else.
    pub words: usize,
}

/// Whether local variables are known at a step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalsStatus<'a> {
    /// The executing function's variables, inferred from the legacy stack layout.
    Inferred(&'a [InferredVariable]),
    /// Nothing can be inferred here, and why.
    Unavailable(&'static str),
}

/// What a trace has shown about one contract's argument passing. Only a proof is used;
/// a contradiction disables arguments for the contract entirely, because it means the
/// entry point we detect is not where the parameters are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Evidence {
    /// Nothing in the trace said either way.
    Unknown,
    /// A frame whose arguments we knew did not have them on top of its entry stack.
    Contradicted,
    /// The parameters are the top words; the order was not established.
    TopWords,
    /// The parameters are the top words, in this order.
    Ordered(ArgumentOrder),
}

impl Evidence {
    /// Keeps the stronger of two observations, and a contradiction over everything: one
    /// frame that disagrees is enough to stop guessing for the whole contract.
    fn merge(self, other: Self) -> Self {
        match (self, other) {
            (Self::Contradicted, _) | (_, Self::Contradicted) => Self::Contradicted,
            (Self::Ordered(order), _) | (_, Self::Ordered(order)) => Self::Ordered(order),
            (Self::TopWords, _) | (_, Self::TopWords) => Self::TopWords,
            _ => Self::Unknown,
        }
    }

    fn layout(self) -> Option<ArgumentLayout> {
        match self {
            Self::Ordered(order) => Some(ArgumentLayout::Ordered(order)),
            Self::TopWords => Some(ArgumentLayout::TopWords),
            Self::Unknown | Self::Contradicted => None,
        }
    }
}

/// What the first pass records about a step: its EVM frame and its own span.
#[derive(Debug, Clone, Copy)]
struct FramedStep {
    evm_depth: u32,
    frame_id: u32,
    /// Index into the top-level calls of the one this step belongs to.
    root: usize,
    contract: Option<usize>,
    address: Option<usize>,
    storage: Option<usize>,
    location: Option<LocationRef>,
    /// The function this step's program counter is the entry point of.
    entry: Option<usize>,
    /// What the artifact says about the jump this step makes.
    marker: JumpMarker,
}

struct EvmFrame {
    id: u32,
    contract: Option<usize>,
    address: Option<usize>,
    /// The account whose storage the frame reads and writes.
    storage: Option<usize>,
    /// The step the frame was entered at.
    entry_step: usize,
}

/// What is known about an EVM frame as it is entered.
#[derive(Clone)]
struct FrameEntered {
    /// The address whose code the frame runs; `None` when nothing recorded it, or for a
    /// creation whose address the backend did not report.
    address: Option<String>,
    /// The hash of the code the frame runs, when the backend recorded it.
    code_hash: Option<String>,
    environment: CodeEnvironment,
    /// Whether the frame runs against its caller's storage.
    delegated: bool,
}

impl FrameEntered {
    /// The calls and creations the backend recorded, by the step each was entered at,
    /// so that entering a frame finds its record without searching them all. A call that
    /// ran no steps, such as one to a precompile, ends at the step it started and is not a
    /// frame in the trace; of two records entered at one step, a call is taken before a
    /// creation and an earlier record before a later one.
    fn recorded(trace: &TransactionTrace) -> FxHashMap<usize, Self> {
        let entered = |entry: Option<usize>, exit: Option<usize>| {
            entry.filter(|entry| exit.is_none_or(|exit| exit > *entry))
        };
        let artifacts = &trace.artifacts;
        let mut recorded = FxHashMap::default();
        for call in &artifacts.calls {
            if let Some(step) = entered(call.entry_step, call.exit_step) {
                recorded.entry(step).or_insert_with(|| Self {
                    address: Some(call.bytecode_address.clone()),
                    code_hash: call.code_hash.clone(),
                    environment: CodeEnvironment::Call,
                    delegated: matches!(call.call_type.as_str(), "DELEGATECALL" | "CALLCODE"),
                });
            }
        }
        for creation in &artifacts.creations {
            if let Some(step) = entered(creation.entry_step, creation.exit_step) {
                recorded.entry(step).or_insert_with(|| Self {
                    address: creation.address.clone(),
                    code_hash: creation.code_hash.clone(),
                    environment: CodeEnvironment::Create,
                    delegated: false,
                });
            }
        }
        recorded
    }

    /// What the call instruction at `caller` says about the frame it entered.
    fn from_call(trace: &TransactionTrace, caller: Option<usize>) -> Self {
        let op = caller.map(|caller| trace.steps.step(caller).op());
        Self {
            address: caller.and_then(|caller| call_target(trace.steps.step(caller))),
            code_hash: None,
            environment: if matches!(op, Some(opcode::CREATE | opcode::CREATE2)) {
                CodeEnvironment::Create
            } else {
                CodeEnvironment::Call
            },
            delegated: matches!(op, Some(opcode::DELEGATECALL | opcode::CALLCODE)),
        }
    }
}

/// One internal frame: a function, or a placeholder for a compiler-generated helper
/// entered through a marked call, which absorbs the matching marked return and counts as
/// no frame of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FrameEntry {
    function: Option<usize>,
    /// Where the frame returns to: the tag the caller pushed before the arguments, read
    /// off the stack at the call. A jump landing there is the return, whatever function
    /// it lands in, which is what tells a return from a recursive call apart from
    /// staying in the function.
    return_pc: Option<u64>,
    /// The frame's variables, tracked when the contract's code generator keeps them at
    /// fixed stack slots.
    variables: Option<FrameVariables>,
}

/// The stack slots of one frame's variables, following solc's legacy code generator.
///
/// That generator keeps every variable at a fixed slot: the parameters are the words
/// below the height the function was entered at, the return parameters are reserved right
/// above them at entry, and each local takes the next free slot when its declaration
/// executes and gives it back at the end of its block. So once the frame's base is known,
/// a live local's slot is the locals base plus the number of locals declared before it
/// that are still in scope, which the source alone decides.
///
/// The base is the calling convention's: the parameters are the top words at the entry
/// of the function's body, whether an internal call or the dispatcher jumped there, and
/// the optimizer keeps that whatever it does inside a block. When the entry was not seen
/// the frame is placed by whichever comes first: the first return parameter's
/// reservation, or the first local's, or the first instruction of the body; those read
/// single instructions, which the optimizer may reorder.
#[derive(Debug, Clone, PartialEq, Eq)]
struct FrameVariables {
    /// The slot of the first parameter, once established.
    params_base: Option<usize>,
    /// The slot of each return parameter, once known.
    returns: Vec<Option<usize>>,
    /// The slot the first live local occupies, once established.
    locals_base: Option<usize>,
    /// Whether a step of the function body has been seen.
    body_seen: bool,
    /// The layout last computed for the frame, which steps without a location of their
    /// own in the function inherit.
    layout: Option<u32>,
    /// The stack slots the function's modifiers hold below its body's locals: their
    /// parameters, and the locals each has declared by its `_`. `None` when a modifier's
    /// declaration was not found, so the body's first instruction places the locals.
    modifier_slots: Option<usize>,
    /// Whether the frame was reached without a jump onto the function's entry: the
    /// optimizer inlined the call, and the function's variables have no slots of their
    /// own — its parameters are the caller's expressions, its results the caller's
    /// temporaries.
    inlined: bool,
    /// What `layout` was computed from, so a step that changes none of it reuses the
    /// layout instead of building it again.
    layout_inputs: LayoutInputs,
    /// The stack slots the function's parameters take, counted once from their types
    /// rather than at every step.
    param_slots: usize,
    /// The span and stack height of the step last followed.
    last_span: Option<ByteRange>,
    last_height: usize,
}

/// Everything a frame's layout depends on besides its function: the slots placed so far
/// and which locals are in scope. Two steps with the same inputs have the same layout.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct LayoutInputs {
    params_base: Option<usize>,
    returns: Vec<Option<usize>>,
    locals_base: Option<usize>,
    /// Per local of the function, whether it was in scope.
    in_scope: Vec<bool>,
}

impl FrameVariables {
    fn new(
        function: &SourceFunction,
        params_base: Option<usize>,
        modifier_slots: Option<usize>,
    ) -> Self {
        Self {
            params_base,
            returns: vec![None; function.returns.len()],
            locals_base: None,
            body_seen: false,
            layout: None,
            modifier_slots,
            inlined: false,
            layout_inputs: LayoutInputs::default(),
            param_slots: parameter_slots(&function.params),
            last_span: None,
            last_height: 0,
        }
    }

    /// Places the return parameters and the locals from known parameters: the returns
    /// sit right above the parameters, the locals above those and the modifiers' slots.
    fn place_from_parameters(&mut self, function: &SourceFunction) {
        let Some(base) = self.params_base else {
            return;
        };
        let returns_base = base + self.param_slots;
        for (index, slot) in self.returns.iter_mut().enumerate() {
            slot.get_or_insert(returns_base + index);
        }
        if self.locals_base.is_none() {
            if let Some(modifier_slots) = self.modifier_slots {
                self.locals_base = Some(returns_base + function.returns.len() + modifier_slots);
            }
        }
    }

    /// Follows the frame's variables through one step of its function's own code, at
    /// `span` with the stack `height` high, and returns the layout after it.
    fn track(
        &mut self,
        function: &SourceFunction,
        span: ByteRange,
        height: usize,
        layouts: &mut Vec<Vec<InferredVariable>>,
    ) -> u32 {
        // Following a step only places what is not placed yet, from its span, so a step
        // of the span the last one had places nothing more and has its layout, unless
        // something else placed a slot since. The height only matters while the locals
        // are not placed: a local the span declares is placed below it.
        if !self.inlined
            && self.last_span == Some(span)
            && (self.locals_base.is_some() || self.last_height == height)
        {
            if let Some(id) = self.layout {
                let inputs = &self.layout_inputs;
                if inputs.params_base == self.params_base
                    && inputs.locals_base == self.locals_base
                    && inputs.returns == self.returns
                {
                    self.last_height = height;
                    return id;
                }
            }
        }
        let id = self.track_span(function, span, height, layouts);
        self.last_span = Some(span);
        self.last_height = height;
        id
    }

    /// [`FrameVariables::track`] for a step whose layout is worked out again.
    fn track_span(
        &mut self,
        function: &SourceFunction,
        span: ByteRange,
        height: usize,
        layouts: &mut Vec<Vec<InferredVariable>>,
    ) -> u32 {
        if self.inlined {
            self.layout = Some(INLINED_LAYOUT);
            return INLINED_LAYOUT;
        }
        let length = span.end - span.start;
        let param_slots = self.param_slots;
        // Known parameters place everything else before any instruction is read.
        self.place_from_parameters(function);
        // The body's first instruction runs right above whatever was reserved before it:
        // the first local goes there, and without modifiers in between that is right
        // above the parameters and the return parameters. A modifier resumed after its
        // `_` is not at its beginning.
        let at_beginning = function
            .placeholder
            .is_none_or(|placeholder| span.start < placeholder);
        if !self.body_seen
            && at_beginning
            && span.start >= function.body_start
            && span.start < function.body_end
        {
            self.body_seen = true;
            if self.locals_base.is_none() {
                self.locals_base = Some(height);
            }
            if self.params_base.is_none() && !function.has_modifiers {
                self.params_base = height.checked_sub(param_slots + function.returns.len());
            }
        }
        // A return parameter's reservation runs at entry, before any modifier, so the
        // first one's slot also says where the parameters end.
        for (index, parameter) in function.returns.iter().enumerate() {
            if self.returns[index].is_none() && parameter.declaration.covers(span.start, length) {
                self.returns[index] = Some(height);
                if index == 0 && self.params_base.is_none() {
                    self.params_base = height.checked_sub(param_slots);
                }
            }
        }
        // The first local reservation seen places every local, which is what places them
        // when a modifier's slots sit between the parameters and the body.
        if self.locals_base.is_none() {
            if let Some((index, _)) = function
                .locals
                .iter()
                .enumerate()
                .find(|(_, local)| local.statement.covers(span.start, length))
            {
                self.locals_base = height.checked_sub(live_index(function, index, span.start));
            }
        }
        // Parameters a reservation just placed place the rest.
        self.place_from_parameters(function);

        // The layout is a function of its inputs, so unchanged inputs give the layout
        // computed last. In a loop that is almost every step.
        let inputs = &self.layout_inputs;
        if let Some(id) = self.layout {
            if inputs.params_base == self.params_base
                && inputs.locals_base == self.locals_base
                && inputs.returns == self.returns
                && inputs.in_scope.len() == function.locals.len()
                && function
                    .locals
                    .iter()
                    .zip(&inputs.in_scope)
                    .all(|(local, in_scope)| local.scope.contains(span.start) == *in_scope)
            {
                debug_assert_eq!(
                    layouts[id as usize],
                    self.layout_at(function, span.start),
                    "a cache hit must give the layout its inputs compute"
                );
                return id;
            }
        }

        let layout = self.layout_at(function, span.start);
        let id = match self.layout {
            Some(id) if layouts[id as usize] == layout => id,
            _ => {
                layouts.push(layout);
                (layouts.len() - 1) as u32
            }
        };
        self.layout = Some(id);
        let inputs = &mut self.layout_inputs;
        inputs.params_base = self.params_base;
        inputs.returns.clone_from(&self.returns);
        inputs.locals_base = self.locals_base;
        inputs.in_scope.clear();
        inputs.in_scope.extend(
            function
                .locals
                .iter()
                .map(|local| local.scope.contains(span.start)),
        );
        id
    }

    /// The frame's variables at `offset` in its function's own code, as the parameters'
    /// base, the return slots, and the locals' base place them.
    fn layout_at(&self, function: &SourceFunction, offset: u64) -> Vec<InferredVariable> {
        let mut layout = Vec::new();
        if let Some(base) = self.params_base {
            let mut slot = base;
            for parameter in &function.params {
                let size = parameter_stack_slots(parameter);
                layout.push(InferredVariable {
                    name: parameter.name.clone(),
                    ty: match &parameter.location {
                        Some(location) => format!("{} {location}", parameter.ty),
                        None => parameter.ty.clone(),
                    },
                    kind: VariableKind::Parameter,
                    slot: Some(slot),
                    words: size,
                });
                slot += size;
            }
        }
        for (index, parameter) in function.returns.iter().enumerate() {
            layout.push(InferredVariable {
                name: parameter.name.clone(),
                ty: parameter.declared_type(),
                kind: VariableKind::Return,
                slot: self.returns[index],
                words: 1,
            });
        }
        for (index, local) in function.locals.iter().enumerate() {
            if local.scope.contains(offset) {
                layout.push(InferredVariable {
                    name: local.name.clone(),
                    ty: local.declared_type(),
                    kind: VariableKind::Local,
                    slot: self
                        .locals_base
                        .map(|base| base + live_index(function, index, offset)),
                    words: 1,
                });
            }
        }
        layout
    }
}

/// How many of the function's locals declared before `index` are in scope at `offset`:
/// the slots the legacy code generator has taken for locals at that point.
fn live_index(function: &SourceFunction, index: usize, offset: u64) -> usize {
    let declaration = function.locals[index].declaration.start;
    function
        .locals
        .iter()
        .filter(|other| other.scope.contains(offset) && other.declaration.start < declaration)
        .count()
}

/// The calldata of the frame executing `step`: the input of its top-level call in `roots`
/// at the root, the recorded call's input in a nested frame, and empty when the backend
/// did not record that call.
pub(crate) fn calldata_for_step<'a>(
    trace: &'a TransactionTrace,
    roots: &[RootCall],
    step: usize,
) -> &'a str {
    let root_input = roots
        .get(root_index(roots, step))
        .map_or("", |root| root.input(trace));
    frame_calldata(trace, step, root_input)
}

/// The calldata of the frame executing `step`, given its top-level call's input.
fn frame_calldata<'a>(trace: &'a TransactionTrace, step: usize, root_input: &'a str) -> &'a str {
    let root_depth = trace.steps.first().map_or(0, |first| first.depth());
    let depth = trace
        .steps
        .get(step)
        .map_or(root_depth, |current| current.depth());
    if depth == root_depth {
        return root_input;
    }
    trace
        .artifacts
        .calls
        .iter()
        .filter(|call| {
            call.entry_step.is_some_and(|entry| entry <= step)
                && call.exit_step.is_none_or(|exit| step < exit)
        })
        .max_by_key(|call| call.depth)
        .map_or("", |call| call.input.as_str())
}

/// Whether `step` ends its frame with a failure: a `REVERT`, or an error a backend
/// reported on an instruction that does not halt successfully.
fn halts_with_failure(step: StepView<'_>) -> bool {
    let op = step.op();
    op == opcode::REVERT
        || step.error().is_some()
            && !matches!(op, opcode::RETURN | opcode::STOP | opcode::SELFDESTRUCT)
}

/// How many stack words a parameter takes: a `calldata` slice of a dynamic type is an
/// offset and a length, an external function is an address and a selector, and
/// everything else is one word.
fn parameter_stack_slots(parameter: &SourceParam) -> usize {
    let dynamic =
        parameter.ty == "bytes" || parameter.ty == "string" || parameter.ty.ends_with("[]");
    if parameter.location.as_deref() == Some("calldata") && dynamic
        || parameter.ty.starts_with("function")
    {
        2
    } else {
        1
    }
}

fn parameter_slots(parameters: &[SourceParam]) -> usize {
    parameters.iter().map(parameter_stack_slots).sum()
}

/// The stack slots the first `count` modifiers of `function` hold while the code they
/// wrap runs: each modifier's parameters, and the locals it has declared by its `_`.
/// `None` when a modifier's declaration is not among the parsed functions (a base
/// contract's source that was not loaded, or a base constructor call in the header).
fn modifier_slots(
    contract: &ContractDebugInfo,
    function: &SourceFunction,
    count: usize,
) -> Option<usize> {
    let mut slots = 0;
    for name in function.modifiers.iter().take(count) {
        let modifier = contract.functions.iter().find(|candidate| {
            candidate.placeholder.is_some()
                && candidate.name == *name
                && candidate.source_id == function.source_id
        });
        let modifier = modifier.or_else(|| {
            contract
                .functions
                .iter()
                .find(|candidate| candidate.placeholder.is_some() && candidate.name == *name)
        })?;
        let placeholder = modifier.placeholder?;
        let live = modifier
            .locals
            .iter()
            .filter(|local| {
                local.declaration.start < placeholder && local.scope.contains(placeholder)
            })
            .count();
        slots += parameter_slots(&modifier.params) + live;
    }
    Some(slots)
}

/// Whether a contract's variables can be inferred from the stack, or why not.
fn locals_support(contract: &ContractDebugInfo, evidence: Evidence) -> Result<(), &'static str> {
    if !language(Some(contract.language)).uses_solidity_layouts() {
        return Err("this language has no compiler-reported local variable locations");
    }
    match (contract.code_generator, evidence.layout()) {
        (_, Some(ArgumentLayout::Ordered(ArgumentOrder::FirstOnTop))) => Err(
            "this trace shows the via-IR calling convention, whose stack layout cannot be \
             recovered without compiler-reported variable locations",
        ),
        (Some(CodeGenerator::ViaIr), _) => Err(
            "this contract was compiled through the via-IR pipeline, whose stack layout cannot \
             be recovered without compiler-reported variable locations",
        ),
        (Some(CodeGenerator::Legacy), _) | (None, Some(ArgumentLayout::Ordered(_))) => Ok(()),
        (None, _) => Err(
            "the code generator is not known; only solc's legacy pipeline keeps variables at \
             fixed stack slots",
        ),
    }
}

/// The inferred Solidity state of one EVM frame.
#[derive(Default)]
struct InternalFrame {
    /// The frames active in this EVM frame, innermost last.
    functions: Vec<FrameEntry>,
    /// How many of `functions` are functions rather than helper placeholders.
    named: usize,
    /// How many functions the EVM frames below this one have active, which cannot
    /// change while this one runs.
    named_below: usize,
    /// The last real statement executed in this frame, which generated code belongs to.
    statement: Option<LocationRef>,
    /// The variables of frames that were left without returning, by function: a modifier
    /// hands over to the body it wraps and resumes after it with its slots still there.
    remembered: FxHashMap<usize, FrameVariables>,
}

impl InternalFrame {
    /// The innermost function, looking past helper placeholders.
    fn active(&self) -> Option<usize> {
        self.functions.iter().rev().find_map(|entry| entry.function)
    }

    fn is_active(&self, function: usize) -> bool {
        self.active() == Some(function)
    }

    fn push_function(
        &mut self,
        function: usize,
        return_pc: Option<u64>,
        variables: Option<FrameVariables>,
    ) {
        self.functions.push(FrameEntry {
            function: Some(function),
            return_pc,
            variables,
        });
        self.named += 1;
    }

    /// Leaves the innermost function or placeholder.
    fn pop(&mut self) {
        if self
            .functions
            .pop()
            .is_some_and(|entry| entry.function.is_some())
        {
            self.named -= 1;
        }
    }

    /// Leaves every function and placeholder.
    fn clear(&mut self) {
        self.functions.clear();
        self.named = 0;
    }

    /// The functions active in this EVM frame and the ones below it.
    fn depth(&self) -> usize {
        self.named_below + self.named
    }

    fn push_placeholder(&mut self) {
        self.functions.push(FrameEntry {
            function: None,
            return_pc: None,
            variables: None,
        });
    }

    /// Whether a jump landing on `pc` returns from the innermost frame.
    fn returns_to(&self, pc: u64) -> bool {
        self.functions
            .last()
            .is_some_and(|entry| entry.return_pc == Some(pc))
    }
}

/// Places the parameters of `function` when the step at `index` lands on a `JUMPDEST`
/// carrying its declaration with the decoded parameters as the top words of the stack:
/// its body's entry tag, jumped to by the dispatcher (`from_call`), or the dispatcher's
/// landing back from the decoder, which is where the body follows directly when the
/// optimizer inlined it. That is the calling convention, which the optimizer keeps. The
/// frame's calldata, when it names this function, must agree with those words, or
/// nothing is placed; nor is anything placed once the body has run, which rules out the
/// dispatcher's return tag.
#[allow(clippy::too_many_arguments)]
fn place_at_entry_landing(
    frame: &mut InternalFrame,
    contract: &ContractDebugInfo,
    function: usize,
    trace: &TransactionTrace,
    root_input: &str,
    index: usize,
    own: LocationRef,
    height: usize,
    from_call: bool,
) {
    let Some(declared) = contract.functions.get(function) else {
        return;
    };
    let at_declaration = contract.is_jumpdest(trace.steps.step(index).pc())
        && own.offset == declared.declaration_start;
    let from_dispatcher =
        !from_call || (index > 0 && framed_declaration(trace, contract, index - 1, declared));
    if !at_declaration || !from_dispatcher {
        return;
    }
    let entry = frame
        .functions
        .iter_mut()
        .rev()
        .find(|entry| entry.function == Some(function));
    let Some(variables) = entry.and_then(|entry| entry.variables.as_mut()) else {
        return;
    };
    if variables.params_base.is_some() || variables.body_seen {
        return;
    }
    let stack = trace.steps.step(index).stack().to_vec();
    let calldata = frame_calldata(trace, index, root_input);
    if argument_evidence(declared, calldata, &stack) == Evidence::Contradicted {
        return;
    }
    variables.params_base = height.checked_sub(parameter_slots(&declared.params));
}

/// Whether the step at `index` is a `JUMP` attributed to the declaration of `function`
/// as a whole: the dispatcher's jump into its body.
fn framed_declaration(
    trace: &TransactionTrace,
    contract: &ContractDebugInfo,
    index: usize,
    function: &SourceFunction,
) -> bool {
    let step = trace.steps.step(index);
    if step.op() != opcode::JUMP {
        return false;
    }
    contract.location_at_pc(step.pc()).is_some_and(|location| {
        location.source_id == function.source_id && location.offset == function.declaration_start
    })
}

/// The slot of the first parameter of the modifier `function`, from the placed function
/// it runs for: above that function's parameters and return parameters, and the slots of
/// the modifiers invoked before it.
fn modifier_base(
    frame: &InternalFrame,
    contract: &ContractDebugInfo,
    function: usize,
) -> Option<usize> {
    let modifier = contract.functions.get(function)?;
    modifier.placeholder?;
    let parent = frame
        .functions
        .iter()
        .rev()
        .find(|entry| entry.function.is_some())?;
    let parent_function = contract.functions.get(parent.function?)?;
    let position = parent_function
        .modifiers
        .iter()
        .position(|name| *name == modifier.name)?;
    let parent_base = parent.variables.as_ref()?.params_base?;
    let before = modifier_slots(contract, parent_function, position)?;
    Some(
        parent_base
            + parameter_slots(&parent_function.params)
            + parent_function.returns.len()
            + before,
    )
}

impl StepMap {
    /// Maps every step of `trace` through the contracts' debug info.
    ///
    /// The root frame executes the transaction's target, or the created contract for a
    /// deployment; a trace with several top-level calls has a root frame for each. A
    /// contract given with an address describes the frames that execute that address and
    /// no others. When only one contract is given and the trace has one root, a contract
    /// that names no address describes the root, so a single `--ethdebug-dir <dir>`
    /// applies to the transaction it was passed for; so does one given with an address
    /// when the root's own is unknown, as a creation's can be.
    #[must_use]
    pub fn new(trace: &TransactionTrace, contracts: Vec<ContractDebugInfo>) -> Self {
        Self::build(trace, contracts, true)
    }

    /// Keeps single-instruction source stops when testing compiler debug information.
    ///
    /// Interactive stepping smooths brief line excursions. A compiler regression test
    /// must observe them: an optimized getter can map its entire body to one `SLOAD`.
    #[must_use]
    pub fn for_debug_diff(trace: &TransactionTrace, contracts: Vec<ContractDebugInfo>) -> Self {
        Self::build(trace, contracts, false)
    }

    fn build(trace: &TransactionTrace, contracts: Vec<ContractDebugInfo>, smooth: bool) -> Self {
        let mut addresses = Vec::<String>::new();
        let mut address_index = FxHashMap::<String, usize>::default();
        let mut intern = |address: &str| -> usize {
            let address = normalize_address(address);
            *address_index.entry(address.clone()).or_insert_with(|| {
                addresses.push(address);
                addresses.len() - 1
            })
        };
        // The contract describing the code a frame at `address` runs. A contract's creation
        // and deployed programs are separate artifacts at the same address, so the one for
        // the frame's environment is preferred, and one that names no environment describes
        // both. When only the other program is loaded it still names the address's sources,
        // and is used as before.
        let roots = root_calls(trace);
        let single_root = roots.len() == 1;
        let contract_for = |address: Option<&str>,
                            code_hash: Option<&str>,
                            environment: CodeEnvironment,
                            root: bool|
         -> Option<usize> {
            let address = address.map(normalize_address);
            let code_hash = code_hash.map(normalize_address);
            if let Some(address) = &address {
                // When both name the code they describe, it must be the same code.
                let mut at_address = contracts.iter().enumerate().filter(|(_, contract)| {
                    contract.address.as_deref() == Some(address)
                        && (code_hash.is_none()
                            || contract.code_hash.is_none()
                            || contract.code_hash == code_hash)
                });
                let exact = at_address.clone().find(|(_, contract)| {
                    contract
                        .code_environment()
                        .is_none_or(|candidate| candidate == environment)
                });
                if let Some((index, _)) = exact.or_else(|| at_address.next()) {
                    return Some(index);
                }
            }
            // A lone contract stands for the lone root only where nothing says otherwise:
            // it names no address, or the root's is unknown. One loaded for an address the
            // root does not run describes other code, and the root has no debug info.
            let [only] = contracts.as_slice() else {
                return None;
            };
            (root && single_root && (only.address.is_none() || address.is_none())).then_some(0)
        };

        // Pass 1: EVM frames, executing addresses, and each step's own span.
        let root_depth = trace.steps.first().map_or(0, |step| step.depth());
        let mut next_frame_id = 0_u32;
        let mut evm_frames = Vec::<EvmFrame>::new();
        let mut upcoming_roots = roots.iter().enumerate().peekable();
        let mut current_root = 0;
        let mut reverted = Vec::new();
        let mut framed = Vec::with_capacity(trace.steps.len());
        let recorded = FrameEntered::recorded(trace);
        for (index, step) in trace.steps.iter().enumerate() {
            let evm_depth = step.depth().saturating_sub(root_depth) as usize;
            if let Some((position, root)) =
                upcoming_roots.next_if(|(_, root)| root.entry_step == index)
            {
                current_root = position;
                // A top-level call starts here and replaces the previous one's frames.
                let environment = if root.creation(trace) {
                    CodeEnvironment::Create
                } else {
                    CodeEnvironment::Call
                };
                let root_address = root.address(trace);
                let root_code_hash = root.code_hash(trace);
                let address = root_address.map(&mut intern);
                evm_frames.clear();
                evm_frames.push(EvmFrame {
                    id: next_frame_id,
                    contract: contract_for(root_address, root_code_hash, environment, true),
                    address,
                    storage: address,
                    entry_step: index,
                });
                next_frame_id += 1;
            }
            evm_frames.truncate(evm_depth + 1);
            while evm_frames.len() <= evm_depth {
                // A new EVM frame. The backend's record of the call or creation entered at
                // this step names the code it runs; without one, the callee's code address
                // is on the caller's stack at the call instruction, the step before this
                // one, and a `CREATE` leaves no address there at all.
                let call = (evm_frames.len() == evm_depth)
                    .then(|| index.checked_sub(1))
                    .flatten();
                let entered = recorded
                    .get(&index)
                    .filter(|_| evm_frames.len() == evm_depth)
                    .cloned()
                    .unwrap_or_else(|| FrameEntered::from_call(trace, call));
                let address = entered.address.as_deref().map(&mut intern);
                // A `DELEGATECALL` or `CALLCODE` runs the callee's code against the
                // caller's storage; every other call has the callee's own.
                let storage = if entered.delegated {
                    evm_frames.last().and_then(|frame| frame.storage)
                } else {
                    address
                };
                evm_frames.push(EvmFrame {
                    id: next_frame_id,
                    contract: contract_for(
                        entered.address.as_deref(),
                        entered.code_hash.as_deref(),
                        entered.environment,
                        false,
                    ),
                    address,
                    storage,
                    entry_step: index,
                });
                next_frame_id += 1;
            }
            // Only the step a frame ends on says how it ended: some nodes put an error such
            // as `CallOrCreate` on every call instruction, which then carries on.
            let ends_frame = trace
                .steps
                .get(index + 1)
                .is_none_or(|next| next.depth() < step.depth())
                || upcoming_roots
                    .peek()
                    .is_some_and(|(_, root)| root.entry_step == index + 1);
            if ends_frame && halts_with_failure(step) {
                let entry_step = evm_frames
                    .last()
                    .expect("the root frame is never popped")
                    .entry_step;
                reverted.push((entry_step, index));
            }
            let frame = evm_frames.last().expect("the root frame is never popped");
            let facts = frame
                .contract
                .and_then(|index| contracts[index].facts_at_pc(step.pc()));
            let location = frame.contract.zip(facts).and_then(|(contract, facts)| {
                let location = facts.location.as_ref()?;
                Some(LocationRef {
                    key: LineKey {
                        contract,
                        source_id: location.source_id,
                        line: facts.line?,
                    },
                    offset: location.offset,
                    length: location.length,
                    function: facts.function,
                })
            });
            framed.push(FramedStep {
                evm_depth: evm_depth as u32,
                frame_id: frame.id,
                root: current_root,
                contract: frame.contract,
                address: frame.address,
                storage: frame.storage,
                location,
                entry: facts.and_then(|facts| facts.entry),
                marker: facts.map_or(JumpMarker::None, |facts| facts.marker),
            });
        }

        // Pass 2: a step outside every function is generated code for the statement that
        // is executing, unless no function runs later in its EVM frame; then it is the
        // dispatcher finishing up after the function returned. A frame that fails has no
        // such epilogue: the code that reverts after its last statement is that
        // statement's, as a `require` or a checked operation is.
        let structured = |contract: Option<usize>| {
            contract.is_some_and(|index| !contracts[index].functions.is_empty())
        };
        // Frame ids are dense from zero, so a flag per id stands in for a set of them.
        let mut function_follows = vec![false; next_frame_id as usize];
        let mut seen = vec![false; next_frame_id as usize];
        let mut fails = vec![false; next_frame_id as usize];
        let mut epilogue = vec![false; framed.len()];
        for (index, step) in framed.iter().enumerate().rev() {
            let frame = step.frame_id as usize;
            // Walking backwards, a frame's first step met is its last.
            if !seen[frame] {
                seen[frame] = true;
                fails[frame] = halts_with_failure(trace.steps.step(index));
            }
            match step.location.map(|location| location.function) {
                Some(Some(_)) => {
                    function_follows[frame] = true;
                }
                Some(None) if structured(step.contract) => {
                    epilogue[index] = !function_follows[frame] && !fails[frame];
                }
                _ => {}
            }
        }

        let argument_layouts = prove_argument_layouts(trace, &contracts, &framed);
        let locals_support = contracts
            .iter()
            .zip(&argument_layouts)
            .map(|(contract, evidence)| locals_support(contract, *evidence))
            .collect::<Vec<_>>();

        // Pass 3: the virtual function stack per EVM frame, frame depths, the line each
        // step counts as, and the variables of the frame executing it.
        let mut internal = Vec::<InternalFrame>::new();
        let mut steps = Vec::with_capacity(framed.len());
        let mut pcs = Vec::with_capacity(framed.len());
        let mut variable_layouts = Vec::<Vec<InferredVariable>>::new();
        let mut step_variables = Vec::with_capacity(framed.len());
        for (index, step) in framed.iter().enumerate() {
            let height = trace.steps.step(index).stack().len();
            // Variables are tracked for a frame whose contract keeps them at fixed slots.
            // A frame entered by a jump from inside another function has its parameters
            // on top of the stack at entry, which places them; a public function entered
            // from the dispatcher is placed later, by its first reservation.
            let frame_variables = |function: usize| -> Option<FrameVariables> {
                let contract_index = step.contract?;
                locals_support[contract_index].ok()?;
                let contract = &contracts[contract_index];
                let function = contract.functions.get(function)?;
                let landed_from_function = index > 0
                    && framed[index - 1].frame_id == step.frame_id
                    && trace.steps.step(index - 1).op() == opcode::JUMP
                    && framed[index - 1]
                        .location
                        .is_some_and(|location| location.function.is_some());
                let params_base = landed_from_function
                    .then(|| height.checked_sub(parameter_slots(&function.params)))
                    .flatten();
                Some(FrameVariables::new(
                    function,
                    params_base,
                    modifier_slots(contract, function, function.modifiers.len()),
                ))
            };
            let contract_info = step.contract.map(|index| &contracts[index]);
            let evm_depth = step.evm_depth as usize;
            let mut frame_entry = false;
            // A new top-level call starts with no functions.
            let new_root = index > 0 && framed[index - 1].root != step.root;
            let root_input = roots[step.root].input(trace);
            internal.truncate(if new_root { evm_depth } else { evm_depth + 1 });
            while internal.len() <= evm_depth {
                let named_below = internal.last().map_or(0, InternalFrame::depth);
                internal.push(InternalFrame {
                    named_below,
                    ..InternalFrame::default()
                });
                frame_entry = true;
            }
            let frame = internal.last_mut().expect("the root frame is never popped");

            // A step reached by a `JUMP` from the same EVM frame is a landing: the jump's
            // marker, or landing on a function's entry point, says whether it was a call.
            let landed_by_jump = index > 0
                && framed[index - 1].frame_id == step.frame_id
                && trace.steps.step(index - 1).op() == opcode::JUMP;
            // Whether the previous step ran another function's own code in this EVM
            // frame, as opposed to the dispatcher's.
            let from_function_code = index > 0
                && framed[index - 1].frame_id == step.frame_id
                && framed[index - 1].location.is_some_and(|location| {
                    location.function.is_some()
                        && location.function != step.location.and_then(|own| own.function)
                });
            let previous_marker = if landed_by_jump {
                framed[index - 1].marker
            } else {
                JumpMarker::None
            };
            let structured = structured(step.contract);
            let mut generated = false;
            // A return pops whatever the matching call pushed, wherever it lands: the
            // artifact marks it, or the jump lands on the return address recorded at the
            // call. A marked call is resolved once the landing's function is known.
            let mut pending_call = false;
            if landed_by_jump {
                let pc = trace.steps.step(index).pc();
                match previous_marker {
                    JumpMarker::Call => pending_call = true,
                    JumpMarker::Return => frame.pop(),
                    JumpMarker::None if frame.returns_to(pc) => frame.pop(),
                    JumpMarker::None => {}
                }
            }
            // The return address a call being made here would come back to, read off
            // the caller's stack at the jump: the tag pushed before the arguments.
            let return_address = |function: usize| -> Option<u64> {
                if !landed_by_jump {
                    return None;
                }
                let contract = &contracts[step.contract?];
                if !language(Some(contract.language)).uses_solidity_layouts() {
                    return None;
                }
                let arguments = contract.functions.get(function)?.params.len();
                let word = trace.steps.step(index - 1).stack().peek(1 + arguments)?;
                let pc = word.to_u64()?;
                contract.is_jumpdest(pc).then_some(pc)
            };
            let (location, key) = match step.location {
                None => {
                    // Code without source, such as a generated helper: a marked call into
                    // it gets a placeholder its marked return pops.
                    if pending_call {
                        frame.push_placeholder();
                    }
                    (None, None)
                }
                Some(own) if !structured => {
                    // No parsed functions: every mapped step is a line of its own.
                    frame.statement = Some(own);
                    (Some(own), Some(own.key))
                }
                Some(own) => match own.function {
                    Some(function) => {
                        // A jump the artifact marks as a return is not a call, even where
                        // it lands on a `JUMPDEST` that carries a whole declaration, as
                        // the one after a modifier's call does.
                        let entering = landed_by_jump
                            && previous_marker != JumpMarker::Return
                            && step.entry == Some(function);
                        // Back from the decoder in the function's own frame: the
                        // parameters are on top, whether a jump to the body follows or
                        // the body was inlined here.
                        if landed_by_jump
                            && previous_marker == JumpMarker::Return
                            && frame.is_active(function)
                        {
                            if let Some(contract) = contract_info {
                                place_at_entry_landing(
                                    frame, contract, function, trace, root_input, index, own,
                                    height, false,
                                );
                            }
                        }
                        if entering || (pending_call && !frame.is_active(function)) {
                            // A call: onto the entry point, or marked and into a function
                            // other than the active one.
                            frame.push_function(
                                function,
                                return_address(function),
                                frame_variables(function),
                            );
                            frame_entry = true;
                        } else if pending_call {
                            // A marked call into the active function away from its entry
                            // point: recursion always enters at the entry point, so this
                            // is the dispatcher jumping to the body of the function whose
                            // parameters it decoded, which places them, or a generated
                            // helper whose span is the calling line.
                            if let Some(contract) = contract_info {
                                place_at_entry_landing(
                                    frame, contract, function, trace, root_input, index, own,
                                    height, true,
                                );
                            }
                            frame.push_placeholder();
                        } else if !frame.is_active(function) {
                            match frame
                                .functions
                                .iter()
                                .rposition(|entry| entry.function == Some(function))
                            {
                                Some(position) => {
                                    // A modifier handing over to the body keeps its slots;
                                    // remember them for when it resumes.
                                    frame.named -= frame.functions[position + 1..]
                                        .iter()
                                        .filter(|entry| entry.function.is_some())
                                        .count();
                                    for left in frame.functions.drain(position + 1..) {
                                        if let (Some(function), Some(variables)) =
                                            (left.function, left.variables)
                                        {
                                            frame.remembered.insert(function, variables);
                                        }
                                    }
                                }
                                None => {
                                    let mut variables = frame.remembered.remove(&function);
                                    if variables.is_none() {
                                        variables = frame_variables(function);
                                        if let (Some(variables), Some(contract)) =
                                            (variables.as_mut(), contract_info)
                                        {
                                            let declared = &contract.functions[function];
                                            if declared.placeholder.is_some() {
                                                // A modifier's parameters sit right above
                                                // the parameters and return parameters of
                                                // the function it runs for, and the slots
                                                // of the modifiers before it; a placed
                                                // function places its modifiers.
                                                if variables.params_base.is_none() {
                                                    variables.params_base =
                                                        modifier_base(frame, contract, function);
                                                }
                                            } else if declared.name != "constructor"
                                                && from_function_code
                                                && step.entry != Some(function)
                                            {
                                                // A function reached from inside another
                                                // without a jump onto its entry: the
                                                // optimizer inlined the call.
                                                variables.inlined = true;
                                            }
                                        }
                                    }
                                    frame.push_function(function, None, variables);
                                    frame_entry = true;
                                }
                            }
                        }
                        frame.statement = Some(own);
                        (Some(own), Some(own.key))
                    }
                    None if epilogue[index] => {
                        frame.clear();
                        frame.statement = None;
                        (Some(own), None)
                    }
                    None => {
                        if pending_call {
                            frame.push_placeholder();
                        }
                        match frame.statement {
                            Some(statement) => {
                                generated = true;
                                (Some(statement), Some(statement.key))
                            }
                            // The dispatcher before any function: shown as it is, stepped
                            // through as no line at all.
                            None => (Some(own), None),
                        }
                    }
                },
            };
            // The variables of the innermost function frame: followed through a step of
            // the function's own code, inherited by any other step.
            let layout = {
                let frame = internal.last_mut().expect("the root frame is never popped");
                let contract = step.contract.map(|index| &contracts[index]);
                let active = frame
                    .functions
                    .iter()
                    .rposition(|entry| entry.function.is_some());
                match (active, step.location, contract) {
                    (Some(position), Some(own), Some(contract))
                        if own.function.is_some()
                            && own.function == frame.functions[position].function =>
                    {
                        let function_index = own.function.unwrap_or_default();
                        let function = &contract.functions[function_index];
                        let span = ByteRange {
                            start: own.offset,
                            end: own.offset + own.length,
                        };
                        let (below, rest) = frame.functions.split_at_mut(position);
                        let entry = &mut rest[0];
                        let layout = entry.variables.as_mut().map(|variables| {
                            variables.track(function, span, height, &mut variable_layouts)
                        });
                        // A modifier's parameters sit right above the function's
                        // parameters and return parameters and the slots of the modifiers
                        // before it, so placing the modifier places the function it runs
                        // for when nothing else has.
                        let modifier_base = entry
                            .variables
                            .as_ref()
                            .and_then(|variables| variables.params_base);
                        let parent = below
                            .iter_mut()
                            .rev()
                            .find(|entry| entry.function.is_some());
                        if let (Some(modifier_base), Some(parent)) = (modifier_base, parent) {
                            let parent_function =
                                &contract.functions[parent.function.unwrap_or_default()];
                            let position = parent_function
                                .modifiers
                                .iter()
                                .position(|name| *name == function.name);
                            if let (Some(position), Some(variables)) =
                                (position, parent.variables.as_mut())
                            {
                                if variables.params_base.is_none() {
                                    variables.params_base =
                                        modifier_slots(contract, parent_function, position)
                                            .and_then(|before| {
                                                modifier_base.checked_sub(
                                                    parameter_slots(&parent_function.params)
                                                        + parent_function.returns.len()
                                                        + before,
                                                )
                                            });
                                }
                            }
                        }
                        layout
                    }
                    (Some(position), _, _) => frame.functions[position]
                        .variables
                        .as_ref()
                        .and_then(|variables| variables.layout),
                    _ => None,
                }
            };
            step_variables.push(layout.unwrap_or(NO_LAYOUT));
            let internal_total = internal.last().map_or(0, InternalFrame::depth);
            steps.push(StepInfo {
                location,
                generated,
                key,
                contract: step.contract,
                address: step.address,
                storage: step.storage,
                evm_depth: step.evm_depth,
                starts_root: new_root,
                frame_depth: (evm_depth + internal_total) as u32,
                frame_entry,
                line_start: false,
            });
            pcs.push(trace.steps.step(index).pc());
        }

        let mut map = Self {
            contracts,
            steps,
            addresses,
            pcs,
            reverted,
            argument_layouts,
            locals_support,
            variable_layouts,
            step_variables,
            roots,
        };
        if smooth {
            let declarations = map.declaration_lines();
            Self::smooth_line_excursions(
                &mut map.steps,
                |key| declarations.contains(&key),
                |index| (opcode::DUP1..=opcode::DUP16).contains(&trace.steps.step(index).op()),
            );
        }
        map.mark_line_starts();
        map
    }

    /// The lines function declarations begin on, as line keys.
    fn declaration_lines(&self) -> FxHashSet<LineKey> {
        self.contracts
            .iter()
            .enumerate()
            .flat_map(|(contract, info)| {
                info.functions.iter().map(move |function| LineKey {
                    contract,
                    source_id: function.source_id,
                    line: function.declaration_line,
                })
            })
            .collect()
    }

    /// A lone instruction attributed to another line, between two runs of the same line
    /// at the same depth, counts as that line when it goes back to the line the first run
    /// followed, or when `folds_into` accepts the line around it. solc emits such
    /// instructions at function entry, between runs of the function's declaration, and
    /// stack cleanup of the statement just left in the middle of the next one; stopping on
    /// them would show a line again, or a later line before an earlier one. Any other lone
    /// instruction can be the only code of a statement that runs, such as a constant an
    /// `if` arm assigns, pushed on the branch edge between instructions of the `if`;
    /// folding it would leave that statement with no step, so breakpoints on it could never
    /// hit. The runs are looked for within the step's own top-level call.
    ///
    /// Optimized legacy code can also copy two operands with consecutive DUPs mapped
    /// to the two preceding lines in reverse order. Fold those copies when straight-line
    /// execution stays in the same frame and resumes on the surrounding line.
    ///
    /// One pass in each direction finds every step's neighbours, so deep recursion does
    /// not make each step search the frames it calls.
    fn smooth_line_excursions(
        steps: &mut [StepInfo],
        folds_into: impl Fn(LineKey) -> bool,
        is_operand_copy: impl Fn(usize) -> bool,
    ) {
        // The step after each one with its line, as an index: the forward pass reads its
        // key before changing anything after it.
        let mut after = vec![None; steps.len()];
        let mut lines = NearestLines::default();
        for (index, step) in steps.iter().enumerate().rev() {
            let own = step.key.and_then(|_| u32::try_from(index).ok());
            after[index] = lines.visit(step.frame_depth, own);
            // A step that starts a root ends the search of the steps before it.
            if step.starts_root {
                lines.clear();
            }
        }
        // The last three runs of distinct lines at each depth, most recent first.
        let mut lines = NearestLines::<[Option<LineKey>; 3]>::default();
        for (index, after) in after.into_iter().enumerate() {
            let step = steps[index];
            if step.starts_root {
                lines.clear();
            }
            let Some(key) = step.key else {
                lines.peek(step.frame_depth);
                continue;
            };
            let [before, previous, earlier] = lines.peek(step.frame_depth).unwrap_or_default();
            if before.is_some()
                && before != Some(key)
                && previous == Some(key)
                && earlier.is_some()
                && earlier != before
                && !step.starts_root
                && !step.frame_entry
            {
                if let Some([second_copy, resumed]) = steps.get(index + 1..index + 3) {
                    if second_copy.key == earlier
                        && resumed.key == before
                        && [second_copy, resumed].into_iter().all(|next| {
                            next.frame_depth == step.frame_depth
                                && !next.starts_root
                                && !next.frame_entry
                        })
                        && is_operand_copy(index)
                        && is_operand_copy(index + 1)
                    {
                        steps[index].key = before;
                        steps[index + 1].key = before;
                        continue;
                    }
                }
            }
            let runs = if before == Some(key) {
                [before, previous, earlier]
            } else {
                [Some(key), before, previous]
            };
            lines.visit(step.frame_depth, Some(runs));
            let after = after.and_then(|after| steps[after as usize].key);
            if (previous == Some(key) || before.is_some_and(&folds_into))
                && before == after
                && before != Some(key)
            {
                steps[index].key = before;
            }
        }
    }

    /// Marks the steps that begin a run of one line at their depth. Deeper frames and
    /// steps without a line do not end a run.
    fn mark_line_starts(&mut self) {
        // The key of the last step at or below each depth seen since the root started, as
        // runs of depths sharing one: a step sets its depth and every deeper one, which is
        // one run, so each step pushes and pops at most once.
        let mut runs = Vec::<(usize, Option<LineKey>)>::new();
        let mut depths = 0;
        for step in &mut self.steps {
            if step.starts_root {
                runs.clear();
                depths = 0;
            }
            let depth = step.frame_depth as usize;
            if depths <= depth {
                // Depths first reached now have no key yet.
                if runs.last().is_none_or(|(_, key)| key.is_some()) {
                    runs.push((depths, None));
                }
                depths = depth + 1;
            }
            let Some(key) = step.key else {
                step.line_start = false;
                continue;
            };
            while runs.last().is_some_and(|(from, _)| *from > depth) {
                runs.pop();
            }
            let last = runs.last_mut().expect("a run starts at depth zero");
            step.line_start = last.1 != Some(key);
            if last.0 == depth {
                last.1 = Some(key);
            } else {
                runs.push((depth, Some(key)));
            }
        }
    }

    #[must_use]
    pub fn contracts(&self) -> &[ContractDebugInfo] {
        &self.contracts
    }

    /// The contract whose code the step executes, when its debug info was loaded.
    #[must_use]
    pub fn contract_at_step(&self, step: usize) -> Option<&ContractDebugInfo> {
        self.contracts.get(self.steps.get(step)?.contract?)
    }

    #[must_use]
    pub fn step_count(&self) -> usize {
        self.steps.len()
    }

    /// Whether any step maps to a source line at all.
    #[must_use]
    pub fn has_source(&self) -> bool {
        self.steps.iter().any(|step| step.location.is_some())
    }

    /// The line a step counts as for stepping and breakpoints.
    #[must_use]
    pub fn line_key(&self, step: usize) -> Option<LineKey> {
        self.steps.get(step)?.key
    }

    #[must_use]
    pub fn frame_depth(&self, step: usize) -> Option<u32> {
        self.steps.get(step).map(|step| step.frame_depth)
    }

    #[must_use]
    pub fn is_line_start(&self, step: usize) -> bool {
        self.steps.get(step).is_some_and(|step| step.line_start)
    }

    #[must_use]
    pub fn is_frame_entry(&self, step: usize) -> bool {
        self.steps.get(step).is_some_and(|step| step.frame_entry)
    }

    /// The function the step runs in, including generated code for one of its statements.
    #[must_use]
    pub fn function_id(&self, step: usize) -> Option<FunctionId> {
        let location = self.steps.get(step)?.location?;
        location.function.map(|function| FunctionId {
            contract: location.key.contract,
            function,
        })
    }

    /// The address whose code the step executes, when it could be determined.
    #[must_use]
    pub fn executing_address(&self, step: usize) -> Option<&str> {
        let index = self.steps.get(step)?.address?;
        self.addresses.get(index).map(String::as_str)
    }

    /// The account whose storage the step reads and writes: the executing address, or
    /// the caller's under a `DELEGATECALL`.
    #[must_use]
    pub fn storage_address(&self, step: usize) -> Option<&str> {
        let index = self.storage_context_index(step)?;
        self.addresses.get(index).map(String::as_str)
    }

    /// An opaque identifier for that account, for indexing storage by context.
    #[must_use]
    pub fn storage_context_index(&self, step: usize) -> Option<usize> {
        self.steps.get(step)?.storage
    }

    /// Every EVM frame that reverted, as the step it was entered at and the step it
    /// reverted on. A frame's writes, and its callees', do not survive it.
    #[must_use]
    pub fn reverted_spans(&self) -> &[(usize, usize)] {
        &self.reverted
    }

    /// What this trace proved about where a contract's compiler leaves function
    /// parameters on the stack. `None` when the trace carried no frame that could show
    /// it, or when a frame contradicted it.
    #[must_use]
    pub fn argument_layout(&self, contract: usize) -> Option<ArgumentLayout> {
        self.argument_layouts.get(contract).copied()?.layout()
    }

    /// The variables of the function executing at `step`, inferred from the stack, or why
    /// none can be.
    ///
    /// Inference follows solc's legacy code generator, which keeps every variable at a
    /// fixed stack slot: the parameters below the entry height, and each return parameter
    /// and local at the slot the frame had when its declaration executed. A contract known
    /// to come from the via-IR pipeline, or whose trace shows that pipeline's calling
    /// convention, is not inferred. The result is a reading of the stack, not of compiler
    /// variable locations, and a frontend should say so; see [`INFERRED_LOCALS_WARNING`].
    #[must_use]
    pub fn locals_at(&self, step: usize) -> LocalsStatus<'_> {
        let Some(info) = self.steps.get(step) else {
            return LocalsStatus::Unavailable("the step is outside the trace");
        };
        let Some(contract) = info.contract else {
            return LocalsStatus::Unavailable(
                "no sources matched the contract executing at this step",
            );
        };
        if let Err(reason) = self.locals_support[contract] {
            return LocalsStatus::Unavailable(reason);
        }
        match self.step_variables.get(step).copied() {
            Some(INLINED_LAYOUT) => LocalsStatus::Unavailable(
                "this function was inlined by the optimizer, so its variables have no stack \
                 slots of their own",
            ),
            Some(id) if id != NO_LAYOUT => {
                LocalsStatus::Inferred(&self.variable_layouts[id as usize])
            }
            _ => LocalsStatus::Unavailable("no function is executing at this step"),
        }
    }

    /// The calldata of the frame executing `step`; empty in a nested frame whose call the
    /// backend did not record.
    #[must_use]
    pub fn calldata_at<'a>(&self, trace: &'a TransactionTrace, step: usize) -> &'a str {
        calldata_for_step(trace, &self.roots, step)
    }

    /// The contract whose code declares the function executing at `step`: where a bare
    /// type name written in that function resolves.
    pub(crate) fn scope_at_step(&self, step: usize) -> Option<&str> {
        let info = self.steps.get(step)?;
        let contract = self.contracts.get(info.contract?)?;
        let function = contract.functions.get(info.location?.function?)?;
        contract
            .types
            .scope_at(function.source_id, function.declaration_start)
    }

    /// The value of `path` at `step`: a local variable in scope, or a member, element,
    /// mapping entry, or `length` reached from one, such as `item.tags[1]` or
    /// `stored.owners[0xabc]`. `None` when no local in scope has the path's first name,
    /// so the caller can look it up as a state variable instead; `Some(Err)` says why a
    /// local's path could not be followed.
    #[must_use]
    pub fn local_path(
        &self,
        trace: &TransactionTrace,
        step: usize,
        words: Option<&StorageWords<'_>>,
        path: &str,
    ) -> Option<Result<DebugVariable, String>> {
        let found = match self.local_place(trace, step, words, path)? {
            Ok(found) => found,
            Err(reason) => return Some(Err(reason)),
        };
        let (reader, slot, place) = found;
        let (ty, value) = match place {
            Ok(place) => (place.ty(), reader.show(&place)),
            Err((ty, shown)) => (ty, shown),
        };
        Some(Ok(DebugVariable {
            name: path.trim().to_owned(),
            ty,
            location: DebugLocation {
                kind: "stack".to_owned(),
                offset: slot as u64,
            },
            value,
            format: None,
        }))
    }

    /// The value of `path` as a breakpoint condition compares it; see
    /// [`StepMap::local_path`].
    #[must_use]
    pub fn local_condition_value(
        &self,
        trace: &TransactionTrace,
        step: usize,
        words: Option<&StorageWords<'_>>,
        path: &str,
    ) -> Option<Result<Value, String>> {
        let (reader, _, place) = match self.local_place(trace, step, words, path)? {
            Ok(found) => found,
            Err(reason) => return Some(Err(reason)),
        };
        Some(match place {
            Ok(place) => reader.condition_value(&place, path.trim()),
            Err((_, shown)) => Err(format!("`{}` is {}", path.trim(), shown.display)),
        })
    }

    /// Follows `path` from the local its first name names. The place is `Err` with the
    /// value to show when the variable's own words lead nowhere readable (memory the
    /// backend did not capture, a storage pointer without a layout), so a bare name still
    /// shows what `vars` would.
    #[allow(clippy::type_complexity)]
    fn local_place<'a>(
        &'a self,
        trace: &'a TransactionTrace,
        step: usize,
        words: Option<&'a StorageWords<'a>>,
        path: &str,
    ) -> Option<Result<(ValueReader<'a>, usize, Result<Place, (String, DebugValue)>), String>> {
        let LocalsStatus::Inferred(layout) = self.locals_at(step) else {
            return None;
        };
        let segments = parse_path(path).ok()?;
        let Some(PathSegment::Name(name)) = segments.first() else {
            return None;
        };
        // The last declared wins, as the innermost scope's does in the language.
        let variable = layout
            .iter()
            .rev()
            .find(|variable| variable.name == *name)?;
        let contract = self.contract_at_step(step)?;
        let view = trace.steps.get(step);
        let stack = view.map(|view| view.stack().to_vec()).unwrap_or_default();
        let reader = ValueReader {
            memory: view.and_then(|view| view.memory()),
            calldata: self.calldata_at(trace, step),
            storage: words,
            layout: contract.storage_layout.as_ref(),
            types: &contract.types,
            scope: self.scope_at_step(step),
        };
        let Some(slot) = variable.slot else {
            return Some(Err(format!(
                "`{name}` is in scope but its stack slot could not be placed here"
            )));
        };
        let Some(stack_words) = stack.get(slot..slot + variable.words) else {
            return Some(Err(format!(
                "`{name}` is in scope but its stack slot is above the stack here"
            )));
        };
        let stack_words = stack_words
            .iter()
            .map(EvmWord::to_string)
            .collect::<Vec<_>>();
        let stack_words = stack_words.iter().map(String::as_str).collect::<Vec<_>>();
        let mut place = match reader.root(&variable.ty, &stack_words) {
            Ok(place) => place,
            Err(shown) if segments.len() == 1 => {
                return Some(Ok((reader, slot, Err((variable.ty.clone(), shown)))));
            }
            Err(shown) => return Some(Err(format!("`{name}` is {}", shown.display))),
        };
        let mut so_far = name.clone();
        for segment in &segments[1..] {
            place = match reader.follow(place, segment, &so_far) {
                Ok(place) => place,
                Err(reason) => return Some(Err(reason)),
            };
            match segment {
                PathSegment::Member(member) => so_far = format!("{so_far}.{member}"),
                PathSegment::Index(key) => so_far = format!("{so_far}[{key}]"),
                PathSegment::Name(_) => {}
            }
        }
        Some(Ok((reader, slot, Ok(place))))
    }

    /// The inferred variables at `step`, read off its stack and decoded by type: a value
    /// type from its word, a reference type through the memory, storage, or calldata its
    /// word points into. `words` are the storage words known at the step, for storage
    /// pointers; without them a storage pointer is shown as its slot.
    ///
    /// A variable whose slot is not known, or lies above the stack, is reported as
    /// unavailable rather than as a wrong word.
    #[must_use]
    pub fn inferred_variables(
        &self,
        trace: &TransactionTrace,
        step: usize,
        words: Option<&StorageWords<'_>>,
    ) -> Vec<DebugVariable> {
        let LocalsStatus::Inferred(layout) = self.locals_at(step) else {
            return Vec::new();
        };
        let Some(contract) = self.contract_at_step(step) else {
            return Vec::new();
        };
        let view = trace.steps.get(step);
        let stack = view.map(|view| view.stack().to_vec()).unwrap_or_default();
        let reader = ValueReader {
            memory: view.and_then(|view| view.memory()),
            calldata: self.calldata_at(trace, step),
            storage: words,
            layout: contract.storage_layout.as_ref(),
            types: &contract.types,
            scope: self.scope_at_step(step),
        };
        let unavailable = || DebugValue {
            display: "<unavailable>".to_owned(),
            raw: None,
            status: DebugValueStatus::Unavailable,
            shape: None,
        };
        layout
            .iter()
            .map(|variable| {
                let words = variable
                    .slot
                    .and_then(|slot| stack.get(slot..slot + variable.words))
                    .map(|words| words.iter().map(EvmWord::to_string).collect::<Vec<_>>());
                let value = match words {
                    Some(words) => {
                        let words = words.iter().map(String::as_str).collect::<Vec<_>>();
                        reader.variable(&variable.ty, &words)
                    }
                    None => unavailable(),
                };
                DebugVariable {
                    name: variable.name.clone(),
                    ty: variable.ty.clone(),
                    location: DebugLocation {
                        kind: "stack".to_owned(),
                        offset: variable.slot.unwrap_or_default() as u64,
                    },
                    value,
                    format: None,
                }
            })
            .collect()
    }

    /// The arguments `frame` was entered with, given the stack at its entry step.
    ///
    /// Only a frame entered at its function's entry point carries them, and only once
    /// this trace has shown that the compiler leaves them there: which word is which
    /// parameter depends on the code generator, and a legacy public function is entered
    /// through a dispatcher wrapper that has not decoded them yet. See
    /// [`StepMap::argument_layout`].
    #[must_use]
    pub fn frame_arguments(&self, frame: &Frame, state: FrameState<'_>) -> Vec<FrameArgument> {
        let Some(info) = self.steps.get(frame.entry_step) else {
            return Vec::new();
        };
        let Some(location) = info.location else {
            return Vec::new();
        };
        let Some(function_index) = location.function else {
            return Vec::new();
        };
        let Some(contract) = self.contracts.get(location.key.contract) else {
            return Vec::new();
        };
        if contract.function_entry_at_pc(self.pcs[frame.entry_step]) != Some(function_index) {
            return Vec::new();
        }
        let Some(function) = contract.functions.get(function_index) else {
            return Vec::new();
        };
        let Some(layout) = self.argument_layout(location.key.contract) else {
            return Vec::new();
        };
        decode_arguments(
            &function.params,
            state,
            layout,
            &contract.types,
            contract
                .types
                .scope_at(function.source_id, function.declaration_start),
        )
    }

    #[must_use]
    pub fn location(&self, step: usize) -> Option<StepLocation> {
        let info = self.steps.get(step)?;
        self.describe(&info.location?, info.generated)
    }

    fn describe(&self, location: &LocationRef, generated: bool) -> Option<StepLocation> {
        let contract = self.contracts.get(location.key.contract)?;
        let function = location
            .function
            .and_then(|index| contract.functions.get(index));
        Some(StepLocation {
            key: location.key,
            generated,
            contract_name: contract.name.clone(),
            path: contract
                .source_path(location.key.source_id)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("source:{}", location.key.source_id)),
            offset: location.offset,
            length: location.length,
            line: location.key.line,
            column: contract
                .column_of(location.key.source_id, location.offset)
                .unwrap_or(0),
            function: location.function.map(|function| FunctionId {
                contract: location.key.contract,
                function,
            }),
            function_name: function.map(|function| function.name.clone()),
        })
    }

    /// The step where the next source line begins at this frame or a caller's, stepping
    /// over calls. `None` when the recording ends first.
    ///
    /// Steps the compiler attached no source to, such as generated helper code, never
    /// stop a line step at the same depth: they belong to whatever line is executing.
    ///
    /// From code outside every function, such as the dispatcher, this enters the function
    /// it jumps to instead of stepping over it: there is no caller to come back to, and
    /// a user at the first step wants to reach the first line, not the last.
    #[must_use]
    pub fn next_source(&self, step: usize) -> Option<usize> {
        let current = *self.steps.get(step)?;
        if self.outside_functions(&current) {
            return self.step_into(step);
        }
        let key = current.key;
        ((step + 1)..self.steps.len()).find(|&index| {
            let candidate = &self.steps[index];
            if candidate.frame_depth > current.frame_depth {
                return false;
            }
            candidate.frame_depth < current.frame_depth
                || candidate
                    .key
                    .is_some_and(|candidate| Some(candidate) != key)
        })
    }

    /// The step where the next source line begins anywhere, entering calls. A call into
    /// code without source stops at its first step, so the user sees where they are.
    #[must_use]
    pub fn step_into(&self, step: usize) -> Option<usize> {
        let current = *self.steps.get(step)?;
        let key = current.key;
        ((step + 1)..self.steps.len()).find(|&index| {
            let candidate = &self.steps[index];
            candidate.frame_depth != current.frame_depth
                || candidate
                    .key
                    .is_some_and(|candidate| Some(candidate) != key)
        })
    }

    /// The step where the current frame has returned to its caller. A root frame returns
    /// where the next top-level call starts.
    #[must_use]
    pub fn finish(&self, step: usize) -> Option<usize> {
        let current = *self.steps.get(step)?;
        ((step + 1)..self.steps.len()).find(|&index| {
            let candidate = &self.steps[index];
            candidate.frame_depth < current.frame_depth || candidate.starts_root
        })
    }

    /// The start of the previous source line at this frame or a caller's, skipping the
    /// calls it made. From the middle of a line this is the start of that line. From code
    /// outside every function it enters the function that just returned, the mirror of
    /// [`StepMap::next_source`].
    #[must_use]
    pub fn previous_source(&self, step: usize) -> Option<usize> {
        let current = *self.steps.get(step)?;
        if self.outside_functions(&current) {
            return self.reverse_step_into(step);
        }
        self.previous_line_start(step, true)
    }

    /// The start of the previous source line anywhere, entering the calls it made.
    #[must_use]
    pub fn reverse_step_into(&self, step: usize) -> Option<usize> {
        self.steps.get(step)?;
        self.previous_line_start(step, false)
    }

    fn previous_line_start(&self, step: usize, skip_deeper: bool) -> Option<usize> {
        let current = self.steps[step];
        // From a step without a line, the previous line is the nearest step with one.
        let anchor = if current.key.is_some() {
            step
        } else {
            self.previous_mapped(step, current.frame_depth, skip_deeper)?
        };
        let start = self.run_start(anchor, skip_deeper);
        if start < step {
            return Some(start);
        }
        let previous = self.previous_mapped(start, current.frame_depth, skip_deeper)?;
        Some(self.run_start(previous, skip_deeper))
    }

    /// The step in the caller that entered the current frame. A root frame was entered
    /// where its top-level call starts.
    #[must_use]
    pub fn reverse_finish(&self, step: usize) -> Option<usize> {
        let current = *self.steps.get(step)?;
        (0..step).rev().find(|&index| {
            let candidate = &self.steps[index];
            candidate.frame_depth < current.frame_depth || candidate.starts_root
        })
    }

    /// The first step of the run of one line that `step` belongs to. With `skip_deeper`,
    /// steps in frames the line called into do not break the run; steps without source at
    /// the same depth never do. A run never starts in an earlier top-level call.
    fn run_start(&self, step: usize, skip_deeper: bool) -> usize {
        let info = self.steps[step];
        let key = info.key;
        let root = root_index(&self.roots, step);
        let mut current = step;
        while let Some(previous) = self.previous_mapped(current, info.frame_depth, skip_deeper) {
            let candidate = self.steps[previous];
            if candidate.frame_depth != info.frame_depth || candidate.key != key {
                break;
            }
            if root_index(&self.roots, previous) != root {
                break;
            }
            current = previous;
        }
        current
    }

    /// Whether a step is in code that belongs to no line: the dispatcher before the
    /// function it jumps to, or after that function returned.
    fn outside_functions(&self, info: &StepInfo) -> bool {
        info.location.is_some() && info.key.is_none()
    }

    /// The nearest earlier step with a source location at `depth` or, with `skip_deeper`,
    /// at most `depth`; without it, the nearest earlier mapped step at any depth.
    fn previous_mapped(&self, step: usize, depth: u32, skip_deeper: bool) -> Option<usize> {
        (0..step).rev().find(|&index| {
            let candidate = &self.steps[index];
            candidate.key.is_some() && (!skip_deeper || candidate.frame_depth <= depth)
        })
    }

    /// Resolves a `file:line` breakpoint against every loaded source. With no file, the
    /// line must be unambiguous across the loaded sources.
    pub fn resolve_line(&self, file: Option<&str>, line: u64) -> Result<Vec<ResolvedLine>, String> {
        let mut sources = Vec::<(usize, u64, String)>::new();
        // Sources whose path matches only by file name are used when no source matches by
        // path, so `src/Vault.sol` does not also stop in `test/mocks/Vault.sol`.
        let mut by_name = Vec::<(usize, u64, String)>::new();
        for (contract_index, contract) in self.contracts.iter().enumerate() {
            for (source_id, path) in &contract.info.sources {
                let source = (contract_index, *source_id, path.clone());
                let Some(file) = file else {
                    sources.push(source);
                    continue;
                };
                if source_path_matches_by_path(path, file) {
                    sources.push(source);
                } else if source_file_names_match(path, file) {
                    by_name.push(source);
                }
            }
        }
        if sources.is_empty() {
            sources = by_name;
        }
        if sources.is_empty() {
            return Err(match file {
                Some(file) => format!("source file not found: {file}"),
                None => "no source files are available".to_owned(),
            });
        }
        if file.is_none() {
            let mut paths = sources.iter().map(|(_, _, path)| path).collect::<Vec<_>>();
            paths.sort();
            paths.dedup();
            if paths.len() > 1 {
                return Err("line breakpoint is ambiguous; use break <file>:<line>".to_owned());
            }
        }

        let mut resolved = sources
            .into_iter()
            .filter_map(|(contract_index, source_id, path)| {
                let effective = self.contracts[contract_index].effective_line(source_id, line)?;
                Some(ResolvedLine {
                    key: LineKey {
                        contract: contract_index,
                        source_id,
                        line: effective,
                    },
                    path,
                    requested_line: line,
                })
            })
            .collect::<Vec<_>>();
        if resolved.is_empty() {
            return Err(match file {
                Some(file) => format!("no instruction maps to {file}:{line}"),
                None => format!("no instruction maps to line {line}"),
            });
        }
        // A contract's creation and deployed programs share their sources but map different
        // lines: a constructor body has code only in the creation program. Where any program
        // maps the line itself, the others' fallback to the statement containing it would
        // stop somewhere the user did not ask for, so only the exact matches are kept.
        if resolved.iter().any(|candidate| candidate.key.line == line) {
            resolved.retain(|candidate| candidate.key.line == line);
        }
        Ok(resolved)
    }

    /// Resolves a function breakpoint by name, optionally qualified as
    /// `Contract.function`.
    pub fn resolve_function(&self, name: &str) -> Result<Vec<ResolvedFunction>, String> {
        let (contract_name, function_name) = match name.rsplit_once('.') {
            Some((contract, function)) => (Some(contract), function),
            None => (None, name),
        };
        let resolved = self
            .contracts
            .iter()
            .enumerate()
            .filter(|(_, contract)| contract_name.is_none_or(|name| contract.name == name))
            .flat_map(|(contract_index, contract)| {
                contract
                    .functions
                    .iter()
                    .enumerate()
                    .filter(move |(_, function)| function.name == function_name)
                    .map(move |(function_index, function)| ResolvedFunction {
                        id: FunctionId {
                            contract: contract_index,
                            function: function_index,
                        },
                        name: function.name.clone(),
                        contract_name: contract.name.clone(),
                        path: contract
                            .source_path(function.source_id)
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("source:{}", function.source_id)),
                        line: function.declaration_line,
                    })
            })
            .collect::<Vec<_>>();
        if resolved.is_empty() {
            return Err(format!("no function named `{name}` in the loaded sources"));
        }
        Ok(resolved)
    }

    /// The call structure at `step`, innermost frame first.
    #[must_use]
    pub fn frames(&self, step: usize) -> Vec<Frame> {
        if step >= self.steps.len() {
            return Vec::new();
        }
        self.walk_frames(step, |_, _| {})
            .iter()
            .enumerate()
            .rev()
            .map(|(depth, record)| self.frame_of(depth, *record))
            .collect()
    }

    /// Walks the steps up to and including `last` and returns the frames open at it,
    /// outermost first. Every frame that closes on the way is handed to `closed` with its
    /// depth.
    pub(crate) fn walk_frames(
        &self,
        last: usize,
        mut closed: impl FnMut(usize, FrameRecord),
    ) -> Vec<FrameRecord> {
        let mut stack = Vec::<FrameRecord>::new();
        for (index, info) in self.steps.iter().enumerate().take(last + 1) {
            let depth = info.frame_depth as usize;
            let open = if info.starts_root { 0 } else { depth + 1 };
            while stack.len() > open {
                let record = stack.pop().expect("the stack is longer than `open`");
                closed(stack.len(), record);
            }
            // Frames entered at this step. When an external call and a function both begin
            // here, the outer one is the call.
            let entered_call =
                index == 0 || info.starts_root || info.evm_depth > self.steps[index - 1].evm_depth;
            let mut first_new = true;
            while stack.len() <= depth {
                stack.push(FrameRecord {
                    entry_step: index,
                    last_step: index,
                    external: first_new && entered_call,
                });
                first_new = false;
            }
            if let Some(top) = stack.last_mut() {
                top.last_step = index;
            }
        }
        stack
    }

    /// A frame at `depth` as it stands at its record's last step.
    pub(crate) fn frame_of(&self, depth: usize, record: FrameRecord) -> Frame {
        let info = self.steps[record.last_step];
        let contract = info.contract.and_then(|index| self.contracts.get(index));
        let location = info
            .location
            .and_then(|location| self.describe(&location, info.generated));
        let function_name = location
            .as_ref()
            .and_then(|location| location.function_name.clone());
        #[cfg(feature = "vyper")]
        let function_name = function_name.or_else(|| {
            let contract = contract?;
            if language(Some(contract.language)).uses_solidity_layouts() {
                return None;
            }
            // An imported function can leave its caller on a sourceless jump
            // instruction. Its entry still names the caller.
            let entry = self.steps.get(record.entry_step)?.location?;
            contract
                .functions
                .get(entry.function?)
                .map(|function| function.name.clone())
        });
        Frame {
            depth: depth as u32,
            external: record.external,
            address: info
                .address
                .and_then(|index| self.addresses.get(index))
                .cloned(),
            contract_name: contract.map(|contract| contract.name.clone()),
            function_name,
            entry_step: record.entry_step,
            step: record.last_step,
            pc: self.pcs[record.last_step],
            location,
            arguments: Vec::new(),
            arguments_from_calldata: false,
            kind: self.root_kind(depth, record.entry_step),
        }
    }

    /// `frame` with the arguments it was entered with, read off the trace at its entry
    /// step; see [`StepMap::frame_arguments`].
    #[must_use]
    pub fn with_arguments(&self, trace: &TransactionTrace, mut frame: Frame) -> Frame {
        #[cfg(feature = "vyper")]
        if let Some(contract) = self.contract_at_step(frame.entry_step) {
            let plugin = language(Some(contract.language));
            if !plugin.uses_solidity_layouts() {
                if frame.external && contract.info.environment == "call" {
                    if let Some(call) = plugin.external_call(
                        &contract.info.compilation,
                        self.calldata_at(trace, frame.entry_step),
                    ) {
                        frame.function_name = Some(call.name);
                        frame.arguments = call.arguments;
                        frame.arguments_from_calldata = true;
                    }
                }
                return frame;
            }
        }
        let Some(entry) = trace.steps.get(frame.entry_step) else {
            return frame;
        };
        let stack = entry.stack().to_vec();
        frame.arguments = self.frame_arguments(
            &frame,
            FrameState {
                stack: &stack,
                memory: entry.memory(),
            },
        );
        frame
    }

    /// The kind of the top-level call a frame at `depth` entered at `entry_step` runs, for
    /// a root frame: it is entered where its top-level call starts.
    fn root_kind(&self, depth: usize, entry_step: usize) -> Option<String> {
        if depth != 0 {
            return None;
        }
        let root = self.roots.get(root_index(&self.roots, entry_step))?;
        if root.entry_step != entry_step {
            return None;
        }
        root.kind.clone()
    }

    /// The source around `step`: `radius` lines on each side of its line.
    #[must_use]
    pub fn source_listing(&self, step: usize, radius: u64) -> Option<SourceListing> {
        let location = self.steps.get(step)?.location?;
        let contract = self.contracts.get(location.key.contract)?;
        let count = contract.line_count(location.key.source_id)?;
        let first = location.key.line.saturating_sub(radius).max(1);
        let last = location.key.line.saturating_add(radius).min(count);
        let lines = (first..=last)
            .filter_map(|line| {
                contract
                    .line_text(location.key.source_id, line)
                    .map(|text| (line, text.to_owned()))
            })
            .collect();
        Some(SourceListing {
            path: contract
                .source_path(location.key.source_id)
                .map(str::to_owned)
                .unwrap_or_else(|| format!("source:{}", location.key.source_id)),
            current_line: location.key.line,
            lines,
        })
    }
}

/// Proves, per contract, whether its compiler leaves function parameters on top of the
/// stack at a function's entry point, and in which order.
///
/// The evidence is a frame whose arguments the trace already tells us: the first function
/// entered in an EVM frame whose calldata is known is the function that calldata selected,
/// so its arguments are the calldata words. Comparing those with the words on the entry
/// stack shows whether the parameters are there at all, and with more than one parameter,
/// which end the first one is at. Only frames whose parameters are all value types are
/// used, since each is then exactly one word.
///
/// A frame that disagrees contradicts the whole contract: solc's legacy pipeline enters a
/// public function through a dispatcher wrapper that has not decoded the arguments yet, so
/// the words on top there are not the parameters, and nothing about that contract's frames
/// can be trusted to hold them.
fn prove_argument_layouts(
    trace: &TransactionTrace,
    contracts: &[ContractDebugInfo],
    framed: &[FramedStep],
) -> Vec<Evidence> {
    let mut evidence = vec![Evidence::Unknown; contracts.len()];
    if contracts.is_empty() || framed.is_empty() {
        return evidence;
    }
    // The calldata each EVM frame was entered with: the transaction's input at the root,
    // and the recorded input of a call for a nested frame, or, when the backend recorded
    // no calls, what the caller's memory held where the call instruction read it.
    let mut calldata_by_entry = FxHashMap::<usize, &str>::default();
    calldata_by_entry.insert(0, trace.input_data.as_str());
    for call in &trace.artifacts.calls {
        if let Some(entry_step) = call.entry_step {
            calldata_by_entry.insert(entry_step, call.input.as_str());
        }
    }
    let read_inputs = framed
        .iter()
        .enumerate()
        .skip(1)
        // Only a frame whose code is described is examined.
        .filter(|(index, step)| {
            step.contract.is_some()
                && step.evm_depth > framed[index - 1].evm_depth
                && !calldata_by_entry.contains_key(index)
        })
        .filter_map(|(index, _)| Some((index, trace.steps.step(index - 1).call_input()?)))
        .collect::<Vec<_>>();
    for (index, input) in &read_inputs {
        calldata_by_entry.insert(*index, input.as_str());
    }

    let mut examined = std::collections::HashSet::<u32>::new();
    let mut frame_calldata = FxHashMap::<u32, &str>::default();
    for (index, step) in framed.iter().enumerate() {
        let entered = index == 0 || framed[index - 1].frame_id != step.frame_id;
        if entered {
            if let Some(calldata) = calldata_by_entry.get(&index) {
                frame_calldata.insert(step.frame_id, calldata);
            }
        }
        let (Some(contract_index), Some(function_index)) = (step.contract, step.entry) else {
            continue;
        };
        // Only the first function entered in an EVM frame: a later one was called from
        // inside the code, not by this calldata.
        if !examined.insert(step.frame_id) {
            continue;
        }
        let Some(calldata) = frame_calldata.get(&step.frame_id) else {
            continue;
        };
        let Some(function) = contracts[contract_index].functions.get(function_index) else {
            continue;
        };
        let stack = trace.steps.step(index).stack().to_vec();
        let observed = argument_evidence(function, calldata, &stack);
        evidence[contract_index] = evidence[contract_index].merge(observed);
    }
    evidence
}

/// What one frame's entry stack says, given the calldata that selected its function.
///
/// Every parameter takes one head word in the calldata and one word on the stack, so the
/// two line up position by position. Only the value-type positions can be compared — a
/// reference parameter is a calldata offset in one and a memory pointer in the other —
/// and that is enough as long as one of them sits at a different depth under the two
/// orders.
fn argument_evidence(function: &SourceFunction, calldata: &str, stack: &[EvmWord]) -> Evidence {
    let count = function.params.len();
    if count == 0 || stack.len() < count {
        return Evidence::Unknown;
    }
    // A parameter whose width is uncertain would misalign every position after it.
    if !function.params.iter().all(readable_parameter) {
        return Evidence::Unknown;
    }
    let Some(selector) = source_selector(function) else {
        return Evidence::Unknown;
    };
    let data = calldata.trim_start_matches("0x");
    let Some((encoded_selector, arguments)) = data.split_at_checked(8) else {
        return Evidence::Unknown;
    };
    // A different function's calldata says nothing about this frame.
    if encoded_selector.to_ascii_lowercase() != hex_bytes(&selector) {
        return Evidence::Unknown;
    }
    let expected = (0..count)
        .map(|index| {
            arguments
                .get(index * 64..(index + 1) * 64)
                .map(str::to_ascii_lowercase)
        })
        .collect::<Option<Vec<_>>>();
    let Some(expected) = expected else {
        return Evidence::Unknown;
    };
    // The positions whose calldata word is the argument itself, rather than an offset to
    // it.
    let checkable = (0..count)
        .filter(|index| is_value_type(&function.params[*index].ty))
        .collect::<Vec<_>>();
    if checkable.is_empty() {
        return Evidence::Unknown;
    }
    let matches = |order: ArgumentOrder| {
        checkable.iter().all(|index| {
            let candidate = &stack[order.word_index(*index, count, stack.len())];
            hex_bytes(candidate.as_bytes()) == expected[*index]
        })
    };
    // A position at the same depth under both orders proves nothing about the order.
    let distinguishing = checkable.iter().any(|index| {
        ArgumentOrder::FirstOnTop.word_index(*index, count, stack.len())
            != ArgumentOrder::LastOnTop.word_index(*index, count, stack.len())
    });
    let first = matches(ArgumentOrder::FirstOnTop);
    let last = matches(ArgumentOrder::LastOnTop);
    match (first, last) {
        // Both orders agree where they could be told apart: the arguments are on top, but
        // which is which is still open.
        (true, true) => Evidence::TopWords,
        (true, false) if distinguishing => Evidence::Ordered(ArgumentOrder::FirstOnTop),
        (false, true) if distinguishing => Evidence::Ordered(ArgumentOrder::LastOnTop),
        // One order matched only because the other was never tested where they differ.
        (true, false) | (false, true) => Evidence::TopWords,
        // The arguments are not on the entry stack: this is not where they live.
        (false, false) => Evidence::Contradicted,
    }
}

/// The selector of `function` as its declaration spells its parameter types. A struct, an
/// enum, or a contract type is not written by its ABI name, so a function that takes one
/// gets a selector no calldata carries, and matches nothing.
fn source_selector(function: &SourceFunction) -> Option<[u8; 4]> {
    let signature = format!(
        "{}({})",
        function.name,
        function
            .params
            .iter()
            .map(|param| canonical_value_type(&param.ty))
            .collect::<Vec<_>>()
            .join(",")
    );
    function_selector(&signature).ok()
}

/// The ABI name of a value type as written in the source: the bare integer names are
/// their 256-bit forms, and `address payable` encodes as `address`.
fn canonical_value_type(ty: &str) -> String {
    match ty {
        "uint" => "uint256".to_owned(),
        "int" => "int256".to_owned(),
        "address payable" => "address".to_owned(),
        other => other.to_owned(),
    }
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// The code address a call instruction targets, read off its stack.
#[must_use]
pub fn call_target(step: StepView<'_>) -> Option<String> {
    if !opcode::is_call(step.op()) {
        return None;
    }
    address_from_word(&step.stack().peek(1)?.to_string())
}

/// The address in the low 20 bytes of a stack word, or `None` for the zero address or a
/// word that is not hex.
#[must_use]
pub fn address_from_word(word: &str) -> Option<String> {
    let hex = word.trim_start_matches("0x");
    if !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let padded = format!("{hex:0>40}");
    let address = padded.get(padded.len() - 40..)?;
    if address.bytes().all(|byte| byte == b'0') {
        return None;
    }
    Some(format!("0x{}", address.to_ascii_lowercase()))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;
    use soldb_core::{ContractCreation, ExecutionCall, StepSnapshot, TraceStep, TransactionTrace};
    use soldb_ethdebug::{
        function_selector, source_range, CodeGenerator, EthdebugInfo, Instruction,
    };

    use soldb_core::{EvmWord, Word as StackWord};

    use crate::FrameState;

    use super::{
        address_from_word, normalize_address, ArgumentLayout, ArgumentOrder, ContractDebugInfo,
        InferredVariable, JumpMarker, LineKey, LocalsStatus, NearestLines, SourceCache, StepInfo,
        StepMap, VariableKind,
    };

    // Two functions; `outer` calls `inner` internally. Line numbers are one-based.
    const SOURCE: &str = "\
contract C {
    function outer(uint256 a) public {
        uint256 b = a + 1;
        inner(b);
        b = 0;
    }
    function inner(uint256 x) internal {
        x += 1;
    }
}
";

    fn offset_of(needle: &str) -> u64 {
        SOURCE.find(needle).expect(needle) as u64
    }

    fn instruction(pc: u64, offset: u64, length: u64) -> Instruction {
        instruction_with(pc, offset, length, json!({}))
    }

    /// An instruction with extra ETHDebug context, such as a jump marker.
    fn instruction_with(
        pc: u64,
        offset: u64,
        length: u64,
        extra: serde_json::Value,
    ) -> Instruction {
        let mut context = json!({"code": source_range(0, offset, length)});
        for (key, value) in extra.as_object().expect("object") {
            context[key] = value.clone();
        }
        Instruction::new(pc, "JUMPDEST", Some(context))
    }

    fn contract(address: Option<&str>) -> ContractDebugInfo {
        let whole = SOURCE.len() as u64;
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                // Dispatcher: the whole-contract span.
                instruction(0, 0, whole),
                instruction(1, 0, whole),
                // outer's declaration, then its three statements.
                instruction(10, offset_of("function outer"), 90),
                instruction(11, offset_of("uint256 b = a + 1;"), 18),
                instruction(12, offset_of("inner(b);"), 9),
                instruction(13, offset_of("inner(b);"), 9),
                instruction(14, offset_of("b = 0;"), 6),
                // inner's declaration and body.
                instruction(20, offset_of("function inner"), 50),
                instruction(21, offset_of("x += 1;"), 7),
                // Back in the dispatcher.
                instruction(30, 0, whole),
                // A generated helper, carrying the whole-contract span like the dispatcher.
                instruction(40, 0, whole),
            ],
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        ContractDebugInfo::new(address, "C", info, BTreeMap::from([(0, SOURCE.to_owned())]))
    }

    fn step(pc: u64, depth: u64, op: &str, stack: &[&str]) -> TraceStep {
        TraceStep {
            pc,
            op: op.into(),
            gas: 0,
            gas_cost: 0,
            depth,
            stack: stack.iter().map(|word| StackWord::from(*word)).collect(),
            memory: None,
            storage: None,
            error: None,
            snapshot: StepSnapshot::default(),
        }
    }

    fn trace(steps: Vec<TraceStep>) -> TransactionTrace {
        TransactionTrace {
            tx_hash: None,
            from_addr: "0x1".to_owned(),
            to_addr: Some("0xAAaa000000000000000000000000000000000001".to_owned()),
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
            steps: steps.into(),
        }
    }

    // Steps: dispatcher (0,1), outer decl (2), line 3 (3), line 4 before the call (4),
    // inner decl (5), inner line 8 (6, 7), back on line 4 (8), line 5 (9), dispatcher (10).
    fn outer_calls_inner() -> TransactionTrace {
        trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(1, 1, "JUMPI", &[]),
            step(10, 1, "JUMPDEST", &[]),
            step(11, 1, "ADD", &[]),
            step(12, 1, "PUSH1", &[]),
            step(20, 1, "JUMPDEST", &[]),
            step(21, 1, "ADD", &[]),
            step(21, 1, "SWAP1", &[]),
            step(13, 1, "JUMPDEST", &[]),
            step(14, 1, "POP", &[]),
            step(30, 1, "STOP", &[]),
        ])
    }

    // A contract whose functions take two parameters, so the order they are passed in
    // can be told apart.
    const PAY_SOURCE: &str = "\
contract P {
    function pay(address to, uint256 amount) public {
        total(to, amount);
    }
    function total(address to, uint256 amount) internal {
        amount += 1;
    }
}
";

    fn pay_contract() -> ContractDebugInfo {
        let whole = PAY_SOURCE.len() as u64;
        let at = |needle: &str| PAY_SOURCE.find(needle).expect(needle) as u64;
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "P".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                instruction(0, 0, whole),
                instruction(10, at("function pay"), 80),
                instruction(11, at("total(to, amount);"), 18),
                instruction(20, at("function total"), 70),
                instruction(21, at("amount += 1;"), 12),
            ],
            sources: BTreeMap::from([(0, "P.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        ContractDebugInfo::new(
            None,
            "P",
            info,
            BTreeMap::from([(0, PAY_SOURCE.to_owned())]),
        )
    }

    /// A stack as the words a table holds.
    fn evm_words(stack: &[StackWord]) -> Vec<EvmWord> {
        stack
            .iter()
            .map(|word| EvmWord::parse(word).expect("test word"))
            .collect()
    }

    fn word_of(value: &str) -> StackWord {
        StackWord::from(format!("0x{:0>64}", value.trim_start_matches("0x")).as_str())
    }

    /// A call to `pay(to, amount)` that calls `total(to, amount)` internally, with the
    /// entry stacks the caller chooses, bottom-first as a backend reports them.
    fn pay_trace(entry_stack: &[StackWord], inner_stack: &[StackWord]) -> TransactionTrace {
        let selector = soldb_ethdebug::function_selector("pay(address,uint256)").expect("selector");
        let calldata = format!(
            "0x{}{}{}",
            selector
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            &word_of(PAY_TO)[2..],
            &word_of(PAY_AMOUNT)[2..]
        );
        fn borrow(stack: &[StackWord]) -> Vec<&str> {
            stack.iter().map(|word| &**word).collect()
        }
        let mut trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(10, 1, "JUMPDEST", &borrow(entry_stack)),
            step(11, 1, "JUMP", &borrow(inner_stack)),
            step(20, 1, "JUMPDEST", &borrow(inner_stack)),
            step(21, 1, "ADD", &[]),
        ]);
        trace.input_data = calldata;
        trace
    }

    const PAY_TO: &str = "00000000000000000000000000000000000000aa";
    const PAY_AMOUNT: &str = "7";

    #[test]
    fn the_trace_proves_which_end_the_first_argument_is_at() {
        let to = word_of(PAY_TO);
        let amount = word_of(PAY_AMOUNT);
        let tag = word_of("2a");

        // via-IR pushes the parameters right to left, so the first is on top.
        let first_on_top = [tag.clone(), amount.clone(), to.clone()];
        let trace = pay_trace(&first_on_top, &first_on_top);
        let map = StepMap::new(&trace, vec![pay_contract()]);
        assert_eq!(
            map.argument_layout(0),
            Some(ArgumentLayout::Ordered(ArgumentOrder::FirstOnTop))
        );
        let frames = map.frames(4);
        let inner = frames.first().expect("innermost frame");
        assert_eq!(inner.function_name.as_deref(), Some("total"));
        let arguments = map.frame_arguments(
            inner,
            FrameState {
                stack: &evm_words(&first_on_top),
                memory: None,
            },
        );
        assert_eq!(
            arguments
                .iter()
                .map(|argument| format!("{} = {}", argument.name, argument.value.display))
                .collect::<Vec<_>>(),
            [
                "to = 0x00000000000000000000000000000000000000aa".to_owned(),
                "amount = 7".to_owned()
            ]
        );

        // The legacy pipeline pushes them left to right, so the last is on top.
        let last_on_top = [tag.clone(), to.clone(), amount.clone()];
        let trace = pay_trace(&last_on_top, &last_on_top);
        let map = StepMap::new(&trace, vec![pay_contract()]);
        assert_eq!(
            map.argument_layout(0),
            Some(ArgumentLayout::Ordered(ArgumentOrder::LastOnTop))
        );
        let frames = map.frames(4);
        let arguments = map.frame_arguments(
            frames.first().expect("frame"),
            FrameState {
                stack: &evm_words(&last_on_top),
                memory: None,
            },
        );
        assert_eq!(
            arguments[0].value.display,
            "0x00000000000000000000000000000000000000aa"
        );
        assert_eq!(arguments[1].value.display, "7");

        // A frame entered through a dispatcher wrapper does not hold the arguments yet.
        // That contradicts the whole contract: nothing is reported for any frame of it.
        let wrapper = [tag.clone(), word_of("dead"), word_of("beef")];
        let trace = pay_trace(&wrapper, &first_on_top);
        let map = StepMap::new(&trace, vec![pay_contract()]);
        assert_eq!(map.argument_layout(0), None);
        let frames = map.frames(4);
        assert!(map
            .frame_arguments(
                frames.first().expect("frame"),
                FrameState {
                    stack: &evm_words(&first_on_top),
                    memory: None
                }
            )
            .is_empty());

        // Without the calldata to compare against, nothing is proven and nothing shown.
        let mut unknown = pay_trace(&first_on_top, &first_on_top);
        unknown.input_data = "0x".to_owned();
        let map = StepMap::new(&unknown, vec![pay_contract()]);
        assert_eq!(map.argument_layout(0), None);
        let frames = map.frames(4);
        assert!(map
            .frame_arguments(
                frames.first().expect("frame"),
                FrameState {
                    stack: &evm_words(&first_on_top),
                    memory: None
                }
            )
            .is_empty());
    }

    #[test]
    fn one_parameter_is_on_top_under_either_order() {
        // `outer(uint256 a)` takes one parameter: matching it against the calldata shows
        // the arguments are on the entry stack, which is all a one-parameter frame needs.
        let mut trace = outer_calls_inner();
        let selector = soldb_ethdebug::function_selector("outer(uint256)").expect("selector");
        let amount = word_of("5");
        trace.input_data = format!(
            "0x{}{}",
            selector
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            &amount[2..]
        );
        let stack = [word_of("2a"), amount.clone()];
        let mut steps = trace.steps.to_steps();
        steps[2].snapshot =
            StepSnapshot::new(stack.to_vec(), None, BTreeMap::new(), BTreeMap::new());
        trace.steps = steps.into();
        let map = StepMap::new(&trace, vec![contract(None)]);
        assert_eq!(map.argument_layout(0), Some(ArgumentLayout::TopWords));
        let frames = map.frames(3);
        let outer = frames
            .iter()
            .find(|frame| frame.function_name.as_deref() == Some("outer"))
            .expect("outer frame");
        let arguments = map.frame_arguments(
            outer,
            FrameState {
                stack: &evm_words(&stack),
                memory: None,
            },
        );
        assert_eq!(arguments.len(), 1);
        assert_eq!(arguments[0].name, "a");
        assert_eq!(arguments[0].value.display, "5");

        // Two parameters need the order, which one parameter cannot show.
        let map = StepMap::new(&trace, vec![pay_contract()]);
        assert_eq!(map.argument_layout(0), None);
    }

    fn key(line: u64) -> Option<LineKey> {
        Some(LineKey {
            contract: 0,
            source_id: 0,
            line,
        })
    }

    #[test]
    fn maps_steps_to_lines_and_infers_internal_frames() {
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        assert!(map.has_source());
        // The dispatcher shows its span but counts as no line.
        assert_eq!(map.line_key(0), None);
        assert_eq!(map.location(0).expect("location").line, 1);
        assert!(!map.location(0).expect("location").generated);
        assert_eq!(map.line_key(2), key(2));
        assert_eq!(map.line_key(3), key(3));
        assert_eq!(map.line_key(4), key(4));
        assert_eq!(map.line_key(5), key(7));
        assert_eq!(map.line_key(6), key(8));
        assert_eq!(map.line_key(8), key(4));
        assert_eq!(map.line_key(10), None);

        // Dispatcher at depth 0, outer at 1, inner at 2, then back down.
        let depths = (0..11)
            .map(|step| map.frame_depth(step).expect("depth"))
            .collect::<Vec<_>>();
        assert_eq!(depths, vec![0, 0, 1, 1, 1, 2, 2, 2, 1, 1, 0]);
        assert!(map.is_frame_entry(2));
        assert!(map.is_frame_entry(5));
        assert!(!map.is_frame_entry(8));
        assert_eq!(
            map.location(6).expect("location").function_name.as_deref(),
            Some("inner")
        );
        assert_eq!(map.location(6).expect("location").path, "C.sol");
        assert_eq!(map.location(6).expect("location").column, 9);
    }

    #[test]
    fn next_steps_over_calls_and_step_enters_them() {
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        // From the dispatcher, the next line is outer's declaration.
        assert_eq!(map.next_source(0), Some(2));
        assert_eq!(map.next_source(2), Some(3));
        // Line 4 calls inner; `next` lands on line 5, `step` lands in inner.
        assert_eq!(map.next_source(4), Some(9));
        assert_eq!(map.step_into(4), Some(5));
        assert_eq!(map.step_into(5), Some(6));
        // Inside inner, `next` at its last line returns to the caller mid-line 4.
        assert_eq!(map.next_source(6), Some(8));
        assert_eq!(map.finish(6), Some(8));
        // Leaving outer lands in the dispatcher; nothing follows the last step.
        assert_eq!(map.next_source(9), Some(10));
        assert_eq!(map.finish(9), Some(10));
        assert_eq!(map.next_source(10), None);
        assert_eq!(map.finish(10), None);
    }

    #[test]
    fn reverse_stepping_lands_on_line_starts() {
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        // From line 5, reverse-next goes to the start of line 4, over the call.
        assert_eq!(map.previous_source(9), Some(4));
        // From the middle of a line, first to its start.
        assert_eq!(map.previous_source(7), Some(6));
        assert_eq!(map.previous_source(6), Some(5));
        // Reverse-step from line 5 enters inner's last line instead of skipping it.
        assert_eq!(map.reverse_step_into(9), Some(8));
        assert_eq!(map.reverse_step_into(8), Some(6));
        // Reverse-finish from inside inner returns to the call site.
        assert_eq!(map.reverse_finish(6), Some(4));
        assert_eq!(map.reverse_finish(0), None);
        assert_eq!(map.previous_source(0), None);
        // From the dispatcher after outer returned, reverse-next enters outer's last line
        // rather than skipping the whole function as one call.
        assert_eq!(map.previous_source(10), Some(9));
    }

    #[test]
    fn line_starts_skip_returns_into_the_middle_of_a_line() {
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        assert!(map.is_line_start(3));
        assert!(map.is_line_start(4));
        assert!(map.is_line_start(6));
        assert!(!map.is_line_start(7));
        // Step 8 resumes line 4 after inner returned: not a fresh entry to the line.
        assert!(!map.is_line_start(8));
        assert!(map.is_line_start(9));
    }

    #[test]
    fn resolves_line_and_function_breakpoints() {
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        let resolved = map.resolve_line(Some("C.sol"), 4).expect("line 4");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].key, key(4).unwrap());
        assert_eq!(resolved[0].path, "C.sol");
        // Without a file the single source is unambiguous.
        assert_eq!(
            map.resolve_line(None, 8).expect("line 8")[0].key,
            key(8).unwrap()
        );
        // A line with no code of its own resolves to the statement containing it: the
        // whole-contract span is the only one covering line 10, so it wins with line 1.
        assert_eq!(
            map.resolve_line(None, 10).expect("line 10")[0].key,
            key(1).unwrap()
        );
        assert_eq!(
            map.resolve_line(None, 99).expect_err("past the end"),
            "no instruction maps to line 99"
        );
        assert_eq!(
            map.resolve_line(Some("D.sol"), 1)
                .expect_err("unknown file"),
            "source file not found: D.sol"
        );

        let inner = map.resolve_function("inner").expect("inner");
        assert_eq!(inner.len(), 1);
        assert_eq!(inner[0].line, 7);
        assert_eq!(inner[0].contract_name, "C");
        assert_eq!(
            map.resolve_function("C.outer").expect("qualified")[0].line,
            2
        );
        assert!(map.resolve_function("D.outer").is_err());
        assert!(map.resolve_function("missing").is_err());
    }

    #[test]
    fn frames_list_the_call_structure_innermost_first() {
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        let frames = map.frames(6);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].function_name.as_deref(), Some("inner"));
        assert_eq!(frames[0].depth, 2);
        assert!(!frames[0].external);
        assert_eq!(frames[0].step, 6);
        assert_eq!(frames[1].function_name.as_deref(), Some("outer"));
        assert_eq!(
            frames[1].location.as_ref().map(|location| location.line),
            Some(4)
        );
        assert_eq!(frames[1].step, 4);
        assert!(frames[2].external);
        assert_eq!(frames[2].depth, 0);
        assert_eq!(
            frames[2].address.as_deref(),
            Some("0xaaaa000000000000000000000000000000000001")
        );
        assert!(map.frames(99).is_empty());

        let listing = map.source_listing(6, 1).expect("listing");
        assert_eq!(listing.current_line, 8);
        assert_eq!(listing.lines.len(), 3);
        assert_eq!(listing.lines[1].0, 8);
        assert_eq!(listing.lines[1].1.trim(), "x += 1;");
    }

    #[test]
    fn external_calls_map_through_the_callee_contract() {
        // The root contract calls a second one; the callee's steps map through its info.
        let callee = "0xbbbb000000000000000000000000000000000002";
        let word = format!("0x{:0>64}", callee.trim_start_matches("0x"));
        let steps = vec![
            step(0, 1, "PUSH1", &[]),
            step(
                12,
                1,
                "CALL",
                &["0x0", "0x0", "0x0", "0x0", "0x0", &word, "0x0"],
            ),
            step(21, 2, "JUMPDEST", &[]),
            step(21, 2, "ADD", &[]),
            step(13, 1, "JUMPDEST", &[]),
            step(30, 1, "STOP", &[]),
        ];
        let root = contract(Some("0xAAAA000000000000000000000000000000000001"));
        let map = StepMap::new(&trace(steps), vec![root, contract(Some(callee))]);
        assert_eq!(
            map.executing_address(1),
            Some("0xaaaa000000000000000000000000000000000001")
        );
        assert_eq!(map.executing_address(2), Some(callee));
        assert_eq!(
            map.line_key(2),
            Some(LineKey {
                contract: 1,
                source_id: 0,
                line: 8
            })
        );
        assert_eq!(map.frame_depth(1), Some(1));
        // The callee has no dispatcher step here, so inner is entered straight away.
        assert_eq!(map.frame_depth(2), Some(3));
        assert!(map.is_frame_entry(2));
        assert_eq!(map.frame_depth(4), Some(1));
        // `next` over the external call skips the callee entirely.
        assert_eq!(map.next_source(1), Some(5));
        assert_eq!(map.step_into(1), Some(2));
        let frames = map.frames(2);
        assert_eq!(frames.len(), 4);
        assert!(frames[1].external);
        assert_eq!(frames[1].address.as_deref(), Some(callee));
        assert_eq!(frames[0].function_name.as_deref(), Some("inner"));
    }

    /// A program at `address` for one environment, mapping each listed program counter to
    /// the span of a source snippet.
    fn program(address: &str, environment: &str, spans: &[(u64, &str)]) -> ContractDebugInfo {
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: environment.to_owned(),
            instructions: spans
                .iter()
                .map(|(pc, needle)| instruction(*pc, offset_of(needle), needle.len() as u64))
                .collect(),
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        ContractDebugInfo::new(
            Some(address),
            "C",
            info,
            BTreeMap::from([(0, SOURCE.to_owned())]),
        )
    }

    const ROOT: &str = "0xaaaa000000000000000000000000000000000001";
    const CREATED: &str = "0xcccc000000000000000000000000000000000003";

    fn creation(entry_step: usize, exit_step: usize, address: Option<&str>) -> ContractCreation {
        ContractCreation {
            id: 0,
            parent_id: None,
            depth: 2,
            entry_step: Some(entry_step),
            exit_step: Some(exit_step),
            create_type: "CREATE".to_owned(),
            caller: ROOT.to_owned(),
            address: address.map(str::to_owned),
            value: "0x0".to_owned(),
            init_code: "0x".to_owned(),
            gas_limit: 0,
            gas_used: None,
            output: None,
            success: Some(address.is_some()),
            error: None,
            code_hash: None,
        }
    }

    fn call(
        id: usize,
        entry_step: usize,
        exit_step: usize,
        call_type: &str,
        bytecode_address: &str,
    ) -> ExecutionCall {
        ExecutionCall {
            id,
            parent_id: None,
            depth: 2,
            entry_step: Some(entry_step),
            exit_step: Some(exit_step),
            call_type: call_type.to_owned(),
            from: ROOT.to_owned(),
            to: ROOT.to_owned(),
            bytecode_address: bytecode_address.to_owned(),
            value: "0x0".to_owned(),
            input: "0x".to_owned(),
            gas_limit: 0,
            gas_used: None,
            output: None,
            success: Some(true),
            error: None,
            code_hash: None,
        }
    }

    #[test]
    fn frames_map_through_the_program_with_their_code_hash() {
        // Two programs run at one address, as after a test replaces the code there; each
        // call records the hash of the code it runs.
        let word = format!("0x{:0>64}", CREATED.trim_start_matches("0x"));
        let call_created = ["0x0", "0x0", "0x0", "0x0", "0x0", word.as_str(), "0x0"];
        let mut trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(12, 1, "CALL", &call_created),
            step(21, 2, "ADD", &[]),
            step(13, 1, "CALL", &call_created),
            step(21, 2, "ADD", &[]),
            step(14, 1, "CALL", &call_created),
            step(21, 2, "ADD", &[]),
            step(30, 1, "STOP", &[]),
        ]);
        let mut first = call(0, 2, 3, "CALL", CREATED);
        first.code_hash = Some("0x01".to_owned());
        let mut second = call(1, 4, 5, "CALL", CREATED);
        second.code_hash = Some("0x02".to_owned());
        // A call that records no hash maps through the first program at the address.
        let third = call(2, 6, 7, "CALL", CREATED);
        trace.artifacts.calls = vec![first, second, third];
        let mut original = program(CREATED, "call", &[(21, "x += 1;")]);
        original.code_hash = Some("0x01".to_owned());
        let mut replaced = program(CREATED, "call", &[(21, "b = 0;")]);
        replaced.code_hash = Some("0x02".to_owned());
        let map = StepMap::new(&trace, vec![contract(Some(ROOT)), original, replaced]);
        let line = |step| map.line_key(step).map(|key| (key.contract, key.line));
        assert_eq!(line(2), Some((1, 8)));
        assert_eq!(line(4), Some((2, 5)));
        assert_eq!(line(6), Some((1, 8)));
    }

    /// The root creates a contract, then calls it: steps 2 and 3 run the creation code,
    /// step 6 the deployed code.
    fn root_creates_then_calls() -> TransactionTrace {
        let word = format!("0x{:0>64}", CREATED.trim_start_matches("0x"));
        let mut trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            // A `CREATE` leaves no code address on the stack.
            step(12, 1, "CREATE", &["0x0", "0x0", "0x0"]),
            step(21, 2, "JUMPDEST", &[]),
            step(21, 2, "RETURN", &[]),
            step(13, 1, "JUMPDEST", &[]),
            step(
                14,
                1,
                "CALL",
                &["0x0", "0x0", "0x0", "0x0", "0x0", &word, "0x0"],
            ),
            step(21, 2, "JUMPDEST", &[]),
            step(30, 1, "STOP", &[]),
        ]);
        trace
            .artifacts
            .creations
            .push(creation(2, 4, Some(CREATED)));
        trace.artifacts.calls.push(call(0, 6, 7, "CALL", CREATED));
        trace
    }

    #[test]
    fn creations_map_through_the_created_contracts_creation_program() {
        let trace = root_creates_then_calls();
        // The creation program maps pc 21 into `inner`, the deployed program into `outer`,
        // so which one a step went through shows in its line. The order they are given in
        // does not decide it: the environment does.
        let deployed = program(CREATED, "call", &[(21, "b = 0;")]);
        let creation = program(CREATED, "create", &[(21, "x += 1;")]);
        let map = StepMap::new(&trace, vec![contract(Some(ROOT)), deployed, creation]);

        assert_eq!(map.executing_address(2), Some(CREATED));
        assert_eq!(map.storage_address(2), Some(CREATED));
        assert_eq!(
            map.line_key(2).map(|key| (key.contract, key.line)),
            Some((2, 8))
        );
        assert_eq!(
            map.line_key(6).map(|key| (key.contract, key.line)),
            Some((1, 5))
        );
        // Innermost first: `inner`, then the creation frame that entered it.
        let frames = map.frames(2);
        assert_eq!(frames[0].function_name.as_deref(), Some("inner"));
        assert!(frames[1].external);
        assert_eq!(frames[1].address.as_deref(), Some(CREATED));
        assert_eq!(map.frame_depth(4), Some(1));
    }

    #[test]
    fn a_line_resolves_by_path_before_file_name() {
        let mut real = contract(Some(ROOT));
        real.info.sources = BTreeMap::from([(0, "src/Vault.sol".to_owned())]);
        let mut mock = contract(Some(CREATED));
        mock.info.sources = BTreeMap::from([(0, "test/mocks/Vault.sol".to_owned())]);
        let map = StepMap::new(&outer_calls_inner(), vec![real, mock]);
        let paths = |file: &str| {
            map.resolve_line(Some(file), 4)
                .expect(file)
                .into_iter()
                .map(|line| line.path)
                .collect::<Vec<_>>()
        };
        // A file name, or a path that matches neither source by path, falls back to every
        // source with that file name.
        assert_eq!(
            paths("Vault.sol"),
            ["src/Vault.sol", "test/mocks/Vault.sol"]
        );
        assert_eq!(
            paths("/elsewhere/Vault.sol"),
            ["src/Vault.sol", "test/mocks/Vault.sol"]
        );
        // A path that matches one source by path resolves only there.
        assert_eq!(paths("mocks/Vault.sol"), ["test/mocks/Vault.sol"]);
        assert_eq!(paths("src/Vault.sol"), ["src/Vault.sol"]);
    }

    #[test]
    fn a_line_resolves_only_in_the_programs_that_map_it() {
        // Both programs of the created contract see `C.sol`; only the creation program has
        // code on line 8, and the deployed program's whole-contract span must not turn the
        // breakpoint into a stop on line 1.
        let trace = root_creates_then_calls();
        let whole = SOURCE.len() as u64;
        let mut deployed = program(CREATED, "call", &[(21, "b = 0;")]);
        deployed.info.instructions.push(instruction(20, 0, whole));
        let mut creation = program(CREATED, "create", &[(21, "x += 1;")]);
        creation.info.instructions.push(instruction(20, 0, whole));
        let map = StepMap::new(&trace, vec![deployed, creation]);
        let resolved = map.resolve_line(Some("C.sol"), 8).expect("line 8");
        assert_eq!(resolved.len(), 1);
        assert_eq!(resolved[0].key.contract, 1);
        assert_eq!(resolved[0].key.line, 8);
        // A line no program maps still resolves to the statements containing it.
        let resolved = map.resolve_line(Some("C.sol"), 10).expect("line 10");
        assert_eq!(resolved.len(), 2);
        assert!(resolved.iter().all(|line| line.key.line == 1));
    }

    #[test]
    fn a_creation_uses_the_only_program_at_its_address() {
        // Only the deployed program is loaded: it still names the address's sources, and
        // describes the creation frame the way it did before environments were told apart.
        let trace = root_creates_then_calls();
        let deployed = program(CREATED, "call", &[(21, "b = 0;")]);
        let map = StepMap::new(&trace, vec![contract(Some(ROOT)), deployed]);
        assert_eq!(
            map.line_key(2).map(|key| (key.contract, key.line)),
            Some((1, 5))
        );
    }

    #[test]
    fn a_creation_the_backend_did_not_record_has_no_contract() {
        let mut trace = root_creates_then_calls();
        trace.artifacts.creations.clear();
        let creation = program(CREATED, "create", &[(21, "x += 1;")]);
        let map = StepMap::new(&trace, vec![contract(Some(ROOT)), creation]);
        assert_eq!(map.executing_address(2), None);
        assert_eq!(map.line_key(2), None);
        // The call is still resolved from the stack.
        assert_eq!(map.executing_address(6), Some(CREATED));
    }

    #[test]
    fn a_deployment_root_prefers_the_creation_program() {
        let mut trace = trace(vec![step(21, 1, "JUMPDEST", &[]), step(30, 1, "STOP", &[])]);
        trace.to_addr = None;
        trace.contract_address = Some(CREATED.to_owned());
        let deployed = program(CREATED, "call", &[(21, "b = 0;")]);
        let creation = program(CREATED, "create", &[(21, "x += 1;")]);
        let map = StepMap::new(&trace, vec![deployed, creation]);
        assert_eq!(
            map.line_key(0).map(|key| (key.contract, key.line)),
            Some((1, 8))
        );
    }

    #[test]
    fn frames_are_resolved_from_recorded_calls_before_the_stack() {
        let callee = "0xbbbb000000000000000000000000000000000002";
        let precompile = "0x0000000000000000000000000000000000000001";
        // No stack was recorded, so nothing can be read off the call instructions.
        let mut trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(11, 1, "STATICCALL", &[]),
            step(12, 1, "DELEGATECALL", &[]),
            step(21, 2, "JUMPDEST", &[]),
            step(21, 2, "ADD", &[]),
            step(13, 1, "JUMPDEST", &[]),
        ]);
        // The precompile ran no steps: it starts and ends at the caller's next step, and is
        // not the frame entered there.
        trace
            .artifacts
            .calls
            .push(call(0, 2, 2, "STATICCALL", precompile));
        trace
            .artifacts
            .calls
            .push(call(1, 3, 5, "DELEGATECALL", callee));
        let map = StepMap::new(&trace, vec![contract(Some(ROOT)), contract(Some(callee))]);

        assert_eq!(map.executing_address(2), Some(ROOT));
        assert_eq!(map.frame_depth(2), Some(1));
        assert_eq!(map.executing_address(3), Some(callee));
        assert_eq!(map.line_key(3).map(|key| key.contract), Some(1));
        // A delegated frame keeps its caller's storage.
        assert_eq!(map.storage_address(3), Some(ROOT));
    }

    /// A contract whose functions declare parameters, returns, block locals, and a
    /// modifier, laid out the way solc's legacy code generator attributes them.
    const LEGACY_SOURCE: &str = "contract L {
    uint256 total;
    modifier tracked(uint256 tag) {
        uint256 before = total;
        _;
        total = before + tag;
    }
    function outer(uint256 a) public returns (uint256 sum) {
        uint256 twice = a * 2;
        if (twice > 2) {
            uint256 inner = twice - 2;
            sum = inner;
        }
        sum = twice + helper(twice);
    }
    function helper(uint256 x) internal pure returns (uint256 r) {
        uint256 y = x + 1;
        r = y;
    }
    function guarded(uint256 v) public tracked(9) {
        uint256 kept = v;
        total = kept;
    }
    function set(uint256 v) public {
        total = v;
    }
    function take(bytes calldata data, uint256[] calldata items, uint256 n) public {
        total = n;
    }
}
";

    fn legacy_offset(needle: &str) -> u64 {
        LEGACY_SOURCE.find(needle).expect(needle) as u64
    }

    /// The program of `LEGACY_SOURCE`: each program counter carries the span of one
    /// source snippet, the way the compiler attributes reservations to declarations,
    /// initialisers to their expressions, and function entries to their headers.
    fn legacy_contract(code_generator: Option<CodeGenerator>) -> ContractDebugInfo {
        let spans: &[(u64, &str)] = &[
            (0, "contract L"),
            // outer: entry, the return's reservation, the local's, its initialiser,
            // the block's local, a statement after the block, the call, and the return.
            (10, "function outer"),
            (11, "uint256 sum"),
            (12, "uint256 twice"),
            (13, "a * 2"),
            (14, "twice > 2"),
            (15, "uint256 inner"),
            (16, "sum = inner"),
            (17, "helper(twice)"),
            (18, "sum = twice + helper(twice)"),
            (19, "function outer"),
            // helper: entry, its local, the assignment, its return, and the exit.
            (20, "function helper"),
            (21, "uint256 y"),
            (22, "r = y"),
            (23, "function helper"),
            (24, "uint256 r"),
            // guarded and its modifier: entry, the modifier's local, the body's, the
            // body's statement, the modifier's statement after `_`, and the dispatcher's
            // jump to the body tag with the body tag itself.
            (30, "function guarded"),
            (31, "uint256 before"),
            (32, "uint256 kept"),
            (33, "total = kept"),
            (34, "total = before + tag"),
            (35, "function guarded"),
            (36, "function guarded"),
            // set: entry, its only statement, and the dispatcher's jump to the body tag
            // with the body tag itself.
            (40, "function set"),
            (41, "total = v"),
            (42, "function set"),
            (43, "function set"),
            // take: entry and its only statement.
            (50, "function take"),
            (51, "total = n"),
        ];
        let instructions = spans
            .iter()
            .map(|(pc, needle)| {
                // The dispatcher's jump into a body is marked as a call.
                if matches!(pc, 35 | 42) {
                    instruction_with(
                        *pc,
                        legacy_offset(needle),
                        needle.len() as u64,
                        json!({"invoke": {}}),
                    )
                } else {
                    instruction(*pc, legacy_offset(needle), needle.len() as u64)
                }
            })
            .collect();
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "L".to_owned(),
            environment: "call".to_owned(),
            instructions,
            sources: BTreeMap::from([(0, "L.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        ContractDebugInfo::new(
            Some(ROOT),
            "L",
            info,
            BTreeMap::from([(0, LEGACY_SOURCE.to_owned())]),
        )
        .with_code_generator(code_generator)
    }

    /// `outer(5)` entered from the dispatcher: the return is reserved, `twice` declared,
    /// the block entered and left, `helper` called, and the frame returned from.
    fn outer_trace() -> TransactionTrace {
        let ret = "0x9";
        trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(10, 1, "JUMPDEST", &[ret, "0x5"]),
            step(11, 1, "PUSH0", &[ret, "0x5"]),
            step(12, 1, "PUSH0", &[ret, "0x5", "0x0"]),
            step(13, 1, "MUL", &[ret, "0x5", "0x0", "0x0"]),
            step(14, 1, "GT", &[ret, "0x5", "0x0", "0xa"]),
            step(15, 1, "PUSH0", &[ret, "0x5", "0x0", "0xa"]),
            step(16, 1, "DUP1", &[ret, "0x5", "0x0", "0xa", "0x8"]),
            step(18, 1, "DUP2", &[ret, "0x5", "0x8", "0xa"]),
            step(17, 1, "JUMP", &[ret, "0x5", "0x8", "0xa", "0x12", "0xa"]),
            step(
                20,
                1,
                "JUMPDEST",
                &[ret, "0x5", "0x8", "0xa", "0x12", "0xa"],
            ),
            step(24, 1, "PUSH0", &[ret, "0x5", "0x8", "0xa", "0x12", "0xa"]),
            step(
                21,
                1,
                "PUSH0",
                &[ret, "0x5", "0x8", "0xa", "0x12", "0xa", "0x0"],
            ),
            step(
                22,
                1,
                "DUP1",
                &[ret, "0x5", "0x8", "0xa", "0x12", "0xa", "0x0", "0xb"],
            ),
            step(23, 1, "JUMP", &[ret, "0x5", "0x8", "0xa", "0xb", "0x12"]),
            step(18, 1, "ADD", &[ret, "0x5", "0x8", "0xa", "0xb"]),
            step(19, 1, "JUMP", &[ret, "0x5", "0x15", "0xa"]),
            step(0, 1, "STOP", &[]),
        ])
    }

    fn named(variables: &[InferredVariable]) -> Vec<(&str, VariableKind, Option<usize>)> {
        variables
            .iter()
            .map(|variable| (variable.name.as_str(), variable.kind, variable.slot))
            .collect()
    }

    #[test]
    fn locals_are_inferred_from_the_legacy_stack_layout() {
        let map = StepMap::new(
            &outer_trace(),
            vec![legacy_contract(Some(CodeGenerator::Legacy))],
        );
        let trace = outer_trace();

        // The dispatcher runs no function.
        assert_eq!(
            map.locals_at(0),
            LocalsStatus::Unavailable("no function is executing at this step")
        );
        // At entry from the dispatcher nothing is placed yet: the return parameter is in
        // scope but unreserved, and the parameters are found by its reservation, one
        // word above them.
        let LocalsStatus::Inferred(at_entry) = map.locals_at(1) else {
            panic!("{:?}", map.locals_at(1));
        };
        assert_eq!(named(at_entry), [("sum", VariableKind::Return, None)]);
        let LocalsStatus::Inferred(at_return) = map.locals_at(2) else {
            panic!("{:?}", map.locals_at(2));
        };
        assert_eq!(
            named(at_return),
            [
                ("a", VariableKind::Parameter, Some(1)),
                ("sum", VariableKind::Return, Some(2))
            ]
        );
        // `twice` takes the next slot at its reservation and reads back once assigned.
        let LocalsStatus::Inferred(at_twice) = map.locals_at(5) else {
            panic!("{:?}", map.locals_at(5));
        };
        assert_eq!(
            named(at_twice),
            [
                ("a", VariableKind::Parameter, Some(1)),
                ("sum", VariableKind::Return, Some(2)),
                ("twice", VariableKind::Local, Some(3))
            ]
        );
        let values = map.inferred_variables(&trace, 5, None);
        assert_eq!(values[0].value.display, "5");
        assert_eq!(values[2].value.display, "10");
        assert_eq!(values[2].location.offset, 3);
        // The block's local is in scope inside the block and released after it.
        let LocalsStatus::Inferred(in_block) = map.locals_at(7) else {
            panic!("{:?}", map.locals_at(7));
        };
        assert_eq!(
            named(in_block).last(),
            Some(&("inner", VariableKind::Local, Some(4)))
        );
        assert_eq!(
            map.inferred_variables(&trace, 7, None)[3].value.display,
            "8"
        );
        let LocalsStatus::Inferred(after_block) = map.locals_at(8) else {
            panic!("{:?}", map.locals_at(8));
        };
        assert_eq!(after_block.len(), 3);
        assert_eq!(
            map.inferred_variables(&trace, 8, None)[1].value.display,
            "8"
        );

        // `helper` is entered by a jump from `outer`, which places its parameter at
        // once and its return parameter above; a slot above the stack reads as
        // unavailable until it is pushed. The local follows once declared, and the
        // caller's variables are back after the return.
        let LocalsStatus::Inferred(helper_entry) = map.locals_at(10) else {
            panic!("{:?}", map.locals_at(10));
        };
        assert_eq!(
            named(helper_entry),
            [
                ("x", VariableKind::Parameter, Some(5)),
                ("r", VariableKind::Return, Some(6))
            ]
        );
        let at_entry = map.inferred_variables(&trace, 10, None);
        assert_eq!(
            at_entry[1].value.status,
            crate::DebugValueStatus::Unavailable
        );
        let helper_values = map.inferred_variables(&trace, 13, None);
        assert_eq!(
            helper_values
                .iter()
                .map(|variable| (variable.name.as_str(), variable.value.display.as_str()))
                .collect::<Vec<_>>(),
            [("x", "10"), ("r", "0"), ("y", "11")]
        );
        assert_eq!(helper_values[2].location.offset, 7);
        let LocalsStatus::Inferred(back) = map.locals_at(15) else {
            panic!("{:?}", map.locals_at(15));
        };
        assert_eq!(named(back).len(), 3);
        assert_eq!(
            map.inferred_variables(&trace, 15, None)[2].value.display,
            "10"
        );
    }

    #[test]
    fn a_modifier_places_itself_and_the_function_it_runs_for() {
        let ret = "0x9";
        let trace = trace(vec![
            step(30, 1, "JUMPDEST", &[ret, "0x7"]),
            // The modifier runs first, its argument pushed above the parameter; its own
            // local is reserved above that.
            step(31, 1, "PUSH0", &[ret, "0x7", "0x9"]),
            // Then the body, whose local sits above the modifier's.
            step(32, 1, "PUSH0", &[ret, "0x7", "0x9", "0x3"]),
            step(33, 1, "SSTORE", &[ret, "0x7", "0x9", "0x3", "0x7"]),
            // The modifier resumes after the body with its slots still in place.
            step(34, 1, "SSTORE", &[ret, "0x7", "0x9", "0x3"]),
        ]);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(modifier) = map.locals_at(1) else {
            panic!("{:?}", map.locals_at(1));
        };
        assert_eq!(
            named(modifier),
            [
                ("tag", VariableKind::Parameter, Some(2)),
                ("before", VariableKind::Local, Some(3))
            ]
        );
        // The function's parameter sits right below the modifier's, and its body's local
        // right above the modifier's slots.
        let LocalsStatus::Inferred(body) = map.locals_at(3) else {
            panic!("{:?}", map.locals_at(3));
        };
        assert_eq!(
            named(body),
            [
                ("v", VariableKind::Parameter, Some(1)),
                ("kept", VariableKind::Local, Some(4))
            ]
        );
        assert_eq!(
            map.inferred_variables(&trace, 3, None)[1].value.display,
            "7"
        );
        let LocalsStatus::Inferred(resumed) = map.locals_at(4) else {
            panic!("{:?}", map.locals_at(4));
        };
        assert_eq!(
            named(resumed),
            [
                ("tag", VariableKind::Parameter, Some(2)),
                ("before", VariableKind::Local, Some(3))
            ]
        );
        assert_eq!(
            map.inferred_variables(&trace, 4, None)[1].value.display,
            "3"
        );
    }

    #[test]
    fn calldata_slices_read_the_frames_calldata() {
        // `take("ab", [3, 4], 5)` as the legacy decoder leaves it: each slice is an offset
        // into the calldata and a length, the offset pointing at the data itself. The
        // elements of `items` follow the selector at offset 0x4, and the bytes "ab" follow
        // them at 0x44.
        let ret = "0x9";
        let mut trace = trace(vec![
            step(
                50,
                1,
                "JUMPDEST",
                &[ret, "0x44", "0x2", "0x4", "0x2", "0x5"],
            ),
            step(51, 1, "PUSH0", &[ret, "0x44", "0x2", "0x4", "0x2", "0x5"]),
        ]);
        trace.input_data = format!(
            "0xaabbccdd{}{}6162",
            "0000000000000000000000000000000000000000000000000000000000000003",
            "0000000000000000000000000000000000000000000000000000000000000004"
        );
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(layout) = map.locals_at(1) else {
            panic!("{:?}", map.locals_at(1));
        };
        assert_eq!(
            layout
                .iter()
                .map(|variable| (variable.name.as_str(), variable.slot, variable.words))
                .collect::<Vec<_>>(),
            [
                ("data", Some(1), 2),
                ("items", Some(3), 2),
                ("n", Some(5), 1)
            ]
        );
        let values = map.inferred_variables(&trace, 1, None);
        assert_eq!(
            values
                .iter()
                .map(|variable| (variable.name.as_str(), variable.value.display.as_str()))
                .collect::<Vec<_>>(),
            [("data", "0x6162"), ("items", "[3, 4]"), ("n", "5")]
        );
        assert_eq!(values[0].value.raw.as_deref(), Some("0x6162"));
    }

    #[test]
    fn parameters_are_placed_by_the_first_statement_of_a_body_without_locals() {
        // Entered from the dispatcher, with neither a return parameter nor a local to
        // reserve a slot: the body's first instruction still runs right above the
        // parameter.
        let trace = trace(vec![
            step(40, 1, "JUMPDEST", &["0x9", "0x7"]),
            step(41, 1, "DUP1", &["0x9", "0x7"]),
            step(41, 1, "SSTORE", &["0x9", "0x7", "0x7", "0x0"]),
        ]);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(at_entry) = map.locals_at(0) else {
            panic!("{:?}", map.locals_at(0));
        };
        assert!(at_entry.is_empty());
        let LocalsStatus::Inferred(in_body) = map.locals_at(2) else {
            panic!("{:?}", map.locals_at(2));
        };
        assert_eq!(named(in_body), [("v", VariableKind::Parameter, Some(1))]);
        assert_eq!(
            map.inferred_variables(&trace, 2, None)[0].value.display,
            "7"
        );
    }

    #[test]
    fn the_dispatchers_jump_to_the_body_places_a_public_function() {
        // The dispatcher enters the function's declaration before decoding, then jumps to
        // its body with the decoded parameter on top of the return tag. The optimizer
        // has hoisted a temporary above it before the first statement, which would
        // misplace a frame read off that statement's height.
        let selector = "0x9c";
        let mut trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(40, 1, "JUMPDEST", &[selector]),
            step(42, 1, "JUMP", &[selector, "0x9", "0x7", "0x2b"]),
            step(43, 1, "JUMPDEST", &[selector, "0x9", "0x7"]),
            step(41, 1, "SSTORE", &[selector, "0x9", "0x7", "0x0"]),
        ]);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(at_entry) = map.locals_at(1) else {
            panic!("{:?}", map.locals_at(1));
        };
        assert!(at_entry.is_empty());
        let LocalsStatus::Inferred(in_body) = map.locals_at(4) else {
            panic!("{:?}", map.locals_at(4));
        };
        assert_eq!(named(in_body), [("v", VariableKind::Parameter, Some(2))]);
        assert_eq!(
            map.inferred_variables(&trace, 4, None)[0].value.display,
            "7"
        );

        // Calldata that selects the function but disagrees with the words at the body
        // tag says this is not where the parameters are: the placement is left to the
        // body's first statement, as before.
        let selector = super::hex_bytes(&function_selector("set(uint256)").expect("selector"));
        trace.input_data = format!("0x{selector}{:064x}", 8);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(in_body) = map.locals_at(4) else {
            panic!("{:?}", map.locals_at(4));
        };
        assert_eq!(named(in_body), [("v", VariableKind::Parameter, Some(3))]);
        // Calldata that agrees confirms it.
        trace.input_data = format!("0x{selector}{:064x}", 7);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(in_body) = map.locals_at(4) else {
            panic!("{:?}", map.locals_at(4));
        };
        assert_eq!(named(in_body), [("v", VariableKind::Parameter, Some(2))]);
    }

    #[test]
    fn a_placed_function_places_its_modifiers() {
        // The optimizer merged the modifier's argument with its local's reservation, so
        // the first instruction attributed to the modifier runs with both already on
        // the stack; read off that height the modifier would land one slot too high.
        // The function was placed at its body tag, and the modifier's parameter sits
        // right above the function's, whatever the modifier's own instructions say.
        let selector = "0x9c";
        let ret = "0x9";
        let trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(30, 1, "JUMPDEST", &[selector]),
            step(35, 1, "JUMP", &[selector, ret, "0x5", "0x24"]),
            step(36, 1, "JUMPDEST", &[selector, ret, "0x5"]),
            step(31, 1, "DUP1", &[selector, ret, "0x5", "0x9", "0x9"]),
            step(32, 1, "PUSH0", &[selector, ret, "0x5", "0x9", "0x9"]),
            step(
                33,
                1,
                "SSTORE",
                &[selector, ret, "0x5", "0x9", "0x9", "0x5"],
            ),
            step(34, 1, "SSTORE", &[selector, ret, "0x5", "0x9", "0x9"]),
        ]);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        let LocalsStatus::Inferred(modifier) = map.locals_at(4) else {
            panic!("{:?}", map.locals_at(4));
        };
        assert_eq!(
            named(modifier),
            [
                ("tag", VariableKind::Parameter, Some(3)),
                ("before", VariableKind::Local, Some(4))
            ]
        );
        let LocalsStatus::Inferred(body) = map.locals_at(6) else {
            panic!("{:?}", map.locals_at(6));
        };
        assert_eq!(
            named(body),
            [
                ("v", VariableKind::Parameter, Some(2)),
                ("kept", VariableKind::Local, Some(5))
            ]
        );
        assert_eq!(
            map.inferred_variables(&trace, 6, None)[1].value.display,
            "5"
        );
        let LocalsStatus::Inferred(resumed) = map.locals_at(7) else {
            panic!("{:?}", map.locals_at(7));
        };
        assert_eq!(
            named(resumed),
            [
                ("tag", VariableKind::Parameter, Some(3)),
                ("before", VariableKind::Local, Some(4))
            ]
        );
        let values = map.inferred_variables(&trace, 7, None);
        assert_eq!(values[0].value.display, "9");
        assert_eq!(values[1].value.display, "9");
    }

    #[test]
    fn a_function_reached_by_fallthrough_was_inlined_and_has_no_slots() {
        // `helper`'s body runs inside `outer` without a jump onto its entry: the
        // optimizer inlined the call. The frame is shown, its variables are not read,
        // and the caller's own placement survives the excursion.
        let ret = "0x9";
        let trace = trace(vec![
            step(0, 1, "PUSH1", &[]),
            step(10, 1, "JUMPDEST", &[ret, "0x5"]),
            step(11, 1, "PUSH0", &[ret, "0x5"]),
            step(12, 1, "PUSH0", &[ret, "0x5", "0x0"]),
            step(21, 1, "PUSH0", &[ret, "0x5", "0x0", "0xa"]),
            step(22, 1, "DUP1", &[ret, "0x5", "0x0", "0xa", "0xb"]),
            step(18, 1, "ADD", &[ret, "0x5", "0x0", "0xa", "0xb"]),
        ]);
        let map = StepMap::new(&trace, vec![legacy_contract(Some(CodeGenerator::Legacy))]);
        assert_eq!(
            map.location(4).and_then(|location| location.function_name),
            Some("helper".to_owned())
        );
        assert_eq!(
            map.locals_at(4),
            LocalsStatus::Unavailable(
                "this function was inlined by the optimizer, so its variables have no stack \
                 slots of their own"
            )
        );
        assert_eq!(
            map.location(6).and_then(|location| location.function_name),
            Some("outer".to_owned())
        );
        let LocalsStatus::Inferred(back) = map.locals_at(6) else {
            panic!("{:?}", map.locals_at(6));
        };
        assert_eq!(
            named(back),
            [
                ("a", VariableKind::Parameter, Some(1)),
                ("sum", VariableKind::Return, Some(2)),
                ("twice", VariableKind::Local, Some(3))
            ]
        );
    }

    #[test]
    fn locals_are_not_inferred_for_the_via_ir_pipeline_or_an_unknown_one() {
        let via_ir = StepMap::new(
            &outer_trace(),
            vec![legacy_contract(Some(CodeGenerator::ViaIr))],
        );
        assert!(matches!(
            via_ir.locals_at(5),
            LocalsStatus::Unavailable(reason) if reason.contains("via-IR pipeline")
        ));
        assert!(via_ir
            .inferred_variables(&outer_trace(), 5, None)
            .is_empty());
        let unknown = StepMap::new(&outer_trace(), vec![legacy_contract(None)]);
        assert!(matches!(
            unknown.locals_at(5),
            LocalsStatus::Unavailable(reason) if reason.contains("not known")
        ));
    }

    #[test]
    fn steps_without_debug_info_have_no_location() {
        let map = StepMap::new(&outer_calls_inner(), Vec::new());
        assert!(!map.has_source());
        assert_eq!(map.line_key(3), None);
        assert_eq!(map.frame_depth(3), Some(0));
        // Without lines there is nothing to stop at in either direction.
        assert_eq!(map.next_source(3), None);
        assert_eq!(map.previous_source(3), None);
        assert!(map.resolve_line(None, 3).is_err());
        assert_eq!(map.frames(3).len(), 1);
    }

    #[test]
    fn steps_without_source_are_transparent_to_line_stepping() {
        // Line 3 runs, then a generated helper with no span, then line 3 again.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(11, 1, "ADD", &[]),
                step(99, 1, "MUL", &[]),
                step(11, 1, "SWAP1", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        assert_eq!(map.line_key(3), None);
        assert_eq!(map.frame_depth(3), Some(1));
        // The helper neither stops `next` nor starts line 3 over again.
        assert_eq!(map.next_source(2), Some(5));
        assert_eq!(map.step_into(2), Some(5));
        assert!(!map.is_line_start(3));
        assert!(!map.is_line_start(4));
        // Reverse stepping treats the interrupted run as one line.
        assert_eq!(map.previous_source(5), Some(2));
        assert_eq!(map.previous_source(4), Some(2));
        assert_eq!(map.previous_source(3), Some(2));
        assert_eq!(map.previous_source(2), Some(1));
    }

    #[test]
    fn generated_code_belongs_to_the_statement_and_the_epilogue_pops_the_function() {
        // Line 3 runs, then a helper carrying the whole-contract span (pc 40), then line 3
        // again, then line 5; the trailing dispatcher step is the epilogue.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(11, 1, "ADD", &[]),
                step(40, 1, "JUMPDEST", &[]),
                step(40, 1, "SSTORE", &[]),
                step(11, 1, "SWAP1", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        let helper = map.location(4).expect("location");
        assert!(helper.generated);
        assert_eq!(helper.line, 3);
        assert_eq!(helper.function_name.as_deref(), Some("outer"));
        assert_eq!(map.line_key(4), key(3));
        assert_eq!(map.function_id(4).map(|id| id.function), Some(0));
        assert!(!map.is_line_start(4));
        assert!(!map.is_line_start(5));
        // The helper does not pop outer; the epilogue does.
        assert_eq!(map.frame_depth(4), Some(1));
        assert_eq!(map.frame_depth(7), Some(0));
        assert_eq!(map.line_key(7), None);
        assert!(!map.location(7).expect("location").generated);
        assert_eq!(map.next_source(2), Some(6));
        assert_eq!(map.finish(2), Some(7));
        assert_eq!(map.reverse_finish(4), Some(0));
        assert_eq!(map.previous_source(6), Some(2));
    }

    #[test]
    fn a_revert_after_the_last_statement_belongs_to_that_statement() {
        // Line 5 runs, then a helper with the whole-contract span reverts: a `require`
        // failing, not the dispatcher finishing up.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(14, 1, "POP", &[]),
                step(40, 1, "JUMPDEST", &[]),
                step(30, 1, "REVERT", &["0x0", "0x0"]),
            ]),
            vec![contract(None)],
        );
        let revert = map.location(4).expect("location");
        assert!(revert.generated);
        assert_eq!(revert.line, 5);
        assert_eq!(revert.function_name.as_deref(), Some("outer"));
        assert_eq!(map.frame_depth(4), Some(1));
        let frames = map.frames(4);
        assert_eq!(frames[0].function_name.as_deref(), Some("outer"));
    }

    #[test]
    fn a_lone_instruction_on_another_line_belongs_to_the_line_around_it() {
        // outer's entry, one instruction attributed to line 4, outer's declaration again,
        // then line 3: `next` from the entry reaches line 3 without stopping on the blip.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(12, 1, "PUSH2", &[]),
                step(10, 1, "SWAP1", &[]),
                step(11, 1, "ADD", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        assert_eq!(map.line_key(2), key(2));
        assert_eq!(map.location(2).expect("location").line, 4);
        assert!(!map.is_line_start(2));
        assert!(!map.is_line_start(3));
        assert_eq!(map.next_source(1), Some(4));
        assert_eq!(map.previous_source(4), Some(1));
        // A real line of one instruction between two different lines is kept.
        assert_eq!(map.line_key(5), key(5));
        assert!(map.is_line_start(5));
    }

    #[test]
    fn a_lone_instruction_between_runs_of_a_statement_keeps_its_line() {
        // outer's entry, line 3, one instruction of line 4, line 3 again: the instruction
        // can be the only code of line 4, so `next` stops on it.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(11, 1, "PUSH1", &[]),
                step(12, 1, "PUSH1", &[]),
                step(11, 1, "POP", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        assert_eq!(map.location(3).expect("location").line, 4);
        assert_eq!(map.line_key(3), key(4));
        assert!(map.is_line_start(3));
        assert_eq!(map.next_source(2), Some(3));
        assert_eq!(map.next_source(3), Some(4));
    }

    #[test]
    fn a_jump_onto_a_function_entry_is_a_call_even_when_it_is_active() {
        // outer calls inner, inner calls outer again, and both return: mutual recursion.
        // The entry points (pc 10 for outer, pc 20 for inner) make every jump onto them
        // a call, where landing in an active function used to read as a return.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(1, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(12, 1, "JUMP", &[]),
                step(20, 1, "JUMPDEST", &[]),
                step(21, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(14, 1, "JUMP", &[]),
                step(21, 1, "SWAP1", &[]),
                step(21, 1, "JUMP", &[]),
                step(13, 1, "JUMPDEST", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        let contract = &map.contracts()[0];
        assert_eq!(contract.function_entry_at_pc(10), Some(0));
        assert_eq!(contract.function_entry_at_pc(20), Some(1));
        assert_eq!(contract.function_entry_at_pc(11), None);
        let depths = (0..13)
            .map(|step| map.frame_depth(step).expect("depth"))
            .collect::<Vec<_>>();
        assert_eq!(depths, vec![0, 0, 1, 1, 2, 2, 3, 3, 2, 2, 1, 1, 0]);
        assert!(map.is_frame_entry(6));
        let frames = map.frames(6);
        assert_eq!(
            frames
                .iter()
                .map(|frame| frame.function_name.as_deref().unwrap_or("-"))
                .collect::<Vec<_>>(),
            vec!["outer", "inner", "outer", "-"]
        );
        assert_eq!(map.finish(6), Some(8));
        assert_eq!(map.reverse_finish(6), Some(5));
        assert_eq!(map.finish(4), Some(10));
    }

    #[test]
    fn a_recursive_call_returns_at_the_address_read_off_the_stack() {
        // outer calls outer: the jump at pc 12 carries [return tag 13, argument, entry 10]
        // on its stack. Landing on the entry point pushes a second outer frame; the jump
        // that lands on pc 13 is its return, which no span could tell apart from staying
        // in outer.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(1, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(12, 1, "JUMP", &["0xd", "0x1", "0xa"]),
                step(10, 1, "JUMPDEST", &["0x1"]),
                step(11, 1, "ADD", &["0x2"]),
                step(14, 1, "JUMP", &["0xd"]),
                step(13, 1, "JUMPDEST", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        let depths = (0..10)
            .map(|step| map.frame_depth(step).expect("depth"))
            .collect::<Vec<_>>();
        assert_eq!(depths, vec![0, 0, 1, 1, 2, 2, 2, 1, 1, 0]);
        assert!(map.is_frame_entry(4));
        assert_eq!(map.finish(4), Some(7));
        assert_eq!(map.frames(5).len(), 3);
        assert_eq!(map.frames(7).len(), 2);
        assert!(map.contracts()[0].is_jumpdest(13));
        assert!(!map.contracts()[0].is_jumpdest(99));
    }

    #[test]
    fn jump_markers_decide_calls_and_returns_without_entry_points() {
        // The jump at pc 12 is marked as a call and lands mid-outer (pc 11): a helper
        // whose span is the calling line, since recursion would enter at pc 10. It gets
        // a placeholder frame the marked return at pc 14 pops, so outer stays on the
        // stack throughout and its depth never moves.
        let whole = SOURCE.len() as u64;
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                instruction(0, 0, whole),
                instruction(1, 0, whole),
                instruction(10, offset_of("function outer"), 90),
                instruction(11, offset_of("uint256 b = a + 1;"), 18),
                instruction_with(
                    12,
                    offset_of("inner(b);"),
                    9,
                    json!({"invoke": {"identifier": "outer"}}),
                ),
                instruction(13, offset_of("inner(b);"), 9),
                instruction_with(14, offset_of("b = 0;"), 6, json!({"return": {}})),
                instruction(30, 0, whole),
            ],
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let marked =
            ContractDebugInfo::new(None, "C", info, BTreeMap::from([(0, SOURCE.to_owned())]));
        assert_eq!(marked.jump_marker_at_pc(12), JumpMarker::Call);
        assert_eq!(marked.jump_marker_at_pc(14), JumpMarker::Return);
        assert_eq!(marked.jump_marker_at_pc(13), JumpMarker::None);
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(1, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(12, 1, "JUMP", &[]),
                step(11, 1, "ADD", &[]),
                step(14, 1, "JUMP", &[]),
                step(13, 1, "JUMPDEST", &[]),
                step(14, 1, "POP", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![marked],
        );
        let depths = (0..9)
            .map(|step| map.frame_depth(step).expect("depth"))
            .collect::<Vec<_>>();
        assert_eq!(depths, vec![0, 0, 1, 1, 1, 1, 1, 1, 0]);
        assert!(!map.is_frame_entry(4));
        assert_eq!(map.frames(4).len(), 2);
        assert_eq!(map.finish(4), Some(8));
        // A marked call from outer that lands on inner's entry point is a real call.
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(1, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(12, 1, "JUMP", &[]),
                step(20, 1, "JUMPDEST", &[]),
                step(21, 1, "JUMP", &[]),
                step(13, 1, "JUMPDEST", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract(None)],
        );
        assert_eq!(map.frame_depth(4), Some(2));
        assert_eq!(map.frame_depth(6), Some(1));
    }

    #[test]
    fn a_marked_return_onto_an_entry_point_is_not_a_call() {
        // inner returns by a jump the artifact marks, and lands on the `JUMPDEST` that
        // carries outer's whole declaration, as the one after a modifier's call does. It
        // is a return to outer, not a call of it: the depth goes back to outer's.
        let whole = SOURCE.len() as u64;
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                instruction(0, 0, whole),
                instruction(1, 0, whole),
                instruction(10, offset_of("function outer"), 90),
                instruction_with(12, offset_of("inner(b);"), 9, json!({"invoke": {}})),
                instruction(20, offset_of("function inner"), 55),
                instruction_with(21, offset_of("x += 1;"), 7, json!({"return": {}})),
                instruction(30, 0, whole),
            ],
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let contract =
            ContractDebugInfo::new(None, "C", info, BTreeMap::from([(0, SOURCE.to_owned())]));
        assert_eq!(contract.function_entry_at_pc(10), Some(0));
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(1, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(12, 1, "JUMP", &[]),
                step(20, 1, "JUMPDEST", &[]),
                step(21, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract],
        );
        let depths = (0..7)
            .map(|step| map.frame_depth(step).expect("depth"))
            .collect::<Vec<_>>();
        assert_eq!(depths, vec![0, 0, 1, 1, 2, 2, 1]);
        assert!(!map.is_frame_entry(6));
    }

    #[test]
    fn marked_jumps_into_generated_helpers_do_not_pop_the_function() {
        // Inside outer, a marked call jumps to helper code with the whole-contract span
        // (pc 40) and a marked return comes back: outer stays on the stack throughout,
        // and the helper counts as no frame the user steps by.
        let whole = SOURCE.len() as u64;
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "runtime".to_owned(),
            instructions: vec![
                instruction(0, 0, whole),
                instruction(1, 0, whole),
                instruction(10, offset_of("function outer"), 90),
                instruction_with(
                    11,
                    offset_of("uint256 b = a + 1;"),
                    18,
                    json!({"invoke": {}}),
                ),
                instruction_with(40, 0, whole, json!({"return": {}})),
                instruction(14, offset_of("b = 0;"), 6),
                instruction(30, 0, whole),
            ],
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let contract =
            ContractDebugInfo::new(None, "C", info, BTreeMap::from([(0, SOURCE.to_owned())]));
        let map = StepMap::new(
            &trace(vec![
                step(0, 1, "PUSH1", &[]),
                step(1, 1, "JUMP", &[]),
                step(10, 1, "JUMPDEST", &[]),
                step(11, 1, "JUMP", &[]),
                step(40, 1, "JUMPDEST", &[]),
                step(40, 1, "JUMP", &[]),
                step(14, 1, "JUMPDEST", &[]),
                step(30, 1, "STOP", &[]),
            ]),
            vec![contract],
        );
        let depths = (0..8)
            .map(|step| map.frame_depth(step).expect("depth"))
            .collect::<Vec<_>>();
        assert_eq!(depths, vec![0, 0, 1, 1, 1, 1, 1, 0]);
        assert!(map.location(4).expect("location").generated);
        assert_eq!(
            map.location(6).expect("location").function_name.as_deref(),
            Some("outer")
        );
        assert_eq!(map.next_source(3), Some(6));
        assert_eq!(map.finish(3), Some(7));
    }

    /// Random steps over a few depths, lines, and top-level calls.
    fn random_steps(seed: u64, count: usize) -> Vec<StepInfo> {
        let mut state = seed;
        let mut next = |bound: u64| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 33) % bound
        };
        (0..count)
            .map(|_| {
                let line = next(5);
                StepInfo {
                    location: None,
                    generated: false,
                    key: (line > 0).then_some(LineKey {
                        contract: 0,
                        source_id: 0,
                        line,
                    }),
                    contract: None,
                    address: None,
                    storage: None,
                    evm_depth: 0,
                    starts_root: next(40) == 0,
                    frame_depth: next(6) as u32,
                    frame_entry: false,
                    line_start: false,
                }
            })
            .collect()
    }

    #[test]
    fn line_passes_match_their_definitions() {
        for seed in 0..200 {
            let steps = random_steps(seed, 300);

            // Smoothing, as it was done with every step's next line held in full.
            let mut smoothed = steps.clone();
            // Lines 1 and 3 stand for function declarations.
            let folds_into = |key: LineKey| key.line % 2 == 1;
            StepMap::smooth_line_excursions(&mut smoothed, folds_into, |_| false);
            let mut expected = steps.clone();
            let mut after = vec![None; expected.len()];
            let mut lines = NearestLines::default();
            for (index, step) in expected.iter().enumerate().rev() {
                after[index] = lines.visit(step.frame_depth, step.key);
                if step.starts_root {
                    lines.clear();
                }
            }
            // The line of each depth's last run and of the run before it, in full.
            let mut runs = Vec::<(u32, Vec<LineKey>)>::new();
            for (step, after) in expected.iter_mut().zip(after) {
                if step.starts_root {
                    runs.clear();
                }
                while runs
                    .last()
                    .is_some_and(|(level, _)| *level > step.frame_depth)
                {
                    runs.pop();
                }
                let seen = match runs.last() {
                    Some((level, seen)) if *level == step.frame_depth => seen.clone(),
                    _ => Vec::new(),
                };
                let Some(key) = step.key else {
                    continue;
                };
                let mut next = seen.clone();
                if next.last() != Some(&key) {
                    next.push(key);
                }
                if runs
                    .last()
                    .is_some_and(|(level, _)| *level == step.frame_depth)
                {
                    runs.pop();
                }
                runs.push((step.frame_depth, next));
                let before = seen.last().copied();
                let back = seen.len() >= 2 && seen[seen.len() - 2] == key;
                if (back || before.is_some_and(folds_into))
                    && before == after
                    && before != Some(key)
                {
                    step.key = before;
                }
            }
            assert_eq!(smoothed, expected, "smoothing, seed {seed}");

            // Line starts: a step starts its line unless the last step at or below its
            // depth since that depth was first reached in the root had the same line.
            let mut map = StepMap::new(&trace(Vec::new()), Vec::new());
            map.steps = steps.clone();
            map.mark_line_starts();
            let mut last = Vec::<Option<LineKey>>::new();
            for (index, step) in steps.iter().enumerate() {
                if step.starts_root {
                    last.clear();
                }
                let depth = step.frame_depth as usize;
                if last.len() <= depth {
                    last.resize(depth + 1, None);
                }
                let Some(key) = step.key else {
                    assert!(!map.steps[index].line_start, "seed {seed} step {index}");
                    continue;
                };
                assert_eq!(
                    map.steps[index].line_start,
                    last[depth] != Some(key),
                    "line start, seed {seed} step {index}"
                );
                for entry in last.iter_mut().skip(depth) {
                    *entry = Some(key);
                }
            }
        }
    }

    #[test]
    fn contracts_sharing_a_source_read_it_once() {
        let built = contract(Some("0xabcd"));
        let mut cache = SourceCache::default();
        let mut through_cache = || {
            ContractDebugInfo::with_source_cache(
                Some("0xabcd"),
                "C",
                built.info.clone(),
                built.source_contents.clone(),
                &mut cache,
            )
        };
        let first = through_cache();
        let second = through_cache();
        assert_eq!(first, built);
        assert_eq!(second, built);
        assert_eq!(cache.sources[&0].len(), 1);

        // The same id with other text, as another compilation numbers its sources, is
        // read on its own.
        let other = ContractDebugInfo::with_source_cache(
            None,
            "D",
            built.info.clone(),
            BTreeMap::from([(0, "contract D { function g() public {} }".to_owned())]),
            &mut cache,
        );
        assert_eq!(other.functions[0].name, "g");
        assert_eq!(cache.sources[&0].len(), 2);
    }

    #[test]
    fn contract_info_indexes_lines_and_functions() {
        let contract = contract(Some("0xABCD"));
        assert_eq!(contract.address.as_deref(), Some("0xabcd"));
        assert_eq!(contract.line_of(0, 0), Some(1));
        assert_eq!(
            contract.line_of(0, SOURCE.find("inner(b)").unwrap() as u64),
            Some(4)
        );
        assert_eq!(contract.line_count(0), Some(11));
        assert_eq!(contract.line_text(0, 8).map(str::trim), Some("x += 1;"));
        assert_eq!(contract.line_text(0, 99), None);
        assert_eq!(
            contract.function_at_pc(21).map(|f| f.name.as_str()),
            Some("inner")
        );
        assert_eq!(contract.function_at_pc(0), None);
        assert_eq!(contract.function_at_pc(999), None);
        assert_eq!(contract.functions[0].declaration_line, 2);
        assert_eq!(contract.effective_line(0, 3), Some(3));
        assert_eq!(contract.effective_line(0, 6), Some(1));
        assert_eq!(contract.effective_line(0, 0), None);
        assert_eq!(contract.effective_line(0, 12), None);
        assert_eq!(contract.effective_line(7, 1), None);

        assert_eq!(normalize_address("0XAbC"), "0xabc");
        assert_eq!(
            address_from_word("0x000000000000000000000000AAAA000000000000000000000000000000000001"),
            Some("0xaaaa000000000000000000000000000000000001".to_owned())
        );
        assert_eq!(address_from_word("0x0"), None);
        assert_eq!(address_from_word("zz"), None);
    }

    /// An instruction with any mnemonic and any context, or none.
    #[test]
    fn prepared_instruction_facts_match_the_instructions() {
        let whole = SOURCE.len() as u64;
        let outer = offset_of("function outer");
        let statement = offset_of("x += 1;");
        let instructions = vec![
            Instruction::new(0, "PUSH1", Some(json!({"code": source_range(0, 0, whole)}))),
            // Jump markers: a call, a return, and a revert, which marks no jump.
            Instruction::new(
                21,
                "JUMP",
                Some(json!({"code": source_range(0, statement, 7), "invoke": {"identifier": "f"}})),
            ),
            Instruction::new(
                22,
                "JUMP",
                Some(json!({"code": source_range(0, statement, 7), "return": {}})),
            ),
            Instruction::new(
                23,
                "REVERT",
                Some(json!({"code": source_range(0, statement, 7), "revert": {}})),
            ),
            // No context, and a context without code.
            Instruction::new(30, "STOP", None),
            Instruction::new(31, "POP", Some(json!({}))),
            // Two alternatives with different spans have no single location; an
            // invocation inside one still marks a call. Two equal spans have one.
            Instruction::new(
                40,
                "JUMP",
                Some(json!({"pick": [
                    {"code": source_range(0, statement, 7), "invoke": {}},
                    {"code": source_range(0, outer, 90)}
                ]})),
            ),
            Instruction::new(
                42,
                "ADD",
                Some(json!({"pick": [
                    {"code": source_range(0, statement, 7)},
                    {"code": source_range(0, statement, 7)}
                ]})),
            ),
            // A span in a source whose text is not loaded has no line.
            Instruction::new(
                50,
                "ADD",
                Some(json!({"code": source_range(7, statement, 7)})),
            ),
            // Two instructions at one offset: the later one describes it.
            Instruction::new(60, "ADD", Some(json!({"code": source_range(0, 0, whole)}))),
            Instruction::new(
                60,
                "JUMPDEST",
                Some(json!({"code": source_range(0, statement, 7)})),
            ),
            // An offset past any real code is still indexed.
            Instruction::new(
                1 << 40,
                "JUMPDEST",
                Some(json!({"code": source_range(0, statement, 7), "return": {}})),
            ),
        ];
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "call".to_owned(),
            instructions,
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let contract =
            ContractDebugInfo::new(None, "C", info, BTreeMap::from([(0, SOURCE.to_owned())]));
        let line = |pc| contract.facts_at_pc(pc).and_then(|facts| facts.line);
        let function = |pc| {
            contract
                .function_at_pc(pc)
                .map(|function| function.name.as_str())
        };

        assert_eq!(contract.jump_marker_at_pc(21), JumpMarker::Call);
        assert_eq!(contract.jump_marker_at_pc(22), JumpMarker::Return);
        assert_eq!(contract.jump_marker_at_pc(23), JumpMarker::None);
        assert_eq!(contract.jump_marker_at_pc(40), JumpMarker::Call);
        assert_eq!(contract.location_at_pc(30), None);
        assert_eq!(contract.location_at_pc(31), None);
        assert_eq!(contract.location_at_pc(40), None);
        assert_eq!(contract.location_at_pc(42), contract.location_at_pc(21));
        assert_eq!(line(21), contract.line_of(0, statement));
        assert_eq!(function(21), Some("inner"));
        assert!(contract.location_at_pc(50).is_some());
        assert_eq!(line(50), None);
        assert_eq!(function(60), Some("inner"));
        assert!(contract.is_jumpdest(60));
        assert_eq!(contract.jump_marker_at_pc(1 << 40), JumpMarker::Return);
        assert!(contract.pc_index.sparse.contains_key(&(1 << 40)));
        // No instruction starts at these program counters.
        for pc in [1, 61, (1 << 40) + 1, u64::MAX] {
            assert_eq!(contract.instruction_at_pc(pc), None, "pc {pc}");
            assert_eq!(contract.location_at_pc(pc), None, "pc {pc}");
        }
    }

    #[test]
    fn function_entries_are_the_earliest_jumpdest_at_each_declaration() {
        // The same text in two sources, so each declaration offset names one function in
        // each source.
        let source = "\
contract D {
    function a() public { uint256 x = 1; }
    function b() public { uint256 y = 2; }
    function c() public { uint256 z = 3; }
    function d() public { uint256 w = 4; }
}
";
        let start = |needle: &str| source.find(needle).expect(needle) as u64;
        let (a, b, c) = (
            start("function a"),
            start("function b"),
            start("function c"),
        );
        let instructions = vec![
            // A declaration span on something other than a `JUMPDEST` enters nothing.
            Instruction::new(3, "JUMP", Some(json!({"code": source_range(0, a, 10)}))),
            // Two `JUMPDEST`s carry a's span; the lower pc is its entry, not the first listed.
            Instruction::new(
                30,
                "JUMPDEST",
                Some(json!({"code": source_range(0, a, 10)})),
            ),
            Instruction::new(
                10,
                "JUMPDEST",
                Some(json!({"code": source_range(0, a, 10)})),
            ),
            Instruction::new(
                40,
                "JUMPDEST",
                Some(json!({"code": source_range(0, b, 10)})),
            ),
            // c has a `JUMPDEST` in its body and a `JUMP` at its declaration, and d has
            // no instruction at all: neither has an entry point.
            Instruction::new(50, "JUMP", Some(json!({"code": source_range(0, c, 10)}))),
            Instruction::new(
                51,
                "JUMPDEST",
                Some(json!({"code": source_range(0, c + 22, 10)})),
            ),
            // The same offset in the other source enters the other source's function.
            Instruction::new(5, "JUMPDEST", Some(json!({"code": source_range(1, a, 10)}))),
            // At a repeated offset, a `JUMPDEST` the later instruction hides still counts.
            Instruction::new(
                20,
                "JUMPDEST",
                Some(json!({"code": source_range(1, b, 10)})),
            ),
            Instruction::new(20, "ADD", Some(json!({"code": source_range(1, b, 10)}))),
        ];
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "D".to_owned(),
            environment: "call".to_owned(),
            instructions,
            sources: BTreeMap::from([(0, "D.sol".to_owned()), (1, "E.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let contract = ContractDebugInfo::new(
            None,
            "D",
            info,
            BTreeMap::from([(0, source.to_owned()), (1, source.to_owned())]),
        );
        let names = contract
            .functions
            .iter()
            .map(|function| (function.source_id, function.name.as_str()))
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                (0, "a"),
                (0, "b"),
                (0, "c"),
                (0, "d"),
                (1, "a"),
                (1, "b"),
                (1, "c"),
                (1, "d")
            ]
        );
        let entries = [3, 5, 10, 20, 30, 40, 50, 51, 999]
            .into_iter()
            .map(|pc| (pc, contract.function_entry_at_pc(pc)))
            .collect::<Vec<_>>();
        assert_eq!(
            entries,
            [
                (3, None),
                (5, Some(4)),
                (10, Some(0)),
                (20, Some(5)),
                (30, None),
                (40, Some(1)),
                (50, None),
                (51, None),
                (999, None)
            ]
        );
        assert!(!contract.is_jumpdest(20));
    }

    const SECOND_ROOT: &str = "0xbbbb000000000000000000000000000000000002";

    /// Two top-level calls one after the other, as a test runner records `setUp` and the
    /// test: `outer_calls_inner` at `ROOT` (steps 0 to 10), then again at `SECOND_ROOT`
    /// (steps 11 to 21).
    fn two_roots() -> TransactionTrace {
        let mut trace = outer_calls_inner();
        let again = trace.steps.to_steps();
        trace.steps.extend(again);
        let mut first = call(0, 0, 11, "CALL", ROOT);
        first.input = "0x01".to_owned();
        let mut second = call(1, 11, 22, "CALL", SECOND_ROOT);
        second.input = "0x02".to_owned();
        trace.artifacts.calls = vec![first, second];
        trace
    }

    #[test]
    fn each_root_call_maps_through_its_own_contract() {
        let trace = two_roots();
        let map = StepMap::new(
            &trace,
            vec![contract(Some(ROOT)), contract(Some(SECOND_ROOT))],
        );
        let address_at = |step: usize| {
            map.contract_at_step(step)
                .and_then(|contract| contract.address.clone())
        };
        assert_eq!(address_at(3).as_deref(), Some(ROOT));
        assert_eq!(address_at(14).as_deref(), Some(SECOND_ROOT));

        // The second root starts with no functions of the first on its stack.
        let frames = map.frames(17);
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].function_name.as_deref(), Some("inner"));
        assert!(frames[2].external);
        assert_eq!(frames[2].entry_step, 11);
        assert_eq!(frames[2].address.as_deref(), Some(SECOND_ROOT));

        // `next` from the end of the first call goes on into the second.
        let next = map.next_source(10).expect("a line in the second call");
        assert!(next > 10);
        assert_eq!(address_at(next).as_deref(), Some(SECOND_ROOT));

        assert_eq!(map.calldata_at(&trace, 3), "0x01");
        assert_eq!(map.calldata_at(&trace, 14), "0x02");
    }

    #[test]
    fn finish_from_a_root_frame_stops_where_the_next_root_starts() {
        let map = StepMap::new(
            &two_roots(),
            vec![contract(Some(ROOT)), contract(Some(SECOND_ROOT))],
        );
        // In the first call's root frame, before and after its function.
        assert_eq!(map.finish(1), Some(11));
        assert_eq!(map.finish(10), Some(11));
        // The second call's root frame goes back to where that call starts.
        assert_eq!(map.reverse_finish(12), Some(11));
        // The last call still runs to the end, and the first back to the start.
        assert_eq!(map.finish(12), None);
        assert_eq!(map.reverse_finish(1), None);
    }

    #[test]
    fn reverse_next_stays_within_a_root() {
        // Both calls run `outer`. The first ends on its declaration line, as solc's return
        // jump does (steps 0 to 10); the second enters `outer` on that line at step 13.
        let mut trace = outer_calls_inner();
        trace.steps.truncate(10);
        trace.steps.push(step(10, 1, "JUMP", &[]));
        trace.steps.extend(outer_calls_inner().steps.to_steps());
        trace.artifacts.calls = vec![call(0, 0, 11, "CALL", ROOT), call(1, 11, 22, "CALL", ROOT)];
        let map = StepMap::new(&trace, vec![contract(Some(ROOT))]);
        assert_eq!(map.line_key(10), map.line_key(13));
        assert_eq!(map.previous_source(14), Some(13));
    }

    #[test]
    fn a_single_contract_describes_only_a_single_root() {
        let map = StepMap::new(&two_roots(), vec![contract(None)]);
        assert!(map.contract_at_step(3).is_none());
        assert!(map.contract_at_step(14).is_none());
        let map = StepMap::new(&outer_calls_inner(), vec![contract(None)]);
        assert!(map.contract_at_step(3).is_some());
    }

    #[test]
    fn a_single_contract_with_an_address_describes_only_that_address() {
        // The root at `ROOT` has no debug info and calls the one loaded contract.
        let word = format!("0x{:0>64}", CREATED.trim_start_matches("0x"));
        let call_created = ["0x0", "0x0", "0x0", "0x0", "0x0", word.as_str(), "0x0"];
        let mut trace = trace(vec![
            step(10, 1, "JUMPDEST", &[]),
            step(12, 1, "CALL", &call_created),
            step(20, 2, "JUMPDEST", &[]),
            step(21, 2, "ADD", &[]),
            step(14, 1, "POP", &[]),
            step(30, 1, "STOP", &[]),
        ]);
        trace.artifacts.calls = vec![call(0, 2, 4, "CALL", CREATED)];
        let map = StepMap::new(&trace, vec![contract(Some(CREATED))]);
        // The root's steps are not read through the callee's source map.
        for index in [0, 1, 4, 5] {
            assert!(map.contract_at_step(index).is_none(), "step {index}");
            assert!(map.line_key(index).is_none(), "step {index}");
        }
        let callee = map.contract_at_step(3).expect("the loaded contract");
        assert_eq!(callee.address.as_deref(), Some(CREATED));
        let frames = map.frames(5);
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].function_name, None);
        assert_eq!(frames[0].address.as_deref(), Some(ROOT));

        // Loaded for the root's own address, or for none, it describes the root.
        for address in [Some(ROOT), None] {
            let map = StepMap::new(&trace, vec![contract(address)]);
            assert!(map.contract_at_step(0).is_some(), "{address:?}");
        }
    }

    #[test]
    fn a_single_contract_describes_a_root_whose_address_is_unknown() {
        // A creation that failed has no address to compare the contract's with.
        let mut trace = outer_calls_inner();
        trace.to_addr = None;
        let map = StepMap::new(&trace, vec![contract(Some(CREATED))]);
        assert!(map.contract_at_step(3).is_some());
    }

    #[test]
    fn smoothing_stays_within_a_root() {
        // The first call ends on `b = 0;` in `outer`; the second enters `outer` at its
        // declaration, a lone step before `b = 0;` again.
        let mut trace = outer_calls_inner();
        trace.steps.truncate(10);
        trace.steps.push(step(10, 1, "JUMPDEST", &[]));
        trace.steps.push(step(14, 1, "POP", &[]));
        trace.steps.push(step(30, 1, "STOP", &[]));
        trace.artifacts.calls = vec![call(0, 0, 10, "CALL", ROOT), call(1, 10, 13, "CALL", ROOT)];
        let map = StepMap::new(&trace, vec![contract(Some(ROOT))]);
        assert_eq!(map.frames(10)[0].function_name.as_deref(), Some("outer"));
        assert_ne!(map.line_key(10), map.line_key(9));
        assert_eq!(map.line_key(9), map.line_key(11));
    }

    /// A step at `depth` on `line` of contract 0, or on no line.
    fn step_info(depth: u32, line: Option<u64>, starts_root: bool) -> StepInfo {
        StepInfo {
            location: None,
            generated: false,
            key: line.and_then(key),
            contract: None,
            address: None,
            storage: None,
            evm_depth: 0,
            starts_root,
            frame_depth: depth,
            frame_entry: false,
            line_start: false,
        }
    }

    #[test]
    fn a_lone_step_back_to_the_line_just_left_folds() {
        let mut steps = vec![
            // Line 4, then line 5 with one instruction of line 4 in its middle: stack
            // cleanup of the statement just left.
            step_info(1, Some(4), false),
            step_info(1, Some(5), false),
            step_info(1, Some(4), false),
            step_info(1, Some(5), false),
            // A lone line 6 between runs of line 5 keeps its line: it was not just left.
            step_info(1, Some(6), false),
            step_info(1, Some(5), false),
        ];
        StepMap::smooth_line_excursions(&mut steps, |_| false, |_| false);
        let lines = steps
            .iter()
            .map(|step| step.key.map(|key| key.line))
            .collect::<Vec<_>>();
        assert_eq!(lines, [4, 5, 5, 5, 6, 5].map(Some));
    }

    #[test]
    fn operand_copies_from_the_two_preceding_lines_fold_together() {
        let original = [8, 9, 10, 9, 8, 10].map(|line| step_info(1, Some(line), false));
        for (copies, starts_root, expected) in [
            (&[3, 4][..], false, [8, 9, 10, 10, 10, 10]),
            (&[3][..], false, [8, 9, 10, 9, 8, 10]),
            (&[3, 4][..], true, [8, 9, 10, 9, 8, 10]),
        ] {
            let mut steps = original;
            steps[5].starts_root = starts_root;
            StepMap::smooth_line_excursions(&mut steps, |_| false, |index| copies.contains(&index));
            assert_eq!(
                steps.map(|step| step.key.map(|key| key.line)),
                expected.map(Some)
            );
        }
    }

    #[test]
    fn smoothing_looks_past_deeper_frames_only() {
        let mut steps = vec![
            step_info(1, Some(1), false),
            // A lone line 2 between two runs of line 1, with deeper frames and a step
            // without a line before the second run.
            step_info(1, Some(2), false),
            step_info(2, Some(3), false),
            step_info(3, Some(4), false),
            step_info(4, Some(5), false),
            step_info(3, Some(6), false),
            step_info(1, None, false),
            step_info(1, Some(1), false),
            // A shallower step comes between line 8 and the line 1 before it.
            step_info(0, Some(7), false),
            step_info(1, Some(8), false),
            step_info(1, Some(1), false),
            // A shallower step comes between line 9 and the line 1 after it.
            step_info(1, Some(9), false),
            step_info(0, Some(7), false),
            step_info(1, Some(1), false),
            // A root starts between line 2 and the line 1 after it.
            step_info(1, Some(2), false),
            step_info(1, Some(1), true),
        ];
        let mut expected = steps
            .iter()
            .map(|step| step.key.map(|key| key.line))
            .collect::<Vec<_>>();
        expected[1] = Some(1);
        StepMap::smooth_line_excursions(&mut steps, |key| key.line == 1, |_| false);
        let lines = steps
            .iter()
            .map(|step| step.key.map(|key| key.line))
            .collect::<Vec<_>>();
        assert_eq!(lines, expected);
    }

    #[test]
    fn declaration_sources_add_types_but_no_functions_or_paths() {
        let info = EthdebugInfo {
            compilation: serde_json::Value::Null,
            contract_name: "C".to_owned(),
            environment: "call".to_owned(),
            instructions: Vec::new(),
            sources: BTreeMap::from([(0, "C.sol".to_owned())]),
            variable_locations: BTreeMap::new(),
        };
        let code = "contract C { function run() external {} }";
        let mut cache = SourceCache::default();
        let contract = ContractDebugInfo::with_source_cache(
            None,
            "C",
            info,
            BTreeMap::from([(0, code.to_owned())]),
            &mut cache,
        )
        .with_declaration_sources(
            [(
                1,
                "struct Params { bool flag; } interface I { function run() external; }",
            )],
            &mut cache,
        );
        assert!(contract.types.struct_members(Some("C"), "Params").is_some());
        assert_eq!(contract.functions.len(), 1);
        assert_eq!(contract.source_path(1), None);
    }
}
