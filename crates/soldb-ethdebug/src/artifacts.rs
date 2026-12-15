//! Finding and loading one contract's debug artifacts from a directory.
//!
//! An output directory holds the global resource file (`ethdebug.json` from older
//! compilers, `ethdebug_resources.json` from modern ones), a compilation record
//! (`ethdebug_compilation.json`, or embedded in older resource files), one program
//! artifact per contract and environment (`<Contract>_ethdebug.json` for creation code,
//! `<Contract>_ethdebug-runtime.json` for runtime code), and, for compilers that predate
//! ETHDebug, a `combined.json` with legacy source maps. [`load_debug_program`] is the one
//! path through all of that: ETHDebug first, the legacy map as a fallback, and the
//! source text read from the compilation record or from disk. The CLI and the DAP server
//! both load through it, so a directory that works in one works in the other.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use soldb_core::{SoldbError, SoldbResult};

use crate::errors::{error_abis, ErrorAbi};
use crate::events::{abi_entries, event_abis, parse_abi_json, EventAbi};
use crate::metadata::{read_compilation_source, EthdebugInfo};
use crate::resources::Resources;
use crate::source_map::{
    load_combined_abi, load_source_map_program_with_sources, SourceMapEnvironment,
};
use crate::storage_layout::StorageLayout;

/// Which of solc's code generators produced a program.
///
/// The two keep variables in different places: the legacy generator reserves a stack slot
/// per declaration and frees it at the end of its block, which a debugger can follow
/// without variable information from the compiler; the via-IR pipeline lays the stack out
/// as its optimizer sees fit, and only compiler-emitted locations can describe it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum CodeGenerator {
    Legacy,
    ViaIr,
}

/// One contract's debug information as loaded from its artifacts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DebugProgram {
    pub info: EthdebugInfo,
    /// The ETHDebug resources record: types and pointers, plus the compilation on older
    /// compilers.
    pub resources: Value,
    /// Source text by source id, for every source that could be read.
    pub source_contents: BTreeMap<u64, String>,
    /// The file each source was read from; a source taken from the compilation record has none.
    pub source_files: BTreeMap<u64, PathBuf>,
    /// True when the program came from a legacy `srcmap` rather than ETHDebug.
    pub legacy: bool,
    /// The contract's storage layout, when it was compiled with `--storage-layout`.
    pub storage_layout: Option<StorageLayout>,
    /// Where its `transient` state variables live, from `--transient-storage-layout`.
    pub transient_storage_layout: Option<StorageLayout>,
    /// The errors its ABI declares, which revert data is decoded against.
    pub errors: Vec<ErrorAbi>,
    /// The events its ABI declares, which logs are decoded against.
    pub events: Vec<EventAbi>,
    /// Sources the artifact names that could not be read, so a frontend can say why its
    /// lines are missing instead of degrading to an opcode view without a word.
    pub missing_sources: Vec<String>,
}

/// The errors and the events the ABI that solc writes for `contract_name` in `root`
/// declares. A missing ABI is not an error, as reverts and logs then show undecoded; an
/// unreadable one is.
fn load_abi_declarations(
    root: &Path,
    contract_name: &str,
) -> SoldbResult<(Vec<ErrorAbi>, Vec<EventAbi>)> {
    match load_abi(root, contract_name)? {
        Some(abi) => Ok((error_abis(&abi)?, event_abis(&abi)?)),
        None => Ok((Vec::new(), Vec::new())),
    }
}

impl DebugProgram {
    /// The type and pointer tables of the resources, parsed. A compiler that does not
    /// fill them yet gives empty tables; tables that do not follow the schemas are an
    /// error, reported when a frontend first needs them rather than when the program is
    /// loaded, so that a program whose resources a debugger cannot read entirely still
    /// steps through its code.
    pub fn resources_tables(&self) -> SoldbResult<Resources> {
        Resources::parse(&self.resources)
    }

    /// The code generator the program came from. A legacy `srcmap` is taken to come from
    /// the legacy pipeline, which is the only one that emits nothing else; ETHDebug comes
    /// from solc's via-IR pipeline or from a compiler built on IR.
    #[must_use]
    pub const fn code_generator(&self) -> CodeGenerator {
        if self.legacy {
            CodeGenerator::Legacy
        } else {
            CodeGenerator::ViaIr
        }
    }

    /// Fills in the source text for every source the program names, from the compilation
    /// record first and from disk next to the artifacts otherwise.
    fn read_sources(&mut self, root: &Path, source_roots: &[PathBuf]) {
        for (source_id, source_path) in &self.info.sources {
            if self.source_contents.contains_key(source_id) {
                continue;
            }
            if let Some(source) = read_compilation_source(&self.info.compilation, *source_id) {
                self.source_contents.insert(*source_id, source);
                continue;
            }
            match read_debug_source_file(root, source_roots, source_path) {
                Some((file, source)) => {
                    self.source_contents.insert(*source_id, source);
                    self.source_files.insert(*source_id, file);
                }
                None => self.missing_sources.push(source_path.clone()),
            }
        }
    }
}

/// The global ETHDebug resource file in `root`, under either of its names.
#[must_use]
pub fn find_ethdebug_metadata(root: &Path) -> Option<PathBuf> {
    // Modern solc (>= ~0.8.32) renamed the global ETHDebug metadata file from
    // `ethdebug.json` to `ethdebug_resources.json`; accept either.
    [
        root.join("ethdebug.json"),
        root.join("ethdebug_resources.json"),
    ]
    .into_iter()
    .find(|path| path.exists())
}

/// The ETHDebug program artifact for one contract and environment.
///
/// Prefers `<Contract><suffix>`; otherwise accepts a unique artifact whose name ends in
/// `_<Contract><suffix>`, or the only artifact with that suffix in the directory, which
/// is how a directory compiled for one contract loads with no name given.
#[must_use]
pub fn find_program_ethdebug(
    root: &Path,
    contract_name: &str,
    environment: SourceMapEnvironment,
) -> Option<PathBuf> {
    let suffix = program_suffix(environment);
    let named = root.join(format!("{contract_name}{suffix}"));
    if !contract_name.is_empty() && named.exists() {
        return Some(named);
    }

    let mut candidates = fs::read_dir(root)
        .ok()?
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(suffix))
        })
        .collect::<Vec<_>>();
    candidates.sort();

    if !contract_name.is_empty() {
        let contract_suffix = format!("_{contract_name}{suffix}");
        let mut matching = candidates.iter().filter(|path| {
            path.file_name()
                .and_then(|name| name.to_str())
                .is_some_and(|name| name.ends_with(&contract_suffix))
        });
        let matched = matching.next().cloned();
        if matched.is_some() && matching.next().is_none() {
            return matched;
        }
    }

    (candidates.len() == 1).then(|| candidates.remove(0))
}

fn program_suffix(environment: SourceMapEnvironment) -> &'static str {
    match environment {
        SourceMapEnvironment::Creation => "_ethdebug.json",
        SourceMapEnvironment::Runtime => "_ethdebug-runtime.json",
    }
}

/// The contract name a program artifact's file name carries.
#[must_use]
pub fn contract_name_from_program_path(
    path: &Path,
    environment: SourceMapEnvironment,
) -> Option<String> {
    path.file_name()
        .and_then(|name| name.to_str())
        .and_then(|name| name.strip_suffix(program_suffix(environment)))
        .filter(|name| !name.is_empty())
        .map(str::to_owned)
}

/// Reads a source file named by the compiler, trying it relative to the artifact
/// directory, to that directory's parent, and as given.
#[must_use]
pub fn read_debug_source(root: &Path, source_path: &str) -> Option<String> {
    let (_, contents) = read_debug_source_file(root, &[], source_path)?;
    Some(contents)
}

/// The same, looking in `extra_roots` first, which are directories the user named because
/// the sources are not where the artifact's paths reach, and returning the file it read.
fn read_debug_source_file(
    root: &Path,
    extra_roots: &[PathBuf],
    source_path: &str,
) -> Option<(PathBuf, String)> {
    let candidates = extra_roots
        .iter()
        .flat_map(|extra| source_candidates(extra, source_path))
        .chain(source_candidates(root, source_path));
    for candidate in candidates {
        // A candidate that cannot be read is skipped; the next one may be the file.
        if let Ok(contents) = fs::read_to_string(&candidate) {
            return Some((candidate, contents));
        }
    }
    None
}

/// Where a source path recorded in an artifact might be on disk.
///
/// A compiler writes the path it was given, which is relative to the directory the
/// compilation ran in — usually a project root, with the artifacts a few directories
/// below it. So the artifact directory is tried first, then its ancestors, then the path
/// as given, which resolves against the directory soldb runs in.
pub fn source_candidates(root: &Path, source_path: &str) -> Vec<PathBuf> {
    let source = Path::new(source_path);
    if source.is_absolute() {
        return vec![source.to_path_buf()];
    }
    let mut candidates = Vec::new();
    let mut directory = Some(root);
    // The project root is rarely more than a few directories above `out/`.
    for _ in 0..4 {
        let Some(current) = directory else {
            break;
        };
        candidates.push(current.join(source));
        directory = current.parent();
    }
    candidates.push(source.to_path_buf());
    candidates
}

/// Parses a JSON file, naming the file in the error.
pub fn read_json_file(path: &Path) -> SoldbResult<Value> {
    let content = fs::read_to_string(path).map_err(|error| {
        SoldbError::Message(format!("failed to read `{}`: {error}", path.display()))
    })?;
    serde_json::from_str(&content).map_err(|error| {
        SoldbError::Message(format!("invalid JSON in `{}`: {error}", path.display()))
    })
}

/// The resources record of an ETHDebug metadata file: its `resources` entry when it has
/// one, the file itself when it holds only type and pointer tables, otherwise one
/// assembled from the compilation, types, and pointers it carries.
pub fn ethdebug_resources_from_metadata(path: &Path, metadata: &Value) -> SoldbResult<Value> {
    if let Some(resources) = metadata.get("resources") {
        return Ok(resources.clone());
    }
    // Newer compilers write the compilation to its own file.
    if metadata.get("compilation").is_none()
        && (metadata.get("types").is_some() || metadata.get("pointers").is_some())
    {
        return Ok(metadata.clone());
    }

    let Some(compilation) = metadata.get("compilation") else {
        return Err(SoldbError::Message(format!(
            "ETHDebug metadata {} does not contain resources or compilation",
            path.display()
        )));
    };

    Ok(json!({
        "compilation": compilation,
        "types": metadata.get("types").cloned().unwrap_or_else(|| json!({})),
        "pointers": metadata.get("pointers").cloned().unwrap_or_else(|| json!({})),
    }))
}

/// The resource tables and the compilation record of an artifact directory.
///
/// Older compilers embed the compilation in the resource file; newer ones write it to
/// `ethdebug_compilation.json` and only when asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthdebugMetadata {
    pub resources: Value,
    pub compilation: Option<Value>,
}

/// Loads the resource tables and the compilation record from the global artifact files.
///
/// An embedded compilation wins, so a separate file another compiler left behind is not
/// read. `Ok(None)` means the directory has no resource file.
pub fn load_ethdebug_metadata(root: &Path) -> SoldbResult<Option<EthdebugMetadata>> {
    let Some(path) = find_ethdebug_metadata(root) else {
        return Ok(None);
    };
    let metadata = read_json_file(&path)?;
    let resources = ethdebug_resources_from_metadata(&path, &metadata)?;
    let embedded = metadata
        .get("compilation")
        .or_else(|| resources.get("compilation"))
        .cloned();
    let compilation_path = root.join("ethdebug_compilation.json");
    let compilation = if embedded.is_none() && compilation_path.exists() {
        let record = read_json_file(&compilation_path)?;
        if !record.get("sources").is_some_and(Value::is_array) {
            return Err(SoldbError::Message(format!(
                "ETHDebug compilation `{}` must contain a `sources` array",
                compilation_path.display()
            )));
        }
        Some(record)
    } else {
        embedded
    };
    Ok(Some(EthdebugMetadata {
        resources,
        compilation,
    }))
}

/// Loads a contract's debug program from `root`: the ETHDebug artifacts when present,
/// otherwise the legacy source map in `combined.json`.
///
/// `Ok(None)` means the directory holds neither for this contract. A present but
/// unreadable artifact is an error, so a caller never silently loses source attribution.
/// An empty `contract_name` loads the only program in the directory and takes its name
/// from the file.
pub fn load_debug_program(
    root: &Path,
    contract_name: &str,
    environment: SourceMapEnvironment,
) -> SoldbResult<Option<DebugProgram>> {
    load_debug_program_with_sources(root, contract_name, environment, &[])
}

/// The same, also looking for sources in `source_roots`.
///
/// A compiler records the source paths it was given, which are relative to the directory
/// the compilation ran in. When the artifacts are somewhere else entirely, that directory
/// is the one thing the debugger cannot work out for itself, so a frontend passes it.
pub fn load_debug_program_with_sources(
    root: &Path,
    contract_name: &str,
    environment: SourceMapEnvironment,
    source_roots: &[PathBuf],
) -> SoldbResult<Option<DebugProgram>> {
    let environment_name = match environment {
        SourceMapEnvironment::Creation => "create",
        SourceMapEnvironment::Runtime => "call",
    };
    if let Some(program_path) = find_program_ethdebug(root, contract_name, environment) {
        let metadata = load_ethdebug_metadata(root)?.ok_or_else(|| {
            SoldbError::Message(format!(
                "No ETHDebug metadata file (ethdebug.json or ethdebug_resources.json) found in {}",
                root.display()
            ))
        })?;
        let program = read_json_file(&program_path)?;
        let compilation = metadata.compilation.ok_or_else(|| {
            SoldbError::WithHelp {
                message: "no ETHDebug compilation record".to_owned(),
                help: "compile with `--ethdebug-compilation` and keep `ethdebug_compilation.json` next to the program artifacts"
                    .to_owned(),
            }
        })?;
        let name = if contract_name.is_empty() {
            contract_name_from_program_path(&program_path, environment)
                .unwrap_or_else(|| "Contract".to_owned())
        } else {
            contract_name.to_owned()
        };
        let info = EthdebugInfo::from_artifacts(&name, environment_name, &compilation, &program)
            .map_err(|error| SoldbError::Message(format!("{}: {error}", program_path.display())))?;
        let storage_layout = load_storage_layout(root, &info.contract_name)?;
        let transient_storage_layout = load_transient_storage_layout(root, &info.contract_name)?;
        let (errors, events) = load_abi_declarations(root, &info.contract_name)?;
        let mut program = DebugProgram {
            info,
            resources: metadata.resources,
            source_contents: BTreeMap::new(),
            source_files: BTreeMap::new(),
            legacy: false,
            storage_layout,
            transient_storage_layout,
            errors,
            events,
            missing_sources: Vec::new(),
        };
        program.read_sources(root, source_roots);
        return Ok(Some(program));
    }

    let Some(program) =
        load_source_map_program_with_sources(root, source_roots, contract_name, environment)?
    else {
        return Ok(None);
    };
    let storage_layout = match program.storage_layout {
        Some(layout) => Some(layout),
        None => load_storage_layout(root, &program.info.contract_name)?,
    };
    let transient_storage_layout = match program.transient_storage_layout {
        Some(layout) => Some(layout),
        None => load_transient_storage_layout(root, &program.info.contract_name)?,
    };
    let (errors, events) = load_abi_declarations(root, &program.info.contract_name)?;
    let mut program = DebugProgram {
        info: program.info,
        resources: program.resources,
        source_contents: program.source_contents,
        source_files: program.source_files,
        legacy: true,
        storage_layout,
        transient_storage_layout,
        errors,
        events,
        missing_sources: Vec::new(),
    };
    program.read_sources(root, source_roots);
    Ok(Some(program))
}

/// The ABI file for `contract_name` in `root`: the `<Contract>.abi` that `solc --abi -o`
/// writes, or a `<Contract>.json` build artifact with an `abi` array.
#[must_use]
pub fn find_abi_file(root: &Path, contract_name: &str) -> Option<PathBuf> {
    ["abi", "json"]
        .into_iter()
        .map(|extension| root.join(format!("{contract_name}.{extension}")))
        .find(|path| path.exists())
}

/// The ABI of `contract_name` in `root` as a JSON array of its entries: from the file
/// [`find_abi_file`] finds, otherwise from a legacy `combined.json`. A missing ABI is not an
/// error, as calls, events, and errors then show undecoded; an unreadable one is.
pub fn load_abi(root: &Path, contract_name: &str) -> SoldbResult<Option<Value>> {
    let Some(path) = find_abi_file(root, contract_name) else {
        return load_combined_abi(root, contract_name);
    };
    fs::read_to_string(&path)
        .map_err(|error| SoldbError::Message(error.to_string()))
        .and_then(|content| abi_entries(&parse_abi_json(&content)?))
        .map(Some)
        .map_err(|error| SoldbError::Message(format!("{}: {error}", path.display())))
}

/// The `<Contract>_storage.json` that `solc --storage-layout -o <root>` writes, when it
/// is there. A missing file is not an error: the layout is optional debug information.
/// An unreadable one is, because the user compiled with it and would otherwise get a
/// silent "no storage layout" that looks identical to never having asked for it.
pub fn load_storage_layout(root: &Path, contract_name: &str) -> SoldbResult<Option<StorageLayout>> {
    load_layout_file(&root.join(format!("{contract_name}_storage.json")))
}

/// `<Contract>_transient_storage.json`, under the same rules as [`load_storage_layout`].
pub fn load_transient_storage_layout(
    root: &Path,
    contract_name: &str,
) -> SoldbResult<Option<StorageLayout>> {
    load_layout_file(&root.join(format!("{contract_name}_transient_storage.json")))
}

fn load_layout_file(path: &Path) -> SoldbResult<Option<StorageLayout>> {
    if !path.exists() {
        return Ok(None);
    }
    let value = read_json_file(path)?;
    StorageLayout::parse(&value)
        .map(Some)
        .map_err(|error| SoldbError::Message(format!("{}: {error}", path.display())))
}

/// One entry of a contract mapping file: a deployed address and the directory holding
/// the artifacts that describe its code.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContractMapping {
    pub address: String,
    pub name: String,
    pub debug_dir: PathBuf,
    /// The keccak-256 hash of the code the artifacts describe, when the file names it, so
    /// that two programs run at one address keep their own artifacts.
    pub code_hash: Option<String>,
}

/// Reads a contract mapping file, `{"contracts": [{"address", "name", "debug_dir"}]}`,
/// where an entry may also name its `code_hash`.
pub fn load_contract_mapping(path: &Path) -> SoldbResult<Vec<ContractMapping>> {
    let value = read_json_file(path)?;
    parse_contract_mapping(path, &value)
}

/// The entries of a parsed mapping file. A relative `debug_dir` is relative to the file.
pub fn parse_contract_mapping(path: &Path, value: &Value) -> SoldbResult<Vec<ContractMapping>> {
    let base_dir = path.parent().unwrap_or_else(|| Path::new("."));
    let contracts = value
        .get("contracts")
        .and_then(Value::as_array)
        .ok_or_else(|| {
            SoldbError::Message(format!(
                "contract mapping `{}` must contain a `contracts` array",
                path.display()
            ))
        })?;

    Ok(contracts
        .iter()
        .filter_map(|contract| {
            let address = contract.get("address")?.as_str()?.to_owned();
            let name = contract
                .get("name")
                .and_then(Value::as_str)
                .unwrap_or("Unknown")
                .to_owned();
            let debug_dir = contract
                .get("debug_dir")
                .and_then(Value::as_str)
                .map(PathBuf::from)?;
            let debug_dir = if debug_dir.is_absolute() {
                debug_dir
            } else {
                base_dir.join(debug_dir)
            };
            let code_hash = contract
                .get("code_hash")
                .and_then(Value::as_str)
                .map(str::to_owned);
            Some(ContractMapping {
                address,
                name,
                debug_dir,
                code_hash,
            })
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use serde_json::json;

    use super::{
        contract_name_from_program_path, ethdebug_resources_from_metadata, find_ethdebug_metadata,
        find_program_ethdebug, load_abi, load_debug_program, load_ethdebug_metadata,
        load_storage_layout, load_transient_storage_layout, read_debug_source, read_json_file,
    };
    use crate::errors::load_error_abis;
    use crate::events::event_abis;
    use crate::source_map::SourceMapEnvironment;

    fn temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("soldb-artifacts-{label}-{nanos}"));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn loads_ethdebug_programs_with_their_sources() {
        let dir = temp_dir("ethdebug");
        let source =
            "contract Counter {\n  function set(uint256 x) public {\n    value = x;\n  }\n}\n";
        fs::write(dir.join("Counter.sol"), source).expect("source");
        fs::write(
            dir.join("ethdebug_resources.json"),
            json!({"compilation": {"sources": [{"id": 0, "path": "Counter.sol"}]}}).to_string(),
        )
        .expect("metadata");
        fs::write(
            dir.join("Counter_ethdebug-runtime.json"),
            json!({"instructions": [{
                "offset": 7,
                "operation": {"mnemonic": "STOP"},
                "context": {"code": {"source": {"id": 0}, "range": {"offset": 59, "length": 9}}}
            }]})
            .to_string(),
        )
        .expect("program");

        let program = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect("load")
            .expect("present");
        assert!(!program.legacy);
        assert_eq!(program.info.contract_name, "Counter");
        assert_eq!(program.info.environment, "call");
        assert!(program.info.instruction_at_pc(7).is_some());
        assert_eq!(
            program.source_contents.get(&0).map(String::as_str),
            Some(source)
        );
        assert_eq!(program.source_files.get(&0), Some(&dir.join("Counter.sol")));
        assert!(program.resources.get("compilation").is_some());
        // No `Counter_storage.json` yet: the layout is optional debug information.
        assert!(program.storage_layout.is_none());

        // No name: the only program in the directory, named after its file.
        let inferred = load_debug_program(&dir, "", SourceMapEnvironment::Runtime)
            .expect("load")
            .expect("present");
        assert_eq!(inferred.info.contract_name, "Counter");
        // Creation code is a different artifact, absent here.
        assert!(
            load_debug_program(&dir, "Counter", SourceMapEnvironment::Creation)
                .expect("load")
                .is_none()
        );
        assert_eq!(
            contract_name_from_program_path(
                &dir.join("Counter_ethdebug-runtime.json"),
                SourceMapEnvironment::Runtime
            )
            .as_deref(),
            Some("Counter")
        );
        assert_eq!(
            find_ethdebug_metadata(&dir),
            Some(dir.join("ethdebug_resources.json"))
        );
        assert_eq!(
            find_program_ethdebug(&dir, "Other", SourceMapEnvironment::Runtime),
            Some(dir.join("Counter_ethdebug-runtime.json")),
            "a single artifact serves any name"
        );
        assert_eq!(
            read_debug_source(&dir, "Counter.sol").as_deref(),
            Some(source)
        );
        assert!(read_debug_source(&dir, "Missing.sol").is_none());

        // `solc --storage-layout -o <dir>` writes one file per contract; the loader picks
        // it up, and a malformed one is an error rather than a silent miss.
        fs::write(
            dir.join("Counter_storage.json"),
            json!({
                "storage": [{
                    "astId": 1,
                    "contract": "Counter.sol:Counter",
                    "label": "value",
                    "offset": 0,
                    "slot": "1",
                    "type": "t_uint256"
                }],
                "types": {"t_uint256": {
                    "encoding": "inplace",
                    "label": "uint256",
                    "numberOfBytes": "32"
                }}
            })
            .to_string(),
        )
        .expect("layout");
        let program = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect("load")
            .expect("present");
        let layout = program.storage_layout.as_ref().expect("storage layout");
        assert_eq!(layout.variable("value").expect("value").slot[31], 1);
        assert!(load_storage_layout(&dir, "Missing")
            .expect("absent")
            .is_none());
        // Not compiled with `--transient-storage-layout`: no transient layout.
        assert!(program.transient_storage_layout.is_none());

        // `--transient-storage-layout` writes a second file of the same shape, for the
        // `transient` variables, whose slots number from zero in their own space.
        fs::write(
            dir.join("Counter_transient_storage.json"),
            json!({
                "storage": [{
                    "astId": 2,
                    "contract": "Counter.sol:Counter",
                    "label": "locked",
                    "offset": 0,
                    "slot": "0",
                    "type": "t_bool"
                }],
                "types": {"t_bool": {
                    "encoding": "inplace",
                    "label": "bool",
                    "numberOfBytes": "1"
                }}
            })
            .to_string(),
        )
        .expect("transient layout");
        let program = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect("load")
            .expect("present");
        let transient = program
            .transient_storage_layout
            .as_ref()
            .expect("transient layout");
        assert_eq!(transient.variable("locked").expect("locked").slot, [0; 32]);
        assert!(transient.variable("value").is_none());
        assert!(load_transient_storage_layout(&dir, "Missing")
            .expect("absent")
            .is_none());
        fs::write(dir.join("Counter_storage.json"), "{}").expect("layout");
        let error = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect_err("a storage layout that cannot be read is reported");
        assert!(
            error.to_string().contains("Counter_storage.json"),
            "{error}"
        );
    }

    #[test]
    fn a_program_without_metadata_is_an_error_not_a_silent_miss() {
        let dir = temp_dir("no-metadata");
        fs::write(dir.join("Counter_ethdebug-runtime.json"), "{}").expect("program");
        let error = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect_err("metadata is required");
        assert!(
            error.to_string().contains("No ETHDebug metadata file"),
            "{error}"
        );

        fs::write(dir.join("ethdebug.json"), "{not json").expect("metadata");
        let error = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect_err("malformed metadata");
        assert!(error.to_string().contains("invalid JSON"), "{error}");
        assert!(read_json_file(&dir.join("absent.json")).is_err());
    }

    #[test]
    fn falls_back_to_legacy_source_maps() {
        let dir = temp_dir("legacy");
        let source =
            "contract Counter {\n  function set(uint256 x) public {\n    value = x;\n  }\n}\n";
        fs::write(dir.join("Counter.sol"), source).expect("source");
        let offset = source.find("value = x").expect("statement");
        fs::write(
            dir.join("combined.json"),
            json!({
                "sourceList": ["Counter.sol"],
                "contracts": {"Counter.sol:Counter": {
                    "bin-runtime": "60010000",
                    "srcmap-runtime": format!("{offset}:9:0:-:0;{offset}:9:0;{offset}:9:0")
                }}
            })
            .to_string(),
        )
        .expect("combined");

        let program = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect("load")
            .expect("present");
        assert!(program.legacy);
        assert_eq!(
            program.source_contents.get(&0).map(String::as_str),
            Some(source)
        );
        assert_eq!(program.source_files.get(&0), Some(&dir.join("Counter.sol")));
        assert!(program.info.instruction_at_pc(2).is_some());

        let empty = temp_dir("empty");
        assert!(
            load_debug_program(&empty, "Counter", SourceMapEnvironment::Runtime)
                .expect("load")
                .is_none()
        );
    }

    #[test]
    fn loads_separate_compilation_without_changing_resources() {
        let dir = temp_dir("separate-compilation");
        let resources =
            json!({"types": {"t_uint256": {"kind": "uint", "bits": 256}}, "pointers": {}});
        let source = "contract Counter { uint256 value; }";
        let compilation = json!({
            "id": "compilation-1",
            "compiler": {"name": "solc", "version": "0.8.39"},
            "sources": [{"id": 0, "path": "Counter.sol", "contents": source}]
        });
        fs::write(dir.join("ethdebug_resources.json"), resources.to_string()).expect("resources");
        fs::write(
            dir.join("ethdebug_compilation.json"),
            compilation.to_string(),
        )
        .expect("compilation");
        fs::write(
            dir.join("Counter_ethdebug-runtime.json"),
            json!({"instructions": []}).to_string(),
        )
        .expect("program");

        let program = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect("load")
            .expect("present");
        assert_eq!(program.resources, resources);
        assert_eq!(program.info.compilation, compilation);
        assert_eq!(program.info.sources[&0], "Counter.sol");
        assert_eq!(program.source_contents[&0], source);
        assert!(
            program.source_files.is_empty(),
            "no source file exists on disk"
        );
        assert!(program.missing_sources.is_empty());
        assert!(program
            .resources_tables()
            .expect("tables")
            .types
            .contains_key("t_uint256"));

        fs::remove_file(dir.join("ethdebug_compilation.json")).expect("remove compilation");
        assert!(load_ethdebug_metadata(&dir)
            .expect("resource tables alone")
            .expect("present")
            .compilation
            .is_none());
        let error = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
            .expect_err("missing compilation");
        assert!(
            error.to_string().contains("--ethdebug-compilation"),
            "{error}"
        );
        assert_eq!(error.summary(), "no ETHDebug compilation record");
        assert!(error
            .help()
            .is_some_and(|help| help.contains("--ethdebug-compilation")));

        for invalid in ["not JSON", "{}", "[]", "{\"sources\":null}"] {
            fs::write(dir.join("ethdebug_compilation.json"), invalid).expect("invalid compilation");
            let error = load_debug_program(&dir, "Counter", SourceMapEnvironment::Runtime)
                .expect_err("invalid compilation");
            assert!(
                error.to_string().contains("ethdebug_compilation.json"),
                "{error}"
            );
        }
        fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn embedded_compilation_takes_precedence_over_a_separate_file() {
        let dir = temp_dir("embedded-compilation");
        let compilation = json!({"sources": [{"id": 0, "path": "Original.sol"}]});
        for metadata in [
            json!({"compilation": compilation}),
            json!({"resources": {"types": {}, "pointers": {}}, "compilation": compilation}),
        ] {
            fs::write(dir.join("ethdebug_resources.json"), metadata.to_string()).expect("metadata");
            fs::write(dir.join("ethdebug_compilation.json"), "unrelated file")
                .expect("separate file");
            assert_eq!(
                load_ethdebug_metadata(&dir)
                    .expect("load")
                    .expect("present")
                    .compilation,
                Some(compilation.clone())
            );
        }
        fs::remove_dir_all(&dir).expect("clean up");
    }

    #[test]
    fn resources_come_from_the_record_or_are_assembled() {
        let path = PathBuf::from("ethdebug.json");
        let explicit = json!({"resources": {"compilation": {}}});
        assert_eq!(
            ethdebug_resources_from_metadata(&path, &explicit).expect("resources"),
            json!({"compilation": {}})
        );
        let assembled = json!({"compilation": {"sources": []}, "types": {"a": 1}});
        assert_eq!(
            ethdebug_resources_from_metadata(&path, &assembled).expect("resources"),
            json!({"compilation": {"sources": []}, "types": {"a": 1}, "pointers": {}})
        );
        let error = ethdebug_resources_from_metadata(&path, &json!({})).expect_err("neither");
        assert!(
            error.to_string().contains("does not contain resources"),
            "{error}"
        );
    }

    #[test]
    fn error_abis_are_read_from_the_abi_file_or_a_legacy_combined_json() {
        let names = |dir: &PathBuf, contract: &str| {
            load_error_abis(dir, contract)
                .expect("errors")
                .into_iter()
                .map(|error| error.signature())
                .collect::<Vec<_>>()
        };
        let abi = json!([
            {"type": "function", "name": "pay", "inputs": []},
            {"type": "error", "name": "Unauthorized", "inputs": [{"name": "caller", "type": "address"}]}
        ]);

        let dir = temp_dir("errors-abi");
        assert!(names(&dir, "Vault").is_empty());
        fs::write(dir.join("Vault.abi"), abi.to_string()).expect("write abi");
        assert_eq!(names(&dir, "Vault"), ["Unauthorized(address)"]);
        fs::write(dir.join("Vault.abi"), "{").expect("write abi");
        let error = load_error_abis(&dir, "Vault").expect_err("malformed abi");
        assert!(error.to_string().contains("Vault.abi"), "{error}");

        // Older solc releases write each `abi` in `combined.json` as a JSON string.
        let dir = temp_dir("errors-combined");
        fs::write(
            dir.join("combined.json"),
            json!({"contracts": {"Vault.sol:Vault": {"abi": abi.to_string()}}}).to_string(),
        )
        .expect("write combined json");
        assert_eq!(names(&dir, "Vault"), ["Unauthorized(address)"]);
        assert!(names(&dir, "Token").is_empty());
    }

    #[test]
    fn the_abi_is_one_array_whichever_artifact_holds_it() {
        let abi = json!([{"type": "event", "name": "Paid", "inputs": []}]);
        let events = |dir: &PathBuf| {
            let abi = load_abi(dir, "Vault").expect("abi").expect("an abi");
            assert!(abi.is_array());
            event_abis(&abi)
                .expect("events")
                .into_iter()
                .map(|event| event.name)
                .collect::<Vec<_>>()
        };

        let dir = temp_dir("abi-none");
        assert_eq!(load_abi(&dir, "Vault").expect("abi"), None);

        // A build artifact keeps the entries under `abi`.
        let dir = temp_dir("abi-artifact");
        fs::write(dir.join("Vault.json"), json!({"abi": abi}).to_string()).expect("write");
        assert_eq!(events(&dir), ["Paid"]);

        let dir = temp_dir("abi-combined");
        fs::write(
            dir.join("combined.json"),
            json!({"contracts": {"Vault.sol:Vault": {"abi": abi}}}).to_string(),
        )
        .expect("write combined json");
        assert_eq!(events(&dir), ["Paid"]);
        assert_eq!(load_abi(&dir, "Token").expect("abi"), None);

        fs::write(
            dir.join("combined.json"),
            json!({"contracts": {"Vault.sol:Vault": {"abi": 7}}}).to_string(),
        )
        .expect("write combined json");
        let error = load_abi(&dir, "Vault").expect_err("an abi that is no array");
        assert!(error.to_string().contains("invalid `abi`"), "{error}");
    }
}
