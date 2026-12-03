//! Convert Vyper's PC-to-AST maps into the debugger's shared artifact layout.

use std::collections::BTreeMap;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use soldb_core::{decode_hex, encode_hex, SoldbError, SoldbResult};
use soldb_ethdebug::{Instruction, SourceLocation, SourceMapContext, SourceMapJump};

use super::{CompileRequest, LanguagePlugin};
use crate::{CompilationResult, CompilerOutputFiles, ContractArtifactFiles};

const FORMATS: &str =
    "abi,bytecode,bytecode_runtime,source_map,source_map_runtime,annotated_ast,integrity";
const RESOURCES: &str = "ethdebug_resources.json";

pub(super) struct Vyper;

impl LanguagePlugin for Vyper {
    fn name(&self) -> &'static str {
        "vyper"
    }

    fn extensions(&self) -> &'static [&'static str] {
        &["vy"]
    }

    fn compile(&self, request: CompileRequest<'_>) -> SoldbResult<CompilationResult> {
        let compiler = request.compiler.unwrap_or("vyper");
        let source = fs::canonicalize(request.source)
            .map_err(|err| file_error("resolve", request.source, err))?;
        let name = source
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| invalid_output("contract path has no UTF-8 file stem"))?;
        let version = run(compiler, Command::new(compiler).arg("--version"))?;
        let version = utf8(&version.stdout)?.trim();
        let output = run(
            compiler,
            Command::new(compiler)
                .args(["-f", FORMATS, "--"])
                .arg(&source),
        )?;
        let compiled = CompiledVyper::parse(utf8(&output.stdout)?)?;
        compiled.write(
            name,
            version,
            request.output_dir,
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    }
}

fn run(compiler: &str, command: &mut Command) -> SoldbResult<Output> {
    let output = command.output().map_err(|err| {
        if err.kind() == ErrorKind::NotFound {
            SoldbError::WithHelp {
                message: format!("could not find Vyper compiler `{compiler}`"),
                help: "install Vyper 0.4.3 or pass its executable with `--compiler`".to_owned(),
            }
        } else {
            SoldbError::Message(format!(
                "failed to start Vyper compiler `{compiler}`: {err}"
            ))
        }
    })?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            &stdout
        } else {
            &stderr
        };
        return Err(SoldbError::Message(format!(
            "Vyper compilation failed ({})\n{}",
            output.status,
            detail.trim()
        )));
    }
    Ok(output)
}

#[derive(Deserialize)]
struct AnnotatedAst {
    ast: Module,
    imports: Vec<Module>,
}

#[derive(Deserialize)]
struct Module {
    path: PathBuf,
    resolved_path: PathBuf,
    source_id: u64,
    node_id: u64,
    source_sha256sum: String,
    body: Vec<Value>,
}

#[derive(Deserialize)]
struct PcMap {
    pc_ast_map: BTreeMap<usize, (u64, u64)>,
    #[serde(default)]
    pc_jump_map: BTreeMap<usize, String>,
}

struct CompiledVyper<'a> {
    abi: Vec<Value>,
    creation: &'a str,
    runtime: &'a str,
    creation_map: PcMap,
    runtime_map: PcMap,
    ast: AnnotatedAst,
    integrity: &'a str,
}

impl<'a> CompiledVyper<'a> {
    fn parse(stdout: &'a str) -> SoldbResult<Self> {
        let lines = stdout.lines().collect::<Vec<_>>();
        let [abi, creation, runtime, creation_map, runtime_map, ast, integrity] = lines.as_slice()
        else {
            return Err(invalid_output(
                "expected ABI, bytecode, source maps, AST and integrity hash",
            ));
        };
        if integrity.len() != 64 || !integrity.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(invalid_output("invalid integrity hash"));
        }
        Ok(Self {
            abi: parse_json(abi, "ABI")?,
            creation,
            runtime,
            creation_map: parse_json(creation_map, "creation source map")?,
            runtime_map: parse_json(runtime_map, "runtime source map")?,
            ast: parse_json(ast, "annotated AST")?,
            integrity,
        })
    }

    fn write(
        self,
        name: &str,
        version: &str,
        out: &Path,
        stderr: String,
    ) -> SoldbResult<CompilationResult> {
        let entry_id = self.ast.ast.source_id;
        let mut sources = BTreeMap::new();
        let mut locations = BTreeMap::new();
        let mut functions = Vec::new();
        for module in std::iter::once(self.ast.ast).chain(self.ast.imports) {
            let debug = module.read()?;
            if sources.insert(module.source_id, debug.source).is_some() {
                return Err(invalid_output("duplicate source ID in annotated AST"));
            }
            locations.extend(debug.locations);
            functions.extend(debug.functions);
        }
        let creation = program(
            name,
            entry_id,
            self.integrity,
            "create",
            self.creation,
            self.creation_map,
            &locations,
        )?;
        let runtime = program(
            name,
            entry_id,
            self.integrity,
            "call",
            self.runtime,
            self.runtime_map,
            &locations,
        )?;
        let resources = json!({
            "compilation": {
                "id": self.integrity,
                "compiler": {"name": "vyper", "version": version},
                "sources": sources.into_values().collect::<Vec<_>>(),
                "soldb": {"vyper": {"functions": functions, "abi": &self.abi}},
            },
            "types": {},
            "pointers": {},
        });

        let abi = out.join(format!("{name}.abi"));
        let bytecode = out.join(format!("{name}.bin"));
        let runtime_bytecode = out.join(format!("{name}.bin-runtime"));
        let ethdebug = out.join(format!("{name}_ethdebug.json"));
        let ethdebug_runtime = out.join(format!("{name}_ethdebug-runtime.json"));
        let resources_path = out.join(RESOURCES);
        let artifacts = [
            &abi,
            &bytecode,
            &runtime_bytecode,
            &ethdebug,
            &ethdebug_runtime,
            &resources_path,
        ];
        prepare_output_dir(out, &artifacts)?;
        write_json(&abi, &self.abi)?;
        write_file(&bytecode, self.creation.as_bytes())?;
        write_file(&runtime_bytecode, self.runtime.as_bytes())?;
        write_json(&ethdebug, &creation)?;
        write_json(&ethdebug_runtime, &runtime)?;
        write_json(&resources_path, &resources)?;

        Ok(CompilationResult {
            success: true,
            output_dir: out.to_owned(),
            files: CompilerOutputFiles {
                ethdebug: Some(resources_path),
                contracts: BTreeMap::from([(
                    name.to_owned(),
                    ContractArtifactFiles {
                        bytecode: Some(bytecode),
                        abi: Some(abi),
                        ethdebug: Some(ethdebug),
                        ethdebug_runtime: Some(ethdebug_runtime),
                    },
                )]),
                ..CompilerOutputFiles::default()
            },
            stdout: String::new(),
            stderr,
        })
    }
}

type NodeId = (u64, u64);
type Locations = BTreeMap<NodeId, Option<SourceLocation>>;

struct ModuleDebug {
    source: Value,
    locations: Locations,
    functions: Vec<Value>,
}

impl Module {
    fn read(&self) -> SoldbResult<ModuleDebug> {
        // Vyper reads UTF-8 as text with universal newlines. Check the compiler's
        // digest so an edited source cannot be paired silently with stale offsets.
        let contents = fs::read_to_string(&self.resolved_path)
            .map_err(|err| file_error("read", &self.resolved_path, err))?
            .replace("\r\n", "\n")
            .replace('\r', "\n");
        if encode_hex(&Sha256::digest(contents.as_bytes())) != self.source_sha256sum {
            return Err(SoldbError::Message(format!(
                "source `{}` changed during Vyper compilation",
                self.resolved_path.display()
            )));
        }
        let starts = line_starts(&contents);
        let mut nodes = self.body.iter().collect::<Vec<_>>();
        // The module AST node identifies the synthetic source map entry at PC 0,
        // which is not a source statement and should not create a stop.
        let mut locations = BTreeMap::from([((self.source_id, self.node_id), None)]);
        while let Some(node) = nodes.pop() {
            match node {
                Value::Object(fields) => {
                    if let (Some(_), Some(id)) = (
                        fields.get("ast_type").and_then(Value::as_str),
                        fields.get("node_id").and_then(Value::as_u64),
                    ) {
                        let location = node_location(node, self.source_id, &contents, &starts)?;
                        locations.insert((self.source_id, id), location);
                    }
                    nodes.extend(fields.values());
                }
                Value::Array(items) => nodes.extend(items),
                _ => {}
            }
        }
        let mut functions = Vec::new();
        for node in &self.body {
            if node["ast_type"].as_str() == Some("FunctionDef") {
                if let Some(function) = self.function(node, &contents, &starts)? {
                    functions.push(function);
                }
            }
        }
        Ok(ModuleDebug {
            source: json!({
                "id": self.source_id,
                "path": self.path,
                "contents": contents,
                "language": "Vyper",
            }),
            locations,
            functions,
        })
    }

    fn function(
        &self,
        node: &Value,
        contents: &str,
        starts: &[usize],
    ) -> SoldbResult<Option<Value>> {
        let Some(span) = node_location(node, self.source_id, contents, starts)? else {
            return Ok(None);
        };
        let Some(first) = node["body"].as_array().and_then(|body| body.first()) else {
            return Ok(None);
        };
        let Some(body) = node_location(first, self.source_id, contents, starts)? else {
            return Ok(None);
        };
        let mut params = Vec::new();
        if let Some(arguments) = node.pointer("/args/args").and_then(Value::as_array) {
            for argument in arguments {
                if let (Some(name), Some(ty)) = (
                    argument["arg"].as_str(),
                    node_location(&argument["annotation"], self.source_id, contents, starts)?,
                ) {
                    let start = ty.offset as usize;
                    let end = start + ty.length as usize;
                    params.push(json!({"name": name, "ty": &contents[start..end]}));
                }
            }
        }
        Ok(Some(json!({
            "source_id": self.source_id,
            "name": node["name"],
            "declaration_line": node["lineno"],
            "declaration_start": span.offset,
            "body_start": body.offset,
            "body_end": span.offset + span.length,
            "params": params,
        })))
    }
}

fn line_starts(contents: &str) -> Vec<usize> {
    std::iter::once(0)
        .chain(contents.match_indices('\n').map(|(index, _)| index + 1))
        .collect()
}

fn node_location(
    node: &Value,
    source_id: u64,
    contents: &str,
    starts: &[usize],
) -> SoldbResult<Option<SourceLocation>> {
    let field = |name| node.get(name).and_then(Value::as_u64);
    let (Some(line), Some(col), Some(end_line), Some(end_col)) = (
        field("lineno"),
        field("col_offset"),
        field("end_lineno"),
        field("end_col_offset"),
    ) else {
        return Ok(None);
    };
    // AST columns are UTF-8 byte offsets within each line. Vyper 0.4.3's
    // global `src` offset counts preceding lines in characters instead.
    let offset = |line: u64, column: u64| {
        let index = usize::try_from(line.checked_sub(1)?).ok()?;
        let start = *starts.get(index)?;
        let limit = starts.get(index + 1).copied().unwrap_or(contents.len());
        let offset = start.checked_add(usize::try_from(column).ok()?)?;
        (offset <= limit && contents.is_char_boundary(offset)).then_some(offset)
    };
    let (Some(start), Some(end)) = (offset(line, col), offset(end_line, end_col)) else {
        return Err(invalid_output("AST source range is outside its source"));
    };
    let length = end
        .checked_sub(start)
        .ok_or_else(|| invalid_output("reversed AST source range"))?;
    Ok(Some(SourceLocation {
        source_id,
        offset: start as u64,
        length: length as u64,
    }))
}

fn program(
    name: &str,
    entry: u64,
    integrity: &str,
    environment: &str,
    bytecode: &str,
    map: PcMap,
    locations: &Locations,
) -> SoldbResult<Value> {
    let bytes = decode_hex(bytecode.strip_prefix("0x").unwrap_or(bytecode))
        .map_err(|err| invalid_output(format!("invalid {environment} bytecode: {err}")))?;
    if bytes.is_empty() {
        return Err(invalid_output(format!("empty {environment} bytecode")));
    }
    let mut contexts = BTreeMap::new();
    for (pc, id) in map.pc_ast_map {
        if let Some(location) = locations
            .get(&id)
            .ok_or_else(|| invalid_output(format!("unknown AST node {id:?} at PC {pc}")))?
        {
            contexts.insert(pc, (Some(location.clone()), SourceMapJump::Regular));
        }
    }
    for (pc, marker) in map.pc_jump_map {
        let jump = match marker.as_str() {
            "i" => SourceMapJump::Into,
            "o" => SourceMapJump::Out,
            _ => continue,
        };
        contexts
            .entry(pc)
            .or_insert((None, SourceMapJump::Regular))
            .1 = jump;
    }
    let mut instructions = Vec::with_capacity(contexts.len());
    for (pc, (code, jump)) in contexts {
        let context = SourceMapContext {
            code,
            jump,
            modifier_depth: 0,
        };
        let instruction = Instruction::from_bytecode(&bytes, pc, context)
            .ok_or_else(|| invalid_output(format!("PC {pc} is outside {environment} bytecode")))?;
        instructions.push(instruction);
    }
    Ok(json!({
        "compilation": {"id": integrity},
        "contract": {"name": name, "definition": {"source": {"id": entry}}},
        "environment": environment,
        "instructions": instructions,
    }))
}

fn prepare_output_dir(out: &Path, artifacts: &[&PathBuf]) -> SoldbResult<()> {
    fs::create_dir_all(out).map_err(|err| file_error("create", out, err))?;
    let resources_path = out.join(RESOURCES);
    let entries = fs::read_dir(out).map_err(|err| file_error("list", out, err))?;
    for entry in entries {
        let entry = entry.map_err(|err| file_error("list", out, err))?;
        let path = entry.path();
        let kind = entry
            .file_type()
            .map_err(|err| file_error("inspect", &path, err))?;
        if !resources_path.is_file() || !kind.is_file() || !artifacts.contains(&&path) {
            return Err(SoldbError::WithHelp {
                message: format!(
                    "Vyper output directory `{}` contains other files",
                    out.display()
                ),
                help: "use a separate output directory for each Vyper contract with `--output-dir`"
                    .to_owned(),
            });
        }
    }
    if resources_path.exists() {
        let resources = soldb_ethdebug::read_json_file(&resources_path)?;
        if resources
            .pointer("/compilation/compiler/name")
            .and_then(Value::as_str)
            != Some("vyper")
        {
            return Err(SoldbError::WithHelp {
                message: format!(
                    "Vyper would overwrite another compiler's artifacts in `{}`",
                    out.display()
                ),
                help: "choose a fresh directory with `--output-dir`".to_owned(),
            });
        }
    }
    Ok(())
}

fn write_file(path: &Path, contents: &[u8]) -> SoldbResult<()> {
    fs::write(path, contents).map_err(|err| file_error("write", path, err))
}

fn write_json(path: &Path, value: &impl Serialize) -> SoldbResult<()> {
    let bytes = serde_json::to_vec(value).map_err(|err| {
        SoldbError::Message(format!("could not serialize `{}`: {err}", path.display()))
    })?;
    write_file(path, &bytes)
}

fn file_error(action: &str, path: &Path, err: std::io::Error) -> SoldbError {
    SoldbError::Message(format!("could not {action} `{}`: {err}", path.display()))
}

fn utf8(bytes: &[u8]) -> SoldbResult<&str> {
    std::str::from_utf8(bytes).map_err(|err| invalid_output(format!("expected UTF-8: {err}")))
}

fn parse_json<T: DeserializeOwned>(text: &str, label: &str) -> SoldbResult<T> {
    serde_json::from_str(text).map_err(|err| invalid_output(format!("invalid {label}: {err}")))
}

fn invalid_output(message: impl std::fmt::Display) -> SoldbError {
    SoldbError::Message(format!("invalid Vyper compiler output: {message}"))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::json;

    use soldb_ethdebug::SourceLocation;

    use super::{line_starts, node_location, program, CompiledVyper, PcMap};

    #[test]
    fn ast_columns_become_absolute_utf8_byte_offsets() {
        let contents = "# π\n    return \"é\"\n";
        let starts = line_starts(contents);
        let node = json!({
            "lineno": 2, "col_offset": 11, "end_lineno": 2, "end_col_offset": 15,
            "src": "15:4:2"
        });
        let location = node_location(&node, 2, contents, &starts).unwrap().unwrap();
        assert_eq!(location.source_id, 2);
        assert_eq!(location.offset, 16);
        assert_eq!(&contents[16..20], "\"é\"");
        let mut invalid = node;
        invalid["end_col_offset"] = json!(13);
        assert!(node_location(&invalid, 2, contents, &starts).is_err());
        assert!(node_location(&json!({}), 2, contents, &starts)
            .unwrap()
            .is_none());
    }

    #[test]
    fn uses_compiler_pcs_and_module_ids_without_inventing_stops() {
        let locations = BTreeMap::from([
            ((0, 0), None),
            (
                (1, 7),
                Some(SourceLocation {
                    source_id: 1,
                    offset: 3,
                    length: 5,
                }),
            ),
        ]);
        let map = |entries| PcMap {
            pc_ast_map: BTreeMap::from(entries),
            pc_jump_map: BTreeMap::new(),
        };
        let make_program = |map| program("C", 0, "id", "call", "0x60015f", map, &locations);
        let output = make_program(map([(0, (0, 0)), (2, (1, 7))])).unwrap();
        let instructions = output["instructions"].as_array().unwrap();
        assert_eq!(instructions.len(), 1);
        assert_eq!(instructions[0]["offset"], 2);
        assert_eq!(instructions[0]["operation"]["mnemonic"], "PUSH0");
        assert_eq!(instructions[0]["context"]["code"]["source"]["id"], 1);
        assert!(make_program(map([(0, (0, 0)), (3, (1, 7))])).is_err());
        assert!(make_program(map([(0, (0, 0)), (2, (1, 8))])).is_err());
    }

    #[test]
    fn rejects_missing_compiler_outputs() {
        assert!(CompiledVyper::parse("[]\n0x01\n").is_err());
    }
}
