//! Driving language compilers and discovering the debug artifacts they produce.
//!
//! This crate compiles Solidity with debug info enabled, locates the resulting
//! artifacts, and provides the deploy helpers behind local auto-deploy workflows.
//!
//! ETHDebug's command-line surface has changed across compiler releases: older versions
//! accept `--ethdebug`/`--ethdebug-runtime`, while newer ones expose the same output
//! through `--experimental --ethdebug-program`/`--ethdebug-program-runtime`/
//! `--ethdebug-resources`/`--ethdebug-compilation`. [`CompilerConfig::compile_with_ethdebug`]
//! probes for that by trying the configured flags and falling back only when the compiler
//! rejects them as unrecognised, so a single code path works across versions without a
//! hardcoded cutoff.
//! Artifact discovery is version-tolerant for the same reason and accepts either the
//! `ethdebug.json` or the `ethdebug_resources.json` spelling of the resources file.
//!
//! A compiler from before ETHDebug still says where every instruction came from and
//! where every state variable lives: [`CompilerConfig::compile_with_source_maps`] asks
//! it for the legacy source maps and the storage layout in `combined.json`, which is
//! what the debugger reads for such a compiler.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::thread;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use soldb_core::{SoldbError, SoldbResult};
use soldb_ethdebug::{canonical_abi_input_type, encode_abi_arguments, AbiInput};
use soldb_rpc::{HttpJsonRpcClient, RpcReceipt};

pub mod plugins;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerConfig {
    pub solc_path: String,
    pub debug_output_dir: PathBuf,
    pub contracts_dir: PathBuf,
    pub build_dir: PathBuf,
    pub ethdebug_flags: Vec<String>,
    pub production_flags: Vec<String>,
    /// How imports resolve: the project root, its library directories, and its
    /// remappings. Empty means solc's own defaults, which only reach the source file's
    /// own directory.
    #[serde(default)]
    pub project: ProjectLayout,
}

/// Where a contract's imports come from.
///
/// A contract in a real project imports across directories — `../../token/ERC20.sol`,
/// `forge-std/Test.sol`, `@openzeppelin/contracts/…` — and solc resolves none of that
/// without being told the project root, the library directories, and the remappings.
/// [`ProjectLayout::detect`] reads them from the project itself.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProjectLayout {
    /// solc's `--base-path`: the directory relative imports resolve against.
    pub base_path: Option<PathBuf>,
    /// solc's `--include-path`: where non-relative imports are looked up.
    pub include_paths: Vec<PathBuf>,
    /// Remappings as solc takes them on the command line, `prefix=target`.
    pub remappings: Vec<String>,
}

impl ProjectLayout {
    /// The layout of the project `contract_file` belongs to, found by walking up to the
    /// nearest directory holding a file that only a project root holds.
    ///
    /// Returns an empty layout when the file is not in a project, which leaves solc's own
    /// behavior untouched. Guessing wrong is worse than not guessing: the base path
    /// decides the source paths the compiler records, and a contract compiled against the
    /// wrong root records paths that nothing can resolve later.
    #[must_use]
    pub fn detect(contract_file: &Path) -> Self {
        let Some(root) = project_root(contract_file) else {
            return Self::default();
        };
        let mut include_paths = Vec::new();
        for name in ["lib", "node_modules"] {
            let path = root.join(name);
            if path.is_dir() {
                include_paths.push(path);
            }
        }
        Self {
            remappings: read_remappings(&root),
            base_path: Some(root),
            include_paths,
        }
    }

    /// Whether anything was found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.base_path.is_none() && self.include_paths.is_empty() && self.remappings.is_empty()
    }

    /// The solc arguments this layout adds, in the order solc expects them.
    #[must_use]
    pub fn solc_args(&self) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(base_path) = &self.base_path {
            args.push("--base-path".to_owned());
            args.push(base_path.display().to_string());
            // Imports written as absolute paths, and sources given as absolute paths, are
            // outside the base path; allow the project itself.
            args.push("--allow-paths".to_owned());
            args.push(base_path.display().to_string());
        }
        for include_path in &self.include_paths {
            args.push("--include-path".to_owned());
            args.push(include_path.display().to_string());
        }
        // Remappings are positional arguments to solc, not options.
        args.extend(self.remappings.iter().cloned());
        args
    }
}

/// Files that only a project root holds.
///
/// A `lib` directory is deliberately not among them. Every Linux system has `/lib`, so a
/// walk that accepted it would call `/` the project root of any contract whose own
/// directories carry no marker, and compile it with source paths relative to `/`.
const PROJECT_MARKERS: &[&str] = &[
    "foundry.toml",
    "remappings.txt",
    "hardhat.config.js",
    "hardhat.config.ts",
];

/// The nearest ancestor of `contract_file` that a project marker names as its root.
///
/// The walk stops at the repository the file is in: a directory holding `.git` is the
/// last one considered, so a marker outside the checkout never claims a contract inside
/// it.
fn project_root(contract_file: &Path) -> Option<PathBuf> {
    let absolute = contract_file
        .canonicalize()
        .unwrap_or_else(|_| contract_file.to_path_buf());
    let mut directory = absolute.parent()?;
    loop {
        if PROJECT_MARKERS
            .iter()
            .any(|name| directory.join(name).is_file())
        {
            return Some(directory.to_path_buf());
        }
        if directory.join(".git").exists() {
            return None;
        }
        directory = directory.parent()?;
    }
}

/// The project's `remappings.txt`, one `prefix=target` per line, and the `remappings`
/// array of its `foundry.toml`. Targets stay as written: solc resolves them against the
/// base path, which is the same directory they are written relative to.
fn read_remappings(root: &Path) -> Vec<String> {
    let mut remappings = Vec::new();
    if let Ok(text) = fs::read_to_string(root.join("remappings.txt")) {
        remappings.extend(
            text.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty() && !line.starts_with('#') && line.contains('='))
                .map(str::to_owned),
        );
    }
    if let Ok(text) = fs::read_to_string(root.join("foundry.toml")) {
        remappings.extend(foundry_remappings(&text));
    }
    remappings.sort();
    remappings.dedup();
    remappings
}

/// The `remappings = [...]` entries of a `foundry.toml`, read without a TOML parser: the
/// array is a list of quoted `prefix=target` strings, and anything else is ignored.
fn foundry_remappings(text: &str) -> Vec<String> {
    let mut remappings = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        let line = line.trim();
        if !inside {
            let Some(rest) = line.strip_prefix("remappings") else {
                continue;
            };
            let Some(rest) = rest.trim_start().strip_prefix('=') else {
                continue;
            };
            inside = true;
            remappings.extend(quoted_remappings(rest));
            if rest.contains(']') {
                inside = false;
            }
            continue;
        }
        remappings.extend(quoted_remappings(line));
        if line.contains(']') {
            inside = false;
        }
    }
    remappings
}

fn quoted_remappings(line: &str) -> Vec<String> {
    line.split(['"', '\''])
        .map(str::trim)
        .filter(|entry| entry.contains('=') && !entry.starts_with('['))
        .map(str::to_owned)
        .collect()
}

impl Default for CompilerConfig {
    fn default() -> Self {
        Self {
            solc_path: "solc".to_owned(),
            debug_output_dir: PathBuf::from("./out"),
            contracts_dir: PathBuf::from("./contracts"),
            build_dir: PathBuf::from("./build"),
            project: ProjectLayout::default(),
            ethdebug_flags: vec![
                "--via-ir".to_owned(),
                // solc develop (0.8.38) requires `ast-id` next to `ethdebug`; every
                // ETHDebug-capable release accepts the pair and emits the same artifacts.
                "--debug-info".to_owned(),
                "ethdebug,ast-id".to_owned(),
                "--ethdebug".to_owned(),
                "--ethdebug-runtime".to_owned(),
                "--bin".to_owned(),
                "--abi".to_owned(),
                "--storage-layout".to_owned(),
                // Dropped by `run_solc_dropping_unsupported` where solc does not know it.
                TRANSIENT_STORAGE_LAYOUT_FLAG.to_owned(),
                "--overwrite".to_owned(),
            ],
            production_flags: vec![
                "--via-ir".to_owned(),
                "--optimize".to_owned(),
                "--optimize-runs".to_owned(),
                "200".to_owned(),
                "--bin".to_owned(),
                "--abi".to_owned(),
            ],
        }
    }
}

impl CompilerConfig {
    #[must_use]
    pub fn with_paths(
        solc_path: impl Into<String>,
        debug_output_dir: impl Into<PathBuf>,
        build_dir: impl Into<PathBuf>,
    ) -> Self {
        Self {
            solc_path: solc_path.into(),
            debug_output_dir: debug_output_dir.into(),
            build_dir: build_dir.into(),
            ..Self::default()
        }
    }

    pub fn ensure_directories(&self) -> SoldbResult<()> {
        fs::create_dir_all(&self.debug_output_dir).map_err(|error| {
            SoldbError::Message(format!(
                "Failed to create debug output dir {}: {error}",
                self.debug_output_dir.display()
            ))
        })?;
        fs::create_dir_all(&self.build_dir).map_err(|error| {
            SoldbError::Message(format!(
                "Failed to create build dir {}: {error}",
                self.build_dir.display()
            ))
        })?;
        Ok(())
    }

    pub fn compile_with_ethdebug(
        &self,
        contract_file: impl AsRef<Path>,
        output_dir: Option<&Path>,
    ) -> SoldbResult<CompilationResult> {
        let output_dir = output_dir.unwrap_or(&self.debug_output_dir);
        self.ensure_directories()?;
        let started = SystemTime::now();
        // solc >= ~0.8.32 dropped the `--ethdebug`/`--ethdebug-runtime` flags in favor of
        // `--ethdebug-program`/`--ethdebug-program-runtime` (gated behind `--experimental`).
        // Try the configured (legacy) flags first for compatibility with older/pinned solc
        // installs, and fall back to the modern flag names only if solc specifically rejects
        // the legacy ones - this keeps a single code path working across solc versions without
        // needing to parse and hardcode a version cutoff.
        match run_solc_dropping_unsupported(
            &self.solc_path,
            &self.ethdebug_flags,
            &self.project,
            contract_file.as_ref(),
            output_dir,
        ) {
            Ok(result) => {
                drop_stale_metadata(output_dir, started);
                Ok(result)
            }
            Err(SoldbError::Message(legacy_error))
                if is_unrecognised_ethdebug_option(&legacy_error) =>
            {
                let modern_flags = modern_ethdebug_flags(&self.ethdebug_flags);
                run_solc_dropping_unsupported(
                    &self.solc_path,
                    &modern_flags,
                    &self.project,
                    contract_file.as_ref(),
                    output_dir,
                )
                .inspect(|_| drop_stale_metadata(output_dir, started))
                .map_err(|modern_error| {
                    let modern_error = modern_error.to_string();
                    let message = format!(
                        "Compilation failed with legacy ETHDebug flags ({legacy_error}); \
                             retry with modern ETHDebug flags also failed ({modern_error})"
                    );
                    // Neither spelling is known: the compiler predates ETHDebug.
                    if is_unrecognised_option(&modern_error, "--experimental")
                        || is_unrecognised_option(&modern_error, "--ethdebug-program")
                    {
                        SoldbError::WithHelp {
                            message,
                            help: "this compiler predates ETHDebug; `soldb compile --legacy` \
                                   compiles for its source maps and storage layout instead"
                                .to_owned(),
                        }
                    } else {
                        SoldbError::Message(message)
                    }
                })
            }
            Err(other) => Err(other),
        }
    }

    /// Compiles for debugging without ETHDebug, with any solc: `combined.json` holding
    /// the legacy pipeline's source maps, the ABI, and the storage layouts, which is what
    /// the debugger reads for a compiler that predates ETHDebug, and beside it the
    /// `<Contract>.bin`, `<Contract>.abi`, and `<Contract>_storage.json` an ETHDebug build
    /// writes, so the rest of the workflow is the same.
    ///
    /// ETHDebug artifacts that an earlier compilation left in the directory are removed:
    /// the debugger prefers them, and they describe other code.
    pub fn compile_with_source_maps(
        &self,
        contract_file: impl AsRef<Path>,
        output_dir: Option<&Path>,
    ) -> SoldbResult<CompilationResult> {
        let output_dir = output_dir.unwrap_or(&self.debug_output_dir);
        self.ensure_directories()?;
        let started = SystemTime::now();
        let flags = |outputs: &[&str]| {
            vec![
                "--combined-json".to_owned(),
                outputs.join(","),
                "--overwrite".to_owned(),
            ]
        };
        let compiled = match run_solc(
            &self.solc_path,
            &flags(SOURCE_MAP_OUTPUTS),
            &self.project,
            contract_file.as_ref(),
            output_dir,
        ) {
            // A release from before transient storage does not know that output.
            Err(SoldbError::Message(error))
                if error.contains("Invalid option to --combined-json")
                    && error.contains(TRANSIENT_STORAGE_LAYOUT_OUTPUT) =>
            {
                let outputs = SOURCE_MAP_OUTPUTS
                    .iter()
                    .copied()
                    .filter(|output| *output != TRANSIENT_STORAGE_LAYOUT_OUTPUT)
                    .collect::<Vec<_>>();
                run_solc(
                    &self.solc_path,
                    &flags(&outputs),
                    &self.project,
                    contract_file.as_ref(),
                    output_dir,
                )
            }
            other => other,
        }?;
        let combined_json = output_dir.join("combined.json");
        let names = write_contract_files(&combined_json, output_dir, started)?;
        drop_stale_metadata(output_dir, started);
        for name in &names {
            for suffix in ["_ethdebug.json", "_ethdebug-runtime.json"] {
                drop_if_stale(&output_dir.join(format!("{name}{suffix}")), started);
            }
        }
        let mut files = discover_output_files(output_dir)?;
        files.combined_json = Some(combined_json);
        Ok(CompilationResult { files, ..compiled })
    }

    pub fn compile_for_production(
        &self,
        contract_file: impl AsRef<Path>,
        output_dir: Option<&Path>,
    ) -> SoldbResult<CompilationResult> {
        let output_dir = output_dir.unwrap_or(&self.build_dir);
        self.ensure_directories()?;
        run_solc(
            &self.solc_path,
            &self.production_flags,
            &self.project,
            contract_file.as_ref(),
            output_dir,
        )
    }

    pub fn verify_solc_version(&self) -> VersionInfo {
        let output = match Command::new(&self.solc_path).arg("--version").output() {
            Ok(output) => output,
            Err(error) => {
                return VersionInfo {
                    supported: false,
                    version: None,
                    full_output: None,
                    error: Some(error.to_string()),
                };
            }
        };

        if !output.status.success() {
            return VersionInfo {
                supported: false,
                version: None,
                full_output: Some(String::from_utf8_lossy(&output.stderr).into_owned()),
                error: Some("Could not get solc version".to_owned()),
            };
        }

        let full_output = String::from_utf8_lossy(&output.stdout).into_owned();
        let Some(version) = extract_solc_version(&full_output) else {
            return VersionInfo {
                supported: false,
                version: None,
                full_output: Some(full_output),
                error: Some("Could not parse version".to_owned()),
            };
        };

        let supported = version_supports_ethdebug(&version);
        VersionInfo {
            supported,
            version: Some(version.clone()),
            full_output: Some(full_output),
            error: (!supported).then(|| {
                format!("Solidity {version} does not support ETHDebug (requires 0.8.29+)")
            }),
        }
    }

    pub fn save_to_soldb_config(&self, config_file: impl AsRef<Path>) -> SoldbResult<()> {
        let content = format!(
            "\
debug:
  ethdebug:
    enabled: true
    path: {}
    solc_path: {}
    fallback_to_heuristics: true
    compile_options:
      via_ir: true
      optimizer: true
      optimizer_runs: 200
build_dir: {}
",
            self.debug_output_dir.display(),
            self.solc_path,
            self.build_dir.display()
        );
        fs::write(config_file.as_ref(), content).map_err(|error| {
            SoldbError::Message(format!(
                "Failed to write config {}: {error}",
                config_file.as_ref().display()
            ))
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilationResult {
    pub success: bool,
    pub output_dir: PathBuf,
    pub files: CompilerOutputFiles,
    pub stdout: String,
    pub stderr: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompilerOutputFiles {
    pub ethdebug: Option<PathBuf>,
    /// The `combined.json` of a build for source maps, without ETHDebug.
    #[serde(default)]
    pub combined_json: Option<PathBuf>,
    /// The compilation record newer compilers write apart from the resources.
    #[serde(default)]
    pub ethdebug_compilation: Option<PathBuf>,
    pub contracts: BTreeMap<String, ContractArtifactFiles>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContractArtifactFiles {
    pub bytecode: Option<PathBuf>,
    pub abi: Option<PathBuf>,
    pub ethdebug: Option<PathBuf>,
    pub ethdebug_runtime: Option<PathBuf>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VersionInfo {
    pub supported: bool,
    pub version: Option<String>,
    pub full_output: Option<String>,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DualCompileResult {
    pub production: Result<CompilationResult, String>,
    pub debug: Result<CompilationResult, String>,
}

pub fn dual_compile(contract_file: impl AsRef<Path>, config: &CompilerConfig) -> DualCompileResult {
    let contract_file = contract_file.as_ref();
    DualCompileResult {
        production: config
            .compile_for_production(contract_file, None)
            .map_err(|error| error.to_string()),
        debug: config
            .compile_with_ethdebug(contract_file, None)
            .map_err(|error| error.to_string()),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AutoDeployConfig {
    pub contract_file: PathBuf,
    pub rpc_url: String,
    pub compiler: CompilerConfig,
    pub dual_compile: bool,
    pub verify_version: bool,
    pub save_config: bool,
    pub constructor_args: Vec<String>,
    pub deployer: Option<String>,
}

impl AutoDeployConfig {
    #[must_use]
    pub fn new(contract_file: impl Into<PathBuf>, rpc_url: impl Into<String>) -> Self {
        Self {
            contract_file: contract_file.into(),
            rpc_url: rpc_url.into(),
            compiler: CompilerConfig::default(),
            dual_compile: false,
            verify_version: false,
            save_config: false,
            constructor_args: Vec::new(),
            deployer: None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AutoDeployResult {
    pub contract_name: String,
    pub contract_address: String,
    pub transaction_hash: String,
    pub debug_dir: PathBuf,
    pub abi_path: PathBuf,
    pub bin_path: PathBuf,
    pub compile: CompilationResult,
}

pub fn auto_deploy(config: &AutoDeployConfig) -> SoldbResult<AutoDeployResult> {
    if !config.contract_file.exists() {
        return Err(SoldbError::Message(format!(
            "Contract file not found: {}",
            config.contract_file.display()
        )));
    }
    if config.verify_version {
        let version = config.compiler.verify_solc_version();
        if !version.supported {
            return Err(SoldbError::Message(
                version
                    .error
                    .unwrap_or_else(|| "Unsupported solc version".to_owned()),
            ));
        }
    }
    if config.save_config {
        config.compiler.save_to_soldb_config("soldb.config.yaml")?;
    }

    let contract_name = config
        .contract_file
        .file_stem()
        .and_then(|name| name.to_str())
        .ok_or_else(|| SoldbError::Message("Invalid contract file name".to_owned()))?
        .to_owned();

    let (compile, abi_path, bin_path, debug_dir) = compile_for_deploy(config, &contract_name)?;
    let abi = read_abi(&abi_path)?;
    let constructor_data = encode_constructor_args(&abi, &config.constructor_args)?;
    let bytecode = read_bytecode(&bin_path)?;
    let deploy_data = format!("{bytecode}{constructor_data}");

    let client = HttpJsonRpcClient::new(&config.rpc_url)?;
    let deployer = match &config.deployer {
        Some(deployer) => deployer.clone(),
        None => {
            let accounts: Vec<String> = client.request("eth_accounts", json!([]))?;
            accounts.first().cloned().ok_or_else(|| {
                SoldbError::Message("RPC returned no deployer accounts".to_owned())
            })?
        }
    };

    let transaction_hash: String = client.request(
        "eth_sendTransaction",
        json!([{
            "from": deployer,
            "data": deploy_data,
        }]),
    )?;
    let receipt = wait_for_receipt(&client, &transaction_hash)?;
    let contract_address = receipt.contract_address.ok_or_else(|| {
        SoldbError::Message(format!(
            "Deployment transaction {transaction_hash} did not produce a contract address"
        ))
    })?;

    write_deployment_json(
        &debug_dir,
        &contract_name,
        &contract_address,
        &transaction_hash,
    )?;

    Ok(AutoDeployResult {
        contract_name,
        contract_address,
        transaction_hash,
        debug_dir,
        abi_path,
        bin_path,
        compile,
    })
}

/// The flag that asks solc for `<Contract>_transient_storage.json`.
const TRANSIENT_STORAGE_LAYOUT_FLAG: &str = "--transient-storage-layout";

/// What a build for source maps asks `--combined-json` for: the code and its legacy
/// source maps, the ABI and metadata, and the storage layouts.
const SOURCE_MAP_OUTPUTS: &[&str] = &[
    "bin",
    "bin-runtime",
    "abi",
    "srcmap",
    "srcmap-runtime",
    "metadata",
    "storage-layout",
    // Left out where solc does not know it; see `compile_with_source_maps`.
    TRANSIENT_STORAGE_LAYOUT_OUTPUT,
];

/// The `--combined-json` output releases from before transient storage reject.
const TRANSIENT_STORAGE_LAYOUT_OUTPUT: &str = "transient-storage-layout";

/// Writes `<Contract>.bin`, `<Contract>.abi`, and the storage layout files of every
/// contract in `combined.json`, as an ETHDebug build writes them, and removes a
/// transient layout file an earlier build left for a contract this one gave none.
/// Returns the contract names.
fn write_contract_files(
    combined_json: &Path,
    output_dir: &Path,
    started: SystemTime,
) -> SoldbResult<Vec<String>> {
    let read_error = |error: String| {
        SoldbError::Message(format!(
            "Failed to read {}: {error}",
            combined_json.display()
        ))
    };
    let text = fs::read_to_string(combined_json).map_err(|error| read_error(error.to_string()))?;
    let document =
        serde_json::from_str::<Value>(&text).map_err(|error| read_error(error.to_string()))?;
    let contracts = document
        .get("contracts")
        .and_then(Value::as_object)
        .ok_or_else(|| read_error("it has no `contracts` object".to_owned()))?;
    let write = |name: String, contents: String| {
        let path = output_dir.join(name);
        fs::write(&path, contents).map_err(|error| {
            SoldbError::Message(format!("Failed to write {}: {error}", path.display()))
        })
    };
    let mut names = Vec::new();
    for (key, contract) in contracts {
        // Keys are `<source>:<Contract>`; the source may itself hold a colon.
        let name = key.rsplit(':').next().unwrap_or(key).to_owned();
        if let Some(bin) = contract.get("bin").and_then(Value::as_str) {
            write(format!("{name}.bin"), bin.to_owned())?;
        }
        if let Some(abi) = contract.get("abi") {
            write(format!("{name}.abi"), json_text(abi))?;
        }
        if let Some(layout) = contract.get("storage-layout") {
            write(format!("{name}_storage.json"), json_text(layout))?;
        }
        match contract.get(TRANSIENT_STORAGE_LAYOUT_OUTPUT) {
            Some(layout) => write(format!("{name}_transient_storage.json"), json_text(layout))?,
            None => drop_if_stale(
                &output_dir.join(format!("{name}_transient_storage.json")),
                started,
            ),
        }
        names.push(name);
    }
    Ok(names)
}

/// A `combined.json` value as the JSON text of its own file. Older releases write some
/// of them, the ABI among them, as a string holding the JSON.
fn json_text(value: &Value) -> String {
    match value {
        Value::String(text) => text.clone(),
        other => other.to_string(),
    }
}

/// Runs solc, retrying without `--transient-storage-layout` when solc does not know it.
fn run_solc_dropping_unsupported(
    solc_path: &str,
    flags: &[String],
    project: &ProjectLayout,
    contract_file: &Path,
    output_dir: &Path,
) -> SoldbResult<CompilationResult> {
    match run_solc(solc_path, flags, project, contract_file, output_dir) {
        Err(SoldbError::Message(error))
            if is_unrecognised_option(&error, TRANSIENT_STORAGE_LAYOUT_FLAG) =>
        {
            let supported = flags
                .iter()
                .filter(|flag| *flag != TRANSIENT_STORAGE_LAYOUT_FLAG)
                .cloned()
                .collect::<Vec<_>>();
            run_solc(solc_path, &supported, project, contract_file, output_dir)
        }
        other => other,
    }
}

fn run_solc(
    solc_path: &str,
    flags: &[String],
    project: &ProjectLayout,
    contract_file: &Path,
    output_dir: &Path,
) -> SoldbResult<CompilationResult> {
    fs::create_dir_all(output_dir).map_err(|error| {
        SoldbError::Message(format!(
            "Failed to create output dir {}: {error}",
            output_dir.display()
        ))
    })?;

    let mut command = Command::new(solc_path);
    command.args(flags);
    command.args(project.solc_args());
    command.arg("-o").arg(output_dir).arg(contract_file);
    let output = command.output().map_err(|error| {
        SoldbError::Message(format!(
            "Failed to start Solidity compiler {solc_path}: {error}"
        ))
    })?;

    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    if !output.status.success() {
        return Err(SoldbError::Message(format!(
            "Compilation failed:\n{}",
            stderr.trim()
        )));
    }

    Ok(CompilationResult {
        success: true,
        output_dir: output_dir.to_path_buf(),
        files: discover_output_files(output_dir)?,
        stdout,
        stderr,
    })
}

/// Removes a global ETHDebug metadata file this compilation did not write.
///
/// solc names it `ethdebug.json` under the flags it used to take and
/// `ethdebug_resources.json` under the ones it takes now, so compiling into a directory
/// that a different compiler already wrote leaves both. A loader has no way to tell which
/// one describes the programs sitting next to them, so the stale one goes. The same holds
/// for the separate compilation record.
fn drop_stale_metadata(output_dir: &Path, started: SystemTime) {
    for name in [
        "ethdebug.json",
        "ethdebug_resources.json",
        "ethdebug_compilation.json",
    ] {
        drop_if_stale(&output_dir.join(name), started);
    }
}

/// Removes `path` when it is certainly older than a run that started at `started`; a
/// timestamp that cannot be read leaves it alone.
fn drop_if_stale(path: &Path, started: SystemTime) {
    let stale = fs::metadata(path)
        .and_then(|metadata| metadata.modified())
        .is_ok_and(|modified| modified < started);
    if stale {
        // A file that cannot be removed is reported by the load that finds it, which is
        // where it matters.
        let _ = fs::remove_file(path);
    }
}

/// solc's replacement names for the ETHDebug flags it dropped (see
/// `CompilerConfig::compile_with_ethdebug`). Kept as an explicit table rather than a
/// string-pattern rewrite so it's obvious exactly which flags are affected.
const MODERN_ETHDEBUG_REPLACEMENTS: &[(&str, &str)] = &[
    ("--ethdebug", "--ethdebug-program"),
    ("--ethdebug-runtime", "--ethdebug-program-runtime"),
];

fn modern_ethdebug_flags(flags: &[String]) -> Vec<String> {
    let mut modern = Vec::with_capacity(flags.len() + 3);
    modern.push("--experimental".to_owned());
    for flag in flags {
        let replacement = MODERN_ETHDEBUG_REPLACEMENTS
            .iter()
            .find(|(old, _)| *old == flag)
            .map_or_else(|| flag.clone(), |(_, new)| (*new).to_owned());
        modern.push(replacement);
    }
    // The old single `--ethdebug` flag also produced the global resources file
    // (`ethdebug.json`) with the compilation in it; the modern API selects the resources
    // and the compilation record with separate flags.
    if flags.iter().any(|flag| flag == "--ethdebug") {
        modern.push("--ethdebug-resources".to_owned());
        modern.push("--ethdebug-compilation".to_owned());
    }
    modern
}

fn is_unrecognised_ethdebug_option(error_message: &str) -> bool {
    is_unrecognised_option(error_message, "--ethdebug")
}

fn is_unrecognised_option(error_message: &str, flag: &str) -> bool {
    error_message.contains("unrecognised option") && error_message.contains(flag)
}

fn discover_output_files(output_dir: &Path) -> SoldbResult<CompilerOutputFiles> {
    // Modern solc renames the global resources file from `ethdebug.json` to
    // `ethdebug_resources.json`; accept either.
    let global_ethdebug = [
        output_dir.join("ethdebug.json"),
        output_dir.join("ethdebug_resources.json"),
    ]
    .into_iter()
    .find(|path| path.exists());
    let mut files = CompilerOutputFiles {
        ethdebug: global_ethdebug,
        combined_json: None,
        ethdebug_compilation: existing_path(output_dir.join("ethdebug_compilation.json")),
        contracts: BTreeMap::new(),
    };

    let entries = fs::read_dir(output_dir).map_err(|error| {
        SoldbError::Message(format!(
            "Failed to read compiler output dir {}: {error}",
            output_dir.display()
        ))
    })?;
    for entry in entries {
        let entry = entry.map_err(|error| {
            SoldbError::Message(format!("Failed to read compiler output entry: {error}"))
        })?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("bin") {
            continue;
        }
        let Some(contract_name) = path.file_stem().and_then(|name| name.to_str()) else {
            continue;
        };
        let contract_name = contract_name.to_owned();
        files.contracts.insert(
            contract_name.clone(),
            ContractArtifactFiles {
                bytecode: Some(path),
                abi: existing_path(output_dir.join(format!("{contract_name}.abi"))),
                ethdebug: existing_path(output_dir.join(format!("{contract_name}_ethdebug.json"))),
                ethdebug_runtime: existing_path(
                    output_dir.join(format!("{contract_name}_ethdebug-runtime.json")),
                ),
            },
        );
    }

    Ok(files)
}

fn existing_path(path: PathBuf) -> Option<PathBuf> {
    path.exists().then_some(path)
}

fn extract_solc_version(output: &str) -> Option<String> {
    let marker = "Version:";
    let after_marker = output.split(marker).nth(1)?.trim();
    let version = after_marker
        .split_whitespace()
        .next()?
        .split('+')
        .next()?
        .trim();
    (!version.is_empty()).then(|| version.to_owned())
}

fn version_supports_ethdebug(version: &str) -> bool {
    // Development builds report a prerelease suffix, for example
    // `0.8.37-develop.2026.8.22`. Only the leading `major.minor.patch` is the version;
    // parsing `37-develop` as a component fails and would reject the compiler outright —
    // and a development build is exactly where new ETHDebug output appears first.
    let core = version.split(['-', '+']).next().unwrap_or(version);
    let parts = core
        .split('.')
        .map(str::parse::<u64>)
        .collect::<Result<Vec<_>, _>>();
    let Ok(parts) = parts else {
        return false;
    };
    let [major, minor, patch] = parts.as_slice() else {
        return false;
    };
    *major > 0 || (*major == 0 && (*minor > 8 || (*minor == 8 && *patch >= 29)))
}

fn compile_for_deploy(
    config: &AutoDeployConfig,
    contract_name: &str,
) -> SoldbResult<(CompilationResult, PathBuf, PathBuf, PathBuf)> {
    if config.dual_compile {
        let result = dual_compile(&config.contract_file, &config.compiler);
        let production = result.production.map_err(|error| {
            SoldbError::Message(format!("Production compilation failed: {error}"))
        })?;
        let debug = result.debug.map_err(|error| {
            SoldbError::Message(format!("ETHDebug compilation failed: {error}"))
        })?;
        let abi_path = production
            .files
            .contracts
            .get(contract_name)
            .and_then(|files| files.abi.clone())
            .ok_or_else(|| {
                SoldbError::Message(format!("Missing production ABI for {contract_name}"))
            })?;
        let bin_path = production
            .files
            .contracts
            .get(contract_name)
            .and_then(|files| files.bytecode.clone())
            .ok_or_else(|| {
                SoldbError::Message(format!("Missing production bytecode for {contract_name}"))
            })?;
        return Ok((debug.clone(), abi_path, bin_path, debug.output_dir));
    }

    let compile = config
        .compiler
        .compile_with_ethdebug(&config.contract_file, None)?;
    let artifacts = compile
        .files
        .contracts
        .get(contract_name)
        .ok_or_else(|| SoldbError::Message(format!("Missing artifacts for {contract_name}")))?;
    let abi_path = artifacts
        .abi
        .clone()
        .ok_or_else(|| SoldbError::Message(format!("Missing ABI for {contract_name}")))?;
    let bin_path = artifacts
        .bytecode
        .clone()
        .ok_or_else(|| SoldbError::Message(format!("Missing bytecode for {contract_name}")))?;
    let debug_dir = compile.output_dir.clone();
    Ok((compile, abi_path, bin_path, debug_dir))
}

fn read_abi(path: &Path) -> SoldbResult<Vec<Value>> {
    let content = fs::read_to_string(path).map_err(|error| {
        SoldbError::Message(format!("Failed to read ABI {}: {error}", path.display()))
    })?;
    serde_json::from_str::<Vec<Value>>(&content).map_err(|error| {
        SoldbError::Message(format!("Invalid ABI JSON {}: {error}", path.display()))
    })
}

fn read_bytecode(path: &Path) -> SoldbResult<String> {
    let bytecode = fs::read_to_string(path).map_err(|error| {
        SoldbError::Message(format!(
            "Failed to read bytecode {}: {error}",
            path.display()
        ))
    })?;
    let bytecode = bytecode.trim().trim_start_matches("0x");
    if bytecode.is_empty() || !bytecode.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(SoldbError::Message(format!(
            "Invalid bytecode in {}",
            path.display()
        )));
    }
    Ok(format!("0x{}", bytecode.to_ascii_lowercase()))
}

/// ABI-encodes constructor arguments against the `constructor` entry of `abi`, as they are
/// appended to creation bytecode. An ABI without a constructor accepts no arguments.
pub fn encode_constructor_args(abi: &[Value], args: &[String]) -> SoldbResult<String> {
    let constructor = abi
        .iter()
        .find(|item| item.get("type").and_then(Value::as_str) == Some("constructor"));
    let inputs = constructor
        .and_then(|item| item.get("inputs"))
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default();

    if inputs.is_empty() && args.is_empty() {
        return Ok(String::new());
    }

    let inputs = inputs
        .into_iter()
        .map(serde_json::from_value::<AbiInput>)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|error| SoldbError::Message(format!("Invalid constructor ABI: {error}")))?;
    let arg_types = inputs
        .iter()
        .map(canonical_abi_input_type)
        .collect::<Vec<_>>();
    encode_abi_arguments(&arg_types, args)
}

fn wait_for_receipt(client: &HttpJsonRpcClient, tx_hash: &str) -> SoldbResult<RpcReceipt> {
    for _ in 0..100 {
        let receipt: Option<RpcReceipt> =
            client.request("eth_getTransactionReceipt", json!([tx_hash]))?;
        if let Some(receipt) = receipt {
            return Ok(receipt);
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err(SoldbError::Message(format!(
        "Timed out waiting for deployment receipt {tx_hash}"
    )))
}

fn write_deployment_json(
    debug_dir: &Path,
    contract_name: &str,
    contract_address: &str,
    transaction_hash: &str,
) -> SoldbResult<()> {
    let path = debug_dir.join("deployment.json");
    let content = serde_json::to_string_pretty(&json!({
        "address": contract_address,
        "transaction": transaction_hash,
        "contract": contract_name,
        "ethdebug": {"enabled": true},
    }))
    .map_err(|error| {
        SoldbError::Message(format!("Failed to serialize deployment.json: {error}"))
    })?;
    fs::write(&path, content).map_err(|error| {
        SoldbError::Message(format!("Failed to write {}: {error}", path.display()))
    })
}

#[cfg(test)]
mod tests {

    #[test]
    fn only_a_project_marker_names_a_root() {
        let base = std::env::temp_dir().join(format!(
            "soldb-project-root-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        // A checkout with a `lib` directory above it, which is what every Linux system
        // looks like: `/lib` is always there.
        let outside = base.join("outside");
        let repo = outside.join("repo");
        let sources = repo.join("src");
        std::fs::create_dir_all(outside.join("lib")).expect("lib");
        std::fs::create_dir_all(&sources).expect("src");
        std::fs::write(repo.join(".git"), "gitdir: elsewhere").expect("git marker");
        let contract = sources.join("Token.sol");
        std::fs::write(&contract, "contract Token {}").expect("contract");

        // A `lib` directory alone is not a project, and the walk stops at the checkout, so
        // nothing outside it can claim the contract.
        assert_eq!(super::project_root(&contract), None);
        assert!(super::ProjectLayout::detect(&contract).is_empty());

        // The marker the project itself carries is what names the root.
        std::fs::write(repo.join("foundry.toml"), "[profile.default]\n").expect("foundry.toml");
        let root = super::project_root(&contract).expect("a root");
        assert_eq!(root.canonicalize().ok(), repo.canonicalize().ok());
        let layout = super::ProjectLayout::detect(&contract);
        assert!(!layout.is_empty());
        assert_eq!(
            layout.base_path.and_then(|path| path.canonicalize().ok()),
            repo.canonicalize().ok()
        );

        std::fs::remove_dir_all(&base).expect("clean up");
    }

    #[test]
    fn recompiling_with_another_compiler_leaves_one_metadata_file() {
        let dir = std::env::temp_dir().join(format!(
            "soldb-compiler-metadata-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::SystemTime::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("create dir");
        // What a run with the other flag generation left behind.
        let stale = dir.join("ethdebug.json");
        let stale_compilation = dir.join("ethdebug_compilation.json");
        std::fs::write(&stale, "{}").expect("write stale");
        std::fs::write(&stale_compilation, "{}").expect("write stale compilation");
        std::thread::sleep(std::time::Duration::from_millis(20));

        let started = std::time::SystemTime::now();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let fresh = dir.join("ethdebug_resources.json");
        std::fs::write(&fresh, "{}").expect("write fresh");

        super::drop_stale_metadata(&dir, started);
        assert!(!stale.exists(), "the older name is removed");
        assert!(
            !stale_compilation.exists(),
            "a previous compilation record is removed"
        );
        assert!(fresh.exists(), "the one this run wrote stays");

        // A directory holding only what this run wrote is left alone.
        super::drop_stale_metadata(&dir, started);
        assert!(fresh.exists());
        std::fs::write(&stale_compilation, "{}").expect("write fresh compilation");
        super::drop_stale_metadata(&dir, started);
        assert!(
            stale_compilation.exists(),
            "this run's compilation record stays"
        );
        std::fs::remove_dir_all(&dir).expect("clean up");
    }
    use std::io::{Read, Write};
    use std::net::{TcpListener, TcpStream};
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::{
        auto_deploy, dual_compile, version_supports_ethdebug, AutoDeployConfig, CompilerConfig,
    };
    use serde_json::json;

    #[test]
    #[cfg(unix)]
    fn compiles_ethdebug_and_discovers_outputs() {
        let temp = temp_dir("compile");
        let solc = fake_solc("0.8.31", false);
        let contract = temp.join("Counter.sol");
        std::fs::write(&contract, "contract Counter {}").expect("write contract");
        let out = temp.join("out");
        let cfg = CompilerConfig::with_paths(solc.to_string_lossy(), &out, temp.join("build"));

        let result = cfg
            .compile_with_ethdebug(&contract, None)
            .expect("compile succeeds");

        assert!(result.success);
        assert!(result.files.ethdebug.is_some());
        let files = result
            .files
            .contracts
            .get("Counter")
            .expect("counter files");
        assert!(files.bytecode.as_ref().expect("bin").exists());
        assert!(files.abi.as_ref().expect("abi").exists());
        assert!(files.ethdebug.as_ref().expect("ethdebug").exists());
    }

    #[test]
    #[cfg(unix)]
    fn compiles_with_separate_compilation_output_on_modern_solc() {
        let temp = temp_dir("compile-modern");
        let contract = temp.join("Counter.sol");
        std::fs::write(&contract, "contract Counter {}").expect("source");
        let out = temp.join("out");
        let cfg = CompilerConfig::with_paths(
            fake_solc("0.8.36", false).to_string_lossy(),
            &out,
            temp.join("build"),
        );
        let result = cfg
            .compile_with_ethdebug(&contract, None)
            .expect("modern compile");
        let args = std::fs::read_to_string(out.join("solc-args.txt")).expect("args");
        for flag in [
            "--experimental",
            "--ethdebug-program",
            "--ethdebug-program-runtime",
            "--ethdebug-resources",
            "--ethdebug-compilation",
        ] {
            assert!(
                args.split_whitespace().any(|arg| arg == flag),
                "missing {flag}: {args}"
            );
        }
        assert_eq!(
            result.files.ethdebug,
            Some(out.join("ethdebug_resources.json"))
        );
        assert_eq!(
            result.files.ethdebug_compilation,
            Some(out.join("ethdebug_compilation.json"))
        );
    }

    #[test]
    #[cfg(unix)]
    fn legacy_solc_has_no_separate_compilation_record() {
        let temp = temp_dir("compile-legacy-record");
        let contract = temp.join("Counter.sol");
        std::fs::write(&contract, "contract Counter {}").expect("source");
        let out = temp.join("out");
        let cfg = CompilerConfig::with_paths(
            fake_solc("0.8.31", false).to_string_lossy(),
            &out,
            temp.join("build"),
        );
        let result = cfg
            .compile_with_ethdebug(&contract, None)
            .expect("legacy compile");
        let args = std::fs::read_to_string(out.join("solc-args.txt")).expect("args");
        assert!(!args.contains("--ethdebug-compilation"), "{args}");
        assert_eq!(result.files.ethdebug_compilation, None);
    }

    #[test]
    #[cfg(unix)]
    fn asks_for_the_transient_layout_and_compiles_without_it_where_unknown() {
        for (version, asked) in [("0.8.31", true), ("0.8.26", false)] {
            let temp = temp_dir(&format!("transient-{version}"));
            let contract = temp.join("Counter.sol");
            std::fs::write(&contract, "contract Counter {}").expect("write contract");
            let out = temp.join("out");
            let cfg = CompilerConfig::with_paths(
                fake_solc(version, false).to_string_lossy(),
                &out,
                temp.join("build"),
            );

            cfg.compile_with_ethdebug(&contract, None)
                .expect("a compiler without the layout output still compiles");

            let args = std::fs::read_to_string(out.join("solc-args.txt")).expect("args");
            assert_eq!(
                args.contains("--transient-storage-layout"),
                asked,
                "{version}"
            );
            assert!(args.contains("--storage-layout"), "{version}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn verifies_solc_ethdebug_version_floor() {
        let new_solc = fake_solc("0.8.31", false);
        let old_solc = fake_solc("0.8.28", false);

        let new_info = CompilerConfig {
            solc_path: new_solc.to_string_lossy().into_owned(),
            ..CompilerConfig::default()
        }
        .verify_solc_version();
        let old_info = CompilerConfig {
            solc_path: old_solc.to_string_lossy().into_owned(),
            ..CompilerConfig::default()
        }
        .verify_solc_version();

        assert!(new_info.supported, "{:?}", new_info.error);
        assert!(!old_info.supported);
        assert_eq!(old_info.version.as_deref(), Some("0.8.28"));
    }

    #[test]
    fn accepts_prerelease_solc_versions() {
        // Development builds of the compiler report a prerelease suffix. They are where new
        // ETHDebug output lands first, so the version gate has to read past the suffix
        // rather than treat `37-develop` as a version component.
        assert!(version_supports_ethdebug("0.8.37-develop.2026.8.22"));
        assert!(version_supports_ethdebug("0.8.29-nightly.2025.4.1"));
        assert!(version_supports_ethdebug("0.9.0-develop"));
        assert!(!version_supports_ethdebug("0.8.28-develop.2025.1.1"));
        assert!(!version_supports_ethdebug("not-a-version"));

        // Release versions keep working unchanged.
        assert!(version_supports_ethdebug("0.8.31"));
        assert!(!version_supports_ethdebug("0.8.16"));
    }

    #[test]
    fn reports_the_full_prerelease_version_string() {
        let solc = fake_solc("0.8.37-develop.2026.8.22", false);

        let info = CompilerConfig {
            solc_path: solc.to_string_lossy().into_owned(),
            ..CompilerConfig::default()
        }
        .verify_solc_version();

        assert!(
            info.supported,
            "develop builds support ETHDebug: {:?}",
            info.error
        );
        assert_eq!(info.version.as_deref(), Some("0.8.37-develop.2026.8.22"));
    }

    #[test]
    #[cfg(unix)]
    fn dual_compile_reports_both_outputs() {
        let temp = temp_dir("dual");
        let solc = fake_solc("0.8.31", false);
        let contract = temp.join("Counter.sol");
        std::fs::write(&contract, "contract Counter {}").expect("write contract");
        let cfg = CompilerConfig::with_paths(
            solc.to_string_lossy(),
            temp.join("debug"),
            temp.join("production"),
        );

        let result = dual_compile(&contract, &cfg);

        result.production.expect("production compile");
        result.debug.expect("debug compile");
    }

    #[test]
    #[cfg(unix)]
    fn auto_deploy_compiles_sends_transaction_and_writes_metadata() {
        let temp = temp_dir("deploy");
        let solc = fake_solc("0.8.31", true);
        let contract = temp.join("Counter.sol");
        std::fs::write(&contract, "contract Counter { constructor(uint256 n) {} }")
            .expect("write contract");
        let rpc_url = start_deploy_rpc_server();
        let mut cfg = AutoDeployConfig::new(&contract, rpc_url);
        cfg.compiler = CompilerConfig::with_paths(
            solc.to_string_lossy(),
            temp.join("debug"),
            temp.join("production"),
        );
        cfg.constructor_args = vec!["7".to_owned()];

        let result = auto_deploy(&cfg).expect("auto deploy");

        assert_eq!(
            result.contract_address,
            "0x5fbdb2315678afecb367f032d93f642f64180aa3"
        );
        assert!(result.debug_dir.join("deployment.json").exists());
    }

    #[cfg(unix)]
    /// Every fake compiler a test runs, as (version, has a constructor).
    const FAKE_SOLCS: [(&str, bool); 6] = [
        ("0.8.26", false),
        ("0.8.28", false),
        ("0.8.31", false),
        ("0.8.31", true),
        ("0.8.36", false),
        ("0.8.37-develop.2026.8.22", false),
    ];

    /// A fake compiler, written once for the whole test run before any of them executes.
    ///
    /// Tests run in parallel. A script one test is still writing when another test forks
    /// its compiler is inherited by that child as an open write descriptor, and Linux then
    /// refuses to execute the script with `ETXTBSY`. Writing every script up front keeps
    /// the writes and the executions apart.
    fn fake_solc(version: &str, constructor: bool) -> std::path::PathBuf {
        static ROOT: std::sync::OnceLock<std::path::PathBuf> = std::sync::OnceLock::new();
        let root = ROOT.get_or_init(|| {
            let root = temp_dir("solc");
            for (version, constructor) in FAKE_SOLCS {
                write_fake_solc(&root, version, constructor);
            }
            // Written with the others, before any test runs one: a script written while
            // another thread forks can be busy when it is executed.
            for knows_transient in [false, true] {
                write_fake_legacy_solc(&root, knows_transient);
            }
            root
        });
        let path = root.join(format!("solc-{version}-{constructor}"));
        assert!(
            path.exists(),
            "no fake solc {version} (constructor: {constructor}); add it to FAKE_SOLCS"
        );
        path
    }

    /// A compiler from before ETHDebug: it rejects every ETHDebug flag and writes a
    /// `combined.json`, with the ABI as a JSON string as old releases do. Without
    /// `knows_transient` it is also from before transient storage and rejects that output.
    fn fake_legacy_solc(knows_transient: bool) -> std::path::PathBuf {
        let any = fake_solc("0.8.31", false);
        any.with_file_name(format!("solc-legacy-{knows_transient}"))
    }

    fn write_fake_legacy_solc(root: &std::path::Path, knows_transient: bool) {
        use std::os::unix::fs::PermissionsExt;

        let path = root.join(format!("solc-legacy-{knows_transient}"));
        let script = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "solc, the solidity compiler"
  echo "Version: 0.8.16+commit.test"
  exit 0
fi
out=""
prev=""
outputs=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then
    out="$arg"
  fi
  if [ "$prev" = "--combined-json" ]; then
    outputs="$arg"
  fi
  case "$arg" in
    --ethdebug|--experimental)
      echo "unrecognised option '$arg'" >&2
      exit 1
      ;;
  esac
  prev="$arg"
done
case "$outputs" in
  *transient-storage-layout*)
    if ! KNOWS_TRANSIENT; then
      echo "Invalid option to --combined-json: transient-storage-layout" >&2
      exit 1
    fi
    ;;
esac
mkdir -p "$out"
echo "$@" > "$out/solc-args.txt"
cat > "$out/combined.json" <<'JSON'
{"contracts":{"src/Counter.sol:Counter":{"abi":"[{\"type\":\"function\",\"name\":\"get\",\"inputs\":[]}]","bin":"6001600055","bin-runtime":"600160005500","srcmap":"0:1:0:-:0","srcmap-runtime":"0:1:0:-:0","metadata":"{}","storage-layout":{"storage":[],"types":null}TRANSIENT_LAYOUT}},"version":"0.8.16+commit.test"}
JSON
"#
        .replace("KNOWS_TRANSIENT", if knows_transient { "true" } else { "false" })
        .replace(
            "TRANSIENT_LAYOUT",
            if knows_transient {
                r#","transient-storage-layout":{"storage":[],"types":null}"#
            } else {
                ""
            },
        );
        std::fs::write(&path, script).expect("write solc");
        let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).expect("chmod");
    }

    #[test]
    #[cfg(unix)]
    fn compiles_for_source_maps_with_a_compiler_from_before_ethdebug() {
        for knows_transient in [false, true] {
            let temp = temp_dir(&format!("source-maps-{knows_transient}"));
            let contract = temp.join("Counter.sol");
            std::fs::write(&contract, "contract Counter {}").expect("write contract");
            let out = temp.join("out");
            std::fs::create_dir_all(&out).expect("create out");
            // What an earlier ETHDebug build left there, which the debugger would prefer
            // to the new source maps.
            let stale = [
                "ethdebug_resources.json",
                "ethdebug_compilation.json",
                "Counter_ethdebug.json",
                "Counter_ethdebug-runtime.json",
                "Counter_transient_storage.json",
            ];
            let earlier = SystemTime::now() - std::time::Duration::from_secs(60);
            for name in stale {
                let file = std::fs::File::create(out.join(name)).expect("write stale file");
                file.set_modified(earlier).expect("age stale file");
            }
            let cfg = CompilerConfig::with_paths(
                fake_legacy_solc(knows_transient).to_string_lossy(),
                &out,
                temp.join("build"),
            );

            let result = cfg
                .compile_with_source_maps(&contract, None)
                .expect("a source map build works with any solc");

            let args = std::fs::read_to_string(out.join("solc-args.txt")).expect("args");
            assert!(args.contains("--combined-json bin,bin-runtime,abi,srcmap,srcmap-runtime,metadata,storage-layout"), "{args}");
            assert_eq!(
                args.contains("transient-storage-layout"),
                knows_transient,
                "{args}"
            );
            assert!(
                !args.contains("--via-ir"),
                "the legacy pipeline keeps locals on the stack: {args}"
            );
            assert_eq!(result.files.combined_json, Some(out.join("combined.json")));
            assert_eq!(
                std::fs::read_to_string(out.join("Counter.bin")).expect("bin"),
                "6001600055"
            );
            // The ABI an old release wrote as a string is a JSON array in its own file.
            let abi: serde_json::Value = serde_json::from_str(
                &std::fs::read_to_string(out.join("Counter.abi")).expect("abi"),
            )
            .expect("abi json");
            assert_eq!(abi[0]["name"], "get");
            assert!(out.join("Counter_storage.json").exists());
            assert_eq!(
                out.join("Counter_transient_storage.json").exists(),
                knows_transient
            );
            for name in &stale[..4] {
                assert!(!out.join(name).exists(), "{name} is stale");
            }
            let counter = &result.files.contracts["Counter"];
            assert_eq!(counter.bytecode, Some(out.join("Counter.bin")));
            assert_eq!(counter.ethdebug_runtime, None);
        }
    }

    #[test]
    #[cfg(unix)]
    fn an_ethdebug_build_with_a_compiler_from_before_it_points_to_the_legacy_one() {
        let temp = temp_dir("predates-ethdebug");
        let contract = temp.join("Counter.sol");
        std::fs::write(&contract, "contract Counter {}").expect("write contract");
        let cfg = CompilerConfig::with_paths(
            fake_legacy_solc(false).to_string_lossy(),
            temp.join("out"),
            temp.join("build"),
        );
        let error = cfg
            .compile_with_ethdebug(&contract, None)
            .expect_err("no ETHDebug flag is known");
        assert!(error
            .summary()
            .contains("unrecognised option '--experimental'"));
        assert!(
            error
                .help()
                .is_some_and(|help| help.contains("`soldb compile --legacy`")),
            "{error}"
        );
    }

    fn write_fake_solc(root: &std::path::Path, version: &str, constructor: bool) {
        use std::os::unix::fs::PermissionsExt;

        let path = root.join(format!("solc-{version}-{constructor}"));
        let constructor_abi = if constructor {
            r#", {"type":"constructor","inputs":[{"name":"n","type":"uint256"}]}"#
        } else {
            ""
        };
        // 0.8.26 stands for a release from before transient storage, which rejects the
        // flag asking for its layout.
        let rejects_transient = if version == "0.8.26" { "true" } else { "false" };
        // 0.8.36 stands for a release that dropped `--ethdebug` for the modern flags.
        let modern = if version == "0.8.36" { "true" } else { "false" };
        let script = format!(
            r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "solc, the solidity compiler"
  echo "Version: {version}+commit.test"
  exit 0
fi
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then
    out="$arg"
  fi
  if [ "$arg" = "--ethdebug" ] && {modern}; then
    echo "unrecognised option '--ethdebug'" >&2
    exit 1
  fi
  if [ "$arg" = "--transient-storage-layout" ] && {rejects_transient}; then
    echo "unrecognised option '--transient-storage-layout'" >&2
    exit 1
  fi
  prev="$arg"
done
mkdir -p "$out"
echo "$@" > "$out/solc-args.txt"
if {modern}; then
  echo '{{"types":{{}},"pointers":{{}}}}' > "$out/ethdebug_resources.json"
  echo '{{"sources":[]}}' > "$out/ethdebug_compilation.json"
else
  echo '{{"version":1}}' > "$out/ethdebug.json"
fi
cat > "$out/Counter.abi" <<'EOF'
[{{"type":"function","name":"get","inputs":[]}}{constructor_abi}]
EOF
cat > "$out/Counter.bin" <<'EOF'
6001600055
EOF
cat > "$out/Counter_ethdebug.json" <<'EOF'
{{"contract":"Counter"}}
EOF
cat > "$out/Counter_ethdebug-runtime.json" <<'EOF'
{{"contract":"Counter"}}
EOF
"#
        );
        std::fs::write(&path, script).expect("write solc");
        let mut perms = std::fs::metadata(&path).expect("metadata").permissions();
        perms.set_mode(0o755);
        std::fs::set_permissions(&path, perms).expect("chmod");
    }

    fn start_deploy_rpc_server() -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc server");
        let address = listener.local_addr().expect("local addr");
        std::thread::spawn(move || {
            for _ in 0..3 {
                let (stream, _) = listener.accept().expect("accept rpc");
                respond_to_rpc(stream);
            }
        });
        format!("http://{address}")
    }

    fn respond_to_rpc(mut stream: TcpStream) {
        let request = read_http_request(&mut stream);
        let response = if request.contains("\"eth_accounts\"") {
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": ["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"]
            })
        } else if request.contains("\"eth_sendTransaction\"") {
            assert!(request.contains("6001600055"));
            assert!(request
                .contains("0000000000000000000000000000000000000000000000000000000000000007"));
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": "0x85368076afa1f63460e6f98fe3f2a85d121c4b9c0086ed37fc20022ebea4964c"
            })
        } else if request.contains("\"eth_getTransactionReceipt\"") {
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {
                    "gasUsed": "0x5208",
                    "status": "0x1",
                    "contractAddress": "0x5fbdb2315678afecb367f032d93f642f64180aa3",
                    "logs": []
                }
            })
        } else {
            json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "unknown method"}})
        };

        let body = response.to_string();
        let http_response = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        stream.write_all(http_response.as_bytes()).expect("write");
    }

    fn read_http_request(stream: &mut TcpStream) -> String {
        let mut data = Vec::new();
        let mut buffer = [0_u8; 512];
        loop {
            let read = stream.read(&mut buffer).expect("read");
            if read == 0 {
                break;
            }
            data.extend_from_slice(&buffer[..read]);
            if let Some(header_end) = find_header_end(&data) {
                let headers = String::from_utf8_lossy(&data[..header_end]);
                let content_length = headers
                    .lines()
                    .find_map(|line| line.strip_prefix("Content-Length: "))
                    .and_then(|value| value.parse::<usize>().ok())
                    .unwrap_or(0);
                if data.len().saturating_sub(header_end + 4) >= content_length {
                    break;
                }
            }
        }
        String::from_utf8(data).expect("utf8")
    }

    fn find_header_end(data: &[u8]) -> Option<usize> {
        data.windows(4).position(|window| window == b"\r\n\r\n")
    }

    fn temp_dir(label: &str) -> std::path::PathBuf {
        let unique = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("soldb-compiler-{label}-{unique}"));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }
}
