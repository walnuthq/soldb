use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::json;
use soldb_ethdebug::{encode_function_call, event_topic, parse_event_abis};

const BALANCE_UPDATED_ABI: &str = r#"[
    {
        "type": "event",
        "name": "BalanceUpdated",
        "inputs": [
            {"name": "user", "type": "address", "indexed": true},
            {"name": "newBalance", "type": "uint256", "indexed": false}
        ]
    }
]"#;

#[test]
fn help_and_version_are_served_by_rust_cli() {
    let help = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .arg("--help")
        .output()
        .expect("run soldb help");
    assert!(help.status.success());
    let stdout = String::from_utf8(help.stdout).expect("utf8 help");
    assert!(stdout.contains("SolDB - Ethereum transaction analysis tool"));
    assert!(stdout.contains("trace"));
    assert!(stdout.contains("debug-diff"));
    assert!(stdout.contains("profile"));
    assert!(stdout.contains("simulate"));
    assert!(stdout.contains("list-events"));

    let version = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .arg("--version")
        .output()
        .expect("run soldb version");
    assert!(version.status.success());
    let stdout = String::from_utf8(version.stdout).expect("utf8 version");
    assert!(stdout.contains(concat!("soldb ", env!("CARGO_PKG_VERSION"))));
}

#[test]
fn debug_diff_compares_source_level_traces() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/debug-diff");
    let trace = fixture.join("trace.json");
    let spec = format!(
        "0x000000000000000000000000000000000000cafe:Counter:{}",
        fixture.display()
    );

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "debug-diff",
            "--reference-trace-file",
            trace.to_str().expect("trace path"),
            "--candidate-trace-file",
            trace.to_str().expect("trace path"),
            "--reference-ethdebug-dir",
            &spec,
            "--candidate-ethdebug-dir",
            &spec,
            "--json",
        ])
        .output()
        .expect("run debug diff");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("diff JSON");
    assert_eq!(report["schemaVersion"], 1);
    assert_eq!(report["equivalent"], true);
    assert_eq!(report["differenceCount"], 0);
    assert_eq!(report["reference"]["sourceSteps"], 1);
}

#[test]
fn debug_diff_fails_when_the_candidate_loses_source_steps() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/debug-diff");
    let reference_trace = fixture.join("trace.json");
    let trace = fs::read_to_string(&reference_trace).expect("read trace");
    let mut candidate = serde_json::from_str::<serde_json::Value>(&trace).expect("trace JSON");
    for step in candidate["steps"].as_array_mut().expect("trace steps") {
        step["pc"] = json!(99);
    }
    let dir = temp_dir("debug-diff");
    let candidate_trace = dir.join("candidate.json");
    fs::write(&candidate_trace, candidate.to_string()).expect("write candidate trace");
    let spec = format!(
        "0x000000000000000000000000000000000000cafe:Counter:{}",
        fixture.display()
    );

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "debug-diff",
            "--reference-trace-file",
            reference_trace.to_str().expect("trace path"),
            "--candidate-trace-file",
            candidate_trace.to_str().expect("candidate path"),
            "--reference-ethdebug-dir",
            &spec,
            "--candidate-ethdebug-dir",
            &spec,
            "--json",
        ])
        .output()
        .expect("run debug diff");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("diff JSON");
    assert_eq!(report["equivalent"], false);
    assert_eq!(report["differenceCount"], 1);
    assert_eq!(report["differences"][0]["kind"], "missing");
}

#[test]
fn debug_diff_compares_ethdebug_with_legacy_maps() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/debug-diff");
    let trace = fixture.join("trace.json");
    let legacy = temp_dir("debug-diff-legacy");
    let source =
        "contract Counter {\n    function add() external {\n        uint256 x = 1;\n    }\n}\n";
    fs::write(legacy.join("Counter.sol"), source).expect("write source");
    fs::write(
        legacy.join("combined.json"),
        json!({
            "version": "0.8.16+commit.test",
            "sourceList": ["Counter.sol"],
            "contracts": {
                "Counter.sol:Counter": {
                    "bin-runtime": "600101",
                    "srcmap-runtime": "57:13:0:i:0;57:13:0:-:0"
                }
            }
        })
        .to_string(),
    )
    .expect("write combined JSON");
    let reference_spec = format!(
        "0x000000000000000000000000000000000000cafe:Counter:{}",
        fixture.display()
    );
    let candidate_spec = format!(
        "0x000000000000000000000000000000000000cafe:Counter:{}",
        legacy.display()
    );

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "debug-diff",
            "--reference-trace-file",
            trace.to_str().expect("trace path"),
            "--candidate-trace-file",
            trace.to_str().expect("trace path"),
            "--reference-ethdebug-dir",
            &reference_spec,
            "--candidate-ethdebug-dir",
            &candidate_spec,
            "--json",
        ])
        .output()
        .expect("run debug diff");

    assert!(
        output.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("diff JSON");
    assert_eq!(report["equivalent"], true);
}

#[test]
fn run_exports_a_trace_that_debug_diff_can_read() {
    let dir = temp_dir("run-save-trace");
    let path = dir.join("trace.json");
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "run",
            "600160005260206000f3",
            "--runtime",
            "--raw-data",
            "0x",
            "--save-trace",
        ])
        .arg(&path)
        .output()
        .expect("run runtime code");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let trace = serde_json::from_slice::<soldb_core::TransactionTrace>(
        &fs::read(&path).expect("saved trace"),
    )
    .expect("raw transaction trace");
    assert!(trace.success);
    assert!(!trace.steps.is_empty());
    assert!(trace.output.ends_with("01"));
}

#[test]
fn profile_trace_file_writes_json_and_flamegraphs() {
    let fixture = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test/fixtures/profile");
    let trace = fixture.join("trace.json");
    let output_dir = temp_dir("profile-output");
    let folded = output_dir.join("profile.folded");
    let flamegraph = output_dir.join("profile.svg");
    let spec = format!(
        "0x000000000000000000000000000000000000cafe:Counter:{}",
        fixture.display()
    );

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "profile",
            "--trace-file",
            trace.to_str().expect("trace path"),
            "--ethdebug-dir",
            &spec,
            "--folded",
            folded.to_str().expect("folded path"),
            "--flamegraph",
            flamegraph.to_str().expect("flamegraph path"),
        ])
        .output()
        .expect("run profile");
    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("profile stdout");
    assert!(stdout.contains("EVM Gas Profile"));
    assert!(stdout.contains("Counter::add"));
    assert!(stdout.contains("Unmapped execution gas: 100"));
    assert!(fs::read_to_string(&folded)
        .expect("folded stacks")
        .contains("Counter::add"));
    assert!(fs::read_to_string(&flamegraph)
        .expect("flame graph")
        .contains("<svg"));

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "profile",
            "--trace-file",
            trace.to_str().expect("trace path"),
            "--ethdebug-dir",
            &spec,
            "--json",
        ])
        .output()
        .expect("run JSON profile");
    assert!(output.status.success());
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("profile JSON");
    assert_eq!(report["schemaVersion"], 1);
    assert_eq!(report["totals"]["stepGas"], 108);
    assert_eq!(report["totals"]["sourceGas"], 8);
    assert_eq!(report["functions"][0]["function"], "add");
}

#[test]
fn profile_accepts_legacy_combined_source_maps() {
    let dir = temp_dir("profile-source-map");
    let source = "contract Counter {}\n";
    fs::write(dir.join("Counter.sol"), source).expect("write source");
    fs::write(
        dir.join("combined.json"),
        json!({
            "version": "0.8.36+commit.test",
            "sourceList": ["Counter.sol"],
            "contracts": {
                "Counter.sol:Counter": {
                    "bin-runtime": "00",
                    "srcmap-runtime": format!("0:{}:0", source.len()),
                    "abi": []
                }
            }
        })
        .to_string(),
    )
    .expect("write combined JSON");
    let trace = dir.join("trace.json");
    fs::write(
        &trace,
        json!({
            "tx_hash": "0xabc",
            "from_addr": "0x1",
            "to_addr": "0x000000000000000000000000000000000000cafe",
            "value": "0x0",
            "input_data": "0x",
            "gas_used": 7,
            "output": "0x",
            "success": true,
            "error": null,
            "debug_trace_available": true,
            "contract_address": null,
            "backend": "replay",
            "steps": [{
                "pc": 0,
                "op": "STOP",
                "gas": 7,
                "gas_cost": 7,
                "depth": 0,
                "stack": [],
                "memory": null,
                "storage": null,
                "error": null
            }]
        })
        .to_string(),
    )
    .expect("write trace");
    let spec = format!(
        "0x000000000000000000000000000000000000cafe:Counter:{}",
        dir.display()
    );

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "profile",
            "--trace-file",
            trace.to_str().expect("trace path"),
            "--ethdebug-dir",
            &spec,
            "--json",
        ])
        .output()
        .expect("run source-map profile");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).expect("profile JSON");
    assert_eq!(report["totals"]["sourceGas"], 7);
    assert_eq!(report["sourceLines"][0]["source"], "Counter.sol");
    assert_eq!(report["sourceLines"][0]["line"], 1);
    assert_eq!(report["functions"][0]["function"], "<contract>");
}

#[test]
fn profile_json_reports_invalid_trace_files_once() {
    let dir = temp_dir("profile-invalid");
    let trace = dir.join("trace.json");
    fs::write(&trace, "not JSON").expect("write invalid trace");

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "profile",
            "--trace-file",
            trace.to_str().expect("trace path"),
            "--json",
        ])
        .output()
        .expect("run profile");

    assert_eq!(output.status.code(), Some(2));
    assert!(output.stderr.is_empty());
    let error: serde_json::Value = serde_json::from_slice(&output.stdout).expect("error JSON");
    assert_eq!(error["error"], true);
    assert_eq!(error["type"], "ProfileError");
    assert!(error["message"]
        .as_str()
        .expect("error message")
        .contains("invalid transaction trace"));
}

#[test]
fn missing_command_reports_clap_usage_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .output()
        .expect("run soldb without command");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("Usage:"));
    assert!(stderr.contains("<COMMAND>"));
}

#[test]
fn bridge_invalid_host_reports_start_error() {
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "bridge",
            "--host",
            "999.999.999.999",
            "--port",
            "8765",
            "--json",
        ])
        .output()
        .expect("run soldb");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("Error starting bridge server:"));
}

#[test]
fn info_resources_json_reads_ethdebug_resources() {
    let dir = temp_dir("info-resources");
    fs::write(
        dir.join("ethdebug.json"),
        json!({
            "compilation": {
                "id": "compilation-1",
                "compiler": {"name": "solc", "version": "0.8.31+commit.test"},
                "sources": [
                    {
                        "id": 0,
                        "path": "Counter.sol",
                        "contents": "contract Counter {}",
                        "language": "Solidity"
                    }
                ]
            },
            "types": {},
            "pointers": {}
        })
        .to_string(),
    )
    .expect("write ethdebug resources");

    let spec = format!("0x2:Counter:{}", dir.display());
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["info", "resources", "--ethdebug-dir", &spec, "--json"])
        .output()
        .expect("run soldb info resources");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let value: serde_json::Value = serde_json::from_str(&stdout).expect("resources json");
    assert_eq!(value["contracts"][0]["name"], "Counter");
    assert_eq!(
        value["contracts"][0]["resources"]["compilation"]["compiler"]["name"],
        "solc"
    );
    assert_eq!(
        value["contracts"][0]["resources"]["compilation"]["sources"][0]["contents"],
        "contract Counter {}"
    );
    assert_eq!(value["contracts"][0]["resources"]["types"], json!({}));
    assert_eq!(value["contracts"][0]["resources"]["pointers"], json!({}));
}

#[test]
fn info_resources_reads_separate_compilation() {
    let dir = temp_dir("info-resources-separate");
    let resources = json!({"types": {}, "pointers": {}});
    let compilation = json!({
        "compiler": {"name": "solc", "version": "0.8.38+commit.test"},
        "sources": [{"id": 0, "path": "Counter.sol", "contents": "contract Counter {}"}]
    });
    fs::write(dir.join("ethdebug_resources.json"), resources.to_string()).expect("resources");
    fs::write(
        dir.join("ethdebug_compilation.json"),
        compilation.to_string(),
    )
    .expect("compilation");
    let spec = format!("0x2:Counter:{}", dir.display());
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["info", "resources", "--ethdebug-dir", &spec, "--json"])
        .output()
        .expect("info resources");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&output.stdout).expect("JSON");
    assert_eq!(value["contracts"][0]["resources"], resources);
    assert_eq!(value["contracts"][0]["compilation"], compilation);

    fs::remove_file(dir.join("ethdebug_compilation.json")).expect("remove compilation");
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["info", "resources", "--ethdebug-dir", &spec])
        .output()
        .expect("resources without compilation");
    assert!(output.status.success());
    assert!(String::from_utf8_lossy(&output.stdout)
        .contains("Sources: unavailable (no compilation record)"));
}

#[test]
fn trace_raw_prints_instruction_table() {
    let rpc_url = start_rpc_server(3);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "trace",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            "0x2:TestContract:out",
            "--raw",
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Loading transaction"));
    assert!(stdout.contains("Contract: TestContract"));
    assert!(stdout.contains("Execution trace"));
    assert!(stdout.contains("Step | PC"));
    assert!(stdout.contains("PUSH1"));
    assert!(stdout.contains("MSTORE"));
    assert!(stdout.contains("CALLDATASIZE"));
}

#[test]
fn trace_summary_prints_status_and_step_count() {
    let rpc_url = start_rpc_server(3);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["trace", "0xabc", "--rpc", &rpc_url])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Transaction 0xabc"));
    assert!(stdout.contains("Status: SUCCESS"));
    assert!(stdout.contains("Gas used: 21000"));
    assert!(stdout.contains("Steps: 4"));
}

#[test]
fn trace_summary_prints_decoded_event_lines() {
    let rpc_url = start_rpc_server(3);
    let (_abi_dir, ethdebug_spec) = write_function_abi(
        "TestContract",
        r#"[{"type":"event","name":"CounterIncremented","inputs":[{"name":"newValue","type":"uint256","indexed":false}]}]"#,
    );
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "trace",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &ethdebug_spec,
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("TestContract::CounterIncremented(newValue = 4) [event]"));
    assert!(!stdout.contains("Artifacts:"));
}

#[test]
fn trace_shows_an_event_the_receipt_dropped_where_a_caught_call_emitted_it() {
    let rpc_url = start_caught_revert_rpc_server();
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "trace",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--backend",
            "debug-rpc",
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    // Each event: its indent, its topic, and whether it is marked as undone.
    let events = stdout
        .lines()
        .filter(|line| line.contains("[event]"))
        .map(|line| {
            let indent = line.len() - line.trim_start().len();
            let topic = [CAUGHT_PAID, CAUGHT_SENT, CAUGHT_CAUGHT]
                .into_iter()
                .find(|topic| line.contains(*topic))
                .unwrap_or_else(|| panic!("unexpected event line: {line}"));
            (indent, topic, line.ends_with("(reverted)"))
        })
        .collect::<Vec<_>>();
    // The receipt keeps the two logs of the caller; the callee's, which its revert undid,
    // is read off the recording, in the callee's frame.
    assert_eq!(
        events,
        [
            (2, CAUGHT_PAID, false),
            (4, CAUGHT_SENT, true),
            (2, CAUGHT_CAUGHT, false)
        ],
        "stdout: {stdout}"
    );
}

#[test]
fn trace_interactive_accepts_repl_commands() {
    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb")).args([
            "trace",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--interactive",
        ]),
        "nexti\nbreak 3\ncontinue\nq\n",
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Loaded trace with 4 steps"));
    assert!(stdout.contains("step 1/3, pc 2, MSTORE, gas 97"));
    assert!(stdout.contains("Breakpoint #1 set at PC 3"));
    assert!(stdout.contains("Breakpoint #1 hit at step 2, PC 3"));
    assert!(stdout.contains("Exiting debugger."));
}

#[test]
fn a_session_starts_with_the_commands_of_its_init_file() {
    let dir = temp_dir("init-file");
    fs::write(
        dir.join(".soldbinit"),
        "# Token amounts\ntype format add -f decimals:6 --var balances\n\ntype format add -f nope uint256\nquit\n",
    )
    .expect("write .soldbinit");
    let named = dir.join("formats.soldb");
    fs::write(
        &named,
        "type summary add -s \"${var} USDC\" --var balances\n",
    )
    .expect("write the named init file");

    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb"))
            .current_dir(&dir)
            .args(["trace", "0xabc", "--rpc", &rpc_url, "--interactive"]),
        "type format list\nq\n",
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(output.status.success(), "stderr: {stderr}");
    assert!(
        stdout.contains("Read 2 commands from `.soldbinit`"),
        "{stdout}"
    );
    assert!(
        stdout.contains("#1 decimals:6 for --var balances"),
        "{stdout}"
    );
    assert!(!stdout.contains("Format #1 added"), "{stdout}");
    assert!(
        stderr.contains(".soldbinit:4: Cannot add the format: unknown format `nope`"),
        "{stderr}"
    );
    assert!(
        stderr.contains(".soldbinit:5: `quit` does not run from an init file"),
        "{stderr}"
    );

    // `--init` names another file instead, and `--no-init` reads none.
    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb"))
            .current_dir(&dir)
            .args([
                "trace",
                "0xabc",
                "--rpc",
                &rpc_url,
                "--interactive",
                "--init",
                named.to_str().expect("utf8 path"),
            ]),
        "type format list\ntype summary list\nq\n",
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(output.status.success());
    assert!(stdout.contains("No format set"), "{stdout}");
    assert!(
        stdout.contains(r#"#1 "${var} USDC" for --var balances"#),
        "{stdout}"
    );

    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb"))
            .current_dir(&dir)
            .args([
                "trace",
                "0xabc",
                "--rpc",
                &rpc_url,
                "--interactive",
                "--no-init",
            ]),
        "type format list\nq\n",
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(output.status.success());
    assert!(!stdout.contains(".soldbinit"), "{stdout}");
    assert!(stdout.contains("No format set"), "{stdout}");

    // A file `--init` names has to be there.
    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb"))
            .current_dir(&dir)
            .args([
                "trace",
                "0xabc",
                "--rpc",
                &rpc_url,
                "-i",
                "--init",
                "missing.soldb",
            ]),
        "q\n",
    );
    assert_eq!(output.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("cannot read the init file `missing.soldb`"));
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn trace_interactive_accepts_source_line_breakpoints() {
    let (_dir, spec) = write_source_breakpoint_debug_dir();
    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb")).args([
            "trace",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &spec,
            "--interactive",
        ]),
        "break Counter.sol:3\ncontinue\nclear Counter.sol:3\nq\n",
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Breakpoint #1 set at Counter.sol:3"));
    assert!(stdout.contains("Breakpoint #1 hit at step 2, Counter.sol:3"));
    assert!(stdout.contains("Counter.sol:3"));
    assert!(stdout.contains("Breakpoint #1 cleared at Counter.sol:3"));
}

#[test]
fn trace_interactive_prints_ethdebug_resources() {
    let (_dir, spec) = write_source_breakpoint_debug_dir();
    let rpc_url = start_rpc_server(3);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb")).args([
            "trace",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &spec,
            "--interactive",
        ]),
        "info resources\ninfo resources --json\nq\n",
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Contract: Counter"));
    assert!(stdout.contains("Compiler: solc 0.8.31+commit.test"));
    assert!(stdout.contains("Sources: 1"));
    assert!(stdout.contains("\"resources\""));
    assert!(stdout.contains("\"types\": {}"));
    assert!(stdout.contains("\"pointers\": {}"));
}

#[test]
fn simulate_interactive_accepts_repl_commands() {
    let rpc_url = start_rpc_server(1);
    let output = run_with_stdin(
        Command::new(env!("CARGO_BIN_EXE_soldb")).args([
            "simulate",
            "0x2",
            "--from",
            "0x1",
            "--rpc",
            &rpc_url,
            "--raw-data",
            "0x7cf5dab00000000000000000000000000000000000000000000000000000000000000004",
            "--interactive",
        ]),
        "nexti\nmode asm\nq\n",
    );

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Loaded trace with 3 steps"));
    assert!(stdout.contains("step 1/2, pc 1, CALLDATASIZE, gas 97"));
    assert!(
        !stdout.contains("soldb>"),
        "no prompt is echoed to a pipe: {stdout}"
    );
    assert!(stdout.contains("Mode: asm"));
    assert!(stdout.contains("Exiting debugger."));
}

#[test]
fn simulate_summary_encodes_dynamic_array_abi_call() {
    let rpc_url = start_rpc_server(1);
    let trace = temp_dir("array-call").join("call.trace");
    let expected_input =
        encode_function_call("set(uint256[])", &["[1,2,3]".to_owned()]).expect("calldata");
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "simulate",
            "0x2",
            "set(uint256[])",
            "[1,2,3]",
            "--from",
            "0x1",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            "0x2:TestContract:out",
            "--save-trace",
            trace.to_str().expect("path"),
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Status: SUCCESS"), "{stdout}");
    // The saved trace carries the encoded call.
    let saved: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&trace).expect("saved trace"))
            .expect("trace json");
    assert_eq!(saved["input_data"], expected_input);
    assert!(saved["steps"]
        .as_array()
        .is_some_and(|steps| !steps.is_empty()));
}

#[test]
fn json_outside_a_session_is_refused() {
    let rpc_url = start_rpc_server(3);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["trace", "0xabc", "--rpc", &rpc_url, "--json"])
        .output()
        .expect("run soldb");
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("`--json` formats the answers of a debugging session"),
        "{stderr}"
    );
    // With a session it answers one JSON object per line.
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "trace", "0xabc", "--rpc", &rpc_url, "--json", "-x", "nexti", "--batch",
        ])
        .output()
        .expect("run soldb");
    assert!(output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let kinds = stdout
        .lines()
        .map(|line| {
            serde_json::from_str::<serde_json::Value>(line).expect("json line")["kind"].clone()
        })
        .collect::<Vec<_>>();
    assert_eq!(kinds, ["loaded", "stop", "stop"]);
}

#[test]
#[cfg(unix)]
fn compile_verify_version_json_uses_rust_compiler_path() {
    let temp = temp_dir("compile-version");
    let solc = fake_solc(&temp);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "compile",
            "--verify-version",
            "--solc-path",
            &solc.to_string_lossy(),
            "--json",
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("\"supported\": true"));
    assert!(stdout.contains("\"version\": \"0.8.31\""));
}

#[test]
#[cfg(unix)]
fn compile_solidity_contract_writes_ethdebug_outputs() {
    let temp = temp_dir("compile-contract");
    let solc = fake_solc(&temp);
    let contract = temp.join("Counter.sol");
    fs::write(&contract, "contract Counter {}").expect("write contract");
    let out = temp.join("out");
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "compile",
            &contract.to_string_lossy(),
            "--solc-path",
            &solc.to_string_lossy(),
            "--output-dir",
            &out.to_string_lossy(),
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("ETHDebug compilation successful"));
    assert!(out.join("Counter.abi").exists());
    assert!(out.join("Counter.bin").exists());
    assert!(out.join("Counter_ethdebug.json").exists());
}

#[test]
#[cfg(unix)]
fn simulate_auto_deploys_solidity_file_before_trace_call() {
    let temp = temp_dir("simulate-auto-deploy");
    let solc = fake_solc(&temp);
    let contract = temp.join("Counter.sol");
    fs::write(
        &contract,
        "contract Counter { function set(uint256 n) public {} }",
    )
    .expect("write contract");
    let out = temp.join("out");
    let rpc_url = start_auto_deploy_rpc_server();

    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "simulate",
            "--from",
            "0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266",
            &contract.to_string_lossy(),
            "set(uint256)",
            "7",
            "--rpc-url",
            &rpc_url,
            "--solc-path",
            &solc.to_string_lossy(),
            "--output-dir",
            &out.to_string_lossy(),
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Deployed Counter at 0x5fbdb2315678afecb367f032d93f642f64180aa3"));
    assert!(stdout.contains("Contract: Counter"));
    assert!(out.join("deployment.json").exists());
}

#[test]
fn simulate_raw_data_prints_call_summary() {
    let rpc_url = start_rpc_server(1);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "simulate",
            "0x2",
            "--from",
            "0x1",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            "0x2:TestContract:out",
            "--raw-data",
            "0x7cf5dab00000000000000000000000000000000000000000000000000000000000000004",
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Contract: TestContract"));
    assert!(stdout.contains("Gas used: 42000"));
    assert!(stdout.contains("Call Stack:"));
    assert!(stdout.contains("#0 TestContract::runtime_dispatcher"));
    assert!(!stdout.contains("#1 increment"));
    assert!(!stdout.contains("increment2 [internal]"));
    assert!(!stdout.contains("increment3 [internal]"));
    assert!(stdout.contains("Use --raw flag to see detailed instruction trace"));
}

#[test]
fn simulate_abi_call_prints_call_summary() {
    let rpc_url = start_rpc_server(1);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "simulate",
            "0x2",
            "increment(uint256)",
            "4",
            "--from",
            "0x1",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            "0x2:TestContract:out",
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Contract: TestContract"));
    assert!(stdout.contains("#1 increment(uint256 arg0 = 4)"));
    assert!(!stdout.contains("increment2 [internal]"));
    assert!(!stdout.contains("increment3 [internal]"));
}

#[test]
fn simulate_summary_prints_raw_word_for_unsupported_abi_arg() {
    let rpc_url = start_rpc_server(1);
    let (_abi_dir, ethdebug_spec) = write_function_abi(
        "TestContract",
        r#"[{"type":"function","name":"set","inputs":[{"name":"value","type":"string"}]}]"#,
    );
    let calldata = encode_function_call("set(string)", &["hi".to_owned()]).expect("calldata");
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "simulate",
            "0x2",
            "--from",
            "0x1",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &ethdebug_spec,
            "--raw-data",
            &calldata,
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Contract: TestContract"));
    assert!(stdout.contains("#1 set(string value = hi)"), "{stdout}");
}

#[test]
fn simulate_raw_prints_instruction_table() {
    let rpc_url = start_rpc_server(1);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "simulate",
            "0x2",
            "--from",
            "0x1",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            "0x2:TestContract:out",
            "--raw-data",
            "0x7cf5dab00000000000000000000000000000000000000000000000000000000000000004",
            "--raw",
        ])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Simulating call to 0x2"));
    assert!(stdout.contains("Contract: TestContract"));
    assert!(stdout.contains("Execution trace"));
    assert!(stdout.contains("Step | PC"));
    assert!(stdout.contains("CALLDATASIZE"));
}

#[test]
fn simulate_abi_call_validates_argument_count_before_rpc() {
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["simulate", "0x2", "increment(uint256)", "--from", "0x1"])
        .output()
        .expect("run soldb");

    assert!(!output.status.success());
    let stderr = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr.contains("Function increment(uint256) expects 1 arguments, got 0"));
}

#[test]
fn list_events_prints_raw_receipt_logs() {
    let rpc_url = start_rpc_server(1);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["list-events", "0xabc", "--rpc", &rpc_url])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Events emitted in Transaction:"));
    assert!(stdout.contains("Event #1: Contract Address: 0x2"));
    assert!(stdout
        .contains("topic: 0x3cf8b50771c17d723f2cb711ca7dadde485b222e13c84ba0730a14093fad6d5c"));
    assert!(
        stdout.contains("data: 0x0000000000000000000000000000000000000000000000000000000000000004")
    );
}

#[test]
fn list_events_json_prints_receipt_logs() {
    let rpc_url = start_rpc_server(1);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["list-events", "0xabc", "--rpc", &rpc_url, "--json-events"])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("\"transaction_hash\": \"0xabc\""));
    assert!(stdout.contains("\"events\""));
    assert!(stdout.contains("\"index\": 0"));
    assert!(stdout.contains("\"address\": \"0x2\""));
    assert!(stdout.contains(
        "\"signature\": \"0x3cf8b50771c17d723f2cb711ca7dadde485b222e13c84ba0730a14093fad6d5c\""
    ));
    assert!(stdout.contains("\"total_events\": 3"));
}

#[test]
fn list_events_decodes_known_abi_logs() {
    let (abi_dir, ethdebug_spec) = write_balance_updated_abi();
    let rpc_url = start_decoded_event_rpc_server();
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "list-events",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &ethdebug_spec,
            "--multi-contract",
        ])
        .output()
        .expect("run soldb");
    fs::remove_dir_all(abi_dir).ok();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Event #1: TestContract::BalanceUpdated(address,uint256)"));
    assert!(stdout.contains("user: 0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266 (address)"));
    assert!(stdout.contains("newBalance: 99 (uint256)"));
}

#[test]
fn list_events_json_decodes_known_abi_logs() {
    let (abi_dir, ethdebug_spec) = write_balance_updated_abi();
    let rpc_url = start_decoded_event_rpc_server();
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "list-events",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &ethdebug_spec,
            "--multi-contract",
            "--json-events",
        ])
        .output()
        .expect("run soldb");
    fs::remove_dir_all(abi_dir).ok();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("\"event\": \"BalanceUpdated\""));
    assert!(stdout.contains("\"signature\": \"BalanceUpdated(address,uint256)\""));
    assert!(stdout.contains("\"contract_name\": \"TestContract\""));
    assert!(stdout.contains("\"name\": \"user\""));
    assert!(stdout.contains("\"value\": \"0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266\""));
    assert!(stdout.contains("\"name\": \"newBalance\""));
    assert!(stdout.contains("\"value\": 99"));
    assert!(stdout.contains("\"total_events\": 1"));
}

#[test]
fn list_events_decodes_abi_from_deployment_json_path() {
    let abi_dir = write_balance_updated_deployment_dir();
    let rpc_url = start_decoded_event_rpc_server();
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "list-events",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--ethdebug-dir",
            &abi_dir.to_string_lossy(),
        ])
        .output()
        .expect("run soldb");
    fs::remove_dir_all(abi_dir).ok();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Event #1: TestContract::BalanceUpdated(address,uint256)"));
    assert!(stdout.contains("newBalance: 99 (uint256)"));
}

#[test]
fn list_events_decodes_abi_from_contract_mapping_file() {
    let (abi_dir, mapping_file) = write_balance_updated_contract_mapping();
    let rpc_url = start_decoded_event_rpc_server();
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args([
            "list-events",
            "0xabc",
            "--rpc",
            &rpc_url,
            "--contracts",
            &mapping_file.to_string_lossy(),
            "--json-events",
        ])
        .output()
        .expect("run soldb");
    fs::remove_dir_all(abi_dir).ok();

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("\"contract_name\": \"TestContract\""));
    assert!(stdout.contains("\"signature\": \"BalanceUpdated(address,uint256)\""));
    assert!(stdout.contains("\"value\": 99"));
}

#[test]
fn list_contracts_reports_no_contract_calls() {
    let rpc_url = start_rpc_server(3);
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["list-contracts", "0xabc", "--rpc", &rpc_url])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    assert!(stdout.contains("Looking for contracts in transaction: 0xabc"));
    assert!(stdout.contains("Contracts detected in transaction:"));
    assert!(stdout.contains("No contract calls detected in this transaction."));
}

#[test]
fn list_contracts_prints_call_targets() {
    let rpc_url = start_contract_call_rpc_server();
    let output = Command::new(env!("CARGO_BIN_EXE_soldb"))
        .args(["list-contracts", "0xabc", "--rpc", &rpc_url])
        .output()
        .expect("run soldb");

    assert!(
        output.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).expect("utf8 stdout");
    let expected_address = format!("Contract Address: 0x{}aa", "0".repeat(38));
    assert!(stdout.contains(&expected_address));
    assert!(stdout.contains("Gas: 90"));
    assert!(!stdout.contains("No contract calls detected"));
}

fn start_contract_call_rpc_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc server");
    let address = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for _ in 0..3 {
            let (stream, _) = listener.accept().expect("accept rpc request");
            respond_to_contract_call_rpc_request(stream);
        }
    });
    format!("http://{address}")
}

fn run_with_stdin(command: &mut Command, input: &str) -> std::process::Output {
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn soldb");
    child
        .stdin
        .as_mut()
        .expect("stdin")
        .write_all(input.as_bytes())
        .expect("write stdin");
    child.wait_with_output().expect("wait for soldb")
}

/// A transaction to `0x2` that emits, calls `0x3`, which emits and reverts, catches the
/// revert, and emits again. The receipt has the caller's two logs only.
fn start_caught_revert_rpc_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc server");
    let address = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for stream in listener.incoming() {
            respond_to_caught_revert_rpc_request(stream.expect("accept rpc request"));
        }
    });
    format!("http://{address}")
}

fn start_decoded_event_rpc_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc server");
    let address = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        let (stream, _) = listener.accept().expect("accept rpc request");
        respond_to_decoded_event_rpc_request(stream);
    });
    format!("http://{address}")
}

fn start_rpc_server(request_count: usize) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc server");
    let address = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for _ in 0..request_count {
            let (stream, _) = listener.accept().expect("accept rpc request");
            respond_to_rpc_request(stream);
        }
    });
    format!("http://{address}")
}

#[cfg(unix)]
fn start_auto_deploy_rpc_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind rpc server");
    let address = listener.local_addr().expect("local addr");
    thread::spawn(move || {
        for _ in 0..4 {
            let (stream, _) = listener.accept().expect("accept rpc request");
            respond_to_auto_deploy_rpc_request(stream);
        }
    });
    format!("http://{address}")
}

fn respond_to_rpc_request(mut stream: TcpStream) {
    let request = read_http_request(&mut stream);
    let response = if request.contains("\"eth_getTransactionByHash\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": "0xabc",
                "from": "0x1",
                "to": "0x2",
                "value": "0x0",
                "input": "0x1234"
            }
        })
    } else if request.contains("\"eth_getTransactionReceipt\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "gasUsed": "0x5208",
                "status": "0x1",
                "contractAddress": null,
                "logs": [
                    event_log("0x2", "04"),
                    event_log("0x2", "05"),
                    event_log("0x2", "06")
                ]
            }
        })
    } else if request.contains("\"debug_traceTransaction\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "returnValue": "",
                "structLogs": [
                    {"pc": 0, "op": "PUSH1", "gas": 100, "gasCost": 3, "depth": 0, "stack": []},
                    {"pc": 2, "op": "MSTORE", "gas": 97, "gasCost": 3, "depth": 0, "memory": ["aa", "bb"]},
                    {"pc": 3, "op": "CALLDATASIZE", "gas": 94, "gasCost": 2, "depth": 0, "stack": ["0x01"]},
                    {"pc": 4, "op": "STOP", "gas": 92, "gasCost": 0, "depth": 0}
                ]
            }
        })
    } else if request.contains("\"debug_traceCall\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "gas": 42000,
                "returnValue": "",
                "failed": false,
                "structLogs": [
                    {"pc": 0, "op": "PUSH1", "gas": 100, "gasCost": 3, "depth": 0, "stack": []},
                    {"pc": 1, "op": "CALLDATASIZE", "gas": 97, "gasCost": 2, "depth": 0, "stack": ["0x01"]},
                    {"pc": 2, "op": "STOP", "gas": 95, "gasCost": 0, "depth": 0}
                ]
            }
        })
    } else {
        json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "unknown method"}})
    };

    write_json_response(&mut stream, &response);
}

#[cfg(unix)]
fn respond_to_auto_deploy_rpc_request(mut stream: TcpStream) {
    let request = read_http_request(&mut stream);
    let response = if request.contains("\"eth_accounts\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": ["0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266"]
        })
    } else if request.contains("\"eth_sendTransaction\"") {
        assert!(request.contains("6001600055"));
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
    } else if request.contains("\"debug_traceCall\"") {
        let expected_input =
            encode_function_call("set(uint256)", &["7".to_owned()]).expect("calldata");
        assert!(request.contains("0x5fbdb2315678afecb367f032d93f642f64180aa3"));
        assert!(request.contains(&expected_input));
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "gas": 42000,
                "returnValue": "",
                "failed": false,
                "structLogs": [
                    {"pc": 0, "op": "PUSH1", "gas": 100, "gasCost": 3, "depth": 0, "stack": []},
                    {"pc": 1, "op": "STOP", "gas": 97, "gasCost": 0, "depth": 0}
                ]
            }
        })
    } else {
        json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "unknown method"}})
    };

    write_json_response(&mut stream, &response);
}

fn respond_to_decoded_event_rpc_request(mut stream: TcpStream) {
    let request = read_http_request(&mut stream);
    let response = if request.contains("\"eth_getTransactionReceipt\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "gasUsed": "0x5208",
                "status": "0x1",
                "contractAddress": null,
                "transactionHash": "0xabc",
                "logs": [
                    decoded_balance_updated_log()
                ]
            }
        })
    } else {
        json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "unknown method"}})
    };

    write_json_response(&mut stream, &response);
}

const CAUGHT_PAID: &str = "0x00000000000000000000000000000000000000000000000000000000000000a1";
const CAUGHT_SENT: &str = "0x00000000000000000000000000000000000000000000000000000000000000b2";
const CAUGHT_CAUGHT: &str = "0x00000000000000000000000000000000000000000000000000000000000000c3";

fn respond_to_caught_revert_rpc_request(mut stream: TcpStream) {
    let request = read_http_request(&mut stream);
    let log = |topic: &str| json!({"address": "0x2", "topics": [topic], "data": "0x"});
    // LOG1 pops offset, size, and topic from the top; `structLogs` lists the stack bottom first.
    let log_step = |pc: u64, depth: u64, topic: &str| {
        json!({"pc": pc, "op": "LOG1", "gas": 90, "gasCost": 750, "depth": depth,
               "stack": [topic, "0x0", "0x0"], "memory": ["0".repeat(64)]})
    };
    let result = if request.contains("\"eth_getTransactionByHash\"") {
        json!({"hash": "0xabc", "from": "0x1", "to": "0x2", "value": "0x0", "input": "0x"})
    } else if request.contains("\"eth_getTransactionReceipt\"") {
        json!({
            "gasUsed": "0x5208",
            "status": "0x1",
            "contractAddress": null,
            "logs": [log(CAUGHT_PAID), log(CAUGHT_CAUGHT)]
        })
    } else if request.contains("\"debug_traceTransaction\"") {
        json!({
            "returnValue": "",
            "structLogs": [
                log_step(0, 1, CAUGHT_PAID),
                {"pc": 1, "op": "CALL", "gas": 90, "gasCost": 100, "depth": 1,
                 "stack": ["0x0", "0x0", "0x0", "0x0", "0x0", "0x3", "0xffff"]},
                log_step(0, 2, CAUGHT_SENT),
                {"pc": 1, "op": "REVERT", "gas": 80, "gasCost": 0, "depth": 2,
                 "stack": ["0x0", "0x0"]},
                log_step(2, 1, CAUGHT_CAUGHT),
                {"pc": 3, "op": "STOP", "gas": 70, "gasCost": 0, "depth": 1}
            ]
        })
    } else {
        write_json_response(
            &mut stream,
            &json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "unknown method"}}),
        );
        return;
    };
    write_json_response(
        &mut stream,
        &json!({"jsonrpc": "2.0", "id": 1, "result": result}),
    );
}

fn respond_to_contract_call_rpc_request(mut stream: TcpStream) {
    let request = read_http_request(&mut stream);
    let call_target = format!("0x{}aa", "0".repeat(62));
    let response = if request.contains("\"eth_getTransactionByHash\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "hash": "0xabc",
                "from": "0x1",
                "to": "0x2",
                "value": "0x0",
                "input": "0x1234"
            }
        })
    } else if request.contains("\"eth_getTransactionReceipt\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "gasUsed": "0x5208",
                "status": "0x1",
                "contractAddress": null,
                "logs": []
            }
        })
    } else if request.contains("\"debug_traceTransaction\"") {
        json!({
            "jsonrpc": "2.0",
            "id": 1,
            "result": {
                "returnValue": "",
                "structLogs": [
                    {
                        "pc": 0,
                        "op": "CALL",
                        "gas": 90,
                        "gasCost": 700,
                        "depth": 0,
                        "stack": ["0x0", call_target, "0x0"]
                    },
                    {"pc": 1, "op": "STOP", "gas": 0, "gasCost": 0, "depth": 0}
                ]
            }
        })
    } else {
        json!({"jsonrpc": "2.0", "id": 1, "error": {"message": "unknown method"}})
    };

    write_json_response(&mut stream, &response);
}

fn write_json_response(stream: &mut TcpStream, response: &serde_json::Value) {
    let body = response.to_string();
    let http_response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    stream
        .write_all(http_response.as_bytes())
        .expect("write response");
}

fn event_log(address: &str, data_suffix: &str) -> serde_json::Value {
    json!({
        "address": address,
        "topics": ["0x3cf8b50771c17d723f2cb711ca7dadde485b222e13c84ba0730a14093fad6d5c"],
        "data": format!("0x{}{}", "0".repeat(62), data_suffix),
    })
}

fn decoded_balance_updated_log() -> serde_json::Value {
    json!({
        "address": "0x2",
        "topics": [
            balance_updated_topic(),
            format!("0x{}f39fd6e51aad88f6f4ce6ab8827279cfffb92266", "0".repeat(24))
        ],
        "data": format!("0x{:064x}", 99),
    })
}

fn write_balance_updated_abi() -> (PathBuf, String) {
    let dir = temp_dir("abi");
    fs::write(dir.join("TestContract.abi"), BALANCE_UPDATED_ABI).expect("write abi");
    let spec = format!("0x2:TestContract:{}", dir.display());
    (dir, spec)
}

fn write_function_abi(contract_name: &str, abi: &str) -> (PathBuf, String) {
    let dir = temp_dir("function-abi");
    fs::write(dir.join(format!("{contract_name}.abi")), abi).expect("write abi");
    let spec = format!("0x2:{contract_name}:{}", dir.display());
    (dir, spec)
}

fn write_source_breakpoint_debug_dir() -> (PathBuf, String) {
    let dir = temp_dir("source-breakpoint");
    let source =
        "contract Counter {\n    function increment() public {\n        value += 1;\n    }\n}\n";
    let line_offset = source.find("value += 1").expect("source line offset");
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
    .expect("write ethdebug metadata");
    fs::write(
        dir.join("Counter_ethdebug-runtime.json"),
        json!({
            "instructions": [
                {
                    "offset": 0,
                    "operation": {"mnemonic": "PUSH1"},
                    "context": {"code": {"source": {"id": 0}, "range": {"offset": 0, "length": 8}}}
                },
                {
                    "offset": 2,
                    "operation": {"mnemonic": "MSTORE"},
                    "context": {"code": {"source": {"id": 0}, "range": {"offset": 19, "length": 10}}}
                },
                {
                    "offset": 3,
                    "operation": {"mnemonic": "CALLDATASIZE"},
                    "context": {"code": {"source": {"id": 0}, "range": {"offset": line_offset, "length": 10}}}
                },
                {
                    "offset": 4,
                    "operation": {"mnemonic": "STOP"},
                    "context": {"code": {"source": {"id": 0}, "range": {"offset": source.len() - 2, "length": 1}}}
                }
            ]
        })
        .to_string(),
    )
    .expect("write runtime ethdebug");
    let spec = format!("0x2:Counter:{}", dir.display());
    (dir, spec)
}

fn write_balance_updated_deployment_dir() -> PathBuf {
    let dir = temp_dir("deployment-abi");
    fs::write(dir.join("TestContract.abi"), BALANCE_UPDATED_ABI).expect("write abi");
    fs::write(
        dir.join("deployment.json"),
        json!({
            "address": "0x2",
            "contract": "TestContract",
            "ethdebug": {"enabled": true}
        })
        .to_string(),
    )
    .expect("write deployment");
    dir
}

fn write_balance_updated_contract_mapping() -> (PathBuf, PathBuf) {
    let dir = temp_dir("contracts-mapping");
    let debug_dir = dir.join("debug");
    fs::create_dir_all(&debug_dir).expect("create debug dir");
    fs::write(debug_dir.join("TestContract.abi"), BALANCE_UPDATED_ABI).expect("write abi");
    let mapping_file = dir.join("contracts.json");
    fs::write(
        &mapping_file,
        json!({
            "contracts": [
                {
                    "address": "0x2",
                    "name": "TestContract",
                    "debug_dir": "debug"
                }
            ]
        })
        .to_string(),
    )
    .expect("write mapping");
    (dir, mapping_file)
}

fn balance_updated_topic() -> String {
    let event = parse_event_abis(BALANCE_UPDATED_ABI)
        .expect("parse abi")
        .remove(0);
    event_topic(&event)
}

#[cfg(unix)]
fn fake_solc(root: &std::path::Path) -> std::path::PathBuf {
    use std::os::unix::fs::PermissionsExt;

    let path = root.join("solc");
    let script = r#"#!/bin/sh
if [ "$1" = "--version" ]; then
  echo "solc, the solidity compiler"
  echo "Version: 0.8.31+commit.test"
  exit 0
fi
out=""
prev=""
for arg in "$@"; do
  if [ "$prev" = "-o" ]; then
    out="$arg"
  fi
  prev="$arg"
done
mkdir -p "$out"
cat > "$out/ethdebug.json" <<'EOF'
{"version":1}
EOF
cat > "$out/Counter.abi" <<'EOF'
[{"type":"function","name":"set","inputs":[{"name":"n","type":"uint256"}]}]
EOF
cat > "$out/Counter.bin" <<'EOF'
6001600055
EOF
cat > "$out/Counter_ethdebug.json" <<'EOF'
{"contract":"Counter"}
EOF
cat > "$out/Counter_ethdebug-runtime.json" <<'EOF'
{"contract":"Counter"}
EOF
"#;
    fs::write(&path, script).expect("write fake solc");
    let mut permissions = fs::metadata(&path).expect("metadata").permissions();
    permissions.set_mode(0o755);
    fs::set_permissions(&path, permissions).expect("chmod");
    path
}

fn temp_dir(label: &str) -> PathBuf {
    // Tests run in parallel and two can read the clock in the same tick, so a counter
    // keeps the directories apart; one test removing a directory another is using looked
    // like a flaky decoder.
    static COUNTER: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
    let unique = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system time")
        .as_nanos();
    let sequence = COUNTER.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "soldb-cli-{label}-{}-{unique}-{sequence}",
        std::process::id()
    ));
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn read_http_request(stream: &mut TcpStream) -> String {
    let mut data = Vec::new();
    let mut buffer = [0_u8; 512];
    loop {
        let read = stream.read(&mut buffer).expect("read request");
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
            let body_len = data.len().saturating_sub(header_end + 4);
            if body_len >= content_length {
                break;
            }
        }
    }
    String::from_utf8(data).expect("utf8 request")
}

fn find_header_end(data: &[u8]) -> Option<usize> {
    data.windows(4).position(|window| window == b"\r\n\r\n")
}
