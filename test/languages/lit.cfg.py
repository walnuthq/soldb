"""Node-free tests for the source language plugins."""

import os
import shlex
import shutil
from pathlib import Path

import lit.formats

config.name = "soldb-languages"
config.test_format = lit.formats.ShTest(execute_external=False)
config.suffixes = [".test"]
config.test_source_root = str(Path(__file__).resolve().parent)
root = Path(config.test_source_root).parents[1]
config.test_exec_root = str(root / "target" / "languages-lit")
config.environment["NO_COLOR"] = "1"


def require_tool(name, executable):
    path = shutil.which(str(executable))
    if path is None:
        lit_config.fatal(f"{name} is required; could not find {executable}")
    return shlex.quote(path)


config.substitutions = [
    ("%soldb", require_tool("soldb", os.environ.get("SOLDB_BIN", root / "target/debug/soldb"))),
    ("%dap-session", shlex.quote(str(root / "test/dap-session.py"))),
    ("%dap", require_tool("soldb-dap-server", os.environ.get("SOLDB_DAP_BIN", root / "target/debug/soldb-dap-server"))),
    ("%vyper", require_tool("Vyper (set VYPER)", os.environ.get("VYPER", "vyper"))),
    ("FileCheck", require_tool("FileCheck", os.environ.get("FILECHECK", "FileCheck"))),
]
require_tool("jq", "jq")
config.available_features.add("soldb")
config.available_features.add("soldb-dap")
