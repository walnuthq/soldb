# Source language plugins

Use `soldb compile` with a Solidity (`.sol`) or Vyper (`.vy`) file.
The file extension selects the plugin unless you pass `--language`.
Use `--compiler` to set the executable for that language.
The existing `--solc` option is still available for Solidity.

## Debug Vyper

Install Vyper 0.4.3 and put `vyper` on your PATH, or pass its full path with
`--compiler`. For example, from the repository root:

```sh
soldb compile test/languages/vyper/Counter.vy -o out/vyper-counter
soldb run out/vyper-counter/Counter.bin 'next_value()' \
  --ethdebug-dir 0x5fbdb2315678afecb367f032d93f642f64180aa3:Counter:out/vyper-counter \
  -x 'break increment.vy:3' -x continue -x list --batch
```

Use a separate output directory per Vyper contract. The output includes the ABI,
creation and runtime bytecode, and the debug artifacts that `--ethdebug-dir`
loads. The compiler adapter passes Vyper's source maps and AST function symbols to the
debugger. Use line or function breakpoints, step into imported modules, and use
`bt` to see named frames. For supported external signatures the debugger
shows arguments from calldata and decodes return data in call summaries,
including scaled `decimal` values, quoted strings, and hex bytes.
When calling a function that takes a `decimal` via
its ABI signature, pass its scaled `int168` value (for example, `-12500000000`
for `-1.25`).
Sources are embedded so the debug directory can be moved after compilation.
Vyper locals, storage layout, internal function arguments, and aggregate
ABI arguments are not decoded yet. Solidity-only options such as `--legacy` and
`--dual-compile` are not accepted for Vyper. Compile Vyper separately instead
of using the Solidity-only simulation auto-deploy workflow.

## Add a language

Compiler adapters in `crates/soldb-compiler/src/plugins/languages/` invoke
compilers and write debug artifacts. Debugger plugins in
`crates/soldb-debugger/src/plugins/languages/` interpret language-specific
symbols and render values for the shared debugger. Register each in its
crate's `BUILTIN_LANGUAGES`. Keep compiler-specific coordinates in the
adapter and language-specific presentation in the debugger plugin.
Plugins are linked at build time. There is no dynamic library loader.
The native CLI and DAP server enable the Vyper debugger plugin. The published
WebAssembly packages leave it out to stay within their size budgets.

## Test the plugins

Run the language tests without an RPC node:

```sh
cargo build --bin soldb --bin soldb-dap-server
VYPER=/path/to/vyper lit -v -j1 test/languages
```
