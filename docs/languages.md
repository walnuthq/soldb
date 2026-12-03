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
loads. The adapter uses Vyper's PC-to-AST maps for source listings, line
breakpoints, and stepping in constructors, runtime code, and imported modules.
Sources are embedded so the debug directory can be moved after compilation.
The artifacts do not describe Vyper locals, storage layout, or internal
function frames. Solidity-only options such as `--legacy` and
`--dual-compile` are not accepted for Vyper. Compile Vyper separately instead
of using the Solidity-only simulation auto-deploy workflow.

## Add a language

Add a module under `crates/soldb-compiler/src/plugins/languages/`, implement
`LanguagePlugin`, and register it in `BUILTIN_LANGUAGES`.
The plugin declares its name and extensions, invokes its compiler, and writes
artifacts for the shared debugger. Compiler-specific source positions belong in
the plugin, not in the CLI or in the stepping engine. When metadata is missing,
leave it missing rather than assigning a guessed source location.
Plugins are linked at build time. There is no dynamic library loader.

## Test the plugins

Run the language tests without an RPC node:

```sh
cargo build --bin soldb
VYPER=/path/to/vyper lit -v -j1 test/languages
```
