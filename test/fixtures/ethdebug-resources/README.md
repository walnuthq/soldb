# ETHDebug resources fixture

`Resources.sol` is `test/compiler/Resources.sol`, and the JSON files are what
`solc --via-ir --debug-info ethdebug,ast-id --experimental --ethdebug-resources
--storage-layout --evm-version=cancun` wrote for it: the resources with their type and
pointer tables, and the storage layout of `Resources`. The unit tests use this older
fixture to cover compatibility with pointer IDs that do not have a layout prefix.

`Resources_ethdebug-runtime.json` was compiled with `--ethdebug-program-runtime` on
the branch that adds program context. It lists the storage and transient variables and
the immutable that the runtime code reads. The context tests use it with the same
resources and storage layout.

Keep the JSON files in sync with the source. The identifiers of user-defined types
include AST IDs.
