# ETHDebug resources fixture

`Resources.sol` is `test/compiler/Resources.sol`, and the JSON files are what
`solc --via-ir --debug-info ethdebug,ast-id --experimental --ethdebug-resources
--storage-layout --evm-version=cancun` wrote for it: the resources with their type and
pointer tables, and the storage layout of `Resources`. The unit tests use this older
fixture to cover compatibility with pointer IDs that do not have a layout prefix.

Keep the two JSON files in sync with the source. The identifiers of user-defined
types include AST IDs.
