# SolDB REPL Commands

This document lists the commands available inside the SolDB interactive debugger REPL.

Start the REPL with one of:

```console
soldb trace <tx_hash> --interactive
soldb simulate <contract_address> <function_signature> [args...] --from <sender> --interactive
soldb run <bytecode> [<function_signature> [args...]] --interactive
```

Pass `--ethdebug-dir <address>:<contract>:<dir>` to load the compiler's debug metadata,
and `--source-path <dir>` when the sources it names are not next to it — a compiler
records the paths it was given, which are relative to the directory it ran in, so that
directory is what to pass. Sources that cannot be read are reported rather than leaving a
session with no lines and no explanation.
Source-level stepping, line and function breakpoints, `list`, `vars`, and `print` need it;
everything else works on the bare trace. ETHDebug artifacts and the legacy `combined.json`
source maps of pre-ETHDebug compilers both serve: lines, functions, and frames come from
the map and the source text either way. Only *local* variables need ETHDebug, because
their locations exist nowhere else; state variables are read from the storage layout
`solc --storage-layout` writes, which pre-ETHDebug compilers emit as well, and `transient`
ones from the layout `solc --transient-storage-layout` writes.

The prompt is `soldb> `, printed only when stdin is a terminal: a session fed from a
pipe or a script prints the answers alone.

## Scripting and JSON

Every command can be given on the command line with `-x`, repeatable and run in order
before anything is read from stdin; `--batch` leaves afterwards instead of waiting for
more:

```console
soldb run out/Counter.bin "increment(uint256)" 4 --ethdebug-dir 0x5fbd…:Counter:out \
    -x 'break Counter.sol:12' -x continue -x vars --batch
```

With `--json`, every answer is one JSON object per line, tagged by `kind` (`stop`,
`variables`, `variable`, `backtrace`, `call_tree`, `steps`, `stack`, `memory`, `storage`,
`transient_storage`, `return_data`, `breakpoint`, `message`, …), with the same fields the
text shows and the raw words alongside the decoded values, so a tool or an agent reads
the session instead of scraping it:

```console
soldb run out/Counter.bin "increment(uint256)" 4 --ethdebug-dir … -x 'break Counter.sol:12' -x continue -x vars --batch --json
{"kind":"stop","reason":"initial","step":0,"last_step":982,"pc":0,"op":"PUSH1","gas":29978656,"location":{"path":"Counter.sol","line":4,"generated":false,"text":"contract Counter {"},"address":"0x5fbd…","has_source":true}
{"kind":"breakpoint","event":"set","id":1,"label":"Counter.sol:12"}
{"kind":"stop","reason":"breakpoint","id":1,"label":"Counter.sol:12","step":767,…}
{"kind":"variables","warning":"local variables are inferred …","pc":717,"locals":[{"name":"amount","ty":"uint256","value":"4","raw":"0x…04","status":"decoded","place":"stack+2"}],"state":{"status":"variables","variables":[…]}}
```

A tool that wants the whole run rather than one step asks for it once: `calltree`
answers with every call of the trace and `steps` with the call and the source location
of every step, so nothing has to be rebuilt by visiting each step in turn.

Colors are used only on a terminal (`NO_COLOR` turns them off, `CLICOLOR_FORCE` on).

## The Full-Screen View

`--tui` starts, and the `tui` command opens, a full-screen view over the same session:
the source with the current line and the breakpoints marked, the variables and the state,
the stack, memory, the backtrace, and the opcodes around the program counter, with a
command line that takes every command on this page. `n`, `s`, `c`, `f`, and `i` step
without typing, their capitals step backward, `b` breaks on the current line, `m`
switches source and assembly, `:` types a command, `Tab` moves between panes, `?` lists
the keys, `q` returns to the prompt, and `Q` leaves the debugger.

`h` and `l`, or the left and right arrows, scroll the focused pane sideways.

`y` copies the focused pane and `Y` saves it to `soldb-<pane>-step-<step>.txt` in the
current directory. Both take the whole pane, including lines scrolled out of view and text
cut off at its edge. `y` asks the terminal to set the clipboard with OSC 52; a terminal
that does not support it, or has it turned off, ignores the request without saying so, and
some limit its size. `Y` works everywhere.

## What a Stop Shows

Every stop is one line: where the step is in the source, then the step, its program
counter, opcode, and remaining gas in parentheses, followed by the line's text:

```text
TestContract.sol:28 in increment  (step 156/1071, pc 1872, PUSH2, gas 978188)
   28 |         counter += amount;
```

Compilers attach helper code they generate (checked arithmetic, `require` reverts, storage
updates) to the contract as a whole rather than to a line. The debugger attributes such a
step to the statement that was executing and marks it:

```text
TestContract.sol:28 in increment  (compiler-generated code for this line)  (step 160/1071, pc 1890, JUMP, gas 978170)
```

Without a source for the step the line says so, with the address executing; without any
debug information loaded it is the step alone: `step 156/1071, pc 1872, PUSH2, gas
978188`. In assembly mode (`mode asm`) the stop prints the top of the EVM stack instead of
the source line, each word with its index from the bottom of the stack.

A stop at a `REVERT` whose data decodes as an error adds the error:

```text
Errors.sol:18 in transfer  (step 803/827, pc 999, REVERT, gas 29500460)
   18 |         if (have < amount) revert InsufficientBalance(have, amount, address(this));
Reverts with: InsufficientBalance(100, 1000, 0xa16e02e87b7454126e5e10d957a927a7f5b5d2be)
```

The data is read from memory at the offset and size on the stack. `Error(string)` and
`Panic(uint256)` are always decoded; a custom error is decoded when a loaded contract's ABI
declares it, from `<Contract>.abi` next to its debug artifacts or the `abi` of a legacy
`combined.json`. An error declared only by a contract that was not loaded stays raw data.
Under `--json` the stop carries it as `revert`, the full-screen view puts it on the status
line, and the DAP server sets the stopped event's `description` and `text`.

## Stepping

A trace is a complete recording, so every command below is a search over it. Nothing is
re-executed, and a breakpoint anywhere in the code a command runs through stops it early.

A trace can hold several top-level calls one after another, as Foundry records a test's
`setUp` and the test itself. Each is a root frame with its own contract and calldata, and
stepping past the end of one continues into the next. When the trace names what each call
is, such as `setup` or `execution`, `backtrace` shows it on the root frame.

### `next`

Aliases: `n`

Run to the start of the next source line in the current function or a caller, stepping
over calls: internal Solidity calls as well as calls into other contracts.

```text
soldb> next
```

From the dispatcher, where no function is executing yet, `next` enters the function the
transaction calls. Without debug metadata `next` moves one EVM instruction.

In optimized legacy bytecode, two operand copies for one statement can be mapped to the
two preceding lines. When the copies are consecutive and execution resumes on the same
statement, source stepping and line breakpoints count them as part of that statement.

### `step`

Aliases: `s`

Run to the start of the next source line anywhere, entering calls. A call into a contract
without debug metadata stops at its first step and says that it has no source.

```text
soldb> step
```

### `nexti`

Aliases: `ni`, `stepi`, `si`

Advance one EVM instruction.

### `finish`

Aliases: `fin`

Run until the current frame returns to its caller: the end of the current internal
function, or of the current external call. At the root, `finish` runs to where the next
top-level call starts, or to the end of the trace from the last one.

### `continue`

Aliases: `c`

Run to the next breakpoint, or to the end of the trace.

## Reverse Stepping

Each stepping command has a reverse form that moves backward through the recording from any
step, including the middle of a transaction.

| command | aliases | moves to |
| --- | --- | --- |
| `reverse-next` | `rnext`, `rn` | the start of the previous line in this frame or a caller, skipping calls it made; from the middle of a line, the start of that line |
| `reverse-step` | `rstep`, `rs` | the start of the previous line anywhere, entering calls |
| `reverse-nexti` | `rnexti`, `rni`, `reverse-stepi`, `rsi`, `back` | the previous EVM instruction |
| `reverse-finish` | `rfinish`, `rfin` | the step in the caller that entered the current frame; at the root, where its top-level call starts |
| `reverse-continue` | `rcontinue`, `rc` | the nearest earlier breakpoint, or the first step |

```text
soldb> break 42
soldb> reverse-continue
Breakpoint #1 hit at step 17, PC 42
soldb> rc
Start of trace at step 0
```

The DAP server exposes the same capability as `stepBack` and `reverseContinue`, so an
editor's step-back buttons work on a trace too.

## Navigation

### `goto <step>`

Jump to a trace step index.

```text
soldb> goto 42
```

If the requested step is outside the loaded trace, SolDB prints the valid maximum step.

## Breakpoints

A breakpoint is a predicate on a step. Setting one prints its number; `continue` and
`reverse-continue` stop at the first step that satisfies any breakpoint, and so do `next`,
`step`, and `finish` when they run through one.

### `break <pc>`

Aliases: `b <pc>`

Stop at an EVM program counter. `<pc>` accepts decimal or hex.

```text
soldb> break 141
soldb> b 0x8d
```

### `break <file>:<line>`

Aliases: `b <file>:<line>`

Stop when execution enters a source line. The file may be given as a name, a trailing part
of its path, or the whole path.

A line breakpoint hits once each time the line is entered, not on every instruction the
line compiles to, and not when a call made from the line returns into the middle of it. A
line inside a multi-line statement resolves to the statement: `break Counter.sol:12` on the
second line of a call spanning lines 11 to 13 reports `Counter.sol:11 (the statement
containing line 12)`.

Among the instructions whose ETHDebug span touches the line, SolDB prefers those whose span
*begins* on it. Compilers attach a whole-contract span to the dispatcher and to generated
helpers, and that span technically contains every line, so without this preference every
source breakpoint would resolve to the start of the contract.

```text
soldb> break Counter.sol:7
soldb> b contracts/Counter.sol:7
```

### `break line <line>`

Aliases: `b line <line>`

Set a source-line breakpoint without naming a file. This works only when the loaded debug
metadata has a single source file; otherwise SolDB asks for the `<file>:<line>` form.

### `break <function>`

Aliases: `b <function>`, `b <Contract>.<function>`

Stop when a function is entered, each time it is entered. Functions come from the source
text: `function`, `modifier`, `constructor`, `fallback`, and `receive` declarations. Qualify
the name with the contract when several loaded contracts declare it.

```text
soldb> break increment3
Breakpoint #1 set at function TestContract.increment3 at TestContract.sol:54
```

### `break <state variable>`

Stop where a state variable is written, named the way [`print`](#print-variable) names it.

```text
soldb> break counter
Breakpoint #1 set at a write to `counter` (storage slot 0x0)
soldb> break balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266]
soldb> break config.limit
```

The name is resolved through the storage layout, so it needs artifacts compiled with
`--storage-layout`; the breakpoint then behaves as `break storage <slot>` on the slot the
layout gives, and says which variable it is watching. A plain name is tried as a function
first, and a name that is neither says so.

### `break storage <slot>`

Stop at an `SSTORE` to a storage slot, given in decimal or hex.

```text
soldb> break storage 0
Breakpoint #1 set at storage slot 0x0
soldb> continue
Breakpoint #1 hit at step 296, storage slot 0x0, PC 1520
```

### `break revert`

Stop at a `REVERT`, or at any step the backend marked as failing.

### `break call [<address>]`

Stop at a `CALL`, `CALLCODE`, `DELEGATECALL`, or `STATICCALL`: any of them, or one whose
target is the given address.

### `break op <OPCODE>`

Stop at every execution of one opcode, for example `break op SSTORE` or `break op LOG1`.

### `break <target> if <condition>`

Stop at the target only when the condition holds there.

```text
soldb> break TestContract.sol:44 if counter >= 4
Breakpoint #1 set at TestContract.sol:44 if counter >= 4
soldb> continue
Breakpoint #1 hit at step 354, TestContract.sol:44 if counter >= 4, PC 1714
soldb> break increment2 if amount == 4
soldb> break op SSTORE if depth == 1 && gas > 0
```

A condition compares values the debugger can read at that step:

- the local variables in scope, by name, wherever [`vars`](#vars) can read them, and
  paths through them — `item.color`, `item.tags[1]`, `stored.owners[0xabc]`,
  `blob.length` — with a value type as its word, a `string` as its text, a `bytes` as
  its hex text;
- state variables through the storage layout, including `balances[0xabc…]`,
  `items[2]`, and `config.limit`;
- the arguments of the frame being entered, by name, when the trace has proven them
  (see [`backtrace`](#backtrace));
- enum literals such as `Color.Red`, from the declarations in the loaded sources;
- `pc`, `gas`, `depth`, and `step` as numbers, and `op` as text.

Operands are those names, decimal or `0x` numbers, `true`, `false`, and quoted strings.
Numbers can also be written the way Solidity writes them, which is how a token amount is
easiest to give: `amount > 1.5e18`, `balance >= 1_000e6`. Such a number has to be whole;
`1.55e1` is refused rather than rounded.
Comparisons are `==`, `!=`, `<`, `<=`, `>`, and `>=`; a bare name holds when it is true or
non-zero. Terms join with `&&` and `||`, which is as far as it goes: there is no
arithmetic and no calls, because evaluating those would mean executing Solidity, and the
debugger only reads the recording.

Signed types compare as signed. A condition is checked only at steps the target already
matched, so it costs nothing on the steps a movement passes through.

A condition that cannot be read at all — a slot the transaction never touched, a name
nothing defines — does not stop, and the debugger says why rather than leaving a
breakpoint that silently never fires:

```text
soldb> break TestContract.sol:44 if nosuch > 1
soldb> continue
End of trace at step 1071
A breakpoint condition never held: `nosuch > 1` could not be evaluated: no state variable named `nosuch` in the storage layout
```

The DAP server takes the editor's own breakpoint conditions through the same path, so a
condition typed in an editor behaves exactly as one typed here.

### `clear <target>`

Remove the breakpoint that was set with the same target: `clear 141`, `clear Counter.sol:7`,
`clear line 7`, `clear increment`, `clear storage 0`, `clear revert`, `clear call`,
`clear op SSTORE`.

### `delete <n>`

Aliases: `d <n>`

Remove breakpoint number `n`, as printed when it was set or by `info breakpoints`.

### `info breakpoints`

Aliases: `info break`, `i b`

List every breakpoint with its number.

```text
soldb> info breakpoints
#1 TestContract.sol:30
#2 storage slot 0x0
```

## Inspection

### `backtrace`

Aliases: `bt`, `where`

Print the call frames at the current step, innermost first. A frame is an external call or
an internal Solidity function; each shows its function (or, without source, the contract or
address executing), where it is, and the step and program counter it sits at. Frames above
the innermost one show the call site. A root frame whose top-level call has a kind recorded
in the trace shows it in brackets, as `[setup]`.

```text
soldb> bt
#0  increment3 at TestContract.sol:54  step 596, PC 1522
#1  increment2(amount = 4) at TestContract.sol:48  step 595, PC 1770
#2  increment(amount = 4) at TestContract.sol:30  step 300, PC 1902
#3  TestContract at TestContract.sol:8  step 103, PC 824
```

A frame shows the arguments it was entered with when the trace has shown where its
compiler leaves them. These values are read off the stack, not reported by the compiler,
and the first backtrace that shows any says so once. When solc emits ETHDebug variable
locations, those will replace this reading. Solidity's two code generators disagree — the legacy pipeline pushes
parameters left to right and via-IR right to left — and nothing in the artifacts says which
produced the code, so SolDB proves it instead of assuming: the first function entered in a
frame whose calldata is known is the function that calldata selected, so comparing the
calldata words with the words on the entry stack settles both whether the parameters are
there and which end the first one is at. What that proves for a contract is used for every
frame of it.

Three things follow. A frame shows nothing until the trace has proven where its
contract's parameters sit, which is why `increment3` above is bare: that transaction
called only one-parameter functions from outside, and one parameter cannot tell the two
orders apart. A contract whose public functions are entered through a dispatcher wrapper
that has not decoded the arguments yet — how solc's legacy pipeline compiles them — shows
nothing at all, because a frame that disagrees disproves the whole contract. And a
parameter is only read when it occupies one word: a value, or a pointer.

A pointer is followed. A `memory` argument is read through Solidity's memory layout — a
`string` or `bytes` is a length then its bytes, an array is a length then one word per
element — so a frame shows what was passed rather than where it sits:

```text
#0  sum(values = [7, 8, 9], factor = 3) at MemoryArgs.sol:13
#1  run(label = "hello", values = [7, 8, 9], factor = 3) at MemoryArgs.sol:9
```

A `storage` argument shows its slot, and an array whose elements are themselves references
shows the pointer, since following it would need type information the artifacts do not
carry. A `calldata` slice of a dynamic type is the one parameter that is *two* words —
a pointer and a length — and nothing in the trace proves that width the way the calldata
proves the order, so a function taking one reports no arguments at all rather than words
that may be misaligned.

Internal frames come from three sources, in this order of trust. Jump markers when the
artifact carries them: legacy source maps mark every jump into and out of a function, and
ETHDebug's `invoke` and `return` context does the same once a compiler emits it. The entry
point of each parsed function: a jump onto it is a call even when that function is already
active, so recursion and mutual recursion count, and the return address is read off the
stack at the call, so the jump that lands there is the return even when it lands in the
same function. Otherwise, the function a span lands in: one that is not on the stack is
entered, one that is on the stack is returned to.

### `calltree`

Alias: `calls`

Print every call of the trace, each under the call that made it, in the order they were
entered. It answers for the whole run whatever the current step, and does not move it.

```text
soldb> calltree
#0 Vault::deposit(uint256 amount = 600, uint256 age = 1) [call] at CallTree.sol:53 (0x5fbd…0aa3)  steps 0-1993
  #1 deposit(uint256 amount = 600, uint256 age = 1) [internal] at CallTree.sol:53  steps 133-1945
    #2 Oracle::price(uint256 age = 1) [staticcall] at CallTree.sol:22 (0xa16e…d2be)  steps 270-944
      #3 price(uint256 age = 1) [internal] at CallTree.sol:22  steps 355-896
        #4 Feed::latest(uint256 age = 1) [staticcall] at CallTree.sol:8 (0x8ff3…f77b)  steps 492-707
          #5 latest(uint256 age = 1) [internal] at CallTree.sol:8  steps 575-659
            ← return (uint256 = 2)
          ← return (uint256 = 2)
        ← return (uint256 = 6)
      ← return (uint256 = 6)
    #6 _shares(uint256 amount = 600, uint256 price = 6) [internal] at CallTree.sol:64  steps 1058-1100
      ← return (uint256 = 100)
    #7 Accounting::book(uint256 shares = 100) [delegatecall] at CallTree.sol:34 (0xb7a5…d968)  steps 1270-1700
      #8 book(uint256 shares = 100) [internal] at CallTree.sol:34  steps 1355-1652
        Accounting::Booked(who = 0xf39f…2266, shares = 100) [event]  step 1616
        ← return (uint256 = 100)
      ← return (uint256 = 100)
    #9 0x000000000000000000000000000000000000dead [call, no code]  step 1911
    ← return (uint256 shares = 100)
  ← return (uint256 shares = 100)
```

(Addresses are shortened here; the command prints them whole.)

The calls are the ones the `Call Stack:` block of a summary shows, read from the trace the
same way, and each frame is the one `backtrace` shows at any step inside it. The number is
the call's index, which is what `steps` refers to. It is not the number the summary
prints: the summary shows an external call and the function its calldata selected on one
line, and here they are two calls, the second under the first, because they are two
frames with different steps.

What is in brackets says what a call is:

- `call`, `staticcall`, `delegatecall`, `callcode`, `create`, `create2`: the EVM entered
  it, with that instruction or as the transaction itself. `no code` marks a call into an
  account that ran no code, such as a precompile or an address without a contract: it has
  no steps of its own, and its one step is the call instruction, which belongs to its
  caller. A top-level call whose kind the trace records shows it too, as `call, setup`.
- `internal`: a Solidity function a jump called, or the one an external call's calldata
  selected.
- `modifier`: a modifier, which runs in line around the function that names it.
- `inlined`: code of a function the compiler laid out in line in its caller. It is not a
  call. It is listed once in the frame it ran in, with no steps, no arguments, and no
  end, because the recording has none of them.

An external call's arguments are decoded from its calldata against the function it
selected, and its return values from its return data. A function's arguments are the ones
`backtrace` shows for its frame, and its return values are read off its caller's stack
where the stack heights around the call prove them. A value the recording does not prove
is not guessed: the parameter is listed with its type and name and no value. Values are
shown as the summary shows them; the `type format` rules of the session do not apply.

A call ends with `← return`, `← revert` and the decoded error, `← failed:` and what the
backend named, or a note that the recording ends inside it. A function that did not
return to its caller has no end of its own: it ended with the external call it ran in.
When the transaction failed, `← revert started here` marks the innermost call whose
revert was passed up unchanged to the top. Events are listed in the frame that emitted
them, decoded when a loaded contract's ABI declares them, and marked `(reverted)` when a
revert undid them.

Without debug info a call is named by its address and the selector it was called with,
and has no arguments:

```text
#0 0x5fbdb2315678afecb367f032d93f642f64180aa3::0xe2bbb158 [call]  steps 0-1993
  #1 0xa16e02e87b7454126e5e10d957a927a7f5b5d2be::0x26a49e37 [staticcall]  steps 270-944
```

With `--json` the answer is one `call_tree` object. Each entry of `calls` has its `index`
and its `parent`'s (absent for a top-level call), `first_step` and `last_step`,
`call_type` (the names above), `address`, and when they are known `contract`, `function`,
and `declared` (where the function is declared, as `path:line`). An external call also has
`selector`, `input`, `value` (absent for a `delegatecall` or a `staticcall`, which carry
none of their own), and `selected`, the index of the function its calldata selected.
`arguments` and `returns` list `name`, `ty`, `value`, and `status`: `decoded`, `raw` for a
word shown as recorded because its type is not decoded, or `unavailable`, with no `value`.
`exit` is tagged by `status` (`returned`, `reverted`, `failed`, `unfinished`) and carries
the `data`, and for a revert the `decoded` error. `events` lists what the call emitted
itself: `step`, `address`, `topics`, `data`, `reverted`, and when decoded `name`,
`contract`, `signature`, and `arguments`. Beside `calls`, `revert_origin` gives the `step`
a failed transaction's revert started at, the `call` it is in, and its `location`, and
`unplaced_events` lists logs the backend reported that the recording places in no call.

```console
soldb run out/Vault.bin "deposit(uint256,uint256)" 600 1 --ethdebug-dir … -x calltree --batch --json
…
{"kind":"call_tree","calls":[{"index":0,"first_step":0,"last_step":1993,"call_type":"call","address":"0x5fbd…","contract":"Vault","function":"deposit","declared":"CallTree.sol:53","selector":"0xe2bbb158","selected":1,"value":"0x0","input":"0xe2bbb158…","arguments":[{"name":"amount","ty":"uint256","value":"600","status":"decoded"},{"name":"age","ty":"uint256","value":"1","status":"decoded"}],"returns":[{"name":"shares","ty":"uint256","value":"100","status":"decoded"}],"exit":{"status":"returned","data":"0x…64"}},…]}
```

### `steps`

Print the call and the source location of every step of the trace, in runs of consecutive
steps that share both. Like `calltree`, it answers for the whole run whatever the current
step, and does not move it.

```text
soldb> steps
Steps: 1994 in 178 ranges
   0-132   #0    CallTree.sol:43  source 1146+788
 133-133   #1    CallTree.sol:53 in deposit  source 1371+437
 134-135   #1    CallTree.sol:54 in deposit  source 1477+17
 136-136   #1    CallTree.sol:53 in deposit  source 1371+437
 137-139   #1    CallTree.sol:53 in deposit  source 1435+14
 140-143   #1    CallTree.sol:53 in deposit  source 1435+14  (compiler-generated code for this line)
…
```

Each line is a range of steps, the call they ran in as `calltree` numbers it, and where
they are: the path, the line, and the function a stop at any of those steps reports — it
is what `goto <step>` prints for each of them — then the exact range of the source the
instruction was compiled from, as its byte offset and length in that file, for a tool
that highlights an expression rather than a line. Compiler-generated code is attributed
to the statement it runs for, as at a stop, and says so. Steps in code without debug info
show `no source` and still name their call, whose address says where they ran.

A step's call is the innermost one whose steps include it. The call instruction into an
account without code is a step of the caller, and code the compiler laid out in line
belongs to the frame it runs in, so neither a `no code` call nor an `inlined` entry of
the tree is ever a step's call.

With `--json` the answer is one `steps` object: `steps` is how many the trace has,
`ranges` covers every one of them in order, each with `first`, `last`, `call`, and
`location`, an index into `locations`, absent for steps without source. A location is
listed once however often the run comes back to it, so a loop of a hundred thousand
steps costs a range per visit and nothing more. Each has `path`, `line`, `function` when
the step is inside one, `generated`, `offset`, and `length`.

```console
soldb run out/Vault.bin "deposit(uint256,uint256)" 600 1 --ethdebug-dir … -x steps --batch --json
…
{"kind":"steps","steps":1994,"locations":[{"path":"CallTree.sol","line":43,"generated":false,"offset":1146,"length":788},{"path":"CallTree.sol","line":53,"function":"deposit","generated":false,"offset":1371,"length":437},…],"ranges":[{"first":0,"last":132,"call":0,"location":0},{"first":133,"last":133,"call":1,"location":1},…]}
```

### `list`

Aliases: `l`

Print five lines of source on each side of the current step's line, marking the current one.

```text
soldb> list
TestContract.sol:32
      27 |         uint256 oldValue = counter;
      28 |         counter += amount;
      29 |
      30 |         increment2(amount);
      31 |
=>    32 |         emit CounterIncremented(counter);
      33 |     }
```

### `stack [<n>]`

Print the EVM stack at the current step, top first, all of it or the top `n` words. Each
word carries its index from the bottom of the stack, which is the index `vars` reports a
variable's slot as, so `[stack+5]` in `vars` is the line `[5]` here.

### `memory [offset [length]]`

Print memory at the current step in 32-byte words: all of it, or `length` bytes from
`offset`. Both accept decimal or hex.

```text
soldb> memory 0x40 32
Memory: 96 bytes, showing bytes 64..96
0x0040: 0000000000000000000000000000000000000000000000000000000000000080
```

### `storage`

Aliases: `info storage`

Print every storage slot whose value is known at the current step, for the account the
step's frame writes to — the executing contract, or the caller under a `DELEGATECALL`.

```text
soldb> storage
Storage: of 0x5fbdb2315678afecb367f032d93f642f64180aa3
  0x0 = 0x4
```

A backend records a slot at the `SLOAD` or `SSTORE` that touches it, so this is every
slot the transaction has read or written so far, not a full storage dump: SolDB keeps no
chain state and does not ask a node for slots the trace never mentioned. Slots written at
this step are marked with their previous value. Says so when the backend captured no
storage at all.

### `transient`

Aliases: `info transient`

Print every transient storage slot (`TLOAD`/`TSTORE`, EIP-1153) the transaction has read or
written so far, for the same account as `storage`.

```text
soldb> transient
Transient storage: of 0x5fbdb2315678afecb367f032d93f642f64180aa3
  0x0 = 0x1
```

No node reports transient storage, so SolDB reads it off the stack: a `TSTORE` holds its
slot and value, and a `TLOAD`'s value is what it leaves on top. Both backends do this the
same way, and a trace another tool hands over can carry it in each step's
`transient_storage`. Transient storage is empty when a transaction starts, so a slot that
is not listed is zero, and a write made by a frame that reverted is undone with it. Says so
when the trace carries no transient storage.

### `calldata`

Print the calldata of the current frame: the input of its top-level call at the root, or
the recorded call's input in a nested frame when the backend recorded calls.

### `returndata`

Print the return data buffer at the current step: what the frame's last call or create
returned or reverted with, which `RETURNDATASIZE` and `RETURNDATACOPY` read.

```text
soldb> returndata
Return data: 32 bytes
0x000000000000000000000000000000000000000000000000000000000000002a
```

The buffer is empty until the frame makes a call, and each call replaces it; after a
reverted call it holds the revert data, such as an `Error(string)`. Data that decodes as an
error, under the same rules as a stop at a `REVERT`, is shown decoded after it:

```text
soldb> returndata
Return data: 100 bytes
0x832f98b5…
Decoded: InsufficientBalance(100, 1000, 0xa16e02e87b7454126e5e10d957a927a7f5b5d2be)
```

Under `--json` that is the `decoded` field, and the DAP server lists it as `decoded` above
the words. The debug-rpc backend
asks the node for it with `enableReturnData`, and the replay backend reads it from the
interpreter. Says so when the trace carries no return data; a trace with no call at all
has an empty buffer throughout. The full-screen view shows it under the memory, and the
DAP server as a `Return Data` scope.

## Variables

Both commands need the session to be started with
`--ethdebug-dir <address>:<contract>:<dir>`, and they read two things from it.

*Local* variables come from the ETHDebug variable information for the current program
counter, shared with the DAP server's variables view, when the artifact carries any. A
compiler only reports them if it emits `context.variables` in its ETHDebug output, and no
compiler release does yet.

Without them, soldb reads locals off the stack for code from solc's legacy pipeline. That
code generator keeps every parameter, return parameter, and local at a fixed stack slot:
the parameters sit below the height the function was entered at, and each declaration
reserves the next slot when it executes and frees it at the end of its block. The legacy
source map attributes that reservation to the declaration's `type name` span, which is
enough to follow each variable through the trace: `vars` lists the parameters, the return
parameters, and the locals in scope, with the slot each was read from, and `print` reads
one by name.

```text
soldb> vars
uint256 a = 3 [stack+2]
uint256 b = 4 [stack+3]
uint256 sum = 0 [stack+4]
uint256 twice = 6 [stack+5]
bool big = true [stack+6]
State:
uint256 total = 0 [slot 0x0]
```

This is a reading of the stack, not compiler-reported variable locations, and the first
`vars` or `print` of a session says so in one line; `help vars` explains what that means:

```text
warning: local variables are inferred from the legacy source map and the stack layout of solc's legacy code generator, not from compiler-reported variable locations
```

A frame is placed at the entry of its body, where the calling convention leaves the
parameters as the top words of the stack — whether an internal call jumped there or the
dispatcher did after decoding them — and the return parameters, the modifiers' slots, and
the locals follow from that. The legacy optimizer keeps that convention, so the slots hold
under `--optimize` too; what it does change is *when* a value reaches its slot inside a
basic block, so a local assigned and consumed within one block can read stale until the
block ends, which is what the note about the optimizer warns of. A frame whose entry was
not seen is placed by whichever comes first: the first return parameter's reservation, the
first local's, or the first instruction of the body. Each modifier's parameters sit right
above the function's parameters and return parameters and the slots of the modifiers
before it, and the body's locals start above all of them; a modifier resumed after its
`_` keeps the slots it had. The variables of `try ... returns (...)` and `catch (...)`
clauses belong to their clause blocks like any other local.

A variable's word is the value for a value type and a pointer for a reference type, and
the pointer is followed through the layout the language fixes for its data location:

```text
soldb> vars
Item memory item = { id: 5, name: "widget", color: Color.Blue, tags: [7, 8] } [stack+9]
Price price = 15 [stack+10]
bytes memory blob = 0xc0ffee [stack+11]
Item storage stored = { id: 5, name: "widget", color: 2, tags: <1 element(s); index it with [i]> } [stack+13]
```

- `memory`: a `string` or `bytes` is its length and its bytes, an array its length (for a
  dynamic one) and one word per element, a struct one word per member, in declaration
  order as the sources declare it; an element or member that is itself a reference is a
  pointer, followed the same way, a few levels deep;
- `storage`: the word is a slot, decoded through the storage layout the way a state
  variable is, so a `Item storage` local shows its members and a `uint256[] storage` its
  length; a slot the transaction has not touched is unknown, as for state variables;
- `calldata`: a slice of a dynamic type takes two slots, an offset and a length into the
  frame's calldata, and is shown as its bytes (`bytes`), its text (`string`), or its
  elements (an array of value types); a fixed-size array or a struct of value types is
  read from its offset.

Enums show as `Color.Blue`, user-defined value types as the value they wrap, and contract
types as addresses, from the `enum`, `type ... is`, and `struct` declarations found in
the loaded sources (the storage layout carries a struct's members itself, and is handed
the enum declarations so an enum in storage shows by name too). A bare type name resolves
the way the language resolves it: in the contract whose code is executing, then in the
contracts it inherits from, then at file level.

`print` reaches into a local the way it reaches into a state variable: a struct member,
an array element, a mapping entry of a storage pointer, or `length`, in any chain.

```text
soldb> print item.color
Color item.color = Color.Blue [stack+9]
soldb> print item.tags[1]
uint256 item.tags[1] = 8 [stack+9]
soldb> print stored.owners[0xabc]
uint256 storage stored.owners[0xabc] = 3 [stack+13]
soldb> print blob.length
uint256 blob.length = 3 [stack+11]
soldb> print item.tags[5]
Cannot read variable: index 5 is out of range; `item.tags` has 2 elements
```

A function the optimizer inlined — a small internal function whose body runs inside the
caller's without a call — still appears as a frame, so a breakpoint in it stops there
with the caller behind it, but its variables have no stack slots of their own and `vars`
says so rather than reading the caller's words as them.

Code from the via-IR pipeline, and from any IR-based compiler, lays the stack out as its
optimizer sees fit, so nothing is inferred for it: a program loaded from ETHDebug is taken
to come from via-IR, and a trace whose calling convention shows the via-IR order overrides
whatever the artifact says. `vars` and `print` then say why, rather than reporting an
empty scope:

```text
soldb> vars
Variables: locals are unavailable here: this contract was compiled through the via-IR pipeline, whose stack layout cannot be recovered without compiler-reported variable locations
```

That is a limitation of the debug info, not of the lookup, and it is worth telling apart
from `no variables in scope at PC …`, which means variables are known here and none is
live.

*State* variables come from the storage layout, the `<Contract>_storage.json` (or the
`storage-layout` entry of a legacy `combined.json`) that `solc --storage-layout` writes.
`soldb compile` and the test harness pass that flag, and `soldb compile --legacy` asks for
the `combined.json` entry, which compilers from before ETHDebug write too; for a directory
compiled without it,
SolDB says so instead of guessing where a variable lives. The slot arithmetic behind
mappings, arrays, and structs is Solidity's own rule, so the values are read, never
inferred.

*Transient* state variables (`uint256 transient locked;`) live in a separate space whose
slots also start at zero, so they come from their own layout,
`<Contract>_transient_storage.json` (or `transient-storage-layout` in a `combined.json`),
which `solc --transient-storage-layout` writes. `soldb compile` and the test harness pass
it, and leave it out for a compiler that predates transient storage. They are listed after
the state variables, marked `transient slot`, and since the space starts empty in every
transaction, one nothing has written yet is zero rather than unknown:

```text
uint256 transientCount = 1 [transient slot 0x0]
bool locked = false [transient slot 0x1]
```

### `vars`

Aliases: `locals`

Print every source variable ETHDebug reports as live at the current program counter, with
its declared type, decoded value, and the location the value was read from, followed by
every state variable of the contract with the slot it lives in.

```text
soldb> vars
uint256 amount = 5 [stack+2]
uint256 oldValue = 0 [stack+1]
State:
uint256 counter = 4 [slot 0x0]
mapping(address => uint256) balances = <mapping; index it with [key]> [slot 0x1]
```

A value shown as `<unavailable>` means the backend did not capture the stack, memory, or
storage the variable lives in, not that the variable is unset.

A state variable the transaction never touched is read from the node when the session has
one, and the value says where it came from:

```text
uint256 counter = 41 [slot 0x0, from the chain at block 21000000, before this transaction's block]
```

For a traced transaction that is the state at the end of the parent block, which is what
the transaction started from unless a transaction earlier in the same block wrote the slot;
for a simulated call it is the block the call ran on top of. Each slot is read once and
remembered. Without a node — `soldb run`, or `soldb replay` from a file — there is nothing
to ask, and the value reads `<unknown: slot … has not been read or written yet>`: the trace
does not say what is there, and it does not mean zero.

### `print <variable>`

Aliases: `p <variable>`

Print one variable by name: a local ETHDebug reports at this program counter, or a state
variable, including one place inside it.

```text
soldb> print amount
uint256 amount = 5 [stack+2]
soldb> print counter
uint256 counter = 4 [slot 0x0]
soldb> print balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266]
uint256 balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266] = 25 [slot 0xa3c1…9502]
soldb> print config.limit
uint256 config.limit = 99 [slot 0x6]
soldb> print items[1]
uint256 items[1] = 9 [slot 0x8a35…d19c]
```

A path is a state variable name followed by any number of `[key]`, `[index]`, and
`.member` steps: mapping keys are values (`0xabc…`, `42`, `true`, `"name"` for a string
key), array indices are numbers, and members are declared names. Indexing a mapping or an
array reports the entry's own slot, so the value can be checked against `storage`.

If the name is not live at the current program counter and names no state variable, SolDB
says so and names the PC it looked at, so you can step to a point where the variable is in
scope.

### `print/<format> <variable>`

Aliases: `p/<format> <variable>`

Print one variable with every number in it written in a [format](#formats), whatever
`type format` has set: GDB's `print/x`, with the formats a contract needs.

```text
soldb> p/x counter
uint256 counter = 0x4 [slot 0x0, hex]
soldb> p/decimals:6 balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266]
uint256 balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266] = 25.5 [slot 0xa3c1…9502, decimals:6]
soldb> p/timestamp deadline
uint256 deadline = 2026-11-26T09:30:00Z [slot 0x4, timestamp]
```

## Formats and Summaries

Nearly every number in a contract is an integer that means something else: a token amount
scaled by its decimals, a price by `1e18` or `2**96`, a deadline counting seconds since
1970. The debugger decodes a value by its type, which shows `25500000`; a *format* shows the
same value as `25.5`. A *summary* goes further and writes a whole value as a one-line
template. Both follow LLDB's `type format` and `type summary`, and both change only what is
shown: `raw` in the JSON answers still carries the word, and a breakpoint condition still
compares the value itself.

A value written in a format says so after where it was read from, so a scaled amount is not
taken for the integer it shows; `decimals:@decimals` says the decimals it read:

```text
uint256 whole = 1500 [stack+3]
uint256 amount = 1500 [stack+4, decimals:6]
```

The JSON answers carry it as `format`, the DAP server writes it after the value, and the
WebAssembly bindings set `format` on the variable.

### `type format add -f <format> [<type>...] [--var <name>]... [--contract <name>]`

Show the values a rule selects in a format:

```text
soldb> type format add -f decimals:6 --var balances --var totalSupply --var value --contract USDC
Format #1 added: decimals:6 for --var balances --var totalSupply --var value --contract USDC
soldb> type format add -f decimals:18 UD60x18
Format #2 added: decimals:18 for UD60x18
soldb> type format add -f timestamp --var '*deadline*' --var expiry
Format #3 added: timestamp for --var *deadline* --var expiry
soldb> vars
uint256 value = 25.5 [stack+2, decimals:6]
State:
uint8 decimals = 6 [slot 0x0]
uint256 totalSupply = 1000000.5 [slot 0x1, decimals:6]
mapping(address => uint256) balances = <mapping; index it with [key]> [slot 0x2]
soldb> print balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266]
uint256 balances[0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266] = 25.5 [slot 0xa3c1…9502, decimals:6]
```

A rule selects values in up to three ways, and a value has to meet every one given:

- **types**, the words without an option: the declared type, such as `uint256`, a
  user-defined value type such as `UD60x18` or `Pool.Price`, or a struct for a summary.
  A type is matched with and without the contract or library that declares it, so
  `Position` matches `Pool.Position`.
- **`--var <name>`**, repeatable: the name the value is shown under. That is the
  variable's own name, a struct member's name, and, for the entries of a mapping or an
  array, the name of the mapping or array: `--var balances` formats `balances[0xabc…]`.
  This is the one that matters most in Solidity, where nearly every amount is a `uint256`
  and its type says nothing about its decimals.
- **`--all`**: every value, whatever it is shown under; the same as `--var '*'`.
- **`--contract <name>`**: only in that contract's code, so two tokens with different
  decimals can share variable names.

Names and types take `*` and `?` wildcards; quote them in a shell. When several rules match
a value, the one added last wins, so a later, narrower rule overrides an earlier, broader
one; `-f default` turns formatting off for what it matches:

```text
soldb> type format add -f decimals:18 uint256
soldb> type format add -f default --var nonce --var '*Id'
```

`--all` is the broadest rule of all, and wants its exceptions said after it: it scales a
count or a timestamp as readily as an amount. A `decimals:@<name>` rule leaves `<name>`
itself alone, so this reads every amount of a token in its own decimals:

```text
soldb> type format add -f decimals:@decimals --all --contract USDC
soldb> type format add -f timestamp --var '*deadline*' --contract USDC
soldb> type format add -f default --var nonce --contract USDC
```

A format applies inside a struct and an array, member by member, and a format that reads a
value as a number (`decimals`, `bps`, `q`, `timestamp`, `duration`) leaves addresses, enums,
and other non-numbers as they are.

### Formats

| format | shows | for |
| --- | --- | --- |
| `decimal`, `d` | `1500000000000000000`, every digit of a 256-bit value | the full number |
| `hex`, `x` | `0x14d1120d7b160000` | slots, flags, raw words |
| `binary`, `t` | `0b101` | bitmaps |
| `decimals:<n>` | `1.5`, exact, no trailing zeros | token amounts, prices scaled by `10**n` |
| `ether`, `wad` | `decimals:18` | |
| `gwei` | `decimals:9` | |
| `ray` | `decimals:27` | Aave and Maker rates |
| `decimals:@<state variable>` | `decimals:<n>` with `n` read from the contract | a token's own `decimals` |
| `bps` | `2.5%` for `250` | fees in basis points |
| `q<bits>` | the value divided by `2**bits`: `1` for `2**96` with `q96` | `sqrtPriceX96`, Q64.64 |
| `timestamp` | `2026-11-26T09:30:00Z` | `block.timestamp`, deadlines, expiries |
| `duration` | `7d 3h 20m` | lock-ups, periods |
| `string`, `s` | `"ETH-A"` | text stored in a `bytes32` |
| `default` | the value as the debugger decodes it | exempting values from a rule |

A fixed-point value is exact. A `q` value is exact when its fraction ends within 18 digits,
and otherwise cut there and marked `…`, so a rounded number never passes for an exact one.
Signed values keep their sign in every format but `hex` and `binary`, which write the
two's complement as it is stored.

`decimals:@decimals` takes the number of decimal places from a state variable of the
contract executing, which is how a token's amounts read in its own decimals without saying
what they are. Such a rule never applies to the variable it reads, so a broad one leaves
`decimals = 6` as it is. It works where the contract keeps them in storage, as USDC does; a token
that returns a constant from `decimals()`, as OpenZeppelin's `ERC20` does, keeps nothing to
read, and the value says so next to the number rather than guessing:

```text
uint256 amount = 1500000 <decimals unknown: no state variable named `decimals` in the storage layout>
```

For such a token, name the decimals: `-f decimals:18 --contract Token`.

### `type summary add -s <template> [<type>...] [--var <name>]... [--contract <name>]`

Show a value as a one-line template. `${var}` is the value itself, `${var.member}` (or
`${member}`) a member of a struct, `${var.items[2]}` an element, and a placeholder may end
in `%<format>` to write that part in a format:

```text
soldb> type summary add -s "${liquidity%wad} in [${tickLower}, ${tickUpper}]" Position
Summary #4 added: "${liquidity%wad} in [${tickLower}, ${tickUpper}]" for Position
soldb> print position
struct Pool.Position position = 3 in [-10, 10] [slot 0x3, summary]
soldb> type summary add -s "${var%decimals:6} USDC" --var balances --contract USDC
```

A part without a format is shown with the formats that match it. Summaries match the way
formats do, and apply to structs and to single values; the one added last wins.

### `type format list`, `type summary list`

List the rules, numbered, in the order they were added, each written as the arguments that
set it, so a list can be pasted into an init file.

### `type format delete <n>`, `type format clear`

Remove one rule by number, or all of them; `type summary delete` and `type summary clear`
do the same for summaries.

### `.soldbinit`

Formats belong to a project rather than to one session, so a session starts by running the
commands in `.soldbinit` in the current directory, when there is one, before any `-x`
command. `--init <file>` reads another file instead and `--no-init` reads none. Lines that
start with `#` are comments:

```text
# Token amounts
type format add -f decimals:@decimals --var balance* --var totalSupply --var amount --var value
type format add -f decimals:18 --contract WETH --var balanceOf --var totalSupply
type format add -f timestamp --var *deadline* --var *Timestamp
type summary add -s "${var%decimals:6} USDC" --var balances --contract USDC
```

What the commands answer is not printed; the session says once how many it read, and a
command that fails is reported on stderr with its file and line. An init file can hold any
command, breakpoints and movements included, except `quit` and `tui`.

The DAP server takes the same commands: in the debug console, and from the
`initCommands` array of the launch arguments, as LLDB's adapter does:

```json
{"request": "launch", "traceFile": "trace.json",
 "initCommands": ["type format add -f decimals:6 --var balances"]}
```

So do the WebAssembly bindings, through `trace.formatCommands`, which takes the text of a
`.soldbinit`; see [the WebAssembly API](wasm.md#api).

## Metadata

### `info resources`

Print the ETHDebug resources loaded for the active debug session.

```text
soldb> info resources
```

Use JSON output when scripting the REPL:

```text
soldb> info resources --json
```

This command requires the interactive session to be started with ETHDebug metadata.

## Display Mode

### `mode`

Print the current display mode.

### `mode source`

Aliases: `mode src`

Show the source location and line at each stop (the default).

### `mode asm`

Aliases: `mode assembly`

Show the EVM stack at each stop instead of the source.

## Help

### `help [<command>]`

Aliases: `h`, `?`

Print every command with its usage and a line saying what it does, grouped as this page
is; `help <command>` prints one command's usage, aliases, and details, such as the
breakpoint targets under `help break` or where local values come from under `help vars`.

The same list is available before a session exists, which is where a script that passes
commands with `-x` needs it:

- `soldb trace --help`, `soldb replay --help`, `soldb simulate --help`, and
  `soldb run --help` print it after their options.
- `soldb commands` prints the list, and `soldb commands <command>` what `help <command>`
  prints. An unknown command is an error.
- `soldb commands --json` prints the commands as one JSON array, each with its `name`,
  `aliases`, `usage`, `summary`, `details`, and `group`, for a tool that builds its own
  description of the debugger.

### `tui`

Open the full-screen view over this session; `q` there returns to the prompt.

## Exit

### `quit`

Aliases: `exit`, `q`

Exit the interactive debugger.

## Example Session

```text
soldb> break TestContract.sol:30
Breakpoint #1 set at TestContract.sol:30
soldb> continue
Breakpoint #1 hit at step 299, TestContract.sol:30
TestContract.sol:30 in increment  (step 299/1071, pc 1899, PUSH2, gas 955476)
   30 |         increment2(amount);
soldb> step
TestContract.sol:39 in increment2  (step 301/1071, pc 1678, JUMPDEST, gas 955465)
   39 |     function increment2(uint256 amount) public {
soldb> finish
TestContract.sol:30 in increment  (step 962/1071, pc 1903, JUMPDEST, gas 950160)
   30 |         increment2(amount);
soldb> next
TestContract.sol:32 in increment  (step 963/1071, pc 1904, PUSH2, gas 950159)
   32 |         emit CounterIncremented(counter);
soldb> reverse-next
TestContract.sol:30 in increment  (step 962/1071, pc 1903, JUMPDEST, gas 950160)
   30 |         increment2(amount);
soldb> q
Exiting debugger.
```
