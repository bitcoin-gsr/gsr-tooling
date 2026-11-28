# Using `gsr build`: a brief for an agent

`gsr build` turns one source file into a Tapleaf 0xC2 script. You name values and write operations; the tool
chooses the stack code, compresses it, verifies the script against your source and runs `gsr check` on it.

The binary is `target/release/gsr` in this repository after `cargo build --release`. The full reference is
[build.md](build.md) and [stack-scheduling.md](stack-scheduling.md).

## Source

```
param ROOT                                  # value from --param ROOT=0x…
const LEVELS = 8

fn parent(node, sibling, pos) -> node, pos:
    bit  = pos : 1 AND
    node = node sibling bit : ROLL CAT SHA256
    pos  = pos : 1 RSHIFT

in  path[LEVELS] leaf pos                   # witness, bottom of the stack first
out ok
node = leaf : SHA256
for sibling in path:                        # one round per item, from the top
    node, pos = parent(node, sibling, pos)
drop pos
ok = node ROOT : EQUAL
```

- An operation is `results = operands : instructions`. The operands are on top of the stack in the order written,
  last on top. Instructions are opcode names without `OP_`, decimal numbers, `0x…` data and `"text"` without
  spaces.
- `= a b : EQUALVERIFY` (no results) is a rule that only has to run.
- A name can be rebound: `node = node x : CAT SHA256`. `a, b = b, a` only renames.
- `const` and `param` names work as operands, among instructions, as array lengths and as round counts. A literal
  can be an operand: `ok = x 5000 : LESSTHAN`.
- `fn name(values) -> results:` is inlined. A call with one result can stand where a value goes:
  `node = thash(adrs(level, pos), node)`. A function sees only its values and the constants, and calls only
  functions defined above it.
- `sub name(values) -> results:` is a function compiled once: every call runs the same code, and the compressed
  script holds it once as a macro. Use it for a primitive called many times (a field multiplication, a curve
  step). Each result must be made by an operation of the body, and the body must read every value it takes.
  With `--cost varops` the build also tries each call compiled where its operands lie (`--subs placed`), which
  saves the moves that bring them to the top of a deep stack, and keeps the way with fewer varops; `subs` in the
  summary says which (`way`).
- `hint q:<65536 m:<256` takes values from the witness that the leaf only checks (a quotient, an inverse). In a
  function, a sub or a loop body each call or round gets its own. Read each where it is declared, in one stretch
  of code (not inside a nested loop or branch, not on both sides of a loop); not in an `if` side yet. The
  witness ends with the hints in the order `witness` lists them; generate their values in that order.
- `repeat N:` runs N rounds. `for x in arr:` runs one round per item of an `in` array; `for a, b in arr:` takes
  two per round. `for j in 0..8:` names the round number, and `const W = [3, 5, 9]` is a list read as `W[j]`:
  both are values, named among the operands (`x = acc j W[j] : ADD MUL`), never among the instructions.
- Constants take expressions: `const AUTH = 16 * LEVELS`, `2^64 + 12288`, `bytes(255 - LEVELS, 1)` for a number
  as data. In a line an expression goes in brackets, `a (64 - 8 * IDX) : LSHIFT` or `sig : (16 * LEVELS) RIGHT`.
  Write the formulas in the source and take only the protocol's own parameters with `param`.
- In a loop, a name bound before the loop carries its new value to the next round and past the loop. A name first
  bound inside the loop is gone after each round. Loops nest; only a loop at the top level takes an array.
- `if value:` with an optional `else:` at the same indentation. The value must be 1 or empty (tapscript fails
  the script on anything else). A comparison, `2 MOD` or `0NOTEQUAL` gives that; `1 AND` does not (it leaves
  `0x00`), and the build refuses it. After the branch a name has the value of the side that ran, if both sides bind
  it or it was bound before; a name that only one side binds is gone. A rule in a side holds only where the
  side runs. A swap that depends on a bit is `if bit:` with `l, r = r, l` inside: it becomes `IF SWAP ENDIF`.

- `name:size` declares a size where a value gets its name: `leaf:116` (bytes), `tag:..8` (at most 8 bytes),
  `pos:<256` (a number below 256, shortest encoding). On `in` it is taken as given; on a result, a function
  value (`fn f(node:32) -> out:32:`), a loop item or `out` it is checked. Declare the witness sizes on `in` and
  the sizes you rely on where they matter: a wrong length is otherwise invisible.

## Commands

```
gsr build leaf.gsr --param ROOT=0x… -o leaf.hex   # compressed script, hex
gsr build leaf.gsr … --trace      # each instruction with the named stack after it
gsr build leaf.gsr … --program    # the expanded program the script is verified against
gsr build leaf.gsr … --sizes      # every value of the expanded program with its size
gsr build leaf.gsr … --plain      # script before compression
gsr build leaf.gsr … --varops N   # macros chosen for the weight of a spend whose plain script runs with N varops
gsr build part.gsr --piece        # a part of a leaf: any stacks, e.g. `in a b | c`
```

The script goes to stdout or `-o`. A JSON summary goes to stderr: `bytes`, `plain_bytes`, `witness` (item names,
first witness item first), `witness_sizes`, `given` (sizes of `in` that nothing in the leaf checks), `blocks`
(bytes per stretch of code and per loop round), `varops` (of the copies and moves over the whole run), `subs`
(bytes of each body, how often it runs and the way it was compiled) and the
`check` report. Errors
name the source line and exit non-zero.

## Rules that will stop you

- Indent with spaces. Names start with a letter. A constant cannot have an opcode's name (`DEPTH`, `SIZE`, `ADD`,
  …).
- Every result and every `in` item must be used, or named in `drop`. After a loop you usually need `drop` for a
  counter or position that the last round still computes. Decide whether it should be checked instead of dropped.
- A leaf starts with an empty altstack and `out` names exactly one item. Anything else needs `--piece`.
- No round count that depends on the witness. A name bound before a loop or branch cannot be dropped inside it.
- Instructions must run straight through and reach only their operands: no `DEPTH`, `IFDUP`, `IF`, `1NEGATE`,
  macros. A branch is an `if` block, not `IF` among the instructions.
- The way out for code that needs those: `raw results = operands : instructions`. You declare what it takes and
  leaves; the tool keeps it as written, in place, with the operands on top in the order named. The check trusts
  the declaration, so keep such lines few and small. `PICK` and `ROLL` with a computed index need a bound right before (`1 AND`, `<c> MIN`, `<c> MOD`, a
  comparison). `TX` needs its 6-byte selector pushed right before it.
- Up to 128 operations between two loops or branches are searched whole; longer code is scheduled greedily and
  then searched window by window.
- Lengths are not what you may expect from Bitcoin script. Arithmetic leaves the shortest encoding (0 is empty,
  a product has no zero bytes at its end); `AND`, `OR`, `XOR`, `INVERT` and `RSHIFT` keep the length of their
  operand; `LSHIFT` always adds bytes; `EQUAL` compares bytes, the numeric comparisons compare numbers of any
  length. The build fails on an opcode that cannot pass for the sizes it finds (`EQUALVERIFY always fails: …`).

## Getting small scripts

- One operation is atomic: the tool does not reorder inside it. Prefer one opcode group per line
  (`s = a b : ADD`, then `t = s K : ADD`) over `t = a b K : ADD ADD`, unless you want that exact sequence.
- The order of `in` is yours and it costs bytes. Put an array below the values its loop works on, and above the
  arrays of later loops.
- A constant read inside a loop costs its bytes once: the round becomes a macro.
- Compare variants by `bytes` in the summary; a build takes well under a second.

## What the check does and does not prove

Proven: the script leaves exactly `out` and applies exactly the opcodes of the expanded source, to the same
operands, before and after compression. Every size you declare outside of `in` holds, if those of `in` do.

Not proven: that your source says what the protocol needs, what the opcodes compute, the sizes you declare on
`in`, varops, and the limits on the stack. Still run the leaf on the consensus implementation with valid and invalid witnesses.

## Report back

Say what you had to work around: missing language features, errors that were hard to act on, and bytes you could
only save by hand.
