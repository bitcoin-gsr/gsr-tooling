# Building a leaf

`gsr build` turns one source text into the script of a leaf. The source is written in the programs of
[stack scheduling](stack-scheduling.md), with four additions: values given from outside, functions, branches, and
loops with a fixed number of rounds. One call schedules the code, joins and compresses it, verifies the result against
the source and runs `gsr check` on it.

```
param ROOT                                  # given to the build: --param ROOT=0x…
const LEVELS = 8

fn parent(node, sibling, pos) -> node, pos:
    bit  = pos : 1 AND
    node = node sibling bit : ROLL CAT SHA256
    pos  = pos : 1 RSHIFT

in  path[LEVELS] leaf pos                   # the witness, last item on top
out ok
node = leaf : SHA256
for sibling in path:                        # one round per item of `path`
    node, pos = parent(node, sibling, pos)
drop pos
ok = node ROOT : EQUAL
```

```
gsr build merkle.gsr --param ROOT=0x… -o merkle.hex
```

This leaf is 63 bytes: 117 before compression, where each of the eight rounds is 10 bytes. A hash chain of 15
steps of 26 bytes comes to 47.

## The language

Lines are operations as in a [program](stack-scheduling.md#programs): `results = operands : instructions`, with
`in`, `out`, `drop` and `#` comments. Blocks are indented with spaces. Names start with a letter.

- **Values.** `const NAME = value` and `param NAME` or `param NAME = default` name a number, `0x…` data or
  text without spaces (`"leaf"`). A
  parameter gets its value from `--param NAME=value`. The name stands for the value as an operand, among the
  instructions, as the length of an array and as the number of rounds. A number or `0x…` may also be written
  where an operand goes: `ok = spent 5000 : LESSTHANOREQUAL`. `const NAME = [a, b, c]` is a list, with one value
  for each round of a loop: `NAME[j]` is its value for the round whose number is `j`, and `NAME[2]` its third.
- **Expressions.** Where a constant gets its value, an expression may stand: `const SIGLEN = 531 + IDX + 16 *
  LEVELS`, also as the default of a `param` and as a value of a list. The numbers are whole, not negative and
  of any size (`2^64 + 12288`); `+`, `-`, `*`, `/` (rounded down), `%` and `^` (to the power of) group as in
  arithmetic, and a constant takes the constants above it. Data (`0x…`, text) is not a number;
  `bytes(255 - LEVELS, 1)` is a number as data of that many bytes, lowest first, for a byte or a field that a
  script compares as data. In a line, an expression stands in brackets where a number goes: among the operands
  (`a (64 - 8 * IDX) : LSHIFT`) and among the instructions (`sig : (16 * LEVELS) RIGHT`). Without brackets it
  is the number of rounds (`repeat N - 1:`), an end of a range (`for j in 0..2 * N:`) and the index of a list
  (`W[2 * j + 1]`). With the round number of a loop in it, it is a value of the round like the number itself,
  and goes among the operands. So a source takes the parameters a protocol has, and carries the formulas for
  the rest: a leaf of a signature verifier that took eight parameters for its depth, seven of them computed by
  its caller, takes one.
- **Names are rebound.** `node = node sibling : CAT SHA256` gives `node` a new value. `a, b = b, a` and
  `start = node` only name values.
- **Functions.** `fn name(values) -> results:` with an indented body. A call is `results = name(values)`, or
  `name(values)` alone if it has no results; a call with one result may stand where a value goes, in a call or
  among operands: `node = thash(adrs(level, pos), node)`. Functions are inlined, see only their values and the
  constants, and call only functions defined above them.
- **Loops.** `repeat N:` runs its body N times. `for item in path:` runs it once per item of the array `path`,
  from the top of the stack down; `for a, b in pairs:` takes two items a round, `a` from above `b`. What a round
  names is gone after it; a name of before the loop that the body rebinds carries its value to the next round
  and past the loop. Loops go inside loops, branches and functions; only a loop at the top level takes an array.
  `for j in 0..8:` runs eight rounds and names the number of each, from 0 to 7 (`for j in FIRST..END:` with
  constants). The number and the values of lists (`WEIGHT[j]`) are values of the round, to be named among the
  operands: `x = acc j WEIGHT[j] : ADD MUL`.
- **Branches.** `if value:` runs its body where the value is 1 and the body of an `else:` at the same indentation
  where it is empty (anything else fails the script: the rule of tapscript). A low bit is `pos : 2 MOD`, not
  `pos : 1 AND`, which leaves `0x00` and not the empty item; the build refuses such a condition. A name that both sides bind, or
  that was bound before, has the value of the side that ran; a name only one side binds is gone after the
  branch. A rule in a side holds only where that side runs.

  ```
  bit  = pos : 2 MOD
  l, r = sibling, node
  if bit:
      l, r = r, l          # compiles to IF SWAP ENDIF
  node = l r : CAT SHA256
  ```
- **Raw instructions.** `raw results = operands : instructions` is for code the build cannot look into: its own
  `OP_IF`, `OP_IFDUP`, `OP_DEPTH`. The line declares what the instructions take and leave. They stay as written
  and where they are written: the code before brings the operands to the top in the order named, and no
  operation moves across the line. In a function, they can be called by name.

  ```
  fn accept(sample) -> ok:
      raw ok = sample : DUP 0 GREATERTHAN IF 12289 LESSTHAN ENDIF
  ```
- **`in` and `out`.** `in` names the witness, bottom of the stack first, and `name[N]` stands for N items that
  one `for` loop takes. `out` names what remains. A leaf starts with an empty altstack and leaves one item on the stack; it
  may leave more on the altstack (`out ok | rest`), which the interpreter does not look at. `--piece` builds a
  part of a leaf, with any stacks before and after (`in a b | c`).
- **Sizes.** `name:size` declares the [size](stack-scheduling.md#sizes) of a value where it gets its name:
  `leaf:116` is 116 bytes, `tag:..8` at most 8 bytes, `pos:<256` a number below 256 in its shortest encoding. A
  constant may stand in a size (`node:HASH`). On `in` a size is taken as given, `path[LEVELS]:32` for every item
  of the array, and so is one on the results of a `raw` line. Everywhere else it is checked: on a result, on
  the values a function takes and gives (`fn parent(node:32, sibling:32, pos) -> node:32, pos:`, at every
  call), on the items of a loop (`for sibling:32 in path:`) and on `out`.
- **`drop name`.** Every result and every item of `in` must be used. `drop` says that a value is meant to go
  unused: typically one that the last round of a loop computes like every round, as `pos` above.

## What the build does

1. **Expands** the source to one program without functions and loops (`--program` writes it, without searching
   for a script). Each value gets a
   name of its own: the first value named `node` is `node`, the second `node'2`. The program is read for the
   [sizes](stack-scheduling.md#sizes) of its values (`--sizes` lists them): a value that is not of the size
   declared for it fails the build, and so does an opcode that cannot pass, such as an `OP_EQUALVERIFY` of 20
   bytes with 32 or an `if` on a value that is never empty.
2. **Schedules** the code between loops and branches, one round of each loop and the two sides of each branch,
   each as a program of its own with the stacks at its ends fixed.
3. **Joins** them, the round's code once per round and the sides between `OP_IF`, `OP_ELSE` and `OP_ENDIF`, and
   **verifies** the script against the expanded program.
4. **Compresses** the script: the rounds become calls of one macro. The compressed script is verified too.
5. **Checks** it with `gsr check`. An error fails the build, and so does a script that does not take the witness
   items `in` names.

The summary on stderr has the sizes, the witness items in order (`witness`) with the size of each (`witness_sizes`),
the bytes of each stretch of code and the report of the check. `given` lists the sizes of `in` that no rule of the
source establishes: the leaf relies on them, and nothing in it checks them. `unrolling_charge` is what the macros
cost in varops (300 per unrolled instruction and reference, plus the write cost of the unrolled script): a spend
that is limited by its varops and not by its bytes gets heavier through macros, as
[macro-optimization.md](macro-optimization.md) works out. For such a spend, `--varops N` chooses the macros for its
weight: `N` is what the script runs with for the witness of the spend, without macros (run the `--plain` script with
Bitcoin Core's `bitcoin-util evalscript`), and `--weight W` the weight of the transaction without the script. The
summary then has the `weight` the spend pays for. `--cost varops` schedules the code of each piece for the fewest
varops of its copies and moves instead of the fewest bytes ([stack-scheduling.md](stack-scheduling.md#varops)), with
300 more for each instruction, as the compression makes most of the code the body of a macro, which pays that for
every instruction it substitutes, and compares the layouts of loops by the varops of every round ([Loops](#loops)).
`--plain` writes the script before compression, and `--trace` lists it with the named stack after every instruction.

### Loops

All rounds of a loop run the same code, so that they compress to one macro. For that the stack has the same
layout before every round:

```
what lives past the loop | the array | what the loop does not read | the values the rounds keep
```

and on the altstack, above what lay there before, the other values the rounds keep.

- The values a round keeps are the names it rebinds and the values of before the loop that it reads. Each lies
  on the stack above the array or on the altstack. With a value on the altstack a round reaches the array and
  the other values without going past it, and pays an `OP_FROMALTSTACK` and an `OP_TOALTSTACK` for it: a Merkle
  level that keeps its position there is 19 bytes and not 20, one with four more values 35 and not 37.
- The build tries the orders on the stack (all of them up to four values). Then it tries layouts with values on
  the altstack: all of them up to three values, and for more the layouts next to the smallest found (one value
  moved to the other stack or to another place of its own), as long as that finds a smaller round. How many
  layouts it tries in all falls with the size of a round: up to 197 for a round of 37 bytes, 10 for one of 100
  bytes, and from 216 bytes the orders on the stack only. A long round takes longer to schedule and gains less.
- It takes the layout with the least code in the round, the code before the loop and, after the last loop, the
  code that follows. A loop inside the round counts with one of its rounds, as a macro holds it once. A layout
  with values on the altstack is compared at a narrow beam with many others, so it is taken only if it is still
  the smaller one at the narrowest beam of the build (300 by default).
- With `--cost varops` the layouts are compared by the varops of their copies and moves instead: those of the
  code before the loop, of every round and of the code after it. Which layouts are tried still depends on the
  bytes of a round. On a Keccak-f permutation of 24 rounds this gains nothing over the layout chosen by bytes,
  even with 40 layouts tried: at the narrow beam the layouts are compared with, the search varies by more than
  the layouts differ.
- A round whose code the script has already counts as a reference to it. Two loops that run the same function
  so get the same layout where they can, and share one macro.
- A value that is read after the loop but not in it stays below the array if it is there already. Otherwise it
  lies above the array and every round reaches past it, which costs nothing per value up to a depth of 16.
- A constant is pushed where it is read, in every round: once the round is a macro it is there once.
- A round number and the values of lists differ from round to round, so they are pushed before the round, the
  number first, and the round finds them on top of the stack: the script is `0 @R 1 @R 2 @R` with the round
  `@R` as one macro. A round that does not read its number gets none. Five layers of a signature verifier
  written as `for j in 0..5:` are 538 bytes, and 685 written out as five calls.
- The code before the loop brings the stack into this layout, and the code after it drops what the last round
  left and nothing reads.

So the order of `in` matters: an array is cheapest below the values its loop works on, and above the arrays of
later loops.

### Branches

Both sides of a branch leave the same stack. Before it, the values the sides work on lie on top, with the
condition above them:

```
what lives past the branch | the values the sides read | the condition
```

- After the branch, a value that differs between the sides lies where the value lay that it is on one side (if
  nothing reads that one any more), or on top. So `l, r = r, l` on one side is a `SWAP` there and nothing on the
  other.
- The build tries the orders of the values as for a loop, and both choices of side. A side without code is left
  out: `IF … ENDIF`, or `NOTIF … ENDIF`.
- A value that only one side reads is dropped on the other side, if nothing reads it later.
- In the expanded program a branch is `if value` … `else` … `end`, followed by one line `name = a else b` for
  each value that differs. A value that differs but that nothing reads is left out.

## What is checked

The script is verified against the expanded program, as [`gsr schedule --verify`](stack-scheduling.md#the-check)
does it: it leaves exactly the outputs and applies exactly the program's opcodes to the same operands. Nothing of
steps 2 to 4 has to be trusted for that, neither the layouts nor the search nor the compression.

The sizes are checked on the expanded program, apart from the script: they hold for whatever script computes
the program.

Not checked:

- what `raw` instructions do: that they take and leave the items their line declares, and nothing else;
- the sizes given for `in`. The summary lists those that no rule establishes (`given`);
- that the expansion is right. It is small (inlining and unrolling), and `--program` shows its result;
- that the source says what the protocol needs. A rule that is missing from the source is missing from the leaf;
- what the opcodes do beyond the sizes of their results, script sizes and varops, as for every scheduled
  program.

## Limits

- The order of the rules is the tool's: which of two failing rules fails first is not fixed.
- No loop whose number of rounds depends on the witness.
- A round number, a value of a list or an expression of a round number cannot stand among the instructions
  (`x : j ADD`), where every round would need code of its own, and an expression reads the number of one loop,
  not of two. A loop over an array does not name its number.
- An expression is of constants: there is none of the values of the stack (`left - (ain - aout)` is still
  `left ain aout : SUB SUB`). `--param` takes a value, not an expression, and a size (`name:size`) a constant.
- The code between two loops or branches is one program for the scheduler. Above 128 operations or 250 values
  the search does not take it whole: it is scheduled as `gsr schedule` schedules a program of that size, greedily
  and then window by window. The scheduler does not look across loops and branches: the layouts around a loop
  or a branch are chosen with the code next to it, not with all of the leaf.
- The values a branch works on are moved to the top of the stack before it, also where reaching down from one
  side would be shorter.
- `raw` instructions are found in the script by their bytes. If the code scheduled around them happens to hold
  the same bytes, the build fails with an internal error: use an ordinary operation for one or two opcodes.
- `raw` instructions take and leave items of the stack only, not of the altstack.
- Two `raw` lines with the same instructions and operands both run, but the check cannot tell one from two.
- Expressions are still opcodes (`a b : ADD`), rules are opcodes that fail, and `OP_TX` fields are selector
  bytes, whose sizes are not followed.
- Sizes are used to find mistakes, not yet to save bytes: a check that cannot fail stays in the script.
- A value pushed in two stretches of code is pushed twice. `gsr anchor` is not part of the build.
