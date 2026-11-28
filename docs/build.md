# Building a leaf

`gsr build` turns one source text into the script of a leaf. The source is written in the programs of
[stack scheduling](stack-scheduling.md), with these additions: values given from outside, functions, functions
compiled once (`sub`), values from the witness that the leaf only checks (`hint`), branches, and loops with a fixed
number of rounds. One call schedules the code, joins and compresses it, verifies the result against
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
  of any size (`2^64 + 12288`); `+`, `-`, `*`, `/` (rounded down) and `%` by any number but 0, and `^` (to the power of) group
  as in arithmetic, and a constant takes the constants above it. Data (`0x…`, text) is not a number;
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
- **Subs.** `sub name(values) -> results:` is written and called as a function is, and means the same: the
  program the script is verified against is the one `fn` gives. The difference is how it is compiled: shared, the
  body is compiled once, with its operands on top of the stack in the order written and its results left on top
  in order, and every call runs that code, which the scheduler places as one operation of the caller; written out
  at every call, the body becomes one macro of the compressed script. Placed, each call is compiled where it runs,
  its operands left where they lie ([Subs](#subs)). A sub may hold operations, calls of the
  functions and subs above it, loops, branches, `raw` lines and hints. For now each result must be a value of
  its own that an operation of the body makes (not a value it takes, a constant or another result), and the
  body must read every value it takes.

  ```
  sub mulmod(a, b, p) -> r:
      hint q:<65536 m:<256
      x = a b : MUL
      y = q p : MUL
      z = y m : ADD
      = z x : NUMEQUALVERIFY
      r = m p : OVER GREATERTHAN VERIFY
  ```
- **Hints.** `hint q:<65536 m:<256` declares values that the witness gives and the leaf only checks: a quotient,
  a remainder, an inverse. The line goes at the top level, in the body of a function or a sub and in the body of
  a loop; each time it is expanded it declares new values, one each round of a loop and one each call of a
  function. Their sizes are taken as given, and `given` lists them. Each must be read by an operation, in the
  block that declares it (not in a loop or branch inside it), in one stretch of code between loops, branches and
  `raw` lines. A hint inside a side of an `if`, also through a call, is refused for now. They wait on the
  altstack in the order the script reads them, the first on top, and each comes off with one
  `OP_FROMALTSTACK` where it is read, inside a sub's body too ([Hints](#hints)).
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

1. **Expands** the source to one program without functions, subs and loops (`--program` writes it, without
   searching for a script). Each value gets a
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
   items `in` names. A piece is checked as a part of a leaf, which starts with its altstack items and its hints on
   the altstack and ends with its outputs on the stack (`gsr check --altstack N --left N`); its errors are reported
   and do not fail the build.

The summary on stderr has the sizes, the witness items in order (`witness`) with the size of each (`witness_sizes`),
the bytes of each stretch of code, each sub with the bytes of its body and how often it runs (`subs`, for a
source with subs), and the report of the check. `given` lists the sizes of `in` that no rule of the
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

### Subs

The calls of a sub are compiled one of two ways, `--subs shared` or `--subs placed`; the default, `--subs auto`,
takes shared for the fewest bytes, and for the fewest varops (`--cost varops`) chooses for each sub.

**Shared.** Each shared sub that the leaf runs is compiled once, in the order the subs are defined: its body is
expanded on values of its own, as every call expands it, and compiled as the code between loops and branches is,
from its operands to its results, with loops and branches laid out as anywhere else. A call is then, in the code
of the caller, a [raw operation](stack-scheduling.md#raw-operations): the body's code on the call's operands,
leaving its results, and taking off the altstack the hints of this call in the order the body reads them,
through its own calls and the rounds of its loops. The scheduler places it like any other operation, which
brings its operands to the top first.

**Placed.** Each call is a stretch of code of its own, as a loop or a branch is: its body, inlined, is compiled
from the stacks as they are at the call to the stacks after it. The code before the call ends with what lay there
and is still read in place and the new values that are still read above, in the order made; after the call, the
operands that nothing reads later are gone from where they lay, the rest of the stack is where it was, and the
results lie on top in the order declared. The body reads its operands where they lie, which on a deep stack saves
the moves that bring them up, and its hints off the altstack itself. Calls of other subs in the body are compiled
their own way. A body of one stretch of code without hints is searched at the first call only: every later call
replays its schedule where its items lie, each copy or move of an item made of the item that corresponds to it at
the depth it has there, a copy or move of several items kept where they lie as they did and else written as
copies and moves of each. The replay is verified against the call's program, and where it fails or costs more
than 5% over the first call, the call is searched too and the cheaper kept. Calls on stacks of one layout share
their code, so that the compression makes their code one macro but for the depths; pieces that differ only in
the names of their values are searched once. A body with loops, branches, raw code or hints is searched at every
call.

**Auto.** For the fewest varops, each sub in the order defined is tried both ways, the subs before it as decided
and those after it shared, and the way whose copies and moves cost fewer varops over the whole run, every round
and call counted, is kept; shared on a tie. That compiles the leaf twice for each sub. The summary lists each sub
with how often the script runs it, the way it was compiled (`way`), and the bytes of its body or, placed, of its
first call (`subs`); `varops` is what the copies, moves and pushes cost over the whole run, as the build prices
them.

A pairing step of 47 operations on 12 operands, called three times on a stack of 37 items, with `--cost varops`
(varops counted by Bitcoin Core for the plain script):

| Way | Plain bytes | Varops | Compressed | Build |
|---|---|---|---|---|
| shared | 2,751 | 1,239,882 | 354 | 25 s |
| placed, without replay | 2,693 | 1,197,121 | 397 | 38 s |
| placed, with replay | 2,691 | 1,197,267 | 346 | 18 s |
| auto (takes placed) | 2,691 | 1,197,267 | 346 | 41 s |

The calls in place take 42,600 fewer varops, and with the replay the code of the three calls differs only in
the depths of its copies and moves, which the compression shares. A chain of `mulmod` (13 bytes, two hints)
with `--cost varops`: shared 68 bytes and 83,923 varops, placed 97 bytes and 69,284; auto places `mulmod` and
keeps `cube`, which calls it, shared. 300 placed calls of one layout build in 0.3 seconds, one in 0.03.

The compression is the one of every script: the body is written out at every call in the plain script, and the
compression makes it a macro. A body of 22 bytes called 20 times is 460 bytes before compression and 53 after
(119 with `fn`); 5,000 calls of a 13-byte body that reads two hints, with an addition between each two, build in
5 seconds to 172 bytes (100,001 before compression, of which 10,000 are the prologue), against 226 bytes and 12
seconds with `fn`.

### Hints

A leaf's witness is the items of `in`, then the hints in the order the script reads them, the first one read
deepest; the script begins with one `OP_TOALTSTACK` for each, which puts the first one read on top of the
altstack. `witness` and `witness_sizes` in the summary list the hints by their names in the expanded program
(`q`, `q'2`, … in the order their lines were expanded), so a generator computes their values in that order. A
piece (`--piece`) has no prologue: its hints wait on the altstack above its altstack items, which must then
stay where they are.

The order is chosen where the hints are read: the scheduler places the hints of a stretch of code as
[`gsr schedule`](stack-scheduling.md#hints) does, the rounds of a loop read theirs in the order its first round
reads its own, and the order of the script is that of its stretches, rounds and calls in turn.

The build keeps one invariant for that: wherever code reads hints, itself or through a call, the only items above
the hints still waiting on the altstack are ones that this code put there itself. So a loop parks values on the
altstack between its rounds only where no hint is read from the loop on to the end of the code it is part of
(where none is, the layouts are tried as before), and the altstack items of a piece stay below the hints. A
branch and `out … | rest` put nothing on the altstack across code that reads hints.

## What is checked

The script is verified against the expanded program, as [`gsr schedule --verify`](stack-scheduling.md#the-check)
does it: it leaves exactly the outputs and applies exactly the program's opcodes to the same operands. Nothing of
steps 2 to 4 has to be trusted for that, neither the layouts nor the search nor the compression. Subs are inlined
in that program as functions are, so neither the compilation of a body nor the order of the hints is trusted:
for a leaf the program takes the hints as its last inputs, in the order of the witness, and the script with its
prologue is verified, plain and compressed; for a piece the program has its hints placed in that order on the
altstack (`Program::with_hints`). `--program` writes the expanded program with its `hint` lines and no trace of
the subs; `gsr schedule` takes it.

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
  and then window by window. A search that tries more than 8,000,000 moves at the narrowest beam, or 2,000,000
  at a wider one, gives up, as one of a program with many items on the stack and long operations does; the code
  is then also scheduled greedily and window by window, and the smallest result is kept. Where at least 12 items
  lie in place at the bottom of a piece and are only read, as below the code of a step that works on top of a deep
  stack, the search leaves them out of its states and copies each from where it lies
  ([the search](stack-scheduling.md#the-search)). The scheduler does not look across loops and branches: the
  layouts around a loop or a branch are chosen with the code next to it, not with all of the leaf.
- The values a branch works on are moved to the top of the stack before it, also where reaching down from one
  side would be shorter.
- `raw` instructions are found in the script by their bytes. If the code scheduled around them happens to hold
  the same bytes, the build fails with an internal error: use an ordinary operation for one or two opcodes.
- `raw` instructions take and leave items of the stack only, not of the altstack.
- Hints inside a side of a branch, a hint read in another stretch of code than the one that declares it, and
  `table` lines are not done yet. A sub has no parameters of its own known at compile time (a constant it is
  called with is an operand like any other), and its results are values its body makes. A hint read inside a
  sub's body costs no more than its `OP_FROMALTSTACK`.
- Where hints are read, a loop keeps the values its rounds work on on the main stack.
- Two `raw` lines with the same instructions and operands both run, but the check cannot tell one from two.
- Expressions are still opcodes (`a b : ADD`), rules are opcodes that fail, and `OP_TX` fields are selector
  bytes, whose sizes are not followed.
- Sizes are used to find mistakes, not yet to save bytes: a check that cannot fail stays in the script.
- A value pushed in two stretches of code is pushed twice. `gsr anchor` is not part of the build.
