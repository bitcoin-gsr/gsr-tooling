# Building a leaf

`gsr build` turns one source text into the script of a leaf. The source is written in the programs of
[stack scheduling](stack-scheduling.md), with three additions: values given from outside, functions, and loops
with a fixed number of rounds. One call schedules the code, joins and compresses it, verifies the result against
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
  where an operand goes: `ok = spent 5000 : LESSTHANOREQUAL`.
- **Names are rebound.** `node = node sibling : CAT SHA256` gives `node` a new value. `a, b = b, a` and
  `start = node` only name values.
- **Functions.** `fn name(values) -> results:` with an indented body. A call is `results = name(values)`, or
  `name(values)` alone if it has no results; a call with one result may stand where a value goes, in a call or
  among operands: `node = thash(adrs(level, pos), node)`. Functions are inlined, see only their values and the
  constants, and call only functions defined above them.
- **Loops.** `repeat N:` runs its body N times. `for item in path:` runs it once per item of the array `path`,
  from the top of the stack down; `for a, b in pairs:` takes two items a round, `a` from above `b`. What a round
  names is gone after it; a name of before the loop that the body rebinds carries its value to the next round
  and past the loop. A loop inside a loop is not supported yet (a loop in a function is).
- **`in` and `out`.** `in` names the witness, bottom of the stack first, and `name[N]` stands for N items that
  one `for` loop takes. `out` names what remains. A leaf starts with an empty altstack and leaves one item;
  `--piece` builds a part of a leaf, with any stacks before and after (`in a b | c`).
- **`drop name`.** Every result and every item of `in` must be used. `drop` says that a value is meant to go
  unused: typically one that the last round of a loop computes like every round, as `pos` above.

## What the build does

1. **Expands** the source to one program without functions and loops (`--program` writes it). Each value gets a
   name of its own: the first value named `node` is `node`, the second `node'2`.
2. **Schedules** the code between the loops and one round of each loop, each as a program of its own with the
   stacks at its ends fixed.
3. **Joins** them, the round's code once per round, and **verifies** the script against the expanded program.
4. **Compresses** the script: the rounds become calls of one macro. The compressed script is verified too.
5. **Checks** it with `gsr check`. An error fails the build, and so does a script that does not take the witness
   items `in` names.

The summary on stderr has the sizes, the witness items in order, the bytes of each stretch of code and the
report of the check. `unrolling_charge` is what the macros cost in varops (300 per unrolled instruction and
reference, plus the write cost of the unrolled script): a spend that is limited by its varops and not by its
bytes can be lighter with `--plain`, as [macro-optimization.md](macro-optimization.md) works out. `--plain` writes the script before compression, and `--trace` lists it with the named stack
after every instruction.

### Loops

All rounds of a loop run the same code, so that they compress to one macro. For that the stack has the same
layout before every round:

```
what lives past the loop | the array | what the loop does not read | the values the rounds keep
```

- The values a round keeps are the names it rebinds and the values of before the loop that it reads. The build
  tries their orders (all of them up to four values) and takes the one with the least code in the round, the
  code before the loop and, after the last loop, the code that follows.
- A value that is read after the loop but not in it stays below the array if it is there already. Otherwise it
  lies above the array and every round reaches past it, which costs nothing per value up to a depth of 16.
- A constant is pushed where it is read, in every round: once the round is a macro it is there once.
- The code before the loop brings the stack into this layout, and the code after it drops what the last round
  left and nothing reads.

So the order of `in` matters: an array is cheapest below the values its loop works on, and above the arrays of
later loops.

## What is checked

The script is verified against the expanded program, as [`gsr schedule --verify`](stack-scheduling.md#the-check)
does it: it leaves exactly the outputs and applies exactly the program's opcodes to the same operands. Nothing of
steps 2 to 4 has to be trusted for that, neither the layouts nor the search nor the compression.

Not checked:

- that the expansion is right. It is small (inlining and unrolling), and `--program` shows its result;
- that the source says what the protocol needs. A rule that is missing from the source is missing from the leaf;
- what the opcodes do, script sizes and varops, as for every scheduled program.

## Limits

- The order of the rules is the tool's: which of two failing rules fails first is not fixed.
- No branches, no loop inside a loop, no loop whose number of rounds depends on the witness.
- The code between two loops is one program for the scheduler: at most 128 operations and 250 values.
- Expressions are still opcodes (`a b : ADD`), rules are opcodes that fail, and `OP_TX` fields are selector
  bytes.
- A value pushed in two stretches of code is pushed twice. `gsr anchor` is not part of the build.
