# Stack scheduling

A script computes with values it cannot name: an operation takes the top items of the stack, so every value has to
be copied or moved to the top when it is needed. `gsr schedule` takes code that names its values and writes the
stack code: it chooses the order of the operations and the copies and moves between them, for the fewest bytes.
What it writes is checked by running it on the named inputs (`Program::verify`), independently of the search.
The scheduler keeps the grouping of concatenations as written; only the check knows that it does not matter.

It schedules straight-line code, without loops or branches; the check also takes branches.
[`gsr build`](build.md) adds constants, functions, branches and loops on top and builds a whole leaf from one
source. The objective is the fewest bytes, or with `--cost varops` the fewest [varops](#varops) for the copies and
moves. Every program is also read for the [sizes](#sizes) of its values, which finds opcodes that cannot pass.

## Programs

```
in  node sibling pos | root          # the stack, bottom to top, and after `|` the altstack
out parent pos2 | root
bit    = pos              : 1 AND    # results = operands : instructions
pair   = node sibling bit : ROLL CAT
parent = pair             : SHA256
pos2   = pos              : 1 RSHIFT
```

- `in` and `out` name the items before and after. The code touches nothing below them, so a piece can be scheduled
  on its own and run in the middle of a script. An input that is not an output is dropped. A name that comes
  twice in `in` is one value that is there twice.
- An operation runs its instructions on its operands, which it finds on top of the stack in the order written
  (the last on top), and leaves its results there. Instructions are written as `gsr disasm` lists them: opcode
  names with or without `OP_`, numbers in decimal of any size (their minimal push), data as `0x…` and text without spaces as
  `"…"` (the shortest push of the bytes). `gsr asm` turns such text into a script, so what `--asm` writes can be
  changed by hand and checked with `--verify`.
- An operation without results only has to run: `= parent root : EQUALVERIFY`.
- A number or `0x…` may be written where an operand goes: `= sum 240 : NUMEQUALVERIFY`. It is the value of an
  operation of its own, `_240 = : 240`, which the search places like any other.
- The instructions may reach only their operands and must run straight through: no `OP_DEPTH`, `OP_IFDUP`,
  `OP_CODESEPARATOR`, conditionals, macros or OP_SUCCESSx. `OP_TX` needs its selector pushed right before it.
  `OP_PICK` and `OP_ROLL` may take a computed index if it has a bound: the result of `<c> OP_AND`, `<c> OP_MIN`,
  `<c> OP_MOD` or a comparison. Then every item the index can reach must be an operand.
- Every result must be used, by an operation or as an output, so that no operation is left out. `drop name`
  says that a result is meant to go unused; the code then drops it.
- `name = value` gives a value another name.
- `name:size` where a value is named declares its [size](#sizes): `leaf:116` is 116 bytes, `tag:..8` at most 8,
  `pos:<256` a number below 256. On `in` a size is taken as given; anywhere else it is checked.
- `if value`, `else` and `end`, each on a line of its own, make a branch: the operations of the first side run
  where the value is true, those of the second where it is not. What a side names is gone at `end`. Right after
  it, `name = a else b` names the value that is `a` of the first side or `b` of the second. A program with
  branches is for verifying a script; the scheduler takes none ([`gsr build`](build.md) schedules the sides).
- `raw results = operands : instructions` holds instructions that are not run on terms, so they may be anything:
  `OP_IF`, `OP_IFDUP`, `OP_DEPTH`. The line declares that they take the operands and leave the results. A script
  must hold them as written, on those operands. A program with `raw` lines is for verifying, as one with branches.
- `#` starts a comment.

What an operation computes is found by running its instructions on terms. So nothing has to be declared about it:

- a result with the name of an operand is that operand, left in place (`data size = data : SIZE`);
- operands that may come in another order are found by trying the orders (`OP_ADD`, `OP_XOR`, `OP_EQUALVERIFY`, …);
- operations that compute the same give one value, which is then copied;
- an operation without operands of at most 2 bytes (a small constant) is run again where a copy would cost more.

## The check

`Program::verify(script)` runs the script on the inputs as terms. Copies and moves are executed exactly; every
other opcode is an unknown function of its operands, so `OP_CAT` on `a` and `b` leaves the term `CAT(a, b)`. The
script passes if

1. it leaves exactly the outputs, on both stacks, and never reaches below the inputs;
2. the opcodes it applies, each with its operands, are exactly those the operations of the program apply.

Then the script computes the same outputs as the program read line by line, and fails on the same inputs:
each opcode gets the same operands in both, whatever it does with them.

**The order of the operations is not kept.** The check compares what is applied, not when: of two rules that
both fail, either may fail first, and an operation runs wherever the search puts it after its operands exist. So
an operation must depend on nothing but its operands. Code that works through state the program does not name
(a macro that takes items off the altstack, for one) cannot be an operation. The only facts used about opcodes are
their stack effects (`gsr::opcodes`), that the operands of fourteen opcodes are unordered (`OP_ADD`, `OP_MUL`,
`OP_AND`, `OP_OR`, `OP_XOR`, `OP_EQUAL`, `OP_EQUALVERIFY`, `OP_BOOLAND`, `OP_BOOLOR`, `OP_NUMEQUAL`,
`OP_NUMEQUALVERIFY`, `OP_NUMNOTEQUAL`, `OP_MIN`, `OP_MAX`), the bounds above, and that `OP_CAT` is associative:
`CAT(CAT(a, b), c)` and `CAT(a, CAT(b, c))` are the one term `CAT(a, b, c)`. So a script may group concatenations
differently from the program; for rule 2, each `OP_CAT` of the one must then be part of an `OP_CAT` of the other
(`OP_CAT` has no failure of its own, and a part is never longer than the whole).

**Branches.** At `OP_IF` or `OP_NOTIF` the check runs both sides. They must leave stacks of one size; an item
that differs is the term `(c ? a : b)`, which the program names with `name = a else b`. An opcode applied in a
side is applied where the condition holds, or where it does not, and rule 2 compares that as well. One that both
sides apply to the same operands is applied always, in the script as in the program. The check does not move a
choice out of an opcode: `CAT((c ? a : b), x)` and `(c ? CAT(a, x) : CAT(b, x))` are two terms, so the program
merges where the script does. That the condition is 1 or empty, as tapscript demands, is not checked.

```
in  node sibling right
out parent
if right
  l r = sibling node
else
  l r = node sibling
end
l = l else l
r = r else r
parent = l r : CAT SHA256
```

`IF SWAP ENDIF CAT SHA256` passes for this program.

**Raw instructions.** Where the script holds the instructions of a `raw` line, the check takes the operands and
leaves the results the line declares, as one unknown function of the operands, without looking inside. Whether
the instructions take and leave that many items, and whether their results depend on the operands alone, is
not checked.

`gsr schedule` returns only scripts that pass. `gsr schedule --verify script.hex program` checks any script, for
example one written by hand, against a program. A script with macros is unrolled first, and a program that is
only verified may be of any size (the search takes at most 128 operations and 250 values). So a whole script
can be checked against a generated program that writes its loops out, whatever macros the script uses for
them.

`gsr schedule --trace` writes the script as a listing instead: each instruction with the stack after it, every
value by the name the program gives it and the altstack after `|`. With `--verify script.hex` it lists that
script. The generated code is not meant to be read (the search runs operations in whatever order is shortest),
so the program is the source to keep and the listing is how to follow what the code does with it:

```
              node sibling pos | root
DUP           node sibling pos pos | root
TOALTSTACK    node sibling pos | root pos
1             node sibling pos 1 | root pos
AND           node sibling bit | root pos
ROLL          ROLL(bit, node, sibling) ROLL#1(bit, node, sibling) | root pos
CAT           pair | root pos
SHA256        parent | root pos
FROMALTSTACK  parent pos | root
1             parent pos 1 | root
RSHIFT        parent pos2 | root
```

The check does not cover:

- the varops a spend pays, which depend on the schedule (`OP_ROLL` pays for the items it moves): the search
  [prices](#varops) them, the check does not;
- the limits on the number of stack items and on their total size, which the copies count towards;
- which instruction a failing input fails at;
- what the opcodes do. A pass says that the script applies the program's opcodes to the same operands, whatever
  they compute. The tests in `tests/consensus.rs` run scheduled scripts on values with Bitcoin Core's
  interpreter, against a script compiled from the same program without a search, and compare what the check
  takes for granted about the opcodes with what the interpreter does.

## Sizes

Terms say which opcodes a value comes from, not how long it is: `zero = t : DUP XOR` verifies whether `t` has 32
bytes or 64. So every program is also read for the size of each value: its length in bytes and, as a number, its
range. `gsr schedule --sizes` lists them.

```
in  node:32 sibling:32 pos:<256 | root:32
out parent pos2 | root
bit       = pos              : 2 MOD
pair      = node sibling bit : ROLL CAT
parent:32 = pair             : SHA256
pos2      = pos              : 1 RSHIFT
```

```
node     32 bytes
sibling  32 bytes
pos      a number below 256
root     32 bytes
bit      0 or 1
pair     64 bytes
parent   32 bytes
pos2     0 to 1 bytes, as a number at most 127
```

A size is written after the name, where the name is given its value:

| | |
|---|---|
| `x:32` | 32 bytes |
| `x:16..32`, `x:..32`, `x:16..` | 16 to 32 bytes, at most 32, at least 16 |
| `x:<256`, `x:<2^64` | a number below the bound, in its shortest encoding (0 is the empty item) |

Where the sizes come from:

- **The opcodes**, as the interpreter of Tapleaf 0xC2 runs them. Numbers are unsigned and little-endian, of any
  length, and may end in zero bytes. Arithmetic (`OP_ADD`, `OP_MUL`, `OP_MOD`, `OP_MIN`, `OP_SIZE`, …) and the
  comparisons leave the shortest encoding, where 0 is the empty item. `OP_AND`, `OP_OR` and `OP_XOR` leave an item
  as long as their longer operand, `OP_INVERT` and `OP_RSHIFT` keep zero bytes, and `OP_LSHIFT` adds the bytes of
  the shift whatever the value: `1 OP_LSHIFT` on `0x01` is `0x0200`. Hashes leave 20 or 32 bytes, `OP_CAT` the
  sum, and `OP_SUBSTR`, `OP_LEFT` and `OP_RIGHT` what is there, never failing on a range.
- **`in`**: a size on a name of `in` is taken as given. So is one on the results of a `raw` line and of
  `OP_TX`, whose results are not followed.
- **The rules**. A size holds in every run that passes, so an opcode that only passes on some values says
  something about them: after `OP_EQUALVERIFY` both operands are of one size, after
  `OP_SIZE 32 OP_EQUALVERIFY` the item has 32 bytes, after `256 OP_LESSTHAN OP_VERIFY` the number is below 256,
  the condition of a branch is empty or 1, and what `OP_SUB` takes away is not the larger. Only rules outside
  of branches count.

What is reported, with the line:

- a value that is not of the size declared for it: `zero is 64 bytes, not 32 bytes as declared`. The declared
  size must hold for every value the analysis allows, so an input may need a size for a result to have one;
- an opcode that cannot pass, or an `OP_EQUAL` that is never true: `EQUALVERIFY always fails: h is 20 bytes and
  x is 32 bytes`;
- a condition that `OP_IF` rejects on one side. `bit = pos : 1 AND` is `0x00` for an even `pos`, not the empty
  item, and `OP_IF` fails on it: write `pos : 2 MOD` or `pos : 1 AND 0NOTEQUAL`. (`OP_PICK` and `OP_ROLL` take
  any encoding of their index.)

`Program::given` lists the sizes of `in` that no rule establishes: whoever provides those inputs must see to
them. A size of the witness that the script does not check is only safe where something else fixes it: a hash
of the item that is compared with a committed value, for one.

A number that takes more than 128 bytes is known by its length only. The sizes do not cover the total size of
the stack, and they say nothing of two values together (that two items add up to 64 bytes, say). A bound on the
number is not one on the length: an input below 256 may still be `0x0500`, unless it is declared `<256` or its
`OP_SIZE` is checked.

## The search

A state is the two stacks and the set of operations that ran. A move is an operation whose operands are on top, or
one of `OP_DUP`, `OP_OVER`, `OP_2DUP`, `OP_3DUP`, `OP_2OVER`, `OP_TUCK`, `OP_SWAP`, `OP_ROT`, `OP_2SWAP`, `OP_2ROT`,
`OP_DROP`, `OP_NIP`, `OP_2DROP`, `OP_TOALTSTACK`, `OP_FROMALTSTACK`, `<d> OP_PICK` and `<d> OP_ROLL`. A value is
never copied beyond the uses it still has, never dropped while one is left, and its last copy is not consumed
while another operation wants it.

The states are visited by bytes spent (or [varops](#varops)), and of each size only the `beam` best are kept. A state ranks by

- the bytes of the operations still to run;
- half a byte for each copy still to make or to drop, and for each item on the wrong stack;
- half a byte for each stack item outside the longest run that is in the order it is due in: on top what the
  earliest operation still to run takes, at the bottom the outputs;
- in one of the two rankings, a quarter byte for each pair of outputs in the wrong order.

Each beam width (300, 1000 and 3000 by default) is searched with both rankings, in parallel, and the smallest
script is kept, of two as small the one with fewer varops. The schedule that runs the operations as written and fetches each operand with `OP_PICK` or
`OP_ROLL` is the fallback, so there is always a result; where it is the smallest, `tried` has `null` for every
beam width and `bytes` equals `plain_bytes`. The result can depend on the order of the lines by a byte or two.

The search is not exhaustive, and its result is not proved minimal. On eight pieces of a hash-based signature
verifier with 5 to 14 operations (10 to 64 bytes) it found every time a script as small as the best known, by
hand or by an earlier prototype, in a few seconds each; five of them are smaller than the hand-written code, by
1 to 3 bytes. A program of more than about fifteen operations is better scheduled in pieces with the stacks
between them fixed: the three main pieces above joined into one program of 37 operations come out at 170 bytes,
against 163 bytes piece by piece and 167 bytes by hand, and take half a minute.

Bytes are the size before `gsr compress`. A piece that repeats should be scheduled once and reused, with the same
stack layout before and after each repetition, so that the repetitions are identical and become one macro.

## Varops

A spend pays for the larger of its size and of its varops over 10,000 (BIP 440), and a script that its varops
limit is lighter with fewer copies and moves, even where that takes more bytes. The search prices every move as
Bitcoin Core charges it (`src/script/varops.h` of the gsr branch): 300 for each opcode; a copy (`OP_DUP`,
`OP_OVER`, `OP_PICK`, the copy of `OP_TUCK`, each item of `OP_2DUP`, `OP_3DUP`, `OP_2OVER`) and a push write a
value, 800 + 7 for each byte of the 64-bit words that hold it; a move of the top `k` items (`OP_SWAP`, `OP_ROT`,
`OP_ROLL`, the altstack, `OP_NIP`) costs 200 + 23·k; `<d> OP_PICK` and `<d> OP_ROLL` also push and read the depth,
1,522 more. So copying a 32-byte value with `OP_PICK` costs 2,846 varops and `OP_SWAP` 546. A value is priced at
the most bytes its [size](#sizes) allows, and at 32 where nothing bounds its length: declare the sizes of the
inputs (`in leaf:116`) for prices that hold. The operations themselves cost the same in every schedule and are
not counted. `varops` in the summary is what the copies, moves and pushes cost; a test compares it with what Bitcoin
Core's interpreter charges for the same scripts.

`--cost varops` visits the states by varops spent instead of bytes, in steps of 300, and of two scripts that cost
as much keeps the shorter; with the default `--cost bytes`, of two scripts as short it keeps the one with fewer
varops. A script with fewer varops is often longer: `--cost varops` is for spends that their varops limit, and
`gsr build --varops N` then also chooses the macros for the weight.
