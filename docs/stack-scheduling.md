# Stack scheduling

A script computes with values it cannot name: an operation takes the top items of the stack, so every value has to
be copied or moved to the top when it is needed. `gsr schedule` takes code that names its values and writes the
stack code: it chooses the order of the operations and the copies and moves between them, for the fewest bytes.
What it writes is checked by running it on the named inputs (`Program::verify`), independently of the search.
The scheduler keeps the grouping of concatenations as written; only the check knows that it does not matter.

It schedules straight-line code, without loops or branches; the check also takes branches. A program of more
than 128 operations or 250 values goes to a [greedy scheduler](#programs-of-any-length), whose script the search
then improves window by window.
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
  `<c> OP_MOD` or a comparison. Then every item the index can reach must be an operand. Values read at a computed
  index where they lie are a [table](#tables).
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
  must hold them as written, on those operands. They are scheduled like any operation, with their operands in
  the order written ([raw operations](#raw-operations)); `hex:…` in place of the instructions gives their bytes.
- `#` starts a comment.

What an operation computes is found by running its instructions on terms. So nothing has to be declared about it:

- a result with the name of an operand is that operand, left in place (`data size = data : SIZE`);
- operands that may come in another order are found by trying the orders (`OP_ADD`, `OP_XOR`, `OP_EQUALVERIFY`, …);
- operations that compute the same give one value, which is then copied;
- an operation without operands of at most 2 bytes (a small constant) is run again where a copy would cost more.

## From Rust

A generator in Rust records a program instead of writing its text: `Program::builder()` gives a
`ProgramBuilder`, whose calls are the lines of the text. `input` and `alt_input` declare the inputs, with their
sizes taken as given; `apply("ROLL CAT", &[node, sibling, bit])` runs instructions on values and returns what
they leave (`.one()`, or `.take::<2>()` for `SIZE`), `apply_code` the same with the instructions as bytes and
`apply_sized` with sizes on the results; `literal("240")` is a number or data pushed; `name` gives a value a name,
`size` declares one that is checked, `drop` marks results meant to go unused, `hint` declares a
[hint](#hints), `table` a [table](#tables) and `lookup` and `read` read one, and `output` and `alt_output` give
the stacks at the end. `finish` returns the `Program`, and `to_text` the program as text, which `Program::parse`
reads as the same program: the same sizes, the same checks, the same scripts; `gsr schedule --verify` and
`--trace` take it.

Each call goes through the parser's own code for its kind of line, with the names and values already taken
apart, so the two cannot read a program differently. A value the program does not name is called `_v1`, `_v2`
and so on, and a literal `_240` or `_x0102`, as in the text; a name given to the builder may not begin with `_`.
An error names the call (`operation 2 (CAT): …`, `the size of parent: …`) where the parser names a line, and
after one the builder returns it for every call. `apply_raw(code, &operands, results)` records
[raw code](#raw-operations), and `apply_raw_reading(table, |k| code, &operands, results)` raw code that reads a
table, which has no text form. Branches are not recorded: the builder is for
straight-line code. A program of 10,000 operations is recorded in about a tenth of a second, about twice the
time of reading its text.

## Hints

A verifier takes many values from the witness that the script only checks: a quotient, an inverse, a
decomposition. Where they lie at the start does not matter to the program, so it declares them as hints instead of
inputs, and the scheduler chooses their places:

```text
in   p:<256 x:<256 y:<256
out  m
hint q:<65536 m:<256      # names with sizes, taken as given like those of inputs; several lines add up
r = x y : MUL
t = q p : MUL
u = t m : ADD
  = u r : NUMEQUALVERIFY
  = m p : LESSTHAN VERIFY
```

The hints wait on the altstack above its inputs, in a queue: the hint read first is on top, so that reading one
is a single `OP_FROMALTSTACK` (1 byte, 523 varops) and the main stack stays shallow. Once their order is chosen,
the program is an ordinary one with more altstack inputs: the search, the windows and the check see nothing new.
A hint must be read by an operation, may not also be an input, and is declared once. `ProgramBuilder::hint`
declares one, also after operations.

The order is the one the schedule reads them in. The greedy scheduler takes a hint off the altstack where a tree
first reads it, whichever hint that is; the cheapest of its schedules, and of the plain schedule with the hints in
the order the operations as written read them, gives the order. Above the limits of the search the greedy script
is then improved window by window. Within them, the search runs with that order, and at most twice more, with the
order its best schedule so far first reads the hints in and with that of the operations as written, keeping the
cheapest. The result is deterministic.

`Scheduled::hints` lists the order, the first read first, and `gsr schedule` adds it to its summary as
`"hints": ["q", "m"]`. `Program::with_hints(&order)` is the program with the hints placed: `verify` and `trace`
take only that (`gsr schedule --verify script.hex --hints q,m`), and fail on a program whose hints are not placed.
At the start of a leaf the witness is on the main stack: the witness ends with the hints in that order, the first
read deepest, and the leaf begins with one `OP_TOALTSTACK` for each (`Scheduled::hint_prologue`), which the
scheduled script does not include. Altstack inputs that the program declares go onto the altstack before them.
`gsr build` takes hints too ([its documentation](build.md)).

On rounds of the program above (5 operations and 2 hints a round), by bytes, then varops:

| Operations | Hints as inputs, at the bottom | On top, as declared | On top, first read on top | Hints |
|---|---|---|---|---|
| 25 | 77 / 52,192 | 73 / 49,609 | 69 / 45,728 | 64 / 36,084 |
| 1,000 | 3,055 / 2,068,483 | 4,379 / 2,874,347 | 3,962 / 2,451,418 | 2,634 / 1,556,085 |
| 10,000 | 30,355 / 20,583,133 | 47,579 / 29,024,747 | 43,562 / 24,879,418 | 26,334 / 15,568,785 |

The queue takes 7% to 14% of the bytes and 21% to 25% of the varops off the best of the other placements; for
the fewest varops, the hints at the bottom come to 27,029 bytes and 15,758,863 varops at 10,000 operations, the
queue to 26,334 and 15,568,785. Inputs on top bury the values the rounds work on. Where the program reads an
altstack input between hints, the queue fits badly: every hint still waiting comes off the altstack before it.
With `y` of the rounds on the altstack, 1,000 operations take 4,469 bytes instead of 2,634.

## Tables

A verifier reads one of many values at an index it computes: a window of bits of a scalar picks a precomputed
point, a digit picks a row. Taken as operands, the values would be fetched to the top for every read. A table
keeps them where they lie and reads at a computed depth:

```text
in  t3 t2 t1 t0 s:32 acc:32
out acc4
table T = t0 t1 t2 t3          # existing values, entry 0 first
d1 = s : 3 AND
e1 = T d1 : PICK               # the table first; the instructions end in PICK
acc1 = acc e1 : CAT SHA256
e2 = T s : 2 RSHIFT 3 AND PICK # what comes before PICK computes the index from the other operands
…
```

**Layout.** The entries lie next to each other on the stack, bottom to top `t3 t2 t1 t0`: entry 0 nearest the
top. The `table` line is an operation of the schedule, a pin: it takes one copy of each value (a copy where the
value is still read elsewhere) and leaves them in place. Where the values already lie next to each other in that
order, are not placed for something else, and none has to stay free for other reads, the pin takes them where they
are, with no moves; otherwise the scheduler brings them to the top in order. A pinned item is never moved, copied
or dropped until the table's last read; the items below it may still be rolled or picked. After the last read the
entries are ordinary values again: dropped when nothing wants them, or outputs where the outputs want them.

**Reads.** `x = T operands : instructions PICK` reads entry `i` of `T`, with `i` what the instructions before
`PICK` compute from the operands (none: `x = T d : PICK`). The index must have a bound below the table's length
that the script establishes by the rules of the [check](#the-check): `<c> AND`, `<c> MIN`, `<c> MOD` or a
comparison. A size declared for an input is taken as given, so it bounds nothing. Otherwise the program is
refused, with how to bound the index:

```text
line 5: the index of a read of T has no bound that the script establishes: end the index with `3 AND` or `3 MIN`, or `4 MOD`
line 5: the index of a read of T may be 7, past its 4 entries: end the index with `3 AND` or `3 MIN`, or `4 MOD`
```

A read is written `<k> ADD PICK` after the instructions, or `PICK` alone for `k` = 0, with `k` the items between the
index and entry 0 where the read runs, as the stacks stand in the script. A read leaves one value; a constant
index is refused (name the entry instead). A table has 1 to 4,096 entries, and a program declares its tables
before any operation with a computed `OP_PICK`. A program with a table goes to the greedy scheduler and the
windows, whatever its length.

`ProgramBuilder::table("T", &[t0, t1, t2, t3])` declares one and returns a `Table`;
`lookup(table, "3 AND", &[s])` reads it with instructions before the `PICK`, and `read(table, d)` with an index
bounded already. `to_text` writes `table T = …` and `x = T s : 3 AND PICK`.

**The check.** An `OP_PICK` whose index is `ADD(i, c)` or `ADD(c, i)`, with `c` a constant and `i` bounded by
`b`, leaves one term: a function of `i` and of the items at depths `c` to `c + b`, nearest first, written
`PICK(i, [x_c, …, x_c+b])`. A bare bounded `i` reads the items at depths `0` to `b` the same way, in a program with
tables or where it can reach more than 16 items; the rule for a window of operands holds otherwise. The program's
read applies `PICK(i, [entry 0, …, entry b])`, so a script passes only if every read reaches those items, in that
order, with the same index: an offset one too small reaches the item above the table, one too large an item
below it or the next entry first; another mask, another order of the entries or `1ADD` for `1 ADD` is another
term. The addition of the offset cannot fail on a bounded index and is not counted as applied. A table has at
most 4,096 entries: each read is held as one term with an item for each entry it can reach, which the check
copies and compares, and the stacks hold at most 32,768 items on both stacks together (8,000,000 bytes in all),
so a larger table leaves little room for anything else; `4095 AND` is still a push of two bytes.

**The scheduler.** The greedy scheduler runs the pin as the root of a tree whose operands are the entries, and a
read as an operation whose operands are the index's; the table itself is not fetched. A tree that reads a table
runs after its pin. A read is priced, when the greedy chooses the next tree, by the `<k> ADD` it would take as the
stacks stand; emission and the prices of the schedules run the moves on the stacks to write each `<k>`. A long
run of entries that nothing wants any more, under a few items that are wanted, is dropped two at a time with those
few on the altstack. The windows leave the tables below their frames: a window that pins a table, or whose frame
reaches a pinned item, keeps its greedy moves. A read inside a window is searched with the `<k>` of the greedy
moves, and what the search finds is measured again on the real stacks and kept only if it is cheaper there. Hints
can be entries: the pin takes them off the altstack in the order of the table, deepest first, which is the order
they are placed in.

The bits of a number read four (or eight) at a time into a hash chain, `d = s : 15 AND`, `e = T d : PICK`,
`acc = acc e : CAT SHA256`, `s = s : 4 RSHIFT`, against the same rounds without the table, where each round takes
the 16 (or 256) entries as operands with `15 AND PICK` (`255 AND PICK`); by bytes, then the varops of the copies,
moves, pushes and offsets:

| Entries | Rounds | Operations | With the table | Without | Without, by varops |
|---|---|---|---|---|---|
| 16 | 250 | 1,001 / 750 | 2,763 / 1,295,688 | 10,916 / 11,076,589 | 15,915 / 11,737,794 |
| 16 | 2,500 | 10,001 / 7,500 | 27,513 / 12,907,938 | 118,916 / 185,124,214 | 159,915 / 118,079,544 |
| 256 | 250 | 1,001 / 750 | 3,133 / 1,280,168 | 260,752 / 514,431,156 | 261,499 / 514,088,348 |
| 256 | 2,500 | 10,001 / 7,500 | 30,133 / 12,388,418 | 2,605,252 / 5,207,774,781 | 2,612,749 / 5,139,726,098 |

With the table a round is 11 bytes (12 with `255 AND`), `OVER 15 AND 2 ADD PICK CAT SHA256 SWAP 4 RSHIFT` or the
like, the same for either cost; the table is never moved. Without it, every round fetches the entries. The
schedules with the table take 0.2 to 4 seconds; without it, `--cost varops` for 7,500 operations of 16 entries
takes 197 seconds, as each window holds operations of 17 operands. The check of the 10,000 operations takes 0.04
seconds with 16 entries and 0.05 with 256, reading the program included (without the table: 0.06 and 0.39).

Not done: tables in `gsr build`; a table anchored from the bottom of the stack (the depth counted from the
bottom, through `OP_DEPTH`); reads with `ROLL`, for an entry read once.

## Raw operations

A program may hold code that is not run on terms: the gadgets of a DSL that records gadget calls, with branches,
the altstack and opcodes of any kind inside. A `raw` line, or `ProgramBuilder::apply_raw(code, &operands,
results)`, declares that the code takes exactly the operands, the last on top, and leaves exactly the results,
with the altstack as it found it, computed from the operands alone. The scheduler places it as it places any
operation (the greedy scheduler, the windows, and the search within its limits), in the order of its operands as
written, and writes the code as it is. The code must decode as instructions without macros; nothing else is
required of it. The same code on the same operands is one operation and gives the same values; one without
results runs once. Code without operands that only pushes is an ordinary operation, a constant, pushed again
wherever it is read if it is at most 2 bytes. `to_text` writes a `raw` line, with the code as instructions where
the text writes them as these bytes and as `hex:…` otherwise. The search counts at most 16 bytes of raw code: each
raw operation runs once in every schedule, and its length would only make the search step through more sizes.

**The check** finds raw code by its operands: each raw operation of the program is indexed by its last operand
and its first instruction. At each instruction of the script, it looks up the operations whose last operand is on
top and whose code starts there, and takes the longest whose operands are all on top in order and whose code the
script holds from there, as one application of that code to those operands; code without operands is looked up
by its first instruction. So the same body used thousands of times on other operands costs a lookup, not a
search, and bytes that look like raw code elsewhere are not taken for it. Taking raw code where its operands are
on top is always a true reading of the script, as the code is declared to do just that; but the scheduler's own
code may look like raw code too (a copy with `OP_DUP` before raw code that is `OP_DUP`). Where the script fails
read that way, the check reads it again, trying at each place where raw code was found the shorter raw code there
and ordinary instructions, stepping back to the last such place when an opcode outside every branch is applied
that the program does not apply, or at the end (at most 10,000 steps back, over the last 256 places). Where that
fails too, it reads the raw code wherever its bytes are, on whatever is on top, for the message. On a program of
5,000 raw operations of 50 to 2,000 bytes (5 MB of script), the check takes 10 milliseconds and the schedule 5
seconds.

**Raw code that reads a table.** `ProgramBuilder::apply_raw_reading(table, code, &operands, results)` records
raw code that reads the entries of a [table](#tables) at depths it computes, as a gadget that emits
`<k+c> OP_ADD OP_PICK` reads. `code(k)` is its code where `k` items lie between the table's entry 0 (the entry
nearest the top) and the deepest operand, with the operation's operands on top; without operands, `k` is the
number of items above entry 0. The scheduler prices it by its code for the `k` it would have, writes its code for
the real `k`, and keeps the table pinned until the last such operation or read; the windows treat it as a read.
The check looks for the table below the operands, its entries next to each other in order, computes `k` there and
compares the script with `code(k)`; what it applies names the table's entries, so code for another `k`, or the
table at another place, fails. `code` is called at most once for each `k`. Such an operation has no text form:
`to_text` writes `raw-reading results = table operands`, which `Program::parse` refuses, and `finish` makes the
program without the text. A table of 513 entries read by 200 such operations is scheduled and checked in a fifth of
a second.

**Raw code that takes hints.** `raw results = operands | h1 h2 : code`, or
`ProgramBuilder::apply_raw_hinted(code, &operands, &hints, results)`, declares code that takes the operands from
the stack (the last on top), then exactly the hints `h1 h2` off the top of the altstack, `h1` first (on top), and
leaves the results, with the rest of the altstack as it found it: a gadget that reads its witness values with
`OP_FROMALTSTACK` where it needs them, for no more than that byte each. Each name after `|` is a hint of the
program that this operation alone reads: no other operation reads it, it is no output and no entry of a table, and
it never reaches the main stack. The same code on the same operands with other hints is another operation. While
the hints are not placed, the operation runs wherever its operands exist and its hints take the next places of the
queue, in their order, where it runs: the greedy scheduler places them as it reads them, the plain schedule in
the order written, and every order a schedule lists keeps them next to each other. In a placed program the
operation takes the top items of the altstack, which must be its hints in order: `with_hints` with an order that
separates or reorders the hints of one such operation fails and says so, and the greedy scheduler, reading a
placed program in another order than the queue's, takes off what lies above them and puts them back in order
before the operation. The search does not model the altstack this way, so a program with such an operation goes
to the greedy scheduler and the windows whatever its length, and a window that holds one keeps its greedy moves.
The altstack inputs of such a program must stay where they are (no operation reads them, and they are the first
altstack outputs), as they lie below the hints; and such an operation inside a branch is refused for now. The
check takes the code where its operands are on top of the stack and its hints on top of the altstack in order, as
one application to both, and fails where the altstack holds anything else there. 3,000 such operations among
6,000 ordinary ones are scheduled in a second and checked in a seventh of one; a test runs a chain of them on
Bitcoin Core.

## The peak and a limit

`Scheduled::peak_items` is the most items on both stacks together at any point of the script, counting the
inputs and the hints as they wait on the altstack: after every copy, move and push, and after every instruction of
an operation, raw code included, as each opcode takes and leaves items (of a branch the higher side). Where an
opcode's effect is not known (`OP_TX`), the operation counts as its operands before and its results after. A
test compares it with a count of its own and with Bitcoin Core, which runs a script that peaks at its limit of
32,768 items and stops the same script with one input more.

`schedule_within(program, beams, cost, Limits { max_items: Some(n) })` and `schedule_greedy_within` keep a
schedule to `n` items where they can, without a new search: of the schedules the greedy scheduler compares (its
six and the plain one, which runs the operations as written), the cheapest that keeps to `n`, or if none does the
one with the fewest items; a window's result is taken only if it does not go over `n` where the greedy moves did
not; a program the search takes whole is also scheduled as a long one where the search's result goes over, and
the one with fewer items kept. `peak_items` says whether the result keeps to the limit. `Limits::default()` has
none, and the schedules are then as without it.

## The check

`Program::verify(script)` runs the script on the inputs as terms. Copies and moves are executed exactly; every
other opcode is an unknown function of its operands, so `OP_CAT` on `a` and `b` leaves the term `CAT(a, b)`. The
script passes if

1. it leaves exactly the outputs, on both stacks, and never reaches below the inputs;
2. the opcodes it applies, each with its operands, are exactly those the operations of the program apply.

A read of a [table](#tables) is one such application: the index and the items it can reach.

Then the script computes the same outputs as the program read line by line, and fails on the same inputs:
each opcode gets the same operands in both, whatever it does with them.

**The order of the operations is not kept.** The check compares what is applied, not when: of two rules that
both fail, either may fail first, and an operation runs wherever the search puts it after its operands exist. So
an operation must depend on nothing but its operands. Code that works through state the program does not name
(a macro that takes items off the altstack, for one) cannot be an operation, with one exception: raw code that
takes hints names them, and the check takes it only where they lie on top of the altstack in the order declared.
What that code does with them is declared, not checked: that it takes exactly those items off the altstack, leaves
the rest of it as it found it, and computes its results from its operands and those hints alone. The only facts used about opcodes are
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

**Raw instructions.** Where the script holds the instructions of a `raw` line with its operands on top, in the
order declared, the check takes the operands and leaves the results the line declares, as one unknown function
of the operands, without looking inside. Whether the instructions take and leave that many items, and whether
their results depend on the operands alone, is not checked. [Raw operations](#raw-operations) has how the check
finds them.

`gsr schedule` returns only scripts that pass. `gsr schedule --verify script.hex program` checks any script, for
example one written by hand, against a program. A script with macros is unrolled first, and a program that is
only verified may be of any size, as may one that is scheduled (the search takes at most 128 operations and
250 values whole, and a larger program a window at a time). So a whole script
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

**Items in place at the bottom.** Code that works on top of a deep stack moves little of it: a pairing step reads
a few of 23 items below the 14 it works on and leaves them where they are. Where at least 12 items lie at the
bottom of the stack at the same place in the input and the output, each once on the stacks at either end and none
of them a value an operation gives, in a program without tables, the search leaves them out of its states. Each
read of one is a copy from where it lies, an operation without operands that may run wherever its value is
wanted, priced as `<depth> OP_PICK` (or `OP_DUP`, `OP_OVER`) at the depth the stack has there, in bytes and in
varops by the size of the value; the items themselves are never moved. The states then hold the 14 items, not
37, with a third of the moves each. The values left out do not count against the limit of 250 (all values together
at most 256). It gives up copying such an item together with others (`OP_2OVER`, `OP_2DUP`) and moving it, which
pays on a few items: with 12 as the least, every program of the tests is scheduled as before. A
[window](#windows) is searched both with and without the items in place at the bottom of its frame, where there are
at least two. On a pairing step whose three calls of 47 operations are each scheduled in place on 37 items, the
three take 2,676 bytes and 1,216,677 varops (15 bytes and 27,765 varops less) in 9 seconds each instead of 13,
and with `--cost varops` 2,693 bytes and 1,197,121 varops (21,899 less); the same step as one program of 141
operations, which the windows schedule, takes 11 bytes and 22,530 varops less, and 6 bytes and 21,944 varops less
with `--cost varops`.

A search tries at most 8,000,000 moves at the narrowest beam of a program and 2,000,000 at the others, about
eight and two seconds; one that would try more gives up and finds nothing, and `tried` has `null` for its beam
width. Where one gave up, the program is also scheduled as a [long one](#programs-of-any-length), greedily and
window by window, and the smallest of all results is kept. The limits are counts, not times, so the result does
not depend on the machine. They are far above what the searches of the tests and of pieces of a dozen operations
take (at most about 540,000 moves), and are reached by programs with many items on the stack and long operations:
a sub of 47 operations on 12 operands with constants of 32 and 64 bytes takes 6.5 million moves at beam 300 and a
minute at beam 3000, and three calls of it in a piece that keeps 37 items around them take as long for nothing
better than the plain schedule, ten minutes and more with `--cost varops`, which steps through sizes of 300
varops. With the limits the source builds in 13 seconds instead of 3 minutes (25 with `--cost varops`), and comes
out 23 bytes smaller: the sub's body keeps the 875 bytes of beam 300 against 869 at beam 3000, and the greedy
schedule improved window by window beats the plain one that the searches of the calls fell back to.

The search is not exhaustive, and its result is not proved minimal. On eight pieces of a hash-based signature
verifier with 5 to 14 operations (10 to 64 bytes) it found every time a script as small as the best known, by
hand or by an earlier prototype, in a few seconds each; five of them are smaller than the hand-written code, by
1 to 3 bytes. A program of more than about fifteen operations is better scheduled in pieces with the stacks
between them fixed: the three main pieces above joined into one program of 37 operations come out at 170 bytes,
against 163 bytes piece by piece and 167 bytes by hand, and take half a minute.

Bytes are the size before `gsr compress`. A piece that repeats should be scheduled once and reused, with the same
stack layout before and after each repetition, so that the repetitions are identical and become one macro.

## Programs of any length

A program of more than 128 operations or 250 values is scheduled in two steps: a greedy scheduler
(`schedule_greedy`) takes any length in about linear time, 100,000 operations in under a second, and the search
then improves its script [window by window](#windows). `gsr schedule --greedy` runs the first step alone, for a
program of any size, to compare it with the search. The summary has the same fields; `tried` is empty, and
`--beam` is not used: the windows have a beam of their own.

- **Trees.** An operation whose one result is read once, by one operation, and is no output runs right before
  that operation, so that its result lands where the operand goes (the treegraphs of Park et al., 2011). Every
  other operation is the root of a tree. Where the result is the first operand and the other operands come later
  in the order written than the tree would start, the operation is a root of its own: a Merkle path, whose node
  is the first operand of the next level, would otherwise be one tree that waits for every position.
- **Constants.** A tree that reads only constants (a push of more than 2 bytes, or what is computed from such
  pushes) runs where its value is first read. A constant of at most 2 bytes is pushed wherever it is read.
- **Order.** The trees run forward over the stack, in three orders: as written; as written, but first a tree
  that takes the last copy of one of the top four items; and the tree whose first four operands are cheapest to
  bring to the top (the greedy of SuperStack, Albert et al., 2024). The last two look only at the readers of the
  top four items and at the first two trees in the order written, a bounded number of trees a step.
- **Fetches.** Each operand is copied while other operations still read it and moved at its last read:
  `OP_DUP`, `OP_OVER` or `<d> OP_PICK`, `OP_SWAP`, `OP_ROT` or `<d> OP_ROLL`, in the arrangement of the operands
  that costs least. Runs that one opcode does become that opcode: `OVER OVER` is `2DUP`, `2 PICK 2 PICK 2 PICK`
  is `3DUP`, `3 PICK 3 PICK` is `2OVER`, `SWAP OVER` is `TUCK`, `3 ROLL 3 ROLL` is `2SWAP`, `5 ROLL 5 ROLL` is
  `2ROT`, `SWAP DROP` is `NIP`.
- **Dead values** are dropped when they are one of the top two items, the others at the end.
- **The altstack.** An input there is taken off when a tree reads it; the outputs for it are put there at the
  end. Nothing else is parked there.
- **The end.** The longest part of the outputs that is in order on the stack stays; the rest is fetched.

Each order runs for both costs, and the cheapest of the six schedules and the plain one, by the cost asked for,
is kept and checked with `Program::verify`. `plain_bytes` is the size of the plain schedule: the operations as
written, each operand copied while it is read again and moved at its last read, the outputs put in place at the
end. The greedy result is never worse by the cost asked for.

On the thirteen small programs of the tests and of these pages, together, the greedy scripts take 135 bytes,
the search 112 and the plain schedule 166; a Merkle level 12, 10 and 18. A permutation of five inputs into eight
outputs, without operations, takes 14 bytes against the search's 8. On generated programs, by bytes:

| Program | Operations | Plain | Greedy | Most items |
|---|---|---|---|---|
| A Merkle path, the position read at each level | 100,000 | 325,001 | 300,001 | 25,003 |
| Rounds that each read the rounds 1, 3 and 7 back and a key | 99,999 | 366,656 | 366,654 | 10 |
| One value read by 40,000 operations, each with a constant | 120,000 | 442,106 | 282,398 | 4 |
| The three in one program | 100,001 | 353,364 | 308,994 | 8,343 |

At 1,000 and 10,000 operations the ratios are the same. The scheduling of the 100,000 operations took 0.1 to 0.4
seconds and reading the program 0.35 to 0.7; by varops the greedy saves 12% to 73% of the plain schedule's,
except on the rounds (0.3%). The rounds are where it is weakest: the search finds 50 bytes for six of them,
the greedy 58 and the plain schedule 59, as the search keeps the key and the last value where `2OVER` and
`3DUP` reach them.

### Windows

The greedy script is cut into windows of 12 operations that run once. Each window is a program of its own, with
the stacks it starts and ends with fixed as far down as its moves reach (its frame); the items below are left out.
Its inputs are the frame on entry, its outputs the frame on exit, its operations the ones it runs and a push of
each value it may push again; a value of the frame that it does not read is both an input and an output. Where at
least two items lie in place at the bottom of the frame, the window is also searched with them left out of the
states, as in the [search](#the-search), and the cheaper result counts. The
search schedules it with a beam of 30, bounded by what the greedy moves cost, and a cheaper result takes their
place: by the cost asked for, and of two that cost as much, by the other. Each result is checked by running its
moves on the frame: every operation runs once, and the frame ends as the greedy moves leave it. A window that the
search does not take (more than 128 operations, 250 values or 48 items in its frame) is halved, down to 4
operations. As every window ends where it did, all are searched at once, on as many threads as there are
processors. A second pass with the cuts six operations later improves on the first's boundaries. The whole script
is checked with `Program::verify`; if it failed, which would be an error, the greedy script would be returned.
`gsr build` schedules a piece of that size the same way.

On the thirteen small programs above, scheduled this way as if they were long, the scripts take 120 bytes,
against the greedy's 135 and the search's 112. On generated programs, by bytes, and the seconds of the windows
(on 14 threads):

| Program | Operations | Greedy | Windows | Seconds | Varops, greedy | Varops, windows |
|---|---|---|---|---|---|---|
| A Merkle path | 100,000 | 300,001 | 250,000 | 12 | 108,475,300 | 57,350,023 |
| Rounds | 99,999 | 366,654 | 316,661 | 34 | 301,779,912 | 255,018,506 |
| One value read by 40,000 operations | 120,000 | 282,398 | 282,398 | 12 | 46,409,322 | 46,409,322 |
| The three in one program | 100,001 | 308,994 | 286,784 | 30 | 165,525,037 | 139,672,244 |

The windows take 7% to 17% of the bytes off the greedy scripts and 15% to 47% of the varops, except on the
fan-out, where they find nothing better. At 1,000 and 10,000 operations the
ratios are the same; 1,000 operations take under half a second, 10,000 under four. For `--cost varops` the search
in each window runs by bytes too, and takes twice as long: 81 seconds for the 100,000 operations of the rounds.
Of windows of 8 to 40 operations and beams of 10 to 100, 12 operations and 30 found the most for their time: in a
window of 16 or more, the search at that beam often finds nothing better than the greedy moves (on the rounds of
1,000 operations: 3,161 bytes at 12, 3,642 at 16, 3,645 at 24). The second pass gains most on the Merkle path,
whose levels of 4 operations the first pass's cuts split badly: 2,584 bytes after one pass at 1,000 operations,
2,500 after two.

Not done: windows whose stacks at the ends may change; the weight of the spend as the
objective; values parked on the altstack; a copy and a later drop instead of a deep move where that costs fewer
varops; branches in a large program (`gsr build` schedules the code around them in pieces).

## Varops

A spend pays for the larger of its size and of its varops over 10,000 (BIP 440), and a script that its varops
limit is lighter with fewer copies and moves, even where that takes more bytes. The search prices every move as
Bitcoin Core charges it (`src/script/varops.h` of the gsr branch): 300 for each opcode; a copy (`OP_DUP`,
`OP_OVER`, `OP_PICK`, the copy of `OP_TUCK`, each item of `OP_2DUP`, `OP_3DUP`, `OP_2OVER`) and a push write a
value, 800 + 7 for each byte of the 64-bit words that hold it; a move of the top `k` items (`OP_SWAP`, `OP_ROT`,
`OP_ROLL`, the altstack, `OP_NIP`) costs 200 + 23·k; `<d> OP_PICK` and `<d> OP_ROLL` also push and read the depth,
1,522 more. So copying a 32-byte value with `OP_PICK` costs 2,846 varops and `OP_SWAP` 546. A copy of an item
that the search leaves in place at the bottom is priced the same way, at the depth the stack has where it runs. A value is priced at
the most bytes its [size](#sizes) allows, and at 32 where nothing bounds its length: declare the sizes of the
inputs (`in leaf:116`) for prices that hold. The operations themselves cost the same in every schedule and are
not counted. `varops` in the summary is what the copies, moves and pushes cost; a test compares it with what Bitcoin
Core's interpreter charges for the same scripts.

`--cost varops` visits the states by varops spent instead of bytes, in steps of 300, and of two scripts that cost
as much keeps the shorter; with the default `--cost bytes`, of two scripts as short it keeps the one with fewer
varops. A script with fewer varops is often longer: `--cost varops` is for spends that their varops limit, and
`gsr build --varops N` then also chooses the macros for the weight.
