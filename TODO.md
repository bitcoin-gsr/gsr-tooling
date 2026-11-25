# To do

Towards a higher-level language that compiles to Tapleaf 0xC2 script, with this crate as its back end. Ordered by
impact, the most useful first, as the [reports](#reports-from-users) of the first users weigh it. Gadgets (hashes,
Merkle paths, signature schemes) do not belong here.

| # | Item | Asked for by | Needs | Status |
|---|---|---|---|---|
| 1 | Parameters, functions and fixed loops | all three reports | | done |
| 2 | `gsr build`: a whole leaf in one call, checked | signatures, vault | 1 | done; open: `anchor`, sharing between stretches |
| 3 | Blocks with fixed stack layouts | signatures, vault | | open |
| 4 | Expressions, `require` and `OP_TX` fields by name | vault, signatures | 1 | open |
| 5 | Types with sizes and ranges | signatures | 1 | open |
| 6 | Differential testing against consensus | | 2 | open |
| 7 | Witness layout as an artifact | | 5 | names and order done |
| 8 | Source maps and a named-stack trace | signatures, vault | 2 | trace done |
| 9 | Cost model beyond bytes | signatures | 5 or 6 | open |
| 10 | Static resource bounds | | 3 | open |
| 11 | Sharing and algebraic rewrites | vault, signatures | | open |

1. **Parameters, functions and fixed loops.** Done (`docs/build.md`): `param` and `const`, `fn` with calls as
   values, `repeat N:` and `for item in array:`. Every user so far wrote a generator of their own for this, and
   for the vault it was the riskiest part: its first version could turn an unusual input into a leaf anyone can
   spend. Open: a loop inside a loop, and a round number the body can read (today a counter is carried).
2. **`gsr build`.** Done: one call schedules the code between loops and one round of each loop, joins them,
   verifies the script against the expanded source, compresses it, verifies again and runs `gsr check` (an error
   fails the build). Open:
   - `anchor` as a flag (the check does not follow `OP_DEPTH` yet), and `gsr optimize script.hex` for the passes
     that take a script;
   - a value pushed in two stretches of code is pushed twice, and the stack layouts at a loop are chosen by its
     neighbours only, not for the size after compression;
   - the order of the witness is the author's: the build could propose the order of `in` that costs least.
3. **Blocks with fixed stack layouts.** Each block is scheduled on its own, and the layouts at its edges must
   match; unrolled loop bodies then come out identical, so `gsr compress` makes them macros. In parts:
   - branches in programs and in the check (`OP_IF`), so that any whole script can be verified;
   - long code cut into pieces by the tool (37 operations as one piece: 170 bytes, in three pieces cut by hand:
     163);
   - the stack layouts between pieces chosen by the tool, not fixed by the author. `gsr build` does this at
     loops; within straight code there are no cuts yet.
4. **Expressions, `require` and `OP_TX` fields by name.** `left - (ain - aout)` instead of
   `left ain aout : SUB SUB`; a rule stated as a rule (`require spent <= left`) instead of relying on an opcode
   that happens to fail; `OP_TX` fields by name instead of selector bytes, where a swapped field still passes
   every check, with calls on the same scope merged into one.
5. **Types with sizes and ranges.** Numbers and byte strings told apart, known lengths, value bounds. Catches
   mistakes before any script exists, lets the compiler drop checks that cannot fail, and gives the operand sizes
   that varops depend on.
6. **Differential testing against consensus.** Random programs, compiled and run by Bitcoin Core's interpreter,
   compared with a reference evaluation of the source. Covers what the symbolic check does not: what the opcodes
   really do, and whether the front end is right. Means running Core's test binary from here.
7. **Witness layout as an artifact.** A machine-readable description of what the spender supplies and in which
   order, so that wallets and tests build spends without reading the script. `gsr build` lists the names of the
   witness items in order; sizes and kinds need types (item 5).
8. **Source maps and a named-stack trace.** The trace is done (`gsr schedule --trace`). Open: the map from
   instructions to source lines, and with it the order the rules run in (which check fails first) and what each
   costs, which the source hides.
9. **Cost model beyond bytes.** Report the varops of a schedule and break ties by them; then varops as a limit or
   second objective. Varops depend on the operand sizes, so this needs sizes (item 5) or a run (item 6).
10. **Static resource bounds.** Worst-case varops, stack items and stack bytes without running the script.
    `gsr check` has the stack depth.
11. **Sharing and algebraic rewrites.** Point out waste the source makes visible: a constant pushed twice, the
    same `OP_TX` call repeated, calls that could be one. Then what reordering cannot find: constants fold,
    `1 OP_ADD` is `OP_1ADD`, shifts and masks merge, concatenations regroup (the check accepts regrouped
    `OP_CAT`s; the search does not regroup). Every rule needs a proof or a check. A few bytes per piece.

The language lives in this repository (`src/build.rs`), items 4, 5 and 7 included.

## Reports from users

- **A hash-based signature verifier** (2026-11-25): leaves 347 → 340 and 536 → 534 bytes, varops −0.3% and −1.2%; the
  check was as useful as the search. Asked for, most important first: branches and macro calls (item 3; macros
  done), long code cut by the tool (item 3), regrouped `OP_CAT`s (check done; search in item 11), layouts between
  pieces chosen by the tool (item 3), varops reported and used for ties (item 9). The largest savings came from
  a denser design, which no scheduler finds.

- **The same verifier, on readability** (2026-11-25): the programs are easier to write and to read than stack
  code, and the check catches stack mistakes at once. But the generated code is harder to follow than hand-written
  code, since the search mixes steps that belong apart, so the programs have to become the source that is kept,
  with the opcodes generated from them (the trace, item 8, shows what the code does). It is still an assembler
  with named values: script-level tricks stay visible, and a protocol cannot be written as its specification
  reads. Asked for: value sizes (item 5), functions and loops with a fixed number of rounds (item 1). The check
  only proves that code matches program; someone still compares the program with the specification.

- **A vault** (2026-11-25): useful as a design and checking tool more than as an optimizer. The search saved 3 and
  1 bytes on two leaves and nothing on the short ones (3 WU of 2,254 on the full path), and a beam of 10,000 at
  most 1 byte more: the search is not what holds it back. The savings came from what named values made visible
  (duplicate pushes, repeated `OP_TX` calls), from trying variants in seconds, and from rewrites made safe by
  `--verify`. Worth it for leaves of 8 to 15 operations with several live values. It needed a 228-line compiler of
  its own for parameters, functions, `OP_TX` fields and loops, the riskiest part. Asked for: `OP_TX` fields by
  name with merging (item 4), parameters and functions (item 1), one `gsr build` that checks the whole leaf
  (item 2). On readability: each line is close to one protocol rule, which is how a reviewer found a rule that did
  nothing; but the order of execution is hidden (item 8), rules are implicit in opcodes that fail, expressions
  are still opcodes (item 4), and the loops are still low level (items 1 and 3). Readable source can feel safer
  than it is: the bugs were in the compiler and the missing tests.

## Done

- Opcode table, `gsr check`, `gsr compress`, `gsr anchor`, `gsr disasm`, `gsr attribute`, `gsr near-duplicates`.
- `gsr schedule`: stack code for straight-line code over named values, with the symbolic check
  (`docs/stack-scheduling.md`). The check accepts regrouped `OP_CAT`s, unrolls macros and takes programs of any
  size, so it verifies a whole script without branches. `--trace` lists a script with the named stack after
  every instruction. `drop` and `name = value` lines.
- `gsr build`: a leaf from one source with constants, functions and loops (`docs/build.md`), verified against
  the expanded source and checked.
