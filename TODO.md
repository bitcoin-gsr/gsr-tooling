# To do

Towards a higher-level language that compiles to Tapleaf 0xC2 script, with this crate as its back end, and that a
leaf holding value can rely on. Ordered by what the tool needs most:

- 1 to 3: what has to hold of the tool itself before anyone relies on it;
- 4 to 8: what makes a source and a build trustworthy;
- 9 to 12: what lets a source say more of what is meant;
- 13 to 17: smaller and lighter scripts, which the [reports](#reports-from-users) of the first users asked for most.

Gadgets (hashes, Merkle paths, signature schemes) do not belong here. The language lives in this repository
(`src/build.rs`).

| # | Item | Asked for by | Needs |
|---|---|---|---|
| 1 | Running on values, against consensus | tree exit, Groth16 | |
| 2 | A front end that is checked | | 1 |
| 3 | An independent review of the check | | |
| 4 | Expressions, slices, `require` and `OP_TX` fields by name | vault, signatures, tree exit, Falcon | |
| 5 | Reproducible builds and a batch mode | tree exit, Falcon | |
| 6 | `gsr mutate` | tree exit | |
| 7 | Source maps and a size table | signatures, vault, tree exit | |
| 8 | Static resource bounds | | |
| 9 | Types with sizes and ranges | signatures, tree exit, Falcon, Groth16 | |
| 10 | Branches, declared calls, and joins that are checked | signatures, vault, tree exit, Falcon, STARK, Groth16 | |
| 11 | Invariants and derived values | tree exit | |
| 12 | Witness layout as an artifact | | |
| 13 | Stack layouts chosen by the tool | signatures, tree exit, Falcon, STARK, Groth16 | |
| 14 | The weight of the spend as the objective | Falcon, signatures, tree exit, Groth16 | 9 |
| 15 | A search that does not depend on how the source is written | tree exit, vault, signatures, Falcon | |
| 16 | More of loops | signatures, Falcon | |
| 17 | Readable data in listings | tree exit | |

1. **Running on values, against consensus.** The check takes the opcodes as unknown functions: a wrong belief
   about an opcode, a length or an encoding passes it. Done: tests that run scripts on values with Bitcoin
   Core's interpreter, through `bitcoin-util evalscript` of the gsr branch (`tests/consensus.rs`, and with
   `GSR_BITCOIN_UTIL` set): the opcodes against the model the size analysis is tested on, and what they leave
   against the sizes derived for it; the rules a script only passes; the opcodes whose operands the check takes
   as unordered; OP_SUCCESSx and the stack effects of the opcode table; scripts of `gsr schedule` and of
   `gsr build`, with and without macros, against a script compiled from the same program without a search, on
   random items; one leaf against the rule its source states, computed apart. Open:
   - leaves that read the transaction or check a signature: the evaluator runs without a transaction, so
     `OP_TX`, the locktime opcodes and every signature fail there (Core's test binary runs them, as the
     generator in `contrib/bip441-vectors` uses it);
   - `gsr run`, which evaluates a source and a script on given inputs and test vectors, for the author of a
     leaf. It needs the evaluator at hand or an interpreter here;
   - the varops the evaluator reports, compared with what the tools estimate (items 8 and 14);
   - the tests run by hand: nothing runs them on a change, and the binary they ran on was built before the tip
     of the branch.
2. **A front end that is checked.** The check compares the script with the expanded program, not with the
   source. Inlining, unrolling, the names at loops and branches, constants and the sizes written into the program
   are trusted; `--program` shows the result. Open: the source evaluated on values without expanding it, compared
   with the script (item 1); the language written down as a specification that is short enough to review; for
   each construct a test that compares the expansion with one written by hand; random sources written in two
   ways that must expand to the same (a loop and its rounds written out, a function and its body).
3. **An independent review of the check.** Every build rests on the check (`src/symbolic.rs`, and
   `src/sizes.rs` for the sizes), and the author of the search wrote it. Open: a statement of what a pass proves
   and of what it takes for granted about the opcodes (stack effects, the opcodes whose operands are unordered,
   `OP_CAT` associative, `OP_SIZE` keeping its operand, the length rules), short enough to compare with the
   interpreter; a review by someone who did not write it; a test that plants mistakes in scripts that pass (an
   instruction deleted or replaced, two operands exchanged) and wants each rejected, or shown to compute the same
   on values (item 1); a second, simpler checker to compare with.
4. **Expressions, slices, `require` and `OP_TX` fields by name.** Done: expressions over constants, of numbers of
   any size (`const SIGLEN = 531 + IDX + 16 * LEVELS`, `2^64 + 12288`, `bytes(255 - LEVELS, 1)` for a number as
   data), where a constant gets its value, in brackets among the operands and the instructions, and as a count,
   an end of a range and an index of a list; with a round number, a value of the round. A leaf of a signature
   verifier that took eight parameters for its depth, seven of them computed by its caller, takes one, and
   expands to the same program line for line at three depths: the formulas are in the source that is
   reviewed. Open:
   - expressions over values of the stack: `left - (ain - aout)` instead of `left ain aout : SUB SUB`, with the
     opcodes chosen by the build;
   - a rule stated as a rule (`require spent <= left`) instead of relying on an opcode that happens to fail;
   - `OP_TX` fields by name instead of selector bytes, where a swapped field still passes every check, with
     calls on the same scope merged into one;
   - a slice `chunk[2:4]` that chooses `OP_LEFT`, `OP_RIGHT` or `OP_SUBSTR` and consumes the source at its last
     use;
   - an expression as the value of `--param` and in a size (`name:16 * LEVELS`), and the length of data
     (`len(PREFIX)`).
5. **Reproducible builds and a batch mode.** A lock file with the verified script of each stretch of code, the
   hash of its program and the tool version, so that a build re-verifies instead of searching again. A mode that
   takes many programs in one call (JSON in and out, a thread pool, a cache by program text): searches around the
   tool started the binary about 2,200 times.
6. **`gsr mutate`.** Delete each rule of a source in turn, build, and run the user's test command: a rule that
   no test notices is a hole in the tests. Deleting a line of a source drops one rule and keeps the stack right.
7. **Source maps and a size table.** The map from instructions to source lines, and with it bytes per line and
   per function, before and after compression (`gsr attribute` does this for labels made by hand), the order the
   rules run in, and what each costs. A failed check that names the first instruction where the script and the
   program part, instead of the whole term the script leaves.
8. **Static resource bounds.** Worst-case varops, stack items and stack bytes without running the script.
   `gsr check` has the stack depth.
9. **Types with sizes and ranges.** Done: every program is read for the size of each value (bytes, and the
   range as a number), by the length rules of the interpreter and the rules a script only passes
   (`OP_SIZE 32 OP_EQUALVERIFY`, `256 OP_LESSTHAN OP_VERIFY`); `name:size` declares one (`leaf:116`, `pos:<256`),
   given on `in` and checked elsewhere, in programs and in `gsr build` sources; an opcode that cannot pass is an
   error, among them the `if` on `pos : 1 AND`, which `OP_IF` rejects for an even `pos`; `--sizes` lists the
   sizes, and the build names the sizes of `in` that nothing checks. Open: the sizes of what `OP_TX` leaves
   (item 4); dropping checks that cannot fail; the operand sizes for varops (item 14); rules inside branches;
   what two values have together (two parts that add up to 64 bytes); a size for the items of the altstack that
   a `raw` line uses; a least value (`x:>=P`), so that an `OP_SUB` is shown never to go below zero, which the
   check, being symbolic, cannot see. The padding that `OP_MUL` drops shows as a range (`0 to 16 bytes`) where a length is
   declared: the one bug in a hand-written verifier rejected 1 in 65,536 valid signatures.
10. **Branches, declared calls, and joins that are checked.** Done: `if c: … else: …` in `gsr build` and in the
    check (`OP_IF`), with sides that end in one stack layout; loops inside loops and branches; a conditional swap
    is `if bit:` around `l, r = r, l`; `raw results = operands : instructions` for code with a declared effect,
    which stays in place and is covered by the check. Open: a declared effect on the altstack, or of a varying
    number of items; the swap in whichever encoding is shortest (`OP_ROLL` on the bit
    against `IF SWAP ENDIF`, which the source still chooses); values of a branch left in place where reaching down
    is shorter than moving them up; a conditional permutation of more than two values in its shortest
    encoding (`NOTIF 3 ROLL ENDIF` for two pairs, 48 bytes on one script); a branch whose first side is empty
    (`if not c:`), which now takes a line that does nothing; a `raw` line that leaves its operands in place
    (`15 SWAP SUB PICK` reads 16 items and had to rename them all), and an `OP_PICK` whose index is computed;
    a cut in long code that keeps the names bound before it (`repeat 1:` hides them). For programs scheduled
    one by one: a check that each ends as the next begins (`gsr schedule --chain a.txt b.txt`; the one bug of a
    rewrite passed `--verify` and failed when run, a piece that kept 14 items too many), and long code improved
    window by window from a script given (`--start code.hex --improve`), which a user built around the tool.
    Done there: `gsr schedule` takes straight code of any length, above 128 operations or 250 values: a greedy
    scheduler (`schedule_greedy`, alone with `--greedy`) runs trees of single-use values depth first, in the
    cheapest of three orders, each operand copied while it is read again and moved at its last read; then the
    search improves its script window by window, 12 operations at a time with the stacks at both ends fixed, in
    two passes, the second with the cuts shifted by half a window. `gsr build` schedules a piece of that size the
    same way. On generated programs of 100,000 operations the windows take up to 17% of the bytes off the greedy
    scripts, in 12 to 34 seconds (81 for the fewest varops); on small programs they come within 7% of the search
    (120 bytes against 112, the greedy 135). Open there: the weight of the spend as the objective (item 14);
    values parked on the altstack; a copy and a later drop instead of a deep `OP_ROLL` where that costs fewer
    varops; branches and `raw` lines in long code; windows that let the stacks at their ends change;
    `--start code.hex --improve` for a script given. Done for generators: `ProgramBuilder`, a program recorded
    from Rust over value handles, read by the parser's own code for each line and written back as text
    (`to_text`). Done next: hints in `gsr schedule` and the builder, values from the witness that wait on the
    altstack in the order the schedule reads them, the order returned (13% of the bytes and a quarter of the
    varops off hints declared as inputs at the bottom, on 10,000 operations). Open next in that line: hints in
    `gsr build` sources and inside its loops, where each round would read its own; raw blocks and branches in
    long programs; a C or Python binding, only on request. Done next: tables, values kept in place on the stack
    and read with a computed index (`table T = …`, `x = T s : 15 AND PICK`, `ProgramBuilder::table`), each read
    checked as a function of its index and the entries it reaches (a hash chain over windows of bits: 2,763 bytes
    for 1,000 operations against 10,916 with the entries as operands). Open there: tables and hints in
    `gsr build`; a table anchored from the bottom of the stack; reads with `ROLL`. Done next: raw operations scheduled
    (`raw` lines, `ProgramBuilder::apply_raw`), found by the check by their operands on top, and raw code that
    reads a table at the distance it lies (`apply_raw_reading`); `Scheduled::peak_items` and `Limits` for a cap
    on the items. Open there: a body's own items beyond its stack effect where an opcode's is unknown. Done next:
    raw code that takes its hints off the altstack itself (`raw r = a | q m : …`, `apply_raw_hinted`), the hints
    placed next to each other where it runs; on it, `sub` and `hint` in `gsr build`: a function compiled once,
    each call a raw operation of the caller that takes its own hints, and the script verified against the
    program with the sub inlined (5,000 calls of a 13-byte body that reads two hints: 172 bytes, 5 seconds).
    Open there: hints in branches; a hint carried from one stretch of code to another; compile-time parameters
    of a sub; values parked on the altstack around a loop where hints are read later; for placed calls, the
    replay of bodies with loops, branches, raw code or hints, and a hint the caller passes to one. Every user cut their script at each branch and joined the pieces with raw
    opcodes, where nothing checks that one piece ends as the next begins. Then long straight code cut into pieces by
    the tool (37 operations as one piece: 170 bytes, in three pieces cut by hand: 163), and work moved across a
    branch. Where a branch cannot be compiled, a block with a declared effect is enough (`accept sample -> | 0..1`
    for code that leaves no or one item). The same for macros: a call declared with what it takes and leaves on both
    stacks, which the scheduler keeps in order and the check covers. Authors who built this around the tool got it
    wrong at first: a stand-in for a macro let the search merge two calls. A layout named once (`layout STATE = r0 |
    r4 r3 r2 r1`) and used at the ends of every piece is the contract between them.
11. **Invariants and derived values.** A piece states what it relies on (`invariant old = new amount : ADD`); the
    tool proves that the code before establishes it and each round keeps it, and then chooses which of the values
    to carry. The largest saving of one user (31 bytes) was carrying a value that never changes instead of a
    second running sum, found by a reviewer and checked only by the test suite. Needs `OP_ADD` associative in the
    check, as `OP_CAT` is.
12. **Witness layout as an artifact.** `gsr build` lists the names of the witness items in order with the size
    of each. Open: a file a wallet can read, and the bytes of a whole witness.
13. **Stack layouts chosen by the tool.** Done: a loop keeps values on the altstack between its rounds where
    that makes a round shorter; the layouts of a loop are compared with the rounds of the loops inside counted
    once, as a macro holds them; and a round the script has already counts as a reference, so that two loops
    which run one function share its macro. On users' sources: 851 → 685 bytes for one leaf of a signature
    verifier (five layers written out, which each had a layout of their own), 356 → 349 for the other (by
    hand: 336), a Merkle level 37 → 35 as by hand; a Keccak-f permutation and the exit of a covenant tree
    unchanged (the exit 998 → 982 unrolled). The builds take about as long as before: 14 → 17 seconds for
    one leaf, 42 → 40 for the other. Open:
    - long rounds are tried in the orders on the stack only, as comparing more costs a second per layout and
      says little at the narrow beam: a Keccak-f round of 436 bytes, where the hand version parks four rows on
      the altstack for fewer varops (item 14), not fewer bytes;
    - values that pass a loop without being read lie between its array and its values, never on the altstack;
    - straight code that repeats (a layer written out five times) is scheduled each time on its own and
      compresses worse than one piece used five times; a STARK verifier cut into 2,385 pieces compresses to
      77,858 bytes against 51,483 by hand, with 37 kB of fetches between pieces;
    - a search over the layouts at every cut, scored at a small beam and refined at a large one (by hand, with
      scripts around the tool: 15 bytes on a script of 943), with an `out` whose order is left open;
    - pieces that compute the same get the same code: two steps of a verifier that end alike, scheduled
      apart, shared little, and with one code for both their bytes went from 586 to 338 (118 WU); a schedule
      cheaper on its own made the spend heavier after `gsr compress`. `gsr build` does this for the rounds of
      loops; `gsr schedule` knows one piece only;
    - what lies unread below a piece (20 to 78 items in one verifier) is state the search of `gsr schedule`
      carries: `gsr build` leaves out what is below and in place, the scheduler itself does not, and long
      constants could count as one symbol while searching;
    - items nothing reads any more are dropped one at a time, each fetched from where it lies (59 times
      `6 ROLL DROP` on one script): in pairs under the result, or with the live ones parked on the altstack;
    - the layout after a branch chosen with the branch (6 bytes on one script);
    - the order of the witness proposed by the build, where the author does not fix it;
    - a value pushed in two stretches of code is pushed twice (33 bytes for a public key on one script).
14. **The weight of the spend as the objective.** A spend weighs max(bytes, (varops + 500,000) / 10,000)
    (`docs/macro-optimization.md`), and the tools minimize bytes. For a spend limited by its varops that is the
    wrong target: `gsr compress` took one script from 2,547 to 2,271 bytes and made its spend about 107 WU
    heavier, as every unrolled instruction costs 300 varops. In steps: `gsr build` reports the unrolling charge
    (done); byte ties broken by the varops of copies and moves, and the varops reported (a prototype patch with
    the cost of each stack opcode exists; about 60 WU on a 14,700 WU spend); a budget for `compress` and `build`,
    which stop where compression stops paying; then varops as the objective, which needs the sizes of values
    (item 9). Done: `--varops N` on `gsr compress` and `gsr build` (`compress_for`) chooses the macros for the
    weight of a spend whose script runs with `N` varops: rules are written out again while that makes the spend
    lighter (the Keccak-f below: 781 bytes and 1,300 WU by size, 879 bytes and 1,271 WU for the weight). Open
    there: one use of a macro written out where the others stay; `N` found by the tool (item 8) instead of
    measured with Bitcoin Core's evaluator; the varops of the script itself, which the scheduler does not
    count: the hand-written Keccak-f is at 1,220 WU. Measured on a verifier limited by its varops: Keccak-f
    from `gsr build` is 70 bytes smaller than by hand and 0.8M varops (80 WU) heavier. About 0.3M of that is the
    compressor putting small macros inside the macro of a round (964 calls at 300 varops): a limit on macros
    inside macros, or a least size for one, is the first step that pays. On another verifier, limited by
    varops as often as by bytes, the search trades a move of one byte (`OP_SWAP`, 546 varops) for a copy of
    two (`OP_PICK`, about 2,850 and 300 for unrolling), and `--varops` lands 65 WU above a greedy inliner that
    scores the exact weight (17,784 against 17,719): asked for is a cost for the search (`--cost
    bytes|varops|weight` with the number of runs), priced by BIP 440 with the sizes of the items.
    Done: `--cost varops` on `gsr schedule` and `gsr build` (`schedule_for`): the search prices every copy, move and
    push as Bitcoin Core charges it, with the most bytes of each value (32 where nothing bounds it), and a test
    compares the prices with the interpreter's charges; under `--cost bytes` ties go to fewer varops. In `gsr build`
    every instruction counts 300 more, as macros substitute it. Copies and moves cost 5% and 7% fewer varops on two
    Merkle levels (a byte and two more) and 2% on the theta step of Keccak-f (as many bytes); the whole Keccak-f
    weighs 1,243 WU after `--varops` against 1,248 by bytes (by hand: 1,220), and builds in twice the time. The
    layouts of loops are compared by the varops of every round: on Keccak-f no gain (1,244 WU), nor with 40 layouts
    tried for its round of 429 bytes (1,245 WU, 197 seconds), as at the beam that compares layouts the search varies
    more than they differ. Open there: what is left to the hand-written Keccak-f (11.93M varops against 11.69M)
    seems to lie in the design of its round more than in the layout; the weight as the objective, a byte against
    10,000 varops where both bind; the number of runs of a piece for `gsr schedule`; the search by varops is weaker
    at narrow beams (a layer every 300 varops), so both searches run.
15. **A search that does not depend on how the source is written.** The same lines in another order give 71 or 73
    bytes: start from several orders. Try mirrored comparisons (`a b : LESSTHANOREQUAL` is `b a :
    GREATERTHANOREQUAL`). Point out waste the source makes visible: a constant pushed twice, the same `OP_TX` call
    repeated. Then rewrites with a proof each: constants fold, `1 OP_ADD` is `OP_1ADD`, shifts and masks merge,
    concatenations regroup (the check accepts regrouped `OP_CAT`s; the search does not regroup). Lines with three or
    more operands of `OP_CAT`, `OP_XOR` or `OP_ADD`, with the tree chosen by the tool: by hand, the best of 196
    trees was worth 67 WU on one spend. A wider beam is sometimes worse (280 instructions at beam 100, 285 at 300,
    259 at 1000); the smallest of the widths tried is kept.
16. **More of loops.** Done: `for j in 0..8:` names the round number, and `const W = [a, b, c]` is a list read
    as `W[j]`; both are pushed before the round, so that the rounds stay one macro (`0 @R 1 @R`). Five layers
    of a signature verifier as one loop: 538 bytes, against 685 written out and 514 by hand (its author had
    measured 579 with a carried counter, on an earlier version); the script verifies against the program of the
    source written out. A Keccak-f permutation that reads its round constant from a list and no longer slices
    it off a carried value: 12.20M varops and not 12.49M, a round of 428 bytes and not 436, but the script 796
    and not 781, as 24 pushes do not repeat.
    Open:
    - a loop the build writes out, whose number stands among the instructions and in slices, with a round of
      its own code for each number: what a spend limited by its varops wants, and what still takes a generator
      today. The arithmetic on constants is there (`2 * j`, item 4);
    - lists of lists (`RHO[x][y]`), a list as a `param`, and the round number of a loop over an array;
    - the order of what is pushed before a round is the number, then the lists as the round reads them: the
      build does not try others.
17. **Readable data in listings.** `gsr disasm` and `--asm` write short data as decimal numbers: `"leaf"` as
    `1717658988`, an `OP_TX` selector as `3316039876608`.

Also open: `gsr anchor` as a step of `gsr build` (the check does not follow `OP_DEPTH`), and
`gsr optimize script.hex` for the passes that take a script. Small: the errors for code at the top level have
no line; `OP_SIZE` keeps its operand, and the error for not naming it again does not
say so; the summary has `"tried": null` when the plain schedule wins; `gsr schedule` has no `--program`, which
one user looked for; a listing with the code of each operation beside it, for review; a writer for listings
as a library, so that a project does not format them by hand. `gsr compress` on a script that ends with thousands
of macros: repeat replacement still builds a suffix array for every macro it adds, 18 of the 32 s on a 1.8 MB
Groth16 verifier (local search, three quarters of the earlier 288 s, now re-parses only what a dropped macro
changes).

## Reports from users

- **A hash-based signature verifier** (2026-11-25): leaves 347 → 340 and 536 → 534 bytes, varops −0.3% and −1.2%; the
  check was as useful as the search. Asked for, most important first: branches and macro calls (item 10; macros
  done), long code cut by the tool (item 10), regrouped `OP_CAT`s (check done; search in item 15), layouts between
  pieces chosen by the tool (item 13), varops reported and used for ties (item 14). The largest savings came from
  a denser design, which no scheduler finds.

- **The same verifier, on readability** (2026-11-25): the programs are easier to write and to read than stack
  code, and the check catches stack mistakes at once. But the generated code is harder to follow than hand-written
  code, since the search mixes steps that belong apart, so the programs have to become the source that is kept,
  with the opcodes generated from them (the trace shows what the code does). It is still an assembler with named
  values: script-level tricks stay visible, and a protocol cannot be written as its specification reads. Asked
  for: value sizes (item 9), functions and loops with a fixed number of rounds (done). The check only proves that
  code matches program; someone still compares the program with the specification.

- **The same verifier, on `gsr build`** (2026-11-26, on the version before branches): what it had to work around,
  the most costly first: loop values never go on the altstack (item 13); no branches, so a 15-step walk went in
  as a stand-in that nothing checks (item 10: `if`, and `raw` for code declared by what it takes and leaves, both
  done; a reference to a macro defined elsewhere is open); no loops inside loops (done); long code is weak, 178
  bytes in one piece against 168 cut by hand (items 10 and 15); a literal operand worked in `gsr build` and not in
  `gsr schedule` (fixed).

- **The same verifier, with whole leaves** (2026-11-26, on e24393e): both leaves are now written out in full and
  the hand-written scripts verify against the sources, chain walks and every round included; a changed bound
  and a changed address type are rejected. As an optimizer the build trails hand layout: 357 against 336 bytes
  for one leaf, 579 against 514 for the other. Missing, the most costly first: loop values on the altstack,
  which is most of the gap (a Merkle level: 37 bytes against 35; item 13); a round number in loops, without
  which a layer is written out five times (783 bytes) or a counter carried (item 16); constant expressions, for
  eight derived parameters per depth (item 4); a failed `--verify` prints the whole final term and not the first
  instruction where script and program part (item 7); `--program` ran the whole search, 14 and 40 seconds
  (fixed: it searches nothing now); an `if` whose first side is empty needs a line like `done = done` (item
  10); a leaf could not leave values on the altstack (it can now); a parameter the source does not declare is
  an error (kept: a misspelt name would otherwise build a leaf with the default); long code, 178 against 168
  bytes (item 10).

- **A vault** (2026-11-25): useful as a design and checking tool more than as an optimizer. The search saved 3 and
  1 bytes on two leaves and nothing on the short ones (3 WU of 2,254 on the full path), and a beam of 10,000 at
  most 1 byte more: the search is not what holds it back. The savings came from what named values made visible
  (duplicate pushes, repeated `OP_TX` calls), from trying variants in seconds, and from rewrites made safe by
  `--verify`. Worth it for leaves of 8 to 15 operations with several live values. It needed a 228-line compiler of
  its own for parameters, functions, `OP_TX` fields and loops, the riskiest part: its first version could turn an
  unusual input into a leaf anyone can spend. Asked for: `OP_TX` fields by name with merging (item 4), parameters
  and functions, one `gsr build` that checks the whole leaf (both done). On readability: each line is close to
  one protocol rule, which is how a reviewer found a rule that did nothing; but the order of execution is hidden
  (item 7), rules are implicit in opcodes that fail and expressions are still opcodes (item 4). Readable source
  can feel safer than it is: the bugs were in the compiler and the missing tests.

- **The exit of a covenant tree** (2026-11-25, on the first version of `gsr schedule`): 943 → 861 bytes (311 against 318
  after compression) on a script that five review rounds had been over. 33 bytes came from the search, 15 from
  layouts between pieces searched with scripts around the tool (item 13), 34 from changing what is computed, which
  a reviewer found from the programs alone (item 11). Trying an idea costs one edited line, and deleting a line
  is a clean mutation test (item 6). What went wrong: a panic on valid programs that use the altstack (fixed,
  with a fuzz test); a program that is wrong about a length verifies (item 9); `gsr check` passed an empty script,
  so a failed step in a pipeline gave an approved leaf without rules (fixed); three conditionals forced cuts
  whose joins nothing checks (item 10); constants, text and selectors pasted as hex (constants and text done,
  selectors in item 4); the result depends on the order of the lines (item 15); `--asm` output could not be read
  back (`gsr asm`), a value could not be dropped (`drop`), `in` could not name a value twice (it can now). Its
  advice on writing a protocol: one line per rule with the section of the specification, cut only at branches,
  schedule the repeating piece first, do not trust a small byte count, and reuse a value only where the
  specification has it.

- **A Falcon-512 verifier** (2026-11-25, on the first version of `gsr schedule`): 20 pieces as programs. The
  SHAKE256 spend went from 15,170 to 14,737 WU with the same design and to 14,288 with a denser layout that a
  reviewer found by editing the programs: redesigning got cheap, which was worth more than the search. The search
  found moves nobody had tried in five review rounds (`3DUP` and `2OVER 2OVER` for whole rows). The SHA-256 spend
  gained little: it is limited by its varops, so bytes are the wrong target there (item 14). What went wrong: the
  panic (fixed); a wider beam that is worse (item 15); no macro calls or parameters in programs, and a workaround
  that was unsound at first (item 10; parameters done); `--verify` took only hex (`gsr asm`); numbers above 64
  bits had to be hex (decimals of any size now); the order of rules is not kept, which the documentation now
  says. Asked for: varops for ties and the spend's weight as the objective (item 14), regrouped chains (item 15),
  layouts and cuts chosen by the tool (items 10 and 13), a batch mode (item 5), slices (item 4), loops with a
  round number (item 16), declared macros, opaque branches and named layouts (item 10), sizes (item 9). About
  2,200 schedules were run in a loop around the tool to choose layouts.

- **The same verifier, on `gsr build`** (2026-11-26): better for writing and checking, heavier to spend. All 20
  pieces schedule to the same bytes as before. The sizes find the one bug of the hand-written code (`R is 0 to 80
  bytes, not 80 bytes as declared`), `--trace` makes generated code reviewable, and Keccak-f and one stage of
  the verifier built and ran right at the first try, the stage in 32 lines that read like the specification.
  But both spends are limited by their varops:

  | | by hand, scheduled in pieces | `gsr build` |
  |---|---|---|
  | Keccak-f | 851 bytes, 11.69M varops | 781 bytes, 12.49M varops |
  | one stage | 556 bytes, 9.81M varops | 445 bytes, 10.43M varops; with loops throughout 226 bytes, 19.57M |

  The two parts would add about 780 WU to a spend of about 14,300. The causes, all in item 14 or behind it:
  small macros inside the macro of a round (964 calls for one permutation, 300 varops each); no round number
  and no constants per round, so that the readable loop costs twice the varops and the version written out
  still needs a generator (item 16); nothing parked on the altstack between rounds (item 13); no cut inside a
  round chosen by the tool, which a `repeat 1` forced by hand (item 10). A trap of the sizes: a large number
  standing in for a parameter is refused, as it can never equal a length; `gsr schedule` should take parameters
  and declared macro calls itself (item 10). Its verdict: `gsr build` for scripts limited by their bytes, the
  scheduled pieces for this verifier until varops count.

- **The exit of a covenant tree, on `gsr build`** (2026-11-26, on 8d2c6bd): every fault of the first report is
  fixed, and the whole exit is one source of 80 lines that the build verifies, branches and joins included; the
  script passes the project's suite on a node, with all 17 tampered exits rejected, and `given` is empty: a
  rule checks every size the script relies on. It is larger than the pieces with searched layouts: 998 bytes
  against 861 unrolled, 328 against 311 with macros. Where the 137 bytes go: 96 in the level, whose conditional
  swap moves four values in 9 bytes where `NOTIF 3 ROLL ENDIF` does it (item 10) and which reads a value by
  `6 PICK` twice a round that the pieces keep on the altstack (item 13); 33 for a key pushed in two stretches
  (item 13); 8 in a branch whose layout after it is fixed before the code that follows (item 13). Also: an
  `OP_SIZE` that does not name its operand again fails without saying why; a side of a branch cannot be empty
  (item 10); parameters computed outside (item 4); the order of two failing rules changed, so a suite that
  names the expected failure had to be relaxed; data in listings as decimals (item 17). Its verdict: the next
  protocol written in `gsr build` directly, tuned by hand only where the size table shows the bytes.

- **A Groth16 verifier** (2026-11-26, on 8d2c6bd): 22 straight programs over a field, of 2 to 161 operations
  and with 20 to 78 items below what they work on, written as `gsr schedule` listings; the project's own
  compiler is gone, the stack code is data in the repository, and a test verifies each piece against its
  listing. The spend went from 18,333 to 17,543 WU (4.3%): 72 from searched code, 542 from a smaller table
  that then paid, 58 and 118 from reviews. `--verify` was the best part: code anyone can check against a
  readable program, slips in spliced code caught before a test ran, a message that names the wrong term.
  What held it back: the search ranks by bytes where varops bind as often (item 14); above 40 operations a
  search of the whole gains almost nothing and above 128 it is refused, so all gains came from a search by
  windows built around the tool (item 10); the items below a piece are state for the search (item 13); dead
  items dropped one by one (item 13); nothing checks that one piece ends as the next begins (item 10); a
  subtraction that goes below zero verifies (item 9, and a run on values, item 1); what is cheapest for a
  piece is not cheapest for the script once it is compressed (item 13).

- **A STARK verifier** (2026-11-26, on 8d2c6bd): the check works at full scale and the scheduler does not. The
  generator's program of 123,660 lines verifies the whole script of 109,178 bytes in 8.6 seconds, and 7 of 8
  mutations are rejected; the eighth, a `SWAP` deleted before `OP_ADD`, was equivalent, which turned up 2,670
  removable bytes in the hand generator. One Merkle check of 15 levels as a `gsr build` source of 20 lines is
  56 bytes against 242. `gsr compress --varops` predicted 281,310 WU for a spend measured at 281,308. But
  `gsr build` cannot take the verifier: it keeps up to 2,253 stack items, 643 of them live at once, against
  250 values a piece. Scheduled in 2,385 pieces with layouts fixed by hand it is 124,672 bytes against 109,178
  and compresses to 77,858 against 51,483, with 10% more varops: pieces scheduled apart give varied code for
  one pattern (item 13). Asked for, in its order: a cut that exports names, declared macro calls, raw lines
  that leave operands in place (item 10), and the limits of a piece checked before the search.

## Done

- Opcode table, `gsr check`, `gsr compress`, `gsr anchor`, `gsr disasm`, `gsr attribute`, `gsr near-duplicates`.
- `gsr schedule`: stack code for straight-line code over named values, with the symbolic check
  (`docs/stack-scheduling.md`). The check accepts regrouped `OP_CAT`s, unrolls macros and takes programs of any
  size, so it verifies a whole script without branches. `--trace` lists a script with the named stack after
  every instruction. `drop` and `name = value` lines, a name twice in `in`, text pushes. A fuzz test schedules
  random programs.
- `gsr build`: a leaf from one source with parameters, constants, functions and loops with a fixed number of
  rounds (`docs/build.md`). One call schedules the code between loops and one round of each loop, joins them,
  verifies the script against the expanded source, compresses it, verifies again and runs `gsr check`. Every
  user had written a generator of their own for this.
- Branches (`if`, `else`) in `gsr build` and in the check, `raw` lines for instructions with a declared effect,
  loops inside loops and branches. A number or `0x…` as an operand, in sources and in programs.
- Sizes: the length and number range of every value of a program, followed through the opcodes and checked
  against what the source declares (`docs/stack-scheduling.md`).
- `gsr asm`: the script of instructions written as text. Decimal numbers of any size.
- `gsr schedule` for programs of any length: a greedy scheduler above the limits of the search, `--greedy` for any
  program (`docs/stack-scheduling.md`).
- Hints: values from the witness whose place on the altstack the scheduler chooses (`hint` lines,
  `ProgramBuilder::hint`, `Scheduled::hints`, `Program::with_hints`, `gsr schedule --hints`;
  `docs/stack-scheduling.md#hints`); in `gsr build` too (`docs/build.md#hints`).
- `sub` in `gsr build`: functions compiled once and called as raw operations, also with hints; or each call
  compiled where its operands lie, later calls replaying the first call's schedule, and for `--cost varops` the
  way with fewer varops chosen for each sub (`--subs`, `docs/build.md#subs`).
- `ProgramBuilder`: a straight-line program recorded from Rust, the same as its text (`to_text`)
  (`docs/stack-scheduling.md#from-rust`).
- Raw operations in scheduled programs (`raw` lines, `ProgramBuilder::apply_raw`, `apply_raw_reading`,
  `apply_raw_hinted` for raw code that takes hints; `docs/stack-scheduling.md#raw-operations`);
  `Scheduled::peak_items` and `Limits`.
- Tables: values kept in place on the stack and read with a computed index (`table` lines, reads
  `x = T operands : … PICK`, `ProgramBuilder::table`, `lookup`, `read`; `docs/stack-scheduling.md#tables`).
- The greedy script of a long program improved window by window with the search, by `gsr schedule` and by
  `gsr build` for a piece above 128 operations or 250 values (`docs/stack-scheduling.md`).
- `gsr check` fails a script without instructions.
