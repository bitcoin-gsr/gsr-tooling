# gsr-tooling

Tools for Tapleaf 0xC2 scripts (GSR: BIP 440 varops, BIP 441 restored opcodes, the reusable macros draft), as
implemented by [jmoik/bitcoin `gsr`](https://github.com/jmoik/bitcoin/tree/gsr) @ `ad6c16f`. The crate is `gsr`:
a command line tool and a library.

| Command | What it does | In full |
|---|---|---|
| [`gsr build`](#gsr-build-a-leaf-from-source) | A whole leaf from one source with constants, functions, branches and loops | [docs/build.md](docs/build.md) |
| [`gsr schedule`](#gsr-schedule-stack-code-for-named-values) | Stack code of few bytes for straight-line code over named values, of any length; verifies and traces scripts | [docs/stack-scheduling.md](docs/stack-scheduling.md) |
| [`--sizes`](#sizes-of-values) | The size of every value, and opcodes that cannot pass | [docs/stack-scheduling.md](docs/stack-scheduling.md#sizes) |
| [`gsr asm`](#gsr-asm-a-script-from-text) | The script of instructions written as text | |
| [`gsr check`](#gsr-check-errors-warnings-and-lints) | Consensus errors, policy warnings and lints, without executing | |
| [`gsr compress`](#gsr-compress-unroll-and-info-macros) | Shrinks a script with reusable macros | [docs/macro-optimization.md](docs/macro-optimization.md) |
| [`gsr unroll`, `gsr info`](#gsr-compress-unroll-and-info-macros) | The script a compressed script runs; its sizes and varops charge | |
| [`gsr anchor`](#gsr-anchor-deep-reads-that-compress) | Rewrites deep stack reads so that they repeat and compress | [docs/macro-optimization.md](docs/macro-optimization.md#bottom-anchored-addressing) |
| [`gsr disasm`](#gsr-disasm-a-readable-listing) | A script as a listing | |
| [`gsr attribute`](#gsr-attribute-bytes-per-part) | The bytes of a compressed script per labelled part | |
| [`gsr near-duplicates`](#gsr-near-duplicates-repeats-that-almost-compress) | Sequences that repeat except for a pushed number | |

The [library](#library) has the same functions, and `gsr::opcodes` says what each byte means in leaf 0xC2.
[docs/agent-brief.md](docs/agent-brief.md) is a one-page brief for an agent that writes `gsr build` sources.

## Install

```sh
cargo install --git https://github.com/bitcoin-gsr/gsr-tooling
```

Rust 1.74 or later. `gsr help` lists the commands and `gsr <command> --help` their options.

Conventions of every command:

- A script is hex text. Whitespace in it is ignored.
- The input is a file, or stdin if none is named. The result goes to stdout, or to the file of `-o`.
- A summary as JSON goes to stderr, so the result can be piped on.
- The exit code is 0, or 1 with `gsr: <message>` on stderr.

## A leaf in five steps

```sh
gsr build merkle.gsr --param ROOT=0x… -o merkle.hex   # 1. source to script, verified and checked
gsr build merkle.gsr --param ROOT=0x… --sizes         # 2. what the build knows about every value
gsr build merkle.gsr --param ROOT=0x… --trace         # 3. the script, with the named stack after each instruction
gsr disasm merkle.hex                                 # 4. the compressed script, macro by macro
gsr check merkle.hex                                  # 5. the checks again, on any script
```

## `gsr build`: a leaf from source

One call schedules the code, joins and compresses it (the rounds of a loop become one macro), verifies the script
against the source and runs `gsr check` on it.

`merkle.gsr`, a Merkle path of eight levels:

```
param ROOT                                  # given to the build: --param ROOT=0x…
const LEVELS = 8

fn parent(node:32, sibling:32, pos) -> node:32, pos:
    bit  = pos : 2 MOD
    l, r = node, sibling
    if bit:                                 # the node is the right child
        l, r = r, l
    node = l r : CAT SHA256
    pos  = pos : 1 RSHIFT

in  path[LEVELS]:32 leaf:116 pos:<256       # the witness, last item on top
out ok
node = leaf : SHA256
for sibling in path:                        # one round per item of `path`
    node, pos = parent(node, sibling, pos)
drop pos
ok = node ROOT : EQUAL
```

```sh
gsr build merkle.gsr --param ROOT=0xabab…ab -o merkle.hex
```

The script is 67 bytes (142 before compression). The summary on stderr:

```json
{"bytes": 67, "plain_bytes": 142, "unrolling_charge": 36008, "operations": 27,
 "witness": ["path[7]", "path[6]", …, "path[0]", "leaf", "pos"],
 "witness_sizes": ["32 bytes", …, "116 bytes", "a number below 256"],
 "given": ["path[7]:32", …, "leaf:116", "pos:<256"],
 "blocks": [{"line": 0, "rounds": 1, "bytes": 3}, {"line": 15, "rounds": 8, "bytes": 13}, …],
 "check": {"decoding": "well-formed", "errors": 0, "warnings": 0, "lints": 0, "witness_items": [10], …}}
```

| Field | Meaning |
|---|---|
| `bytes`, `plain_bytes` | The script, and the script before compression |
| `unrolling_charge` | What the macros cost in varops. A spend limited by its varops is lighter with `--varops` |
| `weight` | With `--varops`: the weight the spend pays for, by its size or by its varops |
| `witness` | The witness items in the order to provide them, first item first |
| `witness_sizes` | The size of each witness item |
| `given` | The sizes of `in` that nothing in the leaf checks: whoever provides the item must see to them |
| `blocks` | Bytes per stretch of code: `line` is the line of a loop, branch or placed call (0 for the code between), `bytes` those of one round |
| `varops` | What the copies, moves and pushes cost over the whole run, every round and call counted, as the build prices them |
| `subs` | Each sub with how often it runs, the way it was compiled (`way`: `shared` or `placed`) and the bytes of its body, or of its first call |
| `check` | The report of `gsr check` on the script |

### The language

A line is an operation, `results = operands : instructions`. The instructions are opcodes by name (with or
without `OP_`), numbers in decimal, data as `0x…` and text as `"…"`. They find the operands on top of the stack,
the last one on top, and leave the results there. Blocks are indented with spaces; `#` starts a comment.

| Write | To |
|---|---|
| `in a b[4] c` | name the witness, last item on top; `b[4]` is four items that one `for` loop takes |
| `out ok` | name what the script leaves. A leaf leaves one item on the stack; `out ok \| rest` leaves more on the altstack |
| `c = a b : CAT SHA256` | run instructions on operands and name the result. A name may be rebound: `node = node x : CAT` |
| `= a b : EQUALVERIFY` | run a rule: an operation without results |
| `ok = spent 5000 : LESSTHANOREQUAL` | use a number or `0x…` as an operand |
| `a, b = b, a` and `start = node` | give values other names; this costs nothing by itself |
| `drop x` | say that a value is meant to go unused. Every other value must be used |
| `const N = 8`, `param KEY`, `param KEY = 0x…` | name a number, data or text. `--param KEY=value` sets a `param` |
| `fn f(a, b) -> c, d:` | define a function. `c, d = f(x, y)` calls it; a call with one result may stand where a value goes |
| `sub f(a, b) -> c:` | define a function compiled once, every call running the same code, which the compression makes one macro; or with `--subs placed` each call compiled where its operands lie |
| `hint q:32 m` | take values from the witness that the leaf only checks; the build chooses the order they wait in on the altstack |
| `repeat N:` | run the body N times |
| `for j in 0..8:` | run the body eight times, with the round number `j` as a value: `x = acc j : ADD` |
| `const W = [3, 5, 9]` | a list with one value per round: `W[j]` in a `for j in` loop, `W[2]` anywhere |
| `const SIGLEN = 531 + IDX + 16 * LEVELS` | an expression over constants: `+ - * / % ^`, numbers of any size, `bytes(n, k)` for a number as data. In a line it stands in brackets: `a (64 - 8 * IDX) : LSHIFT` |
| `for item in array:` | run the body once per item of an array of `in`, from the top down; `for a, b in pairs:` takes two |
| `if value:` … `else:` | branch. The value must be 1 or empty: take a low bit with `2 MOD`, not `1 AND` |
| `raw r = a b : IFDUP …` | keep instructions as written that the build cannot look into (`OP_IF`, `OP_IFDUP`, `OP_DEPTH`) |
| `name:size` | declare a [size](#sizes-of-values): given on `in`, checked everywhere else |

A name that a loop body rebinds carries its value to the next round and past the loop. After a branch a name
has the value of the side that ran. [docs/build.md](docs/build.md) has the rules in full, how the stack is laid
out at loops and branches, what is checked and what is not, and the limits.

### Options

| Option | Effect |
|---|---|
| `--param NAME=VALUE` | The value of a `param`: a number, `0x…` or `"text"`. Give it once per parameter |
| `-o FILE` | Write the result to a file |
| `--plain` | Write the script before compression, every round of a loop written out |
| `--varops N`, `--weight W` | Choose the macros for the weight of the spend, as [`gsr compress`](#gsr-compress-unroll-and-info-macros) does: `N` is what the plain script runs with |
| `--program` | Write the expanded program the script is verified against: no functions, no loops, every value named. Nothing is searched, so it is immediate |
| `--trace` | Write a listing of the uncompressed script with the named stack after every instruction |
| `--sizes` | Write every value of the expanded program with its size, also without a search |
| `--piece` | The source is a part of a leaf: `in a b \| c` may name an altstack, `out` any stack; the check starts with the altstack items and hints on the altstack and ends with the outputs, and its errors do not fail the build |
| `--beam N[,N…]` | How wide the search is (default `300,1000,3000`): wider is slower and sometimes smaller |
| `--cost varops` | Schedule each piece for the fewest varops of its copies and moves, as [`gsr schedule`](#gsr-schedule-stack-code-for-named-values) does, for a spend its varops limit; with `--varops N` for its macros too |
| `--subs shared\|placed\|auto` | How the calls of a `sub` are compiled: its body once, run on the operands brought to the top; or each call where its operands lie. `auto` (the default) is shared for bytes and, with `--cost varops`, chooses for each sub ([subs](docs/build.md#subs)) |

`--trace` shows where every value is:

```
        path'8 path'7 path'6 path'5 path'4 path'3 path'2 path leaf pos
SWAP    path'8 path'7 path'6 path'5 path'4 path'3 path'2 path pos leaf
SHA256  path'8 path'7 path'6 path'5 path'4 path'3 path'2 path pos node
…
```

The build fails, with the line of the source, on a value that is never used, on a size that does not hold, on an
opcode that cannot pass, and on a script that `gsr check` finds an error in:

```
line 7 (called from line 16): the condition bit is never empty: it is 1 byte, as a number at most 1. OP_IF takes
the empty item as false and fails on zero bytes; `0NOTEQUAL` turns them into it
```

## `gsr schedule`: stack code for named values

For one piece of straight-line code, without loops. The program names the stack before and after and lists
operations in the notation of `gsr build`; the tool chooses their order and the copies and moves between them.

`piece.txt`:

```
in  node:32 sibling:32 pos:<256 | root:32   # the stack, bottom to top, and after `|` the altstack
out parent pos2 | root
bit       = pos              : 2 MOD        # results = operands : instructions
pair      = node sibling bit : ROLL CAT
parent:32 = pair             : SHA256
pos2      = pos              : 1 RSHIFT
```

| Command | Result |
|---|---|
| `gsr schedule piece.txt -o piece.hex` | The script as hex: `766b52977a7ea86c5199` |
| `gsr schedule piece.txt --asm` | The same as text: `DUP TOALTSTACK 2 MOD ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT` |
| `gsr schedule piece.txt --trace` | The script as a listing, with the named stack after every instruction |
| `gsr schedule piece.txt --sizes` | Every named value with its [size](#sizes-of-values) |
| `gsr schedule piece.txt --verify hand.hex` | Checks that a script, for example one written by hand, computes the program |
| `gsr schedule piece.txt --verify hand.hex --trace` | Lists that script, right or wrong: a value the program does not name shows as its term, `RSHIFT(pos, 2)` |
| `gsr schedule piece.txt --beam 5000` | Searches wider than the default `300,1000,3000` |
| `gsr schedule piece.txt --cost varops` | The fewest varops for the copies and moves, not the fewest bytes, for a spend its varops limit |
| `gsr schedule piece.txt --verify hand.hex --hints q,m` | Checks a script of a program with [hints](docs/stack-scheduling.md#hints), placed in that order |
| `gsr schedule piece.txt --greedy` | The greedy scheduler alone, without the search: `ROT ROT 2 PICK 2 MOD ROLL CAT SHA256 SWAP 1 RSHIFT`, 12 bytes |

The summary: `{"bytes": 10, "operations": 4, "plain_bytes": 18, "varops": 2202, "tried": {"300": 10, "1000": 10,
"3000": 10}}`. `plain_bytes` is the size without a search, every operand fetched with `OP_PICK` or `OP_ROLL`;
`varops` is what the copies, moves and pushes cost by BIP 440 ([varops](docs/stack-scheduling.md#varops)); `tried`
has the size each beam width found. A program with `hint` lines, values from the witness that the script only
checks, gets `"hints": [...]` too: the order the scheduler placed them in on the altstack, the first read on top
([hints](docs/stack-scheduling.md#hints)). A `table` line keeps values in place on the stack, read with a computed index
(`x = T s : 15 AND PICK`; [tables](docs/stack-scheduling.md#tables)).

`--trace`:

```
              node sibling pos | root
DUP           node sibling pos pos | root
TOALTSTACK    node sibling pos | root pos
2             node sibling pos 2 | root pos
MOD           node sibling bit | root pos
…
RSHIFT        parent pos2 | root
```

`--verify` prints `{"bytes": 10, "verified": true}`, or says what differs and exits with 1:

```
gsr: the script leaves the stack [parent RSHIFT(pos, 2)], not [parent pos2]
```

The check runs the script on the named inputs as terms. A script passes if it leaves exactly the outputs and
applies exactly the program's opcodes to the same operands; macros are unrolled first. A program that is only
verified may be of any size and may hold branches (`if value`, `else`, `end`, then `name = a else b`) and `raw`
lines; the search takes at most 128 operations and 250 values whole, and a larger program goes to a greedy
scheduler that takes any length, whose script the search then improves window by window, 12 operations at a
time (100,000 operations in under two minutes; see [programs of any length](docs/stack-scheduling.md#programs-of-any-length));
neither takes branches. `raw` lines are scheduled as operations whose code is written as it is
([raw operations](docs/stack-scheduling.md#raw-operations)). To change a script by hand:
write it with `--asm`, edit the text, turn it into hex with [`gsr asm`](#gsr-asm-a-script-from-text) and check
it with `--verify`. [docs/stack-scheduling.md](docs/stack-scheduling.md) has the format, the check and the
search in full.

## Sizes of values

Every program, and so every `gsr build` source, is read for the size of each value: its length in bytes and, as
a number, its range. `--sizes` lists them:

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

A size is declared after a name, where the name gets its value:

| Write | For |
|---|---|
| `x:32` | 32 bytes |
| `x:16..32`, `x:..32`, `x:16..` | 16 to 32 bytes, at most 32, at least 16 |
| `x:<256`, `x:<2^64` | a number below the bound in its shortest encoding (0 is the empty item) |

- On `in` a size is taken as given. So is one on the results of a `raw` line and of `OP_TX`.
- Anywhere else it is checked: `zero is 64 bytes, not 32 bytes as declared`.
- A rule that the script only passes counts: after `OP_SIZE 32 OP_EQUALVERIFY` the item has 32 bytes, after
  `256 OP_LESSTHAN OP_VERIFY` the number is below 256.
- An opcode that cannot pass is an error: `EQUALVERIFY always fails: h is 20 bytes and x is 32 bytes`.

The lengths follow the interpreter of leaf 0xC2, which differs from older script: arithmetic leaves the shortest
encoding, `OP_AND`, `OP_OR` and `OP_XOR` an item as long as their longer operand, and `OP_LSHIFT` adds bytes
whatever the value. So `pos : 1 AND` is `0x00` for an even `pos`, which `OP_IF` rejects.

## `gsr asm`: a script from text

The inverse of `schedule --asm` and of what `disasm` lists: opcode names with or without `OP_`, decimal numbers
(their minimal push), `0x…` data, `"text"` without spaces, and `#` comments.

```sh
echo 'DUP TOALTSTACK 2 MOD ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT' | gsr asm       # 766b52977a7ea86c5199
gsr asm piece.asm -o piece.hex
```

## `gsr check`: errors, warnings and lints

Checks a script without executing it.

```sh
gsr check script.hex                     # a report as text; exit code 1 if there are errors
gsr check --json script.hex              # the report as JSON
gsr check --deny warnings script.hex     # exit code 1 on warnings too
gsr check --deny lints script.hex        # … and on lints
gsr check --altstack 3 --left 37 p.hex   # a part of a leaf: 3 items on the altstack at the start, 37 left at the end
```

```
warning[non-minimal-push] byte 0: 1-byte push with OP_PUSHBYTES_1: policy requires OP_5
warning[upgradable-nop] byte 2: OP_NOP1 is kept for upgrades: policy rejects it when executed
well-formed; witness items: 0; 0 errors, 2 warnings, 0 lints
```

| Level | Means | Examples |
|---|---|---|
| error | Consensus: the leaf can never be spent, or anyone can spend it | An OP_SUCCESSx anywhere (in 0xC2 that includes `OP_1NEGATE`, `OP_NEGATE` and `OP_ABS`), malformed macros, the unrolled size limit, opcodes that always fail, unbalanced conditionals, a script without instructions, a stack that cannot end with one item |
| warning | Policy: spends are not relayed | Non-minimal pushes, upgradable NOPs |
| lint | Wasted bytes or varops | Unused macros, macros used once |

`witness items` is how many witness items the script takes: the counts with which some path ends with exactly
one item. The JSON has every finding with its `rule`, `offset` (and `macro`, if it is in a declaration) and
`message`, and `stack_analysis_stopped` if the stack analysis could not run to the end.

## `gsr compress`, `unroll` and `info`: macros

`compress` writes a script with `OP_MACRO` declarations and `OP_CALLMACRO` references that unrolls to exactly
the same script, minimizing the committed size.

```sh
gsr compress plain.hex -o out.hex        # 142 → 67 bytes for the Merkle path above
gsr compress --protect 2949 plain.hex    # keep the main script's first 2949 bytes literal at their offsets
gsr compress --varops 9956890 plain.hex  # for the least weight of a spend whose script runs with that many varops
gsr unroll out.hex                       # the script it runs: plain.hex again
gsr info out.hex                         # sizes and the unrolling charge as JSON
gsr info --bounds out.hex                # also lower bounds on any macro encoding
```

- The summary of `compress`: `input_bytes`, `output_bytes`, `declarations`, `decl_len` (the offset of the main
  script), `unrolling_charge`, and the search configuration that won (`start`, `min_saving`).
- `info`: `bytes`, `declarations`, `decl_len`, `unrolled_bytes`, `substituted` (instructions substituted when
  unrolling), `references`, and `unrolling_charge`: the varops the macros add, 300 per substituted instruction
  and per reference plus the write cost of the unrolled script. With `--bounds` also
  `distinct_instruction_bytes` and `lz_bound`, two lower bounds on the size.
- `--protect N` is for scripts whose first bytes must stay where they are, because something refers to their
  offsets.
- Six search configurations run in parallel. A 160 kB script takes 2 to 30 seconds, an anchored one up to two
  minutes.

A spend weighs max(bytes, (varops + 500,000) / 10,000), and a macro costs varops: a script that its varops
limit gets heavier through compression. With `--varops N` the macros are chosen for the weight instead:

- `N` is what the script runs with for the witness of the spend, without macros. Bitcoin Core's
  `bitcoin-util evalscript` reports it for the unrolled script.
- `--weight W` is the weight of the transaction without the script (default 0).
- Starting from the smallest script, the macros that cost the most varops for the bytes they save are written
  out again, while that makes the spend lighter. The summary has the `weight` that results.
- A Keccak-f permutation of 24 rounds: 781 bytes and 1,300 WU by size alone, 879 bytes and 1,271 WU with
  `--varops`: the round stays one macro, the four small macros inside it are gone. For a spend that its size
  limits, the result is the same as without the option.

The cost model and the results are in [docs/macro-optimization.md](docs/macro-optimization.md).

## `gsr anchor`: deep reads that compress

Rewrites `<d> OP_PICK|OP_ROLL` as `OP_DEPTH <H-d> OP_SUB OP_PICK|OP_ROLL`. Reads of one item from different
stack heights then have the same bytes, which compresses (RISC Zero verifier: 91,550 → 77,321 bytes compressed).

```sh
gsr anchor script.hex -o anchored.hex               # chooses how deep a read must be, by compressing
gsr anchor --min-depth 256 script.hex -o a.hex      # rewrites reads at least 256 deep
gsr anchor --protect 2949 script.hex -o a.hex       # leaves the main script's first 2949 bytes as they are
gsr compress anchored.hex -o out.hex                # then compress
```

- It only rewrites when the stack analysis proves that one witness item count can succeed, which fixes the
  height at every rewritten read. Otherwise it refuses with the reason.
- With `--min-depth auto` (the default) it compresses with each of 192, 224, 256, 288, 320, 384 and 512 and
  with no anchoring, and keeps the smallest: about a minute for a 150 kB script. The script it writes is not
  compressed.
- The summary: `rewritten` and `kept` reads, `witness_items`, `min_depth` (null if anchoring does not pay), and
  with `auto` the compressed size for each candidate (`tried`).
- The rewritten script costs more varops and changes whatever depends on the script's bytes or length.

## `gsr disasm`: a readable listing

```sh
gsr disasm out.hex               # declarations and main script, one instruction per line with its byte offset
gsr disasm --data out.hex        # long pushes as hex instead of <32B>
```

```
; 67 bytes = declarations (2, 25 bytes) + main script (42 bytes)
macro0 @0 (13 bytes)
       2  DUP
       …
macro1 @15 (8 bytes)
      17  call0
      …
main @25
      25  SWAP
      26  SHA256
      27  SWAP
      28  call1
      30  call1
      32  DROP
      33  <32B>
      66  EQUAL
```

References are `call<k>`. Minimal pushes of numbers of up to 8 bytes are decimal, other short pushes `0x…`.

## `gsr attribute`: bytes per part

Splits the bytes of a compressed script over labelled parts of the plain script it was made from. The labels are
byte ranges of the plain script, one per line as `start end label` with the end exclusive; the shortest range
that contains an offset labels it.

```sh
printf '0 3 leaf\n3 107 path\n107 142 root\n' > labels.txt
gsr attribute merkle.hex --plain plain.hex --labels labels.txt
```

```json
{"bytes": 67, "main_bytes": 42, "declaration_bytes": 25, "labels": [
  {"label": "leaf", "plain_bytes": 3, "main_bytes": 3.0, "declaration_bytes": 0.0, "bytes": 3.0, …},
  {"label": "path", "plain_bytes": 104, "main_bytes": 4.0, "declaration_bytes": 25.0, "bytes": 29.0, …},
  {"label": "root", "plain_bytes": 35, "main_bytes": 35.0, "declaration_bytes": 0.0, "bytes": 35.0, …}
]}
```

`bytes` is what a part pays for: its share of the main script and of the declarations it uses, split by
unrolled bytes. `exclusive_declaration_bytes` are the declarations only it uses. The compressed script must
unroll to the plain script, or to it anchored by `gsr anchor`.

## `gsr near-duplicates`: repeats that almost compress

Finds instruction sequences that repeat except for a pushed number or two (a depth, an offset). They would
become one macro if the numbers agreed.

```sh
gsr near-duplicates script.hex                    # the 20 with the largest estimated saving
gsr near-duplicates --top 5 --max-varying 3 script.hex
gsr near-duplicates --json script.hex             # with the offset of every occurrence
```

```
  1. ~6 B  2x 12 B  $1 PICK SHA256 CAT SHA256 SWAP $2 PICK SHA256 CAT SHA256 SWAP
       $1: 5..9 (2 distinct, step +4, before PICK)
       $2: 7..11 (2 distinct, step +4, before PICK)
       at 0, 12
```

Read: a sequence of 12 bytes comes twice and differs in two numbers; about 6 bytes are saved if they agree. The
saving is a ranking, not a prediction. Numbers before `PICK` and `ROLL` that step evenly are what
[`gsr anchor`](#gsr-anchor-deep-reads-that-compress) is for.

## Library

```toml
[dependencies]
gsr = { git = "https://github.com/bitcoin-gsr/gsr-tooling", default-features = false }
```

Without the default `cli` feature the library has no dependencies. Scripts are bytes (`&[u8]`).

```rust
use gsr::opcodes::Opcode;

// what a byte means in leaf 0xC2
let op = Opcode::from_name("OP_1NEGATE").unwrap();
assert!(op.is_op_success() && op.to_u8() == 0x4f);
assert_eq!(Opcode::from_u8(0x7e).name(), "OP_CAT");
let effect = Opcode::from_u8(0x7e).stack_effect().unwrap();   // pop 2, push 1; also class() and origin()

// a leaf from source
let options = gsr::Options { params: vec![("ROOT".into(), root.into())], ..Default::default() };
let built = gsr::build(&source, &options)?;
// built.script, built.plain, built.program, built.witness, built.witness_sizes, built.given, built.report

// one piece of code
let program = gsr::Program::parse("in a b\nout c b\nc = a b : CAT SHA256")?;
let found = gsr::schedule(&program, &gsr::DEFAULT_BEAMS)?;
assert_eq!(found.text(), "TUCK CAT SHA256 SWAP");
let light = gsr::schedule_for(&program, &gsr::DEFAULT_BEAMS, gsr::Cost::Varops)?; // light.varops: of the moves
program.verify(&found.script)?;                               // or any script, such as one written by hand
let listing = program.trace(&found.script)?;                  // the named stack after every instruction
let sizes = program.sizes();                                  // (name, size) of every value; given() as well
let script = gsr::assemble("TUCK CAT SHA256 SWAP")?;          // text to script

// the same from Rust, without text: a generator records operations over values
let mut b = gsr::Program::builder();
let node = b.input("node", Some("32"))?;                      // on the stack, bottom to top in the order declared
let sibling = b.input("sibling", Some("32"))?;
let pos = b.input("pos", Some("<256"))?;
let root = b.alt_input("root", Some("32"))?;                  // on the altstack
let bit = b.apply("2 MOD", &[pos])?.one()?;                   // instructions as the text writes them
let pair = b.apply("ROLL CAT", &[node, sibling, bit])?.one()?;
let parent = b.apply("SHA256", &[pair])?.one()?;
let pos2 = b.apply("1 RSHIFT", &[pos])?.one()?;
b.name(parent, "parent")?;                                    // optional names, for messages and listings
b.output(&[parent, pos2]);
b.alt_output(&[root]);
let text = b.to_text();                                       // the program as text, for `gsr schedule --verify`
let program = b.finish()?;                                    // the program `Program::parse(&text)` reads
let found = gsr::schedule(&program, &gsr::DEFAULT_BEAMS)?;
assert_eq!(found.text(), "DUP TOALTSTACK 2 MOD ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT");
// b.hint("q", Some("32"))? declares a value from the witness whose place the scheduler chooses: found.hints is
// the order, found.hint_prologue() the code that puts them on the altstack, program.with_hints(..) the program
// b.apply_raw(&code, &[x, y], 1)? records code that is not looked into, placed and written as it is;
// b.apply_raw_reading(table, |k| code(k), &[x], 1)? raw code that reads a table k items below its operands;
// b.apply_raw_hinted(&code, &[x], &[q, r], 1)? raw code that also takes the hints q r off the altstack itself;
// found.peak_items is the most items on the stacks; gsr::schedule_within(.., gsr::Limits { max_items: Some(1000) })
// b.table("T", &[t0, t1, t2, t3])? keeps values in place on the stack, b.lookup(table, "3 AND", &[s])? reads the
// entry at the index the instructions compute, b.read(table, i)? at an index bounded already

// checks
let report = gsr::check(&built.script);
assert_eq!(report.count(gsr::Severity::Error), 0);
let items = report.witness_items;                             // Some([10]): the witness item counts that can pass

// macros
let (anchored, _) = gsr::anchor(&built.plain, 256, 0)?;       // or why it cannot prove the rewrite; anchor_auto
let (out, stats) = gsr::compress(&anchored, 0)?;              // unrolls to exactly `anchored`
let spend = gsr::Spend { varops: 9_956_890, weight: 0 };      // what the script runs with, and the rest of the tx
let (light, _) = gsr::compress_for(&anchored, 0, Some(&spend))?;   // macros chosen for the weight of the spend
assert_eq!(gsr::unroll(&out)?, anchored);
let info = gsr::info(&out)?;                                  // declarations, unrolled size, unrolling charge
let bounds = gsr::lower_bounds(&out)?;

// analysis
let listing = gsr::disasm(&out, false)?;
let repeats = gsr::near_duplicates(&out, 2, 20)?;
let ranges = [gsr::LabelledRange { start: 0, end: 3, label: "leaf".into() }];
let parts = gsr::attribute(&built.script, &built.plain, &ranges)?;
```

`cargo doc --open` has every type. `schedule` takes a few seconds for a dozen operations; `anchor_auto`
compresses with each candidate threshold, a few at a time.

## Develop

```sh
cargo test                                                # unit tests, every command, random programs and sources
cargo clippy --all-targets && cargo fmt --check
GSR_REFERENCE_DIR=dir cargo test --release --test reference -- --ignored   # larger scripts, see tests/reference.rs
GSR_BITCOIN_UTIL=path/to/bitcoin-util cargo test --release --lib --test consensus -- --ignored   # on Bitcoin Core
contrib/extract-core.py ~/bitcoin [commit]                # refresh tests/data/core from Bitcoin Core
```

The last command runs scripts on values with Bitcoin Core's interpreter, through `bitcoin-util evalscript` of the
gsr branch: the opcodes against what the size analysis takes them to do, the opcodes whose operands the check
takes as unordered, the opcode table, and scheduled scripts and built leaves, with and without macros, against
a script compiled from the same program without a search. See [tests/consensus.rs](tests/consensus.rs).

`contrib/bip441-vectors/` generates the BIP 441 test vector files for the bips repository and Bitcoin Core, and
`evaluator.py` there checks them independently; see [its README](contrib/bip441-vectors/README.md).

[TODO.md](TODO.md) lists what is open: first what a leaf that holds value has to be able to rely on, then the
language, then smaller scripts.
