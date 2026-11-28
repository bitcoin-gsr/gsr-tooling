//! Scripts run on values by Bitcoin Core's interpreter (`bitcoin-util evalscript` of the gsr branch).
//!
//! The check of `gsr schedule` and `gsr build` compares terms: it does not know what an opcode does. Here the
//! scripts run. A script that the tools made is compared with a script that [`plain`] writes for the same
//! program without them, on the same items: both pass or both fail, and where they pass they leave the same.
//!
//!     GSR_BITCOIN_UTIL=path/to/bitcoin-util cargo test --release --lib --test consensus -- --ignored
//!
//! `--lib` adds the tests of the opcodes themselves, which are with what they test (`src/sizes.rs`,
//! `src/symbolic.rs`).

mod evalscript;
mod generated;

use std::collections::HashMap;

use evalscript::{each, Core, Random};
use gsr::opcodes::Opcode;
use gsr::{
    assemble, build, compress_for, info, schedule, schedule_for, schedule_greedy, Cost, Options, Program, Spend,
};

const OP_IF: u8 = 0x63;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_TOALTSTACK: u8 = 0x6b;
const OP_FROMALTSTACK: u8 = 0x6c;

/// A program compiled without a search and without a check, as plainly as it can be: every value stays where
/// it was made, and whatever reads one copies it to the top with `OP_PICK`. The outputs are copied to the top
/// at the end, so the script leaves them above everything else.
struct Plain {
    code: Vec<u8>,
    /// How many items there are.
    height: usize,
    /// Where each value lies, from the bottom.
    place: HashMap<String, usize>,
}

/// A name without the size declared for it.
fn bare(name: &str) -> &str {
    name.split(':').next().unwrap()
}

/// The stacks that the `in` or `out` line of `program` names, sizes included.
fn stacks<'a>(program: &'a str, word: &str) -> (Vec<&'a str>, Vec<&'a str>) {
    let lines = program.lines().map(|l| l.split('#').next().unwrap().trim());
    let line = lines.filter(|l| !l.contains('=')).find(|l| l.split_whitespace().next() == Some(word));
    let line = line.map_or("", |l| &l[word.len()..]);
    let side = |s: &'a str| s.split_whitespace().collect::<Vec<_>>();
    let (stack, alt) = line.split_once('|').unwrap_or((line, ""));
    (side(stack), side(alt))
}

/// The items the interpreter starts with for the stacks `(stack, altstack)`: those of the altstack come on top,
/// its top first, so that as many `OP_TOALTSTACK` put them there.
fn started<'a>((stack, alt): (Vec<&'a str>, Vec<&'a str>)) -> Vec<&'a str> {
    stack.into_iter().chain(alt.into_iter().rev()).collect()
}

impl Plain {
    /// The script, the inputs in the order the interpreter starts with, and how many items it leaves on top.
    fn of(program: &str) -> (Vec<u8>, Vec<String>, usize) {
        let lines: Vec<&str> = program.lines().map(|l| l.split('#').next().unwrap().trim()).collect();
        let lines: Vec<&str> = lines.into_iter().filter(|l| !l.is_empty()).collect();
        let layout = |word: &str| started(stacks(program, word)).into_iter().map(bare).collect::<Vec<_>>();
        let (input, output) = (layout("in"), layout("out"));
        let place = input.iter().enumerate().map(|(i, n)| (n.to_string(), i)).collect();
        let mut plain = Plain { code: Vec::new(), height: input.len(), place };
        let operations: Vec<&str> = lines
            .into_iter()
            .filter(|l| l.contains('=') || matches!(*l, "else" | "end") || l.starts_with("if "))
            .collect();
        plain.block(&operations);
        for name in &output {
            plain.copy(name);
        }
        (plain.code, input.iter().map(|n| n.to_string()).collect(), output.len())
    }

    /// Copies a value to the top, or pushes a number or data written in its place.
    fn copy(&mut self, value: &str) {
        let push = match self.place.get(value) {
            Some(at) => format!("{} PICK", self.height - 1 - at),
            None => value.to_string(),
        };
        self.code.extend(assemble(&push).unwrap_or_else(|e| panic!("{value}: {e}")));
        self.height += 1;
    }

    fn name(&mut self, name: &str) {
        self.place.insert(bare(name).to_string(), self.height);
        self.height += 1;
    }

    fn block(&mut self, lines: &[&str]) {
        let mut at = 0;
        while at < lines.len() {
            let line = lines[at];
            at += 1;
            if let Some(condition) = line.strip_prefix("if ") {
                // the sides, and the lines after `end` that say which values of them live on
                let mut depth = 0;
                let (mut middle, mut end) = (None, at);
                loop {
                    match lines[end] {
                        "end" if depth == 0 => break,
                        "end" => depth -= 1,
                        "else" if depth == 0 => middle = Some(end),
                        l if l.starts_with("if ") => depth += 1,
                        _ => {}
                    }
                    end += 1;
                }
                let merged = |l: &&&str| l.contains(" else ") && !l.contains(':');
                let merges: Vec<(&str, &str, &str)> = lines[end + 1..]
                    .iter()
                    .take_while(merged)
                    .map(|l| {
                        let (name, sides) = l.split_once('=').unwrap();
                        let (first, second) = sides.split_once(" else ").unwrap();
                        (name.trim(), first.trim(), second.trim())
                    })
                    .collect();
                let sides = [&lines[at..middle.unwrap_or(end)], &lines[middle.map_or(end, |m| m + 1)..end]];
                self.copy(condition.trim());
                self.code.push(OP_IF);
                self.height -= 1;
                let (height, place) = (self.height, self.place.clone());
                for (second, side) in sides.into_iter().enumerate() {
                    self.block(side);
                    // what lives on goes to the top, and what the side made besides is dropped below it
                    for (_, a, b) in &merges {
                        self.copy(if second == 1 { b } else { a });
                    }
                    for _ in 0..self.height - height - merges.len() {
                        self.code.extend(assemble(&format!("{} ROLL DROP", merges.len())).unwrap());
                    }
                    (self.height, self.place) = (height, place.clone());
                    self.code.push(if second == 1 { OP_ENDIF } else { OP_ELSE });
                }
                for (name, ..) in &merges {
                    self.name(name);
                }
                at = end + 1 + merges.len();
                continue;
            }
            let (results, rest) = line.strip_prefix("raw ").unwrap_or(line).split_once('=').unwrap();
            let results: Vec<&str> = results.split_whitespace().collect();
            let Some((operands, instructions)) = rest.split_once(':') else {
                // other names for values
                for (name, value) in results.iter().zip(rest.split_whitespace()) {
                    let at = self.place[value];
                    self.place.insert(bare(name).to_string(), at);
                }
                continue;
            };
            let operands: Vec<&str> = operands.split_whitespace().collect();
            for operand in &operands {
                self.copy(operand);
            }
            self.code.extend(assemble(instructions).unwrap_or_else(|e| panic!("{line}: {e}")));
            self.height -= operands.len();
            for name in results {
                self.name(name);
            }
        }
    }
}

/// What `script` leaves for the stacks of `program`, with the items of the altstack on the stack as
/// [`started`] has them, before and after.
fn piece(core: &Core, program: &str, script: &[u8], items: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String> {
    let alt = |word: &str| stacks(program, word).1.len();
    let around = [vec![OP_TOALTSTACK; alt("in")], script.to_vec(), vec![OP_FROMALTSTACK; alt("out")]].concat();
    core.run(&around, items)
}

/// What the plain script of `program` leaves on top.
fn expected(core: &Core, program: &str, items: &[Vec<u8>]) -> Result<Vec<Vec<u8>>, String> {
    let (code, _, outputs) = Plain::of(program);
    core.run(&code, items).map(|mut left| left.split_off(left.len() - outputs))
}

/// An item for each input of `program`, the same for a name that comes twice, and of the size declared for it.
fn inputs(program: &str, random: &mut Random) -> Vec<Vec<u8>> {
    let mut made: HashMap<String, Vec<u8>> = HashMap::new();
    let mut item = |word: &&str| {
        let (name, size) = word.split_once(':').unwrap_or((word, ""));
        let value = match (size.parse::<usize>(), size.strip_prefix('<').map(|n| n.parse::<usize>().unwrap())) {
            (Ok(bytes), _) => (0..bytes).map(|_| random.below(256) as u8).collect(),
            (_, Some(bound)) => {
                let number = random.below(bound).to_le_bytes();
                number[..number.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1)].to_vec()
            }
            _ => random.item(),
        };
        made.entry(name.to_string()).or_insert(value).clone()
    };
    started(stacks(program, "in")).iter().map(&mut item).collect()
}

/// A program for values: operations whose operands may come in either order and ones that tell them apart,
/// with few rules, so that most runs pass.
fn random_program(seed: u64) -> String {
    let mut random = Random::new(seed);
    let name = |i: usize| format!("v{i}");
    let (on_stack, on_alt) = (1 + random.below(4), random.below(3));
    let given: Vec<String> =
        (0..on_stack + on_alt).map(|i| name(if random.below(8) == 0 { random.below(i + 1) } else { i })).collect();
    let mut text = format!("in {} | {}\n", given[..on_stack].join(" "), given[on_stack..].join(" "));
    let mut values: Vec<String> = (0..on_stack + on_alt).map(name).filter(|n| given.contains(n)).collect();
    let (mut lines, mut unused) = (String::new(), Vec::new());
    for _ in 0..2 + random.below(7) {
        let templates: [(usize, usize, &str); 30] = [
            (0, 1, "7"),
            (0, 1, "0x00112233"),
            (1, 1, "SHA256"),
            (1, 1, "HASH160 3 LEFT"),
            (1, 1, "1ADD"),
            (1, 1, "0NOTEQUAL"),
            (1, 1, "2 RSHIFT"),
            (1, 1, "9 LSHIFT"),
            (1, 2, "SIZE"),
            (2, 1, "CAT"),
            (2, 1, "ADD"),
            (2, 1, "MUL"),
            (2, 1, "AND"),
            (2, 1, "OR"),
            (2, 1, "XOR"),
            (2, 1, "MIN"),
            (2, 1, "MAX"),
            (2, 1, "EQUAL"),
            (2, 1, "NUMEQUAL"),
            (2, 1, "NUMNOTEQUAL"),
            (2, 1, "BOOLAND"),
            (2, 1, "BOOLOR"),
            (2, 1, "LESSTHAN"),
            (2, 1, "GREATERTHANOREQUAL"),
            (2, 1, "1ADD DIV"),
            (2, 1, "MAX 2 RIGHT"),
            (3, 1, "WITHIN"),
            (3, 1, "CAT ADD"),
            (2, 1, "SUB"),
            (2, 0, "NUMEQUALVERIFY"),
        ];
        let (takes, gives, code) = templates[random.below(templates.len())];
        let operands: Vec<String> = (0..takes).map(|_| values[random.below(values.len())].clone()).collect();
        let results: Vec<String> = (0..gives).map(|k| name(100 + values.len() + k)).collect();
        lines += &format!("{} = {} : {code}\n", results.join(" "), operands.join(" "));
        unused.retain(|v| !operands.contains(v));
        unused.extend(results.iter().cloned());
        values.extend(results);
    }
    let mut side = |most: usize| {
        let names: Vec<String> = (0..random.below(most)).map(|_| values[random.below(values.len())].clone()).collect();
        unused.retain(|v| !names.contains(v));
        names.join(" ")
    };
    text += &format!("out {} | {}\n{lines}", side(4), side(3));
    text + &format!("drop {}\n", unused.join(" "))
}

/// The script `gsr schedule` finds computes the program: on every stack it leaves what the plain script leaves,
/// and fails where that fails.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn scheduled_scripts_compute_their_programs() {
    let core = Core::new();
    let seeds: Vec<u64> = (0..600).collect();
    let counts = each(&seeds, |&seed| {
        let text = random_program(seed);
        // a program that the sizes refuse, or that only names values, is not one to run
        let Ok(program) = Program::parse(&text) else { return (0, 0, 0) };
        let Ok(found) = schedule(&program, &[60]) else { return (0, 0, 0) };
        let mut random = Random::new(seed + 1_000_000);
        let (mut passed, mut failed) = (0, 0);
        for _ in 0..6 {
            let items = inputs(&text, &mut random);
            let (wanted, left) = (expected(&core, &text, &items), piece(&core, &text, &found.script, &items));
            match (&wanted, &left) {
                (Ok(wanted), Ok(left)) if wanted == left => passed += 1,
                (Err(_), Err(_)) => failed += 1,
                _ => panic!("{text}on {items:x?}\n{} leaves {left:x?}, not {wanted:x?}", found.text()),
            }
        }
        (1, passed, failed)
    });
    let (programs, passed, failed) = counts.iter().fold((0, 0, 0), |a, c| (a.0 + c.0, a.1 + c.1, a.2 + c.2));
    eprintln!("{programs} programs: {passed} runs passed and {failed} failed, alike in both scripts");
    assert!(programs > 400 && passed > 1500 && failed > 100, "{programs} {passed} {failed}");
}

/// A source for values: operations, swaps, loops with and without a round number, and branches on comparisons,
/// which are 1 or empty.
fn random_source(seed: u64) -> String {
    fn block(random: &mut Random, names: &[&str], depth: usize, left: &mut usize) -> String {
        let (pad, mut text) = (" ".repeat(4 * depth), String::new());
        for _ in 0..1 + random.below(3) {
            let (x, y) = (names[random.below(names.len())], names[random.below(names.len())]);
            let nested = depth < 3 && *left > 0;
            let line = match random.below(15) {
                0 => format!("{x} = {x} {y} : CAT"),
                1 => format!("{x} = {y} {x} : ADD"),
                2 => format!("{x} = {x} : 1 RSHIFT"),
                3 => format!("{x} = {x} {y} : XOR"),
                4 if x != y => format!("{x}, {y} = {y}, {x}"),
                5 => format!("t = {x} {y} : LESSTHAN\n{pad}raw {x} = {x} t : IF SHA256 ELSE HASH160 ENDIF"),
                6..=8 if nested => {
                    *left -= 1;
                    let test = ["LESSTHAN", "NUMEQUAL", "2 MOD SWAP 2 MOD EQUAL"][random.below(3)];
                    let mut branch =
                        format!("t = {x} {y} : {test}\n{pad}if t:\n{}", block(random, names, depth + 1, left));
                    if random.below(2) == 0 {
                        branch += &format!("{pad}else:\n{}", block(random, names, depth + 1, left));
                    }
                    branch.trim_end().to_string()
                }
                9..=10 if nested => {
                    *left -= 1;
                    // a loop, one that reads its round number, an expression of it, or a list by it
                    let (rounds, j) = (2 + random.below(2), format!("j{depth}"));
                    let head = match random.below(4) {
                        0 => format!("repeat {rounds}:\n"),
                        3 => format!("for {j} in 1..{rounds} + 1:\n{pad}    {x} = {x} (3 * {j} + LIST[0]) : ADD\n"),
                        1 => {
                            let from = random.below(3);
                            format!("for {j} in {from}..{}:\n{pad}    {x} = {x} {j} : ADD\n", from + rounds)
                        }
                        _ => format!("for {j} in 0..{rounds}:\n{pad}    {x} = {x} LIST[{j}] : CAT\n"),
                    };
                    format!("{head}{}", block(random, names, depth + 1, left)).trim_end().to_string()
                }
                11 => format!("{x} = {x} : SHA256 5 LEFT"),
                12 => format!("{x} = {x} 3 : MUL"),
                13 => format!("{x} = {x} {y} : SUB"),
                _ => format!("{x} = {x} : 2DIV"),
            };
            text += &format!("{pad}{line}\n");
        }
        text
    }
    let mut random = Random::new(seed);
    let names = &["a", "b", "c", "d", "e"][..1 + random.below(5)];
    let turned = random.below(names.len());
    let out: Vec<&str> = (0..names.len()).map(|i| names[(i + turned) % names.len()]).collect();
    let array = random.below(3) == 0;
    let (given, taken) = match array {
        true => ("xs[3] ", format!("for x in xs:\n    {0} = {0} x : CAT SHA256 6 LEFT\n", names[0])),
        false => ("", String::new()),
    };
    let list = "const LIST = [7, 0x0203, 70000]\n";
    format!(
        "{list}in {given}{}\nout {}\n{taken}{}",
        names.join(" "),
        out.join(" "),
        block(&mut random, names, 0, &mut 4)
    )
}

/// What `gsr build` makes of a source computes the expanded program, before and after compression: the script
/// with its macros leaves what the script without them leaves, and both what the plain script leaves.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn built_scripts_compute_their_programs() {
    let core = Core::new();
    let seeds: Vec<u64> = (0..400).collect();
    let options = Options { beams: vec![40], piece: true, ..Options::default() };
    let counts = each(&seeds, |&seed| {
        let source = random_source(seed);
        // a source that the build refuses: a loop without code, or a branch that the sizes decide
        let Ok(built) = build(&source, &options) else { return (0, 0, 0, 0, 0) };
        let mut random = Random::new(seed + 2_000_000);
        let (mut passed, mut failed, mut lighter) = (0, 0, 0);
        for _ in 0..5 {
            let items = inputs(&built.program, &mut random);
            let wanted = expected(&core, &built.program, &items);
            // the macros cost the varops that `info` says, and a script made for the weight of this spend
            // computes the same and is no heavier than the smallest script and the one without macros
            if let (Some(varops), Some(with)) = (core.varops(&built.plain, &items), core.varops(&built.script, &items))
            {
                // (the script is run with two more bytes at its end, which the charge for writing it counts)
                let charged = |script: &[u8]| info(&[script, &[0x51, 0x51]].concat()).unwrap().unrolling_charge;
                let charge = info(&built.script).unwrap().unrolling_charge;
                assert_eq!(with - varops, charged(&built.script), "{source}");
                let spend = Spend { varops, weight: 0 };
                let (light, _) = compress_for(&built.plain, 0, Some(&spend)).unwrap();
                assert_eq!(core.run(&light, &items).ok(), wanted.clone().ok(), "{source}");
                let light_charge = info(&light).unwrap().unrolling_charge;
                assert_eq!(core.varops(&light, &items), Some(varops + charged(&light)), "{source}");
                let weight = spend.weight_of(light.len(), light_charge);
                let others = [spend.weight_of(built.script.len(), charge), spend.weight_of(built.plain.len(), 0)];
                assert!(weight <= others[0] && weight <= others[1], "{weight} {others:?}\n{source}");
                lighter += (weight < others[0] && weight < others[1]) as usize;
            }
            for script in [&built.plain, &built.script] {
                let left = core.run(script, &items);
                match (&wanted, &left) {
                    (Ok(wanted), Ok(left)) if wanted == left => passed += 1,
                    (Err(_), Err(_)) => failed += 1,
                    _ => panic!("{source}{}on {items:x?}\nleaves {left:x?}, not {wanted:x?}", built.program),
                }
            }
        }
        (1, passed, failed, (built.script != built.plain) as usize, lighter)
    });
    let sum = |f: fn(&(usize, usize, usize, usize, usize)) -> usize| counts.iter().map(f).sum::<usize>();
    let (sources, passed, failed, compressed) = (sum(|c| c.0), sum(|c| c.1), sum(|c| c.2), sum(|c| c.3));
    eprintln!("{sources} sources, {compressed} with macros: {passed} runs passed and {failed} failed, alike");
    eprintln!("{} spends lighter with macros chosen for their weight", sum(|c| c.4));
    assert!(
        sources > 250 && compressed > 30 && passed > 1500 && failed > 20,
        "{sources} {compressed} {passed} {failed}"
    );
}

/// A Merkle path of eight levels, with the node on the right where the position is odd.
const MERKLE: &str = "
param ROOT
const LEVELS = 8

fn parent(node:32, sibling:32, pos) -> node:32, pos:
    bit  = pos : 2 MOD
    l, r = node, sibling
    if bit:
        l, r = r, l
    node = l r : CAT SHA256
    pos  = pos : 1 RSHIFT

in  path[LEVELS]:32 leaf:116 pos:<256
out ok
node = leaf : SHA256
for sibling in path:
    node, pos = parent(node, sibling, pos)
drop pos
ok = node ROOT : EQUAL
";

/// A leaf does what its source says: the root is computed here, by the rule of the tree and with the interpreter
/// only as the hash, and the leaf passes for the path of that root and for nothing else.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn a_built_leaf_passes_where_its_source_says() {
    let core = Core::new();
    let sha256 = |data: &[u8]| core.run(&[0xa8], &[data.to_vec()]).unwrap().pop().unwrap();
    let positions: Vec<usize> = (0..256).step_by(5).collect();
    let passed = each(&positions, |&pos| {
        let mut random = Random::new(pos as u64);
        let leaf: Vec<u8> = (0..116).map(|_| random.below(256) as u8).collect();
        let path: Vec<Vec<u8>> = (0..8).map(|_| (0..32).map(|_| random.below(256) as u8).collect()).collect();
        let mut node = sha256(&leaf);
        for (level, sibling) in path.iter().enumerate() {
            let pair =
                if pos >> level & 1 == 1 { [&sibling[..], &node].concat() } else { [&node[..], sibling].concat() };
            node = sha256(&pair);
        }
        let root = format!("0x{}", node.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let options = Options { params: vec![("ROOT".into(), root)], ..Options::default() };
        let built = build(MERKLE, &options).unwrap();
        // the witness as the build orders it: the last sibling first, the position on top
        let number = |n: usize| if n == 0 { vec![] } else { vec![n as u8] };
        let witness = |path: &[Vec<u8>], leaf: &[u8], pos: usize| {
            path.iter().rev().cloned().chain([leaf.to_vec(), number(pos)]).collect::<Vec<_>>()
        };
        assert_eq!(built.witness[7..], ["path[0]", "leaf", "pos"]);
        for script in [&built.script, &built.plain] {
            let verdict = core.eval(script, &witness(&path, &leaf, pos));
            assert!(verdict.success, "position {pos}: {verdict:?}");
            // another position, leaf or sibling does not pass
            let mut other_leaf = leaf.clone();
            other_leaf[40] ^= 1;
            let mut other_path = path.clone();
            other_path[pos % 8][pos % 32] ^= 0x80;
            let others = [
                witness(&path, &leaf, pos ^ (1 << (pos % 8))),
                witness(&path, &other_leaf, pos),
                witness(&other_path, &leaf, pos),
            ];
            for other in others {
                assert!(!core.eval(script, &other).success, "position {pos}");
            }
        }
        1
    });
    assert_eq!(passed.len(), 52);
}

/// The same path with the siblings as one item: the loop keeps the position on the altstack.
const PACKED: &str = "
param ROOT
fn level(node, path, pos) -> node, path, pos:
    sib  = path : 32 LEFT
    path = path : 256 RSHIFT
    bit  = pos : 1 AND
    node = node sib bit : ROLL CAT SHA256
    pos  = pos : 1 RSHIFT

in  path:256 leaf:116 pos:<256
out ok
node = leaf : SHA256
repeat 8:
    node, path, pos = level(node, path, pos)
drop path
drop pos
ok = node ROOT : EQUAL
";

/// A leaf whose loop keeps a value on the altstack passes with the witness its source describes, and with no
/// other.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn a_leaf_with_a_value_on_the_altstack_passes_where_its_source_says() {
    let core = Core::new();
    let sha256 = |data: &[u8]| core.run(&[0xa8], &[data.to_vec()]).unwrap().pop().unwrap();
    let positions: Vec<usize> = (0..256).step_by(5).collect();
    let passed = each(&positions, |&pos| {
        let mut random = Random::new(pos as u64);
        let leaf: Vec<u8> = (0..116).map(|_| random.below(256) as u8).collect();
        let path: Vec<u8> = (0..256).map(|_| random.below(256) as u8).collect();
        let mut node = sha256(&leaf);
        for (level, sibling) in path.chunks(32).enumerate() {
            let pair = if pos >> level & 1 == 1 { [sibling, &node].concat() } else { [&node[..], sibling].concat() };
            node = sha256(&pair);
        }
        let root = format!("0x{}", node.iter().map(|b| format!("{b:02x}")).collect::<String>());
        let options = Options { params: vec![("ROOT".into(), root)], ..Options::default() };
        let built = build(PACKED, &options).unwrap();
        assert!(built.plain.contains(&0x6b) && built.plain.contains(&0x6c), "nothing on the altstack");
        let number = |n: usize| if n == 0 { vec![] } else { vec![n as u8] };
        let witness = |path: &[u8], leaf: &[u8], pos: usize| vec![path.to_vec(), leaf.to_vec(), number(pos)];
        assert_eq!(built.witness, ["path", "leaf", "pos"]);
        for script in [&built.script, &built.plain] {
            let verdict = core.eval(script, &witness(&path, &leaf, pos));
            assert!(verdict.success, "position {pos}: {verdict:?}");
            let mut other_leaf = leaf.clone();
            other_leaf[40] ^= 1;
            let mut other_path = path.clone();
            other_path[32 * (pos % 8) + pos % 32] ^= 0x80;
            let others = [
                witness(&path, &leaf, pos ^ (1 << (pos % 8))),
                witness(&path, &other_leaf, pos),
                witness(&other_path, &leaf, pos),
            ];
            for other in others {
                assert!(!core.eval(script, &other).success, "position {pos}");
            }
        }
        1
    });
    assert_eq!(passed.len(), 52);
}

/// Built for the fewest varops, a leaf passes as the one built for the fewest bytes does, and runs with no more
/// varops.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn a_leaf_built_for_varops_passes_and_runs_with_fewer() {
    let core = Core::new();
    let sha256 = |data: &[u8]| core.run(&[0xa8], &[data.to_vec()]).unwrap().pop().unwrap();
    let pos = 0b1011_0110;
    let mut random = Random::new(7);
    let leaf: Vec<u8> = (0..116).map(|_| random.below(256) as u8).collect();
    let path: Vec<u8> = (0..256).map(|_| random.below(256) as u8).collect();
    let mut node = sha256(&leaf);
    for (level, sibling) in path.chunks(32).enumerate() {
        let pair = if pos >> level & 1 == 1 { [sibling, &node].concat() } else { [&node[..], sibling].concat() };
        node = sha256(&pair);
    }
    let root = format!("0x{}", node.iter().map(|b| format!("{b:02x}")).collect::<String>());
    let packed = vec![path.clone(), leaf.clone(), vec![pos as u8]];
    let siblings = path.chunks(32).rev().map(<[u8]>::to_vec).chain([leaf.clone(), vec![pos as u8]]).collect();
    for (source, witness) in [(PACKED, packed), (MERKLE, siblings)] {
        let varops = [gsr::Cost::Bytes, gsr::Cost::Varops].map(|cost| {
            let options = Options { params: vec![("ROOT".into(), root.clone())], cost, ..Options::default() };
            let built = build(source, &options).unwrap();
            let verdict = core.eval(&built.script, &witness);
            assert!(verdict.success, "{cost:?}: {verdict:?}");
            verdict.varops
        });
        assert!(varops[1] <= varops[0], "{varops:?}");
    }
}

/// A program compiled as a library without a scheduler does: the operations as written, each operand copied with
/// `OP_PICK` while it is read again and moved with `OP_ROLL` at its last read, then the outputs moved to the top and
/// everything below them dropped. For programs without the altstack, branches or `raw` lines.
fn last_use(program: &str) -> Vec<u8> {
    let lines: Vec<&str> = program.lines().map(|l| l.split('#').next().unwrap().trim()).collect();
    let operations: Vec<(Vec<&str>, Vec<&str>, &str)> = lines
        .iter()
        .filter_map(|l| l.split_once('='))
        .map(|(results, rest)| {
            let (operands, code) = rest.split_once(':').expect("an operation");
            (results.split_whitespace().map(bare).collect(), operands.split_whitespace().collect(), code)
        })
        .collect();
    let (input, output) = (stacks(program, "in").0, stacks(program, "out").0);
    let mut reads: HashMap<&str, usize> = HashMap::new();
    for name in operations.iter().flat_map(|o| &o.1).chain(&output) {
        *reads.entry(bare(name)).or_default() += 1;
    }
    let (mut stack, mut code): (Vec<&str>, Vec<u8>) = (input.into_iter().map(bare).collect(), Vec::new());
    let mut fetch = |stack: &mut Vec<&'_ str>, name: &str, code: &mut Vec<u8>| {
        let Some(at) = stack.iter().rposition(|n| *n == name) else {
            // a number or data written in its place
            code.extend(assemble(name).unwrap());
            return;
        };
        let left = reads.get_mut(name).unwrap();
        *left -= 1;
        let depth = stack.len() - 1 - at;
        code.extend(assemble(&format!("{depth} {}", if *left > 0 { "PICK" } else { "ROLL" })).unwrap());
        if *left == 0 {
            stack.remove(at);
        }
    };
    for (results, operands, instructions) in &operations {
        for name in operands {
            fetch(&mut stack, name, &mut code);
            stack.push(name);
        }
        code.extend(assemble(instructions).unwrap());
        stack.truncate(stack.len() - operands.len());
        stack.extend(results);
    }
    for name in &output {
        fetch(&mut stack, bare(name), &mut code);
        stack.push(bare(name));
    }
    for _ in output.len()..stack.len() {
        code.extend(assemble(&format!("{} ROLL DROP", output.len())).unwrap());
    }
    code
}

/// The greedy scheduler's scripts for generated programs of about 1,000 operations compute them: on values they
/// leave what the operations run as written leave, and built for varops they run with no more varops.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn greedy_scripts_compute_long_programs() {
    let core = Core::new();
    for text in [generated::verifier(1000), generated::merkle(250), generated::mix(333)] {
        let program = Program::parse(&text).unwrap();
        assert!(program.operations() > 900 && !program.searchable());
        let plain = last_use(&text);
        let found = [Cost::Bytes, Cost::Varops].map(|cost| schedule_greedy(&program, cost).unwrap().script);
        let mut random = Random::new(text.len() as u64);
        for _ in 0..3 {
            let items = inputs(&text, &mut random);
            let wanted = core.run(&plain, &items).expect("the plain script runs");
            for script in &found {
                assert_eq!(core.run(script, &items).as_ref(), Ok(&wanted));
            }
            let varops = [&plain, &found[1]].map(|script| core.varops(script, &items).expect("it runs"));
            assert!(varops[1] <= varops[0], "{varops:?}");
        }
    }
}

/// Searched window by window, the scripts for a generated program of about 1,000 operations compute it on Bitcoin
/// Core: they leave what the operations run as written leave, and they and the greedy scripts are charged varops
/// that differ by as many as are priced.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn windowed_scripts_compute_long_programs() {
    let core = Core::new();
    let text = generated::verifier(1000);
    let program = Program::parse(&text).unwrap();
    let plain = last_use(&text);
    let mut random = Random::new(7);
    let items = inputs(&text, &mut random);
    let wanted = core.run(&plain, &items).expect("the plain script runs");
    for cost in [Cost::Bytes, Cost::Varops] {
        let (greedy, windows) = (schedule_greedy(&program, cost).unwrap(), schedule_for(&program, &[], cost).unwrap());
        assert_ne!(greedy.script, windows.script, "{cost:?}");
        assert_eq!(core.run(&windows.script, &items).as_ref(), Ok(&wanted), "{cost:?}");
        let charged = |script: &[u8]| core.varops(script, &items).expect("it runs") as i64;
        let priced = windows.varops as i64 - greedy.varops as i64;
        assert_eq!(charged(&windows.script) - charged(&greedy.script), priced, "{cost:?}");
    }
}

/// The shortest encoding of a non-negative number on the stack.
fn number(n: u64) -> Vec<u8> {
    let mut bytes: Vec<u8> = n.to_le_bytes().into_iter().rev().skip_while(|&b| b == 0).collect();
    bytes.reverse();
    if bytes.last().is_some_and(|&b| b & 0x80 != 0) {
        bytes.push(0);
    }
    bytes
}

/// With the hints put on the altstack by the prologue, from the end of the witness in the order the summary
/// gives, the scripts of a program with hints leave what the script of the same program leaves with the hints as
/// inputs at the bottom of the stack, on concrete quotients and remainders; for a program the search takes and
/// one above its limits.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn hinted_scripts_compute_with_the_prologue() {
    let core = Core::new();
    for rounds in [5, 200] {
        let (p, y, x0) = (251u64, 233u64, 7u64);
        let (mut x, mut values) = (x0, HashMap::new());
        for i in 0..rounds {
            let r = x * y;
            values.insert(format!("q{i}"), number(r / p));
            values.insert(format!("m{i}"), number(r % p));
            x = r % p;
        }
        let given = [number(p), number(x0), number(y)];
        let as_inputs = Program::parse(&generated::remainders(rounds, true)).unwrap();
        let plain = schedule(&as_inputs, &[50]).unwrap();
        let order = (0..rounds).flat_map(|i| [format!("q{i}"), format!("m{i}")]);
        let witness: Vec<Vec<u8>> = order.map(|n| values[&n].clone()).chain(given.clone()).collect();
        let wanted = core.run(&plain.script, &witness).expect("the script with the hints as inputs runs");
        assert_eq!(wanted, [number(x)]);
        let hinted = Program::parse(&generated::remainders(rounds, false)).unwrap();
        for cost in [Cost::Bytes, Cost::Varops] {
            let found = schedule_for(&hinted, &[50], cost).unwrap();
            let witness: Vec<Vec<u8>> =
                given.iter().cloned().chain(found.hints.iter().map(|h| values[h].clone())).collect();
            let script = [found.hint_prologue(), found.script.clone()].concat();
            assert_eq!(core.run(&script, &witness).as_ref(), Ok(&wanted), "{rounds} {cost:?}");
        }
    }
}

/// Raw code that takes its hints off the altstack with `OP_FROMALTSTACK` runs on Bitcoin Core with the hints the
/// prologue put there in the order the schedule lists them: a chain of multiplications modulo `p`, each checked
/// against a hinted quotient and remainder inside the raw code; a wrong quotient fails.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn raw_code_takes_its_hints_on_core() {
    let core = Core::new();
    let rounds = 60;
    let (p, y, x0) = (251u64, 233u64, 7u64);
    let mut text = format!("in p y x0\nout x{rounds}\n");
    let (mut x, mut values, mut quotients) = (x0, HashMap::new(), Vec::new());
    for i in 0..rounds {
        let r = x * y;
        values.insert(format!("q{i}"), number(r / p));
        values.insert(format!("m{i}"), number(r % p));
        quotients.push(r / p);
        x = r % p;
        text += &format!("hint q{i} m{i}\n");
        // a b p | q m: a b = p q + m, leaving m
        let body = "ROT ROT MUL SWAP FROMALTSTACK MUL FROMALTSTACK TUCK ADD ROT EQUALVERIFY";
        text += &format!("raw x{} = x{i} y p | q{i} m{i} : {body}\n", i + 1);
    }
    let program = Program::parse(&text).unwrap();
    let given = [number(p), number(y), number(x0)];
    for found in [schedule(&program, &[50]).unwrap(), schedule_greedy(&program, Cost::Varops).unwrap()] {
        program
            .with_hints(&found.hints.iter().map(String::as_str).collect::<Vec<_>>())
            .unwrap()
            .verify(&found.script)
            .unwrap();
        let script = [found.hint_prologue(), found.script.clone()].concat();
        let witness: Vec<Vec<u8>> =
            given.iter().cloned().chain(found.hints.iter().map(|h| values[h].clone())).collect();
        assert_eq!(core.run(&script, &witness), Ok(vec![number(x)]), "{}", found.text());
        let mut wrong = witness.clone();
        let q = 3 + found.hints.iter().position(|h| h == "q7").unwrap();
        wrong[q] = number(quotients[7] + 1);
        assert!(core.run(&script, &wrong).is_err());
    }
}

/// A leaf with a `sub` that reads its quotient and remainder from the witness, called in straight-line code,
/// from another sub and in a loop, passes on Bitcoin Core with the witness computed here in the order the build
/// lists it, plain and compressed; with one remainder wrong it fails.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn a_leaf_with_subs_and_hints_passes() {
    let source = "
const P = 251
sub mulmod(a, b, p) -> r:
    hint q:<65536 m:<256
    x = a b : MUL
    y = q p : MUL
    z = y m : ADD
    = z x : NUMEQUALVERIFY
    r = m p : OVER GREATERTHAN VERIFY

sub cube(a) -> r:
    s = mulmod(a, a, P)
    r = mulmod(s, a, P)

in x:<256 y:<256
out ok
hint h:<256
x = x h : ADD 251 MOD
x = mulmod(x, y, P)
x = cube(x)
for j in 0..4:
    x = mulmod(x, y, P)
    x = x j : ADD
ok = x : 0NOTEQUAL
";
    let core = Core::new();
    // the sub compiled once, each call compiled where it runs, and each sub the way with fewer varops
    let placed = Options { subs: gsr::Subs::Placed, ..Options::default() };
    let auto = Options { cost: gsr::Cost::Varops, ..Options::default() };
    for options in [Options::default(), placed, auto] {
        let built = build(source, &options).unwrap();
        for (x, y, h) in [(200u64, 233u64, 100u64), (7, 9, 250), (0, 255, 3)] {
            // the values, by the names the expanded program gives them: the calls name their hints q, q'2, …
            let mut values: HashMap<String, Vec<u8>> = HashMap::new();
            values.insert("x".into(), number(x));
            values.insert("y".into(), number(y));
            values.insert("h".into(), number(h));
            let mut call = 0;
            let mut mulmod = |a: u64, b: u64, values: &mut HashMap<String, Vec<u8>>| {
                call += 1;
                let suffix = if call == 1 { String::new() } else { format!("'{call}") };
                values.insert(format!("q{suffix}"), number(a * b / 251));
                values.insert(format!("m{suffix}"), number(a * b % 251));
                a * b % 251
            };
            let mut v = (x + h) % 251;
            v = mulmod(v, y, &mut values);
            let s = mulmod(v, v, &mut values);
            v = mulmod(s, v, &mut values);
            for j in 0..4 {
                v = mulmod(v, y, &mut values) + j;
            }
            let witness: Vec<Vec<u8>> = built.witness.iter().map(|n| values[n].clone()).collect();
            let wanted = Ok(vec![number(u64::from(v != 0))]);
            for script in [&built.plain, &built.script] {
                assert_eq!(core.run(script, &witness), wanted, "{x} {y} {h}");
                let mut wrong = witness.clone();
                let at = built.witness.iter().position(|n| n == "m'3").unwrap();
                wrong[at] = number((built_value(&values["m'3"]) + 1) % 251);
                assert!(core.run(script, &wrong).is_err());
            }
        }
    }
}

/// A number as the witness holds it.
fn built_value(item: &[u8]) -> u64 {
    item.iter().rev().fold(0, |n, &b| n << 8 | u64::from(b))
}

/// A read of a table picks the entry its index names, on Bitcoin Core: tables of 16 and 256 entries, read at
/// several indices (each bounded with `AND`, so 300 reads entry 44), with the reads at different distances from
/// the table; and the bits of a number read into a hash chain leave what the same rounds without a table leave.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn table_reads_pick_the_entry_named() {
    let core = Core::new();
    for entries in [16usize, 256] {
        let indices: Vec<u64> = vec![0, 1, 7, entries as u64 - 1, 300, 13, 0];
        let layout: Vec<String> = (0..entries).rev().map(|j| format!("t{j}")).collect();
        let named: Vec<String> = (0..indices.len()).map(|k| format!("i{k}")).collect();
        let reads: Vec<String> = (0..indices.len()).map(|k| format!("e{k}")).collect();
        let mut text = format!("in {} {}\nout {}\n", layout.join(" "), named.join(" "), reads.join(" "));
        text += &format!("table T = {}\n", (0..entries).map(|j| format!("t{j}")).collect::<Vec<_>>().join(" "));
        for k in 0..indices.len() {
            text += &format!("e{k} = T i{k} : {} AND PICK\n", entries - 1);
        }
        let program = Program::parse(&text).unwrap();
        let entry = |j: usize| vec![0xe0, (j >> 8) as u8, j as u8];
        let items: Vec<Vec<u8>> = (0..entries).rev().map(entry).chain(indices.iter().map(|&i| number(i))).collect();
        let wanted: Vec<Vec<u8>> = indices.iter().map(|&i| entry(i as usize & (entries - 1))).collect();
        for cost in [Cost::Bytes, Cost::Varops] {
            for script in [schedule_for(&program, &[50], cost).unwrap(), schedule_greedy(&program, cost).unwrap()] {
                assert_eq!(core.run(&script.script, &items).as_ref(), Ok(&wanted), "{entries} {}", script.text());
            }
        }
    }
    // the bits program, against the rounds that take the 16 entries as operands
    let rounds = 40;
    let layout: Vec<String> = (0..16).rev().map(|j| format!("t{j}")).collect();
    let (mut with, mut without) = (String::new(), String::new());
    for text in [&mut with, &mut without] {
        *text += &format!("in {} s0 acc0:32\nout acc{rounds}\n", layout.join(" "));
    }
    with += &format!("table T = {}\n", (0..16).map(|j| format!("t{j}")).collect::<Vec<_>>().join(" "));
    for r in 0..rounds {
        with += &format!("d{r} = s{r} : 15 AND\ne{r} = T d{r} : PICK\n");
        let all = layout.join(" ");
        without += &format!("{all} e{r} = {all} s{r} : 15 AND PICK\n");
        for text in [&mut with, &mut without] {
            *text += &format!("acc{} = acc{r} e{r} : CAT SHA256\ns{} = s{r} : 4 RSHIFT\n", r + 1, r + 1);
        }
    }
    with += &format!("drop s{rounds}\n");
    without += &format!("drop s{rounds}\n");
    let (with, without) = (Program::parse(&with).unwrap(), Program::parse(&without).unwrap());
    let mut random = Random::new(5);
    let entries: Vec<Vec<u8>> = (0..16).map(|_| random.item()).collect();
    let mut s = vec![0u8; 20];
    s.iter_mut().for_each(|b| *b = random.below(256) as u8);
    s[19] &= 0x7f;
    let items: Vec<Vec<u8>> = entries.into_iter().chain([s, vec![0xac; 32]]).collect();
    let wanted = core.run(&schedule(&without, &[]).unwrap().script, &items).expect("the rounds without a table run");
    for cost in [Cost::Bytes, Cost::Varops] {
        let found = schedule_for(&with, &[], cost).unwrap();
        assert_eq!(core.run(&found.script, &items).as_ref(), Ok(&wanted), "{cost:?}");
    }
}

/// `peak_items` is the most items Bitcoin Core holds while it runs the script: a program that peaks at exactly
/// the interpreter's limit of 32,768 items on both stacks runs, and the same with one input more stops at the limit.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn the_peak_is_what_core_counts() {
    let core = Core::new();
    for inputs in [32_767, 32_768] {
        let names: Vec<String> = (0..inputs).map(|i| format!("a{i}")).collect();
        let last = &names[inputs - 1];
        let text = format!("in {0}\nout {0} b\nb = {last} : SHA256\n", names.join(" "));
        let program = Program::parse(&text).unwrap();
        let found = schedule_greedy(&program, Cost::Bytes).unwrap();
        assert_eq!(found.peak_items, inputs + 1);
        let verdict = core.eval(&found.script, &vec![vec![1]; inputs]);
        let error = verdict.error.unwrap_or_default();
        match found.peak_items {
            32_768 => assert!(error.contains("exactly one"), "{error}"),
            _ => assert_eq!(error, "Stack size limit exceeded"),
        }
    }
}

/// The opcode table has the interpreter's OP_SUCCESSx and stack effects.
#[test]
#[ignore = "needs GSR_BITCOIN_UTIL"]
fn the_opcode_table_is_the_interpreters() {
    let core = Core::new();
    let bytes: Vec<u8> = (0x4f..=0xff).collect();
    let checked = each(&bytes, |&byte| {
        let op = Opcode::from_u8(byte);
        // four empty items: no single opcode leaves exactly one true item of them, unless it is OP_SUCCESSx
        let verdict = core.eval(&[byte], &vec![vec![]; 4]);
        assert_eq!(verdict.success, op.is_op_success(), "{}: {verdict:?}", op.name());
        let Some(effect) = op.stack_effect() else { return 0 };
        // the effect, on items that most opcodes take: ones, or empty items
        for item in [vec![1], vec![]] {
            let before = 6 + effect.alt_pop as usize;
            let script = [
                vec![OP_TOALTSTACK; effect.alt_pop as usize],
                vec![byte],
                vec![OP_FROMALTSTACK; effect.alt_push as usize],
            ];
            if let Ok(left) = core.run(&script.concat(), &vec![item; before]) {
                let after = 6 - effect.pop as usize + effect.push as usize + effect.alt_push as usize;
                assert_eq!(left.len(), after, "{}", op.name());
                return 1;
            }
        }
        0
    });
    let checked: usize = checked.iter().sum();
    eprintln!("the stack effect of {checked} opcodes");
    assert!(checked > 80, "{checked}");
}
