//! `gsr::schedule` and `Program::verify` on small programs.

use gsr::opcodes::Opcode;
use gsr::{schedule, Program};

/// The bytes of opcode names and numbers up to 16.
fn script(text: &str) -> Vec<u8> {
    let byte = |t: &str| match t.parse::<u8>() {
        Ok(0) => 0,
        Ok(n) => 0x50 + n,
        Err(_) => Opcode::from_name(&format!("OP_{t}")).unwrap_or_else(|| panic!("{t}")).to_u8(),
    };
    text.split_whitespace().map(byte).collect()
}

/// One step of a hash chain: the node becomes the hash of a prefix, the step number and the node.
const STEP: &str = "
in  prefix node j
out prefix next j2
a    = prefix j : CAT
b    = a node   : CAT
next = b        : SHA256 16 LEFT
j2   = j        : 1ADD
";

/// One level of a Merkle path: the low bit of the position says which side the sibling is on.
const LEVEL: &str = "
in  node sibling pos | root
out parent pos2 | root
bit    = pos              : 1 AND
pair   = node sibling bit : ROLL CAT    # a computed OP_ROLL, bounded by the OP_AND
parent = pair             : SHA256
pos2   = pos              : 1 RSHIFT
";

#[test]
fn schedules_a_chain_step() {
    let program = Program::parse(STEP).unwrap();
    assert_eq!(program.operations(), 4);
    let found = schedule(&program, &[50]).unwrap();
    assert_eq!(found.text(), "SWAP TOALTSTACK 2DUP CAT FROMALTSTACK CAT SHA256 16 LEFT SWAP 1ADD");
    assert_eq!((found.script.len(), found.plain_bytes, found.tried.clone()), (11, 14, vec![(50, Some(11))]));
    program.verify(&found.script).unwrap();
    // the same with the inputs in another order
    let other = Program::parse(&STEP.replace("in  prefix node j", "in  prefix j node")).unwrap();
    let found = schedule(&other, &[50]).unwrap();
    assert_eq!(found.text(), "TOALTSTACK 2DUP CAT FROMALTSTACK CAT SHA256 16 LEFT SWAP 1ADD");
    other.verify(&found.script).unwrap();
}

#[test]
fn schedules_a_merkle_level() {
    let program = Program::parse(LEVEL).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    assert_eq!(found.text(), "DUP TOALTSTACK 1 AND ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT");
    program.verify(&found.script).unwrap();
}

#[test]
fn verify_compares_what_a_script_computes() {
    let program = Program::parse(STEP).unwrap();
    let ok = "2 PICK OVER CAT ROT CAT SHA256 16 LEFT SWAP 1ADD";
    program.verify(&script(ok)).unwrap();
    let err = |text: &str| program.verify(&script(text)).unwrap_err();
    // the node before the step number
    assert!(err("2 PICK ROT CAT OVER CAT SHA256 16 LEFT SWAP 1ADD").contains("leaves the stack"));
    // concatenations may be grouped differently, but not join other parts
    program.verify(&script("SWAP 2DUP CAT 3 PICK SWAP CAT SHA256 16 LEFT NIP SWAP 1ADD")).unwrap();
    assert!(err("OVER 3 PICK SWAP CAT DROP 2 PICK OVER CAT ROT CAT SHA256 16 LEFT SWAP 1ADD")
        .contains("computes CAT(prefix, node), which the program does not"));
    // an item too many, an operation too few, one too many, an item from below
    assert!(err(&format!("{ok} DUP")).contains("leaves the stack [prefix next j2 j2]"));
    assert!(err("2 PICK OVER CAT ROT CAT SHA256 16 LEFT SWAP").contains("leaves the stack [prefix next j]"));
    assert!(err(&format!("DUP SHA256 DROP {ok}")).contains("computes SHA256(j), which the program does not"));
    assert!(err("3 PICK").contains("byte 1: OP_PICK reaches below the stack"));
    assert!(err("DEPTH").contains("OP_DEPTH depends on more than its operands"));
}

#[test]
fn effects_and_the_altstack() {
    let text = "
in  a b | c
out sum | c one one
sum = a b : ADD
    = c sum : EQUALVERIFY
one = : 1
";
    let program = Program::parse(text).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    program.verify(&found.script).unwrap();
    assert_eq!(found.script.len(), 9);
    // either operand order of OP_ADD and OP_EQUALVERIFY; `one` is pushed twice
    program.verify(&script("SWAP ADD DUP FROMALTSTACK TUCK EQUALVERIFY TOALTSTACK 1 TOALTSTACK 1 TOALTSTACK")).unwrap();
    let err = program.verify(&script("ADD 1 1 FROMALTSTACK TOALTSTACK TOALTSTACK TOALTSTACK")).unwrap_err();
    assert!(err.contains("never computes EQUALVERIFY(c, sum)"), "{err}");
}

#[test]
fn knows_what_operations_keep_and_accept() {
    // OP_SIZE keeps its operand, so `data` needs no copy; OP_SUB takes its operands in one order only
    let text = "
in  data n
out data rest
data size = data : SIZE
rest = size n : SUB
";
    let program = Program::parse(text).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    assert_eq!(found.text(), "TOALTSTACK SIZE FROMALTSTACK SUB");
    assert!(program.verify(&script("OVER SIZE NIP SUB")).unwrap_err().contains("leaves the stack [data SUB(n, size)]"));
    // OP_TX takes what its selector says: here the amount of output <i>
    let text = "in i\nout amount\namount = i : 0x000000030001 TX";
    schedule(&Program::parse(text).unwrap(), &[50]).unwrap();
    // a result that is meant to go unused, and a second name for a value
    let text = "in a\nout b\nb = a : SHA256\nc = b : SHA1";
    assert!(Program::parse(text).err().unwrap().contains("line 4: c is never used"));
    let program = Program::parse(&format!("{text}\ndrop c")).unwrap();
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "SHA256 DUP SHA1 DROP");
    let program = Program::parse("in a\nout b c\nb = a : SHA256\nc = b").unwrap();
    assert_eq!((program.operations(), schedule(&program, &[50]).unwrap().text()), (1, "SHA256 DUP".into()));
    assert_eq!(Program::parse("in a\nout b\nb = z").err().unwrap(), "line 3: z is not defined");
    // a name twice in `in` is one value that is there twice
    let program = Program::parse("in leaf sig leaf\nout h\nh = leaf sig : CAT SHA256").unwrap();
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "DROP CAT SHA256");
    // two operations that compute the same give one value
    let text = "in a b\nout x y\nx = a b : ADD\ny = b a : ADD";
    let program = Program::parse(text).unwrap();
    assert_eq!(program.operations(), 1);
    assert_eq!(schedule(&program, &[50]).unwrap().text(), "ADD DUP");
}

#[test]
fn refuses_what_it_cannot_schedule() {
    let err = |text: &str| Program::parse(text).err().unwrap();
    assert_eq!(err("in a\nout b\nb = c : SHA256"), "line 3: c is not defined");
    assert_eq!(err("in a\nout b"), "line 2: b is not defined");
    assert_eq!(err("in a\nb = a : SHA256"), "no `out` line");
    assert!(err("in a\nout a\nb = a : SHA256").contains("line 3: b is never used"));
    assert!(err("in a b\nout c\nc = a : CAT").contains("line 3: byte 0: OP_CAT reaches below the stack"));
    assert!(err("in a\nout b\nb = a : DUP").contains("leave 2 items, but 1 are named"));
    assert!(err("in a b\nout b a\nb a = a b : SWAP").contains("only move their operands"));
    assert!(err("in a\nout b\nb = a : HASH257").contains("HASH257: not an opcode"));
    assert!(err("in a\nout b\nb = a : IF").contains("OP_IF cannot be scheduled"));
    assert!(err("in a\nout b\nb = a : 1NEGATE").contains("OP_1NEGATE cannot be scheduled"));
    // a computed index needs a bound
    assert!(err("in a b i\nout c\nc = a b i : ROLL CAT").contains("computed index that has no known bound"));
    assert!(err("in a i\nout c\nj = i : 3 AND\nc = a j : PICK").contains("OP_PICK can reach below the stack"));
}

#[test]
fn verifies_whole_scripts() {
    // a chain of 200 steps, above the limits of the search
    let mut text = String::from("in prefix n0\nout prefix n200\n");
    let mut code = Vec::new();
    for i in 0..200 {
        text += &format!("a{i} = prefix n{i} : CAT\nn{} = a{i} : SHA256\n", i + 1);
        code.extend(script("OVER SWAP CAT SHA256"));
    }
    let program = Program::parse(&text).unwrap();
    assert_eq!(program.operations(), 400);
    let found = schedule(&program, &[50]).unwrap();
    program.verify(&found.script).unwrap();
    assert!(found.script.len() <= found.plain_bytes && found.tried.is_empty());
    program.verify(&code).unwrap();
    // with the step as a macro, which is unrolled
    let (compressed, _) = gsr::compress(&code, 0).unwrap();
    assert!(compressed.len() < 100 && compressed[0] == 0xd0);
    program.verify(&compressed).unwrap();
    // one step too few
    assert!(program.verify(&code[4..]).unwrap_err().contains("leaves the stack"));
}

#[test]
fn traces_the_named_stack() {
    let program = Program::parse(LEVEL).unwrap();
    let found = schedule(&program, &[50]).unwrap();
    let expected = "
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
";
    assert_eq!(program.trace(&found.script).unwrap(), expected[1..]);
    assert!(program.trace(&script("2DROP 2DROP")).unwrap_err().contains("byte 1: OP_2DROP reaches below the stack"));
}

/// A random program: a few inputs on both stacks, operations on values chosen at random, and outputs that leave
/// some values out and name others twice.
fn random_program(seed: u64) -> String {
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut random = move |n: usize| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 33) as usize % n
    };
    let name = |i: usize| format!("v{i}");
    // an input may be there twice
    let (on_stack, on_alt) = (random(5), random(4));
    let given: Vec<String> =
        (0..on_stack + on_alt).map(|i| name(if random(6) == 0 { random(i + 1) } else { i })).collect();
    let mut text = format!("in {} | {}\n", given[..on_stack].join(" "), given[on_stack..].join(" "));
    let mut values: Vec<String> = (0..on_stack + on_alt).map(name).filter(|n| given.contains(n)).collect();
    let (mut lines, mut unused) = (String::new(), Vec::new());
    for _ in 0..1 + random(6) {
        let templates: [(usize, usize, &str); 9] = [
            (0, 1, "7"),
            (0, 1, "0x00112233"),
            (1, 1, "SHA256"),
            (1, 0, "VERIFY"),
            (1, 2, "SIZE"),
            (2, 1, "CAT"),
            (2, 1, "SUB"),
            (2, 0, "EQUALVERIFY"),
            (3, 1, "CAT ADD"),
        ];
        let (takes, gives, code) = templates[random(templates.len())];
        if takes > 0 && values.is_empty() {
            continue;
        }
        let operands: Vec<String> = (0..takes).map(|_| values[random(values.len())].clone()).collect();
        let results: Vec<String> = (0..gives).map(|k| name(100 + values.len() + k)).collect();
        lines += &format!("{} = {} : {code}\n", results.join(" "), operands.join(" "));
        unused.retain(|v| !operands.contains(v));
        unused.extend(results.iter().cloned());
        values.extend(results);
    }
    let mut side = |most: usize| {
        let names: Vec<String> =
            (0..random(most)).filter_map(|_| values.get(random(values.len().max(1))).cloned()).collect();
        unused.retain(|v| !names.contains(v));
        names.join(" ")
    };
    text += &format!("out {} | {}\n{lines}", side(4), side(3));
    text + &format!("drop {}\n", unused.join(" "))
}

/// Programs on which the schedule that runs the lines as written used to fail: operands on the altstack below
/// other items, and a value that one line uses up and a later one reads.
/// A number or `0x…` among the operands is a constant, as in `gsr build`.
#[test]
fn takes_literals_as_operands() {
    let program = Program::parse("in sum a\nout c\n= sum 240 : NUMEQUALVERIFY\nc = a 0x0102 240 : CAT CAT").unwrap();
    let found = schedule(&program, &[300]).unwrap();
    assert_eq!(found.text(), "513 ROT 240 TUCK NUMEQUALVERIFY CAT CAT");
    program.verify(&found.script).unwrap();
    // the same value as a constant that the program names
    let named = "in sum a\nout c\nk = : 240\nd = : 0x0102\n= sum k : NUMEQUALVERIFY\nc = a d k : CAT CAT";
    Program::parse(named).unwrap().verify(&found.script).unwrap();
    assert_eq!(program.sizes()[2], ("_240".to_string(), "the number 240".to_string()));
    let wrong = |text: &str| Program::parse(text).err().unwrap();
    assert_eq!(wrong("in a\nout c\nc = a 0xzz : CAT"), "line 3: 0xzz: not hex");
    assert!(wrong("in a\nout c\nc = a 12ab : CAT").starts_with("line 3: 12ab: not an opcode"));
}

#[test]
fn schedules_from_the_altstack() {
    for (text, expected) in [
        ("in b | c d\nout x\nx = b c : CAT\n= d : VERIFY", "FROMALTSTACK VERIFY FROMALTSTACK CAT"),
        ("in r0 | r1\nout a r1\na = r0 r1 : XOR", "FROMALTSTACK TUCK XOR SWAP"),
        ("in a\nout s\n= a : VERIFY\na2 s = a : SIZE\ndrop a2", "SIZE SWAP VERIFY"),
    ] {
        let program = Program::parse(text).unwrap();
        assert_eq!(schedule(&program, &[50]).unwrap().text(), expected, "{text}");
    }
}

/// Whatever the program, `schedule` gives a script that passes the check: no order of the lines or use of the
/// altstack makes it fail.
#[test]
fn schedules_random_programs() {
    // GSR_FUZZ sets how many programs to try
    let count = std::env::var("GSR_FUZZ").ok().and_then(|n| n.parse().ok()).unwrap_or(1500);
    let mut scheduled = 0;
    for seed in 0..count {
        let text = random_program(seed);
        let Ok(program) = Program::parse(&text) else { continue };
        let found = schedule(&program, &[20]).unwrap_or_else(|e| panic!("{e}\n{text}"));
        program.verify(&found.script).unwrap_or_else(|e| panic!("{e}\n{text}"));
        assert_eq!(gsr::assemble(&found.text()).unwrap(), found.script, "{text}");
        scheduled += 1;
    }
    assert!(3 * scheduled > 2 * count, "{scheduled}");
}

/// A level of a Merkle path with a conditional swap: where `right` is true, the node is the right child.
const SWAPPED: &str = "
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
";

#[test]
fn verifies_branches() {
    let program = Program::parse(SWAPPED).unwrap();
    assert!(schedule(&program, &[50]).unwrap_err().contains("a program with branches can be verified"));
    program.verify(&script("IF SWAP ENDIF CAT SHA256")).unwrap();
    program.verify(&script("NOTIF ELSE SWAP ENDIF CAT SHA256")).unwrap();
    let err = |text: &str| program.verify(&script(text)).unwrap_err();
    // the other way round, no branch, a branch on another value
    assert_eq!(err("NOTIF SWAP ENDIF CAT SHA256"), "the script leaves the stack [SHA256(CAT(r, l))], not [parent]");
    assert!(err("DROP CAT SHA256").contains("leaves the stack [SHA256(CAT(node, sibling))], not [parent]"));
    // the sides of a branch end alike
    assert!(
        err("IF DROP ENDIF CAT SHA256").contains("byte 2: the two sides of the branch leave stacks of different sizes")
    );
    assert!(err("IF SWAP CAT SHA256").contains("OP_IF without OP_ENDIF"));
    assert!(err("IF SWAP ELSE ELSE ENDIF CAT SHA256").contains("byte 3: OP_ELSE without OP_IF, or a second OP_ELSE"));
    // the program says where the sides join: here after the hash
    let joined_late = "
in  node sibling right
out parent
if right
  parent = sibling node : CAT SHA256
else
  parent = node sibling : CAT SHA256
end
parent = parent else parent
";
    let late = Program::parse(joined_late).unwrap();
    late.verify(&script("IF SWAP CAT SHA256 ELSE CAT SHA256 ENDIF")).unwrap();
    assert!(late.verify(&script("IF SWAP ENDIF CAT SHA256")).unwrap_err().contains("leaves the stack"));
    assert!(err("IF SWAP CAT SHA256 ELSE CAT SHA256 ENDIF").contains("leaves the stack"));
}

#[test]
fn rules_inside_branches() {
    // a rule on one side only, and one that both sides have
    let text = "
in  a b c
out a
if c
  = a b : EQUALVERIFY
  = b : VERIFY
else
  = b : VERIFY
end
";
    let program = Program::parse(text).unwrap();
    program.verify(&script("IF OVER EQUALVERIFY ELSE DUP VERIFY DROP ENDIF")).unwrap_err();
    program.verify(&script("IF 2DUP EQUALVERIFY VERIFY ELSE VERIFY ENDIF")).unwrap();
    // what both sides apply may run before the branch
    program.verify(&script("OVER VERIFY IF OVER EQUALVERIFY ELSE DROP ENDIF")).unwrap();
    let err = |text: &str| program.verify(&script(text)).unwrap_err();
    assert_eq!(
        err("IF 2DUP EQUALVERIFY VERIFY ELSE DROP ENDIF"),
        "the script computes VERIFY(b) where c, the program VERIFY(b)"
    );
    assert_eq!(err("DROP 2DUP EQUALVERIFY VERIFY"), "the script never computes IF(c)");
    let always = "the script computes EQUALVERIFY(a, b) always, the program EQUALVERIFY(a, b) where c";
    assert_eq!(err("ROT ROT 2DUP EQUALVERIFY VERIFY SWAP IF ENDIF"), always);
    assert_eq!(err("IF 2DUP EQUALVERIFY VERIFY ELSE 2DUP EQUALVERIFY VERIFY ENDIF"), always);
    let other_side = "the script computes EQUALVERIFY(a, b) unless c, the program EQUALVERIFY(a, b) where c";
    assert_eq!(err("IF VERIFY ELSE 2DUP EQUALVERIFY VERIFY ENDIF"), other_side);
    // what a program with branches is refused for
    let refused = |text: &str| Program::parse(text).err().unwrap();
    assert_eq!(refused("in a c\nout a\nif c\n= a : VERIFY"), "`if` without `end`");
    assert_eq!(refused("in a c\nout a\nelse"), "line 3: `else` without `if`, or a second `else`");
    assert_eq!(refused("in a c\nout x\nif c\nx = a : SHA256\nend"), "line 2: x is not defined");
    assert_eq!(refused("in a c\nout a\nif c\nx = a : SHA256\nend\ny = x else a"), "line 6: y is never used");
    assert_eq!(
        refused("in a c\nout y\nif c\nx = a : SHA256\nend\ny = x else x"),
        "line 6: x is not defined on that side"
    );
    assert_eq!(
        refused("in a c\nout a\nx = a : SHA256\nx = x else a"),
        "line 4: a value is merged right after the `end` of its branch"
    );
}

#[test]
fn traces_branches() {
    let program = Program::parse(SWAPPED).unwrap();
    let expected = "
        node sibling right
IF      node sibling
SWAP    sibling node
ENDIF   l r
CAT     CAT(l, r)
SHA256  parent
";
    assert_eq!(program.trace(&script("IF SWAP ENDIF CAT SHA256")).unwrap(), expected[1..]);
}

#[test]
fn verifies_raw_instructions() {
    // what a `raw` line holds is not run on terms: the script has it as it is written, on the operands named
    let text = "in a b flag\nout x\nh = a b : CAT\nraw x = h flag : IF SHA256 ELSE HASH160 ENDIF\n";
    let program = Program::parse(text).unwrap();
    program.verify(&script("ROT ROT CAT SWAP IF SHA256 ELSE HASH160 ENDIF")).unwrap();
    // on other operands, or other instructions
    let wrong = program.verify(&script("ROT ROT SWAP CAT SWAP IF SHA256 ELSE HASH160 ENDIF")).unwrap_err();
    assert_eq!(wrong, "the script leaves the stack [raw[IF SHA256 ELSE HASH160 ENDIF](CAT(b, a), flag)], not [x]");
    let wrong = program.verify(&script("ROT ROT CAT SWAP IF HASH160 ELSE SHA256 ENDIF")).unwrap_err();
    assert_eq!(wrong, "the script leaves the stack [(flag ? HASH160(h) : SHA256(h))], not [x]");
    // and scheduled, as written
    let found = schedule(&program, &[100]).unwrap();
    program.verify(&found.script).unwrap();
    assert!(found.text().ends_with("IF SHA256 ELSE HASH160 ENDIF"), "{}", found.text());
    let twice = format!("{text}raw y z = h flag : IF SHA256 ELSE HASH160 ENDIF\n");
    let e = Program::parse(&twice).err().unwrap();
    assert_eq!(e, "line 5: the same raw instructions take or leave another number of items");
}

#[test]
fn follows_sizes() {
    let error = |text: &str| Program::parse(text).err().unwrap();
    let sizes = |text: &str| {
        let program = Program::parse(text).unwrap();
        program.sizes().iter().map(|(name, size)| format!("{name}: {size}")).collect::<Vec<_>>().join("; ")
    };
    // from the opcodes and the sizes given for the inputs
    let level = "
in  node:32 sibling:32 pos:<256 | root:32
out parent pos2 | root
bit       = pos              : 2 MOD
pair      = node sibling bit : ROLL CAT
parent:32 = pair             : SHA256
pos2      = pos              : 1 RSHIFT
";
    assert_eq!(
        sizes(level),
        "node: 32 bytes; sibling: 32 bytes; pos: a number below 256; root: 32 bytes; bit: 0 or 1; pair: 64 bytes; \
         parent: 32 bytes; pos2: 0 to 1 bytes, as a number at most 127"
    );
    assert_eq!(Program::parse(level).unwrap().given(), ["node:32", "sibling:32", "pos:<256", "root:32"]);
    // a declared size is checked
    assert_eq!(error("in t:64\nout zero\nzero:32 = t : DUP XOR"), "line 3: zero is 64 bytes, not 32 bytes as declared");
    assert_eq!(
        error("in a:8 b:8\nout h:20\np = a b : MUL\nh = p : 3 LSHIFT 20 LEFT"),
        "line 2: h is 1 to 17 bytes, as a number at most 2722258935367507707411848954274792865800, not 20 bytes as \
         declared"
    );
    assert!(error("in x:3x\nout x").starts_with("line 1: 3x is not a size: "));
    // from the rules: a length that is checked is known, and not taken as given
    let checked = "
in  x:32 sig
out ok:32 sig
x n   = x   : SIZE
      = n   : 32 EQUALVERIFY
sig m = sig : SIZE
      = m   : 64 EQUALVERIFY
ok    = x   : INVERT
";
    assert_eq!(sizes(checked), "x: 32 bytes; sig: 64 bytes; n: the number 32; m: the number 64; ok: 32 bytes");
    assert!(Program::parse(checked).unwrap().given().is_empty());
    let bounded = "
in  a b:<1000
out q:<10 r:<7 s:<1070
= a : 70 LESSTHAN VERIFY
q = a   : 7 DIV
r = a   : 7 MOD
s = a b : ADD
";
    assert!(sizes(bounded).starts_with("a: of any length, as a number at most 69; b: a number below 1000; q: "));
    // a bound on the number is not one on the length: OP_AND leaves an item as long as its longer operand
    assert_eq!(
        error("in x\nout y\n= x : 256 LESSTHAN VERIFY\ny:..1 = x : 1 AND"),
        "line 4: y is 1 byte or more, as a number at most 1, not 0 to 1 bytes as declared"
    );
    // an opcode that cannot pass
    assert_eq!(
        error("in a b\nout ok\nh = a : SHA256\nk = b : HASH160\nok = h k : EQUAL"),
        "line 5: EQUAL is never true: h is 32 bytes and k is 20 bytes"
    );
    assert_eq!(
        error("in a x:32\nout x\nh = a : HASH160\n= h x : EQUALVERIFY"),
        "line 4: EQUALVERIFY always fails: x is 32 bytes and h is 20 bytes"
    );
    assert_eq!(
        error("in a:<5\nout d\nd = a : 9 SUB"),
        "line 3: SUB always fails: 9 is 1 byte and a is a number below 5"
    );
    // a zero that is not empty is no condition
    let swapped = "in node sibling pos\nout l r\nbit = pos : 1 AND\nif bit\n  l r = sibling node\nelse\n  l r = node \
                   sibling\nend\nl = l else l\nr = r else r";
    assert_eq!(
        error(swapped),
        "line 4: the condition bit is never empty: it is 1 byte or more, as a number at most 1. OP_IF takes the \
         empty item as false and fails on zero bytes; `0NOTEQUAL` turns them into it"
    );
    assert!(Program::parse(&swapped.replace("1 AND", "2 MOD")).is_ok());
    assert_eq!(
        error("in a b\nout c\nh = a : SHA256\nif h\nelse\nend\nc = b"),
        "line 4: the condition h is never empty: it is 32 bytes. OP_IF takes the empty item as false and fails on \
         zero bytes; `0NOTEQUAL` turns them into it"
    );
    // what raw instructions leave is as declared, and a merged value has the size of either side
    let raw = "
in  sample a:20 b:32
out m:20..32
raw ok:<2 = sample : DUP 0 GREATERTHAN IF 12289 LESSTHAN ENDIF
if ok
else
end
m = a else b
";
    assert_eq!(sizes(raw), "sample: of any length; a: 20 bytes; b: 32 bytes; ok: 0 or 1; m: 20 to 32 bytes");
    // `ok` is 0 or 1 wherever the `if` passes: that is not taken as given
    assert_eq!(Program::parse(raw).unwrap().given(), ["a:20", "b:32"]);
}

/// Code on top of a deep stack: the 16 items at the bottom stay where they are and are only read, so the search
/// leaves them out of its states and copies each from where it lies.
#[test]
fn reads_items_in_place_at_the_bottom() {
    let keep: Vec<String> = (0..16).map(|i| format!("k{i}")).collect();
    let source = format!(
        "in {0} a b\nout {0} r\nc = a k3 : ADD\nd = b k12 : MUL\ne = c k0 : SUB\nr = d e k12 : ADD ADD\n",
        keep.join(" ")
    );
    let program = Program::parse(&source).unwrap();
    let found = schedule(&program, &[300]).unwrap();
    program.verify(&found.script).unwrap();
    // each item is copied from where it lies (`k12` once, kept with OP_TUCK for its second read), and nothing below
    // the two inputs moves
    let picks = found.script.iter().filter(|&&b| b == 0x79).count();
    assert_eq!(picks, 3, "{:02x?}", found.script);
    assert!(!found.script.contains(&0x7a), "{:02x?}", found.script);
}
