//! Programs of any length with the shapes of generated verifiers, and sizes on their inputs so that the varops of
//! their values are known.
#![allow(dead_code)]

/// A Merkle path of `levels` levels: the position is read at each level and shifted for the next, the siblings
/// are inputs, the last one lowest. 4 operations a level.
pub fn merkle(levels: usize) -> String {
    let siblings: Vec<String> = (0..levels).rev().map(|i| format!("s{i}:32")).collect();
    let mut text = format!("in {} node0:32 pos0:8\nout node{levels}\n", siblings.join(" "));
    for i in 0..levels {
        text += &format!("bit{i} = pos{i} : 2 MOD\npair{i} = node{i} s{i} bit{i} : ROLL CAT\n");
        text += &format!("node{} = pair{i} : SHA256\npos{} = pos{i} : 1 RSHIFT\n", i + 1, i + 1);
    }
    text + &format!("drop pos{levels}\n")
}

/// `rounds` rounds of a mix: each reads the values of the rounds 1, 3 and 7 before it and a key read by every
/// round. 3 operations a round.
pub fn mix(rounds: usize) -> String {
    let inputs: Vec<String> = (0..7).map(|i| format!("x{i}:32")).collect();
    let mut text = format!("in {} k:8\nout x{}\n", inputs.join(" "), rounds + 6);
    for i in 7..7 + rounds {
        text += &format!("a{i} = x{} x{} : XOR\nb{i} = a{i} k : CAT SHA256\n", i - 1, i - 3);
        text += &format!("x{i} = b{i} x{} : XOR\n", i - 7);
    }
    text
}

/// One value read by `count` operations, each with a constant of its own of 1 to 3 bytes, and the results folded
/// into one. 2 or 3 operations each.
pub fn fanout(count: usize) -> String {
    let mut text = format!("in g:8 acc0:32\nout acc{count} g\n");
    for i in 0..count {
        text += &format!("c{i} = g {} : CAT SHA256\nacc{} = acc{i} c{i} : XOR\n", 1 + i * 4099 % 70000, i + 1);
    }
    text
}

/// The three in one program, one after the other: the Merkle path's root is the mix's key, and the mix's result
/// the value of the fan-out. About `operations` operations.
pub fn verifier(operations: usize) -> String {
    let part = operations / 3;
    let (levels, rounds, count) = (part / 4, part / 3, part / 3);
    let mut text = format!(
        "in {} node0:32 pos0:8 {}\nout acc{count} x{}\n",
        (0..levels).rev().map(|i| format!("s{i}:32")).collect::<Vec<_>>().join(" "),
        (0..7).map(|i| format!("x{i}:32")).collect::<Vec<_>>().join(" "),
        rounds + 6
    );
    let body = |text: String| text.lines().skip(2).map(|l| format!("{l}\n")).collect::<String>();
    text += &body(merkle(levels));
    text += &format!("k = node{levels} : 8 LEFT\n");
    text += &body(mix(rounds));
    text += &format!("g = x{} : SHA256\nacc0 = g : SHA256\n", rounds + 6);
    text + &body(fanout(count))
}

/// `rounds` rounds of a product checked against a quotient and a remainder that the witness provides: as hints,
/// or with `as_inputs` as inputs at the bottom of the stack in the order declared. Each remainder is below `p`
/// and is the next round's value. 5 operations a round.
pub fn remainders(rounds: usize, as_inputs: bool) -> String {
    let hints: Vec<String> = (0..rounds).flat_map(|i| [format!("q{i}:<65536"), format!("m{i}:<256")]).collect();
    let mut text = match as_inputs {
        true => format!("in {} p:<256 x0:<256 y:<256\n", hints.join(" ")),
        false => format!("in p:<256 x0:<256 y:<256\nhint {}\n", hints.join(" ")),
    };
    text += &format!("out x{rounds}\n");
    for i in 0..rounds {
        text += &format!("r{i} = x{i} y : MUL\nt{i} = q{i} p : MUL\nu{i} = t{i} m{i} : ADD\n");
        text += &format!("= u{i} r{i} : NUMEQUALVERIFY\n= m{i} p : LESSTHAN VERIFY\nx{} = m{i}\n", i + 1);
    }
    text
}
