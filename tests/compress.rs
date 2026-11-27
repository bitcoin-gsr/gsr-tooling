//! `gsr::compress` on a long generated script of the shape that once made it take quadratic time.

use gsr::{compress, info, unroll};

/// A deterministic xorshift generator.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

/// The minimal push of a stack depth below 128.
fn push_depth(out: &mut Vec<u8>, n: u8) {
    match n {
        0 => out.push(0x00),
        1..=16 => out.push(0x50 + n),
        _ => out.extend([0x01, n]),
    }
}

/// A script shaped like a generated Groth16 verifier: one straight line of big-integer steps, each a template
/// of fixed opcodes, `<n> OP_PICK` / `<n> OP_ROLL` at depths that drift and vary a little, and 32-byte
/// constants from a small pool, so that it has many repeats that each save a few bytes.
fn verifier_like(steps: usize) -> Vec<u8> {
    const PICK: u8 = 0x79;
    const ROLL: u8 = 0x7a;
    // opcodes between the stack reads: ADD, SUB, SWAP, DUP, OVER, ROT, NIP, TOALTSTACK, FROMALTSTACK
    const OPS: [u8; 9] = [0x93, 0x94, 0x7c, 0x76, 0x78, 0x7b, 0x77, 0x6b, 0x6c];
    let mut rng = Rng(0x9e37_79b9_7f4a_7c15);
    let constants: Vec<Vec<u8>> = (0..24).map(|_| (0..32).map(|_| rng.below(256) as u8).collect()).collect();
    // a template slot: an opcode, a read at a depth offset, or a constant
    #[derive(Clone, Copy)]
    enum Slot {
        Op(u8),
        Read(u8, u8),
        Constant,
    }
    let templates: Vec<Vec<Slot>> = (0..12)
        .map(|_| {
            (0..8 + rng.below(16))
                .map(|_| match rng.below(10) {
                    0..=4 => Slot::Op(OPS[rng.below(OPS.len() as u64) as usize]),
                    5..=8 => Slot::Read(if rng.below(2) == 0 { PICK } else { ROLL }, rng.below(24) as u8),
                    _ => Slot::Constant,
                })
                .collect()
        })
        .collect();
    let mut out = Vec::new();
    for step in 0..steps {
        let template = &templates[(step % 7 + rng.below(3) as usize * 5) % templates.len()];
        let base = 8 + (step / 50 % 40) as u8;
        for &slot in template {
            match slot {
                Slot::Op(op) => out.push(op),
                Slot::Read(op, offset) => {
                    let jitter = if rng.below(32) == 0 { rng.below(5) as u8 } else { 0 };
                    push_depth(&mut out, base + offset + jitter);
                    out.push(op);
                }
                Slot::Constant => {
                    out.push(0x20);
                    out.extend(&constants[rng.below(constants.len() as u64) as usize]);
                }
            }
        }
    }
    out
}

/// 837 macros, most of them past the 253 with one-byte indices: local search tries removing each one, and each
/// try used to parse the whole script again, and repeat replacement builds a suffix array for each one it adds.
/// The 218 kB script took 8.6 s on 14 cores before the change that made both cheaper and takes 2.5 s after it, with
/// the same output; the gap grows with the length (a 1.8 MB Groth16 verifier: 288 s and 32 s). The work a try in
/// local search does is counted in a unit test of `parse.rs`.
#[test]
fn compresses_a_long_script_with_hundreds_of_macros() {
    let script = verifier_like(3000);
    let (out, stats) = compress(&script, 0).unwrap();
    assert_eq!(unroll(&out).unwrap(), script);
    assert_eq!(info(&out).unwrap().declarations, stats.declarations);
    assert!(
        stats.declarations > 253 && out.len() * 4 < script.len(),
        "{} declarations, {} bytes",
        stats.declarations,
        out.len()
    );
}
