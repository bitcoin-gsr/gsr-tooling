//! The weight a spend pays for, and the macros that make it heavier.
//!
//! A macro saves bytes and costs varops: 300 for every reference the interpreter follows and for every
//! instruction it substitutes (`docs/macro-optimization.md` has the model). A spend pays for the larger of its
//! size and of what its varops need, so a macro only pays while the size is the larger one. [`lighten`] starts
//! from the smallest grammar and writes macros out again, the ones that cost the most varops for the bytes they
//! save first, until that no longer lowers the weight.

use crate::grammar::{drop_unreachable, evaluate, in_declaration_order, Grammar, Sym};
use crate::script::compact_len;

/// What a spend pays for besides the bytes of its script.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Spend {
    /// The varops the script runs with for the witness of the spend, without what its macros add: those of the
    /// unrolled script, which Bitcoin Core's `bitcoin-util evalscript` reports. Add 500,000 for every further
    /// Tapleaf 0xC2 input of the transaction.
    pub varops: u64,
    /// The weight of the transaction without the script.
    pub weight: u64,
}

impl Spend {
    /// Ten thousand times the weight by its size, and the varops that the weight has to fund.
    fn sides(&self, bytes: u64, charge: u64) -> (u64, u64) {
        let size = self.weight.saturating_add(bytes).saturating_add(compact_len(bytes) as u64);
        (size.saturating_mul(10_000), self.varops.saturating_add(charge).saturating_add(500_000))
    }

    /// The weight the spend pays for with a script of `bytes` bytes whose macros add `charge` varops: its size,
    /// or what funds its varops at 10,000 a weight unit if that is more.
    pub fn weight_of(&self, bytes: usize, charge: u64) -> u64 {
        let (size, varops) = self.sides(bytes as u64, charge);
        size.max(varops).div_ceil(10_000)
    }
}

/// The unrolling charge of a grammar in declaration order, and for each rule how often the interpreter follows
/// a reference to it and how many instructions it substitutes for a reference in the main script.
struct Charge {
    total: u64,
    followed: Vec<u64>,
    substituted: Vec<u64>,
}

fn charge(g: &Grammar) -> Charge {
    let n = g.rules.len();
    // per rule: the instructions, references and bytes of its expansion
    let (mut ins, mut refs, mut bytes) = (vec![0u64; n], vec![0u64; n], vec![0u64; n]);
    for r in 0..n {
        for &x in &g.rules[r] {
            if g.is_rule(x) {
                let j = g.rule(x);
                ins[r] = ins[r].saturating_add(ins[j]);
                refs[r] = refs[r].saturating_add(1).saturating_add(refs[j]);
                bytes[r] = bytes[r].saturating_add(bytes[j]);
            } else {
                ins[r] += 1;
                bytes[r] = bytes[r].saturating_add(g.tcost[x as usize] as u64);
            }
        }
    }
    let (mut substituted, mut references, mut unrolled) = (0u64, 0u64, 0u64);
    let (mut followed, mut in_main) = (vec![0u64; n], vec![0u64; n]);
    for &x in &g.main {
        if g.is_rule(x) {
            let j = g.rule(x);
            substituted = substituted.saturating_add(ins[j]);
            references = references.saturating_add(1).saturating_add(refs[j]);
            unrolled = unrolled.saturating_add(bytes[j]);
            followed[j] += 1;
            in_main[j] += 1;
        } else {
            unrolled = unrolled.saturating_add(g.tcost[x as usize] as u64);
        }
    }
    // a rule is followed once for each time a rule that refers to it is
    for r in (0..n).rev() {
        for &x in &g.rules[r] {
            if g.is_rule(x) {
                followed[g.rule(x)] = followed[g.rule(x)].saturating_add(followed[r]);
            }
        }
    }
    let write =
        if n == 0 { 0 } else { 7u64.saturating_mul(unrolled.div_ceil(8).saturating_mul(8)).saturating_add(800) };
    Charge {
        total: substituted.saturating_add(references).saturating_mul(300).saturating_add(write),
        followed,
        substituted: (0..n).map(|r| in_main[r].saturating_mul(ins[r])).collect(),
    }
}

/// `g`, in declaration order, with the rules `gone` written out wherever they are referred to.
fn inlined(g: &Grammar, gone: &[usize]) -> Grammar {
    let mut is_gone = vec![false; g.rules.len()];
    for &r in gone {
        is_gone[r] = true;
    }
    let written = |s: &[Sym], rules: &[Vec<Sym>]| {
        let mut out = Vec::with_capacity(s.len());
        for &x in s {
            match g.is_rule(x) && is_gone[g.rule(x)] {
                true => out.extend_from_slice(&rules[g.rule(x)]),
                false => out.push(x),
            }
        }
        out
    };
    // a body refers to earlier rules only, which are written out by then
    let mut rules: Vec<Vec<Sym>> = Vec::with_capacity(g.rules.len());
    for body in &g.rules {
        let body = written(body, &rules);
        rules.push(body);
    }
    let main = written(&g.main, &rules);
    let mut h = Grammar { t: g.t, tcost: g.tcost.clone(), rules, main };
    drop_unreachable(&mut h);
    in_declaration_order(&h)
}

/// How many rules further down the ranking are tried one by one when the best does not pay.
const TRIES: usize = 8;

/// The grammar that unrolls to the same script with macros written out again where that lowers the weight of
/// `spend`. A grammar whose size already is what the spend pays for comes back as it is.
pub(crate) fn lighten(g: &Grammar, spend: &Spend) -> Grammar {
    let mut g = in_declaration_order(g);
    loop {
        let (e, k) = (evaluate(&g), charge(&g));
        let (size, varops) = spend.sides(e.total as u64, k.total);
        if varops <= size || g.rules.is_empty() {
            return g;
        }
        // what writing a rule out costs in bytes and saves in varops, by the uses and reference costs of now
        let lost = |r: usize| {
            let len: i64 = crate::grammar::seq_bytes(&g, &g.rules[r], &e.refcost);
            let saved = e.uses[r] * (len - e.refcost[r]) - (len + 1 + compact_len(len as u64) as i64);
            saved.max(0) as u64
        };
        let saved = |r: usize| 300u64.saturating_mul(k.followed[r].saturating_add(k.substituted[r]));
        let mut ranked: Vec<(usize, u64, u64)> = (0..g.rules.len()).map(|r| (r, saved(r), lost(r))).collect();
        // the most varops for a byte first
        ranked.sort_by(|a, b| {
            let (left, right) = (a.1 as u128 * (b.2 as u128 + 1), b.1 as u128 * (a.2 as u128 + 1));
            right.cmp(&left).then(a.0.cmp(&b.0))
        });
        // as many at once as the estimates say still leave the varops the larger side
        let (mut size_then, mut varops_then, mut take) = (size, varops, 0);
        for &(_, saved, lost) in &ranked {
            take += 1;
            size_then = size_then.saturating_add(lost.saturating_mul(10_000));
            varops_then = varops_then.saturating_sub(saved);
            if varops_then <= size_then {
                break;
            }
        }
        let pays = |gone: &[usize]| {
            let h = inlined(&g, gone);
            let (size_h, varops_h) = spend.sides(evaluate(&h).total as u64, charge(&h).total);
            (size_h.max(varops_h) < size.max(varops)).then_some(h)
        };
        let rules = |ranked: &[(usize, u64, u64)]| ranked.iter().map(|r| r.0).collect::<Vec<_>>();
        let mut lighter = None;
        while lighter.is_none() && take > 0 {
            lighter = pays(&rules(&ranked[..take]));
            take /= 2;
        }
        let one_by_one = ranked.iter().skip(1).take(TRIES);
        match lighter.or_else(|| one_by_one.into_iter().find_map(|r| pays(&[r.0]))) {
            Some(h) => g = h,
            None => return g,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::grammar::{encode, from_script, Start};
    use crate::script::decode;

    /// A script with a macro inside a macro: a round of four steps, eight times.
    fn nested() -> Vec<u8> {
        let step = [0x76, 0xa8, 0x7e, 0x7c];
        let round: Vec<u8> = [&step[..], &[0x8b], &step, &[0x8b], &step, &[0x8c], &step, &[0x8c]].concat();
        let (compressed, _) = crate::compress(&round.repeat(8), 0).unwrap();
        compressed
    }

    #[test]
    fn counts_the_charge_as_info_does() {
        let script = nested();
        let (terms, g) = from_script(&decode(&script).unwrap(), Start::Plain, 0);
        let g = in_declaration_order(&g);
        let info = crate::info(&script).unwrap();
        assert!(info.declarations >= 2);
        assert_eq!(charge(&g).total, info.unrolling_charge);
        assert_eq!(evaluate(&g).total as usize, encode(&terms, &g).0.len());
        // every reference that is followed, and every instruction that is substituted
        let c = charge(&g);
        assert_eq!(c.followed.iter().sum::<u64>(), info.references);
        assert!(c.substituted.iter().sum::<u64>() <= info.substituted);
    }

    #[test]
    fn writes_out_what_makes_a_spend_heavier() {
        let script = nested();
        let plain = crate::unroll(&script).unwrap();
        let (terms, g) = from_script(&decode(&script).unwrap(), Start::Plain, 0);
        let weigh = |spend: &Spend| {
            let (out, _) = encode(&terms, &lighten(&g, spend));
            assert_eq!(crate::unroll(&out).unwrap(), plain);
            (out.len(), crate::info(&out).unwrap().unrolling_charge, out)
        };
        // a spend that its bytes limit keeps every macro
        let by_bytes = weigh(&Spend { varops: 0, weight: 1_000 });
        assert_eq!(by_bytes.2, script);
        // one that its varops limit by far has none left
        let by_varops = weigh(&Spend { varops: 50_000_000, weight: 0 });
        assert_eq!((&by_varops.2, by_varops.1), (&plain, 0));
        // between them the macro inside the macro goes first: fewer references, a few more bytes
        let spend = Spend { varops: 0, weight: 0 };
        let between = weigh(&spend);
        assert!(by_bytes.0 < between.0 && between.0 < plain.len(), "{} {} {}", by_bytes.0, between.0, plain.len());
        assert!(between.1 < by_bytes.1 && between.1 > 0);
        let weight = |w: &(usize, u64, Vec<u8>)| spend.weight_of(w.0, w.1);
        assert!(weight(&between) <= weight(&by_bytes) && weight(&between) <= weight(&by_varops));
    }
}
