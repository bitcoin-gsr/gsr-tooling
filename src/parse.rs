//! Minimal grammar parsing and local search.
//!
//! Every rule body and the main script are re-parsed optimally (dynamic programming over the unrolled
//! instructions, with the current rules' expansions as the dictionary and their exact reference costs); rules that
//! do not pay for themselves are removed; repeat until the size stops falling.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};

use crate::grammar::{drop_unreachable, evaluate, expansions, seq_bytes, unrolled, Grammar, Sym};
use crate::script::compact_len;

/// FxHash: the automaton's child maps are hot and their keys are small integers.
#[derive(Default, Clone, Copy)]
struct Fx(u64);

impl Hasher for Fx {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b as u64);
        }
    }
    fn write_u32(&mut self, i: u32) {
        self.write_u64(i as u64);
    }
    fn write_u64(&mut self, i: u64) {
        self.0 = (self.0.rotate_left(5) ^ i).wrapping_mul(0x51_7c_c1_b7_27_22_0a_95);
    }
    fn finish(&self) -> u64 {
        self.0
    }
}

type FxMap<K, V> = HashMap<K, V, BuildHasherDefault<Fx>>;

const NONE: usize = usize::MAX;

/// Aho–Corasick automaton over the rules' expansions.
struct Automaton {
    next: Vec<FxMap<Sym, usize>>,
    fail: Vec<usize>,
    /// The word (rule) ending at a node, or NONE.
    word: Vec<usize>,
    /// The next word-end node in the fail chain, or NONE.
    out: Vec<usize>,
}

impl Automaton {
    fn new(words: &[Vec<Sym>]) -> Self {
        let mut ac = Automaton { next: Vec::new(), fail: Vec::new(), word: Vec::new(), out: Vec::new() };
        ac.add_node();
        for (id, w) in words.iter().enumerate() {
            let mut v = 0;
            for &x in w {
                v = match ac.next[v].get(&x) {
                    Some(&u) => u,
                    None => {
                        let u = ac.add_node();
                        ac.next[v].insert(x, u);
                        u
                    }
                };
            }
            ac.word[v] = id; // a later duplicate wins
        }
        // breadth first: fail links point to shallower nodes, so the visiting order within a level is irrelevant
        let mut q: VecDeque<usize> = ac.next[0].values().copied().collect();
        while let Some(v) = q.pop_front() {
            let children: Vec<(Sym, usize)> = ac.next[v].iter().map(|(&x, &u)| (x, u)).collect();
            for (x, u) in children {
                let mut f = ac.fail[v];
                while f != 0 && !ac.next[f].contains_key(&x) {
                    f = ac.fail[f];
                }
                ac.fail[u] = match ac.next[f].get(&x) {
                    Some(&w) if w != u => w,
                    _ => 0,
                };
                let fu = ac.fail[u];
                ac.out[u] = if ac.word[fu] != NONE { fu } else { ac.out[fu] };
                q.push_back(u);
            }
        }
        ac
    }

    fn add_node(&mut self) -> usize {
        self.next.push(FxMap::default());
        self.fail.push(0);
        self.word.push(NONE);
        self.out.push(NONE);
        self.next.len() - 1
    }

    fn step(&self, mut v: usize, x: Sym) -> usize {
        loop {
            if let Some(&u) = self.next[v].get(&x) {
                return u;
            }
            if v == 0 {
                return 0;
            }
            v = self.fail[v];
        }
    }
}

/// The words a parse considers at automaton node `v`: those ending there, shorter than `maxlen` and not `skip`.
fn ending_words<'a>(
    ac: &'a Automaton,
    words: &'a [Vec<Sym>],
    v: usize,
    maxlen: usize,
    skip: usize,
) -> impl Iterator<Item = usize> + 'a {
    let first = if ac.word[v] != NONE { v } else { ac.out[v] };
    let live = |u: usize| u != NONE && u != 0;
    std::iter::successors(Some(first).filter(|&u| live(u)), move |&u| Some(ac.out[u]).filter(|&u| live(u)))
        .map(move |u| ac.word[u])
        .filter(move |&w| words[w].len() < maxlen && w != skip)
}

/// One step of a parse: the cheapest way to end at `j`, where the automaton is at node `v` -> (bytes,
/// references, start of the last symbol, the symbol). `at(i)` is the (bytes, references) of the parse to `i`.
/// The terminal comes first and a word replaces the best only if it is cheaper, or as cheap with fewer
/// references, so every parse breaks ties alike.
#[allow(clippy::too_many_arguments)]
fn step_at(
    g: &Grammar,
    ac: &Automaton,
    words: &[Vec<Sym>],
    wcost: impl Fn(usize) -> i64,
    text: &[Sym],
    j: usize,
    v: usize,
    maxlen: usize,
    skip: usize,
    at: impl Fn(usize) -> (i64, u32),
) -> (i64, u32, usize, Sym) {
    let t = text[j - 1];
    let (d, r) = at(j - 1);
    let mut best = (d + g.tcost[t as usize], r, j - 1, t);
    for w in ending_words(ac, words, v, maxlen, skip) {
        let l = words[w].len();
        let (d, r) = at(j - l);
        let (c, rf) = (d + wcost(w), r + 1);
        if c < best.0 || (c == best.0 && rf < best.1) {
            best = (c, rf, j - l, g.sym(w));
        }
    }
    best
}

/// The symbols of a parse, from the start of the last symbol and the symbol at each end position.
fn backtrack(m: usize, link: impl Fn(usize) -> (usize, Sym)) -> Vec<Sym> {
    let mut out = Vec::new();
    let mut j = m;
    while j > 0 {
        let (from, how) = link(j);
        out.push(how);
        j = from;
    }
    out.reverse();
    out
}

/// Optimal parse of `text` (terminals) with the words, excluding words of length >= `maxlen` and the word
/// `skip`. Minimizes bytes, then references.
fn parse(
    g: &Grammar,
    ac: &Automaton,
    words: &[Vec<Sym>],
    wcost: &[i64],
    text: &[Sym],
    maxlen: usize,
    skip: usize,
) -> Vec<Sym> {
    let m = text.len();
    let mut dp = vec![0i64; m + 1];
    let mut refs = vec![0u32; m + 1];
    let mut from = vec![0usize; m + 1];
    let mut how = vec![0 as Sym; m + 1];
    let mut v = 0;
    for j in 1..=m {
        v = ac.step(v, text[j - 1]);
        (dp[j], refs[j], from[j], how[j]) =
            step_at(g, ac, words, |w| wcost[w], text, j, v, maxlen, skip, |i| (dp[i], refs[i]));
    }
    backtrack(m, |j| (from[j], how[j]))
}

/// The parses of every body and of the main script with the current reference costs, kept so that a parse
/// with one word made dearer only redoes what that word changes, with the same result as parsing anew.
///
/// In the main script, a parse with a dearer word `r` differs from this one first where `r` ends. From there on
/// its (bytes, references) at each position differ from these by an offset; where the offset is the same over
/// every position that the words ending at `j` reach back to, the parse makes the same choice at `j` as this one
/// and the offset carries over. So only the stretches after each end of `r` are parsed again, until the offset
/// settles, and local search, which tries every rule in turn, takes time in the rules and their occurrences
/// instead of rules times the length of the script.
struct Parsed {
    /// Each body parsed with the other words, and for each word the bodies whose parse considers it.
    bodies: Vec<Vec<Sym>>,
    in_bodies: Vec<Vec<usize>>,
    /// The main script: (bytes, references), start of the last symbol and the symbol of the best parse to each
    /// position, the automaton's node there and how far back the words ending there reach.
    dp: Vec<(i64, u32)>,
    from: Vec<usize>,
    how: Vec<Sym>,
    node: Vec<usize>,
    reach: Vec<usize>,
    /// The longest word, and for each word the positions of the main script where it ends.
    longest: usize,
    ends: Vec<Vec<usize>>,
}

impl Parsed {
    fn new(g: &Grammar, ac: &Automaton, words: &[Vec<Sym>], wcost: &[i64], u: &[Sym]) -> Self {
        let n = words.len();
        let mut in_bodies = vec![Vec::new(); n];
        let bodies = (0..n)
            .map(|q| {
                let mut v = 0;
                for &x in &words[q] {
                    v = ac.step(v, x);
                    for w in ending_words(ac, words, v, words[q].len(), q) {
                        if in_bodies[w].last() != Some(&q) {
                            in_bodies[w].push(q);
                        }
                    }
                }
                parse(g, ac, words, wcost, &words[q], words[q].len(), q)
            })
            .collect();
        let m = u.len();
        let mut p = Parsed {
            bodies,
            in_bodies,
            dp: vec![(0, 0); m + 1],
            from: vec![0; m + 1],
            how: vec![0; m + 1],
            node: vec![0; m + 1],
            reach: vec![1; m + 1],
            longest: words.iter().map(Vec::len).max().unwrap_or(0).max(1),
            ends: vec![Vec::new(); n],
        };
        let mut v = 0;
        for j in 1..=m {
            v = ac.step(v, u[j - 1]);
            p.node[j] = v;
            for w in ending_words(ac, words, v, usize::MAX, NONE) {
                p.ends[w].push(j);
                p.reach[j] = p.reach[j].max(words[w].len());
            }
            let dp = &p.dp;
            let (d, r, f, h) = step_at(g, ac, words, |w| wcost[w], u, j, v, usize::MAX, NONE, |i| dp[i]);
            (p.dp[j], p.from[j], p.how[j]) = ((d, r), f, h);
        }
        p
    }

    /// The bodies and the main script parsed as [`parse`] would with `wcost`, which differs from the costs of
    /// these parses only for word `r`; body `r` is its expansion.
    fn with_dearer(
        &self,
        g: &Grammar,
        ac: &Automaton,
        words: &[Vec<Sym>],
        wcost: &[i64],
        u: &[Sym],
        r: usize,
    ) -> (Vec<Vec<Sym>>, Vec<Sym>) {
        let mut rules = self.bodies.clone();
        for &q in &self.in_bodies[r] {
            rules[q] = parse(g, ac, words, wcost, &words[q], words[q].len(), q);
        }
        rules[r] = words[r].clone();
        (rules, self.main_with_dearer(g, ac, words, wcost, u, r).0)
    }

    /// The main script's parse with `wcost`, and how many positions were parsed again: from each end of `r` on,
    /// until the offset from this parse is the same over the reach of the words ending at the next position.
    fn main_with_dearer(
        &self,
        g: &Grammar,
        ac: &Automaton,
        words: &[Vec<Sym>],
        wcost: &[i64],
        u: &[Sym],
        r: usize,
    ) -> (Vec<Sym>, usize) {
        let m = u.len();
        let ends = &self.ends[r];
        // the positions parsed again with where their last symbol starts and the symbol, and where the offset
        // changes: (position, offset)
        let mut redone: Vec<(usize, usize, Sym)> = Vec::new();
        let mut changes: Vec<(usize, (i64, i64))> = vec![(0, (0, 0))];
        let mut k = 0;
        let mut j = match ends.first() {
            Some(&e) => e,
            None => return (backtrack(m, |j| (self.from[j], self.how[j])), 0),
        };
        while j <= m {
            let last = changes.last().unwrap().0;
            let is_end = k < ends.len() && ends[k] == j;
            if is_end {
                k += 1;
            }
            if is_end || last + self.reach[j] > j {
                let at = |i: usize| {
                    let c = changes.partition_point(|&(p, _)| p <= i) - 1;
                    let (d, r) = self.dp[i];
                    let (dd, dr) = changes[c].1;
                    (d + dd, (r as i64 + dr) as u32)
                };
                let cost = |w: usize| wcost[w];
                let (d, rf, f, h) = step_at(g, ac, words, cost, u, j, self.node[j], usize::MAX, NONE, at);
                let offset = (d - self.dp[j].0, rf as i64 - self.dp[j].1 as i64);
                if offset != changes.last().unwrap().1 {
                    changes.push((j, offset));
                }
                redone.push((j, f, h));
                j += 1;
            } else if last + self.longest <= j {
                // nothing reaches back to the last change any more: on to the next end of r
                match ends.get(k) {
                    Some(&e) => j = e,
                    None => break,
                }
            } else {
                j += 1;
            }
        }
        let main = backtrack(m, |j| match redone.binary_search_by_key(&j, |x| x.0) {
            Ok(i) => (redone[i].1, redone[i].2),
            Err(_) => (self.from[j], self.how[j]),
        });
        (main, redone.len())
    }
}

/// Every rule body re-parsed with the other rules, and main parsed from `u` (main unrolled).
fn reparse(g: &Grammar, words: &[Vec<Sym>], wcost: &[i64], u: &[Sym], keep: Option<usize>) -> Grammar {
    let ac = Automaton::new(words);
    let rules =
        (0..g.rules.len())
            .map(|r| {
                if Some(r) == keep {
                    words[r].clone()
                } else {
                    parse(g, &ac, words, wcost, &words[r], words[r].len(), r)
                }
            })
            .collect();
    let main = parse(g, &ac, words, wcost, u, usize::MAX, NONE);
    let mut h = Grammar { t: g.t, tcost: g.tcost.clone(), rules, main };
    drop_unreachable(&mut h); // a word shadowed by a duplicate has a one-reference body: its rule becomes unused
    h
}

/// Re-parses with the current rules and removes rules that do not pay, for at most `rounds` rounds or until the
/// size stops falling; returns the smallest grammar seen.
pub fn mgp(g0: &Grammar, rounds: usize) -> Grammar {
    let mut best = g0.clone();
    let mut best_total = evaluate(&best).total;
    let mut g = g0.clone();
    let u = unrolled(&g);
    for _ in 0..rounds {
        drop_unreachable(&mut g);
        let e = evaluate(&g);
        let words = expansions(&g);
        let h = reparse(&g, &words, &e.refcost, &u, None);
        let eh = evaluate(&h);
        if eh.total < best_total {
            best_total = eh.total;
            best = h.clone();
        }
        // remove rules that do not pay, uses * (body - reference) <= body + header: at most the worst fifth per
        // round, since removing a rule lengthens the bodies that used it and makes them pay more
        let n = h.rules.len();
        let mut bad: Vec<(i64, usize)> = (0..n)
            .filter_map(|r| {
                let l = seq_bytes(&h, &h.rules[r], &eh.refcost);
                let d = eh.uses[r] * (l - eh.refcost[r]) - (l + 1 + compact_len(l as u64) as i64);
                (d <= 0).then_some((d, r))
            })
            .collect();
        bad.sort_unstable();
        let nk = bad.len().min((n / 5).max(1));
        if nk == 0 && eh.total >= e.total {
            break;
        }
        let mut kill = vec![false; n];
        for &(_, r) in &bad[..nk] {
            kill[r] = true;
        }
        g = inline_killed(&h, &kill);
        if nk == 0 {
            break;
        }
    }
    best
}

/// The grammar with the killed rules inlined into their users (the next parse may replace them with other words).
fn inline_killed(h: &Grammar, kill: &[bool]) -> Grammar {
    fn body(h: &Grammar, kill: &[bool], r: usize, memo: &mut Vec<Option<Vec<Sym>>>) {
        if memo[r].is_some() {
            return;
        }
        let mut o = Vec::new();
        for &x in &h.rules[r] {
            if h.is_rule(x) && kill[h.rule(x)] {
                body(h, kill, h.rule(x), memo);
                o.extend_from_slice(memo[h.rule(x)].as_ref().unwrap());
            } else {
                o.push(x);
            }
        }
        memo[r] = Some(o);
    }
    let n = h.rules.len();
    let mut memo = vec![None; n];
    let mut id = vec![usize::MAX; n];
    let mut rules = Vec::new();
    for r in 0..n {
        if !kill[r] {
            body(h, kill, r, &mut memo);
            id[r] = rules.len();
            rules.push(memo[r].clone().unwrap());
        }
    }
    let mut main = Vec::new();
    for &x in &h.main {
        if h.is_rule(x) && kill[h.rule(x)] {
            body(h, kill, h.rule(x), &mut memo);
            main.extend_from_slice(memo[h.rule(x)].as_ref().unwrap());
        } else {
            main.push(x);
        }
    }
    let mut k = Grammar { t: h.t, tcost: h.tcost.clone(), rules, main };
    let t = k.t;
    let fix = |s: &mut Vec<Sym>| {
        for x in s.iter_mut() {
            if *x as usize >= t {
                *x = (t + id[*x as usize - t]) as Sym;
            }
        }
    };
    for r in k.rules.iter_mut() {
        fix(r);
    }
    fix(&mut k.main);
    k
}

/// Local search over the set of words: drops one rule (its occurrences are re-parsed optimally with the other
/// words) and keeps the change if the exact size falls. Rules are tried least profitable first.
pub fn local_search(mut g: Grammar, sweeps: usize) -> Grammar {
    let u = unrolled(&g);
    let mut cur = evaluate(&g).total;
    for _ in 0..sweeps {
        let mut tried: HashSet<Vec<Sym>> = HashSet::new();
        let mut improved = false;
        loop {
            drop_unreachable(&mut g);
            let e = evaluate(&g);
            let words = expansions(&g);
            let mut cand: Vec<(i64, usize)> = (0..g.rules.len())
                .filter(|&r| !tried.contains(&words[r]))
                .map(|r| {
                    let l = seq_bytes(&g, &g.rules[r], &e.refcost);
                    (e.uses[r] * (l - e.refcost[r]) - (l + 1 + compact_len(l as u64) as i64), r)
                })
                .collect();
            if cand.is_empty() {
                break;
            }
            cand.sort_unstable();
            let ac = Automaton::new(&words);
            let parsed = Parsed::new(&g, &ac, &words, &e.refcost, &u);
            let mut accepted = false;
            for &(_, r) in &cand {
                tried.insert(words[r].clone());
                let mut wcost = e.refcost.clone();
                wcost[r] = 1 << 20; // banned
                let (rules, main) = parsed.with_dearer(&g, &ac, &words, &wcost, &u, r);
                let mut h = Grammar { t: g.t, tcost: g.tcost.clone(), rules, main };
                drop_unreachable(&mut h);
                let t = evaluate(&h).total;
                if t < cur {
                    cur = t;
                    g = h;
                    accepted = true;
                    improved = true;
                    break;
                }
            }
            if !accepted {
                break;
            }
        }
        // re-optimize the parse with the new costs
        let h = mgp(&g, 10);
        let t = evaluate(&h).total;
        if t < cur {
            cur = t;
            g = h;
            improved = true;
        }
        if !improved {
            break;
        }
    }
    g
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::irr::irr;

    /// A main script shaped like a generated verifier, without rules: steps from a few templates of opcodes, stack
    /// reads at depths that drift and vary a little, and constants. Terminals: 20 one-byte opcodes (18 and 19
    /// read the stack), 64 depths as two-byte pushes, 8 constants of 33 bytes.
    fn verifier_like(steps: usize) -> Grammar {
        let mut x = 0x9e37_79b9_7f4a_7c15u64;
        let mut below = |n: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x % n
        };
        let tcost: Vec<i64> = (0..92)
            .map(|t| {
                if t < 20 {
                    1
                } else if t < 84 {
                    2
                } else {
                    33
                }
            })
            .collect();
        // templates of opcodes, reads at a depth offset and constants; each step drifts and varies the depths
        let templates: Vec<Vec<(u8, u32)>> =
            (0..10).map(|_| (0..6 + below(10)).map(|_| (below(3) as u8, below(20) as u32)).collect()).collect();
        let mut main = Vec::new();
        for step in 0..steps {
            let base = (step / 40 % 30) as u32;
            for &(kind, v) in &templates[(step % 6 + below(2) as usize * 4) % templates.len()] {
                main.extend(match kind {
                    0 => vec![v % 18],
                    1 => vec![20 + base + v + if below(10) == 0 { below(4) as u32 } else { 0 }, 18 + v % 2],
                    _ => vec![84 + below(8) as u32],
                });
            }
        }
        Grammar { t: tcost.len(), tcost, rules: Vec::new(), main }
    }

    /// Making one word dearer gives the same parses as parsing anew, for every word, and parses again a small part
    /// of the main script: local search makes such a parse for every rule, and used to parse all of it each time.
    #[test]
    fn parses_with_a_dearer_word_as_anew() {
        let mut g = verifier_like(1500);
        irr(&mut g, 0, usize::MAX);
        let (e, words, u) = (evaluate(&g), expansions(&g), unrolled(&g));
        assert!(g.rules.len() > 253, "{} rules", g.rules.len());
        let ac = Automaton::new(&words);
        let parsed = Parsed::new(&g, &ac, &words, &e.refcost, &u);
        let mut redone = 0;
        for r in 0..g.rules.len() {
            let mut wcost = e.refcost.clone();
            wcost[r] = 1 << 20;
            let (bodies, main) = parsed.with_dearer(&g, &ac, &words, &wcost, &u, r);
            for (q, body) in bodies.iter().enumerate() {
                let anew = if q == r {
                    words[r].clone()
                } else {
                    parse(&g, &ac, &words, &wcost, &words[q], words[q].len(), q)
                };
                assert_eq!(body, &anew, "body {q} without {r}");
            }
            assert_eq!(main, parse(&g, &ac, &words, &wcost, &u, usize::MAX, NONE), "main without {r}");
            redone += parsed.main_with_dearer(&g, &ac, &words, &wcost, &u, r).1;
        }
        let whole = g.rules.len() * u.len();
        // 22,531 of 7,829,184 (352 rules, 22,242 positions)
        assert!(redone * 100 < whole, "{redone} of {whole} positions parsed again");
    }
}
