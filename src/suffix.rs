//! Suffix and LCP arrays (SA-IS, induced sorting, in linear time; Kasai).
//!
//! The suffix array of a text is unique, so how it is built does not change any result; it is built anew for every
//! macro that repeat replacement adds, which makes its speed matter on scripts that end with thousands of macros.

/// The suffixes of `s` in lexicographic order, by their start (a suffix that is a prefix of another comes first).
pub fn suffix_array(s: &[u32]) -> Vec<usize> {
    if s.is_empty() {
        return Vec::new();
    }
    assert!(s.len() < u32::MAX as usize, "text too long for 32-bit positions");
    let (mut text, k) = ranks(s);
    // a sentinel smaller than every symbol: SA-IS needs one, and it sorts first
    text.push(0);
    sais(&text, k).into_iter().skip(1).map(|p| p as usize).collect()
}

/// The symbols renamed to their ranks among the distinct symbols, from 1 -> (ranks, 1 + the largest rank).
fn ranks(s: &[u32]) -> (Vec<u32>, usize) {
    let max = s.iter().copied().max().unwrap() as usize;
    if max <= 2 * s.len() + (1 << 16) {
        // dense symbols: a table instead of a sort
        let mut rank = vec![0u32; max + 1];
        for &x in s {
            rank[x as usize] = 1;
        }
        let mut k = 0;
        for r in rank.iter_mut() {
            if *r != 0 {
                k += 1;
                *r = k;
            }
        }
        (s.iter().map(|&x| rank[x as usize]).collect(), k as usize + 1)
    } else {
        let mut vals = s.to_vec();
        vals.sort_unstable();
        vals.dedup();
        (s.iter().map(|x| vals.binary_search(x).unwrap() as u32 + 1).collect(), vals.len() + 1)
    }
}

const EMPTY: u32 = u32::MAX;

/// Suffix array of `s`, whose symbols are below `k` and whose last symbol is a 0 that occurs nowhere else.
fn sais(s: &[u32], k: usize) -> Vec<u32> {
    let n = s.len();
    if n == 1 {
        return vec![0];
    }
    // S-type suffixes are smaller than the next one; an LMS suffix is an S-type one after an L-type one
    let mut stype = vec![false; n];
    stype[n - 1] = true;
    for i in (0..n - 1).rev() {
        stype[i] = s[i] < s[i + 1] || (s[i] == s[i + 1] && stype[i + 1]);
    }
    let is_lms = |i: usize| i > 0 && stype[i] && !stype[i - 1];
    let mut count = vec![0u32; k];
    for &c in s {
        count[c as usize] += 1;
    }
    let lms: Vec<u32> = (1..n).filter(|&i| is_lms(i)).map(|i| i as u32).collect();
    // sort the LMS substrings by inducing from the LMS positions in text order
    let mut sa = vec![EMPTY; n];
    induce(s, &stype, &count, &lms, &mut sa);
    // name them, equal substrings alike, and sort the LMS suffixes by the string of names; the names go in the
    // free half of the array, at half the position (LMS positions are at least two apart)
    let mut sorted = 0;
    for i in 0..n {
        if is_lms(sa[i] as usize) {
            sa[sorted] = sa[i];
            sorted += 1;
        }
    }
    let (done, names_at) = sa.split_at_mut(sorted);
    names_at.fill(EMPTY);
    let mut names = 0u32;
    let mut prev = None;
    for &p in done.iter() {
        if prev.map_or(true, |q| !same_lms_substring(s, &stype, q, p as usize)) {
            names += 1;
        }
        names_at[p as usize / 2] = names - 1;
        prev = Some(p as usize);
    }
    let reduced: Vec<u32> = names_at.iter().copied().filter(|&x| x != EMPTY).collect();
    let order: Vec<u32> = if names as usize == lms.len() {
        let mut order = vec![0; lms.len()];
        for (i, &x) in reduced.iter().enumerate() {
            order[x as usize] = i as u32;
        }
        order
    } else {
        sais(&reduced, names as usize)
    };
    let sorted: Vec<u32> = order.iter().map(|&i| lms[i as usize]).collect();
    induce(s, &stype, &count, &sorted, &mut sa);
    sa
}

/// Induced sorting: the LMS positions `lms` at the ends of their buckets (in the given order), then the L-type
/// suffixes from left to right, then the S-type ones from right to left.
fn induce(s: &[u32], stype: &[bool], count: &[u32], lms: &[u32], sa: &mut [u32]) {
    let n = s.len();
    sa.fill(EMPTY);
    let mut end = bucket_ends(count);
    for &p in lms.iter().rev() {
        let c = s[p as usize] as usize;
        end[c] -= 1;
        sa[end[c] as usize] = p;
    }
    let mut start = bucket_starts(count);
    for i in 0..n {
        let j = sa[i];
        if j != EMPTY && j > 0 && !stype[j as usize - 1] {
            let c = s[j as usize - 1] as usize;
            sa[start[c] as usize] = j - 1;
            start[c] += 1;
        }
    }
    let mut end = bucket_ends(count);
    for i in (0..n).rev() {
        let j = sa[i];
        if j != EMPTY && j > 0 && stype[j as usize - 1] {
            let c = s[j as usize - 1] as usize;
            end[c] -= 1;
            sa[end[c] as usize] = j - 1;
        }
    }
}

fn bucket_starts(count: &[u32]) -> Vec<u32> {
    let mut sum = 0;
    count
        .iter()
        .map(|&c| {
            sum += c;
            sum - c
        })
        .collect()
}

fn bucket_ends(count: &[u32]) -> Vec<u32> {
    let mut sum = 0;
    count
        .iter()
        .map(|&c| {
            sum += c;
            sum
        })
        .collect()
}

/// Whether the LMS substrings at `a` and `b` (up to and including the next LMS position) are equal.
fn same_lms_substring(s: &[u32], stype: &[bool], a: usize, b: usize) -> bool {
    let n = s.len();
    let is_lms = |i: usize| i > 0 && stype[i] && !stype[i - 1];
    let mut i = 0;
    loop {
        if a + i == n || b + i == n || s[a + i] != s[b + i] || stype[a + i] != stype[b + i] {
            return false;
        }
        if i > 0 && (is_lms(a + i) || is_lms(b + i)) {
            return is_lms(a + i) && is_lms(b + i);
        }
        i += 1;
    }
}

/// `lcp[i]`: longest common prefix of the suffixes at `sa[i - 1]` and `sa[i]` (`lcp[0] = 0`).
pub fn lcp_array(s: &[u32], sa: &[usize]) -> Vec<usize> {
    let n = s.len();
    let mut rk = vec![0usize; n];
    for (i, &p) in sa.iter().enumerate() {
        rk[p] = i;
    }
    let mut lcp = vec![0usize; n];
    let mut h = 0;
    for i in 0..n {
        if rk[i] > 0 {
            let j = sa[rk[i] - 1];
            while i + h < n && j + h < n && s[i + h] == s[j + h] {
                h += 1;
            }
            lcp[rk[i]] = h;
            h = h.saturating_sub(1);
        } else {
            h = 0;
        }
    }
    lcp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive(s: &[u32]) -> Vec<usize> {
        let mut sa: Vec<usize> = (0..s.len()).collect();
        sa.sort_by(|&a, &b| s[a..].cmp(&s[b..]));
        sa
    }

    #[test]
    fn sorts_suffixes() {
        let s = [2, 1, 3, 1, 3, 1, 0];
        let sa = suffix_array(&s);
        assert_eq!(sa, naive(&s));
        let lcp = lcp_array(&s, &sa);
        for i in 1..s.len() {
            let (a, b) = (&s[sa[i - 1]..], &s[sa[i]..]);
            assert_eq!(lcp[i], a.iter().zip(b).take_while(|(x, y)| x == y).count());
        }
    }

    /// Runs, periodic texts, small and large alphabets (sparse symbols take the sorting path), and the recursion.
    #[test]
    fn sorts_suffixes_of_repetitive_texts() {
        let mut x = 0x2545_f491_4f6c_dd1du64;
        let mut next = |m: u64| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x % m) as u32
        };
        let mut texts: Vec<Vec<u32>> = vec![vec![5], vec![7; 50], [1, 2].repeat(40), [3, 1, 2, 1, 2].repeat(17)];
        for len in [2, 3, 10, 100, 1000] {
            for alphabet in [2, 3, 30, 5000] {
                texts.push((0..len).map(|_| next(alphabet)).collect());
                let word: Vec<u32> = (0..1 + len / 20).map(|_| next(alphabet)).collect();
                let mut periodic: Vec<u32> = word.repeat(20);
                periodic.truncate(len);
                for _ in 0..len / 50 {
                    let i = next(len as u64) as usize;
                    periodic[i] = next(alphabet);
                }
                texts.push(periodic);
            }
        }
        texts.push(vec![u32::MAX, 3, u32::MAX - 1, 3, u32::MAX, 3]);
        for s in &texts {
            assert_eq!(suffix_array(s), naive(s), "{s:?}");
        }
    }
}
