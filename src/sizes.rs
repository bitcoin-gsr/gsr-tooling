//! The sizes of values: how many bytes an item has and, as a number, how large it can be.
//!
//! Every term gets a [`Size`] from the opcode that makes it (`OP_SHA256` leaves 32 bytes, `OP_ADD` a number in
//! its shortest encoding, `OP_AND` an item as long as its longer operand), from what the program declares about
//! its inputs, and from the rules a script only passes: after `OP_EQUALVERIFY` both operands have one size, and
//! after `OP_SIZE <n> OP_EQUALVERIFY` the item has n bytes. A size holds in every run that passes. An opcode whose
//! operands cannot have the sizes it needs is one that always fails, which is reported ([`Wrong`]).
//!
//! The rules are those of the interpreter for Tapleaf 0xC2: numbers are unsigned and little-endian, of any
//! length and with any number of zero bytes at the end; arithmetic leaves the shortest encoding, where 0 is the
//! empty item; `OP_AND`, `OP_OR`, `OP_XOR`, `OP_INVERT` and the shifts leave their zero bytes in place; `OP_EQUAL`
//! compares bytes, and `OP_IF` takes only the empty item and `0x01`.

use std::cmp::Ordering;
use std::collections::{BTreeSet, HashMap};

use crate::symbolic::{Application, Term, TermId, Terms, BOOLEAN, OP_CAT, OP_IF};

/// The most bytes a stack item may have.
const MAX_ITEM: u32 = 4_000_000;
/// The longest input of `OP_RIPEMD160` and `OP_SHA1`.
const MAX_HASHED: u32 = 520;
/// Bounds of numbers are followed up to this many bytes; a larger number is known by its length only.
const MAX_BOUND: u32 = 128;
/// How often the sizes are computed again with what the rules added.
const PASSES: usize = 8;

/// An unsigned number of any size: its little-endian bytes without zero bytes at the end, as a script holds it
/// in its shortest encoding.
#[derive(Clone, Debug, Default, PartialEq, Eq, Hash)]
pub(crate) struct Num(Vec<u8>);

impl PartialOrd for Num {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Num {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.len().cmp(&other.0.len()).then_with(|| self.0.iter().rev().cmp(other.0.iter().rev()))
    }
}

impl Num {
    pub(crate) fn of_bytes(data: &[u8]) -> Num {
        let len = data.iter().rposition(|&b| b != 0).map_or(0, |i| i + 1);
        Num(data[..len].to_vec())
    }

    pub(crate) fn of(n: u64) -> Num {
        Num::of_bytes(&n.to_le_bytes())
    }

    /// A number in decimal.
    pub(crate) fn parse(digits: &str) -> Option<Num> {
        if digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        // each digit added to ten times the number so far
        let mut bytes: Vec<u8> = Vec::new();
        for digit in digits.bytes().map(|b| (b - b'0') as u32) {
            let mut carry = digit;
            for b in bytes.iter_mut() {
                carry += *b as u32 * 10;
                *b = carry as u8;
                carry >>= 8;
            }
            bytes.extend((carry > 0).then_some(carry as u8));
        }
        Some(Num(bytes))
    }

    pub(crate) fn len(&self) -> u32 {
        self.0.len() as u32
    }

    pub(crate) fn is_zero(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn bits(&self) -> u64 {
        self.0.last().map_or(0, |&b| self.0.len() as u64 * 8 - b.leading_zeros() as u64)
    }

    pub(crate) fn to_u64(&self) -> Option<u64> {
        (self.0.len() <= 8).then(|| self.0.iter().rev().fold(0, |n, &b| n << 8 | b as u64))
    }

    /// 256^bytes - 1: the largest number of that many bytes.
    pub(crate) fn largest(bytes: u32) -> Num {
        Num(vec![0xff; bytes as usize])
    }

    /// 2^bits - 1.
    pub(crate) fn ones(bits: u64) -> Num {
        let mut bytes = vec![0xff; (bits / 8) as usize];
        bytes.extend((bits % 8 > 0).then(|| (1u8 << (bits % 8)) - 1));
        Num(bytes)
    }

    pub(crate) fn add(&self, other: &Num) -> Num {
        let mut out = Vec::with_capacity(self.0.len().max(other.0.len()) + 1);
        let mut carry = 0u16;
        for i in 0..self.0.len().max(other.0.len()) {
            carry += *self.0.get(i).unwrap_or(&0) as u16 + *other.0.get(i).unwrap_or(&0) as u16;
            out.push(carry as u8);
            carry >>= 8;
        }
        out.extend((carry > 0).then_some(carry as u8));
        Num(out)
    }

    /// The number less one; zero stays zero.
    pub(crate) fn less_one(&self) -> Num {
        self.minus(&Num::of(1))
    }

    pub(crate) fn mul(&self, other: &Num) -> Num {
        let mut out = vec![0u8; self.0.len() + other.0.len()];
        for (i, &a) in self.0.iter().enumerate() {
            let mut carry = 0u32;
            for (j, &b) in other.0.iter().enumerate() {
                carry += out[i + j] as u32 + a as u32 * b as u32;
                out[i + j] = carry as u8;
                carry >>= 8;
            }
            out[i + other.0.len()] = carry as u8;
        }
        Num::of_bytes(&out)
    }

    pub(crate) fn shl(&self, bits: u64) -> Num {
        let mut out = vec![0u8; (bits / 8) as usize];
        let mut carry = 0u16;
        for &b in &self.0 {
            carry |= (b as u16) << (bits % 8);
            out.push(carry as u8);
            carry >>= 8;
        }
        out.push(carry as u8);
        Num::of_bytes(&out)
    }

    pub(crate) fn shr(&self, bits: u64) -> Num {
        let skip = (bits / 8).min(self.0.len() as u64) as usize;
        let rest = &self.0[skip..];
        let out: Vec<u8> = (0..rest.len())
            .map(|i| ((rest[i] as u16 | (*rest.get(i + 1).unwrap_or(&0) as u16) << 8) >> (bits % 8)) as u8)
            .collect();
        Num::of_bytes(&out)
    }

    /// The number less `other`, or zero where `other` is larger.
    pub(crate) fn minus(&self, other: &Num) -> Num {
        if self <= other {
            return Num::default();
        }
        let (mut out, mut borrow) = (self.0.clone(), 0i16);
        for (i, b) in out.iter_mut().enumerate() {
            let d = *b as i16 - *other.0.get(i).unwrap_or(&0) as i16 - borrow;
            (*b, borrow) = (d.rem_euclid(256) as u8, (d < 0) as i16);
        }
        Num::of_bytes(&out)
    }

    /// The quotient and the remainder by `by`, which is not zero.
    pub(crate) fn divided(&self, by: u64) -> (Num, u64) {
        let (mut out, mut rest) = (vec![0u8; self.0.len()], 0u128);
        for i in (0..self.0.len()).rev() {
            rest = rest << 8 | self.0[i] as u128;
            out[i] = (rest / by as u128) as u8;
            rest %= by as u128;
        }
        (Num::of_bytes(&out), rest as u64)
    }

    /// The quotient and the remainder by `by`, of any size, which is not zero: long division, bit by bit.
    pub(crate) fn divided_by(&self, by: &Num) -> (Num, Num) {
        if let Some(small) = by.to_u64() {
            let (quotient, rest) = self.divided(small);
            return (quotient, Num::of(rest));
        }
        let (mut quotient, mut rest) = (vec![0u8; self.0.len()], Num::default());
        for bit in (0..self.bits()).rev() {
            rest = rest.shl(1);
            if self.0[(bit / 8) as usize] >> (bit % 8) & 1 == 1 {
                rest = rest.add(&Num::of(1));
            }
            if rest >= *by {
                rest = rest.minus(by);
                quotient[(bit / 8) as usize] |= 1 << (bit % 8);
            }
        }
        (Num::of_bytes(&quotient), rest)
    }

    /// In decimal, or as `2^k` if it is that and long.
    pub(crate) fn show(&self) -> String {
        if let Some(n) = self.to_u64() {
            return n.to_string();
        }
        if self.less_one().bits() < self.bits() {
            return format!("2^{}", self.bits() - 1);
        }
        self.decimal()
    }

    /// Its `length` lowest bytes, the lowest first.
    pub(crate) fn low_bytes(&self, length: usize) -> Vec<u8> {
        (0..length).map(|i| *self.0.get(i).unwrap_or(&0)).collect()
    }

    /// In decimal.
    pub(crate) fn decimal(&self) -> String {
        if self.is_zero() {
            return "0".into();
        }
        let (mut rest, mut groups) = (self.clone(), Vec::new());
        while !rest.is_zero() {
            let (quotient, group) = rest.divided(1_000_000_000_000_000_000);
            groups.push(group);
            rest = quotient;
        }
        let mut text = groups.pop().map(|g| g.to_string()).unwrap_or_default();
        text.extend(groups.iter().rev().map(|g| format!("{g:018}")));
        text
    }
}

/// What is known of a value: its length in bytes and, read as a number, its range.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Size {
    /// The least and the most bytes.
    min: u32,
    max: u32,
    /// As a number it is at least `low` and at most `top`; without `top`, its length is all that bounds it.
    low: Num,
    top: Option<Num>,
    /// It is the shortest encoding of its number: it does not end in a zero byte.
    minimal: bool,
}

/// The least a number of this size can be, as a count.
fn least(size: &Size) -> u64 {
    size.low.to_u64().unwrap_or(u64::MAX)
}

/// The most a number of this size can be, as a count.
fn most(size: &Size) -> u64 {
    size.top.as_ref().and_then(Num::to_u64).unwrap_or(u64::MAX)
}

impl Size {
    /// Nothing is known.
    pub(crate) fn any() -> Size {
        Size { min: 0, max: MAX_ITEM, low: Num::default(), top: None, minimal: false }
    }

    fn of(data: &[u8]) -> Size {
        let (len, number) = (data.len().min(MAX_ITEM as usize) as u32, Num::of_bytes(data));
        let size =
            Size { min: len, max: len, low: number.clone(), top: Some(number), minimal: data.last() != Some(&0) };
        size.settled().unwrap_or_else(Size::any)
    }

    fn bytes(min: u32, max: u32) -> Size {
        Size { min, max, ..Size::any() }
    }

    /// A number in its shortest encoding, of at most `max` bytes.
    fn number(low: Num, top: Option<Num>, max: u32) -> Size {
        Size { min: 0, max, low, top, minimal: true }
    }

    /// Empty or `0x01`: what a comparison leaves, and what `OP_IF` takes.
    fn bit() -> Size {
        Size::number(Num::default(), Some(Num::of(1)), 1)
    }

    /// A size as a program declares it: `32` bytes, `16..32`, `..32` or `16..` bytes, or `<256` and `<2^64` for a
    /// number below that in its shortest encoding.
    pub(crate) fn parse(text: &str) -> Result<Size, String> {
        let wrong = || {
            format!(
                "{text} is not a size: bytes are `32`, `16..32` or `..32`, a number below a bound is `<256` or `<2^64`"
            )
        };
        let count = |t: &str| t.parse::<u32>().ok().filter(|&n| n <= MAX_ITEM && t.bytes().all(|b| b.is_ascii_digit()));
        let size = if let Some(bound) = text.strip_prefix('<') {
            let bound = match bound.split_once('^') {
                Some(("2", k)) => {
                    k.parse::<u64>().ok().filter(|&k| k <= 8 * MAX_BOUND as u64).map(|k| Num::of(1).shl(k))
                }
                Some(_) => None,
                None => Num::parse(bound),
            };
            let bound = bound.filter(|b| !b.is_zero()).ok_or_else(wrong)?;
            if bound.less_one().len() > MAX_BOUND {
                return Err(format!(
                    "{text}: bounds are followed up to 2^{}; declare the length instead",
                    8 * MAX_BOUND
                ));
            }
            Size::number(Num::default(), Some(bound.less_one()), MAX_ITEM)
        } else if let Some((min, max)) = text.split_once("..") {
            let min = if min.is_empty() { Some(0) } else { count(min) };
            let max = if max.is_empty() { Some(MAX_ITEM) } else { count(max) };
            Size::bytes(min.ok_or_else(wrong)?, max.ok_or_else(wrong)?)
        } else {
            let n = count(text).ok_or_else(wrong)?;
            Size::bytes(n, n)
        };
        size.settled().ok_or_else(wrong)
    }

    /// The size with what its parts say of each other, or nothing if no value has it.
    fn settled(mut self) -> Option<Size> {
        self.max = self.max.min(MAX_ITEM);
        // a number needs its bytes
        self.min = self.min.max(self.low.len());
        if self.low.len() > MAX_BOUND {
            self.low = Num::default();
        }
        if self.max <= MAX_BOUND && self.top.as_ref().map_or(true, |t| t.len() > self.max) {
            self.top = Some(Num::largest(self.max));
        }
        self.minimal |= self.max == 0;
        if self.minimal {
            if let Some(top) = &self.top {
                self.max = self.max.min(top.len());
            }
            // n bytes that do not end in zero are at least 256^(n-1)
            if (1..=MAX_BOUND).contains(&self.min) {
                self.low = self.low.max(Num::of(1).shl(8 * (self.min as u64 - 1)));
            }
        }
        self.top = self.top.filter(|t| t.len() <= MAX_BOUND);
        (self.min <= self.max && self.top.as_ref().map_or(true, |t| self.low <= *t)).then_some(self)
    }

    /// What holds of a value that has both sizes; nothing if none has.
    pub(crate) fn meet(&self, other: &Size) -> Option<Size> {
        let top = [&self.top, &other.top].into_iter().flatten().min().cloned();
        let size = Size {
            min: self.min.max(other.min),
            max: self.max.min(other.max),
            low: self.low.clone().max(other.low.clone()),
            top,
            minimal: self.minimal || other.minimal,
        };
        size.settled()
    }

    /// What holds of a value that has one of the sizes.
    fn join(&self, other: &Size) -> Size {
        let top = self.top.as_ref().zip(other.top.as_ref()).map(|(a, b)| a.max(b).clone());
        let size = Size {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
            low: self.low.clone().min(other.low.clone()),
            top,
            minimal: self.minimal && other.minimal,
        };
        size.settled().unwrap_or_else(Size::any)
    }

    /// The size, as a number from `low` to `top`.
    fn numbers(&self, low: &Num, top: Option<&Num>) -> Option<Size> {
        self.meet(&Size { low: low.clone(), top: top.cloned(), ..Size::any() })
    }

    /// The size, with `min` to `max` bytes.
    fn lengths(&self, min: u64, max: u64) -> Option<Size> {
        let bytes = |n: u64| n.min(MAX_ITEM as u64) as u32;
        (min <= MAX_ITEM as u64).then(|| self.meet(&Size::bytes(bytes(min), bytes(max))))?
    }

    /// The most bytes a value of this size has, if anything bounds its length.
    pub(crate) fn most_bytes(&self) -> Option<u32> {
        (self.max < MAX_ITEM).then_some(self.max)
    }

    /// Whether every value of this size has the size `declared`.
    pub(crate) fn within(&self, declared: &Size) -> bool {
        self.min >= declared.min
            && self.max <= declared.max
            && self.low >= declared.low
            && declared.top.as_ref().map_or(true, |d| self.top.as_ref().is_some_and(|t| t <= d))
            && (self.minimal || !declared.minimal)
    }

    /// The size in words: `32 bytes`, `0 to 8 bytes`, `a number below 256`, `0 or 1`.
    pub(crate) fn show(&self) -> String {
        if self.max == 0 {
            return "empty".into();
        }
        let plural = |n: u32| if n == 1 { "byte" } else { "bytes" };
        let bytes = match (self.min, self.max) {
            (0, MAX_ITEM) => "of any length".to_string(),
            (min, MAX_ITEM) => format!("{min} {} or more", plural(min)),
            (min, max) if min == max => format!("{max} {}", plural(max)),
            (min, max) => format!("{min} to {max} bytes"),
        };
        let Some(top) = &self.top else {
            return bytes + if self.minimal { ", a number without zero bytes at its end" } else { "" };
        };
        if self.minimal {
            return match (self.low.to_u64(), top.to_u64()) {
                (Some(0), Some(1)) => "0 or 1".into(),
                (_, Some(n)) if self.low == *top => format!("the number {n}"),
                _ if self.low == *top => bytes,
                (Some(0), _) => format!("a number below {}", top.add(&Num::of(1)).show()),
                _ => format!("a number from {} to {}", self.low.show(), top.show()),
            };
        }
        // a bound that the length does not give
        match top.len() < self.max || (self.max <= MAX_BOUND && *top < Num::largest(self.max)) {
            true if top.is_zero() => format!("{bytes}, all zero"),
            true => format!("{bytes}, as a number at most {}", top.show()),
            false => bytes,
        }
    }
}

/// The size of what `op` leaves for operands of the sizes `a`, bottom to top. Every result of an opcode that
/// leaves several (a computed `OP_ROLL`) has it.
fn made(op: u8, a: &[&Size]) -> Size {
    let one = Num::of(1);
    let both = |x: &Size, y: &Size, f: &dyn Fn(&Num, &Num) -> Num| Some(f(x.top.as_ref()?, y.top.as_ref()?));
    let either = |x: &Size, y: &Size| [&x.top, &y.top].into_iter().flatten().min().cloned();
    let size = match (op, a) {
        (OP_CAT, parts) => {
            let sum = |f: fn(&&Size) -> u32| parts.iter().map(f).fold(0u32, u32::saturating_add);
            let minimal = parts.last().is_some_and(|last| last.minimal && last.min > 0);
            Size { min: sum(|p| p.min), max: sum(|p| p.max), minimal, ..Size::any() }
        }
        // OP_SUBSTR: from `begin`, at most `size` bytes of what is there
        (0x7f, [s, begin, size]) => {
            let room = |len: u32, begin: u64| len - begin.min(len as u64) as u32;
            let (min, max) = (room(s.min, most(begin)), room(s.max, least(begin)));
            let (min, max) = (least(size).min(min as u64) as u32, most(size).min(max as u64) as u32);
            Size { min, max, top: s.top.clone(), ..Size::any() }
        }
        // OP_LEFT, OP_RIGHT: the first or the last `size` bytes, or all there are
        (0x80 | 0x81, [s, size]) if least(size) >= s.max as u64 => (*s).clone(),
        (0x80 | 0x81, [s, size]) => {
            let (min, max) = (least(size).min(s.min as u64) as u32, most(size).min(s.max as u64) as u32);
            Size { min, max, top: s.top.clone(), minimal: op == 0x81 && s.minimal, ..Size::any() }
        }
        (0x82, [s]) => Size::number(Num::of(s.min as u64), Some(Num::of(s.max as u64)), 4),
        // OP_INVERT, OP_BYTEREV
        (0x83 | 0xcf, [s]) => Size::bytes(s.min, s.max),
        // OP_AND, OP_OR, OP_XOR: as long as the longer operand, the shorter filled up with zero bytes
        (0x84..=0x86, [x, y]) => {
            let (min, max) = (x.min.max(y.min), x.max.max(y.max));
            let bits = both(x, y, &|a, b| Num::ones(a.bits().max(b.bits())));
            // the last byte of a longer operand stays as it is, except under OP_AND
            let longer = (x.min > y.max && x.minimal) || (y.min > x.max && y.minimal);
            match op {
                0x84 => Size { min, max, top: either(x, y), ..Size::any() },
                0x85 => {
                    let (low, minimal) = (x.low.clone().max(y.low.clone()), longer || (x.minimal && y.minimal));
                    Size { min, max, low, top: bits, minimal }
                }
                _ => Size { min, max, top: bits, minimal: longer, ..Size::any() },
            }
        }
        (op, _) if BOOLEAN.contains(&op) => Size::bit(),
        // OP_1ADD, OP_1SUB, OP_2MUL, OP_2DIV
        (0x8b, [x]) => Size::number(x.low.add(&one), x.top.as_ref().map(|t| t.add(&one)), x.max.saturating_add(1)),
        (0x8c, [x]) => Size::number(x.low.less_one(), x.top.as_ref().map(Num::less_one), x.max),
        (0x8d, [x]) => Size::number(x.low.shl(1), x.top.as_ref().map(|t| t.shl(1)), x.max.saturating_add(1)),
        (0x8e, [x]) => Size::number(x.low.shr(1), x.top.as_ref().map(|t| t.shr(1)), x.max),
        // OP_ADD, OP_SUB, OP_MUL
        (0x93, [x, y]) => {
            Size::number(x.low.add(&y.low), both(x, y, &|a, b| a.add(b)), x.max.max(y.max).saturating_add(1))
        }
        (0x94, [x, y]) => {
            let low = y.top.as_ref().map_or(Num::default(), |t| x.low.minus(t));
            Size::number(low, x.top.as_ref().map(|t| t.minus(&y.low)), x.max)
        }
        (0x95, [x, y]) => Size::number(x.low.mul(&y.low), both(x, y, &|a, b| a.mul(b)), x.max.saturating_add(y.max)),
        // OP_DIV: the divisor is at least its lower bound, or the power of two below that
        (0x96, [x, y]) => {
            let top = x.top.as_ref().map(|t| match y.low.to_u64() {
                Some(by) if by > 0 => t.divided(by).0,
                _ => t.shr(y.low.bits().saturating_sub(1)),
            });
            let low = y.top.as_ref().map_or(Num::default(), |t| x.low.shr(t.bits()));
            Size::number(low, top, x.max)
        }
        // OP_MOD: below the divisor, and the dividend itself where that is smaller
        (0x97, [x, y]) => {
            let below = y.top.as_ref().map(Num::less_one);
            let top = [&x.top, &below].into_iter().flatten().min().cloned();
            let small = x.top.as_ref().is_some_and(|t| *t < y.low);
            Size::number(if small { x.low.clone() } else { Num::default() }, top, x.max.min(y.max))
        }
        // OP_LSHIFT: longer by the bytes of the shift, rounded up
        (0x98, [x, bits]) => {
            let up = |bits: u64| x_bytes(bits.saturating_add(7) / 8);
            let by = most(bits).min(8 * MAX_BOUND as u64 + 1);
            Size {
                min: x.min.saturating_add(up(least(bits))),
                max: x.max.saturating_add(up(most(bits))),
                low: x.low.shl(least(bits).min(8 * MAX_BOUND as u64)),
                top: x.top.as_ref().map(|t| t.shl(by)),
                minimal: false,
            }
        }
        // OP_RSHIFT: shorter by the whole bytes of the shift
        (0x99, [x, bits]) => {
            let left = |len: u32, bits: u64| len - (bits / 8).min(len as u64) as u32;
            Size {
                min: left(x.min, most(bits)),
                max: left(x.max, least(bits)),
                low: bits.top.as_ref().and_then(Num::to_u64).map_or(Num::default(), |b| x.low.shr(b)),
                top: x.top.as_ref().map(|t| t.shr(least(bits))),
                minimal: false,
            }
        }
        // OP_MIN, OP_MAX
        (0xa3, [x, y]) => Size::number(x.low.clone().min(y.low.clone()), either(x, y), x.max.min(y.max)),
        (0xa4, [x, y]) => {
            let top = both(x, y, &|a, b| a.max(b).clone());
            Size::number(x.low.clone().max(y.low.clone()), top, x.max.max(y.max))
        }
        // OP_RIPEMD160, OP_SHA1, OP_HASH160; OP_SHA256, OP_HASH256, OP_TWEAKADD
        (0xa6 | 0xa7 | 0xa9, [_]) => Size::bytes(20, 20),
        (0xa8 | 0xaa, [_]) | (0xbe, [_, _]) => Size::bytes(32, 32),
        // OP_CHECKSIGADD
        (0xba, [_, n, _]) => Size::number(n.low.clone(), n.top.as_ref().map(|t| t.add(&one)), n.max.saturating_add(1)),
        // OP_PICK, OP_ROLL with a computed index: one of the items it can reach
        (0x79 | 0x7a, [_, first, rest @ ..]) => rest.iter().fold((*first).clone(), |all, item| all.join(item)),
        _ => Size::any(),
    };
    size.settled().unwrap_or_else(Size::any)
}

fn x_bytes(n: u64) -> u32 {
    n.min(MAX_ITEM as u64) as u32
}

/// An opcode that cannot pass, with why.
pub(crate) struct Wrong {
    /// The opcode and its operands.
    pub(crate) at: (u8, Vec<TermId>),
    pub(crate) message: String,
}

/// What a pass over the rules works with: the sizes so far, and what the rules add to them.
struct Rules<'a> {
    terms: &'a Terms,
    of: &'a [Size],
    name: &'a dyn Fn(TermId) -> String,
    facts: &'a mut HashMap<TermId, (Size, Option<usize>)>,
    learned: bool,
    /// The rule at hand: its number, its name, and whether it holds in every run.
    rule: usize,
    op: String,
    always: bool,
}

impl<'a> Rules<'a> {
    fn size(&self, t: TermId) -> &'a Size {
        &self.of[t as usize]
    }

    fn sized(&self, t: TermId) -> String {
        let size = self.size(t);
        match self.terms.get(t) {
            // a constant is named by its number already
            Term::Const(_) => format!("{} is {}", (self.name)(t), Size::bytes(size.min, size.max).show()),
            _ => format!("{} is {}", (self.name)(t), size.show()),
        }
    }

    /// `t` has `size` where the rule passes; without a size, the rule never does.
    fn learn(&mut self, t: TermId, size: Option<Size>, others: &[TermId]) -> Result<(), String> {
        let Some(size) = size else {
            let all: Vec<String> = [t].iter().chain(others).map(|&t| self.sized(t)).collect();
            return Err(format!("{} always fails: {}", self.op, all.join(" and ")));
        };
        if self.always && size != *self.size(t) {
            self.facts.insert(t, (size, Some(self.rule)));
            self.learned = true;
        }
        Ok(())
    }

    /// The two are the same bytes.
    fn same(&mut self, a: TermId, b: TermId) -> Result<(), String> {
        let both = self.size(a).meet(self.size(b));
        self.learn(a, both.clone(), &[b])?;
        self.learn(b, both, &[a])
    }

    /// `a` is at most `b`, or below it.
    fn ordered(&mut self, a: TermId, b: TermId, below: bool) -> Result<(), String> {
        let (x, y) = (self.size(a), self.size(b));
        let step = if below { Num::of(1) } else { Num::default() };
        let top = y.top.as_ref().map(|t| t.minus(&step));
        let small = match below && y.top.as_ref().is_some_and(Num::is_zero) {
            true => None,
            false => x.numbers(&x.low, top.as_ref()),
        };
        let large = y.numbers(&x.low.add(&step), y.top.as_ref());
        self.learn(a, small, &[b])?;
        self.learn(b, large, &[a])
    }

    fn not_zero(&mut self, t: TermId) -> Result<(), String> {
        let size = self.size(t);
        self.learn(t, size.numbers(&Num::of(1), size.top.as_ref()), &[])
    }

    /// What the opcode `op` passing on `args` says of them.
    fn rule(&mut self, op: u8, args: &[TermId]) -> Result<(), String> {
        match (op, args) {
            // OP_EQUALVERIFY
            (0x88, &[a, b]) => self.same(a, b),
            // OP_NUMEQUALVERIFY: one number
            (0x9d, &[a, b]) => {
                self.ordered(a, b, false)?;
                self.ordered(b, a, false)
            }
            // OP_VERIFY, on a comparison or on any value
            (0x69, &[t]) => {
                let terms = self.terms;
                match terms.get(t) {
                    Term::App { op: 0x87, args, .. } => self.same(args[0], args[1])?,
                    Term::App { op: 0x9c, args, .. } => self.rule(0x9d, args)?,
                    Term::App { op: 0x9f, args, .. } => self.ordered(args[0], args[1], true)?,
                    Term::App { op: 0xa0, args, .. } => self.ordered(args[1], args[0], true)?,
                    Term::App { op: 0xa1, args, .. } => self.ordered(args[0], args[1], false)?,
                    Term::App { op: 0xa2, args, .. } => self.ordered(args[1], args[0], false)?,
                    Term::App { op: 0xa5, args, .. } => {
                        self.ordered(args[1], args[0], false)?;
                        self.ordered(args[0], args[2], true)?;
                    }
                    _ => {}
                }
                self.not_zero(t)
            }
            (OP_IF, &[cond]) => {
                let size = self.size(cond);
                if size.min > 0 {
                    return Err(format!(
                        "the condition {} is never empty: it is {}. OP_IF takes the empty item as false and fails on \
                         zero bytes; `0NOTEQUAL` turns them into it",
                        (self.name)(cond),
                        size.show()
                    ));
                }
                if size.meet(&Size::of(&[1])).is_none() {
                    return Err(format!("the condition {}: it is never 1", self.sized(cond)));
                }
                self.learn(cond, size.meet(&Size::bit()), &[])
            }
            // OP_SUB, OP_1SUB: nothing below zero
            (0x94, &[a, b]) => self.ordered(b, a, false),
            (0x8c, &[a]) => self.not_zero(a),
            // OP_DIV, OP_MOD
            (0x96 | 0x97, &[_, b]) => self.not_zero(b),
            // OP_RIPEMD160, OP_SHA1
            (0xa6 | 0xa7, &[t]) => self.learn(t, self.size(t).lengths(0, MAX_HASHED as u64), &[]),
            // OP_TWEAKADD
            (0xbe, &[tweak, key]) => {
                self.learn(tweak, self.size(tweak).lengths(32, 32), &[])?;
                self.learn(key, self.size(key).lengths(32, 32), &[])
            }
            // OP_EQUAL that is 0 whatever the values
            (0x87, &[a, b]) if self.size(a).meet(self.size(b)).is_none() => {
                Err(format!("EQUAL is never true: {} and {}", self.sized(a), self.sized(b)))
            }
            (OP_CAT, parts) if parts.iter().map(|&p| self.size(p).min as u64).sum::<u64>() > MAX_ITEM as u64 => {
                Err(format!("CAT always fails: its result has more than {MAX_ITEM} bytes"))
            }
            _ => Ok(()),
        }
    }
}

/// The size of every term of `terms`, by its id: from the opcodes, from the sizes `given` for inputs, and from
/// the opcodes the program applies (`applications`), which all pass in a run that passes. `name` names a term
/// in messages.
pub(crate) fn sizes(
    terms: &Terms,
    given: &HashMap<TermId, Size>,
    applications: &BTreeSet<Application>,
    name: &dyn Fn(TermId) -> String,
) -> Result<Vec<Size>, Wrong> {
    let rules: Vec<&Application> = applications.iter().collect();
    let mut facts: HashMap<TermId, (Size, Option<usize>)> =
        given.iter().map(|(&t, size)| (t, (size.clone(), None))).collect();
    let op_name = |op: u8| {
        let name = crate::opcodes::Opcode::from_u8(op).name();
        name.strip_prefix("OP_").unwrap_or(name).to_string()
    };
    let mut of: Vec<Size> = Vec::new();
    for _ in 0..PASSES {
        of.clear();
        for id in 0..terms.len() as TermId {
            let size = match terms.get(id) {
                Term::Input(_) => Size::any(),
                Term::Const(data) => Size::of(data),
                Term::App { op, args, .. } => made(*op, &args.iter().map(|&a| &of[a as usize]).collect::<Vec<_>>()),
                Term::Select { then, other, .. } => of[*then as usize].join(&of[*other as usize]),
                Term::Items(items) => {
                    let mut sizes = items.iter().map(|&i| of[i as usize].clone());
                    let first = sizes.next().expect("an item");
                    sizes.fold(first, |all, size| all.join(&size))
                }
            };
            let size = match facts.get(&id) {
                None => size,
                Some((fact, rule)) => match (size.meet(fact), rule) {
                    (Some(both), _) => both,
                    (None, Some(rule)) => {
                        let (op, args, _) = rules[*rule];
                        let message = format!(
                            "{} always fails: {} is {}, not {}",
                            op_name(*op),
                            name(id),
                            size.show(),
                            fact.show()
                        );
                        return Err(Wrong { at: (*op, args.clone()), message });
                    }
                    // a size that is given for a value the opcodes say more about
                    (None, None) => size,
                },
            };
            of.push(size);
        }
        let mut pass = Rules {
            terms,
            of: &of,
            name,
            facts: &mut facts,
            learned: false,
            rule: 0,
            op: String::new(),
            always: false,
        };
        for (rule, (op, args, guard)) in rules.iter().enumerate() {
            (pass.rule, pass.op, pass.always) = (rule, op_name(*op), guard.is_empty());
            pass.rule(*op, args).map_err(|message| Wrong { at: (*op, args.clone()), message })?;
        }
        // a length that a rule fixes is the length of the item
        for id in 0..terms.len() as TermId {
            let (Term::App { op: 0x82, args, .. }, Some((_, rule))) = (terms.get(id), pass.facts.get(&id)) else {
                continue;
            };
            let (item, rule, length) = (args[0], *rule, &of[id as usize]);
            let size = of[item as usize].lengths(least(length), most(length));
            if let Some(size) = size.filter(|size| *size != of[item as usize]) {
                pass.facts.insert(item, (size, rule));
                pass.learned = true;
            }
        }
        if !pass.learned {
            break;
        }
    }
    Ok(of)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn holds(size: &Size, value: &[u8]) -> bool {
        let number = Num::of_bytes(value);
        (size.min..=size.max).contains(&(value.len() as u32))
            && size.low <= number
            && size.top.as_ref().map_or(true, |top| number <= *top)
            && (!size.minimal || value.last() != Some(&0))
    }

    /// What the interpreter leaves for `op` on the items `a`, bottom to top; nothing where it fails, or for a
    /// shift or a divisor too large for this test.
    fn run(op: u8, a: &[Vec<u8>]) -> Option<Vec<u8>> {
        let number = |v: &Vec<u8>| Num::of_bytes(v);
        let clamped = |v: &Vec<u8>, max: usize| number(v).to_u64().map_or(max, |n| n.min(max as u64) as usize);
        let bit = |b: bool| if b { vec![1] } else { vec![] };
        let len = a[0].len();
        Some(match op {
            OP_CAT => a.concat(),
            0x7f => {
                let begin = clamped(&a[1], len);
                a[0][begin..begin + clamped(&a[2], len - begin)].to_vec()
            }
            0x80 => a[0][..clamped(&a[1], len)].to_vec(),
            0x81 => a[0][len - clamped(&a[1], len)..].to_vec(),
            0x82 => Num::of(len as u64).0,
            0x83 => a[0].iter().map(|b| !b).collect(),
            0xcf => a[0].iter().rev().copied().collect(),
            0x84..=0x86 => {
                let at = |v: &Vec<u8>, i: usize| *v.get(i).unwrap_or(&0);
                let each = |i: usize| match op {
                    0x84 => at(&a[0], i) & at(&a[1], i),
                    0x85 => at(&a[0], i) | at(&a[1], i),
                    _ => at(&a[0], i) ^ at(&a[1], i),
                };
                (0..len.max(a[1].len())).map(each).collect()
            }
            0x8b => number(&a[0]).add(&Num::of(1)).0,
            0x8c => (!number(&a[0]).is_zero()).then(|| number(&a[0]).less_one().0)?,
            0x8d => number(&a[0]).shl(1).0,
            0x8e => number(&a[0]).shr(1).0,
            0x93 => number(&a[0]).add(&number(&a[1])).0,
            0x94 => (number(&a[1]) <= number(&a[0])).then(|| number(&a[0]).minus(&number(&a[1])).0)?,
            0x95 => number(&a[0]).mul(&number(&a[1])).0,
            0x96 | 0x97 => {
                let (quotient, rest) = number(&a[0]).divided(number(&a[1]).to_u64().filter(|&by| by > 0)?);
                if op == 0x96 {
                    quotient.0
                } else {
                    Num::of(rest).0
                }
            }
            0x98 => {
                let bits = number(&a[1]).to_u64().filter(|&bits| bits <= 80)?;
                let mut bytes = number(&a[0]).shl(bits).0;
                bytes.resize(len + (bits as usize).div_ceil(8), 0);
                bytes
            }
            0x99 => {
                let bits = number(&a[1]).to_u64().unwrap_or(u64::MAX).min(8 * len as u64);
                let mut bytes = number(&a[0]).shr(bits).0;
                bytes.resize(len - bits as usize / 8, 0);
                bytes
            }
            0xa3 => number(&a[0]).min(number(&a[1])).0,
            0xa4 => number(&a[0]).max(number(&a[1])).0,
            0x87 => bit(a[0] == a[1]),
            0x91 => bit(number(&a[0]).is_zero()),
            0x9c => bit(number(&a[0]) == number(&a[1])),
            0x92 => bit(!number(&a[0]).is_zero()),
            0x9a => bit(!number(&a[0]).is_zero() && !number(&a[1]).is_zero()),
            0x9b => bit(!number(&a[0]).is_zero() || !number(&a[1]).is_zero()),
            0x9e => bit(number(&a[0]) != number(&a[1])),
            0x9f => bit(number(&a[0]) < number(&a[1])),
            0xa0 => bit(number(&a[0]) > number(&a[1])),
            0xa1 => bit(number(&a[0]) <= number(&a[1])),
            0xa2 => bit(number(&a[0]) >= number(&a[1])),
            0xa5 => bit(number(&a[1]) <= number(&a[0]) && number(&a[0]) < number(&a[2])),
            _ => return None,
        })
    }

    /// The opcodes [`run`] knows, each with the number of items it takes.
    const MODELLED: [(u8, usize); 35] = [
        (OP_CAT, 2),
        (0x7f, 3),
        (0x80, 2),
        (0x81, 2),
        (0x82, 1),
        (0x83, 1),
        (0xcf, 1),
        (0x84, 2),
        (0x85, 2),
        (0x86, 2),
        (0x8b, 1),
        (0x8c, 1),
        (0x8d, 1),
        (0x8e, 1),
        (0x93, 2),
        (0x94, 2),
        (0x95, 2),
        (0x96, 2),
        (0x97, 2),
        (0x98, 2),
        (0x99, 2),
        (0xa3, 2),
        (0xa4, 2),
        (0x87, 2),
        (0x91, 1),
        (0x9f, 2),
        (0xa5, 3),
        (0x9c, 2),
        (0x92, 1),
        (0x9a, 2),
        (0x9b, 2),
        (0x9e, 2),
        (0xa0, 2),
        (0xa1, 2),
        (0xa2, 2),
    ];

    /// The size [`made`] gives holds of what the opcode leaves, for operands that have the sizes it was given.
    #[test]
    fn sizes_hold_of_values() {
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let mut random = move |n: u64| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 33) % n
        };
        let mut ran = 0;
        for _ in 0..400_000 {
            let value = |random: &mut dyn FnMut(u64) -> u64| {
                let mut bytes: Vec<u8> = (0..random(5)).map(|_| random(256) as u8).collect();
                match random(6) {
                    0 => bytes.push(0),
                    1 => bytes = vec![random(20) as u8],
                    2 => bytes = vec![random(3) as u8; random(3) as usize],
                    _ => {}
                }
                bytes
            };
            let (op, arity) = MODELLED[random(MODELLED.len() as u64) as usize];
            let values: Vec<Vec<u8>> = (0..arity).map(|_| value(&mut random)).collect();
            // each operand as itself, as one of two values, as a number of its length or as anything
            let sizes: Vec<Size> = values
                .iter()
                .map(|v| match random(4) {
                    0 => Size::of(v),
                    1 => Size::of(v).join(&Size::of(&value(&mut random))),
                    2 => Size::bytes(0, v.len() as u32).settled().unwrap(),
                    _ => Size::any(),
                })
                .collect();
            for (size, v) in sizes.iter().zip(&values) {
                assert!(holds(size, v), "{size:?} {v:?}");
                let both = size.meet(&Size::of(v)).expect("a value has both sizes");
                assert!(holds(&both, v), "{both:?} {v:?}");
            }
            let Some(left) = run(op, &values) else { continue };
            let size = made(op, &sizes.iter().collect::<Vec<_>>());
            assert!(holds(&size, &left), "{op:#x} on {values:?} of {sizes:?} leaves {left:?}, not {size:?}");
            ran += 1;
        }
        assert!(ran > 300_000);
    }

    /// Bitcoin Core's interpreter runs the opcodes as [`run`] does, and what it leaves has the size [`made`]
    /// gives. So the test above is about the consensus code, and not only about what this crate takes it for.
    #[test]
    #[ignore = "needs GSR_BITCOIN_UTIL"]
    fn consensus_runs_the_opcodes_alike() {
        use crate::evalscript::{each, Core, Random};
        let core = Core::new();
        let mut random = Random::new(1);
        // the hashes, which have no model here: only their size is compared
        let hashes = [(0xa6, 1), (0xa7, 1), (0xa8, 1), (0xa9, 1), (0xaa, 1)];
        let opcodes: Vec<(u8, usize)> = MODELLED.into_iter().chain(hashes).collect();
        let cases: Vec<(u8, Vec<Vec<u8>>, Vec<Size>)> = (0..12_000)
            .map(|_| {
                let (op, arity) = opcodes[random.below(opcodes.len())];
                let values: Vec<Vec<u8>> = (0..arity).map(|_| random.item()).collect();
                let sizes = values.iter().map(|v| match random.below(3) {
                    0 => Size::of(v),
                    1 => Size::bytes(0, v.len() as u32).settled().unwrap(),
                    _ => Size::any(),
                });
                (op, values.clone(), sizes.collect())
            })
            .collect();
        let left = each(&cases, |(op, values, _)| core.run(&[*op], values));
        let (mut passed, mut failed) = (0, 0);
        for ((op, values, sizes), left) in cases.iter().zip(left) {
            let case = format!("{op:#x} on {values:x?}");
            // where the interpreter fails: nothing below zero, no division by zero, no item above the limit
            let number = |i: usize| Num::of_bytes(&values[i]);
            let bits = |len: usize| number(1).to_u64().map_or(u64::MAX, |bits| bits.saturating_add(8 * len as u64));
            let fails = match op {
                0x8c => number(0).is_zero(),
                0x94 => number(0) < number(1),
                0x96 | 0x97 => number(1).is_zero(),
                0x98 => bits(values[0].len()) > 8 * MAX_ITEM as u64,
                _ => false,
            };
            assert_eq!(left.is_err(), fails, "{case}: {left:?}");
            let Ok(mut left) = left else {
                failed += 1;
                continue;
            };
            let result = left.pop().expect("an item");
            // OP_SIZE keeps its item
            assert_eq!(left, if *op == 0x82 { values.clone() } else { Vec::new() }, "{case}");
            if let Some(modelled) = run(*op, values) {
                assert_eq!(result, modelled, "{case}");
            }
            let size = made(*op, &sizes.iter().collect::<Vec<_>>());
            assert!(holds(&size, &result), "{case} of {sizes:?} leaves {result:x?}, not {size:?}");
            passed += 1;
        }
        assert!(passed > 10_000 && failed > 100, "{passed} {failed}");
    }

    /// The rules the sizes learn from are the interpreter's: where a script only passes on some values, it is
    /// on the values [`Rules`] takes it to be.
    #[test]
    #[ignore = "needs GSR_BITCOIN_UTIL"]
    fn consensus_has_the_rules() {
        use crate::evalscript::Core;
        let core = Core::new();
        let passes = |script: &[u8], stack: &[&[u8]]| {
            core.run(script, &stack.iter().map(|item| item.to_vec()).collect::<Vec<_>>()).is_ok()
        };
        // OP_VERIFY passes on a number that is not zero, however long
        for (item, pass) in
            [(&[][..], false), (&[0], false), (&[0, 0], false), (&[1], true), (&[0, 1], true), (&[0x80], true)]
        {
            assert_eq!(passes(&[0x69], &[item]), pass, "VERIFY on {item:x?}");
        }
        // OP_IF and OP_NOTIF take the empty item and 1, nothing else
        for (item, pass) in
            [(&[][..], true), (&[1], true), (&[0], false), (&[2], false), (&[1, 0], false), (&[0, 0], false)]
        {
            assert_eq!(passes(&[0x63, 0x68], &[item]), pass, "IF on {item:x?}");
            assert_eq!(passes(&[0x64, 0x68], &[item]), pass, "NOTIF on {item:x?}");
        }
        // OP_EQUALVERIFY compares bytes, OP_NUMEQUALVERIFY numbers
        assert!(passes(&[0x88], &[&[1], &[1]]) && !passes(&[0x88], &[&[1], &[1, 0]]));
        assert!(passes(&[0x9d], &[&[1], &[1, 0]]) && !passes(&[0x9d], &[&[1], &[2]]));
        // OP_PICK and OP_ROLL take an index in any encoding
        let items: [&[u8]; 3] = [&[0xaa], &[0xbb], &[1, 0]];
        assert_eq!(core.run(&[0x79], &items.map(<[u8]>::to_vec)), Ok(vec![vec![0xaa], vec![0xbb], vec![0xaa]]));
        assert_eq!(core.run(&[0x7a], &items.map(<[u8]>::to_vec)), Ok(vec![vec![0xbb], vec![0xaa]]));
        // OP_RIPEMD160 and OP_SHA1 take at most 520 bytes, the other hashes any
        let (most, more) = (vec![7u8; MAX_HASHED as usize], vec![7u8; MAX_HASHED as usize + 1]);
        for op in [0xa6, 0xa7, 0xa8, 0xa9, 0xaa] {
            assert!(passes(&[op], &[&most]), "{op:#x}");
            assert_eq!(passes(&[op], &[&more]), op > 0xa7, "{op:#x}");
        }
        // an item has at most 4,000,000 bytes
        let half = vec![7u8; MAX_ITEM as usize / 2];
        assert!(passes(&[OP_CAT], &[&half, &half]));
        assert!(!passes(&[OP_CAT], &[&half, &[&half[..], &[7]].concat()]));
        // OP_LSHIFT adds the bytes of the shift whatever the value, and OP_RSHIFT keeps zero bytes
        let run = |script: &[u8], item: &[u8]| core.run(script, &[item.to_vec()]).unwrap().pop().unwrap();
        assert_eq!(run(&[0x51, 0x98], &[1]), [2, 0]);
        assert_eq!(run(&[0x58, 0x99], &[1, 1, 0]), [1, 0]);
        // OP_TWEAKADD takes two items of 32 bytes and leaves one
        let key = (0x79be667e_f9dcbbac_55a06295_ce870b07_u128, 0x029bfcdb_2dce28d9_59f2815b_16f81798_u128);
        let key = [key.0.to_be_bytes(), key.1.to_be_bytes()].concat();
        let tweak = [1u8; 32];
        let ways =
            [core.run(&[0xbe], &[tweak.to_vec(), key.clone()]), core.run(&[0xbe], &[key.clone(), tweak.to_vec()])];
        assert!(ways.iter().any(|left| matches!(left.as_deref(), Ok([item]) if item.len() == 32)), "{ways:?}");
        assert!(!passes(&[0xbe], &[&tweak[1..], &key]) && !passes(&[0xbe], &[&tweak, &key[1..]]));
        assert!(!passes(&[0xbe], &[&key, &tweak[1..]]) && !passes(&[0xbe], &[&key[1..], &tweak]));
    }

    #[test]
    fn reads_and_shows_sizes() {
        let shown = |text: &str| Size::parse(text).unwrap().show();
        assert_eq!(shown("32"), "32 bytes");
        assert_eq!(shown("1"), "1 byte");
        assert_eq!(shown("0"), "empty");
        assert_eq!(shown("16..32"), "16 to 32 bytes");
        assert_eq!(shown("..8"), "0 to 8 bytes");
        assert_eq!(shown("200.."), "200 bytes or more");
        assert_eq!(shown(".."), "of any length");
        assert_eq!(shown("<2"), "0 or 1");
        assert_eq!(shown("<256"), "a number below 256");
        assert_eq!(shown("<2^64"), "a number below 2^64");
        assert_eq!(
            shown("<340282366920938463463374607431768211457"),
            "a number below 340282366920938463463374607431768211457"
        );
        for wrong in ["", "x", "<0", "<", "5..3", "4000001", "<2^2000", "3^2", "-1", "+3"] {
            assert!(Size::parse(wrong).is_err(), "{wrong}");
        }
        assert_eq!(Num::parse("18446744073709551616").unwrap(), Num::of(1).shl(64));
        assert_eq!(Num::of(1).shl(64).less_one(), Num::largest(8));
        assert_eq!(Num::of(1).shl(70).shr(69), Num::of(2));
        assert_eq!(Num::of(1000).mul(&Num::of(1000)).divided(7), (Num::of(142857), 1));
    }
}
