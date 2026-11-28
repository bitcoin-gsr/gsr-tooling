//! Expressions over constants, for the sources of [`build`](crate::build()): `531 + IDX + 16 * LEVELS`,
//! `2^64 + 12288`, `WEIGHT[2 * j]`.
//!
//! The numbers are whole and not negative, of any size. `+`, `-`, `*`, `/` (rounded down), `%` and `^` (to the
//! power of) group as in arithmetic, `^` from the right. A name stands for what the caller says it stands for,
//! and `NAME[n]` for the value of a list. Data (`0x…`, `"text"`) can be the whole of an expression or a value of
//! a list, but is not a number. `bytes(n, k)` is the number `n` as data of `k` bytes, the lowest first, for a
//! byte or a field of fixed width that a script compares as data.

use crate::sizes::Num;

/// The most bits a number may have: those of the largest item of the stack.
const MAX_BITS: u64 = 32_000_000;

/// What an expression gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Value {
    Number(Num),
    /// Data as written: `0x…` or `"text"`.
    Data(String),
}

impl Value {
    /// The value as a source writes it: a number in decimal, data as it was written.
    pub(crate) fn text(&self) -> String {
        match self {
            Value::Number(n) => n.decimal(),
            Value::Data(text) => text.clone(),
        }
    }

    /// A literal: a number in decimal, or data.
    fn literal(text: &str) -> Value {
        Num::parse(text).map_or_else(|| Value::Data(text.to_string()), Value::Number)
    }
}

/// What a name stands for, written as a number or as data; with an index, the value of a list.
pub(crate) type Names<'a> = dyn FnMut(&str, Option<usize>) -> Result<String, String> + 'a;

struct Parser<'a, 'n> {
    tokens: Vec<&'a str>,
    at: usize,
    names: &'a mut Names<'n>,
}

fn tokens(text: &str) -> Result<Vec<&str>, String> {
    let (mut out, mut at) = (Vec::new(), 0);
    let bytes = text.as_bytes();
    while at < bytes.len() {
        let c = bytes[at] as char;
        if c.is_whitespace() {
            at += 1;
            continue;
        }
        let end = if c.is_ascii_alphanumeric() || c == '_' {
            at + bytes[at..].iter().take_while(|b| b.is_ascii_alphanumeric() || **b == b'_').count()
        } else if c == '"' {
            let close = text[at + 1..].find('"').ok_or("a `\"` is not closed")?;
            at + close + 2
        } else if "+-*/%^()[],".contains(c) {
            at + 1
        } else {
            return Err(format!("unexpected `{}`", text[at..].chars().next().unwrap_or(c)));
        };
        out.push(&text[at..end]);
        at = end;
    }
    Ok(out)
}

impl<'a> Parser<'a, '_> {
    fn peek(&self) -> Option<&'a str> {
        self.tokens.get(self.at).copied()
    }

    fn take(&mut self, token: &str) -> bool {
        let found = self.peek() == Some(token);
        self.at += found as usize;
        found
    }

    fn number(&mut self, value: Value, of: &str) -> Result<Num, String> {
        match value {
            Value::Number(n) => Ok(n),
            Value::Data(text) => Err(format!("{text} is data, not a number: it cannot stand next to `{of}`")),
        }
    }

    fn sum(&mut self) -> Result<Value, String> {
        let mut left = self.product()?;
        while let Some(op) = self.peek().filter(|t| ["+", "-"].contains(t)) {
            self.at += 1;
            let (a, right) = (self.number(left, op)?, self.product()?);
            let b = self.number(right, op)?;
            left = Value::Number(match op {
                "+" => a.add(&b),
                _ if a < b => return Err(format!("{} - {} is negative", a.decimal(), b.decimal())),
                _ => a.minus(&b),
            });
        }
        Ok(left)
    }

    fn product(&mut self) -> Result<Value, String> {
        let mut left = self.power()?;
        while let Some(op) = self.peek().filter(|t| ["*", "/", "%"].contains(t)) {
            self.at += 1;
            let (a, right) = (self.number(left, op)?, self.power()?);
            let b = self.number(right, op)?;
            left = Value::Number(match op {
                "*" if a.bits() + b.bits() > MAX_BITS => return Err("the product is too large".into()),
                "*" => a.mul(&b),
                _ => {
                    if b.is_zero() {
                        return Err(format!("{} {op} 0: a division by zero", a.decimal()));
                    }
                    let (quotient, rest) = a.divided_by(&b);
                    if op == "/" {
                        quotient
                    } else {
                        rest
                    }
                }
            });
        }
        Ok(left)
    }

    fn power(&mut self) -> Result<Value, String> {
        let base = self.primary()?;
        if !self.take("^") {
            return Ok(base);
        }
        let (base, exponent) = (self.number(base, "^")?, self.power()?);
        let exponent = self.number(exponent, "^")?;
        let times = exponent.to_u64().filter(|e| base.bits().saturating_mul(*e) <= MAX_BITS);
        let Some(mut times) = times else { return Err("the power is too large".into()) };
        // by squaring
        let (mut result, mut square) = (Num::of(1), base);
        while times > 0 {
            if times & 1 == 1 {
                result = result.mul(&square);
            }
            times >>= 1;
            if times > 0 {
                square = square.mul(&square);
            }
        }
        Ok(Value::Number(result))
    }

    fn primary(&mut self) -> Result<Value, String> {
        let token = self.peek().ok_or("the expression ends where a value is expected")?;
        self.at += 1;
        if token == "(" {
            let inner = self.sum()?;
            return if self.take(")") { Ok(inner) } else { Err("a `(` is not closed".into()) };
        }
        if token.starts_with('"') || token.starts_with(|c: char| c.is_ascii_digit()) {
            if !token.starts_with('"') && !token.starts_with("0x") && Num::parse(token).is_none() {
                return Err(format!("{token} is not a number"));
            }
            return Ok(Value::literal(token));
        }
        if !token.starts_with(|c: char| c.is_ascii_alphabetic()) {
            return Err(format!("unexpected `{token}`"));
        }
        if token == "bytes" && self.take("(") {
            let number = self.sum()?;
            let number = self.number(number, "bytes")?;
            if !self.take(",") {
                return Err("expected `bytes(number, length)`".into());
            }
            let length = self.sum()?;
            let length = self.number(length, "bytes")?.to_u64().filter(|l| *l <= MAX_BITS / 8);
            if !self.take(")") {
                return Err("a `(` is not closed".into());
            }
            let Some(length) = length.filter(|l| number.bits() <= l * 8) else {
                return Err(format!("{} does not fit the bytes asked for", number.decimal()));
            };
            if length == 0 {
                return Err("`bytes` gives at least one byte: the empty item is 0".into());
            }
            let low = number.low_bytes(length as usize);
            return Ok(Value::Data(format!("0x{}", low.iter().map(|b| format!("{b:02x}")).collect::<String>())));
        }
        if !self.take("[") {
            return (self.names)(token, None).map(|text| Value::literal(&text));
        }
        let index = self.sum()?;
        if !self.take("]") {
            return Err("a `[` is not closed".into());
        }
        let index = self.number(index, "[")?;
        let index = index.to_u64().and_then(|n| usize::try_from(n).ok()).unwrap_or(usize::MAX);
        (self.names)(token, Some(index)).map(|text| Value::literal(&text))
    }
}

/// The value of `text`, with `names` for what its names stand for.
pub(crate) fn evaluate(text: &str, names: &mut Names) -> Result<Value, String> {
    let mut parser = Parser { tokens: tokens(text)?, at: 0, names };
    let value = parser.sum()?;
    match parser.peek() {
        Some(rest) => Err(format!("unexpected `{rest}`")),
        None => Ok(value),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn value(text: &str) -> Result<String, String> {
        let mut names = |name: &str, index: Option<usize>| match (name, index) {
            ("IDX", None) => Ok("2".to_string()),
            ("LEVELS", None) => Ok("16".to_string()),
            ("KEY", None) => Ok("0x0102".to_string()),
            ("W", Some(n)) => ["3", "0xff", "\"leaf\""].get(n).map(|w| w.to_string()).ok_or(format!("no W[{n}]")),
            _ => Err(format!("{name} is not defined")),
        };
        evaluate(text, &mut names).map(|v| v.text())
    }

    #[test]
    fn evaluates() {
        for (text, wanted) in [
            ("531 + IDX + 16 * LEVELS", "789"),
            ("64 - 8 * IDX", "48"),
            ("(64 - 8) * IDX", "112"),
            ("255 - LEVELS", "239"),
            ("17 / 5", "3"),
            ("17 % 5", "2"),
            ("2 ^ 3 ^ 2", "512"),
            ("2^64 + 12288", "18446744073709563904"),
            ("2 ^ 64 * 2 ^ 40", "20282409603651670423947251286016"),
            ("10 - 4 - 3", "3"),
            ("100 / 5 / 2", "10"),
            ("0", "0"),
            ("KEY", "0x0102"),
            ("W[0] + 1", "4"),
            ("W[IDX - 1]", "0xff"),
            ("W[IDX]", "\"leaf\""),
            ("  7  ", "7"),
            ("bytes(255 - LEVELS, 1)", "0xef"),
            ("bytes(258, 4)", "0x02010000"),
            ("bytes(0, 2)", "0x0000"),
        ] {
            assert_eq!(value(text).as_deref(), Ok(wanted), "{text}");
        }
    }

    /// `/` and `%` take divisors of any size: the largest multiple of a 254-bit prime below 2^510, and numbers
    /// around the 64-bit word, with values computed apart from this code.
    #[test]
    fn divides_by_numbers_of_any_size() {
        let p = "21888242871839275222246405745257275088696311157297823662689037894645226208583";
        let multiple =
            "33519519824856492748935062495514615318698414551480983444308903609304410075183804979856248687969393\
                        34429087440884236404750407041477938777434585393082008076";
        assert_eq!(value(&format!("(2^510 / {p}) * {p}")).as_deref(), Ok(multiple));
        assert_eq!(value(&format!("{multiple} % {p}")).as_deref(), Ok("0"));
        for (text, wanted) in [
            ("2^128 / (2^64 + 1)", "18446744073709551615"),
            ("2^128 % (2^64 + 1)", "1"),
            ("(2^128 - 1) / 2^64", "18446744073709551615"),
            ("(2^128 - 1) % 2^64", "18446744073709551615"),
            ("(2^128 + 5) / 2^64", "18446744073709551616"),
            ("(2^128 + 5) % 2^64", "5"),
            ("2^200 / (2^100 + 7)", "1267650600228229401496703205369"),
            ("2^200 % (2^100 + 7)", "49"),
            ("(2^72 - 1) / (2^64 - 1)", "256"),
            ("(2^72 - 1) % (2^64 - 1)", "255"),
            ("2^64 / 2^64", "1"),
            ("5 / 2^70", "0"),
            ("5 % 2^70", "5"),
        ] {
            assert_eq!(value(text).as_deref(), Ok(wanted), "{text}");
        }
        assert_eq!(value("2^70 / (2^64 - 2^64)"), Err("1180591620717411303424 / 0: a division by zero".into()));
    }

    #[test]
    fn refuses() {
        for (text, wanted) in [
            ("3 - 5", "3 - 5 is negative"),
            ("3 / 0", "3 / 0: a division by zero"),
            ("3 % (2 - 2)", "3 % 0: a division by zero"),
            ("KEY + 1", "0x0102 is data, not a number: it cannot stand next to `+`"),
            ("W[1] * 2", "0xff is data, not a number: it cannot stand next to `*`"),
            ("W[3]", "no W[3]"),
            ("N + 1", "N is not defined"),
            ("2 +", "the expression ends where a value is expected"),
            ("(2 + 3", "a `(` is not closed"),
            ("W[1", "a `[` is not closed"),
            ("2 3", "unexpected `3`"),
            ("2 & 3", "unexpected `&`"),
            ("12ab", "12ab is not a number"),
            ("bytes(256, 1)", "256 does not fit the bytes asked for"),
            ("bytes(0, 0)", "`bytes` gives at least one byte: the empty item is 0"),
            ("bytes(1)", "expected `bytes(number, length)`"),
            ("bytes(KEY, 1)", "0x0102 is data, not a number: it cannot stand next to `bytes`"),
            ("2 ^ 2 ^ 64", "the power is too large"),
        ] {
            assert_eq!(value(text), Err(wanted.to_string()), "{text}");
        }
    }
}
