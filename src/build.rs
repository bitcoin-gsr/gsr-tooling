//! A whole leaf from one source text ([`build`]): the programs of [`schedule`](crate::schedule()) with constants,
//! functions, branches and loops. `docs/build.md` has the language in full.
//!
//! The source is expanded to one [`Program`]: functions are inlined and loops unrolled. That program is what the
//! result is checked against, so nothing below it has to be trusted: the code between loops and branches, one
//! round of each loop and the sides of each branch are scheduled on their own, with the stacks between them fixed,
//! the round's code is repeated, and the joined script must pass [`Program::verify`] for the expanded program,
//! before and after [`compress`](crate::compress) turns the rounds into macros.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

use crate::check::{check, check_part, Report, Severity};
use crate::greedy::tighten;
use crate::opcodes::Opcode;
use crate::schedule::{permutations, replay, schedule_charged, schedule_charged_moves, Cost, Program};
use crate::symbolic::assemble;

const KEYWORDS: [&str; 11] = ["in", "out", "fn", "param", "const", "repeat", "for", "drop", "if", "else", "raw"];
/// The beam width that the stack layouts of a loop are compared with.
const LAYOUT_BEAM: [usize; 1] = [100];
/// Up to this many values kept across a loop's rounds are tried in every order.
const MAX_PERMUTED: usize = 4;
/// Up to this many values kept across a loop's rounds are tried in every order with every number of them on the
/// altstack: 24 ways for three values.
const MAX_SPLIT: usize = 3;
/// How many of the layouts with the smallest loop round or branch are tried with the code around them.
const SHORTLIST: usize = 4;
/// What bounds the layouts that one loop is tried in, divided by the cube of the bytes of a round: a round of
/// 37 bytes is tried in up to 197 layouts, one of 100 in 10, and one of 216 or more in the orders on the stack
/// only. A long round takes longer to schedule, gains less, and its sizes at the narrow beam say less.
const LAYOUT_WORK: usize = 10_000_000;
/// What a round counts when the script has its code already: a macro holds it, and this is a reference.
const SHARED: usize = 2;
const OP_IF: u8 = 0x63;
const OP_NOTIF: u8 = 0x64;
const OP_ELSE: u8 = 0x67;
const OP_ENDIF: u8 = 0x68;
const OP_TOALTSTACK: u8 = 0x6b;
const MAX_ROUNDS: usize = 4096;
/// The varops a macro adds for each instruction it substitutes (BIP 440).
const SUBSTITUTED: u64 = 300;

/// What [`build`] takes besides the source.
#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Values for the source's `param` lines, as (name, number or `0x…`).
    pub params: Vec<(String, String)>,
    /// The beam widths for [`schedule`](crate::schedule()); empty for the default ones.
    pub beams: Vec<usize>,
    /// The source is a part of a leaf: it may start with an altstack and end with any stack, and the errors of
    /// [`check`] do not fail the build.
    pub piece: bool,
    /// The spend the script is for: macros are then chosen for its weight and not for the fewest bytes
    /// ([`compress_for`](crate::compress_for)).
    pub spend: Option<crate::Spend>,
    /// What the code of each piece is scheduled for ([`schedule_for`](crate::schedule_for)): the fewest bytes, or
    /// the fewest varops of its copies and moves. The layouts of loops are still chosen for the fewest bytes.
    pub cost: Cost,
    /// How the calls of each `sub` are compiled.
    pub subs: Subs,
}

/// How the calls of a `sub` are compiled.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Subs {
    /// The body compiled once, and each call its code run on the operands brought to the top of the stack.
    Shared,
    /// Each call compiled where it runs, from the stacks as they lie there: the operands stay where they are.
    Placed,
    /// Shared for the fewest bytes; for the fewest varops, each sub the way with fewer varops over the whole run.
    #[default]
    Auto,
}

/// A stretch of the script: straight code, the rounds of a loop, a branch, or raw instructions.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The line of the loop, the branch or the raw instructions; 0 for the code between them.
    pub line: usize,
    pub rounds: usize,
    /// The bytes of one round.
    pub bytes: usize,
}

/// What [`build`] made.
#[derive(Clone, Debug)]
pub struct Built {
    /// The script: `plain` compressed.
    pub script: Vec<u8>,
    /// The script before compression, every round of a loop written out.
    pub plain: Vec<u8>,
    /// The expanded program both scripts were verified against, in the format of [`Program`].
    pub program: String,
    pub operations: usize,
    /// The names of the witness items, first item first: the stack of `in` from the bottom.
    pub witness: Vec<String>,
    /// The size of each witness item, in words: `32 bytes`, `a number below 256`, `of any length`.
    pub witness_sizes: Vec<String>,
    /// The sizes that `in` declares and no rule of the source establishes, as `name:size`: they are taken as
    /// given, so whoever provides the item must see to them.
    pub given: Vec<String>,
    pub blocks: Vec<Block>,
    /// What [`check`] says about `script`.
    pub report: Report,
    /// The hints in the order the script reads them, the first on top of the altstack; for a leaf they are the
    /// last items of `witness`, the first read deepest, and the script begins with an `OP_TOALTSTACK` for each.
    pub hints: Vec<String>,
    /// Each `sub` the script calls, and how its calls were compiled.
    pub subs: Vec<Sub>,
    /// The varops of the copies, moves and pushes the scheduler chose, over the whole run: every round of a loop
    /// and every call of a sub counted, priced as [`schedule_for`](crate::schedule_for) prices them.
    pub varops: u64,
}

/// A `sub` of a source, and how it was compiled.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sub {
    pub name: String,
    /// The bytes of its body, compiled once; for a placed sub, of its first call.
    pub bytes: usize,
    /// How often the script runs it.
    pub calls: usize,
    /// Whether its calls were compiled where they run ([`Subs::Placed`]); else its body once, run at every call.
    pub placed: bool,
}

fn is_name(s: &str) -> bool {
    let mut chars = s.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !KEYWORDS.contains(&s)
}

fn name(s: &str) -> Result<String, String> {
    if is_name(s) {
        Ok(s.to_string())
    } else {
        Err(format!("{s} is not a name"))
    }
}

/// A number in decimal, data as `0x…` or text without spaces as `"…"`.
fn value(s: &str) -> Result<String, String> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    let text = s.len() > 2 && s.starts_with('"') && s.ends_with('"') && !s.contains(char::is_whitespace);
    if !text && (digits.is_empty() || !s.starts_with(|c: char| c.is_ascii_digit())) {
        return Err(format!("{s} is not a number, 0x hex or \"text\""));
    }
    assemble(s).map(|_| s.to_string())
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty())
}

fn names(s: &str) -> Result<Vec<String>, String> {
    words(s).map(name).collect()
}

/// Each name with the size declared for it, as written.
type Sizes = Vec<(String, String)>;

/// The names of `text` without the sizes declared in it (`leaf:116`), and those.
fn sized(text: &str) -> Result<(String, Sizes), String> {
    let (mut plain, mut sizes) = (Vec::new(), Vec::new());
    for word in words(text) {
        let Some((named, size)) = word.split_once(':') else {
            plain.push(word);
            continue;
        };
        // the name of an array stands before its length
        let bare = named.split('[').next().unwrap_or_default();
        if size.is_empty() || bare.is_empty() {
            return Err(format!("{word}: a size follows its name, as in `leaf:116`"));
        }
        plain.push(named);
        sizes.push((bare.to_string(), size.to_string()));
    }
    Ok((plain.join(" "), sizes))
}

/// The rest of `text` after the word `word`.
fn keyword<'a>(text: &'a str, word: &str) -> Option<&'a str> {
    let rest = text.strip_prefix(word)?;
    (rest.is_empty() || rest.starts_with(char::is_whitespace)).then(|| rest.trim())
}

enum Arg {
    Name(String),
    Value(String),
    Call(Call),
    /// An expression over constants and round numbers: `(64 - 8 * IDX)`, `LIST[j]`.
    Expr(String),
}

struct Call {
    name: String,
    args: Vec<Arg>,
}

enum Stmt {
    Op {
        results: Vec<String>,
        operands: Vec<Arg>,
        code: Vec<String>,
        /// Instructions that are not looked into.
        raw: bool,
        /// The sizes declared for the results.
        sizes: Sizes,
    },
    Call {
        results: Vec<String>,
        call: Call,
        sizes: Sizes,
    },
    /// `a, b = c, d`: more names for values.
    Rename {
        results: Vec<String>,
        values: Vec<String>,
        sizes: Sizes,
    },
    Drop(Vec<String>),
    /// `repeat count:`, `for names in array:`, or `for name in from..to:`.
    Loop {
        count: Option<String>,
        /// The first round number and the one after the last, for a loop that names it.
        range: Option<(String, String)>,
        names: Vec<String>,
        array: String,
        body: Vec<(usize, Stmt)>,
        /// The sizes declared for the items a round takes.
        sizes: Sizes,
    },
    /// `if cond:` with an optional `else:`.
    If {
        cond: Arg,
        then: Vec<(usize, Stmt)>,
        other: Vec<(usize, Stmt)>,
    },
    /// `hint names`: values from the witness, new ones each time the line is expanded.
    Hint {
        names: Vec<String>,
        sizes: Sizes,
    },
}

struct Function {
    name: String,
    /// `sub`: compiled once, every call runs the same code; else inlined.
    sub: bool,
    line: usize,
    params: Vec<String>,
    results: Vec<String>,
    body: Vec<(usize, Stmt)>,
    /// The sizes declared for the values it takes, and for its results.
    sizes: (Sizes, Sizes),
}

/// A `param` or `const` line.
struct Declared {
    name: String,
    value: Option<String>,
    /// The values of `const NAME = [a, b, c]`, one for each round of a loop that names its number.
    list: Option<Vec<String>>,
    param: bool,
    line: usize,
}

/// A name of `in`, with its length if it is an array.
type Named = (String, Option<String>);

#[derive(Default)]
struct Source {
    declared: Vec<Declared>,
    functions: Vec<Function>,
    /// The stack of `in`, its altstack and its line.
    input: Option<(Vec<Named>, Vec<String>, usize)>,
    output: Option<(Vec<String>, Vec<String>, usize)>,
    body: Vec<(usize, Stmt)>,
    /// The sizes declared in `in` and in `out`.
    sizes: (Sizes, Sizes),
}

#[derive(Clone, Copy)]
struct Raw<'a> {
    indent: usize,
    text: &'a str,
    line: usize,
}

struct Reader<'a> {
    lines: Vec<Raw<'a>>,
    at: usize,
}

impl<'a> Reader<'a> {
    fn new(text: &'a str) -> Result<Self, String> {
        let mut lines = Vec::new();
        for (i, full) in text.lines().enumerate() {
            let code = full.split('#').next().unwrap_or_default();
            let lead = &code[..code.len() - code.trim_start().len()];
            if code.trim().is_empty() {
                continue;
            }
            if lead.contains('\t') {
                return Err(format!("line {}: indent with spaces, not tabs", i + 1));
            }
            lines.push(Raw { indent: lead.len(), text: code.trim(), line: i + 1 });
        }
        Ok(Reader { lines, at: 0 })
    }

    /// The statements indented under the line just read.
    fn block(&mut self, outer: usize) -> Result<Vec<(usize, Stmt)>, String> {
        let header = self.lines[self.at - 1].line;
        let indent = match self.lines.get(self.at) {
            Some(l) if l.indent > outer => l.indent,
            _ => return Err(format!("line {header}: an indented block must follow")),
        };
        let mut out = Vec::new();
        while let Some(l) = self.lines.get(self.at).filter(|l| l.indent >= indent) {
            if l.indent > indent {
                return Err(format!("line {}: unexpected indentation", l.line));
            }
            out.push(self.statement()?);
        }
        Ok(out)
    }

    fn statement(&mut self) -> Result<(usize, Stmt), String> {
        let Raw { indent, text, line } = self.lines[self.at];
        self.at += 1;
        let mut stmt = statement(text).map_err(|e| format!("line {line}: {e}"))?;
        match &mut stmt {
            Stmt::Loop { body, .. } => *body = self.block(indent)?,
            Stmt::If { then, other, .. } => {
                *then = self.block(indent)?;
                if self.lines.get(self.at).is_some_and(|l| l.indent == indent && l.text == "else:") {
                    self.at += 1;
                    *other = self.block(indent)?;
                }
            }
            _ => {}
        }
        Ok((line, stmt))
    }
}

fn statement(text: &str) -> Result<Stmt, String> {
    let word = text.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default();
    if let Some(rest) = keyword(text, "repeat") {
        let count = rest.strip_suffix(':').ok_or("expected `repeat N:`")?.trim();
        let (names, array, body, sizes) = Default::default();
        return Ok(Stmt::Loop { count: Some(count.into()), range: None, names, array, body, sizes });
    }
    if let Some(rest) = keyword(text, "for") {
        let expected = "expected `for name in array:` or `for name in 0..8:`";
        let (items, array) = rest.strip_suffix(':').and_then(|r| r.split_once(" in ")).ok_or(expected)?;
        let (items, sizes) = sized(items)?;
        let items = names(&items)?;
        if items.is_empty() {
            return Err(expected.into());
        }
        // the round number, from one count up to another
        if let Some((from, to)) = array.split_once("..") {
            if items.len() != 1 {
                return Err("a loop over a range names one value, the round number".into());
            }
            let range = Some((from.trim().to_string(), to.trim().to_string()));
            return Ok(Stmt::Loop { count: None, range, names: items, array: String::new(), body: Vec::new(), sizes });
        }
        let array = name(array.trim())?;
        return Ok(Stmt::Loop { count: None, range: None, names: items, array, body: Vec::new(), sizes });
    }
    if let Some(rest) = keyword(text, "drop") {
        return Ok(Stmt::Drop(names(rest)?));
    }
    let table = keyword(text, "table").and_then(|rest| rest.split_once('='));
    if table.is_some_and(|(name, values)| name.split_whitespace().count() == 1 && !values.contains(':')) {
        return Err("`table` is for `gsr schedule` and `ProgramBuilder`: `gsr build` does not take tables yet".into());
    }
    if let Some(rest) = keyword(text, "hint").filter(|_| !text.contains('=')) {
        let (rest, sizes) = sized(rest)?;
        let names = names(&rest)?;
        if names.is_empty() {
            return Err("expected `hint name name:size …`".into());
        }
        return Ok(Stmt::Hint { names, sizes });
    }
    if let Some(rest) = keyword(text, "raw") {
        return match statement(rest)? {
            Stmt::Op { results, operands, code, sizes, .. } => {
                Ok(Stmt::Op { results, operands, code, raw: true, sizes })
            }
            _ => Err("expected `raw results = operands : instructions`".into()),
        };
    }
    if let Some(rest) = keyword(text, "if") {
        let mut cond = values(rest.strip_suffix(':').ok_or("expected `if value:`")?)?;
        return match (cond.pop(), cond.is_empty()) {
            (Some(cond), true) => Ok(Stmt::If { cond, then: Vec::new(), other: Vec::new() }),
            _ => Err("expected `if value:`".into()),
        };
    }
    if keyword(text, "else").is_some() || text == "else:" {
        return Err("`else:` follows the block of an `if`, at its indentation".into());
    }
    if ["in", "out", "fn", "param", "const"].contains(&word) && keyword(text, word).is_some() {
        return Err(format!("`{word}` goes at the top level"));
    }
    if defines_sub(text) {
        return Err("`sub` goes at the top level".into());
    }
    let Some((left, right)) = text.split_once('=') else {
        return Ok(Stmt::Call { results: Vec::new(), call: call(text)?, sizes: Vec::new() });
    };
    let (left, sizes) = sized(left)?;
    let results = names(&left)?;
    let Some((operands, code)) = right.split_once(':') else {
        return match right.contains('(') {
            true => Ok(Stmt::Call { results, call: call(right)?, sizes }),
            false => Ok(Stmt::Rename { results, values: names(right)?, sizes }),
        };
    };
    let operands = values(operands)?;
    let code = pieces(code)?;
    if code.is_empty() {
        return Err("no instructions".into());
    }
    Ok(Stmt::Op { results, operands, code, raw: false, sizes })
}

/// Whether `text` is the head of a `sub`: `sub name(values) -> results:`, and not a line about a value named
/// `sub`.
fn defines_sub(text: &str) -> bool {
    keyword(text, "sub").is_some_and(|rest| {
        let head = rest.split('(').next().unwrap_or_default().trim();
        rest.ends_with(':')
            && rest.contains('(')
            && is_name(head)
            && !rest.split('(').next().unwrap_or_default().contains('=')
    })
}

/// Names, numbers and calls `name(values)`, whose values may be calls themselves.
fn values(text: &str) -> Result<Vec<Arg>, String> {
    let (mut tokens, mut word) = (Vec::new(), String::new());
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
            continue;
        }
        // `LIST[index]`, and `(an expression)` where no name stands before the `(`: one word, to its end
        if (c == '[' && !word.is_empty()) || (c == '(' && word.is_empty()) {
            let (close, mut depth) = (if c == '[' { ']' } else { ')' }, 1);
            word.push(c);
            while depth > 0 {
                let Some(next) = chars.next() else { return Err(format!("a `{c}` is not closed")) };
                depth += (next == c) as usize;
                depth -= (next == close) as usize;
                word.push(next);
            }
            tokens.push(std::mem::take(&mut word));
            continue;
        }
        if !word.is_empty() {
            tokens.push(std::mem::take(&mut word));
        }
        match c {
            '(' | ')' => tokens.push(c.to_string()),
            c if c == ',' || c.is_whitespace() => {}
            _ => return Err(format!("unexpected `{c}`")),
        }
    }
    tokens.extend((!word.is_empty()).then_some(word));
    let (mut at, mut values) = (0, Vec::new());
    while at < tokens.len() {
        values.push(expression(&tokens, &mut at)?);
    }
    Ok(values)
}

/// `text` at its spaces, with what stands in `(…)` or `[…]` kept in one piece.
fn pieces(text: &str) -> Result<Vec<String>, String> {
    let (mut out, mut word, mut open) = (Vec::new(), String::new(), Vec::new());
    for c in text.chars() {
        match c {
            '(' | '[' => open.push(c),
            ')' | ']' => match open.pop() {
                Some(o) if (o == '(') == (c == ')') => {}
                _ => return Err(format!("a `{c}` closes nothing")),
            },
            c if c.is_whitespace() && open.is_empty() => {
                out.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
                continue;
            }
            _ => {}
        }
        word.push(c);
    }
    if let Some(o) = open.pop() {
        return Err(format!("a `{o}` is not closed"));
    }
    out.extend((!word.is_empty()).then_some(word));
    Ok(out)
}

fn call(text: &str) -> Result<Call, String> {
    match values(text)?.pop() {
        Some(Arg::Call(call)) if text.trim_end().ends_with(')') => Ok(call),
        _ => Err("expected `results = operands : instructions` or a call `name(values)`".into()),
    }
}

fn expression(tokens: &[String], at: &mut usize) -> Result<Arg, String> {
    let word = tokens.get(*at).filter(|w| *w != "(" && *w != ")").ok_or("expected a name or a value")?;
    *at += 1;
    if word.starts_with('(') || word.contains('[') {
        return Ok(Arg::Expr(word.clone()));
    }
    if tokens.get(*at).map(String::as_str) != Some("(") {
        return if word.starts_with(|c: char| c.is_ascii_digit()) {
            value(word).map(Arg::Value)
        } else {
            name(word).map(Arg::Name)
        };
    }
    *at += 1;
    let mut args = Vec::new();
    loop {
        match tokens.get(*at).map(String::as_str) {
            Some(")") => break,
            Some(_) => args.push(expression(tokens, at)?),
            None => return Err("a `(` is not closed".into()),
        }
    }
    *at += 1;
    Ok(Arg::Call(Call { name: name(word)?, args }))
}

/// The names of `stack | altstack`, each as written.
fn sides(text: &str) -> (Vec<&str>, Vec<&str>) {
    let mut sides = text.splitn(2, '|').map(|s| s.split_whitespace().collect::<Vec<_>>());
    (sides.next().unwrap_or_default(), sides.next().unwrap_or_default())
}

fn parse(text: &str) -> Result<Source, String> {
    let mut reader = Reader::new(text)?;
    let mut source = Source::default();
    while let Some(&Raw { indent, text, line }) = reader.lines.get(reader.at) {
        let fail = |e: String| format!("line {line}: {e}");
        if indent > 0 {
            return Err(fail("unexpected indentation".into()));
        }
        let declared = keyword(text, "param").map(|r| (r, true)).or(keyword(text, "const").map(|r| (r, false)));
        if let Some((rest, param)) = declared {
            let (n, v) = rest.split_once('=').map_or((rest, None), |(n, v)| (n.trim(), Some(v.trim())));
            // `[a, b, c]`: one value for each round of a loop. Values are expressions, read once the
            // constants above them have theirs
            let list = match v.and_then(|v| v.strip_prefix('[')).map(|v| v.strip_suffix(']')) {
                Some(_) if param => return Err(fail("a list is a `const`".into())),
                Some(None) => return Err(fail("a `[` is not closed".into())),
                Some(Some(items)) => {
                    let list: Vec<String> = match items.contains(',') {
                        true => {
                            // at the commas that stand in no `(…)`
                            let (mut depth, mut list) = (0usize, vec![String::new()]);
                            for c in items.chars() {
                                depth = match c {
                                    '(' | '[' => depth + 1,
                                    ')' | ']' => depth.saturating_sub(1),
                                    _ => depth,
                                };
                                match c == ',' && depth == 0 {
                                    true => list.push(String::new()),
                                    false => list.last_mut().expect("it starts with one").push(c),
                                }
                            }
                            list.iter().map(|i| i.trim().to_string()).collect()
                        }
                        false => items.split_whitespace().map(str::to_string).collect(),
                    };
                    if list.iter().any(String::is_empty) || list.is_empty() {
                        return Err(fail("a list has at least one value, and none of them is empty".into()));
                    }
                    Some(list)
                }
                None => None,
            };
            let v = v.filter(|v| list.is_none() && !v.is_empty()).map(str::to_string);
            if v.is_none() && list.is_none() && !param {
                return Err(fail("expected `const NAME = value`".into()));
            }
            let n = name(n).map_err(fail)?;
            if Opcode::from_name(&format!("OP_{n}")).is_some() {
                return Err(fail(format!("{n} is the name of an opcode")));
            }
            if source.declared.iter().any(|d| d.name == n) {
                return Err(fail(format!("{n} is declared twice")));
            }
            source.declared.push(Declared { name: n, value: v, list, param, line });
            reader.at += 1;
        } else if let Some((rest, sub)) = keyword(text, "fn")
            .map(|r| (r, false))
            .or(keyword(text, "sub").filter(|_| defines_sub(text)).map(|r| (r, true)))
        {
            let expected = match sub {
                true => "expected `sub name(values) -> results:`",
                false => "expected `fn name(values) -> results:`",
            };
            let signature = rest.strip_suffix(':').ok_or(fail(expected.into()))?;
            let (head, results) = signature.split_once("->").unwrap_or((signature, ""));
            let (n, params) =
                head.trim().strip_suffix(')').and_then(|h| h.split_once('(')).ok_or(fail(expected.into()))?;
            let ((params, taken), (results, given)) = (sized(params).map_err(fail)?, sized(results).map_err(fail)?);
            let (n, params, results) =
                (name(n.trim()).map_err(fail)?, names(&params).map_err(fail)?, names(&results).map_err(fail)?);
            if source.functions.iter().any(|f| f.name == n) {
                return Err(fail(format!("{n} is defined twice")));
            }
            if let Some(p) = params.iter().enumerate().find(|(i, p)| params[..*i].contains(p)) {
                return Err(fail(format!("{} is named twice", p.1)));
            }
            reader.at += 1;
            let body = reader.block(0)?;
            source.functions.push(Function { name: n, sub, line, params, results, body, sizes: (taken, given) });
        } else if let Some(rest) = keyword(text, "in") {
            let (rest, sizes) = sized(rest).map_err(fail)?;
            source.sizes.0 = sizes;
            let (stack, alt) = sides(&rest);
            let item = |w: &&str| match w.strip_suffix(']').and_then(|w| w.split_once('[')) {
                Some((n, count)) => Ok((name(n)?, Some(count.to_string()))),
                None => Ok((name(w)?, None)),
            };
            let stack = stack.iter().map(item).collect::<Result<Vec<_>, String>>().map_err(fail)?;
            let alt = alt.iter().map(|w| name(w)).collect::<Result<Vec<_>, _>>().map_err(fail)?;
            if source.input.replace((stack, alt, line)).is_some() || !source.body.is_empty() {
                return Err(fail("`in` comes once, before the operations".into()));
            }
            reader.at += 1;
        } else if let Some(rest) = keyword(text, "out") {
            let (rest, sizes) = sized(rest).map_err(fail)?;
            source.sizes.1 = sizes;
            let (stack, alt) = sides(&rest);
            let side = |s: Vec<&str>| s.into_iter().map(name).collect::<Result<Vec<_>, _>>();
            let sides = (side(stack).map_err(fail)?, side(alt).map_err(fail)?, line);
            if source.output.replace(sides).is_some() {
                return Err(fail("a second `out`".into()));
            }
            reader.at += 1;
        } else {
            source.body.push(reader.statement()?);
        }
    }
    Ok(source)
}

/// An operation of the expanded program. Every name is the name of one value: the first value a source name is
/// given has that name, the second `name'2`.
#[derive(Clone)]
struct Op {
    results: Vec<String>,
    operands: Vec<String>,
    code: String,
    line: usize,
    /// The line of the outermost call it was inlined by.
    via: Option<usize>,
    /// Its instructions are not looked into: they run where they are written, on a stack laid out for them.
    raw: bool,
    /// A call of a `sub`: raw code (`hex:…` once the sub is compiled) that the scheduler places, which takes
    /// `hints` off the altstack in the order the body reads them.
    call: bool,
    hints: Vec<String>,
}

impl Op {
    fn new(
        results: Vec<String>,
        operands: Vec<String>,
        code: String,
        line: usize,
        via: Option<usize>,
        raw: bool,
    ) -> Op {
        Op { results, operands, code, line, via, raw, call: false, hints: Vec::new() }
    }

    /// The operation as a line of a program; without instructions, it gives a value another name.
    fn text(&self) -> String {
        self.line(&self.results)
    }

    /// The line, with `results` for its results: their names, each with or without a size.
    fn line(&self, results: &[String]) -> String {
        if self.call {
            let hints = if self.hints.is_empty() { String::new() } else { format!(" | {}", self.hints.join(" ")) };
            return format!("raw {} = {}{hints} : {}\n", results.join(" "), self.operands.join(" "), self.code);
        }
        let (raw, colon) = (if self.raw { "raw " } else { "" }, if self.code.is_empty() { "" } else { " : " });
        format!("{raw}{} = {}{colon}{}\n", results.join(" "), self.operands.join(" "), self.code)
    }
}

/// The sizes declared for each value, each size once.
type Stating<'a> = HashMap<&'a str, Vec<&'a Stated>>;

/// A size declared for a value.
#[derive(Clone)]
struct Stated {
    value: String,
    size: String,
    line: usize,
    via: Option<usize>,
    /// Declared on the line of the operation that makes the value.
    made: bool,
}

struct Loop {
    line: usize,
    /// What each round runs.
    rounds: Vec<Vec<Item>>,
    /// The array items each round takes, bottom to top.
    takes: Vec<Vec<String>>,
    /// What is pushed before each round, bottom to top: its round number, if it reads it. Each is an operation
    /// without operands; the round finds the value on top of the stack.
    gives: Vec<Vec<Op>>,
    /// For each name of before the loop that the loop changes: its value before each round and after the last.
    chains: Vec<Vec<String>>,
}

struct Branch {
    line: usize,
    via: Option<usize>,
    cond: String,
    then: Vec<Item>,
    other: Vec<Item>,
    /// The values the sides leave under one name: the value after the branch, and what it is on each side.
    merges: Vec<[String; 3]>,
}

enum Item {
    Op(Op),
    Loop(Loop),
    If(Branch),
    /// `hint`: the values it declares, with its line.
    Hint(Vec<String>, usize, Option<usize>),
    /// A call of a `sub`: the operation the code of the caller runs, and the body inlined, which the expanded
    /// program holds as it would hold the body of a function.
    Call(Box<SubCall>),
}

/// A call of a `sub`.
struct SubCall {
    op: Op,
    sub: usize,
    items: Vec<Item>,
}

/// What items do with values, in the order of the program.
enum Event<'a> {
    Read(&'a String),
    Made(&'a String),
    /// A loop gave a name a value of its own: the new value and the old.
    Own(&'a String, &'a String),
    /// A value a loop keeps from round to round.
    Kept(&'a String),
}

fn events<'a>(items: &'a [Item], out: &mut Vec<Event<'a>>) {
    for item in items {
        match item {
            Item::Op(op) => {
                out.extend(op.operands.iter().map(Event::Read));
                if op.code.is_empty() {
                    out.push(Event::Own(&op.results[0], &op.operands[0]));
                }
                out.extend(op.results.iter().map(Event::Made));
            }
            Item::Loop(l) => {
                for ((round, takes), gives) in l.rounds.iter().zip(&l.takes).zip(&l.gives) {
                    out.extend(gives.iter().flat_map(|g| &g.results).map(Event::Made));
                    out.extend(takes.iter().map(Event::Read));
                    events(round, out);
                }
                out.extend(l.chains.iter().flatten().map(Event::Kept));
            }
            Item::If(b) => {
                out.push(Event::Read(&b.cond));
                events(&b.then, out);
                events(&b.other, out);
                for [result, then, other] in &b.merges {
                    out.extend([Event::Read(then), Event::Read(other), Event::Made(result)]);
                }
            }
            Item::Hint(names, ..) => out.extend(names.iter().map(Event::Made)),
            Item::Call(c) => events(&c.items, out),
        }
    }
}

/// The values `items` read, their own among them.
fn read(items: &[Item]) -> Vec<&String> {
    let mut all = Vec::new();
    events(items, &mut all);
    let read = all.into_iter().filter_map(|e| match e {
        Event::Read(v) => Some(v),
        _ => None,
    });
    read.collect()
}

/// The values `items` make.
fn made(items: &[Item]) -> HashSet<&String> {
    let mut all = Vec::new();
    events(items, &mut all);
    let made = all.into_iter().filter_map(|e| match e {
        Event::Made(v) => Some(v),
        _ => None,
    });
    made.collect()
}

/// `items` as the words of a program, each with whether it is a value: for comparing the rounds of a loop.
fn outline<'a>(items: &'a [Item], out: &mut Vec<(bool, &'a str)>) {
    for item in items {
        match item {
            Item::Op(op) => {
                out.extend(op.raw.then_some((false, "raw")));
                out.push((false, &op.code));
                out.extend(op.operands.iter().chain(&op.results).map(|v| (true, v.as_str())));
            }
            Item::Loop(l) => {
                for ((round, takes), gives) in l.rounds.iter().zip(&l.takes).zip(&l.gives) {
                    out.push((false, "round"));
                    out.extend(gives.iter().flat_map(|g| &g.results).chain(takes).map(|v| (true, v.as_str())));
                    outline(round, out);
                }
            }
            Item::If(b) => {
                out.extend([(false, "if"), (true, b.cond.as_str())]);
                outline(&b.then, out);
                out.push((false, "else"));
                outline(&b.other, out);
                out.push((false, "end"));
                out.extend(b.merges.iter().flatten().map(|v| (true, v.as_str())));
            }
            Item::Hint(names, ..) => {
                out.push((false, "hint"));
                out.extend(names.iter().map(|v| (true, v.as_str())));
            }
            Item::Call(c) => outline(&c.items, out),
        }
    }
}

/// The hints `items` declare, in the order declared: in loops round by round, in calls the hints of the body.
fn declared_hints(items: &[Item]) -> Vec<&String> {
    let mut out = Vec::new();
    for item in items {
        match item {
            Item::Hint(names, ..) => out.extend(names),
            Item::Call(c) => out.extend(declared_hints(&c.items)),
            Item::Loop(l) => l.rounds.iter().for_each(|r| out.extend(declared_hints(r))),
            Item::If(b) => out.extend(declared_hints(&b.then).into_iter().chain(declared_hints(&b.other))),
            Item::Op(_) => {}
        }
    }
    out
}

/// Whether `items` read a hint, also through calls and inside loops.
fn reads_hints(items: &[Item], hints: &HashSet<String>) -> bool {
    items.iter().any(|item| match item {
        Item::Op(op) => op.operands.iter().any(|v| hints.contains(v)),
        Item::Call(c) => !c.op.hints.is_empty() || reads_hints(&c.items, hints),
        Item::Loop(l) => l.rounds.iter().any(|r| reads_hints(r, hints)),
        Item::If(b) => reads_hints(&b.then, hints) || reads_hints(&b.other, hints),
        Item::Hint(..) => false,
    })
}

/// `items` as lines of a program, loops written out; `lines` is given the source line of each. A value among
/// `dropped` is dropped where it is made.
/// The sizes declared for the values of `items` are written where the value is made: on the line of its
/// operation, or on a line of their own (`v:32 = v`) that has the source line of the declaration.
fn write(
    items: &[Item],
    dropped: &[String],
    declared: &Stating,
    text: &mut String,
    lines: &mut Vec<(usize, Option<usize>)>,
) {
    type Lines = Vec<(usize, Option<usize>)>;
    fn put(text: &mut String, lines: &mut Lines, at: (usize, Option<usize>), words: &str) {
        *text += words;
        lines.push(at);
    }
    fn level<'a>(
        items: &'a [Item],
        dropped: &[String],
        declared: &Stating,
        text: &mut String,
        lines: &mut Lines,
        made: &mut Vec<&'a String>,
    ) {
        let checks = |value: &String, text: &mut String, lines: &mut Lines| {
            for d in declared.get(value.as_str()).into_iter().flatten().filter(|d| !d.made) {
                put(text, lines, (d.line, d.via), &format!("{value}:{} = {value}\n", d.size));
            }
        };
        for item in items {
            match item {
                Item::Op(op) => {
                    let stated = |r: &String| declared.get(r.as_str()).into_iter().flatten().find(|d| d.made);
                    let sized = |r: &String| match stated(r) {
                        Some(d) => format!("{r}:{}", d.size),
                        None => r.clone(),
                    };
                    let results: Vec<String> = op.results.iter().map(sized).collect();
                    put(text, lines, (op.line, op.via), &op.line(&results));
                    op.results.iter().for_each(|r| checks(r, text, lines));
                    made.extend(&op.results);
                }
                Item::Loop(l) => {
                    for (round, gives) in l.rounds.iter().zip(&l.gives) {
                        for given in gives {
                            put(text, lines, (given.line, given.via), &given.text());
                            made.extend(&given.results);
                        }
                        level(round, dropped, declared, text, lines, made);
                    }
                }
                Item::If(b) => {
                    let at = (b.line, b.via);
                    put(text, lines, at, &format!("if {}\n", b.cond));
                    write(&b.then, dropped, declared, text, lines);
                    put(text, lines, at, "else\n");
                    write(&b.other, dropped, declared, text, lines);
                    put(text, lines, at, "end\n");
                    for [result, then, other] in &b.merges {
                        put(text, lines, at, &format!("{result} = {then} else {other}\n"));
                        made.push(result);
                    }
                    b.merges.iter().for_each(|m| checks(&m[0], text, lines));
                }
                Item::Hint(names, line, via) => {
                    for h in names {
                        let size = declared.get(h.as_str()).into_iter().flatten().find(|d| d.made);
                        let size = size.map_or(String::new(), |d| format!(":{}", d.size));
                        put(text, lines, (*line, *via), &format!("hint {h}{size}\n"));
                        checks(h, text, lines);
                    }
                }
                // a sub is inlined as a function is
                Item::Call(c) => level(&c.items, dropped, declared, text, lines, made),
            }
        }
    }
    let mut made = Vec::new();
    level(items, dropped, declared, text, lines, &mut made);
    let gone: Vec<&str> = dropped.iter().filter(|d| made.contains(d)).map(String::as_str).collect();
    if !gone.is_empty() {
        put(text, lines, (0, None), &format!("drop {}\n", gone.join(" ")));
    }
}

type Env = HashMap<String, String>;
/// Scripts, the varops of their copies and moves and the order they read hints in, by the program they were
/// scheduled from and the beam widths.
type Scheduled = HashMap<(String, Vec<usize>), Piece>;
/// The code of a piece, the varops of its copies and moves, and the hints in the order it reads them.
type Piece = (Vec<u8>, u64, Vec<String>);

/// Code, with its bytes counted as the script holds them, the rounds of loops in it once as a macro does, and the
/// varops of its copies and moves each time it runs, every round of the loops in it included.
#[derive(Clone)]
struct Made {
    script: Vec<u8>,
    once: usize,
    varops: u64,
    /// The hints in the order the code reads them.
    hints: Vec<String>,
}
/// The code of the rounds and sides that are in the script, and the ways they are laid out.
type Settled = (HashSet<Vec<u8>>, Vec<Way>);
/// The names of a stack and an altstack, bottom to top.
type Layout = (Vec<String>, Vec<String>);

#[derive(Clone, Copy)]
struct Scope {
    /// How many of the functions can be called.
    visible: usize,
    via: Option<usize>,
    /// Outside of functions and branches, where a loop may take an array of `in`.
    top: bool,
    /// Inside a side of a branch, also through a call.
    branch: bool,
}

fn located(line: usize, via: Option<usize>, error: String) -> String {
    match via {
        _ if error.starts_with("line ") => error,
        Some(via) => format!("line {line} (called from line {via}): {error}"),
        None => format!("line {line}: {error}"),
    }
}

#[derive(Clone)]
struct Expander<'a> {
    functions: &'a [Function],
    /// What the constants, parameters and literals push, by name.
    values: HashMap<String, String>,
    /// The values of each list of constants.
    lists: HashMap<String, Vec<String>>,
    /// The round number that each value naming one stands for.
    numbers: HashMap<String, usize>,
    /// The values of lists that rounds read, each with the value of its round number and the name of its
    /// list, until the loop of that number takes them: they are pushed before the round.
    listed: Vec<(String, String, Op)>,
    /// The items of each array of `in`, the first to be taken first; `None` once a loop took them.
    arrays: HashMap<String, Option<Vec<String>>>,
    /// How many values each source name was given.
    bound: HashMap<String, usize>,
    /// The values of `drop` lines.
    dropped: Vec<String>,
    /// How many loops were expanded.
    loops: usize,
    /// The names that get a value of their own before a loop, by the number of the loop; `None` for all that
    /// the loop changes.
    own: Option<HashSet<(usize, String)>>,
    /// The values made so, each with its loop and name.
    owned: Vec<(String, usize, String)>,
    /// The scripts of the programs scheduled so far, by program and beam widths.
    scheduled: Arc<Mutex<Scheduled>>,
    /// The rounds and sides that are in the script so far, as scheduled to compare layouts, and their layouts.
    settled: Arc<Mutex<Settled>>,
    /// The sizes the source declares, each for the value its name stands for there.
    declared: Vec<Stated>,
    /// What the pieces are scheduled for.
    cost: Cost,
    /// The hints declared, every value of each.
    hints: HashSet<String>,
    /// The subs whose calls are compiled where they run.
    placed: HashSet<usize>,
    /// For each sub compiled once, the varops of the copies and moves of its body each time it runs.
    call_varops: HashMap<usize, u64>,
    /// For each placed sub, the bytes of the code of its first call in the script.
    placed_bytes: Arc<Mutex<HashMap<usize, usize>>>,
    /// For each placed sub and beam widths, the program and schedule of its first call, and what it costs: later
    /// calls replay it.
    replays: Arc<Mutex<Replays>>,
}

/// The program and schedule of the first call of each placed sub, by sub and beam widths, and its cost.
type Replays = HashMap<(usize, Vec<usize>), (Arc<Program>, Vec<crate::schedule::Move>, u64)>;

impl Expander<'_> {
    /// Notes the sizes `sizes` declares for the values that `env` has under their names.
    fn declare(&mut self, sizes: &Sizes, env: &Env, line: usize, via: Option<usize>, made: bool) -> Result<(), String> {
        for (name, size) in sizes {
            let value = match env.get(name) {
                Some(value) => value.clone(),
                None if self.values.contains_key(name) => name.clone(),
                None => return Err(format!("{name} is not defined")),
            };
            // a constant among the digits of a size: `leaf:LEAF`, `x:<Q`
            let (mut text, mut word) = (String::new(), String::new());
            for c in size.chars().chain([' ']) {
                if c.is_ascii_alphanumeric() || c == '_' {
                    word.push(c);
                    continue;
                }
                text += self.values.get(&word).filter(|_| is_name(&word)).unwrap_or(&word);
                word.clear();
                text.push(c);
            }
            let size = text.trim_end().to_string();
            crate::sizes::Size::parse(&size)?;
            self.declared.push(Stated { value, size, line, via, made });
        }
        Ok(())
    }

    fn fresh(&mut self, base: &str) -> String {
        let n = self.bound.entry(base.to_string()).or_insert(0);
        *n += 1;
        if *n == 1 {
            base.to_string()
        } else {
            format!("{base}'{n}")
        }
    }

    fn bindable(&self, name: &str) -> Result<(), String> {
        if self.values.contains_key(name) {
            return Err(format!("{name} is a constant"));
        }
        if self.arrays.contains_key(name) {
            return Err(format!("{name} is an array"));
        }
        if self.lists.contains_key(name) {
            return Err(format!("{name} is a list of constants"));
        }
        Ok(())
    }

    fn number(&self, text: &str) -> Result<usize, String> {
        let digits = self.constant(text).map_err(|e| format!("{text} is not a count: {e}"))?;
        digits.parse().map_err(|_| format!("{text} is not a count"))
    }

    /// The value of an expression over constants and, with `env`, round numbers: as a source writes it, and
    /// the values of the round numbers it reads.
    fn evaluate(&self, text: &str, env: &Env) -> Result<(String, Vec<String>), String> {
        let mut rounds: Vec<String> = Vec::new();
        let mut names = |name: &str, index: Option<usize>| -> Result<String, String> {
            if let Some(n) = index {
                let Some(values) = self.lists.get(name) else {
                    return Err(format!("{name} is not a list of constants"));
                };
                let none = || format!("{name} has {} values: there is no {name}[{n}]", values.len());
                return values.get(n).cloned().ok_or_else(none);
            }
            match (env.get(name), self.values.get(name)) {
                (Some(value), _) => match self.numbers.get(value) {
                    Some(number) => {
                        rounds.extend((!rounds.contains(value)).then(|| value.clone()));
                        Ok(number.to_string())
                    }
                    None => {
                        Err(format!("{name} is a value of the stack: an expression is of constants and round numbers"))
                    }
                },
                (None, Some(text)) => Ok(text.clone()),
                (None, None) if self.lists.contains_key(name) => {
                    Err(format!("{name} is a list: `{name}[j]` is its value for round j"))
                }
                (None, None) => Err(format!("{name} is not defined")),
            }
        };
        let literal = crate::expr::evaluate(text, &mut names)?.text();
        Ok((value(&literal)?, rounds))
    }

    /// The value of an expression over constants. A number or data alone stays as it is written.
    fn constant(&self, text: &str) -> Result<String, String> {
        match value(text) {
            Ok(literal) => Ok(literal),
            Err(_) => self.evaluate(text, &Env::new()).map(|v| v.0),
        }
    }

    fn resolve(
        &mut self,
        arg: &Arg,
        line: usize,
        env: &Env,
        scope: Scope,
        out: &mut Vec<Item>,
    ) -> Result<String, String> {
        match arg {
            Arg::Name(n) => match env.get(n) {
                Some(v) => Ok(v.clone()),
                None if self.values.contains_key(n) => Ok(n.clone()),
                None if self.arrays.contains_key(n) => Err(format!("{n} is an array: a `for` loop takes its items")),
                None if self.lists.contains_key(n) => Err(format!("{n} is a list: `{n}[j]` is its value for round j")),
                None => Err(format!("{n} is not defined")),
            },
            Arg::Value(v) => {
                let name = format!("_{}", v.strip_prefix('0').filter(|r| r.starts_with('x')).unwrap_or(v));
                self.values.insert(name.clone(), v.clone());
                Ok(name)
            }
            Arg::Expr(text) => {
                let (literal, rounds) = self.evaluate(text, env)?;
                // without a round number it is a constant like any other
                let round = match rounds.as_slice() {
                    [] => return self.resolve(&Arg::Value(literal), line, env, scope, out),
                    [round] => round.clone(),
                    _ => {
                        let why = "a value is pushed before the rounds of one";
                        return Err(format!("{text} reads the numbers of two loops: {why}"));
                    }
                };
                // one value for a round, however often the round reads it
                let key: String = text.split_whitespace().collect();
                if let Some(known) = self.listed.iter().find(|(r, k, _)| *r == round && *k == key) {
                    return Ok(known.2.results[0].clone());
                }
                // named after its list, or after the round number
                let head: String = key.chars().take_while(|c| c.is_ascii_alphanumeric() || *c == '_').collect();
                let number = round.split('\'').next().unwrap_or_default();
                let base = if self.lists.contains_key(&head) { head } else { format!("{number}_") };
                let value = self.fresh(&base);
                let (results, operands) = (vec![value.clone()], Vec::new());
                let op = Op::new(results, operands, literal, line, scope.via, false);
                self.listed.push((round, key, op));
                Ok(value)
            }
            Arg::Call(c) => {
                let mut results = self.call(c, line, env, scope, out)?;
                if results.len() != 1 {
                    return Err(format!("{} gives {} values where one is needed", c.name, results.len()));
                }
                Ok(results.remove(0))
            }
        }
    }

    /// Inlines a call; gives the values of its results.
    fn call(
        &mut self,
        call: &Call,
        line: usize,
        env: &Env,
        scope: Scope,
        out: &mut Vec<Item>,
    ) -> Result<Vec<String>, String> {
        let functions = self.functions;
        let Some(index) = functions[..scope.visible].iter().position(|f| f.name == call.name) else {
            return Err(match functions.iter().any(|f| f.name == call.name) {
                true => format!("{} is defined further down: a function calls only the ones above it", call.name),
                false => format!("{} is not a function", call.name),
            });
        };
        let f = &functions[index];
        if f.params.len() != call.args.len() {
            return Err(format!("{} takes {} values, not {}", f.name, f.params.len(), call.args.len()));
        }
        let mut inner = Env::new();
        for (p, a) in f.params.iter().zip(&call.args) {
            self.bindable(p)?;
            inner.insert(p.clone(), self.resolve(a, line, env, scope, out)?);
        }
        self.declare(&f.sizes.0, &inner, line, scope.via, false)?;
        let operands: Vec<String> = f.params.iter().map(|p| inner[p].clone()).collect();
        let via = scope.via;
        let scope = Scope { visible: index, via: scope.via.or(Some(line)), top: false, branch: scope.branch };
        // a sub is inlined as a function is, and the caller's code runs it as one operation
        let mut body = Vec::new();
        self.statements(&f.body, &mut inner, scope, if f.sub { &mut body } else { out })?;
        let result = |r: &String| inner.get(r).cloned().ok_or(format!("{}: its result {r} is not defined", f.name));
        let results = f.results.iter().map(result).collect::<Result<Vec<_>, _>>()?;
        if f.sub {
            let mut op = Op::new(results.clone(), operands, String::new(), line, via, false);
            op.call = true;
            out.push(Item::Call(Box::new(SubCall { op, sub: index, items: body })));
        }
        self.declare(&f.sizes.1, &inner, line, scope.via.filter(|&via| via != line), false)?;
        Ok(results)
    }

    fn statements(
        &mut self,
        stmts: &[(usize, Stmt)],
        env: &mut Env,
        scope: Scope,
        out: &mut Vec<Item>,
    ) -> Result<(), String> {
        for (line, stmt) in stmts {
            self.statement(*line, stmt, env, scope, out).map_err(|e| located(*line, scope.via, e))?;
        }
        Ok(())
    }

    fn statement(
        &mut self,
        line: usize,
        stmt: &Stmt,
        env: &mut Env,
        scope: Scope,
        out: &mut Vec<Item>,
    ) -> Result<(), String> {
        match stmt {
            Stmt::Op { results, operands, code, raw, sizes } => {
                let operands =
                    operands.iter().map(|a| self.resolve(a, line, env, scope, out)).collect::<Result<Vec<_>, _>>()?;
                // a round number or a value of a list is pushed before the round, not where it is read
                // an expression among the instructions is a constant
                let token = |t: &String| -> Result<String, String> {
                    if !t.starts_with('(')
                        && !t.contains('[')
                        && !env.get(t).is_some_and(|v| self.numbers.contains_key(v))
                    {
                        return Ok(self.values.get(t).filter(|_| is_name(t)).unwrap_or(t).clone());
                    }
                    match self.evaluate(t, env)? {
                        (value, rounds) if rounds.is_empty() => Ok(value),
                        _ => {
                            Err(format!("{t} differs from round to round: name it among the operands, before the `:`"))
                        }
                    }
                };
                let code = code.iter().map(token).collect::<Result<Vec<_>, _>>()?.join(" ");
                let mut made = Vec::new();
                for r in results {
                    self.bindable(r)?;
                    made.push(self.fresh(r));
                    env.insert(r.clone(), made[made.len() - 1].clone());
                }
                out.push(Item::Op(Op::new(made, operands, code, line, scope.via, *raw)));
                self.declare(sizes, env, line, scope.via, true)?;
            }
            Stmt::Call { results, call, sizes } => {
                let values = self.call(call, line, env, scope, out)?;
                if values.len() != results.len() {
                    return Err(format!(
                        "{} gives {} values, but {} are named",
                        call.name,
                        values.len(),
                        results.len()
                    ));
                }
                for (r, v) in results.iter().zip(values) {
                    self.bindable(r)?;
                    env.insert(r.clone(), v);
                }
                self.declare(sizes, env, line, scope.via, false)?;
            }
            Stmt::Rename { results, values, sizes } => {
                if results.len() != values.len() || results.is_empty() {
                    return Err(
                        "expected `results = operands : instructions`, a call, or as many names as values".into()
                    );
                }
                let values =
                    values.iter().map(|v| env.get(v).cloned().ok_or(format!("{v} is not a value of the stack")));
                for (r, v) in results.iter().zip(values.collect::<Result<Vec<_>, _>>()?) {
                    self.bindable(r)?;
                    env.insert(r.clone(), v);
                }
                self.declare(sizes, env, line, scope.via, false)?;
            }
            Stmt::Hint { names, sizes } => {
                if scope.branch {
                    return Err("a `hint` inside a side of an `if` is not done yet".into());
                }
                let mut made = Vec::new();
                for n in names {
                    self.bindable(n)?;
                    made.push(self.fresh(n));
                    env.insert(n.clone(), made[made.len() - 1].clone());
                }
                self.hints.extend(made.iter().cloned());
                out.push(Item::Hint(made, line, scope.via));
                self.declare(sizes, env, line, scope.via, true)?;
            }
            Stmt::Drop(names) => {
                for n in names {
                    self.dropped.push(env.remove(n).ok_or(format!("{n} is not defined"))?);
                }
            }
            Stmt::If { cond, then, other } => {
                let cond = self.resolve(cond, line, env, scope, out)?;
                if self.values.contains_key(&cond) {
                    return Err("the condition is a constant: the branch is decided".into());
                }
                let mut outer: Vec<String> = env.keys().cloned().collect();
                outer.sort();
                let mut side = |stmts: &[(usize, Stmt)]| {
                    let (mut names, mut items) = (env.clone(), Vec::new());
                    self.statements(stmts, &mut names, Scope { top: false, branch: true, ..scope }, &mut items)?;
                    match outer.iter().find(|n| !names.contains_key(*n)) {
                        Some(gone) => Err(format!("{gone} is dropped in the branch, but defined before it")),
                        None => Ok((items, names)),
                    }
                };
                let ((then, yes), (other, no)) = (side(then)?, side(other)?);
                // what only one side names is gone after the branch; a name with two values is one value then
                let mut both: Vec<&String> = yes.keys().filter(|n| no.contains_key(*n)).collect();
                both.sort();
                let mut merges = Vec::new();
                for n in both {
                    let value = match yes[n] == no[n] {
                        true => yes[n].clone(),
                        false => {
                            merges.push([self.fresh(n), yes[n].clone(), no[n].clone()]);
                            merges[merges.len() - 1][0].clone()
                        }
                    };
                    env.insert(n.clone(), value);
                }
                out.push(Item::If(Branch { line, via: scope.via, cond, then, other, merges }));
            }
            Stmt::Loop { count, range, names, array, body, sizes } => {
                let (count, items, from) = match (count, range) {
                    (Some(count), _) => (self.number(count)?, Vec::new(), None),
                    (None, Some((from, to))) => {
                        let (from, to) = (self.number(from)?, self.number(to)?);
                        if to <= from {
                            return Err(format!("the range {from}..{to} has no round"));
                        }
                        (to - from, Vec::new(), Some(from))
                    }
                    (None, None) => {
                        let items = match self.arrays.get_mut(array).filter(|_| scope.top) {
                            Some(items) => items.take().ok_or(format!("an earlier loop took the items of {array}"))?,
                            None => return Err(format!("{array} is not an array of `in`")),
                        };
                        if items.len() % names.len() != 0 {
                            return Err(format!(
                                "{array} has {} items: not a multiple of {}",
                                items.len(),
                                names.len()
                            ));
                        }
                        (items.len() / names.len(), items, None)
                    }
                };
                if count == 0 || count > MAX_ROUNDS {
                    return Err(format!("a loop has 1 to {MAX_ROUNDS} rounds, not {count}"));
                }
                for n in names {
                    self.bindable(n)?;
                    if env.contains_key(n) {
                        return Err(format!("{n} is already defined"));
                    }
                }
                let mut outer: Vec<String> = env.keys().cloned().collect();
                outer.sort();
                let inside = scope;
                // a name the loop changes gets a value of its own first, where another name stands for the same
                // value: for the loop they are two
                self.loops += 1;
                // what a round names: items of the array, or its number, a value of its own in every round
                let named = |x: &mut Self, round: usize| match from {
                    Some(from) => {
                        let value = x.fresh(&names[0]);
                        x.numbers.insert(value.clone(), from + round);
                        vec![value]
                    }
                    None => items[round * names.len()..][..names.len()].to_vec(),
                };
                let (mut trial, mut after) = (self.clone(), env.clone());
                let first = named(&mut trial, 0);
                trial.round(body, (names, sizes, line), &first, &outer, &mut after, inside)?;
                let changed: Vec<&String> = outer.iter().filter(|n| after[*n] != env[*n]).collect();
                for n in changed {
                    let id = (self.loops, n.clone());
                    if self.own.as_ref().is_some_and(|own| !own.contains(&id)) {
                        continue;
                    }
                    let (own, value) = (self.fresh(n), env[n].clone());
                    self.owned.push((own.clone(), id.0, id.1));
                    let (results, operands) = (vec![own.clone()], vec![value]);
                    out.push(Item::Op(Op::new(results, operands, String::new(), line, scope.via, false)));
                    env.insert(n.clone(), own);
                }
                let mut chains: Vec<Vec<String>> = outer.iter().map(|n| vec![env[n].clone()]).collect();
                let (mut rounds, mut takes, mut gives) = (Vec::new(), Vec::new(), Vec::new());
                for r in 0..count {
                    let taken = named(self, r);
                    let round = self.round(body, (names, sizes, line), &taken, &outer, env, inside)?;
                    // the number is pushed before the round, if the round reads it
                    let number = from
                        .filter(|_| read(&round).contains(&&taken[0]))
                        .map(|from| Op::new(taken.clone(), Vec::new(), (from + r).to_string(), line, scope.via, false));
                    // and so are the values of lists it reads
                    let mut given: Vec<Op> = number.into_iter().collect();
                    if from.is_some() {
                        let (own, other) = std::mem::take(&mut self.listed).into_iter().partition(|g| g.0 == taken[0]);
                        self.listed = other;
                        given.extend(own.into_iter().map(|g: (String, String, Op)| g.2));
                    }
                    takes.push(if from.is_some() { Vec::new() } else { taken.iter().rev().cloned().collect() });
                    gives.push(given);
                    rounds.push(round);
                    for (chain, n) in chains.iter_mut().zip(&outer) {
                        chain.push(env[n].clone());
                    }
                }
                chains.retain(|c| c.windows(2).any(|w| w[0] != w[1]));
                if rounds[0].is_empty() {
                    return Err("the loop does nothing".into());
                }
                if chains.iter().flatten().any(|v| self.values.contains_key(v)) {
                    return Err("a name that changes in the loop stands for a constant".into());
                }
                out.push(Item::Loop(Loop { line, rounds, takes, gives, chains }));
            }
        }
        Ok(())
    }

    /// The operations of one round of a loop, which names the items it takes `names`, with the sizes declared
    /// for them at the line of the loop. Of `env`, the names of before the loop (`outer`, sorted) remain.
    fn round(
        &mut self,
        body: &[(usize, Stmt)],
        (names, sizes, line): (&[String], &Sizes, usize),
        taken: &[String],
        outer: &[String],
        env: &mut Env,
        scope: Scope,
    ) -> Result<Vec<Item>, String> {
        env.extend(names.iter().cloned().zip(taken.iter().cloned()));
        self.declare(sizes, env, line, scope.via, false)?;
        let mut made = Vec::new();
        self.statements(body, env, scope, &mut made)?;
        env.retain(|n, _| outer.binary_search(n).is_ok());
        match outer.iter().find(|n| !env.contains_key(*n)) {
            Some(gone) => Err(format!("{gone} is dropped in the loop, but defined before it")),
            None => Ok(made),
        }
    }

    /// The lines that define the constants among `names`.
    fn constants<'a>(&self, names: impl Iterator<Item = &'a String>) -> String {
        let mut seen = HashSet::new();
        let used = names.filter(|n| self.values.contains_key(*n) && seen.insert(*n));
        used.map(|n| format!("{n} = : {}\n", self.values[n])).collect()
    }

    /// The `drop` line for the values among `made` that are dropped.
    fn drops(&self, made: HashSet<&String>) -> String {
        let dropped: Vec<&str> = self.dropped.iter().filter(|d| made.contains(d)).map(String::as_str).collect();
        if dropped.is_empty() {
            String::new()
        } else {
            format!("drop {}\n", dropped.join(" "))
        }
    }

    /// The program that takes the stacks from `before` to `after` by running `ops`; `None` if there is nothing to
    /// do. What lies below on both sides, in place and unread, is left out.
    fn piece(&self, before: &Layout, after: &Layout, ops: &[&Op]) -> Option<String> {
        let read: HashSet<&String> = ops.iter().flat_map(|o| &o.operands).collect();
        let count =
            |n: &String| [&before.0, &before.1, &after.0, &after.1].into_iter().flatten().filter(|m| *m == n).count();
        let above = |a: &[String], b: &[String]| {
            let kept = a.iter().zip(b).take_while(|(x, y)| x == y && !read.contains(x) && count(x) == 2).count();
            (a[kept..].to_vec(), b[kept..].to_vec())
        };
        let ((stack, stack_after), (alt, alt_after)) = (above(&before.0, &after.0), above(&before.1, &after.1));
        if ops.is_empty() && stack == stack_after && alt == alt_after {
            return None;
        }
        let mut text = format!("in {} | {}\n", stack.join(" "), alt.join(" "));
        text += &format!("out {} | {}\n", stack_after.join(" "), alt_after.join(" "));
        // the hints the operations read, and those calls take
        let mut hints: Vec<&String> = Vec::new();
        for op in ops {
            for h in op.operands.iter().filter(|v| self.hints.contains(*v)).chain(&op.hints) {
                if !hints.contains(&h) {
                    hints.push(h);
                }
            }
        }
        if !hints.is_empty() {
            text += &format!("hint {}\n", hints.iter().map(|h| h.as_str()).collect::<Vec<_>>().join(" "));
        }
        text += &self.constants(ops.iter().flat_map(|o| &o.operands).chain(&stack_after).chain(&alt_after));
        text.extend(ops.iter().map(|o| o.text()));
        Some(text + &self.drops(ops.iter().flat_map(|o| &o.results).collect()))
    }

    /// The code of a piece, the varops of its copies and moves, and the hints in the order it reads them.
    fn code(&self, before: &Layout, after: &Layout, ops: &[&Op], beams: &[usize]) -> Result<Piece, String> {
        let Some(text) = self.piece(before, after, ops) else { return Ok((Vec::new(), 0, Vec::new())) };
        // pieces that differ only in the names of their values are scheduled once
        let (text, names) = renamed(&text);
        let named = |(script, varops, hints): Piece| {
            let hints =
                hints.iter().map(|h| names[h.trim_start_matches('v').parse::<usize>().expect("a name")].clone());
            (script, varops, hints.collect())
        };
        let key = (text, beams.to_vec());
        if let Some(code) = self.scheduled.lock().expect("no thread panicked").get(&key) {
            return Ok(named(code.clone()));
        }
        // for varops, code that the compression makes the body of a macro pays 300 more for each instruction: the
        // rounds of loops, and most of the rest
        let substituted = if self.cost == Cost::Varops { SUBSTITUTED } else { 0 };
        let (found, varops) = schedule_charged(&Program::parse(&key.0)?, beams, self.cost, substituted)?;
        let code = (found.script, varops, found.hints);
        self.scheduled.lock().expect("no thread panicked").insert(key, code.clone());
        Ok(named(code))
    }

    /// The size a round or side counts in the script: its own, or that of a reference if the script has the
    /// code already.
    fn counted(&self, made: &Made) -> usize {
        let known = self.settled.lock().expect("no thread panicked").0.contains(&made.script);
        if known {
            made.once.min(SHARED)
        } else {
            made.once
        }
    }

    /// The script that takes the stacks from `input` to `output` by running `items`. The code between loops and
    /// branches is scheduled piece by piece, a loop as one round, a branch as its two sides. Around each of them
    /// the stacks are laid out the way that makes the code shortest, a round of a loop counted once as a macro
    /// holds it, or for [`Cost::Varops`] the way whose copies and moves cost the fewest varops, every round
    /// counted: the script comes with both. `settled` says that the code is part of the script and not one of the
    /// ways compared. `blocks` is given the size of every piece.
    fn compile(
        &self,
        items: &[Item],
        input: Layout,
        output: &Layout,
        beams: &[usize],
        settled: bool,
        mut blocks: Option<&mut Vec<Block>>,
    ) -> Result<Made, String> {
        // only the outermost code tries its layouts in threads
        let threads = blocks.is_some();
        // what is read after each item
        let mut later: Vec<HashSet<&String>> = Vec::new();
        let mut live: HashSet<&String> = output.0.iter().chain(&output.1).collect();
        for item in items.iter().rev() {
            later.push(live.clone());
            live.extend(read(std::slice::from_ref(item)));
        }
        later.reverse();
        // whether hints are read from each item on: values may be parked on the altstack only where none are,
        // as they would lie above the hints still waiting there
        let mut hinted = vec![false; items.len() + 1];
        if !self.hints.is_empty() {
            for i in (0..items.len()).rev() {
                hinted[i] = hinted[i + 1] || reads_hints(std::slice::from_ref(&items[i]), &self.hints);
            }
        }
        let (mut script, mut once, mut varops, mut hints) = (Vec::new(), 0, 0, Vec::new());
        let (mut at, mut pending): (Layout, Vec<&Op>) = (input, Vec::new());
        let mut last = None;
        for (i, item) in items.iter().enumerate() {
            let join = match item {
                Item::Op(op) if !op.raw => {
                    pending.push(op);
                    continue;
                }
                Item::Call(c) if self.placed.contains(&c.sub) => self.placed_call(c, &at, &pending, &later[i]),
                Item::Call(c) => {
                    // the body runs at every call
                    varops += self.call_varops.get(&c.sub).copied().unwrap_or(0);
                    pending.push(&c.op);
                    continue;
                }
                Item::Hint(..) => continue,
                Item::Op(op) => self.raw(op, &at, &pending, &later[i])?,
                Item::Loop(l) => self.repeated(l, &at, &pending, &later[i], !hinted[i])?,
                Item::If(b) => self.branched(b, &at, &pending, &later[i]),
            };
            let Join { what, line, rounds, pushes, first, every, near, layout, body } = &join;
            let fail = |e: String| format!("the {what} at line {line}: {e}");
            // the layout with the smallest code, counting the code that leads to it and, where only operations
            // follow, the code after it
            let rest: Option<Vec<&Op>> = items[i + 1..]
                .iter()
                .filter(|x| !matches!(x, Item::Hint(..)))
                .map(|x| match x {
                    Item::Op(op) if !op.raw => Some(op),
                    Item::Call(c) if !self.placed.contains(&c.sub) => Some(&c.op),
                    _ => None,
                })
                .collect();
            let mut best = first[0].clone();
            if first.len() > 1 || every.is_some() {
                // the size of a way's code, whether the script has that code already, and its varops
                let size = |ways: &[Way]| {
                    let one = |w: &Way| body(w, &LAYOUT_BEAM, false).map(|m| (self.counted(&m), m.once, m.varops));
                    let sizes = each(ways, threads, one).into_iter().collect::<Result<Vec<_>, _>>().map_err(fail)?;
                    let sizes = sizes.into_iter().map(|(counted, own, varops)| (counted, counted < own, varops));
                    Ok::<_, String>(sizes.collect::<Vec<_>>())
                };
                // what the ways are compared by
                let key = |s: &(usize, bool, u64)| match self.cost {
                    Cost::Bytes => s.0 as u64,
                    Cost::Varops => s.2,
                };
                let mut ways = first.clone();
                let mut sizes = size(&ways)?;
                // how many more are tried depends on the size of a round: all of them, or from the smallest the
                // ways next to it, as long as that finds a smaller one
                let least = sizes.iter().map(|s| s.0).min().unwrap_or(0).max(1);
                // (none if the script has the code of one of them already)
                let search = every.is_some() && !sizes.iter().any(|s| s.1);
                let tries = if search { LAYOUT_WORK / least.saturating_pow(3) } else { 0 };
                if let Some(every) = every.as_ref().filter(|every| every.len() <= tries) {
                    let more: Vec<Way> = every.iter().filter(|w| !ways.contains(w)).cloned().collect();
                    sizes.extend(size(&more)?);
                    ways.extend(more);
                }
                let mut widened = vec![false; ways.len()];
                while ways.len() < tries {
                    let least = sizes.iter().map(key).min().unwrap_or(0);
                    let Some(from) = (0..ways.len()).find(|&k| !widened[k] && key(&sizes[k]) == least) else { break };
                    widened[from] = true;
                    let mut more: Vec<Way> = Vec::new();
                    for way in near(&ways[from]) {
                        if !ways.contains(&way) && !more.contains(&way) {
                            more.push(way);
                        }
                    }
                    more.truncate(tries - ways.len());
                    sizes.extend(size(&more)?);
                    widened.resize(ways.len() + more.len(), false);
                    ways.extend(more);
                }
                // with the code around it, scheduled with `beams`: its bytes, or the varops of every round
                let whole = |k: usize, beams: &[usize]| -> Result<u64, String> {
                    let (stacks, then) = layout(&ways[k]);
                    let before = self.code(&at, &stacks, &pending, beams)?;
                    let after = match &rest {
                        Some(rest) => self.code(&then, output, rest, beams)?,
                        None => (Vec::new(), 0, Vec::new()),
                    };
                    if self.cost == Cost::Varops {
                        let round = match beams == LAYOUT_BEAM {
                            true => sizes[k].2,
                            false => body(&ways[k], beams, false)?.varops,
                        };
                        return Ok(before.1 + round * *rounds as u64 + after.1);
                    }
                    let round = match sizes[k].1 || beams == LAYOUT_BEAM {
                        true => sizes[k].0,
                        false => body(&ways[k], beams, false)?.once,
                    };
                    Ok((before.0.len() + round + after.0.len()) as u64)
                };
                let choose = |among: Vec<usize>| -> Result<Option<usize>, String> {
                    let least = among.iter().map(|&k| sizes[k].0).min().unwrap_or(0);
                    let mut short: Vec<usize> = match self.cost {
                        Cost::Bytes => among.into_iter().filter(|&k| sizes[k].0 <= least + 2).collect(),
                        Cost::Varops => among,
                    };
                    short.sort_by_key(|&k| key(&sizes[k]));
                    short.truncate(SHORTLIST);
                    let totals = each(&short, threads, |&k| whole(k, &LAYOUT_BEAM));
                    let totals = totals.into_iter().collect::<Result<Vec<_>, _>>().map_err(fail)?;
                    Ok((0..short.len()).min_by_key(|&k| totals[k]).map(|k| short[k]))
                };
                let all = choose((0..ways.len()).collect())?.unwrap_or(0);
                // a way with values on the altstack is searched for further than the others and so more often
                // looks smaller than it is: it is taken if it still is smaller with the narrowest beam of the
                // script, where that is wider than the one the ways are compared with
                let wider: Vec<usize> =
                    beams.iter().copied().min().filter(|&b| b > LAYOUT_BEAM[0]).into_iter().collect();
                let on_stack = match ways[all].1 > 0 && !wider.is_empty() {
                    true => choose((0..ways.len()).filter(|&k| ways[k].1 == 0).collect())?,
                    false => None,
                };
                best = match on_stack {
                    Some(plain) => {
                        let (with, without) = (whole(all, &wider).map_err(fail)?, whole(plain, &wider).map_err(fail)?);
                        ways[if with < without { all } else { plain }].clone()
                    }
                    None => ways[all].clone(),
                };
            }
            let (stacks, then) = layout(&best);
            let before = self.code(&at, &stacks, &pending, beams);
            let (before, before_varops, before_hints) =
                before.map_err(|e| format!("the code before the {what} at line {line}: {e}"))?;
            hints.extend(before_hints);
            let made = body(&best, beams, settled).map_err(fail)?;
            // code that the script has already counts as a reference to it
            let compared = match settled || beams != LAYOUT_BEAM {
                true => body(&best, &LAYOUT_BEAM, false).map_err(fail)?,
                false => made.clone(),
            };
            // the hints each round reads, in the order the first reads its own
            match item {
                Item::Loop(l) if !made.hints.is_empty() => {
                    let first = declared_hints(&l.rounds[0]);
                    let at = |h: &String| first.iter().position(|f| *f == h).expect("a hint of the first round");
                    let order: Vec<usize> = made.hints.iter().map(at).collect();
                    for round in &l.rounds {
                        let own = declared_hints(round);
                        hints.extend(order.iter().map(|&k| own[k].clone()));
                    }
                }
                _ => hints.extend(made.hints.iter().cloned()),
            }
            if let (Item::Call(c), true) = (item, settled) {
                self.placed_bytes.lock().expect("no thread panicked").entry(c.sub).or_insert(made.script.len());
            }
            let (round, counted) = (made.script, made.once.min(self.counted(&compared)));
            varops += before_varops + made.varops * *rounds as u64;
            if settled {
                let mut known = self.settled.lock().expect("no thread panicked");
                known.0.insert(compared.script);
                if every.is_some() && !known.1.contains(&best) {
                    known.1.push(best.clone());
                }
            }
            let numbers: usize = pushes.iter().map(Vec::len).sum();
            if let Some(blocks) = blocks.as_deref_mut() {
                blocks.push(Block { line: 0, rounds: 1, bytes: before.len() });
                blocks.push(Block { line: *line, rounds: *rounds, bytes: round.len() });
                if numbers > 0 {
                    blocks.push(Block { line: *line, rounds: 1, bytes: numbers });
                }
            }
            once += before.len() + numbers + counted;
            script.extend(before);
            for r in 0..*rounds {
                script.extend(pushes.get(r).into_iter().flatten());
                script.extend(&round);
            }
            (at, pending, last) = (then, Vec::new(), Some((*what, *line)));
        }
        let (end, end_varops, end_hints) = self.code(&at, output, &pending, beams).map_err(|e| match last {
            Some((what, line)) => format!("the code after the {what} at line {line}: {e}"),
            None => e,
        })?;
        if let Some(blocks) = blocks {
            blocks.push(Block { line: 0, rounds: 1, bytes: end.len() });
        }
        once += end.len();
        script.extend(end);
        hints.extend(end_hints);
        Ok(Made { script, once, varops: varops + end_varops, hints })
    }

    /// Where the values lie that a loop or a branch leaves alone. It comes at the stacks `at` after `pending`,
    /// reads `used` and the array items `taken` first, and leaves `left`; `later` is read after it.
    fn rest(
        &self,
        at: &Layout,
        pending: &[&Op],
        later: &HashSet<&String>,
        used: &[&String],
        left: &[&String],
        taken: &[String],
    ) -> Rest {
        // what lives past it without going through it
        let known = at.0.iter().chain(&at.1).chain(pending.iter().flat_map(|o| &o.results));
        let mut through: Vec<&String> = Vec::new();
        for v in known {
            let free = !left.contains(&v) && !taken.contains(v) && !self.values.contains_key(v);
            if later.contains(v) && free && !through.contains(&v) {
                through.push(v);
            }
        }
        // it stays at the bottom of the stack, or on the altstack; what is not below the array lies between the
        // array and the values worked on, and the code reaches past it. What nothing reads any more stays too
        // while it lies below all that is read: it is cheaper to drop at the end
        let position = |v: &String| at.0.iter().position(|x| x == v);
        let lowest = taken.iter().map(position).collect::<Option<Vec<_>>>().and_then(|p| p.into_iter().min());
        let below = |v: &&String| taken.is_empty() || position(v).zip(lowest).is_some_and(|(p, low)| p < low);
        let unread = |v: &String| {
            let mut read = pending.iter().flat_map(|o| &o.operands).chain(used.iter().copied()).chain(taken);
            !later.contains(v) && !read.any(|r| r == v)
        };
        let rests = |v: &&String| through.contains(v) || unread(v);
        let mut bottom: Vec<String> = at.0.iter().take_while(|v| below(v) && rests(v)).cloned().collect();
        let mut aside: Vec<String> = at.1.iter().take_while(rests).cloned().collect();
        let on_stack = || through.iter().copied().filter(|v| !at.1.contains(v) && !bottom.contains(v));
        let between: Vec<String> = on_stack().filter(|v| !below(v)).cloned().collect();
        let more: Vec<String> = on_stack().filter(below).cloned().collect();
        bottom.extend(more);
        let more: Vec<String> = at.1.iter().filter(|v| through.contains(v) && !aside.contains(v)).cloned().collect();
        aside.extend(more);
        Rest { bottom, between, aside }
    }

    /// The stacks around raw instructions: their operands on top, in the order written, then their results.
    fn raw<'a>(&self, op: &'a Op, at: &Layout, pending: &[&Op], later: &HashSet<&String>) -> Result<Join<'a>, String> {
        let code = assemble(&op.code).map_err(|e| located(op.line, op.via, e))?;
        let used: Vec<&String> = op.operands.iter().collect();
        let Rest { bottom, aside, .. } = self.rest(at, pending, later, &used, &[], &[]);
        let below = |above: &[String]| (bottom.iter().chain(above).cloned().collect::<Vec<_>>(), aside.clone());
        let stacks = (below(&op.operands), below(&op.results));
        Ok(Join {
            what: "raw instructions",
            line: op.line,
            rounds: 1,
            pushes: Vec::new(),
            first: numbered(1),
            every: None,
            near: Box::new(|_| Vec::new()),
            layout: Box::new(move |_| stacks.clone()),
            body: Box::new(move |_, _, _| {
                Ok(Made { script: code.clone(), once: code.len(), varops: 0, hints: Vec::new() })
            }),
        })
    }

    /// The stacks around a call of a placed sub, which is compiled where it runs: before it, what lay there and is
    /// still read stays in place and the values the code before it made that are still read lie above, in the
    /// order made; after it, the operands that nothing reads later are gone from where they lay, and the results
    /// lie on top in the order declared.
    fn placed_call<'a>(&'a self, c: &'a SubCall, at: &Layout, pending: &[&Op], later: &HashSet<&String>) -> Join<'a> {
        let live = |v: &String| later.contains(v) || c.op.operands.contains(v);
        let mut made: Vec<String> = Vec::new();
        for v in pending.iter().flat_map(|o| &o.results) {
            if live(v) && !self.values.contains_key(v) && !made.contains(v) {
                made.push(v.clone());
            }
        }
        let stack: Vec<String> = at.0.iter().filter(|v| live(v)).cloned().chain(made).collect();
        let alt: Vec<String> = at.1.iter().filter(|v| live(v)).cloned().collect();
        let gone = |v: &&String| c.op.operands.contains(v) && !later.contains(v);
        let after_stack = stack.iter().filter(|v| !gone(v)).chain(&c.op.results).cloned().collect();
        let after_alt = alt.iter().filter(|v| !gone(v)).cloned().collect();
        let (before, after): (Layout, Layout) = ((stack, alt), (after_stack, after_alt));
        let around = (before.clone(), after.clone());
        // a body of one stretch of code, without hints, may replay the schedule of an earlier call
        let simple = c.items.iter().all(|item| match item {
            Item::Op(op) => !op.raw,
            Item::Call(inner) => !self.placed.contains(&inner.sub),
            _ => false,
        });
        Join {
            what: "call",
            line: c.op.line,
            rounds: 1,
            pushes: Vec::new(),
            first: numbered(1),
            every: None,
            near: Box::new(|_| Vec::new()),
            layout: Box::new(move |_| around.clone()),
            body: Box::new(move |_, beams, settled| {
                let replayed = match simple {
                    true => self.replayed(c, &before, &after, beams, settled)?,
                    false => None,
                };
                match replayed {
                    Some((made, true)) => Ok(made),
                    // a replay that costs more than the first call is kept if the search does not do better
                    Some((made, false)) => {
                        let searched = self.compile(&c.items, before.clone(), &after, beams, settled, None)?;
                        let cost = |m: &Made| match self.cost {
                            Cost::Bytes => m.script.len() as u64,
                            Cost::Varops => m.varops,
                        };
                        Ok(if cost(&searched) < cost(&made) { searched } else { made })
                    }
                    None => self.compile(&c.items, before.clone(), &after, beams, settled, None),
                }
            }),
        }
    }

    /// The code of a placed call whose body is one stretch of code without hints, `before` and `after` its
    /// stacks: the schedule of the first call of its sub in the script replayed where its items lie here, if that
    /// computes the call, with whether it costs at most 5% more than the first; the first call is searched, and
    /// its schedule kept. `None` where the call is to be compiled as code is.
    fn replayed(
        &self,
        c: &SubCall,
        before: &Layout,
        after: &Layout,
        beams: &[usize],
        settled: bool,
    ) -> Result<Option<(Made, bool)>, String> {
        let ops: Vec<&Op> = c
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Op(op) => Some(op),
                Item::Call(inner) => Some(&inner.op),
                _ => None,
            })
            .collect();
        // the bodies of the shared calls in it run at every call
        let bodies: u64 = c
            .items
            .iter()
            .filter_map(|item| match item {
                Item::Call(inner) => self.call_varops.get(&inner.sub).copied(),
                _ => None,
            })
            .sum();
        let Some(text) = self.piece(before, after, &ops) else { return Ok(None) };
        let program = Program::parse(&text)?;
        if program.unplaced() {
            return Ok(None);
        }
        let substituted = if self.cost == Cost::Varops { SUBSTITUTED } else { 0 };
        let key = (c.sub, beams.to_vec());
        let first = self.replays.lock().expect("no thread panicked").get(&key).cloned();
        let Some((first, moves, cost)) = first else {
            // the first call is searched where it is part of the script, and its schedule kept
            if !settled {
                return Ok(None);
            }
            let (found, _, moves) = schedule_charged_moves(&program, beams, self.cost, substituted)?;
            // in the form the replays take: runs of moves that one opcode does are that opcode
            let moves = tighten(moves);
            let wide = program.wide()?;
            let (script, charged) = (wide.code(&moves), wide.varops(&moves, substituted));
            program.verify(&script).map_err(|e| format!("internal error, the schedule is wrong: {e}"))?;
            let cost = match self.cost {
                Cost::Bytes => script.len() as u64,
                Cost::Varops => charged,
            };
            self.replays.lock().expect("no thread panicked").insert(key, (Arc::new(program), moves, cost));
            let once = script.len();
            return Ok(Some((Made { script, once, varops: charged + bodies, hints: found.hints }, true)));
        };
        let Some(moves) = replay(&first, &moves, &program) else { return Ok(None) };
        let moves = tighten(moves);
        let wide = program.wide()?;
        let script = wide.code(&moves);
        if program.verify(&script).is_err() {
            return Ok(None);
        }
        let charged = wide.varops(&moves, substituted);
        let own = match self.cost {
            Cost::Bytes => script.len() as u64,
            Cost::Varops => charged,
        };
        let once = script.len();
        let made = Made { script, once, varops: charged + bodies, hints: Vec::new() };
        Ok(Some((made, own * 100 <= cost * 105)))
    }

    /// The ways to lay out the stacks around a loop. One round is scheduled and repeated: the array lies below
    /// the values the rounds keep, and each round takes its items from the top of it.
    fn repeated<'a>(
        &'a self,
        l: &'a Loop,
        at: &Layout,
        pending: &[&Op],
        later: &HashSet<&String>,
        park: bool,
    ) -> Result<Join<'a>, String> {
        let (first, taken, count) = (&l.rounds[0], &l.takes[0], l.rounds.len());
        // what is pushed before a round lies on top of the stack when it starts
        let given = |round: usize| l.gives[round].iter().flat_map(|g| g.results.iter().cloned()).collect::<Vec<_>>();
        let mut pushes = Vec::new();
        for gives in l.gives.iter().filter(|gives| !gives.is_empty()) {
            let codes = gives.iter().map(|g| assemble(&g.code).map_err(|e| located(g.line, g.via, e)));
            pushes.push(codes.collect::<Result<Vec<_>, _>>()?.concat());
        }
        // the values of before the loop that a round reads
        let mut inside = made(first);
        inside.extend(l.gives[0].iter().flat_map(|g| &g.results));
        let mut reads: Vec<&String> = Vec::new();
        for v in read(first) {
            if !inside.contains(v) && !self.values.contains_key(v) && !taken.contains(v) && !reads.contains(&v) {
                reads.push(v);
            }
        }
        // the values kept from round to round, each with what it is before every round and after the last:
        // the names the loop changes, if it reads them or they are read after it, and what it only reads
        let kept = |c: &&Vec<String>| reads.contains(&&c[0]) || later.contains(&c[count]);
        let mut slots: Vec<Vec<String>> = l.chains.iter().filter(kept).cloned().collect();
        let only_read = reads.iter().filter(|r| l.chains.iter().all(|c| &c[0] != **r));
        slots.extend(only_read.map(|r| vec![(*r).clone(); count + 1]));
        // the code of the first round is repeated: every round must be the first with other values
        let words = |round: usize| {
            let own = l.gives[round].iter().flat_map(|g| &g.results).chain(&l.takes[round]);
            let values = own.chain(slots.iter().flat_map(|s| &s[round..round + 2]));
            let mut words: Vec<(bool, &str)> = values.map(|v| (true, v.as_str())).collect();
            outline(&l.rounds[round], &mut words);
            words
        };
        let pattern = words(0);
        let instance = |round: usize| {
            let (other, mut values) = (words(round), HashMap::new());
            let same = pattern.iter().zip(&other).all(|(&(named, a), &(also, b))| {
                named == also
                    && match named && !self.values.contains_key(a) {
                        true => *values.entry(a).or_insert(b) == b,
                        false => a == b,
                    }
            });
            same && pattern.len() == other.len()
        };
        if let Some(round) = (1..count).find(|&r| !instance(r)) {
            let why = "is not like the first: two names stand for one value";
            return Err(format!("the loop at line {}: round {} {why}", l.line, round + 1));
        }
        let left: Vec<&String> = slots.iter().map(|s| &s[count]).collect();
        let all_taken: Vec<String> = l.takes.iter().rev().flatten().cloned().collect();
        let used: Vec<&String> = slots.iter().map(|s| &s[0]).collect();
        let Rest { bottom, between, aside } = self.rest(at, pending, later, &used, &left, &all_taken);
        // the order of the kept values, and how many of them, the last of the order, lie on the altstack
        // between the rounds: a round then reaches the array without going past them
        let n = slots.len();
        let kept = move |(order, away): &Way, round: usize| -> Layout {
            let values = |part: &[usize]| part.iter().map(|&k| slots[k][round].clone()).collect::<Vec<_>>();
            let (stack, alt) = order.split_at(order.len() - away);
            (between.iter().cloned().chain(values(stack)).collect(), values(alt))
        };
        let around = kept.clone();
        let layout = move |way: &Way, round: usize| -> Layout {
            let taken = all_taken.iter().filter(|_| round == 0).cloned();
            let (stack, alt) = around(way, round);
            (bottom.iter().cloned().chain(taken).chain(stack).collect(), aside.iter().cloned().chain(alt).collect())
        };
        let pushed = given(0);
        let round = move |way: &Way| {
            let ((stack, alt), after) = (kept(way, 0), kept(way, 1));
            ((taken.iter().cloned().chain(stack).chain(pushed.iter().cloned()).collect::<Vec<_>>(), alt), after)
        };
        let body = move |way: &Way, beams: &[usize], settled: bool| {
            let (before, after) = round(way);
            self.compile(first, before, &after, beams, settled, None)
        };
        // the orders on the stack first, and those of the loops before it, as a round like one of theirs is
        // their macro. Then, for a few values, every order with every number of values on the altstack: of two
        // ways with code of one size the earlier is taken
        let mut ways: Vec<Way> = orders(n).into_iter().map(|o| (o, 0)).collect();
        {
            let known = self.settled.lock().expect("no thread panicked");
            let like = known.1.iter().filter(|w| w.0.len() == n && !ways.contains(w) && (park || w.1 == 0));
            let like: Vec<Way> = like.cloned().collect();
            ways.extend(like);
        }
        // where hints are read while values would be parked, the ways on the stack only
        let every = (n <= MAX_SPLIT && park).then(|| {
            let orders = permutations(n);
            (0..=n).flat_map(|away| orders.iter().map(move |o| (o.clone(), away))).collect::<Vec<Way>>()
        });
        let near = move |(order, away): &Way| {
            let on = n - away;
            let mut next: Vec<Way> = Vec::new();
            let moved = |from: usize, to: usize, away: usize| {
                let mut order = order.clone();
                let value = order.remove(from);
                order.insert(to, value);
                (order, away)
            };
            // a value of the stack to the top of the altstack, and one of the altstack to the top of the stack
            next.extend((0..on).filter(|_| park).map(|i| moved(i, n - 1, away + 1)));
            next.extend((on..n).map(|i| moved(i, on, away - 1)));
            // a value to another place of its stack
            for (low, high) in [(0, on), (on, n)] {
                for from in low..high {
                    next.extend((low..high).filter(|&to| to != from).map(|to| moved(from, to, *away)));
                }
            }
            next
        };
        Ok(Join {
            what: "loop",
            line: l.line,
            rounds: count,
            pushes,
            first: ways,
            every: Some(every.unwrap_or_default()).filter(|_| n > 0),
            near: Box::new(near),
            layout: Box::new(move |way| (layout(way, 0), layout(way, count))),
            body: Box::new(body),
        })
    }

    /// The ways to lay out the stacks around a branch. The values its sides work on lie on top, the condition
    /// above them. Both sides leave the same stack: a value that is one thing on one side and another on the
    /// other takes the place of either, or lies on top.
    fn branched<'a>(&'a self, b: &'a Branch, at: &Layout, pending: &[&Op], later: &HashSet<&String>) -> Join<'a> {
        let mut inside = made(&b.then);
        inside.extend(made(&b.other));
        let sources = b.merges.iter().flat_map(|m| &m[1..]);
        let mut reads: Vec<&String> = Vec::new();
        for v in read(&b.then).into_iter().chain(read(&b.other)).chain(sources) {
            if !inside.contains(v) && !self.values.contains_key(v) && !reads.contains(&v) {
                reads.push(v);
            }
        }
        let used: Vec<&String> = reads.iter().copied().chain([&b.cond]).collect();
        let Rest { bottom, aside, .. } = self.rest(at, pending, later, &used, &reads, &[]);
        let mut stacks: Vec<(Vec<String>, Vec<String>)> = Vec::new();
        for order in orders(reads.len()) {
            let before: Vec<String> = order.iter().map(|&k| reads[k].clone()).collect();
            for source in [2, 1] {
                let mut after: Vec<String> = Vec::new();
                for v in &before {
                    let merged = b.merges.iter().find(|m| &m[source] == v && !after.contains(&m[0]));
                    match (later.contains(v), merged) {
                        (true, _) => after.push(v.clone()),
                        (false, Some(m)) => after.push(m[0].clone()),
                        (false, None) => {}
                    }
                }
                let more: Vec<String> =
                    b.merges.iter().map(|m| &m[0]).filter(|r| !after.contains(r)).cloned().collect();
                after.extend(more);
                if !stacks.iter().any(|s| s.0 == before && s.1 == after) {
                    stacks.push((before.clone(), after));
                }
            }
        }
        let below = |above: &[String]| bottom.iter().chain(above).cloned().collect::<Vec<_>>();
        let layout = |s: &(Vec<String>, Vec<String>)| {
            let before = below(&s.0).into_iter().chain([b.cond.clone()]).collect();
            ((before, aside.clone()), (below(&s.1), aside.clone()))
        };
        let layouts: Vec<(Layout, Layout)> = stacks.iter().map(layout).collect();
        let body = move |way: &Way, beams: &[usize], settled: bool| {
            let (before, after) = &stacks[way.0[0]];
            let side = |items: &[Item], source: usize| {
                let value = |v: &String| b.merges.iter().find(|m| &m[0] == v).map_or(v, |m| &m[source]).clone();
                let after = (after.iter().map(value).collect(), Vec::new());
                self.compile(items, (before.clone(), Vec::new()), &after, beams, settled, None)
            };
            let (then, other) = (side(&b.then, 1)?, side(&b.other, 2)?);
            // one side runs: the costlier counts
            let varops = then.varops.max(other.varops);
            let (Made { script: then, once: then_once, .. }, Made { script: other, once: other_once, .. }) =
                (then, other);
            let once = then_once + other_once + if then.is_empty() || other.is_empty() { 2 } else { 3 };
            let script = match (then.is_empty(), other.is_empty()) {
                (true, false) => [vec![OP_NOTIF], other, vec![OP_ENDIF]].concat(),
                (_, true) => [vec![OP_IF], then, vec![OP_ENDIF]].concat(),
                _ => [vec![OP_IF], then, vec![OP_ELSE], other, vec![OP_ENDIF]].concat(),
            };
            Ok(Made { script, once, varops, hints: Vec::new() })
        };
        Join {
            what: "branch",
            line: b.line,
            rounds: 1,
            pushes: Vec::new(),
            first: numbered(layouts.len()),
            every: None,
            near: Box::new(|_| Vec::new()),
            layout: Box::new(move |way| layouts[way.0[0]].clone()),
            body: Box::new(body),
        }
    }
}

/// The code of one of the ways to lay out a loop or a branch, scheduled with the beams given.
type Body<'a> = Box<dyn Fn(&Way, &[usize], bool) -> Result<Made, String> + Sync + 'a>;
/// The ways next to one.
type Near<'a> = Box<dyn Fn(&Way) -> Vec<Way> + Sync + 'a>;
/// The stacks before and after a loop or a branch that is laid out one way.
type Around<'a> = Box<dyn Fn(&Way) -> (Layout, Layout) + Sync + 'a>;

/// One of the ways to lay out the stacks around a loop or a branch. For a loop, the order of the values it
/// keeps and how many of them, the last of the order, lie on the altstack; for a branch, its number.
type Way = (Vec<usize>, usize);

/// A loop or a branch, and the ways to lay out the stacks around it.
struct Join<'a> {
    what: &'static str,
    line: usize,
    rounds: usize,
    /// What is pushed before each round, for a loop whose rounds read their number; else empty.
    pushes: Vec<Vec<u8>>,
    /// The ways that are tried first.
    first: Vec<Way>,
    /// For a loop, all its ways if they are few: all are tried if the size of a round allows that many, and
    /// else the ways next to the smallest. `None` if `first` is all there are.
    every: Option<Vec<Way>>,
    /// The ways next to one.
    near: Near<'a>,
    /// The stacks before and after.
    layout: Around<'a>,
    /// The code of one round, and its size with the rounds of the loops in it counted once.
    body: Body<'a>,
}

/// The ways of a join that has `n` of them and none next to another.
fn numbered(n: usize) -> Vec<Way> {
    (0..n).map(|k| (vec![k], 0)).collect()
}

/// Where the values lie that a loop or a branch leaves alone: at the bottom of the stack, between a loop's array
/// and the values it keeps, and on the altstack.
struct Rest {
    bottom: Vec<String>,
    between: Vec<String>,
    aside: Vec<String>,
}

/// The names of `owned` whose value is read under another name as well, after the loop gave them their own.
fn shared(items: &[Item], output: &Layout, owned: &[(String, usize, String)]) -> HashSet<(usize, String)> {
    let mut all = Vec::new();
    events(items, &mut all);
    let mut shared = HashSet::new();
    for (i, event) in all.iter().enumerate() {
        let Event::Own(own, old) = event else { continue };
        let later = all[i + 1..].iter().any(|e| matches!(e, Event::Read(v) | Event::Kept(v) if v == old));
        if later || output.0.contains(old) || output.1.contains(old) {
            shared.extend(owned.iter().filter(|o| &o.0 == *own).map(|o| (o.1, o.2.clone())));
        }
    }
    shared
}

/// Removes what branches merge without anything reading it, and the branches that then do nothing.
fn unmerge(items: &mut Vec<Item>, output: &Layout, dropped: &[String]) {
    fn prune(items: &mut Vec<Item>, used: &HashSet<String>) -> bool {
        let mut changed = false;
        for item in items.iter_mut() {
            match item {
                Item::Op(_) | Item::Hint(..) => {}
                Item::Call(c) => changed |= prune(&mut c.items, used),
                Item::Loop(l) => l.rounds.iter_mut().for_each(|round| changed |= prune(round, used)),
                Item::If(b) => {
                    let merges = b.merges.len();
                    b.merges.retain(|m| used.contains(&m[0]));
                    changed |= prune(&mut b.then, used) | prune(&mut b.other, used) | (b.merges.len() < merges);
                }
            }
        }
        let before = items.len();
        items.retain(|i| !matches!(i, Item::If(b) if b.then.is_empty() && b.other.is_empty() && b.merges.is_empty()));
        changed | (items.len() < before)
    }
    loop {
        let mut all = Vec::new();
        events(items, &mut all);
        let read = all.iter().filter_map(|e| match e {
            Event::Read(v) | Event::Kept(v) => Some(*v),
            _ => None,
        });
        let used: HashSet<String> = read.chain(&output.0).chain(&output.1).chain(dropped).cloned().collect();
        if !prune(items, &used) {
            return;
        }
    }
}

/// The orders `n` values are tried in: all of them, or for many values the turns of the first and of its reverse.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n <= MAX_PERMUTED {
        return permutations(n);
    }
    let turn = |k: usize| (0..n).map(|i| (i + k) % n).collect::<Vec<_>>();
    (0..n).flat_map(|k| [turn(k), turn(k).into_iter().rev().collect()]).collect()
}

/// `f` of every item, a few at a time in threads if `threads` says so.
fn each<T: Sync, R: Send>(items: &[T], threads: bool, f: impl Fn(&T) -> R + Sync) -> Vec<R> {
    if !threads {
        return items.iter().map(f).collect();
    }
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let mut out = Vec::new();
    for chunk in items.chunks(threads) {
        out.extend(std::thread::scope(|s| {
            let handles: Vec<_> = chunk.iter().map(|x| s.spawn(|| f(x))).collect();
            handles.into_iter().map(|h| h.join().expect("schedule thread panicked")).collect::<Vec<_>>()
        }));
    }
    out
}

/// The source as one stretch of operations and loops.
struct Expanded<'a> {
    x: Expander<'a>,
    items: Vec<Item>,
    input: Layout,
    output: Layout,
    witness: Vec<String>,
    /// The lines of `in` and `out`.
    lines: (usize, usize),
}

fn expand<'a>(
    source: &'a Source,
    options: &Options,
    own: Option<HashSet<(usize, String)>>,
) -> Result<Expanded<'a>, String> {
    let mut x = Expander {
        functions: &source.functions,
        values: HashMap::new(),
        arrays: HashMap::new(),
        lists: HashMap::new(),
        numbers: HashMap::new(),
        listed: Vec::new(),
        bound: HashMap::new(),
        dropped: Vec::new(),
        loops: 0,
        own,
        owned: Vec::new(),
        scheduled: Arc::default(),
        settled: Arc::default(),
        declared: Vec::new(),
        cost: options.cost,
        hints: HashSet::new(),
        placed: HashSet::new(),
        call_varops: HashMap::new(),
        placed_bytes: Arc::default(),
        replays: Arc::default(),
    };
    // the constants and parameters
    for (n, _) in &options.params {
        if !source.declared.iter().any(|d| d.param && &d.name == n) {
            return Err(format!("{n} is not a `param` of the source"));
        }
    }
    for d in &source.declared {
        let fail = |e: String| format!("line {}: {e}", d.line);
        if let Some(list) = &d.list {
            let values = list.iter().map(|v| x.constant(v)).collect::<Result<Vec<_>, _>>().map_err(fail)?;
            x.lists.insert(d.name.clone(), values);
            continue;
        }
        let given = options.params.iter().rev().find(|(n, _)| d.param && n == &d.name).map(|(_, v)| value(v));
        let given = given.transpose().map_err(|e| format!("param {}: {e}", d.name))?;
        let v = match (given, &d.value) {
            (Some(given), _) => given,
            (None, Some(text)) => x.constant(text).map_err(fail)?,
            (None, None) => return Err(fail(format!("param {0} has no value: give one with --param {0}=…", d.name))),
        };
        x.values.insert(d.name.clone(), v);
    }
    // the stacks before
    let (stack, alt, in_line) = source.input.clone().unwrap_or_default();
    let mut env = Env::new();
    let (mut input, mut witness): (Layout, Vec<String>) = Default::default();
    for (n, count) in &stack {
        let fail = |e: String| format!("line {in_line}: {e}");
        x.bindable(n).map_err(fail)?;
        if env.contains_key(n) {
            return Err(fail(format!("{n} is named twice")));
        }
        match count {
            None => {
                env.insert(n.clone(), x.fresh(n));
                input.0.push(env[n].clone());
                witness.push(n.clone());
            }
            Some(count) => {
                let count = x.number(count).map_err(fail)?;
                let items: Vec<String> = (0..count).map(|_| x.fresh(n)).collect();
                input.0.extend(items.iter().rev().cloned());
                witness.extend((0..count).rev().map(|i| format!("{n}[{i}]")));
                x.arrays.insert(n.clone(), Some(items));
            }
        }
    }
    for n in &alt {
        x.bindable(n).map_err(|e| format!("line {in_line}: {e}"))?;
        if env.insert(n.clone(), x.fresh(n)).is_some() {
            return Err(format!("line {in_line}: {n} is named twice"));
        }
        input.1.push(env[n].clone());
    }
    // the sizes of `in` are those of the items, of an array those of each of its items
    for (n, size) in &source.sizes.0 {
        let items = x.arrays.get(n).cloned().flatten().unwrap_or_else(|| vec![n.clone()]);
        for item in items {
            let names: Env = [(n.clone(), env.get(&item).unwrap_or(&item).clone())].into();
            x.declare(&vec![(n.clone(), size.clone())], &names, in_line, None, true)
                .map_err(|e| format!("line {in_line}: {e}"))?;
        }
    }
    // the operations, and the stacks after
    let mut items = Vec::new();
    let scope = Scope { visible: source.functions.len(), via: None, top: true, branch: false };
    x.statements(&source.body, &mut env, scope, &mut items)?;
    let (stack, alt, out_line) = source.output.clone().ok_or("no `out` line")?;
    let side = |names: &[String]| {
        let value = |n: &String| match env.get(n) {
            Some(v) => Ok(v.clone()),
            None if x.values.contains_key(n) => Ok(n.clone()),
            None => Err(format!("line {out_line}: {n} is not defined")),
        };
        names.iter().map(value).collect::<Result<Vec<_>, _>>()
    };
    let output: Layout = (side(&stack)?, side(&alt)?);
    x.declare(&source.sizes.1, &env, out_line, None, false).map_err(|e| format!("line {out_line}: {e}"))?;
    // every item of `in` is read, or dropped by name: an item the leaf ignores is one a spender may change
    let read: HashSet<&String> = read(&items).into_iter().chain(&output.0).chain(&output.1).chain(&x.dropped).collect();
    let never = |n: &str| format!("line {in_line}: {n} is never used; say `drop {n}` if that is meant");
    if let Some(n) = x.arrays.iter().filter(|(_, items)| items.is_some()).map(|(n, _)| n).min() {
        return Err(format!("line {in_line}: no loop takes the items of {n}"));
    }
    let whole = |v: &&String| !x.arrays.keys().any(|a| v.split('\'').next() == Some(a));
    if let Some(v) = input.0.iter().chain(&input.1).filter(whole).find(|v| !read.contains(v)) {
        return Err(never(v));
    }
    Ok(Expanded { x, items, input, output, witness, lines: (in_line, out_line) })
}

/// A `sub` compiled once: its code, and for each hint it reads, in that order, its place among the hints it
/// declares.
struct Compiled {
    code: Vec<u8>,
    order: Vec<usize>,
}

/// The values made by operations of `items`, in loops and branches too, not by `hint` lines or by a new name for
/// a value.
fn made_by_operations(items: &[Item]) -> HashSet<&String> {
    let mut out = HashSet::new();
    for item in items {
        match item {
            Item::Op(op) if !op.code.is_empty() => out.extend(&op.results),
            Item::Call(c) => out.extend(&c.op.results),
            Item::Loop(l) => l.rounds.iter().for_each(|r| out.extend(made_by_operations(r))),
            Item::If(b) => {
                out.extend(made_by_operations(&b.then));
                out.extend(made_by_operations(&b.other));
                out.extend(b.merges.iter().map(|m| &m[0]));
            }
            Item::Op(_) | Item::Hint(..) => {}
        }
    }
    out
}

/// Gives every call of a compiled sub among `items` its code and its hints, in the order its body reads them.
fn fill(items: &mut [Item], compiled: &HashMap<usize, Compiled>) {
    for item in items {
        match item {
            Item::Call(c) => {
                if let Some(sub) = compiled.get(&c.sub) {
                    let declared: Vec<String> = declared_hints(&c.items).into_iter().cloned().collect();
                    c.op.code = format!("hex:{}", sub.code.iter().map(|b| format!("{b:02x}")).collect::<String>());
                    c.op.hints = sub.order.iter().map(|&k| declared[k].clone()).collect();
                }
                fill(&mut c.items, compiled);
            }
            Item::Loop(l) => l.rounds.iter_mut().for_each(|r| fill(r, compiled)),
            Item::If(b) => {
                fill(&mut b.then, compiled);
                fill(&mut b.other, compiled);
            }
            Item::Op(_) | Item::Hint(..) => {}
        }
    }
}

/// How often each sub runs in `items`, its calls from other subs included.
fn calls(items: &[Item], out: &mut HashMap<usize, usize>) {
    for item in items {
        match item {
            Item::Call(c) => {
                *out.entry(c.sub).or_default() += 1;
                calls(&c.items, out);
            }
            Item::Loop(l) => l.rounds.iter().for_each(|r| calls(r, out)),
            Item::If(b) => {
                calls(&b.then, out);
                calls(&b.other, out);
            }
            Item::Op(_) | Item::Hint(..) => {}
        }
    }
}

/// The name a source gives a value: `q` for `q'3`.
fn source_name(value: &str) -> &str {
    value.split('\'').next().unwrap_or(value)
}

/// Checks that each hint of `items` is read in one stretch of the code that declares it, between the same loops,
/// branches and raw instructions: it comes off the altstack there, and is not carried to another stretch. A
/// call reads the hints of its body where it runs. `outputs` are read at the end.
fn check_hints(
    items: &[Item],
    hints: &HashSet<String>,
    outputs: &[String],
    placed: &HashSet<usize>,
) -> Result<(), String> {
    let mut here: HashSet<&String> = HashSet::new();
    for item in items {
        match item {
            Item::Hint(names, ..) => here.extend(names),
            Item::Call(c) if !placed.contains(&c.sub) => here.extend(declared_hints(&c.items)),
            _ => {}
        }
    }
    let (mut stretch, mut read_in): (usize, HashMap<String, usize>) = (0, HashMap::new());
    let is_hint = |v: &&String| hints.contains(*v);
    let mut read = |h: &String, line: usize, via: Option<usize>, stretch: usize| {
        let name = source_name(h);
        if !here.contains(h) {
            let why = "a hint is read in the block that declares it, not in a loop or a branch inside it";
            return Err(located(line, via, format!("the hint {name} is read where it is not declared: {why}")));
        }
        match read_in.insert(h.clone(), stretch) {
            Some(other) if other != stretch => Err(located(
                line,
                via,
                format!(
                    "the hint {name} is read on both sides of a loop, a branch or raw instructions: a hint comes off \
                     the altstack once, and is read in one stretch of code"
                ),
            )),
            _ => Ok(()),
        }
    };
    for item in items {
        match item {
            Item::Op(op) if !op.raw => {
                for h in op.operands.iter().filter(is_hint) {
                    read(h, op.line, op.via, stretch)?;
                }
            }
            // a placed call is a stretch of its own, which reads the hints its body declares
            Item::Call(c) if placed.contains(&c.sub) => {
                check_hints(&c.items, hints, &[], placed)?;
                stretch += 1;
            }
            Item::Call(c) => {
                for h in c.op.operands.iter().filter(is_hint).chain(declared_hints(&c.items)) {
                    read(h, c.op.line, c.op.via, stretch)?;
                }
            }
            Item::Hint(..) => {}
            Item::Op(op) => {
                if let Some(h) = op.operands.iter().find(is_hint) {
                    let why = "read it with an operation, and give raw instructions the result";
                    return Err(located(
                        op.line,
                        op.via,
                        format!("raw instructions read the hint {}: {why}", source_name(h)),
                    ));
                }
                stretch += 1;
            }
            Item::Loop(l) => {
                l.rounds.iter().try_for_each(|r| check_hints(r, hints, &[], placed))?;
                stretch += 1;
            }
            Item::If(b) => {
                if hints.contains(&b.cond) {
                    let why = "name a value an operation makes of it";
                    return Err(located(b.line, b.via, format!("a hint is the condition of a branch: {why}")));
                }
                check_hints(&b.then, hints, &[], placed)?;
                check_hints(&b.other, hints, &[], placed)?;
                stretch += 1;
            }
        }
    }
    for h in outputs.iter().filter(is_hint) {
        read(h, 0, None, stretch)?;
    }
    Ok(())
}

/// The body of a sub expanded once: the expander that named its values, its items, and the values of its
/// parameters and results.
type Canonical<'a> = (Expander<'a>, Vec<Item>, Vec<String>, Vec<String>);

impl<'a> Expander<'a> {
    /// The body of sub `index` expanded on parameters of its own, as every call expands it: the expander that
    /// named its values, its items, and the values of its parameters and results. Fails where the body does not
    /// keep to what a sub must: each result a value of its own made by an operation of the body, and each
    /// parameter read.
    fn canonical(&self, index: usize) -> Result<Canonical<'a>, String> {
        let f = &self.functions[index];
        let fail = |e: String| located(f.line, None, format!("sub {}: {e}", f.name));
        let mut x = self.clone();
        (x.own, x.dropped) = (None, Vec::new());
        let mut env = Env::new();
        let params: Vec<String> = f.params.iter().map(|p| x.fresh(p)).collect();
        env.extend(f.params.iter().cloned().zip(params.iter().cloned()));
        let scope = Scope { visible: index, via: None, top: false, branch: false };
        let mut items = Vec::new();
        x.statements(&f.body, &mut env, scope, &mut items)?;
        let result = |r: &String| env.get(r).cloned().ok_or(fail(format!("its result {r} is not defined")));
        let results = f.results.iter().map(result).collect::<Result<Vec<_>, _>>()?;
        let made = made_by_operations(&items);
        for (k, (r, name)) in results.iter().zip(&f.results).enumerate() {
            if results[..k].contains(r) {
                return Err(fail(format!(
                    "its results {} and {name} are one value: give each result its own",
                    f.results[results[..k].iter().position(|x| x == r).expect("found")]
                )));
            }
            if !made.contains(r) {
                let why = "a result of a sub is a value an operation of its body makes, not one it takes, a constant or a hint";
                return Err(fail(format!("its result {name} is not made in it: {why}")));
            }
        }
        let read = read(&items);
        if let Some(p) = f.params.iter().zip(&params).find(|(_, v)| !read.contains(v)) {
            return Err(fail(format!("it never reads {}: a sub reads every value it takes", p.0)));
        }
        unmerge(&mut items, &(results.clone(), Vec::new()), &x.dropped);
        Ok((x, items, params, results))
    }
}

/// The program `text` of a piece with its values renamed `v0`, `v1`, … in the order they first appear, and the
/// names they had: the names of a program's values do not change its schedule.
fn renamed(text: &str) -> (String, Vec<String>) {
    let mut names: Vec<String> = Vec::new();
    let mut index: HashMap<String, usize> = HashMap::new();
    let mut rename = |word: &str| -> String {
        if word == "|" || word == "=" {
            return word.to_string();
        }
        let k = *index.entry(word.to_string()).or_insert_with(|| {
            names.push(word.to_string());
            names.len() - 1
        });
        format!("v{k}")
    };
    let mut out = String::new();
    for line in text.lines() {
        let (head, rest) = line.split_once(' ').unwrap_or((line, ""));
        let words = |part: &str, rename: &mut dyn FnMut(&str) -> String| {
            part.split_whitespace().map(rename).collect::<Vec<_>>().join(" ")
        };
        match head {
            "in" | "out" | "hint" | "drop" => out += &format!("{head} {}\n", words(rest, &mut rename)),
            _ => {
                // `[raw] results = operands [| hints] : instructions`: the instructions name no value
                let (left, code) = match line.split_once(" : ") {
                    Some((left, code)) => (left, Some(code)),
                    None => (line, None),
                };
                let (raw, left) = match left.strip_prefix("raw ") {
                    Some(left) => ("raw ", left),
                    None => ("", left),
                };
                out += &format!("{raw}{}", words(left, &mut rename));
                if let Some(code) = code {
                    out += &format!(" : {code}");
                }
                out += "\n";
            }
        }
    }
    (out, names)
}

/// The subs of `order` that are not `placed`, each compiled once in that order: an expander that compiles the
/// calls of the placed ones where they run and counts the varops of the others' bodies at every call, the code
/// and hint order of each compiled sub, and the bytes of its body.
#[allow(clippy::type_complexity)]
fn compile_subs<'a>(
    x: &Expander<'a>,
    source: &Source,
    order: &[usize],
    placed: &HashSet<usize>,
    beams: &[usize],
) -> Result<(Expander<'a>, HashMap<usize, Compiled>, HashMap<usize, usize>), String> {
    let mut x = x.clone();
    x.placed = placed.clone();
    let (mut compiled, mut bytes) = (HashMap::new(), HashMap::new());
    for &index in order.iter().filter(|i| !placed.contains(i)) {
        let f = &source.functions[index];
        let (cx, mut body, params, results) = x.canonical(index)?;
        fill(&mut body, &compiled);
        let fail = |e: String| located(f.line, None, format!("sub {}: {e}", f.name));
        check_hints(&body, &cx.hints, &[], placed).map_err(fail)?;
        let made = cx.compile(&body, (params, Vec::new()), &(results, Vec::new()), beams, true, None).map_err(fail)?;
        let declared = declared_hints(&body);
        let at = |h: &String| declared.iter().position(|d| *d == h);
        let order = made.hints.iter().map(at).collect::<Option<Vec<usize>>>();
        let order = order
            .filter(|o| o.len() == declared.len())
            .ok_or(fail("internal error, the body reads other hints than it declares".into()))?;
        bytes.insert(index, made.script.len());
        x.call_varops.insert(index, made.varops);
        compiled.insert(index, Compiled { code: made.script, order });
    }
    Ok((x, compiled, bytes))
}

/// A source expanded to one program, before any code is scheduled.
struct Front<'a> {
    x: Expander<'a>,
    items: Vec<Item>,
    input: Layout,
    output: Layout,
    witness: Vec<String>,
    /// The program as text, and as it was read, with its sizes followed.
    program: String,
    expanded: Program,
}

fn front<'a>(source: &'a Source, options: &Options) -> Result<Front<'a>, String> {
    // twice: the first time shows which names need a value of their own before a loop
    let first = expand(source, options, None)?;
    let own = shared(&first.items, &first.output, &first.x.owned);
    let Expanded { x, mut items, input, output, witness, lines: (in_line, out_line) } =
        expand(source, options, Some(own))?;
    unmerge(&mut items, &output, &x.dropped);
    // the interpreter wants one item on the stack at the end; what is on the altstack then is not looked at
    if !options.piece && (output.0.len() != 1 || !input.1.is_empty()) {
        return Err(format!(
            "line {out_line}: a leaf starts with an empty altstack and must leave exactly one item on the stack; a \
             part of a leaf is built with --piece"
        ));
    }
    // the expanded program, with the source line of each of its lines
    let mut stated = Stating::new();
    for d in &x.declared {
        let all = stated.entry(&d.value).or_default();
        if !all.iter().any(|e| (e.made, &e.size) == (d.made, &d.size)) {
            all.push(d);
        }
    }
    let given = |side: &[String]| {
        let sized = |v: &String| match stated.get(v.as_str()).into_iter().flatten().find(|d| d.made) {
            Some(d) => format!("{v}:{}", d.size),
            None => v.clone(),
        };
        side.iter().map(sized).collect::<Vec<_>>().join(" ")
    };
    let mut program = format!("in {} | {}\n", given(&input.0), given(&input.1));
    program += &format!("out {} | {}\n", output.0.join(" "), output.1.join(" "));
    let mut lines = vec![(in_line, None), (out_line, None)];
    let constants = x.constants(read(&items).into_iter().chain(&output.0).chain(&output.1));
    lines.extend(constants.lines().map(|_| (0, None)));
    program += &constants;
    // the sizes declared for the inputs and constants, where they are passed on or come out
    let constant =
        |v: &String| constants.lines().any(|l| l.strip_prefix(v.as_str()).is_some_and(|r| r.starts_with(" = ")));
    let known = |v: &String| input.0.contains(v) || input.1.contains(v) || constant(v);
    let mut passed: Vec<&&Stated> = stated.values().flatten().filter(|d| !d.made && known(&d.value)).collect();
    passed.sort_by_key(|d| (d.line, &d.value));
    for d in passed {
        program += &format!("{}:{} = {}\n", d.value, d.size, d.value);
        lines.push((d.line, d.via));
    }
    write(&items, &x.dropped, &stated, &mut program, &mut lines);
    let expanded = Program::parse(&program).map_err(|e| {
        let at = e.strip_prefix("line ").and_then(|r| r.split_once(": "));
        match at.and_then(|(n, message)| Some((lines.get(n.parse::<usize>().ok()? - 1)?, message))) {
            Some((&(line, via), message)) if line > 0 => located(line, via, message.to_string()),
            _ => e,
        }
    })?;
    Ok(Front { x, items, input, output, witness, program, expanded })
}

/// The expanded program `program` with its hints as the last inputs of the stack, in the order `hints` (the first
/// read deepest), with the sizes declared for them: what the script of a leaf, which puts them on the altstack
/// itself, is verified against.
fn hinted_inputs(program: &str, hints: &[String]) -> String {
    let mut sizes: HashMap<&str, &str> = HashMap::new();
    let mut rest = String::new();
    for line in program.lines().skip(1) {
        match line.strip_prefix("hint ") {
            Some(names) => {
                for word in names.split_whitespace() {
                    let name = word.split(':').next().unwrap_or(word);
                    sizes.insert(name, word);
                }
            }
            None => rest += &format!("{line}\n"),
        }
    }
    let first = program.lines().next().unwrap_or_default();
    let (stack, alt) = first.split_once(" | ").unwrap_or((first, ""));
    let added: Vec<&str> = hints.iter().map(|h| sizes.get(h.as_str()).copied().unwrap_or(h)).collect();
    format!("{} {} | {alt}\n{rest}", stack.trim_end(), added.join(" "))
}

/// The program that [`build`] expands `source` to and verifies its script against, without the search for the
/// script: functions inlined, loops written out, every value with a name of its own. The sizes are followed, so
/// a size that does not hold and an opcode that cannot pass are errors here as in [`build`].
pub fn expand_source(source: &str, options: &Options) -> Result<String, String> {
    Ok(front(&parse(source)?, options)?.program)
}

/// Builds the leaf that `source` describes: expands it to one program, schedules the code between its loops and
/// branches, one round of each loop and the sides of each branch, joins and compresses the result, and verifies
/// the script against the expanded program before and after compression. Fails if [`check`] finds an error in the script, if it does not leave exactly
/// one item, or if it does not take the witness items that `in` names (none of which holds for a
/// [`piece`](Options::piece)).
///
/// ```text
/// param ROOT                                  # given to the build: --param ROOT=0x…
/// const LEVELS = 8
///
/// fn parent(node, sibling, pos) -> node, pos:
///     bit  = pos : 1 AND
///     node = node sibling bit : ROLL CAT SHA256
///     pos  = pos : 1 RSHIFT
///
/// in  path[LEVELS] leaf pos                   # the witness, last item on top
/// out ok
/// node = leaf : SHA256
/// for sibling in path:                        # one round per item of `path`, from the top
///     node, pos = parent(node, sibling, pos)
/// drop pos
/// ok = node ROOT : EQUAL
/// ```
pub fn build(source: &str, options: &Options) -> Result<Built, String> {
    let source = parse(source)?;
    let Front { x, mut items, input, output, witness, program, expanded } = front(&source, options)?;
    let beams = if options.beams.is_empty() { &crate::DEFAULT_BEAMS[..] } else { &options.beams };
    // the hints lie on the altstack above the altstack inputs of a piece: these stay where they are
    if !x.hints.is_empty() {
        let kept = output.1.starts_with(&input.1)
            && !input.1.iter().any(|v| read(&items).contains(&v) || output.0.contains(v));
        if !kept {
            return Err("a source with hints keeps the altstack items of `in` where they are, below the hints".into());
        }
    }
    // each sub that runs, in the order defined: compiled once and every call of it given its code, or each call
    // compiled where it runs
    let mut runs = HashMap::new();
    calls(&items, &mut runs);
    let order: Vec<usize> = (0..source.functions.len()).filter(|i| runs.contains_key(i)).collect();
    let mut placed: HashSet<usize> = match (options.subs, options.cost) {
        (Subs::Placed, _) => order.iter().copied().collect(),
        _ => HashSet::new(),
    };
    if options.subs == Subs::Auto && options.cost == Cost::Varops && !order.is_empty() {
        // each sub the way with fewer varops over the whole run, the subs before it as decided and those after it
        // shared; shared on a tie
        let mut total = |placed: &HashSet<usize>| -> Result<u64, String> {
            let (sx, compiled, _) = compile_subs(&x, &source, &order, placed, beams)?;
            fill(&mut items, &compiled);
            check_hints(&items, &sx.hints, &output.0.iter().chain(&output.1).cloned().collect::<Vec<_>>(), placed)?;
            Ok(sx.compile(&items, input.clone(), &output, beams, true, Some(&mut Vec::new()))?.varops)
        };
        let mut shared = total(&placed)?;
        for &index in &order {
            let mut trial = placed.clone();
            trial.insert(index);
            if let Ok(varops) = total(&trial) {
                if varops < shared {
                    (placed, shared) = (trial, varops);
                }
            }
        }
    }
    let (x, compiled, bodies) = compile_subs(&x, &source, &order, &placed, beams)?;
    fill(&mut items, &compiled);
    check_hints(&items, &x.hints, &output.0.iter().chain(&output.1).cloned().collect::<Vec<_>>(), &placed)?;
    // the script, and what it is checked against
    let mut blocks = Vec::new();
    let (stack, alt_inputs, outputs) = (input.0.clone(), input.1.len(), output.0.len());
    let made = x.compile(&items, input, &output, beams, true, Some(&mut blocks))?;
    let first = x.placed_bytes.lock().expect("no thread panicked").clone();
    let subs: Vec<Sub> = order
        .iter()
        .map(|&index| Sub {
            name: source.functions[index].name.clone(),
            bytes: bodies.get(&index).or(first.get(&index)).copied().unwrap_or(0),
            calls: runs[&index],
            placed: placed.contains(&index),
        })
        .collect();
    let (hints, varops) = (made.hints, made.varops);
    if hints.len() != x.hints.len() {
        return Err("internal error, the script does not read every hint once".into());
    }
    // a leaf puts the hints from the end of the witness onto the altstack, the first one read on top
    let prologue = vec![OP_TOALTSTACK; if options.piece { 0 } else { hints.len() }];
    if !prologue.is_empty() {
        blocks.insert(0, Block { line: 0, rounds: 1, bytes: prologue.len() });
    }
    let plain = [prologue, made.script].concat();
    blocks.retain(|b| b.bytes > 0 || b.line > 0);
    // for a leaf, the hints are the last inputs; for a piece they wait on the altstack in the order read
    let (program, expanded) = match (hints.is_empty(), options.piece) {
        (true, _) => (program, expanded),
        (false, true) => {
            let placed = expanded.with_hints(&hints.iter().map(String::as_str).collect::<Vec<_>>())?;
            (program, placed)
        }
        (false, false) => {
            let text = hinted_inputs(&program, &hints);
            let parsed = Program::parse(&text)?;
            (text, parsed)
        }
    };
    let wrong = |what: &str, e: String| format!("internal error, the {what} does not compute the source: {e}");
    expanded.verify(&plain).map_err(|e| wrong("script", e))?;
    let (script, _) = crate::compress_for(&plain, 0, options.spend.as_ref()).map_err(|e| e.to_string())?;
    expanded.verify(&script).map_err(|e| wrong("compressed script", e))?;
    let witness: Vec<String> = witness.into_iter().chain(hints.iter().cloned()).collect();
    let stack: Vec<String> = stack.into_iter().chain(hints.iter().cloned()).collect();
    // a piece starts with its altstack inputs on the altstack, its hints waiting above them, and ends with its outputs
    let report = match options.piece {
        true => check_part(&script, (alt_inputs + hints.len()) as u64, outputs as u64),
        false => check(&script),
    };
    if !options.piece {
        if let Some(d) = report.diagnostics.iter().find(|d| d.severity() == Severity::Error) {
            return Err(format!("the script fails `gsr check`: {d}"));
        }
        if report.witness_items.as_ref().is_some_and(|w| !w.contains(&(witness.len() as u64))) {
            return Err(format!("the script does not take the {} witness items of `in`", witness.len()));
        }
    }
    // the sizes of the witness, by the names of the source
    let size = |v: &String| expanded.sizes().iter().find(|(name, _)| name == v).map(|(_, size)| size.clone());
    let witness_sizes = stack.iter().map(|v| size(v).unwrap_or_default()).collect();
    let named = |g: &String| {
        let (value, size) = g.split_once(':').unwrap_or((g, ""));
        let at = stack.iter().position(|v| v == value);
        format!("{}:{size}", at.map_or(value, |i| witness[i].as_str()))
    };
    let given = expanded.given().iter().map(named).collect();
    let operations = expanded.operations();
    Ok(Built { script, plain, program, operations, witness, witness_sizes, given, blocks, report, hints, subs, varops })
}
