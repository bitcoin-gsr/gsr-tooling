//! A whole leaf from one source text ([`build`]): the programs of [`schedule`](crate::schedule()) with constants,
//! functions and loops. `docs/build.md` has the language in full.
//!
//! The source is expanded to one straight-line [`Program`]: functions are inlined and loops unrolled. That program
//! is what the result is checked against, so nothing below it has to be trusted: the code between loops and one
//! round of each loop are scheduled on their own, with the stack between them fixed, the round's code is repeated,
//! and the joined script must pass [`Program::verify`] for the expanded program, before and after
//! [`compress`](crate::compress) turns the rounds into macros.

use std::collections::{HashMap, HashSet};

use crate::check::{check, Report, Severity};
use crate::opcodes::Opcode;
use crate::schedule::{permutations, schedule, Program};
use crate::symbolic::assemble;

const KEYWORDS: [&str; 8] = ["in", "out", "fn", "param", "const", "repeat", "for", "drop"];
/// The beam width that the stack layouts of a loop are compared with.
const LAYOUT_BEAM: [usize; 1] = [100];
/// Up to this many values kept across a loop's rounds are tried in every order.
const MAX_PERMUTED: usize = 4;
const MAX_ROUNDS: usize = 4096;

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
}

/// A stretch of the script: straight code, or the rounds of a loop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Block {
    /// The line of the loop; 0 for the code between loops.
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
    pub blocks: Vec<Block>,
    /// What [`check`] says about `script`.
    pub report: Report,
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

/// Whether `s` names a value of the expanded program: a source name, with `'n` after the first value it names.
fn is_value(s: &str) -> bool {
    is_name(s.split('\'').next().unwrap_or_default())
}

/// A number in decimal or data as `0x…`.
fn value(s: &str) -> Result<String, String> {
    let digits = s.strip_prefix("0x").unwrap_or(s);
    if digits.is_empty() || !s.starts_with(|c: char| c.is_ascii_digit()) {
        return Err(format!("{s} is not a number or 0x hex"));
    }
    assemble(s).map(|_| s.to_string())
}

fn words(s: &str) -> impl Iterator<Item = &str> {
    s.split(|c: char| c == ',' || c.is_whitespace()).filter(|w| !w.is_empty())
}

fn names(s: &str) -> Result<Vec<String>, String> {
    words(s).map(name).collect()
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
    },
    Call {
        results: Vec<String>,
        call: Call,
    },
    /// `a, b = c, d`: more names for values.
    Rename {
        results: Vec<String>,
        values: Vec<String>,
    },
    Drop(Vec<String>),
    /// `repeat count:`, or `for names in array:`.
    Loop {
        count: Option<String>,
        names: Vec<String>,
        array: String,
        body: Vec<(usize, Stmt)>,
    },
}

struct Function {
    name: String,
    params: Vec<String>,
    results: Vec<String>,
    body: Vec<(usize, Stmt)>,
}

/// A `param` or `const` line.
struct Declared {
    name: String,
    value: Option<String>,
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
        if let Stmt::Loop { body, .. } = &mut stmt {
            *body = self.block(indent)?;
        }
        Ok((line, stmt))
    }
}

fn statement(text: &str) -> Result<Stmt, String> {
    let word = text.split(|c: char| !c.is_ascii_alphanumeric()).next().unwrap_or_default();
    if let Some(rest) = keyword(text, "repeat") {
        let count = rest.strip_suffix(':').ok_or("expected `repeat N:`")?.trim();
        return Ok(Stmt::Loop { count: Some(count.into()), names: Vec::new(), array: String::new(), body: Vec::new() });
    }
    if let Some(rest) = keyword(text, "for") {
        let (items, array) =
            rest.strip_suffix(':').and_then(|r| r.split_once(" in ")).ok_or("expected `for name in array:`")?;
        let (items, array) = (names(items)?, name(array.trim())?);
        if items.is_empty() {
            return Err("expected `for name in array:`".into());
        }
        return Ok(Stmt::Loop { count: None, names: items, array, body: Vec::new() });
    }
    if let Some(rest) = keyword(text, "drop") {
        return Ok(Stmt::Drop(names(rest)?));
    }
    if ["in", "out", "fn", "param", "const"].contains(&word) && keyword(text, word).is_some() {
        return Err(format!("`{word}` goes at the top level"));
    }
    let Some((left, right)) = text.split_once('=') else {
        return Ok(Stmt::Call { results: Vec::new(), call: call(text)? });
    };
    let results = names(left)?;
    let Some((operands, code)) = right.split_once(':') else {
        return match right.contains('(') {
            true => Ok(Stmt::Call { results, call: call(right)? }),
            false => Ok(Stmt::Rename { results, values: names(right)? }),
        };
    };
    let operands = values(operands)?;
    let code: Vec<String> = code.split_whitespace().map(str::to_string).collect();
    if code.is_empty() {
        return Err("no instructions".into());
    }
    Ok(Stmt::Op { results, operands, code })
}

/// Names, numbers and calls `name(values)`, whose values may be calls themselves.
fn values(text: &str) -> Result<Vec<Arg>, String> {
    let (mut tokens, mut word) = (Vec::new(), String::new());
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '_' {
            word.push(c);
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

fn call(text: &str) -> Result<Call, String> {
    match values(text)?.pop() {
        Some(Arg::Call(call)) if text.trim_end().ends_with(')') => Ok(call),
        _ => Err("expected `results = operands : instructions` or a call `name(values)`".into()),
    }
}

fn expression(tokens: &[String], at: &mut usize) -> Result<Arg, String> {
    let word = tokens.get(*at).filter(|w| *w != "(" && *w != ")").ok_or("expected a name or a value")?;
    *at += 1;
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
            let v = v.map(value).transpose().map_err(fail)?;
            if v.is_none() && !param {
                return Err(fail("expected `const NAME = value`".into()));
            }
            let n = name(n).map_err(fail)?;
            if Opcode::from_name(&format!("OP_{n}")).is_some() {
                return Err(fail(format!("{n} is the name of an opcode")));
            }
            if source.declared.iter().any(|d| d.name == n) {
                return Err(fail(format!("{n} is declared twice")));
            }
            source.declared.push(Declared { name: n, value: v, param, line });
            reader.at += 1;
        } else if let Some(rest) = keyword(text, "fn") {
            let expected = "expected `fn name(values) -> results:`";
            let signature = rest.strip_suffix(':').ok_or(fail(expected.into()))?;
            let (head, results) = signature.split_once("->").unwrap_or((signature, ""));
            let (n, params) =
                head.trim().strip_suffix(')').and_then(|h| h.split_once('(')).ok_or(fail(expected.into()))?;
            let (n, params, results) =
                (name(n.trim()).map_err(fail)?, names(params).map_err(fail)?, names(results).map_err(fail)?);
            if source.functions.iter().any(|f| f.name == n) {
                return Err(fail(format!("{n} is defined twice")));
            }
            if let Some(p) = params.iter().enumerate().find(|(i, p)| params[..*i].contains(p)) {
                return Err(fail(format!("{} is named twice", p.1)));
            }
            reader.at += 1;
            let body = reader.block(0)?;
            source.functions.push(Function { name: n, params, results, body });
        } else if let Some(rest) = keyword(text, "in") {
            let (stack, alt) = sides(rest);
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
            let (stack, alt) = sides(rest);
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
struct Op {
    results: Vec<String>,
    operands: Vec<String>,
    code: String,
    line: usize,
    /// The line of the outermost call it was inlined by.
    via: Option<usize>,
}

impl Op {
    /// The operation as a line of a program; without instructions, it gives a value another name.
    fn text(&self) -> String {
        let colon = if self.code.is_empty() { "" } else { " : " };
        format!("{} = {}{colon}{}\n", self.results.join(" "), self.operands.join(" "), self.code)
    }
}

struct Loop {
    line: usize,
    /// The operations of each round.
    rounds: Vec<Vec<Op>>,
    /// The array items each round takes, bottom to top.
    takes: Vec<Vec<String>>,
    /// For each name of before the loop that the loop changes: its value before each round and after the last.
    chains: Vec<Vec<String>>,
}

enum Item {
    Op(Op),
    Loop(Loop),
}

type Env = HashMap<String, String>;
/// The names of a stack and an altstack, bottom to top.
type Layout = (Vec<String>, Vec<String>);

#[derive(Clone, Copy)]
struct Scope {
    /// How many of the functions can be called.
    visible: usize,
    via: Option<usize>,
    looping: bool,
    top: bool,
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
}

impl Expander<'_> {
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
        Ok(())
    }

    fn number(&self, text: &str) -> Result<usize, String> {
        let digits = self.values.get(text).map_or(text, String::as_str);
        digits.parse().map_err(|_| format!("{text} is not a count"))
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
                None => Err(format!("{n} is not defined")),
            },
            Arg::Value(v) => {
                let name = format!("_{}", v.strip_prefix('0').filter(|r| r.starts_with('x')).unwrap_or(v));
                self.values.insert(name.clone(), v.clone());
                Ok(name)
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
        let scope = Scope { visible: index, via: scope.via.or(Some(line)), top: false, ..scope };
        self.statements(&f.body, &mut inner, scope, out)?;
        let result = |r: &String| inner.get(r).cloned().ok_or(format!("{}: its result {r} is not defined", f.name));
        f.results.iter().map(result).collect()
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
            Stmt::Op { results, operands, code } => {
                let operands =
                    operands.iter().map(|a| self.resolve(a, line, env, scope, out)).collect::<Result<Vec<_>, _>>()?;
                let token = |t: &String| self.values.get(t).filter(|_| is_name(t)).unwrap_or(t).clone();
                let code = code.iter().map(token).collect::<Vec<_>>().join(" ");
                let mut made = Vec::new();
                for r in results {
                    self.bindable(r)?;
                    made.push(self.fresh(r));
                    env.insert(r.clone(), made[made.len() - 1].clone());
                }
                out.push(Item::Op(Op { results: made, operands, code, line, via: scope.via }));
            }
            Stmt::Call { results, call } => {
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
            }
            Stmt::Rename { results, values } => {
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
            }
            Stmt::Drop(names) => {
                for n in names {
                    self.dropped.push(env.remove(n).ok_or(format!("{n} is not defined"))?);
                }
            }
            Stmt::Loop { count, names, array, body } => {
                if scope.looping {
                    return Err("a loop inside a loop is not supported yet".into());
                }
                let (count, items) = match count {
                    Some(count) => (self.number(count)?, Vec::new()),
                    None => {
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
                        (items.len() / names.len(), items)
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
                let inside = Scope { looping: true, ..scope };
                // a name the loop changes gets a value of its own first, where another name stands for the same
                // value: for the loop they are two
                self.loops += 1;
                let (mut trial, mut after) = (self.clone(), env.clone());
                trial.round(body, names, &items[..names.len()], &outer, &mut after, inside)?;
                let changed: Vec<&String> = outer.iter().filter(|n| after[*n] != env[*n]).collect();
                for n in changed {
                    let id = (self.loops, n.clone());
                    if self.own.as_ref().is_some_and(|own| !own.contains(&id)) {
                        continue;
                    }
                    let (own, value) = (self.fresh(n), env[n].clone());
                    self.owned.push((own.clone(), id.0, id.1));
                    let (results, operands) = (vec![own.clone()], vec![value]);
                    out.push(Item::Op(Op { results, operands, code: String::new(), line, via: scope.via }));
                    env.insert(n.clone(), own);
                }
                let mut chains: Vec<Vec<String>> = outer.iter().map(|n| vec![env[n].clone()]).collect();
                let (mut rounds, mut takes) = (Vec::new(), Vec::new());
                for taken in (0..count).map(|r| &items[r * names.len()..][..names.len()]) {
                    rounds.push(self.round(body, names, taken, &outer, env, inside)?);
                    takes.push(taken.iter().rev().cloned().collect());
                    for (chain, n) in chains.iter_mut().zip(&outer) {
                        chain.push(env[n].clone());
                    }
                }
                chains.retain(|c| c.windows(2).any(|w| w[0] != w[1]));
                if rounds[0].is_empty() {
                    return Err("the loop computes nothing".into());
                }
                if chains.iter().flatten().any(|v| self.values.contains_key(v)) {
                    return Err("a name that changes in the loop stands for a constant".into());
                }
                out.push(Item::Loop(Loop { line, rounds, takes, chains }));
            }
        }
        Ok(())
    }

    /// The operations of one round of a loop, which names the items it takes `names`. Of `env`, the names of
    /// before the loop (`outer`, sorted) remain.
    fn round(
        &mut self,
        body: &[(usize, Stmt)],
        names: &[String],
        taken: &[String],
        outer: &[String],
        env: &mut Env,
        scope: Scope,
    ) -> Result<Vec<Op>, String> {
        env.extend(names.iter().cloned().zip(taken.iter().cloned()));
        let mut made = Vec::new();
        self.statements(body, env, scope, &mut made)?;
        env.retain(|n, _| outer.binary_search(n).is_ok());
        if let Some(gone) = outer.iter().find(|n| !env.contains_key(*n)) {
            return Err(format!("{gone} is dropped in the loop, but defined before it"));
        }
        let op = |item| match item {
            Item::Op(op) => op,
            Item::Loop(_) => unreachable!("a loop inside a loop is refused"),
        };
        Ok(made.into_iter().map(op).collect())
    }

    /// The lines that define the constants among `names`.
    fn constants<'a>(&self, names: impl Iterator<Item = &'a String>) -> String {
        let mut seen = HashSet::new();
        let used = names.filter(|n| self.values.contains_key(*n) && seen.insert(*n));
        used.map(|n| format!("{n} = : {}\n", self.values[n])).collect()
    }

    /// The `drop` line for the results of `ops` that are dropped.
    fn drops<'a>(&self, ops: impl Iterator<Item = &'a Op>) -> String {
        let made: HashSet<&String> = ops.flat_map(|o| &o.results).collect();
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
        // an input that is there twice has a name of its own the second time
        let mut seen = HashSet::new();
        let mut input = |names: &[String]| {
            let unique = names.iter().map(|n| match seen.insert(n.clone()) {
                true => n.clone(),
                false => format!("{n}''{}", seen.len()),
            });
            unique.collect::<Vec<_>>().join(" ")
        };
        let mut text = format!("in {} | {}\n", input(&stack), input(&alt));
        text += &format!("out {} | {}\n", stack_after.join(" "), alt_after.join(" "));
        text += &self.constants(ops.iter().flat_map(|o| &o.operands).chain(&stack_after).chain(&alt_after));
        text.extend(ops.iter().map(|o| o.text()));
        Some(text + &self.drops(ops.iter().copied()))
    }

    fn code(&self, before: &Layout, after: &Layout, ops: &[&Op], beams: &[usize]) -> Result<Vec<u8>, String> {
        match self.piece(before, after, ops) {
            Some(text) => Ok(schedule(&Program::parse(&text)?, beams)?.script),
            None => Ok(Vec::new()),
        }
    }

    /// The script of each stretch of `items`, from the stacks `input` to the stacks `output`.
    fn blocks(
        &self,
        items: &[Item],
        input: Layout,
        output: &Layout,
        beams: &[usize],
    ) -> Result<Vec<(Block, Vec<u8>)>, String> {
        // what is read after each item
        let mut later: Vec<HashSet<&String>> = Vec::new();
        let mut live: HashSet<&String> = output.0.iter().chain(&output.1).collect();
        for item in items.iter().rev() {
            later.push(live.clone());
            match item {
                Item::Op(op) => live.extend(&op.operands),
                Item::Loop(l) => {
                    live.extend(l.rounds.iter().flatten().flat_map(|o| &o.operands).chain(l.takes.iter().flatten()))
                }
            }
        }
        later.reverse();
        let mut blocks = Vec::new();
        let (mut at, mut pending): (Layout, Vec<&Op>) = (input, Vec::new());
        for (i, item) in items.iter().enumerate() {
            let l = match item {
                Item::Op(op) => {
                    pending.push(op);
                    continue;
                }
                Item::Loop(l) => l,
            };
            let fail = |e: String| format!("the loop at line {}: {e}", l.line);
            let (first, taken, count) = (&l.rounds[0], &l.takes[0], l.rounds.len());
            // the values of before the loop that a round reads
            let made: HashSet<&String> = first.iter().flat_map(|o| &o.results).collect();
            let mut read: Vec<&String> = Vec::new();
            for o in first.iter().flat_map(|o| &o.operands) {
                if !made.contains(o) && !self.values.contains_key(o) && !taken.contains(o) && !read.contains(&o) {
                    read.push(o);
                }
            }
            // the values kept from round to round, each with what it is before every round and after the last:
            // the names the loop changes, if it reads them or they are read after it, and what it only reads
            let kept = |c: &&Vec<String>| read.contains(&&c[0]) || later[i].contains(&c[count]);
            let mut slots: Vec<Vec<String>> = l.chains.iter().filter(kept).cloned().collect();
            let only_read = read.iter().filter(|r| l.chains.iter().all(|c| &c[0] != **r));
            slots.extend(only_read.map(|r| vec![(*r).clone(); count + 1]));
            // the code of the first round is repeated: every round must be the first with other values
            let shape = |round: usize| {
                let mut shape: Vec<&String> = l.takes[round].iter().chain(slots.iter().map(|s| &s[round])).collect();
                shape.extend(slots.iter().map(|s| &s[round + 1]));
                shape.extend(
                    l.rounds[round].iter().flat_map(|o| [&o.code].into_iter().chain(&o.operands).chain(&o.results)),
                );
                shape
            };
            let instance = |round: usize| {
                let (first, other) = (shape(0), shape(round));
                let mut values: HashMap<&String, &String> = HashMap::new();
                let mut same = true;
                for (a, b) in first.iter().copied().zip(other.iter().copied()) {
                    same &= match self.values.contains_key(a) || !is_value(a) {
                        true => a == b,
                        false => *values.entry(a).or_insert(b) == b,
                    };
                }
                same && first.len() == other.len()
            };
            if let Some(round) = (1..count).find(|&r| !instance(r)) {
                return Err(fail(format!("round {} is not like the first: two names stand for one value", round + 1)));
            }
            // what lives past the loop without going through its rounds
            let entries: Vec<&String> = slots.iter().map(|s| &s[count]).collect();
            let all_taken: Vec<String> = l.takes.iter().rev().flatten().cloned().collect();
            let known = at.0.iter().chain(&at.1).chain(pending.iter().flat_map(|o| &o.results));
            let mut through: Vec<&String> = Vec::new();
            for v in known {
                let free = !entries.contains(&v) && !all_taken.contains(v) && !self.values.contains_key(v);
                if later[i].contains(v) && free && !through.contains(&v) {
                    through.push(v);
                }
            }
            // it stays at the bottom of the stack, or on the altstack; what is not below the loop's array lies
            // between the array and the kept values, and every round reaches past it. What nothing reads any
            // more stays too while it lies below all that is read: it is cheaper to drop at the end
            let position = |v: &String| at.0.iter().position(|x| x == v);
            let lowest = all_taken.iter().map(position).collect::<Option<Vec<_>>>().and_then(|p| p.into_iter().min());
            let below = |v: &&String| all_taken.is_empty() || position(v).zip(lowest).is_some_and(|(p, low)| p < low);
            let unread = |v: &String| {
                let read =
                    pending.iter().flat_map(|o| &o.operands).chain(slots.iter().map(|s| &s[0])).chain(&all_taken);
                !later[i].contains(v) && !read.into_iter().any(|r| r == v)
            };
            let rests = |v: &&String| through.contains(v) || unread(v);
            let mut bottom: Vec<String> = at.0.iter().take_while(|v| below(v) && rests(v)).cloned().collect();
            let mut aside: Vec<String> = at.1.iter().take_while(rests).cloned().collect();
            let on_stack = || through.iter().copied().filter(|v| !at.1.contains(v) && !bottom.contains(v));
            let between: Vec<String> = on_stack().filter(|v| !below(v)).cloned().collect();
            let more: Vec<String> = on_stack().filter(below).cloned().collect();
            bottom.extend(more);
            let more: Vec<String> =
                at.1.iter().filter(|v| through.contains(v) && !aside.contains(v)).cloned().collect();
            aside.extend(more);
            let kept = |order: &[usize], round: usize| {
                between.iter().cloned().chain(order.iter().map(|&k| slots[k][round].clone())).collect::<Vec<_>>()
            };
            let layout = |order: &[usize], round: usize| {
                let taken = all_taken.iter().filter(|_| round == 0).cloned();
                (bottom.iter().cloned().chain(taken).chain(kept(order, round)).collect::<Vec<_>>(), aside.clone())
            };
            let body = |order: &Vec<usize>, beams: &[usize]| {
                let before = (taken.iter().cloned().chain(kept(order, 0)).collect(), Vec::new());
                self.code(&before, &(kept(order, 1), Vec::new()), &first.iter().collect::<Vec<_>>(), beams)
            };
            // the order of the kept values: the one with the smallest round, counting the code that leads to it
            // and, after the last loop, the code that follows
            let orders = orders(slots.len());
            let rest: Option<Vec<&Op>> = items[i + 1..]
                .iter()
                .map(|x| match x {
                    Item::Op(op) => Some(op),
                    Item::Loop(_) => None,
                })
                .collect();
            let mut best = 0;
            if orders.len() > 1 {
                let sizes = parallel(&orders, |o| body(o, &LAYOUT_BEAM).map(|s| s.len()));
                let sizes = sizes.into_iter().collect::<Result<Vec<_>, _>>().map_err(fail)?;
                let least = sizes.iter().min().copied().unwrap_or(0);
                let mut short: Vec<usize> = (0..orders.len()).filter(|&k| sizes[k] <= least + 2).collect();
                short.sort_by_key(|&k| sizes[k]);
                short.truncate(4);
                let total = |&k: &usize| -> Result<usize, String> {
                    let before = self.code(&at, &layout(&orders[k], 0), &pending, &LAYOUT_BEAM)?.len();
                    let after = match &rest {
                        Some(rest) => self.code(&layout(&orders[k], count), output, rest, &LAYOUT_BEAM)?.len(),
                        None => 0,
                    };
                    Ok(before + sizes[k] + after)
                };
                let totals = parallel(&short, total).into_iter().collect::<Result<Vec<_>, _>>().map_err(fail)?;
                best = short[(0..short.len()).min_by_key(|&k| totals[k]).unwrap_or(0)];
            }
            let before = self.code(&at, &layout(&orders[best], 0), &pending, beams);
            let before = before.map_err(|e| format!("the code before the loop at line {}: {e}", l.line))?;
            let round = body(&orders[best], beams).map_err(fail)?;
            blocks.push((Block { line: 0, rounds: 1, bytes: before.len() }, before));
            blocks.push((Block { line: l.line, rounds: count, bytes: round.len() }, round));
            (at, pending) = (layout(&orders[best], count), Vec::new());
        }
        let last = self.code(&at, output, &pending, beams).map_err(|e| format!("the code after the last loop: {e}"))?;
        blocks.push((Block { line: 0, rounds: 1, bytes: last.len() }, last));
        blocks.retain(|(b, _)| b.bytes > 0 || b.line > 0);
        Ok(blocks)
    }
}

/// The names of `owned` whose value is read under another name as well, after the loop gave them their own.
fn shared(items: &[Item], output: &Layout, owned: &[(String, usize, String)]) -> HashSet<(usize, String)> {
    fn reads(item: &Item) -> Vec<&Vec<String>> {
        match item {
            Item::Op(op) => vec![&op.operands],
            Item::Loop(l) => l.rounds.iter().flatten().map(|o| &o.operands).chain(&l.chains).collect(),
        }
    }
    let mut shared = HashSet::new();
    for (i, item) in items.iter().enumerate() {
        let Item::Op(Op { results, operands, code, .. }) = item else { continue };
        let later = || items[i + 1..].iter().flat_map(reads).chain([&output.0, &output.1]);
        if code.is_empty() && later().any(|names| names.contains(&operands[0])) {
            shared.extend(owned.iter().filter(|o| o.0 == results[0]).map(|o| (o.1, o.2.clone())));
        }
    }
    shared
}

/// The orders `n` values are tried in: all of them, or for many values the turns of the first and of its reverse.
fn orders(n: usize) -> Vec<Vec<usize>> {
    if n <= MAX_PERMUTED {
        return permutations(n);
    }
    let turn = |k: usize| (0..n).map(|i| (i + k) % n).collect::<Vec<_>>();
    (0..n).flat_map(|k| [turn(k), turn(k).into_iter().rev().collect()]).collect()
}

/// `f` of every item, a few at a time.
fn parallel<T: Sync, R: Send>(items: &[T], f: impl Fn(&T) -> R + Sync) -> Vec<R> {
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
        bound: HashMap::new(),
        dropped: Vec::new(),
        loops: 0,
        own,
        owned: Vec::new(),
    };
    // the constants and parameters
    for (n, _) in &options.params {
        if !source.declared.iter().any(|d| d.param && &d.name == n) {
            return Err(format!("{n} is not a `param` of the source"));
        }
    }
    for d in &source.declared {
        let given = options.params.iter().rev().find(|(n, _)| d.param && n == &d.name).map(|(_, v)| value(v));
        let given = given.transpose().map_err(|e| format!("param {}: {e}", d.name))?;
        let Some(v) = given.or(d.value.clone()) else {
            return Err(format!("line {}: param {} has no value: give one with --param {}=…", d.line, d.name, d.name));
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
    // the operations, and the stacks after
    let mut items = Vec::new();
    let scope = Scope { visible: source.functions.len(), via: None, looping: false, top: true };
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
    // every item of `in` is read, or dropped by name: an item the leaf ignores is one a spender may change
    let read: HashSet<&String> = items
        .iter()
        .flat_map(|item| match item {
            Item::Op(op) => op.operands.iter().collect::<Vec<_>>(),
            Item::Loop(l) => l.rounds.iter().flatten().flat_map(|o| &o.operands).collect(),
        })
        .chain(&output.0)
        .chain(&output.1)
        .chain(&x.dropped)
        .collect();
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

/// Builds the leaf that `source` describes: expands it to one program, schedules the code between its loops and
/// one round of each loop, joins and compresses the result, and verifies the script against the expanded program
/// before and after compression. Fails if [`check`] finds an error in the script, if it does not leave exactly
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
    // twice: the first time shows which names need a value of their own before a loop
    let first = expand(&source, options, None)?;
    let own = shared(&first.items, &first.output, &first.x.owned);
    let Expanded { x, items, input, output, witness, lines: (in_line, out_line) } =
        expand(&source, options, Some(own))?;
    if !options.piece && (output.0.len() != 1 || !output.1.is_empty() || !input.1.is_empty()) {
        return Err(format!(
            "line {out_line}: a leaf starts with an empty altstack and must leave exactly one item; a part of a leaf \
             is built with --piece"
        ));
    }
    // the expanded program, with the source line of each of its lines
    let ops = || {
        items.iter().flat_map(|item| match item {
            Item::Op(op) => std::slice::from_ref(op).iter().collect::<Vec<_>>(),
            Item::Loop(l) => l.rounds.iter().flatten().collect(),
        })
    };
    let mut program = format!("in {} | {}\n", input.0.join(" "), input.1.join(" "));
    program += &format!("out {} | {}\n", output.0.join(" "), output.1.join(" "));
    let mut lines = vec![(in_line, None), (out_line, None)];
    let constants = x.constants(ops().flat_map(|o| &o.operands).chain(&output.0).chain(&output.1));
    lines.extend(constants.lines().map(|_| (0, None)));
    program += &constants;
    for op in ops() {
        program += &op.text();
        lines.push((op.line, op.via));
    }
    program += &x.drops(ops());
    let expanded = Program::parse(&program).map_err(|e| {
        let at = e.strip_prefix("line ").and_then(|r| r.split_once(": "));
        match at.and_then(|(n, message)| Some((lines.get(n.parse::<usize>().ok()? - 1)?, message))) {
            Some((&(line, via), message)) if line > 0 => located(line, via, message.to_string()),
            _ => e,
        }
    })?;
    // the script, and what it is checked against
    let beams = if options.beams.is_empty() { &crate::DEFAULT_BEAMS[..] } else { &options.beams };
    let blocks = x.blocks(&items, input, &output, beams)?;
    let plain: Vec<u8> = blocks.iter().flat_map(|(b, code)| code.repeat(b.rounds)).collect();
    let wrong = |what: &str, e: String| format!("internal error, the {what} does not compute the source: {e}");
    expanded.verify(&plain).map_err(|e| wrong("script", e))?;
    let (script, _) = crate::compress(&plain, 0).map_err(|e| e.to_string())?;
    expanded.verify(&script).map_err(|e| wrong("compressed script", e))?;
    let report = check(&script);
    if !options.piece {
        if let Some(d) = report.diagnostics.iter().find(|d| d.severity() == Severity::Error) {
            return Err(format!("the script fails `gsr check`: {d}"));
        }
        if report.witness_items.as_ref().is_some_and(|w| !w.contains(&(witness.len() as u64))) {
            return Err(format!("the script does not take the {} witness items of `in`", witness.len()));
        }
    }
    let blocks = blocks.into_iter().map(|(b, _)| b).collect();
    Ok(Built { script, plain, program, operations: expanded.operations(), witness, blocks, report })
}
