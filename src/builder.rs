//! Programs recorded from Rust: [`ProgramBuilder`], the same straight-line programs as the text format, made by
//! calls instead of lines. Each call is a line of the text, given to the parser's own code for that kind of line
//! with its parts already taken apart, so that a recorded program and its text ([`ProgramBuilder::to_text`]) are
//! read alike.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU32, Ordering};

use crate::disasm::instruction_text;
use crate::schedule::{literal_name, name_ok, Parser, Program};
use crate::script::{decode, Token};
use crate::sizes::Size;
use crate::symbolic::{assemble, Reading, TermId};

/// The builders made so far, for telling the values of one from those of another.
static BUILDERS: AtomicU32 = AtomicU32::new(0);

/// A value of a [`ProgramBuilder`]: an input, or a result of an operation. Two operations that run the same
/// instructions on the same values give the same value.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Value {
    builder: u32,
    index: u32,
}

/// A table of a [`ProgramBuilder`]: values kept next to each other on the stack, read with a computed index.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Table {
    builder: u32,
    index: u32,
}

/// The values an operation leaves, bottom to top.
#[derive(Clone, Debug)]
pub struct Results {
    values: Vec<Value>,
    /// The operation, for messages.
    what: String,
}

impl Results {
    /// The one value the operation leaves; an error if it leaves another number.
    pub fn one(self) -> Result<Value, String> {
        self.take::<1>().map(|[v]| v)
    }

    /// The `N` values the operation leaves, bottom to top; an error if it leaves another number.
    pub fn take<const N: usize>(self) -> Result<[Value; N], String> {
        let count = self.values.len();
        self.values.try_into().map_err(|_| format!("{}: the instructions leave {count} items, not {N}", self.what))
    }

    /// The values, bottom to top.
    pub fn values(&self) -> &[Value] {
        &self.values
    }
}

/// A line of the program after `in`.
enum Record {
    /// `results = operands : instructions`, with the sizes declared on the results.
    Op { results: Vec<Value>, sizes: Vec<Option<String>>, operands: Vec<Value>, instructions: String },
    /// `name:size = value`: another name, or the value's own with a size (checked).
    Alias { name: Option<String>, value: Value, size: Option<String> },
    /// `drop values`.
    Drop(Vec<Value>),
    /// `hint name:size`.
    Hint(Value, Option<String>),
    /// `table name = entries`.
    Table(u32, Vec<Value>),
    /// `result = table operands : instructions PICK`.
    Read { result: Value, table: u32, operands: Vec<Value>, instructions: String },
    /// `raw results = operands | hints : code`.
    Raw { results: Vec<Value>, operands: Vec<Value>, hints: Vec<Value>, code: Vec<u8> },
    /// Raw instructions that read a table, which the text cannot hold.
    RawReading { results: Vec<Value>, table: u32, operands: Vec<Value> },
}

/// Records a straight-line [`Program`] from host code: inputs, operations over value handles, and outputs, as the
/// text format writes them. The program it makes is the one [`Program::parse`] makes of [`to_text`]: the same
/// sizes, the same checks, the same schedules.
///
/// ```
/// # fn main() -> Result<(), String> {
/// let mut b = gsr::Program::builder();
/// let node = b.input("node", Some("32"))?; // on the stack, bottom to top in the order declared
/// let sibling = b.input("sibling", Some("32"))?;
/// let pos = b.input("pos", Some("<256"))?;
/// let root = b.alt_input("root", Some("32"))?; // on the altstack
/// let bit = b.apply("2 MOD", &[pos])?.one()?; // instructions as the text format writes them
/// let pair = b.apply("ROLL CAT", &[node, sibling, bit])?.one()?;
/// let parent = b.apply("SHA256", &[pair])?.one()?;
/// let pos2 = b.apply("1 RSHIFT", &[pos])?.one()?;
/// b.name(parent, "parent")?; // optional names, for messages and listings
/// b.output(&[parent, pos2]);
/// b.alt_output(&[root]);
/// let text = b.to_text(); // the program as text, for `gsr schedule --verify`
/// let program = b.finish()?; // the program `Program::parse(&text)` reads
/// let found = gsr::schedule(&program, &gsr::DEFAULT_BEAMS)?;
/// assert_eq!(found.text(), "DUP TOALTSTACK 2 MOD ROLL CAT SHA256 FROMALTSTACK 1 RSHIFT");
/// # Ok(())
/// # }
/// ```
///
/// A value without a name of its own is called `_v1`, `_v2` and so on, a number or data pushed by
/// [`literal`](Self::literal) `_240` or `_x0102`, as in the text; so a given name may not begin with `_`. An error
/// names the call, `operation 3 (ROLL CAT)`, where the parser names a line; after one, every call returns it.
///
/// [`to_text`]: Self::to_text
pub struct ProgramBuilder {
    id: u32,
    parser: Parser,
    /// Per value: its term (of an input, once the inputs are given to the parser), its name, and whether that
    /// name was made up here.
    terms: Vec<TermId>,
    names: Vec<String>,
    generated: Vec<bool>,
    values: HashMap<TermId, u32>,
    /// The inputs on the stack and the altstack, with their sizes, until the first operation gives them to the
    /// parser.
    inputs: [Vec<(Value, Option<String>)>; 2],
    started: bool,
    records: Vec<Record>,
    operations: usize,
    outputs: [Vec<Value>; 2],
    made: usize,
    failed: Option<String>,
    /// Per table: its name and the terms of its entries, entry 0 first.
    tables: Vec<(String, Vec<TermId>)>,
}

impl Default for ProgramBuilder {
    fn default() -> Self {
        ProgramBuilder::new()
    }
}

impl Program {
    /// A [`ProgramBuilder`], to record a program from host code instead of writing its text.
    pub fn builder() -> ProgramBuilder {
        ProgramBuilder::new()
    }
}

impl ProgramBuilder {
    /// A builder without inputs, operations or outputs; [`Program::builder`] is the same.
    pub fn new() -> ProgramBuilder {
        let mut parser = Parser::default();
        parser.labels.push("the inputs".into());
        ProgramBuilder {
            id: BUILDERS.fetch_add(1, Ordering::Relaxed),
            parser,
            terms: Vec::new(),
            names: Vec::new(),
            generated: Vec::new(),
            values: HashMap::new(),
            inputs: [Vec::new(), Vec::new()],
            started: false,
            records: Vec::new(),
            operations: 0,
            outputs: [Vec::new(), Vec::new()],
            made: 0,
            failed: None,
            tables: Vec::new(),
        }
    }

    /// An input on the stack, above those declared before, with its size if one is given for it (`32`, `<256`,
    /// `..20`, as after `name:` in the text): a size taken as given. A name declared again is the same value,
    /// there again. Inputs come before the operations.
    pub fn input(&mut self, name: &str, size: Option<&str>) -> Result<Value, String> {
        self.add_input(0, name, size)
    }

    /// An input on the altstack, as [`input`](Self::input).
    pub fn alt_input(&mut self, name: &str, size: Option<&str>) -> Result<Value, String> {
        self.add_input(1, name, size)
    }

    /// A hint: an input whose place on the altstack the scheduler chooses, with its size if one is given (taken
    /// as given). Unlike inputs, hints may be declared anywhere, also after operations; an operation must read
    /// each.
    pub fn hint(&mut self, name: &str, size: Option<&str>) -> Result<Value, String> {
        self.start()?;
        self.check_name(name)?;
        let number = self.label(format!("the hint {name}"));
        let sizes: Vec<(String, String)> = size.map(|s| (name.to_string(), s.to_string())).into_iter().collect();
        self.attempt(|b| b.parser.hint(vec![name.to_string()], sizes, number))?;
        let t = self.parser.value_of(name).expect("just named");
        let value = self.new_value(t, name.to_string(), false);
        self.records.push(Record::Hint(value, size.map(str::to_string)));
        Ok(value)
    }

    /// Runs `instructions`, written as in the text (`ROLL CAT`, `2 MOD`, `0x0102 CAT`), on `operands`, the last
    /// on top, and returns what they leave: `SIZE` leaves its operand and its size, `EQUALVERIFY` nothing.
    pub fn apply(&mut self, instructions: &str, operands: &[Value]) -> Result<Results, String> {
        self.apply_sized(instructions, operands, &[])
    }

    /// [`apply`](Self::apply) with sizes declared for the results, bottom to top (`None` for one without), as
    /// `name:size` on the results of a line: checked, but taken as given for what `OP_TX` leaves.
    pub fn apply_sized(
        &mut self,
        instructions: &str,
        operands: &[Value],
        sizes: &[Option<&str>],
    ) -> Result<Results, String> {
        let text = instructions.split_whitespace().collect::<Vec<_>>().join(" ");
        let what = format!("operation {} ({text})", self.operations + 1);
        let code = self.attempt(|_| assemble(&text).map_err(|e| format!("{what}: {e}")))?;
        self.operation(code, text, operands, sizes, what)
    }

    /// [`apply`](Self::apply) with the instructions as script bytes. They must be ones the text can write:
    /// pushes of numbers and data in their shortest form, and opcodes.
    pub fn apply_code(&mut self, code: &[u8], operands: &[Value]) -> Result<Results, String> {
        let what = format!("operation {}", self.operations + 1);
        let text = self.attempt(|_| written(code).ok_or(format!("{what}: instructions the text cannot write")))?;
        let what = format!("{what} ({text})");
        self.operation(code.to_vec(), text, operands, &[], what)
    }

    /// A number or data pushed (`240`, `0x0102`): the value of `_240 = : 240`, as such an operand of a line is.
    pub fn literal(&mut self, word: &str) -> Result<Value, String> {
        if !word.starts_with(|c: char| c.is_ascii_digit()) {
            return self.fail(format!("{word}: not a number or `0x…`"));
        }
        let name = literal_name(word);
        self.start()?;
        if let Some(&index) = self.parser.value_of(&name).and_then(|t| self.values.get(&t)) {
            return Ok(Value { builder: self.id, index });
        }
        let what = format!("operation {} ({word})", self.operations + 1);
        let code = self.attempt(|_| assemble(word).map_err(|e| format!("{what}: {e}")))?;
        self.made_named(code, word.to_string(), name, what)
    }

    /// Gives `value` the name `name`: its name in messages and listings if it has none of its own yet, else
    /// another name for it, as `name = value` does.
    pub fn name(&mut self, value: Value, name: &str) -> Result<(), String> {
        self.start()?;
        let v = self.index(value)?;
        self.check_name(name)?;
        match self.parser.value_of(name) {
            Some(t) if t == self.terms[v] => return Ok(()),
            Some(_) => return self.fail(format!("{name} already names another value")),
            None => {}
        }
        if self.generated[v] {
            self.parser.rename(&self.names[v], name);
            (self.names[v], self.generated[v]) = (name.to_string(), false);
            return Ok(());
        }
        let number = self.label(format!("the name {name}"));
        let t = self.terms[v];
        self.attempt(|b| b.parser.alias(&[name.to_string()], Vec::new(), &[t], number))?;
        self.records.push(Record::Alias { name: Some(name.into()), value, size: None });
        Ok(())
    }

    /// Declares the size of `value` (`32`, `<256`, as after `name:` in the text), which the check of the program
    /// establishes or fails on: as `name:size = name`.
    pub fn size(&mut self, value: Value, size: &str) -> Result<(), String> {
        self.start()?;
        let v = self.index(value)?;
        let name = self.names[v].clone();
        let number = self.label(format!("the size of {name}"));
        let t = self.terms[v];
        self.attempt(|b| b.parser.alias(std::slice::from_ref(&name), vec![(name.clone(), size.into())], &[t], number))?;
        self.records.push(Record::Alias { name: None, value, size: Some(size.into()) });
        Ok(())
    }

    /// A table named `name` of `entries`, entry 0 first, as `table name = entries` declares one: the values,
    /// kept next to each other on the stack until its last read, entry 0 nearest the top.
    pub fn table(&mut self, name: &str, entries: &[Value]) -> Result<Table, String> {
        self.start()?;
        self.check_name(name)?;
        if self.parser.value_of(name).is_some() || self.tables.iter().any(|t| t.0 == name) {
            return self.fail(format!("the table {name}: {name} already names a value or a table"));
        }
        let terms: Vec<TermId> =
            self.attempt(|b| entries.iter().map(|&v| b.index(v).map(|v| b.terms[v])).collect::<Result<_, _>>())?;
        let number = self.label(format!("the table {name}"));
        let declared = self.parser.table(name, terms.clone(), number);
        self.attempt(|_| declared.map_err(|e| format!("the table {name}: {e}")))?;
        let index = self.tables.len() as u32;
        self.tables.push((name.to_string(), terms));
        self.records.push(Record::Table(index, entries.to_vec()));
        self.operations += 1;
        Ok(Table { builder: self.id, index })
    }

    /// The entry of `table` at the index that `instructions` (as in the text, `15 AND`; empty for none) compute
    /// from `operands`, as `x = T operands : instructions PICK` reads it. The instructions must bound the index
    /// below the table's length: a size declared for an operand does not.
    pub fn lookup(&mut self, table: Table, instructions: &str, operands: &[Value]) -> Result<Value, String> {
        self.start()?;
        if table.builder != self.id || table.index as usize >= self.tables.len() {
            return self.fail("a table of another builder".into());
        }
        let t = table.index as usize;
        let text = instructions.split_whitespace().chain(["PICK"]).collect::<Vec<_>>().join(" ");
        let what = format!("operation {} ({} {text})", self.operations + 1, self.tables[t].0);
        let code = self.attempt(|_| assemble(&text).map_err(|e| format!("{what}: {e}")))?;
        let operand_terms: Vec<TermId> =
            self.attempt(|b| operands.iter().map(|&v| b.index(v).map(|v| b.terms[v])).collect::<Result<_, _>>())?;
        let ran = self.parser.read_value(t, &operand_terms, &code).map_err(|e| format!("{what}: {e}"));
        let (x, _, _) = self.attempt(|_| ran)?;
        let known = self.values.get(&x).copied();
        let name_of = match known {
            Some(v) => self.names[v as usize].clone(),
            None => format!("_v{}", self.made + 1),
        };
        let number = self.label(what.clone());
        let applied = self.parser.read(std::slice::from_ref(&name_of), Vec::new(), t, operand_terms, code, number);
        self.attempt(|_| applied.map_err(|e| format!("{what}: {e}")))?;
        let result = match known {
            Some(index) => Value { builder: self.id, index },
            None => {
                self.made += 1;
                self.new_value(x, name_of, true)
            }
        };
        let instructions = text[..text.len() - "PICK".len()].trim_end().to_string();
        self.records.push(Record::Read { result, table: table.index, operands: operands.to_vec(), instructions });
        self.operations += 1;
        Ok(result)
    }

    /// The entry of `table` at `index`, which the script must already bound below the table's length: as
    /// [`lookup`](Self::lookup) with no instructions.
    pub fn read(&mut self, table: Table, index: Value) -> Result<Value, String> {
        self.lookup(table, "", &[index])
    }

    /// Raw instructions: `code` on `operands`, the last on top, leaving `results` values, as a `raw` line holds
    /// them. Nothing is run or looked into: the code is taken to take exactly the operands and leave the results,
    /// with the altstack as it found it, and to compute the results from the operands alone. It must decode as
    /// instructions (any, also branches and the altstack) without macros. The scheduler places it like any
    /// operation and writes the code as it is; the check takes it where the script holds this code with these
    /// operands on top in this order. The same code on the same operands is the same operation, the same values.
    /// Code that only pushes, without operands, is an ordinary operation of what it pushes: a constant, pushed
    /// again wherever it is read if it is at most 2 bytes.
    pub fn apply_raw(&mut self, code: &[u8], operands: &[Value], results: usize) -> Result<Results, String> {
        self.apply_raw_hinted(code, operands, &[], results)
    }

    /// Raw instructions that also take hints off the altstack, as `raw results = operands | hints : code` holds
    /// them: [`apply_raw`](Self::apply_raw), with the code taken to take the operands from the stack, then exactly
    /// `hints` off the top of the altstack, the first on top, to leave the results, and to leave the rest of the
    /// altstack as it found it. Each of `hints` is a [`hint`](Self::hint) that nothing else reads and that is no
    /// output. The scheduler places them on the altstack next to each other in this order, where this operation
    /// reads them; the check takes the code only where they are on top of the altstack so. The same code on the
    /// same operands with other hints is another operation.
    pub fn apply_raw_hinted(
        &mut self,
        code: &[u8],
        operands: &[Value],
        hints: &[Value],
        results: usize,
    ) -> Result<Results, String> {
        self.start()?;
        let what = format!("operation {} (raw, {} bytes)", self.operations + 1, code.len());
        let terms_of = |b: &mut Self, values: &[Value]| -> Result<Vec<TermId>, String> {
            b.attempt(|b| values.iter().map(|&v| b.index(v).map(|v| b.terms[v])).collect::<Result<_, _>>())
        };
        let operand_terms = terms_of(self, operands)?;
        let hint_terms = terms_of(self, hints)?;
        let made =
            self.parser.raw_values(code, &operand_terms, &hint_terms, results).map_err(|e| format!("{what}: {e}"));
        let made = self.attempt(|_| made)?;
        let (names, fresh) = self.names_for(&made);
        let number = self.label(what.clone());
        let applied = self.parser.raw_op(&names, Vec::new(), operand_terms, hint_terms, code.to_vec(), number);
        self.attempt(|_| applied.map_err(|e| format!("{what}: {e}")))?;
        let values = self.record_values(&made, fresh);
        let (operands, hints, code) = (operands.to_vec(), hints.to_vec(), code.to_vec());
        let record = Record::Raw { results: values.clone(), operands, hints, code };
        self.records.push(record);
        self.operations += 1;
        Ok(Results { values, what })
    }

    /// Raw instructions that read `table`, as [`apply_raw`](Self::apply_raw), with code that depends on where the
    /// table lies: `code(k)` is the code where `k` items lie between the table's entry 0 (the entry nearest the
    /// top) and the deepest operand, as the operation starts with its operands on top; for an operation without
    /// operands, `k` is the number of items above entry 0. The code may read the entries at depths it computes from
    /// `k` (`<k+c> OP_ADD OP_PICK`). The table stays where it is until the last of its reads and such operations.
    ///
    /// The scheduler prices the operation by its code for the `k` it would have, emission writes the code for the
    /// real `k`, and the check finds the table below the operands, computes `k` and compares the script with
    /// `code(k)`: what it applies names the table, so the code for another `k`, or another place of the table,
    /// fails. `code` is called at most once for each `k`; `code(0)` stands for the operation in messages, and the
    /// same table, `code(0)` and operands are the same operation. Such an operation has no text form.
    pub fn apply_raw_reading(
        &mut self,
        table: Table,
        code: impl Fn(usize) -> Vec<u8> + Send + Sync + 'static,
        operands: &[Value],
        results: usize,
    ) -> Result<Results, String> {
        self.start()?;
        if table.builder != self.id || table.index as usize >= self.tables.len() {
            return self.fail("a table of another builder".into());
        }
        let t = table.index as usize;
        let what = format!("operation {} (raw, reading {})", self.operations + 1, self.tables[t].0);
        let operand_terms: Vec<TermId> =
            self.attempt(|b| operands.iter().map(|&v| b.index(v).map(|v| b.terms[v])).collect::<Result<_, _>>())?;
        let reading = Reading::new(code);
        let made = self.parser.raw_reading_values(t, &reading, &operand_terms, results);
        let (made, _) = self.attempt(|_| made.map_err(|e| format!("{what}: {e}")))?;
        let (names, fresh) = self.names_for(&made);
        let number = self.label(what.clone());
        let applied = self.parser.raw_reading(&names, t, reading, operand_terms, number);
        self.attempt(|_| applied.map_err(|e| format!("{what}: {e}")))?;
        let values = self.record_values(&made, fresh);
        let record = Record::RawReading { results: values.clone(), table: table.index, operands: operands.to_vec() };
        self.records.push(record);
        self.operations += 1;
        Ok(Results { values, what })
    }

    /// The names of the values `made`: a known value keeps its own, a new one is given one.
    fn names_for(&mut self, made: &[TermId]) -> (Vec<String>, Vec<(TermId, String)>) {
        let mut fresh: Vec<(TermId, String)> = Vec::new();
        let mut names = Vec::new();
        for &t in made {
            let name = match (self.values.get(&t), fresh.iter().find(|f| f.0 == t)) {
                (Some(&v), _) => self.names[v as usize].clone(),
                (None, Some(f)) => f.1.clone(),
                (None, None) => {
                    self.made += 1;
                    fresh.push((t, format!("_v{}", self.made)));
                    fresh.last().expect("pushed").1.clone()
                }
            };
            names.push(name);
        }
        (names, fresh)
    }

    fn record_values(&mut self, made: &[TermId], fresh: Vec<(TermId, String)>) -> Vec<Value> {
        for (t, name) in fresh {
            self.new_value(t, name, true);
        }
        made.iter().map(|t| Value { builder: self.id, index: self.values[t] }).collect()
    }

    /// Results that are meant to go unused, as `drop` does.
    pub fn drop(&mut self, values: &[Value]) -> Result<(), String> {
        self.start()?;
        let terms: Vec<TermId> = self.attempt(|b| values.iter().map(|&v| b.index(v).map(|v| b.terms[v])).collect())?;
        self.parser.unused(&terms);
        self.records.push(Record::Drop(values.to_vec()));
        Ok(())
    }

    /// Values for the stack at the end, above those given before, bottom to top. A value may be there more than
    /// once.
    pub fn output(&mut self, values: &[Value]) {
        self.outputs[0].extend(values);
    }

    /// Values for the altstack at the end, as [`output`](Self::output).
    pub fn alt_output(&mut self, values: &[Value]) {
        self.outputs[1].extend(values);
    }

    /// The program, checked as [`Program::parse`] checks its text: every result used, the sizes declared.
    pub fn finish(mut self) -> Result<Program, String> {
        self.start()?;
        let mut sides = [Vec::new(), Vec::new()];
        for (k, side) in sides.iter_mut().enumerate() {
            for v in self.outputs[k].clone() {
                let v = self.index(v)?;
                side.push(self.names[v].clone());
            }
        }
        let number = self.label("the outputs".into());
        let [stack, alt] = sides;
        self.parser.outputs(stack, alt, number);
        self.parser.finish()
    }

    /// The program in the text format, which [`Program::parse`] reads as the same program: for a listing of what
    /// a generator recorded, or for `gsr schedule --verify` and `--trace`. Raw instructions are a `raw` line, as
    /// text where the text writes them as these bytes and as `hex:…` otherwise. Raw instructions that read a table
    /// have no text form: they are a `raw-reading results = table operands` line, which `Program::parse` refuses,
    /// so a program with one is made with [`finish`](Self::finish) alone.
    pub fn to_text(&self) -> String {
        let side = |values: &[(Value, Option<String>)]| {
            let words = values.iter().map(|(v, size)| match size {
                Some(size) => format!("{}:{size}", self.names[v.index as usize]),
                None => self.names[v.index as usize].clone(),
            });
            words.collect::<Vec<_>>().join(" ")
        };
        let names = |values: &[Value]| values.iter().map(|v| self.names[v.index as usize].as_str()).collect::<Vec<_>>();
        let both = |stack: String, alt: String| if alt.is_empty() { stack } else { format!("{stack} | {alt}") };
        let mut text = format!("in {}\n", both(side(&self.inputs[0]), side(&self.inputs[1])));
        text += &format!("out {}\n", both(names(&self.outputs[0]).join(" "), names(&self.outputs[1]).join(" ")));
        for record in &self.records {
            text += &match record {
                Record::Op { results, sizes, operands, instructions } => {
                    let results = results.iter().zip(sizes.iter().chain(std::iter::repeat(&None))).map(|(v, s)| {
                        let name = &self.names[v.index as usize];
                        s.as_ref().map_or(name.clone(), |s| format!("{name}:{s}"))
                    });
                    let results = results.collect::<Vec<_>>().join(" ");
                    let operands = names(operands).join(" ");
                    let words = [results.as_str(), "=", operands.as_str(), ":", instructions.as_str()];
                    words.iter().filter(|w| !w.is_empty()).copied().collect::<Vec<_>>().join(" ") + "\n"
                }
                Record::Alias { name, value, size } => {
                    let own = &self.names[value.index as usize];
                    let named = name.as_ref().unwrap_or(own);
                    let size = size.as_ref().map_or(String::new(), |s| format!(":{s}"));
                    format!("{named}{size} = {own}\n")
                }
                Record::Drop(values) => format!("drop {}\n", names(values).join(" ")),
                Record::Hint(value, size) => {
                    let size = size.as_ref().map_or(String::new(), |s| format!(":{s}"));
                    format!("hint {}{size}\n", self.names[value.index as usize])
                }
                Record::Raw { results, operands, hints, code } => {
                    let code = written(code).unwrap_or_else(|| {
                        let hex: String = code.iter().map(|b| format!("{b:02x}")).collect();
                        format!("hex:{hex}")
                    });
                    let (results, mut operands) = (names(results).join(" "), names(operands).join(" "));
                    if !hints.is_empty() {
                        operands = format!("{operands} | {}", names(hints).join(" ")).trim_start().to_string();
                    }
                    let results = if results.is_empty() { String::new() } else { format!("{results} ") };
                    format!("raw {results}= {operands} : {code}\n").replace("=  :", "= :")
                }
                Record::RawReading { results, table, operands } => {
                    let (results, operands) = (names(results).join(" "), names(operands).join(" "));
                    format!("raw-reading {results} = {} {operands}\n", self.tables[*table as usize].0)
                }
                Record::Table(t, entries) => {
                    format!("table {} = {}\n", self.tables[*t as usize].0, names(entries).join(" "))
                }
                Record::Read { result, table, operands, instructions } => {
                    let operands = names(operands).join(" ");
                    let code = if instructions.is_empty() { "PICK".into() } else { format!("{instructions} PICK") };
                    let (result, table) = (&self.names[result.index as usize], &self.tables[*table as usize].0);
                    format!("{result} = {table} {operands} : {code}\n")
                }
            };
        }
        text
    }

    fn add_input(&mut self, side: usize, name: &str, size: Option<&str>) -> Result<Value, String> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.started {
            return self.fail(format!("the input {name}: inputs come before the operations"));
        }
        self.check_name(name)?;
        if let Some(size) = size {
            self.attempt(|_| Size::parse(size).map_err(|e| format!("the input {name}: {e}")))?;
        }
        let known = self.inputs.iter().flatten().find(|(v, _)| self.names[v.index as usize] == name);
        let value = match known {
            Some(&(v, _)) => v,
            None => self.new_value(TermId::MAX, name.to_string(), false),
        };
        self.inputs[side].push((value, size.map(str::to_string)));
        Ok(value)
    }

    /// Gives the inputs to the parser, at the first call that is not an input.
    fn start(&mut self) -> Result<(), String> {
        if let Some(e) = &self.failed {
            return Err(e.clone());
        }
        if self.started {
            return Ok(());
        }
        self.started = true;
        let names = |side: &[(Value, Option<String>)]| -> Vec<String> {
            side.iter().map(|(v, _)| self.names[v.index as usize].clone()).collect()
        };
        let (stack, alt) = (names(&self.inputs[0]), names(&self.inputs[1]));
        let sized =
            self.inputs.iter().flatten().filter_map(|(v, s)| Some((self.names[v.index as usize].clone(), s.clone()?)));
        let sizes: Vec<(String, String)> = sized.collect();
        let given = self.parser.inputs(stack, alt, sizes, 0).map_err(|e| format!("the inputs: {e}"));
        self.attempt(|_| given)?;
        for v in 0..self.terms.len() {
            let t = self.parser.value_of(&self.names[v]).expect("an input");
            self.terms[v] = t;
            self.values.insert(t, v as u32);
        }
        Ok(())
    }

    fn operation(
        &mut self,
        code: Vec<u8>,
        text: String,
        operands: &[Value],
        sizes: &[Option<&str>],
        what: String,
    ) -> Result<Results, String> {
        self.start()?;
        let operand_terms: Vec<TermId> =
            self.attempt(|b| operands.iter().map(|&v| b.index(v).map(|v| b.terms[v])).collect::<Result<_, _>>())?;
        let ran = self.parser.run(&code, operand_terms.clone()).map_err(|e| format!("{what}: {e}"));
        let (left, _) = self.attempt(|_| ran)?;
        if sizes.len() > left.len() {
            return self.fail(format!("{what}: {} sizes for {} results", sizes.len(), left.len()));
        }
        // a value known already keeps its name; a new one is given one
        let mut fresh: Vec<(TermId, String)> = Vec::new();
        let mut names = Vec::new();
        for &t in &left {
            let name = match (self.values.get(&t), fresh.iter().find(|f| f.0 == t)) {
                (Some(&v), _) => self.names[v as usize].clone(),
                (None, Some(f)) => f.1.clone(),
                (None, None) => {
                    self.made += 1;
                    fresh.push((t, format!("_v{}", self.made)));
                    fresh.last().expect("pushed").1.clone()
                }
            };
            names.push(name);
        }
        let declared: Vec<(String, String)> =
            names.iter().zip(sizes).filter_map(|(n, s)| Some((n.clone(), (*s)?.to_string()))).collect();
        let number = self.label(what.clone());
        let applied = self.parser.operation(&names, declared, operand_terms, code, number);
        self.attempt(|_| applied.map_err(|e| format!("{what}: {e}")))?;
        for (t, name) in fresh {
            self.new_value(t, name, true);
        }
        let values: Vec<Value> = left.iter().map(|t| Value { builder: self.id, index: self.values[t] }).collect();
        let sizes = sizes.iter().map(|s| s.map(str::to_string)).collect();
        self.records.push(Record::Op {
            results: values.clone(),
            sizes,
            operands: operands.to_vec(),
            instructions: text,
        });
        self.operations += 1;
        Ok(Results { values, what })
    }

    /// An operation without operands that leaves one value, named `name` (a literal's).
    fn made_named(&mut self, code: Vec<u8>, text: String, name: String, what: String) -> Result<Value, String> {
        let number = self.label(what.clone());
        let applied = self.parser.operation(std::slice::from_ref(&name), Vec::new(), Vec::new(), code, number);
        self.attempt(|_| applied.map_err(|e| format!("{what}: {e}")))?;
        let t = self.parser.value_of(&name).expect("just named");
        let value = match self.values.get(&t) {
            Some(&index) => Value { builder: self.id, index },
            None => self.new_value(t, name, false),
        };
        self.records.push(Record::Op {
            results: vec![value],
            sizes: Vec::new(),
            operands: Vec::new(),
            instructions: text,
        });
        self.operations += 1;
        Ok(value)
    }

    fn new_value(&mut self, t: TermId, name: String, generated: bool) -> Value {
        let index = self.terms.len() as u32;
        self.terms.push(t);
        self.names.push(name);
        self.generated.push(generated);
        if t != TermId::MAX {
            self.values.insert(t, index);
        }
        Value { builder: self.id, index }
    }

    /// The number of the next line, standing for `what` in messages.
    fn label(&mut self, what: String) -> usize {
        self.parser.labels.push(what);
        self.parser.labels.len() - 1
    }

    fn index(&mut self, value: Value) -> Result<usize, String> {
        if value.builder != self.id || value.index as usize >= self.terms.len() {
            return self.fail("a value of another builder".into());
        }
        Ok(value.index as usize)
    }

    fn check_name(&mut self, name: &str) -> Result<(), String> {
        if name.starts_with('_') {
            return self.fail(format!("{name}: a name beginning with `_` is one the builder gives"));
        }
        if !name_ok(name) {
            return self.fail(format!("{name} is not a name"));
        }
        Ok(())
    }

    /// The result of `step`, keeping an error for every later call.
    fn attempt<T>(&mut self, step: impl FnOnce(&mut Self) -> Result<T, String>) -> Result<T, String> {
        step(self).or_else(|e| self.fail(e))
    }

    fn fail<T>(&mut self, error: String) -> Result<T, String> {
        self.failed = Some(error.clone());
        Err(error)
    }
}

/// `code` in the text format, if the text writes it as these bytes.
fn written(code: &[u8]) -> Option<String> {
    let decoded = decode(code).ok()?;
    let words = decoded.main.iter().map(|(t, _)| match t {
        Token::Op(instruction) => Some(instruction_text(instruction, true)),
        _ => None,
    });
    let text = words.collect::<Option<Vec<_>>>()?.join(" ");
    (assemble(&text).ok()? == code).then_some(text)
}
