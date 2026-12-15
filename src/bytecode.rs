//! On-demand Smali for a single class. Each instruction row points back to the
//! original DEX words. Text formatting never re-encodes the displayed bytes.
use crate::{
    native_cfg::instruction_width,
    native_dex::{DexAnnotationSet, DexClass, DexCode, DexSymbols, DexValue},
    native_engine::disassembly::{method_id, mnemonic, operands},
    native_ir::{DecodedMethod, Instruction, PoolKind},
    project_snapshot::ProjectSnapshot,
};
use anyhow::{Context, Result, bail, ensure};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    sync::atomic::{AtomicBool, Ordering},
};

mod values;
use values::Symbols;

const MAX_TEXT: usize = 16 * 1024 * 1024;
const MAX_ROWS: usize = 500_000;

#[derive(Default)]
pub struct Listing {
    text: String,
    rows: Vec<Row>,
    pub methods: Vec<Method>,
    pub warnings: Vec<String>,
    pub widest_instruction_bytes: usize,
}

pub struct Method {
    pub id: String,
    pub row: usize,
    pub complete: bool,
}

struct Row {
    start: u32,
    pc: u32,
    units: u8,
    opcode: bool,
}

pub struct Line<'a> {
    pub smali: &'a str,
    pub pc: Option<u32>,
    pub opcode: Option<u8>,
    pub words: &'a [u16],
}

impl Listing {
    pub fn len(&self) -> usize {
        self.rows.len()
    }
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
    pub fn class_smali(&self) -> Option<&str> {
        self.warnings.is_empty().then_some(&self.text)
    }
    pub fn method_smali(&self, index: usize) -> Option<&str> {
        let method = self.methods.get(index)?;
        let end = self
            .methods
            .get(index + 1)
            .map_or(self.text.len(), |m| self.rows[m.row].start as usize);
        method
            .complete
            .then(|| &self.text[self.rows[method.row].start as usize..end])
    }
    pub fn method_at(&self, row: usize) -> Option<usize> {
        self.methods
            .partition_point(|m| m.row <= row)
            .checked_sub(1)
    }
    pub fn row_text(&self, index: usize) -> &str {
        let end = self
            .rows
            .get(index + 1)
            .map_or(self.text.len(), |r| r.start as usize);
        self.text[self.rows[index].start as usize..end].trim_end()
    }
    pub fn line<'a>(&'a self, class: &'a DexClass, index: usize) -> Line<'a> {
        let row = &self.rows[index];
        let words = (row.units > 0)
            .then(|| self.method_at(index))
            .flatten()
            .and_then(|i| class.methods.get(i)?.code.as_ref())
            .and_then(|code| {
                code.instructions
                    .get(row.pc as usize..row.pc as usize + usize::from(row.units))
            })
            .unwrap_or_default();
        Line {
            smali: self.row_text(index),
            pc: (row.units != 0).then_some(row.pc),
            opcode: words.first().filter(|_| row.opcode).map(|w| *w as u8),
            words,
        }
    }
    fn push(&mut self, line: &str) -> Result<()> {
        self.row(line, 0, 0, false)
    }
    fn row(&mut self, line: &str, pc: usize, units: usize, opcode: bool) -> Result<()> {
        ensure!(
            self.rows.len() < MAX_ROWS && self.text.len() + line.len() < MAX_TEXT,
            "Bytecode view exceeds the per-class display limit (16 MiB or 500,000 rows)"
        );
        ensure!(!line.contains(['\n', '\r']), "Invalid line break in Smali");
        self.rows.push(Row {
            start: self.text.len() as u32,
            pc: pc as u32,
            units: units as u8,
            opcode,
        });
        self.widest_instruction_bytes = self.widest_instruction_bytes.max(units * 2);
        self.text.push_str(line);
        self.text.push('\n');
        Ok(())
    }
    fn annotations(
        &mut self,
        symbols: &Symbols,
        annotations: Option<&DexAnnotationSet>,
        indent: &str,
    ) -> Result<()> {
        for annotation in annotations.into_iter().flat_map(|set| set.iter()) {
            let visibility = match annotation.visibility {
                0 => "build",
                1 => "runtime",
                2 => "system",
                _ => bail!("Unknown annotation visibility"),
            };
            self.push(&format!(
                "{indent}.annotation {visibility} {}",
                symbols.ty(annotation.type_idx)?
            ))?;
            for (name, value) in &annotation.elements {
                let text = format!(
                    "{indent}    {} = {}",
                    symbols.name(*name)?,
                    symbols.value(value)?
                );
                for line in text.lines() {
                    self.push(line)?;
                }
            }
            self.push(&format!("{indent}.end annotation"))?;
        }
        Ok(())
    }
}

/// Each request is independent of Java reconstruction and its source cache.
pub fn render(snapshot: &ProjectSnapshot, owner: &str, cancel: &AtomicBool) -> Result<Listing> {
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let class = snapshot
        .engine()
        .dex_class(owner)
        .context("Class unavailable")?;
    let symbols = Symbols::new(&class.symbols, snapshot);
    let mut out = Listing::default();
    let dir = class.symbols.annotations.get(&class.annotations_offset);
    out.push(&format!(
        ".class {}{}",
        access(class.access_flags, Kind::Class),
        class.descriptor
    ))?;
    if let Some(parent) = &class.superclass {
        out.push(&format!(".super {parent}"))?;
    }
    for interface in &class.interfaces {
        out.push(&format!(".implements {interface}"))?;
    }
    out.annotations(&symbols, dir.and_then(|d| d.class.as_ref()), "")?;
    let mut values = class.static_values.iter();
    for (i, field) in class.fields.iter().enumerate() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        let mut line = format!(
            ".field {}{}:{}",
            access(field.access_flags, Kind::Field),
            values::identifier(&field.name)?,
            field.field_type
        );
        if field.is_static
            && let Some(v) = values.next()
        {
            write!(line, " = {}", symbols.value(v)?)?;
        }
        out.push(&line)?;
        if let Some(set) = dir.and_then(|d| d.fields.get(i)?.as_ref()) {
            out.annotations(&symbols, Some(set), "    ")?;
            out.push(".end field")?;
        }
    }
    for (i, method) in class.methods.iter().enumerate() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        out.push("")?;
        out.methods.push(Method {
            id: method_id(method),
            row: out.len(),
            complete: true,
        });
        out.push(&format!(
            ".method {}{}({}){}",
            access(method.access_flags, Kind::Method),
            values::identifier(&method.name)?,
            method.parameters.join(""),
            method.return_type
        ))?;
        if let Some(code) = &method.code {
            out.push(&format!("    .registers {}", code.registers))?;
        }
        if let Some(d) = dir {
            out.annotations(&symbols, d.methods.get(i).and_then(Option::as_ref), "    ")?;
            let mut word = usize::from(method.access_flags & 8 == 0);
            for (n, ty) in method.parameters.iter().enumerate() {
                if let Some(set) = d.parameters.get(i).and_then(|p| p.get(n)?.as_ref()) {
                    out.push(&format!("    .param p{word}"))?;
                    out.annotations(&symbols, Some(set), "        ")?;
                    out.push("    .end param")?;
                }
                word += if matches!(ty.as_ref(), "J" | "D") {
                    2
                } else {
                    1
                };
            }
        }
        if let Some(code) = &method.code {
            let checkpoint = (out.len(), out.text.len());
            if let Err(error) = body(&mut out, &symbols, code, cancel) {
                ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
                out.rows.truncate(checkpoint.0);
                out.text.truncate(checkpoint.1);
                out.methods[i].complete = false;
                let warning = format!("{}: {error}", method.name);
                if out.warnings.len() < 8 {
                    out.warnings.push(warning.clone());
                }
                out.push(&format!("    # Smali unavailable — {warning}"))?;
                raw_body(&mut out, code)?;
            }
        }
        out.push(".end method")?;
    }
    Ok(out)
}

#[derive(Clone, Copy)]
enum Kind {
    Class,
    Field,
    Method,
}
fn access(flags: u32, kind: Kind) -> String {
    let mut text = String::new();
    for (bit, word) in [
        (1, "public"),
        (2, "private"),
        (4, "protected"),
        (8, "static"),
        (16, "final"),
        (32, "synchronized"),
        (
            64,
            if matches!(kind, Kind::Method) {
                "bridge"
            } else {
                "volatile"
            },
        ),
        (
            128,
            if matches!(kind, Kind::Method) {
                "varargs"
            } else {
                "transient"
            },
        ),
        (256, "native"),
        (512, "interface"),
        (1024, "abstract"),
        (2048, "strictfp"),
        (4096, "synthetic"),
        (8192, "annotation"),
        (16384, "enum"),
        (65536, "constructor"),
        (131072, "declared-synchronized"),
    ] {
        if flags & bit != 0 {
            text.push_str(word);
            text.push(' ');
        }
    }
    text
}

fn raw_body(out: &mut Listing, code: &DexCode) -> Result<()> {
    let mut pc = 0;
    while pc < code.instructions.len() {
        let Ok((width, payload)) = instruction_width(&code.instructions, pc) else {
            return raw_data(out, pc, code.instructions.len() - pc);
        };
        if payload {
            raw_data(out, pc, width)?;
        } else {
            let word = code.instructions[pc];
            out.row(
                &format!("    # {}", mnemonic(word as u8, word)),
                pc,
                width,
                true,
            )?;
        }
        pc += width;
    }
    Ok(())
}

fn raw_data(out: &mut Listing, pc: usize, width: usize) -> Result<()> {
    for offset in (0..width).step_by(5) {
        out.row("    # data", pc + offset, (width - offset).min(5), false)?;
    }
    Ok(())
}

fn body(out: &mut Listing, symbols: &Symbols, code: &DexCode, cancel: &AtomicBool) -> Result<()> {
    let words = &code.instructions;
    ensure!(
        words.len() <= MAX_ROWS * 2,
        "Method exceeds the instruction budget"
    );
    let decoded = DecodedMethod::decode(code)?;
    let mut labels = BTreeSet::new();
    let mut switches = BTreeMap::new();
    for insn in &decoded.instructions {
        if let Some(target) = insn.branch_target {
            labels.insert(target);
        }
        if let Some(target) = insn.payload_target {
            labels.insert(target);
            if insn.opcode != 0x26 {
                ensure!(
                    switches.insert(target, insn.pc).is_none(),
                    "Shared switch payload"
                );
                for (_, target) in cases(words, target, insn.pc) {
                    labels.insert(target);
                }
            }
        }
    }
    for region in &code.try_regions {
        labels.extend([region.start as usize, region.end as usize]);
        labels.extend(region.catches.iter().map(|(_, pc)| *pc as usize));
    }
    let mut iter = decoded.instructions.iter().peekable();
    let mut pc = 0;
    while pc < words.len() {
        ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        if labels.remove(&pc) {
            out.push(&format!("    :loc_{pc:04x}"))?;
        }
        if let Some(insn) = iter.next_if(|i| i.pc == pc) {
            let text = instruction(symbols, insn, &words[pc..pc + insn.width])?;
            out.row(&text, pc, insn.width, true)?;
            pc += insn.width;
        } else {
            let (width, payload) = instruction_width(words, pc)?;
            ensure!(payload, "Missing instruction at {pc:x}");
            payload_lines(out, words, pc, width, switches.get(&pc).copied())?;
            pc += width;
        }
    }
    if labels.remove(&pc) {
        out.push(&format!("    :loc_{pc:04x}"))?;
    }
    ensure!(labels.is_empty(), "Label outside instruction boundaries");
    for region in &code.try_regions {
        for (ty, handler) in region.catches.iter() {
            let directive = ty
                .as_ref()
                .map_or_else(|| ".catchall".into(), |ty| format!(".catch {ty}"));
            out.push(&format!(
                "    {directive} {{:loc_{:04x} .. :loc_{:04x}}} :loc_{handler:04x}",
                region.start, region.end
            ))?;
        }
    }
    Ok(())
}

fn instruction(symbols: &Symbols, insn: &Instruction, w: &[u16]) -> Result<String> {
    let op = insn.opcode;
    let name = mnemonic(op, w[0]);
    let mut args = operands(op, w, insn.pc);
    if let Some(target) = insn.branch_target.or(insn.payload_target) {
        args.truncate(args.rfind('@').context("Missing branch operand")?);
        write!(args, ":loc_{target:04x}")?;
    }
    if matches!(op, 0x25 | 0x74..=0x78 | 0xfb | 0xfd) && w[0] >> 8 == 0 {
        args = "{}".into();
    }
    if matches!(op, 0x18 | 0x19) {
        args.push('L');
    }
    if let Some(r) = insn.reference {
        let value = match r.kind {
            PoolKind::String => symbols.value(&DexValue::String(r.index))?,
            PoolKind::Field => symbols.field(r.index)?,
            PoolKind::Method => symbols.method(r.index)?,
            PoolKind::Type => symbols.ty(r.index)?.to_owned(),
            PoolKind::Proto => symbols.proto(r.index)?,
            PoolKind::MethodHandle => symbols.handle(r.index)?,
            PoolKind::CallSite => symbols.call_site(r.index)?,
        };
        write!(args, ", {value}")?;
        if let Some(proto) = insn.prototype {
            write!(args, ", {}", symbols.proto(u32::from(proto))?)?;
        }
    }
    Ok(format!("    {name} {args}").trim_end().to_owned())
}

fn int(w: &[u16], at: usize) -> i32 {
    (u32::from(w[at]) | (u32::from(w[at + 1]) << 16)) as i32
}
/// DecodedMethod checked payload bounds, signed targets, and instruction boundaries.
fn cases(words: &[u16], pc: usize, base: usize) -> impl Iterator<Item = (i32, usize)> + '_ {
    let count = usize::from(words[pc + 1]);
    let packed = words[pc] == 0x0100;
    let targets = pc + if packed { 4 } else { 2 + count * 2 };
    (0..count).map(move |i| {
        let key = if packed {
            int(words, pc + 2) + i as i32
        } else {
            int(words, pc + 2 + i * 2)
        };
        (
            key,
            (base as i64 + i64::from(int(words, targets + 2 * i))) as usize,
        )
    })
}
fn payload_lines(
    out: &mut Listing,
    w: &[u16],
    pc: usize,
    width: usize,
    base: Option<usize>,
) -> Result<()> {
    let packed = w[pc] == 0x0100;
    if w[pc] == 0x0300 {
        let size = usize::from(w[pc + 1]);
        let count = int(w, pc + 2) as u32 as usize;
        out.row(&format!("    .array-data {size}"), pc, 4, false)?;
        for i in 0..count {
            let start = pc + 4 + i * size / 2;
            let value = if size == 1 {
                u64::from((w[start] >> (8 * (i % 2))) & 255)
            } else {
                (0..size / 2).fold(0u64, |v, n| v | u64::from(w[start + n]) << (16 * n))
            };
            let suffix = match size {
                1 => "t",
                2 => "s",
                4 => "",
                _ => "L",
            };
            let line = format!("        0x{value:x}{suffix}");
            if size == 1 && i % 2 == 1 {
                out.push(&line)?;
            } else {
                out.row(&line, start, (size / 2).max(1), false)?;
            }
        }
        out.push("    .end array-data")?;
    } else {
        let base = base.context("Unreferenced switch payload")?;
        if packed {
            out.row(
                &format!("    .packed-switch {}", int(w, pc + 2)),
                pc,
                4,
                false,
            )?;
        } else {
            out.row("    .sparse-switch", pc, 2, false)?;
        }
        for (i, (key, target)) in cases(w, pc, base).enumerate() {
            if packed {
                out.row(
                    &format!("        :loc_{target:04x}"),
                    pc + 4 + 2 * i,
                    2,
                    false,
                )?;
            } else {
                out.push(&format!("        {key} -> :loc_{target:04x}"))?;
            }
        }
        out.push(if packed {
            "    .end packed-switch"
        } else {
            "    .end sparse-switch"
        })?;
        // Sparse keys and deltas occupy two separate arrays in the DEX.
        if !packed {
            raw_data(out, pc + 2, width - 2)?;
        }
    }
    Ok(())
}
