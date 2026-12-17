//! Transactional decoder for bounded allocation regions and pure guarded copies.
use super::{
    Graph, Output, Value,
    allocation::{Allocation, Capture, Event, Expr, Symbol},
};
use crate::native_dex::{DexClass, DexMethod};
use anyhow::{Context, Result, ensure};
use std::collections::HashSet;

pub(super) struct Lowered {
    pub regs: Vec<Option<Value>>,
    pub out: Output,
    pub next_pc: usize,
    pub internal_handler_regions: Vec<crate::native_dex::DexTryRegion>,
}
struct ArgumentHandlerScope<'a> {
    active: &'a std::cell::RefCell<Vec<(crate::native_dex::DexTryRegion, usize)>>,
    previous_len: usize,
}
impl Drop for ArgumentHandlerScope<'_> {
    fn drop(&mut self) {
        self.active.borrow_mut().truncate(self.previous_len);
    }
}
struct ArgumentRegion<'a> {
    active: &'a std::cell::RefCell<Vec<(usize, usize, Option<usize>)>>,
    previous_len: usize,
}
impl Drop for ArgumentRegion<'_> {
    fn drop(&mut self) {
        self.active.borrow_mut().truncate(self.previous_len);
    }
}

#[derive(Clone)]
enum Atom {
    Input(Value),
    Expr { expression: Expr, ty: String },
    Uninitialized { site: usize, ty: String },
}
fn atom(regs: &[Option<Atom>], r: usize) -> Result<Atom> {
    let value = regs
        .get(r)
        .and_then(Clone::clone)
        .context("undefined allocation register")?;
    ensure!(
        atom_type(&value) != "<wide-tail>",
        "read from allocation wide tail"
    );
    if matches!(atom_type(&value), "J" | "D") {
        ensure!(
            matches!(regs.get(r + 1), Some(Some(Atom::Input(tail)))
            if tail.ty == "<wide-tail>" && tail.text == r.to_string()),
            "invalid allocation wide pair"
        );
    }
    Ok(value)
}
fn put(regs: &mut [Option<Atom>], r: usize, value: Atom) -> Result<()> {
    let width = if matches!(atom_type(&value), "J" | "D") {
        2
    } else {
        1
    };
    ensure!(
        r.checked_add(width).is_some_and(|end| end <= regs.len()),
        "allocation register out of bounds"
    );
    for slot in r..r + width {
        if let Some(old) = &regs[slot] {
            if atom_type(old) == "<wide-tail>" {
                let Atom::Input(tail) = old else {
                    anyhow::bail!("invalid allocation wide tail")
                };
                let head: usize = tail.text.parse()?;
                ensure!(head + 1 == slot, "invalid allocation wide owner");
                regs[head] = None;
            } else if matches!(atom_type(old), "J" | "D") {
                regs[slot + 1] = None;
            }
        }
        regs[slot] = None;
    }
    regs[r] = Some(value);
    if width == 2 {
        regs[r + 1] = Some(Atom::Input(Value {
            raw_bits32: false,
            text: r.to_string(),
            ty: "<wide-tail>".into(),
            literal: None,
            wide_literal: None,
        }));
    }
    Ok(())
}
fn atom_type(value: &Atom) -> &str {
    match value {
        Atom::Input(value) => &value.ty,
        Atom::Expr { ty, .. } | Atom::Uninitialized { ty, .. } => ty,
    }
}
fn expression(value: Atom, expected: &str, class: &DexClass) -> Result<Expr> {
    match value {
        Atom::Input(value) if expected == "C" && value.literal.is_some() => {
            Ok(Expr::Char(value.literal.unwrap()))
        }
        Atom::Input(value) if expected == "Z" && value.literal.is_some() => {
            let literal = value.literal.unwrap();
            ensure!(matches!(literal, 0 | 1), "nonboolean allocation literal");
            Ok(Expr::Boolean(literal != 0))
        }
        Atom::Input(value) if super::reference(expected) && value.literal == Some(0) => {
            Ok(Expr::Cast {
                ty: symbol(
                    super::java_type(expected)?,
                    super::class_label(expected).unwrap_or_default(),
                ),
                value: Box::new(Expr::Null),
            })
        }
        Atom::Input(value)
            if value.ty != expected
                && value.literal.is_none()
                && super::reference(&value.ty)
                && super::reference(expected) =>
        {
            Ok(Expr::Cast {
                ty: symbol(
                    super::java_type(expected)?,
                    super::class_label(expected).context("cast type label")?,
                ),
                value: Box::new(Expr::Local(value.text)),
            })
        }
        Atom::Input(value) => {
            let text = if expected == "I" && matches!(value.ty.as_str(), "B" | "S" | "C") {
                format!("((int) {})", value.text)
            } else {
                super::argument(&value, expected)?
            };
            if text == value.text {
                Ok(Expr::Local(text))
            } else {
                Ok(Expr::ConvertedLocal {
                    name: value.text,
                    text,
                })
            }
        }
        Atom::Expr { expression, ty } => {
            if ty != expected && super::reference(&ty) && super::reference(expected) {
                ensure!(
                    expected == "Ljava/lang/Object;"
                        || class
                            .symbols
                            .hierarchy
                            .get()
                            .is_some_and(|hierarchy| hierarchy.assignable(&ty, expected)
                                == crate::native_hierarchy::Relation::Proven),
                    "allocation reference widening requires proven hierarchy: {ty} to {expected}"
                );
                // Retain the declared DEX parameter type for overload resolution,
                // while the operand keeps the capture's event and identity.
                return Ok(Expr::Cast {
                    ty: symbol(
                        super::java_type(expected)?,
                        super::class_label(expected).context("widening type label")?,
                    ),
                    value: Box::new(expression),
                });
            }
            if (expected == "I" && matches!(ty.as_str(), "B" | "S" | "C"))
                || (expected == "S" && ty == "B")
            {
                let primitive = super::java_type(expected)?;
                return Ok(Expr::Cast {
                    ty: symbol(primitive.clone(), primitive),
                    value: Box::new(expression),
                });
            }
            ensure!(ty == expected, "allocation argument type mismatch");
            Ok(expression)
        }
        Atom::Uninitialized { .. } => anyhow::bail!("uninitialized allocation value escapes"),
    }
}
fn symbol(text: String, label: String) -> Symbol {
    Symbol { text, label }
}
fn declaration_descriptor(class: &DexClass, display: &str) -> Result<String> {
    super::super::declaration_types::lookup(&class.symbols, display)
        .map(str::to_owned)
        .context("allocation declaration type has no unique original descriptor")
}
fn method_symbol(
    class: &DexClass,
    index: usize,
) -> Result<(&str, &str, &[std::sync::Arc<str>], &str)> {
    let &(owner, proto, name) = class.symbols.methods.get(index).context("method index")?;
    let owner = class
        .symbols
        .types
        .get(owner as usize)
        .context("method owner")?;
    let (ret, args) = class
        .symbols
        .protos
        .get(proto as usize)
        .context("method prototype")?;
    let name = class
        .symbols
        .strings
        .get(name as usize)
        .context("method name")?;
    Ok((owner, ret, args, name))
}
fn invoke_inputs(op: u8, a: usize, words: &[u16], pc: usize) -> Result<Vec<usize>> {
    if op >= 0x74 {
        Ok((words[pc + 2] as usize..words[pc + 2] as usize + a).collect())
    } else {
        let count = a >> 4;
        ensure!(count <= 5, "invoke register count");
        let packed = words[pc + 2];
        let all = [
            (packed & 15) as usize,
            ((packed >> 4) & 15) as usize,
            ((packed >> 8) & 15) as usize,
            ((packed >> 12) & 15) as usize,
            a & 15,
        ];
        Ok(all[..count].to_vec())
    }
}

// Only already evaluated values may be used before the delayed Java allocation.
// A field, call, string/class literal or another deferred expression could
// resolve, initialize, allocate or throw before the original new-instance.
fn evaluated_staging_input(value: &Value) -> bool {
    value.literal.is_some()
        || value.wide_literal.is_some()
        || value.text == "this"
        || value
            .text
            .strip_prefix(['v', 'p'])
            .is_some_and(|digits| !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit()))
}

fn evaluated_structured_input(value: &Value, graph: &Graph) -> bool {
    evaluated_staging_input(value) || graph.caught_values.borrow().contains(&value.text)
}

// A deferred caller expression predates new-instance in DEX. Moving its first
// evaluation into the Java argument block would reverse resolution/throw order.
// The decoder independently validates path definitions and wide ownership.
fn evaluated_argument_block_inputs(
    ir: &crate::native_ir::DecodedMethod,
    bound: &crate::native_calls::BoundCalls,
    start: usize,
    stop: usize,
    caller_regs: &[Option<Value>],
) -> Result<()> {
    let mut written = HashSet::new();
    let mut next = start;
    for instruction in ir
        .instructions
        .iter()
        .filter(|i| start <= i.pc && i.pc < stop)
    {
        ensure!(
            instruction.pc == next,
            "argument block crosses noninstruction data"
        );
        next += instruction.width;
        let reads: Vec<_> = if let Some(call) = bound.calls.iter().find(|c| c.pc == instruction.pc)
        {
            let typed: Vec<_> = call
                .receiver
                .iter()
                .chain(&call.arguments)
                .map(|r| {
                    (
                        usize::from(r.register),
                        if matches!(r.descriptor.as_ref(), "J" | "D") {
                            2
                        } else {
                            1
                        },
                    )
                })
                .collect();
            let expected: Vec<_> = typed
                .iter()
                .flat_map(|(r, width)| *r..*r + *width)
                .collect();
            let actual: Vec<_> = instruction
                .reads
                .iter()
                .flat_map(|r| {
                    usize::from(r.register)..usize::from(r.register) + r.kind.word_count()
                })
                .collect();
            ensure!(actual == expected, "argument block bound read words differ");
            typed
        } else {
            instruction
                .reads
                .iter()
                .map(|r| (usize::from(r.register), r.kind.word_count()))
                .collect()
        };
        for (r, width) in reads {
            if width == 2 {
                ensure!(
                    written.contains(&r) == written.contains(&(r + 1)),
                    "argument block wide caller input is partially overwritten"
                );
                if !written.contains(&r) {
                    let value = super::register(caller_regs, r)?;
                    ensure!(
                        matches!(value.ty.as_str(), "J" | "D") && evaluated_staging_input(&value),
                        "argument block wide input is not evaluated"
                    );
                }
                continue;
            }
            ensure!(
                written.contains(&r)
                    || caller_regs
                        .get(r)
                        .and_then(Option::as_ref)
                        .is_some_and(evaluated_staging_input),
                "argument block caller input is not already evaluated"
            );
        }
        for write in &instruction.writes {
            for word in 0..write.kind.word_count() {
                written.insert(usize::from(write.register) + word);
            }
        }
    }
    ensure!(next == stop, "argument block input interval is incomplete");
    Ok(())
}

// Statement staging may move only terminating, nonthrowing register computation
// before new. All observable allocation/resolution/exception events stay in the
// checked constructor expression. Address-forward edges prove termination here;
// ordinary emission still proves definitions, types, and wide-word ownership.
fn pure_staging_prefix(
    ir: &crate::native_ir::DecodedMethod,
    start: usize,
    stop: usize,
    allocation_register: usize,
    caller_regs: &[Option<Value>],
) -> Result<()> {
    let mut next = start;
    let mut written = HashSet::new();
    let mut aliases = HashSet::from([allocation_register]);
    for instruction in ir
        .instructions
        .iter()
        .filter(|instruction| start <= instruction.pc && instruction.pc < stop)
    {
        ensure!(
            instruction.pc == next,
            "allocation staging crosses noninstruction data"
        );
        next += instruction.width;
        let op = instruction.opcode;
        ensure!(
            !instruction.may_throw
                && instruction.reference.is_none()
                && instruction.payload_target.is_none()
                && matches!(op, 0x00..=0x09 | 0x12..=0x19 | 0x28..=0x3d | 0x7b..=0xe2)
                && !matches!(
                    op,
                    0x2b | 0x2c
                        | 0x93
                        | 0x94
                        | 0x9e
                        | 0x9f
                        | 0xb3
                        | 0xb4
                        | 0xbe
                        | 0xbf
                        | 0xd3
                        | 0xd4
                        | 0xdb
                        | 0xdc
                ),
            "allocation staging would move effects before allocation"
        );
        ensure!(
            instruction
                .branch_target
                .is_none_or(|target| instruction.pc < target && target <= stop),
            "allocation staging would move a potentially nonterminating prefix"
        );
        let alias_copy = matches!(op, 0x07..=0x09)
            && instruction.reads.len() == 1
            && aliases.contains(&(instruction.reads[0].register as usize));
        for read in &instruction.reads {
            let register = read.register as usize;
            ensure!(
                alias_copy || !aliases.contains(&register),
                "uninitialized allocation alias escapes staging"
            );
            if !alias_copy && !written.contains(&register) {
                ensure!(
                    caller_regs
                        .get(register)
                        .and_then(Option::as_ref)
                        .is_some_and(evaluated_staging_input),
                    "allocation staging input is not already evaluated"
                );
            }
        }
        for write in &instruction.writes {
            let register = write.register as usize;
            written.insert(register);
            aliases.remove(&register);
            if write.kind == crate::native_ir::ValueKind::Wide64 {
                written.insert(register + 1);
                aliases.remove(&(register + 1));
            }
        }
        if alias_copy {
            aliases.insert(instruction.writes[0].register as usize);
        }
    }
    ensure!(
        next == stop,
        "allocation staging endpoint is not an instruction boundary"
    );
    Ok(())
}

// A pure guarded integer copy cannot throw or change observable state before
// allocation. No deferred expression or uninitialized reference enters it.
fn guarded_copy(
    graph: &Graph,
    words: &[u16],
    start: usize,
    stop: usize,
    allocation_register: usize,
    regs: &mut [Option<Value>],
    out: &mut Output,
) -> Result<Option<usize>> {
    if start >= stop || !matches!(words[start] as u8, 0x38 | 0x39) {
        return Ok(None);
    }
    let target = graph.targets[start].context("guarded copy target")?;
    let fall = start + 2;
    // if (...) goto copy; goto join; copy: move; join:
    // or if (...) goto join; move; join:
    let (copy, join, copy_on_taken) =
        if fall < stop && words[fall] as u8 == 0x28 && target == fall + 1 {
            (
                target,
                graph.targets[fall].context("guarded copy join")?,
                true,
            )
        } else {
            (fall, target, false)
        };
    ensure!(
        copy < stop && join < stop && join == copy + 1,
        "nonlocal guarded copy"
    );
    ensure!(
        words[copy] as u8 == 0x01,
        "guarded copy must be an integer move"
    );
    let dst = ((words[copy] >> 8) & 15) as usize;
    let src = (words[copy] >> 12) as usize;
    let cond = (words[start] >> 8) as usize;
    ensure!(
        ![dst, src, cond].contains(&allocation_register),
        "guard uses uninitialized allocation"
    );
    for (origin, target) in graph.targets.iter().enumerate() {
        if target.is_some_and(|target| start <= target && target <= join) {
            ensure!(
                origin == start || (copy_on_taken && origin == fall),
                "external entry into guarded copy"
            );
        }
    }
    let value = |r: usize| -> Result<&Value> {
        let value = regs
            .get(r)
            .and_then(Option::as_ref)
            .context("undefined guarded copy input")?;
        ensure!(value.ty == "I", "guarded copy requires integer inputs");
        ensure!(
            evaluated_staging_input(value),
            "guarded copy input is not already evaluated"
        );
        Ok(value)
    };
    let predicate = if (words[start] as u8 == 0x39) == copy_on_taken {
        "!="
    } else {
        "=="
    };
    let expression = format!(
        "{} {} 0 ? {} : {}",
        value(cond)?.text,
        predicate,
        value(src)?.text,
        value(dst)?.text
    );
    let result = out.local("I", &expression, &[])?;
    regs[dst] = Some(result);
    Ok(Some(join))
}

// Render argument preparation with the ordinary structured-region renderer.
// Masking the allocation makes every use of its uninitialized identity fail;
// only the proven matching constructor may introduce the initialized object.
#[allow(clippy::too_many_arguments)]
fn try_region_staging_mode(
    class: &DexClass,
    method: &DexMethod,
    graph: &Graph,
    words: &[u16],
    pc: usize,
    stop: usize,
    caller_regs: &[Option<Value>],
    caller_out: &Output,
    argument_block: bool,
) -> Result<Lowered> {
    let proof_projection = graph.argument_projection.borrow().clone();
    let dst = (words[pc] >> 8) as usize;
    let ty = class
        .symbols
        .types
        .get(words[pc + 1] as usize)
        .context("allocation type")?;
    let start = pc + graph.widths[pc];
    let mut cursor = start;
    let mut constructor_pc = None;
    let mut count = 0;
    let mut allocations = 0;
    while cursor < stop && count < 2048 {
        count += 1;
        graph.tick()?;
        let op = words[cursor] as u8;
        ensure!(
            graph.widths[cursor] != 0 && !graph.payloads[cursor],
            "allocation region crosses payload"
        );
        ensure!(
            !matches!(op, 0x0e..=0x11),
            "allocation region contains early return"
        );
        if op == 0x22 {
            allocations += 1;
            ensure!(allocations <= 256, "nested region staging budget");
        }
        if matches!(op, 0x70 | 0x76) {
            let (_, _, _, name) = method_symbol(class, words[cursor + 1] as usize)?;
            if name == "<init>" && graph.constructor_binding(class, method, cursor).is_some_and(|binding| matches!(&binding.origin,
                crate::native_constructors::ConstructorOrigin::Allocation { pc: origin, type_descriptor }
                if *origin == pc && type_descriptor.as_ref() == ty.as_ref())) {
                constructor_pc = Some(cursor);
                break;
            }
        }
        cursor += graph.widths[cursor];
    }
    let constructor_pc =
        constructor_pc.context("no bounded SSA constructor for allocation region")?;
    let valid_edge = |origin: usize, target: usize| {
        if start <= origin && origin < constructor_pc {
            start <= target && target <= constructor_pc
        } else {
            !(start <= target && target <= constructor_pc)
        }
    };
    if !argument_block {
        for (origin, target) in graph.targets.iter().enumerate() {
            if let Some(target) = target {
                ensure!(
                    valid_edge(origin, *target),
                    "allocation region has escaping or external edge"
                );
            }
            if let Some(switch) = &graph.switches[origin] {
                ensure!(
                    switch
                        .cases
                        .iter()
                        .all(|(_, target)| valid_edge(origin, *target)),
                    "allocation region has escaping switch edge"
                );
            }
        }
    }
    for region in &method.code.as_ref().context("method code")?.try_regions {
        let from = region.start as usize;
        let end = region.end as usize;
        ensure!(
            end <= pc
                || from > constructor_pc
                || (from <= pc && constructor_pc + graph.widths[constructor_pc] <= end)
                || (argument_block && start <= from && end <= constructor_pc),
            "allocation region crosses handler boundary"
        );
    }
    let inputs = invoke_inputs(
        words[constructor_pc] as u8,
        (words[constructor_pc] >> 8) as usize,
        words,
        constructor_pc,
    )?;
    // Structured proof preserves exact original alias moves and live receiver
    // identities across all normal paths. Pure staging retains a linear suffix.
    // Every proof over this method shares one decoded, bound and memoized
    // context; a nested region proves through its enclosing projection.
    let proofs = match &proof_projection {
        Some(projection) => {
            super::structured_argument_region::RegionProofs::Projection(projection.clone())
        }
        None => super::structured_argument_region::RegionProofs::Context(
            graph
                .proof_context(method)
                .context("allocation method decoding failed")?,
        ),
    };
    let ir = proofs
        .ir(class, method)
        .context("allocation projection certificate invalid")?;
    let mut guarded_receivers = std::collections::BTreeSet::new();
    let block_plan = if argument_block {
        let plan = proofs
            .prove(class, method, pc, constructor_pc)
            .context("no exact structured argument-region proof")?;
        // A region renderer may choose a source cast from a broad Java local.
        // Arguments retain positive raw DEX domain proofs. An Object-typed
        // interface getter receiver instead needs an exact declaration and a
        // checked emission preserving ICCE rather than a bare narrowing cast.
        let mut reference_inputs = Vec::new();
        for call in &plan.calls {
            if call.pc != constructor_pc
                && !plan
                    .nested_initializations
                    .iter()
                    .any(|(_, pc)| *pc == call.pc)
                && call.receiver.is_some()
            {
                if graph.guardable_interface_receiver(class, method, call.pc) {
                    guarded_receivers.insert(call.pc);
                } else {
                    reference_inputs.push((call.pc, None));
                }
            }
            for (index, input) in call.arguments.iter().enumerate() {
                if super::reference(&input.descriptor) {
                    reference_inputs.push((call.pc, Some(index)));
                }
            }
        }
        ensure!(
            graph.proven_reference_call_inputs(class, method, &reference_inputs),
            "structured reference inputs lack positive original domains"
        );
        for read in &plan.first_reads {
            let value = super::register(caller_regs, read.register)?;
            ensure!(
                evaluated_structured_input(&value, graph),
                "structured argument caller first-read is deferred"
            );
            ensure!(
                read.words != 2 || matches!(value.ty.as_str(), "J" | "D"),
                "structured argument caller wide pair is not initialized"
            );
        }
        Some(plan)
    } else {
        pure_staging_prefix(&ir, start, constructor_pc, dst, caller_regs)?;
        None
    };
    let mut aliases = HashSet::from([dst]);
    let mut alias_transfer = false;
    let mut staged_words = words.to_vec();
    if let Some(plan) = &block_plan {
        aliases = plan.constructor_aliases.iter().copied().collect();
        for &pc in &plan.alias_moves {
            staged_words[pc..pc + graph.widths[pc]].fill(0);
        }
    } else {
        for instruction in ir.instructions.iter().filter(|i| {
            start <= i.pc
                && i.pc < constructor_pc
                && block_plan
                    .as_ref()
                    .is_none_or(|plan| plan.owned.contains(&i.pc))
        }) {
            ensure!(
                !alias_transfer
                    || (instruction.branch_target.is_none()
                        && !matches!(instruction.opcode, 0x2b | 0x2c)),
                "allocation alias crosses control flow"
            );
            let from_alias = matches!(instruction.opcode, 0x07..=0x09)
                && instruction
                    .reads
                    .first()
                    .is_some_and(|r| aliases.contains(&(r.register as usize)));
            ensure!(
                from_alias
                    || instruction
                        .reads
                        .iter()
                        .all(|r| !aliases.contains(&(r.register as usize))),
                "uninitialized allocation alias escapes"
            );
            for write in &instruction.writes {
                aliases.remove(&(write.register as usize));
                if write.kind == crate::native_ir::ValueKind::Wide64 {
                    aliases.remove(&(write.register as usize + 1));
                }
            }
            if from_alias {
                let target = instruction
                    .writes
                    .first()
                    .context("allocation alias destination")?
                    .register as usize;
                aliases.insert(target);
                alias_transfer = true;
                staged_words[instruction.pc..instruction.pc + graph.widths[instruction.pc]].fill(0);
            }
        }
    }
    ensure!(
        inputs.first().is_some_and(|r| aliases.contains(r)),
        "allocation region lost constructor receiver"
    );
    let (owner, ret, args, name) = method_symbol(class, words[constructor_pc + 1] as usize)?;
    ensure!(
        argument_block
            || !class
                .symbols
                .hierarchy
                .get()
                .is_some_and(|h| h.strict_forwarding_constructor(ty, owner, args)),
        "recovered forwarding constructor requires exact allocation timing"
    );
    ensure!(
        ret == "V"
            && name == "<init>"
            && (owner == ty.as_ref()
                || class
                    .symbols
                    .hierarchy
                    .get()
                    .is_some_and(|h| h.equivalent_constructor(ty, owner, args))),
        "allocation region constructor mismatch"
    );
    let mut regs = caller_regs.to_vec();
    // assign() also invalidates any overwritten wide-word pair.
    super::assign(
        &mut regs,
        dst,
        Value {
            raw_bits32: false,
            text: String::new(),
            ty: "I".into(),
            literal: None,
            wide_literal: None,
        },
    )?;
    regs[dst] = None;
    let mut out = Output {
        sequence: caller_out.sequence,
        indent: caller_out.indent,
        ..caller_out.empty_fork()
    };
    let staged_method = DexMethod {
        declaring_type: method.declaring_type.clone(),
        name: method.name.clone(),
        return_type: method.return_type.clone(),
        parameters: method.parameters.clone(),
        thrown_types: method.thrown_types.clone(),
        access_flags: method.access_flags,
        code: method.code.as_ref().map(|code| crate::native_dex::DexCode {
            registers: code.registers,
            ins: code.ins,
            outs: code.outs,
            tries: code.tries,
            // The caller owns any try containing this entire allocation.
            // Argument staging is a subregion of that already protected body;
            // reopening its catch here would incorrectly include the handler
            // in the constructor arguments. The boundary proof above rejects
            // partially overlapping regions before reaching this point.
            try_regions: code
                .try_regions
                .iter()
                .filter(|region| {
                    !(region.start as usize <= pc
                        && constructor_pc + graph.widths[constructor_pc] <= region.end as usize)
                })
                .cloned()
                .collect(),
            instructions: staged_words,
            offset: code.offset,
        }),
    };
    let _receiver_guards = if guarded_receivers.is_empty() {
        None
    } else {
        let mut active = graph
            .guarded_interface_receivers
            .borrow()
            .clone()
            .unwrap_or_default();
        active.extend(guarded_receivers);
        Some(super::OwnedInstructionBoundary {
            active: &graph.guarded_interface_receivers,
            previous: graph.guarded_interface_receivers.replace(Some(active)),
        })
    };
    let _owned = if let Some(plan) = &block_plan {
        let owned: std::collections::BTreeSet<_> = plan.owned.iter().copied().collect();
        ensure!(
            graph
                .owned_entry_copy_instructions
                .borrow()
                .as_ref()
                .is_none_or(|parent| owned.is_subset(parent)),
            "structured argument region crosses caller instruction ownership"
        );
        Some(super::OwnedInstructionBoundary {
            active: &graph.owned_entry_copy_instructions,
            previous: graph.owned_entry_copy_instructions.replace(Some(owned)),
        })
    } else {
        None
    };
    // Original-PC uninitialized alias lifetimes are masked from Java loop
    // storage inference. Earlier ordinary lifetimes remain visible, while raw
    // SSA/domain proofs and post-constructor liveness remain original.
    let _argument_region = if let Some(plan) = &block_plan {
        let active = &graph.constructor_argument_regions;
        let previous_len = active.borrow().len();
        active.borrow_mut().push((start, constructor_pc, None));
        for &(from, to, alias) in &plan.alias_masks {
            active.borrow_mut().push((from, to, Some(alias)));
        }
        Some(ArgumentRegion {
            active,
            previous_len,
        })
    } else {
        None
    };
    let _projection_scope = if let Some(plan) = block_plan
        .as_ref()
        .filter(|plan| !plan.nested_initializations.is_empty())
    {
        let next = super::structured_argument_region::Projection::extend_with(
            class,
            method,
            proof_projection.as_deref(),
            plan,
            proofs.context(),
        )
        .context("allocation projection parent proof invalid")?;
        Some(ProjectionBoundary {
            active: &graph.argument_projection,
            previous: graph
                .argument_projection
                .replace(Some(std::rc::Rc::new(next))),
        })
    } else {
        None
    };
    let _handler_scope = if let Some(plan) = block_plan
        .as_ref()
        .filter(|plan| !plan.exception_edges.is_empty())
    {
        ensure!(
            proofs.validate(class, method, plan),
            "internal argument handler canonical proof differs"
        );
        let active = &graph.argument_handler_scopes;
        let previous_len = active.borrow().len();
        active.borrow_mut().extend(
            method
                .code
                .as_ref()
                .unwrap()
                .try_regions
                .iter()
                .filter(|r| start <= r.start as usize && r.end as usize <= constructor_pc)
                .cloned()
                .map(|r| (r, constructor_pc)),
        );
        Some(ArgumentHandlerScope {
            active,
            previous_len,
        })
    } else {
        None
    };
    let (mut regs, returned) = super::render(
        class,
        &staged_method,
        graph,
        start,
        constructor_pc,
        regs,
        &mut out,
        1,
        true,
        None,
        None,
    )?;
    ensure!(!returned, "allocation region returned before constructor");
    let mut actual = Vec::new();
    let mut input = 1;
    for (argument_index, arg) in args.iter().enumerate() {
        let r = *inputs.get(input).context("allocation region argument")?;
        ensure!(
            !aliases.contains(&r),
            "uninitialized allocation alias passed as argument"
        );
        if matches!(arg.as_ref(), "J" | "D") {
            ensure!(
                inputs.get(input + 1) == Some(&(r + 1)),
                "allocation region wide argument pair"
            );
        }
        let value = super::register(&regs, r)?;
        if value.ty != arg.as_ref() && super::reference(&value.ty) && super::reference(arg) {
            ensure!(
                !argument_block
                    || graph.proven_reference_call_input(
                        class,
                        method,
                        constructor_pc,
                        Some(argument_index)
                    ),
                "structured constructor reference argument lacks positive raw storage proof"
            );
            ensure!(
                value.ty == "Ljava/lang/Object;"
                    || arg.as_ref() == "Ljava/lang/Object;"
                    || class
                        .symbols
                        .hierarchy
                        .get()
                        .is_some_and(|h| h.assignable(&value.ty, arg)
                            == crate::native_hierarchy::Relation::Proven),
                "allocation region reference conversion lacks hierarchy proof"
            );
        }
        actual.push(
            if arg.as_ref() == "I" && matches!(value.ty.as_str(), "B" | "S" | "C") {
                format!("((int) {})", value.text)
            } else if arg.as_ref() == "Z" && value.ty == "I" && value.literal.is_none() {
                super::argument_at_read(&value, arg, r, class, method, graph, constructor_pc)?
            } else {
                super::argument(&value, arg)?
            },
        );
        input += if matches!(arg.as_ref(), "J" | "D") {
            2
        } else {
            1
        };
    }
    ensure!(input == inputs.len(), "extra allocation region arguments");
    let display = super::java_type(ty)?;
    let label = format!(
        "{}.{}({}){}",
        super::class_label(owner).context("constructor owner")?,
        name,
        args.join(""),
        ret
    );
    let (expression, refs) = if let Some(plan) = &block_plan {
        ensure!(
            proofs.validate(class, method, plan),
            "structured argument emission proof differs"
        );
        let next = constructor_pc + graph.widths[constructor_pc];
        let live = graph
            .region_liveness(proofs.source())
            .context("structured argument live-out analysis absent")?;
        for (r, value) in regs.iter().enumerate() {
            if !aliases.contains(&r)
                && live.contains(next, r)
                && value.is_some()
                && caller_regs[r].is_none()
            {
                ensure!(
                    plan.definitely_written.contains(&r),
                    "structured argument live-out is not defined on every completing path"
                );
            }
        }
        let (mut declarations, mut body) = out.hoist_declarations()?;
        // A hoisted local must not newly hide any used qualified type/package.
        let mut qualifier_roots = std::collections::HashSet::new();
        let front = crate::native_method::MethodFrontEnd::build(class, method)?;
        let mut types = method.parameters.clone();
        types.push(method.return_type.clone());
        types.push(class.descriptor.clone());
        for instruction in &front.ir.instructions {
            if let Some(reference) = &instruction.reference {
                match reference.kind {
                    crate::native_ir::PoolKind::Type => {
                        types.push(class.symbols.types[reference.index as usize].clone())
                    }
                    crate::native_ir::PoolKind::Field => {
                        let (owner, field_ty, _) = class.symbols.fields[reference.index as usize];
                        types.push(class.symbols.types[owner as usize].clone());
                        types.push(class.symbols.types[field_ty as usize].clone());
                    }
                    _ => {}
                }
            }
        }
        for call in &front.bound.calls {
            if let crate::native_calls::CallTarget::Method { declaring_type, .. } = &call.target {
                types.push(declaring_type.clone());
            }
            types.extend(call.arguments.iter().map(|a| a.descriptor.clone()));
            types.push(call.return_type.clone());
        }
        for ty in types {
            if let Some(label) = super::class_label(&ty) {
                qualifier_roots.insert(label.split('.').next().unwrap().to_string());
            }
        }
        ensure!(
            declarations
                .local_declarations
                .iter()
                .all(|d| !qualifier_roots.contains(&d.value.text)),
            "structured hoist shadows a qualified namespace"
        );
        declarations
            .receiver_locals
            .extend(body.receiver_locals.iter().cloned());
        declarations
            .inferred_throws
            .extend(body.inferred_throws.iter().cloned());
        declarations
            .checked_effects
            .extend(body.checked_effects.iter().cloned());
        let first = actual
            .first()
            .context("structured argument requires first constructor parameter")?;
        body.line(&format!("yield {first};"), &[]);
        let prefix = format!("new {display}(switch (0) {{ default -> {{\n");
        let mut refs = vec![(4, display.chars().count(), label.clone())];
        refs.extend(body.links.iter().map(|link| {
            (
                prefix.chars().count() + link.start,
                link.end - link.start,
                link.label.clone(),
            )
        }));
        let rest = actual
            .iter()
            .skip(1)
            .map(|s| format!(", {s}"))
            .collect::<String>();
        let expression = format!("{prefix}{}}}}}{rest})", body.text);
        out = declarations;
        (expression, refs)
    } else {
        (
            format!("new {display}({})", actual.join(", ")),
            vec![(4, display.chars().count(), label)],
        )
    };
    if let Some(hierarchy) = class.symbols.hierarchy.get()
        && let Some(effects) = hierarchy.call_checked_effects(ty, name, args, ret, false)
    {
        out.checked_effects.extend(
            effects
                .into_iter()
                .filter_map(|ty| super::throwing::checked_effect_type(class, &ty)),
        );
    }

    let value = out.local(ty, &expression, &refs)?;
    for alias in aliases {
        super::assign(&mut regs, alias, value.clone())?;
    }
    ensure!(
        caller_out.text.len().saturating_add(out.text.len()) <= 4 * 1024 * 1024,
        "allocation region output budget"
    );
    Ok(Lowered {
        internal_handler_regions: if block_plan
            .as_ref()
            .is_some_and(|plan| !plan.exception_edges.is_empty())
        {
            method
                .code
                .as_ref()
                .unwrap()
                .try_regions
                .iter()
                .filter(|r| start <= r.start as usize && r.end as usize <= constructor_pc)
                .cloned()
                .collect()
        } else {
            Vec::new()
        },
        regs,
        out,
        next_pc: constructor_pc + graph.widths[constructor_pc],
    })
}

fn normalize_nonreturning_null_tails(
    class: &DexClass,
    method: &DexMethod,
    graph: &Graph,
    words: &[u16],
    allocation: usize,
    stop: usize,
) -> Option<Vec<u16>> {
    let code = method.code.as_ref()?;
    if code.instructions != words {
        return None;
    }
    let hierarchy = class.symbols.hierarchy.get()?;
    let mut normalized = None;
    let mut cursor = allocation.checked_add(*graph.widths.get(allocation)?)?;
    for _ in 0..256 {
        if cursor >= stop || cursor >= words.len() {
            break;
        }
        let width = *graph.widths.get(cursor)?;
        if width == 0 || graph.payloads[cursor] {
            return None;
        }
        let op = words[cursor] as u8;
        if matches!(op, 0x70 | 0x76)
            && graph.constructor_binding(class, method, cursor).is_some_and(|binding|
                matches!(binding.origin, crate::native_constructors::ConstructorOrigin::Allocation { pc, .. }
                    if pc == allocation))
        {
            return normalized;
        }
        if matches!(op, 0x71 | 0x77) && width == 3 {
            let constant = cursor + width;
            let terminal = constant + 1;
            if terminal < stop
                && terminal < words.len()
                && graph.widths[constant] == 1
                && graph.widths[terminal] == 1
                && words[constant] as u8 == 0x12
                && words[constant] >> 12 == 0
                && words[terminal] as u8 == 0x11
                && words[terminal] >> 8 == (words[constant] >> 8) & 15
            {
                let alternative_entry = graph
                    .targets
                    .iter()
                    .flatten()
                    .any(|target| *target == constant || *target == terminal)
                    || graph.switches.iter().flatten().any(|switch| {
                        switch
                            .cases
                            .iter()
                            .any(|(_, target)| *target == constant || *target == terminal)
                    })
                    || code.try_regions.iter().any(|region| {
                        region.catches.iter().any(|(_, handler)| {
                            *handler as usize == constant || *handler as usize == terminal
                        })
                    });
                let (owner, ret, args, name) =
                    method_symbol(class, words[cursor + 1] as usize).ok()?;
                if !alternative_entry
                    && ret == "V"
                    && hierarchy.loaded_static_void_never_returns(owner, name, args)
                {
                    let result = normalized.get_or_insert_with(|| words.to_vec());
                    result[terminal] = (words[terminal] & 0xff00) | 0x27;
                }
            }
        }
        cursor += width;
    }
    // No matching exact constructor was reached within the bounded window.
    None
}

/// Decode one allocation through its matching constructor. Unsupported regions
/// decline without exposing any staged register or output mutation.
#[allow(clippy::too_many_arguments)]
pub(super) fn try_lower(
    class: &DexClass,
    method: &DexMethod,
    graph: &Graph,
    words: &[u16],
    pc: usize,
    stop: usize,
    caller_regs: &[Option<Value>],
    caller_out: &Output,
) -> Result<Option<Lowered>> {
    // A compiler may retain `return null` after a statically bound throwing
    // helper. Java cannot return from a constructor argument switch expression.
    // Preserve the call and normalize only its proven unreachable continuation
    // to a same-width throw, then run the ordinary exact argument-region proof.
    let has_projection = graph.argument_projection.borrow().is_some();
    if !has_projection
        && let Some(normalized) =
            normalize_nonreturning_null_tails(class, method, graph, words, pc, stop)
    {
        let code = method.code.as_ref().context("allocation method code")?;
        let normalized_method = DexMethod {
            declaring_type: method.declaring_type.clone(),
            name: method.name.clone(),
            return_type: method.return_type.clone(),
            parameters: method.parameters.clone(),
            thrown_types: method.thrown_types.clone(),
            access_flags: method.access_flags,
            code: Some(crate::native_dex::DexCode {
                registers: code.registers,
                ins: code.ins,
                outs: code.outs,
                tries: code.tries,
                try_regions: code.try_regions.clone(),
                offset: code.offset,
                instructions: normalized.clone(),
            }),
        };
        return try_lower(
            class,
            &normalized_method,
            graph,
            &normalized,
            pc,
            stop,
            caller_regs,
            caller_out,
        );
    }
    let attempt = || -> Result<Lowered> {
        // Large generated injection constructors can exceed 128 instructions.
        // Keep a fixed linear scan cap plus expression-node/output budgets.
        const MAX_INSTRUCTIONS: usize = 2048;
        let dst = (words[pc] >> 8) as usize;
        let ty = class
            .symbols
            .types
            .get(words[pc + 1] as usize)
            .context("allocation type")?
            .to_string();
        ensure!(ty.starts_with('L'), "new-instance requires class");
        let display = super::java_type(&ty)?;
        let mut prelude = Output {
            sequence: caller_out.sequence,
            indent: caller_out.indent,
            ..caller_out.empty_fork()
        };
        let mut selected_regs = caller_regs.to_vec();
        let start = pc + graph.widths[pc];
        let selected_join = guarded_copy(
            graph,
            words,
            start,
            stop,
            dst,
            &mut selected_regs,
            &mut prelude,
        )?;
        let mut regs: Vec<Option<Atom>> = selected_regs
            .iter()
            .cloned()
            .map(|value| value.map(Atom::Input))
            .collect();
        ensure!(dst < regs.len(), "allocation register out of bounds");
        put(
            &mut regs,
            dst,
            Atom::Uninitialized {
                site: pc,
                ty: ty.clone(),
            },
        )?;
        let mut nested = false;
        let mut strict_allocation_order = false;
        let mut captures = Vec::new();
        let mut discarded = Vec::new();
        let mut local_names: Vec<String> = selected_regs
            .iter()
            .flatten()
            .map(|value| value.text.clone())
            .collect();
        let incoming_targets: HashSet<usize> = graph.targets.iter().flatten().copied().collect();
        let allocation_label = super::class_label(&ty).context("allocation label")?;
        let mut events = vec![Event::Allocate {
            site: pc,
            ty: allocation_label.clone(),
        }];
        let mut cursor = selected_join.unwrap_or(start);
        let mut instructions = 0;
        loop {
            instructions += 1;
            graph.tick()?;
            ensure!(
                instructions <= MAX_INSTRUCTIONS && cursor < words.len() && cursor < stop,
                "allocation window exceeds budget"
            );
            ensure!(
                graph.widths[cursor] != 0 && graph.targets[cursor].is_none(),
                "allocation crosses control flow"
            );
            ensure!(
                !incoming_targets.contains(&cursor) || selected_join == Some(cursor),
                "branch enters allocation window"
            );
            let word = words[cursor];
            let op = word as u8;
            let a = (word >> 8) as usize;
            match op {
                0x21 | 0x7b..=0x8f => {
                    let operand = atom(&regs, a >> 4)?;
                    let (value, prefix, suffix, ty) = if op == 0x21 {
                        let ty = atom_type(&operand).to_string();
                        ensure!(
                            ty.starts_with('['),
                            "allocation array-length requires array type"
                        );
                        (
                            expression(operand, &ty, class)?,
                            String::new(),
                            ".length",
                            "I",
                        )
                    } else {
                        let unary =
                            super::numeric::Unary::decode(op).context("allocation unary opcode")?;
                        let prefix = unary
                            .expression("")
                            .strip_suffix("()")
                            .context("unary format")?
                            .to_string();
                        (
                            expression(operand, unary.input.descriptor(), class)?,
                            prefix,
                            "",
                            unary.result_descriptor,
                        )
                    };
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(ty)?,
                        name: prelude.next_local_name()?,
                        expression: Expr::Unary {
                            site: cursor,
                            prefix,
                            suffix,
                            value: Box::new(value),
                        },
                    });
                    events.push(Event::Compute { site: cursor });
                    put(
                        &mut regs,
                        a & 15,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: ty.into(),
                        },
                    )?;
                }
                0x90..=0xcf => {
                    let binary =
                        super::numeric::Binary::decode(op).context("allocation binary opcode")?;
                    let (to, left, right) = if op >= 0xb0 {
                        (a & 15, a & 15, a >> 4)
                    } else {
                        (
                            a,
                            (words[cursor + 1] & 255) as usize,
                            (words[cursor + 1] >> 8) as usize,
                        )
                    };
                    let left = expression(atom(&regs, left)?, binary.left.descriptor(), class)?;
                    let right = expression(atom(&regs, right)?, binary.right.descriptor(), class)?;
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(binary.result.descriptor())?,
                        name: prelude.next_local_name()?,
                        expression: Expr::Binary {
                            site: cursor,
                            operator: binary.operator,
                            left: Box::new(left),
                            right: Box::new(right),
                        },
                    });
                    events.push(Event::Compute { site: cursor });
                    put(
                        &mut regs,
                        to,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: binary.result.descriptor().into(),
                        },
                    )?;
                }
                0xd0..=0xe2 => {
                    let (to, from, literal, offset) = if op <= 0xd7 {
                        (a & 15, a >> 4, words[cursor + 1] as i16 as i32, op - 0xd0)
                    } else {
                        (
                            a,
                            (words[cursor + 1] & 255) as usize,
                            (words[cursor + 1] >> 8) as i8 as i32,
                            op - 0xd8,
                        )
                    };
                    let operators = ["+", "-", "*", "/", "%", "&", "|", "^", "<<", ">>", ">>>"];
                    let operator = operators[offset as usize];
                    let source = atom(&regs, from)?;
                    let boolean = atom_type(&source) == "Z"
                        && matches!(offset, 5..=7)
                        && matches!(literal, 0 | 1);
                    let result_ty = if boolean { "Z" } else { "I" };
                    let operand = expression(source, result_ty, class)?;
                    let text = literal.to_string();
                    local_names.push(text.clone());
                    let literal = if boolean {
                        Expr::Boolean(literal != 0)
                    } else {
                        Expr::Local(text)
                    };
                    let (left, right) = if offset == 1 {
                        (literal, operand)
                    } else {
                        (operand, literal)
                    };
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(result_ty)?,
                        name: prelude.next_local_name()?,
                        expression: Expr::Binary {
                            site: cursor,
                            operator,
                            left: Box::new(left),
                            right: Box::new(right),
                        },
                    });
                    events.push(Event::Compute { site: cursor });
                    put(
                        &mut regs,
                        to,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: result_ty.into(),
                        },
                    )?;
                }
                0x22 => {
                    let ty = class
                        .symbols
                        .types
                        .get(words[cursor + 1] as usize)
                        .context("nested allocation type")?
                        .to_string();
                    ensure!(ty.starts_with('L'), "new-instance requires class");
                    super::java_type(&ty)?;
                    events.push(Event::Allocate {
                        site: cursor,
                        ty: super::class_label(&ty).context("nested allocation label")?,
                    });
                    put(&mut regs, a, Atom::Uninitialized { site: cursor, ty })?;
                    nested = true;
                }
                0x04..=0x06 => {
                    let (to, from) = match op {
                        0x04 => (a & 15, a >> 4),
                        0x05 => (a, words[cursor + 1] as usize),
                        _ => (words[cursor + 1] as usize, words[cursor + 2] as usize),
                    };
                    let value = atom(&regs, from)?;
                    ensure!(
                        matches!(atom_type(&value), "J" | "D"),
                        "move-wide requires wide value"
                    );
                    put(&mut regs, to, value)?;
                }
                0x01 | 0x07 => {
                    let value = atom(&regs, a >> 4)?;
                    ensure!(
                        !matches!(atom_type(&value), "J" | "D"),
                        "narrow move of wide allocation value"
                    );
                    ensure!(
                        (op == 0x07 && matches!(&value, Atom::Input(v) if v.literal == Some(0)))
                            || ((op == 0x07)
                                == (atom_type(&value).starts_with('L')
                                    || atom_type(&value).starts_with('['))),
                        "move opcode type mismatch"
                    );
                    put(&mut regs, a & 15, value)?;
                }
                0x02 | 0x08 => {
                    let value = atom(&regs, words[cursor + 1] as usize)?;
                    ensure!(
                        !matches!(atom_type(&value), "J" | "D"),
                        "narrow move of wide allocation value"
                    );
                    ensure!(
                        (op == 0x08 && matches!(&value, Atom::Input(v) if v.literal == Some(0)))
                            || ((op == 0x08)
                                == (atom_type(&value).starts_with('L')
                                    || atom_type(&value).starts_with('['))),
                        "move opcode type mismatch"
                    );
                    put(&mut regs, a, value)?;
                }
                0x03 | 0x09 => {
                    let to = words[cursor + 1] as usize;
                    let value = atom(&regs, words[cursor + 2] as usize)?;
                    ensure!(
                        !matches!(atom_type(&value), "J" | "D"),
                        "narrow move of wide allocation value"
                    );
                    ensure!(
                        (op == 0x09 && matches!(&value, Atom::Input(v) if v.literal == Some(0)))
                            || ((op == 0x09)
                                == (atom_type(&value).starts_with('L')
                                    || atom_type(&value).starts_with('['))),
                        "move opcode type mismatch"
                    );
                    put(&mut regs, to, value)?;
                }
                0x12 => {
                    let to = a & 15;
                    let n = ((a >> 4) as i8) << 4 >> 4;
                    put(
                        &mut regs,
                        to,
                        Atom::Input(Value {
                            raw_bits32: false,
                            text: n.to_string(),
                            ty: "I".into(),
                            literal: Some(n as i32),
                            wide_literal: None,
                        }),
                    )?;
                    local_names.push(n.to_string());
                }
                0x13 => {
                    let n = words[cursor + 1] as i16 as i32;
                    put(
                        &mut regs,
                        a,
                        Atom::Input(Value {
                            raw_bits32: false,
                            text: n.to_string(),
                            ty: "I".into(),
                            literal: Some(n),
                            wide_literal: None,
                        }),
                    )?;
                    local_names.push(n.to_string());
                }
                0x14 | 0x15 => {
                    let n = if op == 0x15 {
                        ((words[cursor + 1] as u32) << 16) as i32
                    } else {
                        (words[cursor + 1] as u32 | (words[cursor + 2] as u32) << 16) as i32
                    };
                    put(
                        &mut regs,
                        a,
                        Atom::Input(Value {
                            raw_bits32: false,
                            text: n.to_string(),
                            ty: "I".into(),
                            literal: Some(n),
                            wide_literal: None,
                        }),
                    )?;
                    local_names.push(n.to_string());
                }
                0x16..=0x19 => {
                    let bits = match op {
                        0x16 => words[cursor + 1] as i16 as i64,
                        0x17 => {
                            (words[cursor + 1] as u32 | ((words[cursor + 2] as u32) << 16)) as i32
                                as i64
                        }
                        0x18 => (0..4).fold(0u64, |n, i| {
                            n | ((words[cursor + 1 + i] as u64) << (16 * i))
                        }) as i64,
                        _ => ((words[cursor + 1] as u64) << 48) as i64,
                    };
                    let text = format!("{bits}L");
                    local_names.push(text.clone());
                    put(
                        &mut regs,
                        a,
                        Atom::Input(Value {
                            raw_bits32: false,
                            text,
                            ty: "J".into(),
                            literal: None,
                            wide_literal: Some(bits as u64),
                        }),
                    )?;
                }
                0x1a | 0x1b => {
                    let string_index = if op == 0x1a {
                        words[cursor + 1] as usize
                    } else {
                        (words[cursor + 1] as u32 | (words[cursor + 2] as u32) << 16) as usize
                    };
                    let display = class
                        .symbols
                        .strings
                        .get(string_index)
                        .context("string index")?;
                    let string = Expr::StringConstant {
                        site: cursor,
                        literal: super::string_literal(display)?,
                    };
                    let index = captures.len();
                    captures.push(Capture {
                        ty: "java.lang.String".into(),
                        name: prelude.next_local_name()?,
                        expression: string,
                    });
                    events.push(Event::StringResolution { site: cursor });
                    put(
                        &mut regs,
                        a,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: "Ljava/lang/String;".into(),
                        },
                    )?;
                }
                0x1c => {
                    let descriptor = class
                        .symbols
                        .types
                        .get(words[cursor + 1] as usize)
                        .context("class literal type")?;
                    let display = super::java_type(descriptor)?;
                    let label = super::class_label(descriptor).context("class literal label")?;
                    let class_literal = Expr::ClassConstant {
                        site: cursor,
                        ty: symbol(display, label.clone()),
                    };
                    let index = captures.len();
                    captures.push(Capture {
                        ty: "java.lang.Class".into(),
                        name: prelude.next_local_name()?,
                        expression: class_literal,
                    });
                    events.push(Event::ClassResolution {
                        site: cursor,
                        ty: label,
                    });
                    put(
                        &mut regs,
                        a,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: "Ljava/lang/Class;".into(),
                        },
                    )?;
                }
                0x1f => {
                    let descriptor = class
                        .symbols
                        .types
                        .get(words[cursor + 1] as usize)
                        .context("check-cast type")?;
                    ensure!(
                        super::reference(descriptor),
                        "check-cast requires reference type"
                    );
                    let input = atom(&regs, a)?;
                    let source_type = atom_type(&input).to_string();
                    let null = matches!(&input, Atom::Input(value) if value.literal == Some(0));
                    let operand = match input {
                        Atom::Input(value) if value.literal == Some(0) => Expr::Null,
                        Atom::Input(value) => {
                            ensure!(
                                super::reference(&value.ty),
                                "check-cast requires reference value"
                            );
                            Expr::Local(value.text)
                        }
                        Atom::Expr { expression, ty } => {
                            ensure!(super::reference(&ty), "check-cast requires reference value");
                            expression
                        }
                        Atom::Uninitialized { .. } => {
                            anyhow::bail!("check-cast of uninitialized allocation")
                        }
                    };
                    // DEX permits runtime checks between unrelated reference
                    // declarations that Java rejects directly. Object erasure is
                    // nonthrowing; retain exactly one target check event.
                    let related = source_type == descriptor.as_ref()
                        || source_type == "Ljava/lang/Object;"
                        || descriptor.as_ref() == "Ljava/lang/Object;"
                        || class.symbols.hierarchy.get().is_some_and(|hierarchy| {
                            hierarchy.assignable(&source_type, descriptor)
                                == crate::native_hierarchy::Relation::Proven
                                || hierarchy.assignable(descriptor, &source_type)
                                    == crate::native_hierarchy::Relation::Proven
                        });
                    let operand = if related || null {
                        operand
                    } else {
                        Expr::Cast {
                            ty: symbol("java.lang.Object".into(), "java.lang.Object".into()),
                            value: Box::new(operand),
                        }
                    };
                    let label =
                        super::class_label(descriptor).unwrap_or_else(|| descriptor.to_string());
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(descriptor)?,
                        name: prelude.next_local_name()?,
                        expression: Expr::CheckCast {
                            site: cursor,
                            ty: symbol(super::java_type(descriptor)?, label.clone()),
                            value: Box::new(operand),
                        },
                    });
                    events.push(Event::CheckCast {
                        site: cursor,
                        ty: label,
                    });
                    // A cast remains observable even if its result is overwritten.
                    // Staged emission must retain the check and its dependencies.
                    discarded.push(index);
                    put(
                        &mut regs,
                        a,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: descriptor.to_string(),
                        },
                    )?;
                }
                0x52..=0x58 | 0x60..=0x66 => {
                    let &(owner_i, field_ty_i, name_i) = class
                        .symbols
                        .fields
                        .get(words[cursor + 1] as usize)
                        .context("field index")?;
                    let owner = class
                        .symbols
                        .types
                        .get(owner_i as usize)
                        .context("field owner")?;
                    let field_ty = class
                        .symbols
                        .types
                        .get(field_ty_i as usize)
                        .context("field type")?
                        .to_string();
                    let family = if op >= 0x60 { op - 0x60 } else { op - 0x52 };
                    ensure!(
                        match family {
                            0 => matches!(field_ty.as_str(), "I" | "F"),
                            1 => matches!(field_ty.as_str(), "J" | "D"),
                            2 => field_ty.starts_with('L') || field_ty.starts_with('['),
                            3 => field_ty == "Z",
                            4 => field_ty == "B",
                            5 => field_ty == "C",
                            6 => field_ty == "S",
                            _ => false,
                        },
                        "field opcode type mismatch"
                    );
                    let raw_name = class
                        .symbols
                        .strings
                        .get(name_i as usize)
                        .context("field name")?;
                    let label = format!(
                        "{}.{}:{}",
                        super::class_label(owner).context("field owner label")?,
                        raw_name,
                        field_ty
                    );
                    let (to, target) = if op >= 0x60 {
                        let owner = super::java_type(owner)?;
                        local_names.push(owner.clone());
                        (a, Expr::Local(owner))
                    } else {
                        (a & 15, expression(atom(&regs, a >> 4)?, owner, class)?)
                    };
                    let read = Expr::FieldRead {
                        site: cursor,
                        receiver: Box::new(target),
                        field: symbol(super::names::member(raw_name)?, label.clone()),
                    };
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(&field_ty)?,
                        name: prelude.next_local_name()?,
                        expression: read,
                    });
                    events.push(Event::Read {
                        site: cursor,
                        field: label,
                    });
                    put(
                        &mut regs,
                        to,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: field_ty,
                        },
                    )?;
                }
                0x59..=0x5f | 0x67..=0x6d => {
                    let &(owner_i, type_i, name_i) = class
                        .symbols
                        .fields
                        .get(words[cursor + 1] as usize)
                        .context("allocation store field")?;
                    let owner = class
                        .symbols
                        .types
                        .get(owner_i as usize)
                        .context("allocation store owner")?;
                    let ty = class
                        .symbols
                        .types
                        .get(type_i as usize)
                        .context("allocation store type")?;
                    let raw_name = class
                        .symbols
                        .strings
                        .get(name_i as usize)
                        .context("allocation store name")?;
                    let family = if op >= 0x67 { op - 0x67 } else { op - 0x59 };
                    ensure!(
                        match family {
                            0 => matches!(ty.as_ref(), "I" | "F"),
                            1 => matches!(ty.as_ref(), "J" | "D"),
                            2 => super::reference(ty),
                            3 => ty.as_ref() == "Z",
                            4 => ty.as_ref() == "B",
                            5 => ty.as_ref() == "C",
                            6 => ty.as_ref() == "S",
                            _ => false,
                        },
                        "allocation field store opcode type mismatch"
                    );
                    let (receiver, from) = if op >= 0x67 {
                        let display = super::java_type(owner)?;
                        local_names.push(display.clone());
                        (Expr::Local(display), a)
                    } else {
                        (expression(atom(&regs, a >> 4)?, owner, class)?, a & 15)
                    };
                    let value = expression(atom(&regs, from)?, ty, class)?;
                    let label = format!(
                        "{}.{}:{}",
                        super::class_label(owner).context("allocation store owner label")?,
                        raw_name,
                        ty
                    );
                    let index = captures.len();
                    captures.push(Capture {
                        ty: "void".into(),
                        name: prelude.next_local_name()?,
                        expression: Expr::FieldStore {
                            site: cursor,
                            receiver: Box::new(receiver),
                            field: symbol(super::names::member(raw_name)?, label.clone()),
                            value: Box::new(value),
                        },
                    });
                    discarded.push(index);
                    events.push(Event::Write {
                        site: cursor,
                        field: label,
                    });
                }
                0x23 => {
                    let array = class
                        .symbols
                        .types
                        .get(words[cursor + 1] as usize)
                        .context("new array type")?;
                    ensure!(array.starts_with('['), "new array requires array type");
                    let length = expression(atom(&regs, a >> 4)?, "I", class)?;
                    let display = super::java_type(array)?;
                    let index = captures.len();
                    captures.push(Capture {
                        ty: display.clone(),
                        name: prelude.next_local_name()?,
                        expression: Expr::NewArray {
                            site: cursor,
                            ty: symbol(
                                display.clone(),
                                super::class_label(array).unwrap_or_default(),
                            ),
                            length: Box::new(length),
                        },
                    });
                    events.push(Event::Allocate {
                        site: cursor,
                        ty: display,
                    });
                    events.push(Event::Compute { site: cursor });
                    put(
                        &mut regs,
                        a & 15,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: array.to_string(),
                        },
                    )?;
                }
                0x44..=0x4a => {
                    let array = atom(&regs, (words[cursor + 1] & 255) as usize)?;
                    let ty = atom_type(&array).to_string();
                    let component = ty
                        .strip_prefix('[')
                        .context("allocation array read requires array type")?;
                    ensure!(
                        match op - 0x44 {
                            0 => matches!(component, "I" | "F"),
                            1 => matches!(component, "J" | "D"),
                            2 => super::reference(component),
                            3 => component == "Z",
                            4 => component == "B",
                            5 => component == "C",
                            6 => component == "S",
                            _ => false,
                        },
                        "allocation array opcode type mismatch"
                    );
                    let array = expression(array, &ty, class)?;
                    let index_value =
                        expression(atom(&regs, (words[cursor + 1] >> 8) as usize)?, "I", class)?;
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(component)?,
                        name: prelude.next_local_name()?,
                        expression: Expr::ArrayRead {
                            site: cursor,
                            array: Box::new(array),
                            index: Box::new(index_value),
                        },
                    });
                    events.push(Event::Read {
                        site: cursor,
                        field: "<array>".into(),
                    });
                    put(
                        &mut regs,
                        a,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: component.to_string(),
                        },
                    )?;
                }
                0x4b..=0x51 => {
                    let array = atom(&regs, (words[cursor + 1] & 255) as usize)?;
                    let ty = atom_type(&array).to_string();
                    let component = ty
                        .strip_prefix('[')
                        .context("allocation array store requires array type")?;
                    ensure!(
                        match op - 0x4b {
                            0 => matches!(component, "I" | "F"),
                            1 => matches!(component, "J" | "D"),
                            2 => super::reference(component),
                            3 => component == "Z",
                            4 => component == "B",
                            5 => component == "C",
                            6 => component == "S",
                            _ => false,
                        },
                        "allocation array store opcode type mismatch"
                    );
                    let mut array = expression(array, &ty, class)?;
                    // Widen only the array receiver for aput-object: Java's array
                    // store check must throw ArrayStoreException, not a new value
                    // check-cast's ClassCastException.
                    let expected = if super::reference(component) {
                        array = Expr::Cast {
                            ty: symbol("java.lang.Object[]".into(), "java.lang.Object".into()),
                            value: Box::new(array),
                        };
                        "Ljava/lang/Object;"
                    } else {
                        component
                    };
                    let value = expression(atom(&regs, a)?, expected, class)?;
                    let offset =
                        expression(atom(&regs, (words[cursor + 1] >> 8) as usize)?, "I", class)?;
                    let index = captures.len();
                    captures.push(Capture {
                        ty: "void".into(),
                        name: prelude.next_local_name()?,
                        expression: Expr::ArrayStore {
                            site: cursor,
                            array: Box::new(array),
                            index: Box::new(offset),
                            value: Box::new(value),
                        },
                    });
                    discarded.push(index);
                    events.push(Event::Write {
                        site: cursor,
                        field: "<array>".into(),
                    });
                }
                0x24 | 0x25 => {
                    let array = class
                        .symbols
                        .types
                        .get(words[cursor + 1] as usize)
                        .context("array type")?;
                    let component = array
                        .strip_prefix('[')
                        .context("filled array requires array type")?;
                    ensure!(
                        !matches!(component, "J" | "D"),
                        "wide filled array unsupported"
                    );
                    let inputs =
                        invoke_inputs(if op == 0x25 { 0x74 } else { op }, a, words, cursor)?;
                    let elements = inputs
                        .into_iter()
                        .map(|r| expression(atom(&regs, r)?, component, class))
                        .collect::<Result<Vec<_>>>()?;
                    let next = cursor + graph.widths[cursor];
                    ensure!(
                        next < stop
                            && !incoming_targets.contains(&next)
                            && words[next] as u8 == 0x0c,
                        "filled array must have an adjacent object result"
                    );
                    let label = super::class_label(array).unwrap_or_default();
                    let index = captures.len();
                    captures.push(Capture {
                        ty: super::java_type(array)?,
                        name: prelude.next_local_name()?,
                        expression: Expr::FilledArray {
                            site: cursor,
                            ty: symbol(super::java_type(array)?, label.clone()),
                            elements,
                        },
                    });
                    events.push(Event::Allocate {
                        site: cursor,
                        ty: super::java_type(array)?,
                    });
                    put(
                        &mut regs,
                        (words[next] >> 8) as usize,
                        Atom::Expr {
                            expression: Expr::Capture(index),
                            ty: array.to_string(),
                        },
                    )?;
                    cursor = next;
                }
                0x6e | 0x70..=0x72 | 0x74 | 0x76..=0x78 => {
                    let (owner, ret, args, raw_name) =
                        method_symbol(class, words[cursor + 1] as usize)?;
                    ensure!(raw_name != "<clinit>", "static initializer invocation");
                    let kind = if op >= 0x74 { op - 6 } else { op };
                    let static_call = kind == 0x71;
                    let inputs = invoke_inputs(op, a, words, cursor)?;
                    let effect_owner = if raw_name == "<init>" {
                        match atom(
                            &regs,
                            *inputs.first().context("missing constructor receiver")?,
                        )? {
                            Atom::Uninitialized { ty, .. } => ty,
                            _ => owner.to_string(),
                        }
                    } else {
                        owner.to_string()
                    };
                    if let Some(hierarchy) = class.symbols.hierarchy.get()
                        && let Some(effects) = hierarchy.call_checked_effects(
                            &effect_owner,
                            raw_name,
                            args,
                            ret,
                            static_call,
                        )
                    {
                        prelude.checked_effects.extend(
                            effects
                                .into_iter()
                                .filter_map(|ty| super::throwing::checked_effect_type(class, &ty)),
                        );
                    }

                    let mut input_cursor = usize::from(!static_call);
                    let target = if raw_name == "<init>" {
                        Expr::Local(String::new())
                    } else if static_call {
                        let owner = super::java_type(owner)?;
                        local_names.push(owner.clone());
                        Expr::Local(owner)
                    } else {
                        let receiver =
                            atom(&regs, *inputs.first().context("missing invoke receiver")?)?;
                        if let Atom::Input(value) = &receiver
                            && value.ty != owner
                            && value.literal != Some(0)
                            && super::reference(&value.ty)
                        {
                            ensure!(
                                owner == "Ljava/lang/Object;"
                                    || class
                                        .symbols
                                        .hierarchy
                                        .get()
                                        .is_some_and(|h| h.assignable(&value.ty, owner)
                                            == crate::native_hierarchy::Relation::Proven)
                                    || graph
                                        .proven_reference_call_input(class, method, cursor, None),
                                "allocation receiver cast requires complete DEX reference domains"
                            );
                        }
                        expression(receiver, owner, class)?
                    };
                    let mut actual = Vec::new();
                    for (argument_index, arg_ty) in args.iter().enumerate() {
                        ensure!(
                            !super::reference(arg_ty)
                                || !graph.invalid_reference_call_argument(
                                    class,
                                    method,
                                    cursor,
                                    argument_index
                                ),
                            "DEX reference argument is not assignable to invoked descriptor"
                        );
                        let r = *inputs
                            .get(input_cursor)
                            .context("missing invoke argument")?;
                        if matches!(arg_ty.as_ref(), "J" | "D") {
                            ensure!(
                                inputs.get(input_cursor + 1) == Some(&(r + 1)),
                                "nonadjacent allocation wide argument"
                            );
                        }
                        let argument_atom = atom(&regs, r)?;
                        if let Atom::Input(value) = &argument_atom
                            && value.ty != arg_ty.as_ref()
                            && value.literal != Some(0)
                            && super::reference(&value.ty)
                            && super::reference(arg_ty)
                        {
                            ensure!(
                                arg_ty.as_ref() == "Ljava/lang/Object;"
                                    || class
                                        .symbols
                                        .hierarchy
                                        .get()
                                        .is_some_and(|h| h.assignable(&value.ty, arg_ty)
                                            == crate::native_hierarchy::Relation::Proven)
                                    || graph.proven_reference_call_input(
                                        class,
                                        method,
                                        cursor,
                                        Some(argument_index)
                                    ),
                                "allocation storage cast requires complete DEX reference domains"
                            );
                        }
                        let simplified = match &argument_atom {
                            Atom::Input(value)
                                if super::receiver_cleanup::proven_call_argument(
                                    value,
                                    owner,
                                    raw_name,
                                    args,
                                    ret,
                                    op,
                                    argument_index,
                                    class.symbols.hierarchy.get().map(AsRef::as_ref),
                                ) =>
                            {
                                Some(if value.literal == Some(0) {
                                    Expr::Null
                                } else {
                                    Expr::Local(value.text.clone())
                                })
                            }
                            _ => None,
                        };
                        actual.push(match simplified {
                            Some(expression) => expression,
                            None => expression(argument_atom, arg_ty, class)?,
                        });
                        input_cursor += if matches!(arg_ty.as_ref(), "J" | "D") {
                            2
                        } else {
                            1
                        };
                    }
                    ensure!(input_cursor == inputs.len(), "extra invoke arguments");
                    let label = format!(
                        "{}.{}({}){}",
                        super::class_label(owner).context("method owner label")?,
                        raw_name,
                        args.join(""),
                        ret
                    );
                    if raw_name == "<init>" {
                        let receiver_register =
                            *inputs.first().context("missing constructor receiver")?;
                        let Atom::Uninitialized {
                            site,
                            ty: allocation_ty,
                        } = atom(&regs, receiver_register)?
                        else {
                            anyhow::bail!("constructor does not consume allocation")
                        };
                        let source_bridge = class.symbols.hierarchy.get().is_some_and(|h| {
                            h.source_constructor_bridge(&allocation_ty, owner, args)
                        });
                        let fresh_default = owner == "Ljava/lang/Object;"
                            && args.is_empty()
                            && class.symbols.hierarchy.get().is_some_and(|hierarchy| {
                                hierarchy.fresh_default_constructor(&allocation_ty)
                            });
                        let retargeted = owner != allocation_ty
                            && class.symbols.hierarchy.get().is_some_and(|hierarchy| {
                                hierarchy.equivalent_constructor(&allocation_ty, owner, args)
                                    || source_bridge
                                    || fresh_default
                            });
                        ensure!(
                            kind == 0x70 && (owner == allocation_ty || retargeted) && ret == "V",
                            "allocation constructor mismatch"
                        );
                        strict_allocation_order |= fresh_default
                            || class.symbols.hierarchy.get().is_some_and(|h| {
                                h.strict_forwarding_constructor(&allocation_ty, owner, args)
                            });
                        if nested {
                            let binding = graph
                                .constructor_binding(class, method, cursor)
                                .context("constructor identity unavailable")?;
                            ensure!(
                                (!binding.owner_retarget_required || retargeted)
                                    && matches!(&binding.origin,
                                crate::native_constructors::ConstructorOrigin::Allocation { pc: origin, type_descriptor }
                                if *origin == site && type_descriptor.as_ref() == allocation_ty),
                                "constructor SSA identity mismatch"
                            );
                        }
                        if source_bridge {
                            actual.push(Expr::Local("((java.lang.Void) null)".into()));
                        }
                        events.push(Event::Construct {
                            site: cursor,
                            ty: super::class_label(&allocation_ty)
                                .context("constructor allocation label")?,
                        });
                        if site != pc {
                            let index = captures.len();
                            captures.push(Capture {
                                ty: super::java_type(&allocation_ty)?,
                                name: prelude.next_local_name()?,
                                expression: Expr::SharedNew {
                                    allocation: Box::new(Allocation {
                                        site,
                                        constructor_site: cursor,
                                        ty: symbol(
                                            super::java_type(&allocation_ty)?,
                                            super::class_label(&allocation_ty)
                                                .context("child label")?,
                                        ),
                                        captures: Vec::new(),
                                        arguments: actual,
                                    }),
                                    constructor_label: label,
                                },
                            });
                            for staged in &mut regs {
                                if matches!(staged, Some(Atom::Uninitialized { site: alias, .. }) if *alias == site)
                                {
                                    *staged = Some(Atom::Expr {
                                        expression: Expr::Capture(index),
                                        ty: allocation_ty.clone(),
                                    });
                                }
                            }
                            cursor += graph.widths[cursor];
                            continue;
                        }
                        ensure!(allocation_ty == ty, "outer allocation type mismatch");
                        ensure!(
                            regs.iter().all(|slot| !matches!(slot,
                            Some(Atom::Uninitialized { site, .. }) if *site != pc)),
                            "nested allocation remains uninitialized"
                        );
                        // Every decoded read/resolution/call remains observable,
                        // including captures overwritten before the constructor or
                        // used only after it. Staging retains these as statements.
                        discarded.extend(0..captures.len());
                        let allocation = Allocation {
                            site: pc,
                            constructor_site: cursor,
                            ty: symbol(display, allocation_label),
                            captures,
                            arguments: actual,
                        };
                        let local_refs: Vec<&str> =
                            local_names.iter().map(String::as_str).collect();
                        let next_pc = cursor + graph.widths[cursor];
                        let code = method.code.as_ref().context("method code")?;
                        let liveness = (code.instructions.len() <= 1024
                            && code.registers <= 128
                            && allocation.captures.len() <= 16)
                            .then(|| super::super::liveness::analyze(code))
                            .flatten();
                        let mut live_after = vec![false; allocation.captures.len()];
                        for (register, staged) in regs.iter().enumerate() {
                            if let Some(Atom::Expr {
                                expression: Expr::Capture(index),
                                ..
                            }) = staged
                                && liveness
                                    .as_ref()
                                    .is_none_or(|live| live.contains(next_pc, register))
                            {
                                live_after[*index] = true;
                            }
                        }
                        let mut rendered = match super::shrink::render_platform_checked(
                            class,
                            &allocation,
                            &events,
                            &local_refs,
                            &live_after,
                        ) {
                            Ok(rendered) => rendered,
                            Err(error) => (|| {
                                if std::env::var_os("RDX_ALLOCATION_DIAGNOSTIC").is_some() {
                                    eprintln!(
                                        "allocation {}.{} @{pc:04x} linear-platform: {error:#}",
                                        class.descriptor, method.name
                                    );
                                }
                                let ir = crate::native_ir::DecodedMethod::decode(code)?;
                                let bound = crate::native_calls::BoundCalls::bind(
                                    code,
                                    &ir,
                                    &class.symbols,
                                )?;
                                evaluated_argument_block_inputs(
                                    &ir,
                                    &bound,
                                    pc,
                                    next_pc,
                                    caller_regs,
                                )?;
                                allocation.render_argument_block_checked(
                                    &events,
                                    &local_refs,
                                    &discarded,
                                )
                            })()
                            .or_else(|block_error| {
                                if std::env::var_os("RDX_ALLOCATION_DIAGNOSTIC").is_some() {
                                    eprintln!(
                                        "allocation {}.{} @{pc:04x} linear-argument-block: {block_error:#}",
                                        class.descriptor, method.name
                                    );
                                }
                                ensure!(
                                    !strict_allocation_order,
                                    "recovered constructor cannot stage allocation: {error}"
                                );
                                let ir = crate::native_ir::DecodedMethod::decode(code)?;
                                pure_staging_prefix(&ir, start, cursor, dst, caller_regs)?;
                                allocation.render_staged_with_discarded(
                                    &events,
                                    &local_refs,
                                    &discarded,
                                )
                            })?,
                        };
                        // A constructor expression links its type token to the
                        // raw overloaded constructor identity.
                        rendered
                            .links
                            .first_mut()
                            .context("missing allocation type link")?
                            .label = label;
                        let mut out = prelude;
                        rendered.validate_declarations()?;
                        for ((declaration, links), metadata) in rendered
                            .declarations
                            .iter()
                            .zip(&rendered.declaration_links)
                            .zip(&rendered.declaration_metadata)
                        {
                            let refs: Vec<_> = links
                                .iter()
                                .map(|link| (link.start, link.end - link.start, link.label.clone()))
                                .collect();
                            if let Some((name, display)) = metadata {
                                ensure!(
                                    declaration == &format!("{display} {name};") && refs.is_empty(),
                                    "allocation declaration differs from typed metadata"
                                );
                                if let Ok(descriptor) = declaration_descriptor(class, display) {
                                    out.named_declaration(&descriptor, name)?;
                                } else {
                                    out.opaque_declaration(declaration, &refs);
                                }
                            } else {
                                out.opaque_declaration(declaration, &refs);
                            }
                        }
                        // Capture names were allocated with namespace reservations.
                        // Keep every name reserved even when shrinking removes its declaration.
                        ensure!(
                            rendered.declarations.len() <= allocation.captures.len(),
                            "allocation declarations exceed reserved capture names"
                        );
                        let refs: Vec<_> = rendered
                            .links
                            .iter()
                            .map(|link| (link.start, link.end - link.start, link.label.clone()))
                            .collect();
                        let value = out.local(&ty, &rendered.expression, &refs)?;
                        ensure!(
                            caller_out.text.len().saturating_add(out.text.len()) <= 4 * 1024 * 1024,
                            "reconstructed method exceeds output budget"
                        );
                        let mut final_regs = caller_regs.to_vec();
                        for (i, staged) in regs.iter().enumerate() {
                            final_regs[i] = match staged {
                                Some(Atom::Input(value)) => Some(value.clone()),
                                Some(Atom::Uninitialized { site, .. }) if *site == pc => {
                                    Some(value.clone())
                                }
                                Some(Atom::Expr {
                                    expression: Expr::Capture(index),
                                    ty,
                                }) => Some(Value {
                                    raw_bits32: false,
                                    text: allocation.captures[*index].name.clone(),
                                    ty: ty.clone(),
                                    literal: None,
                                    wide_literal: None,
                                }),
                                Some(Atom::Expr { .. }) => final_regs[i].clone(),
                                None => None,
                                _ => final_regs[i].clone(),
                            };
                        }
                        return Ok(Lowered {
                            internal_handler_regions: Vec::new(),
                            regs: final_regs,
                            out,
                            next_pc: cursor + graph.widths[cursor],
                        });
                    }
                    let next = cursor + graph.widths[cursor];
                    let result_opcode = if matches!(ret, "J" | "D") {
                        0x0b
                    } else if ret.starts_with('L') || ret.starts_with('[') {
                        0x0c
                    } else {
                        0x0a
                    };
                    let has_result = ret != "V"
                        && next < words.len()
                        && next < stop
                        && !incoming_targets.contains(&next)
                        && words[next] as u8 == result_opcode
                        && graph.widths[next] == 1;
                    // Pinned JADX SimplifyVisitor also recognizes unchained builder
                    // uses. Decode the actual append calls here; the later bounded
                    // platform normalizer may recover source-level concatenation.
                    // Only this exact final-platform-class overload guarantees
                    // that an ignored result is the original receiver identity.
                    let fluent_receiver = if !has_result
                        && kind == 0x6e
                        && owner == "Ljava/lang/StringBuilder;"
                        && raw_name == "append"
                        && ret == owner
                        && args.len() == 1
                        && matches!(
                            args[0].as_ref(),
                            "Ljava/lang/String;" | "Ljava/lang/Object;" | "C" | "I" | "Z"
                        ) {
                        match atom(&regs, inputs[0])? {
                            Atom::Expr {
                                expression: Expr::Capture(index),
                                ty,
                            } if ty == owner => Some(index),
                            _ => None,
                        }
                    } else {
                        None
                    };

                    let call = Expr::Call {
                        site: cursor,
                        target: Box::new(target),
                        method: symbol(super::names::member(raw_name)?, label.clone()),
                        args: actual,
                    };
                    let index = captures.len();
                    captures.push(Capture {
                        ty: if ret == "V" {
                            "void".into()
                        } else {
                            super::java_type(ret)?
                        },
                        name: prelude.next_local_name()?,
                        expression: call,
                    });
                    events.push(Event::Call {
                        site: cursor,
                        method: label,
                    });
                    let result = Atom::Expr {
                        expression: Expr::Capture(index),
                        ty: ret.to_string(),
                    };
                    if let Some(receiver) = fluent_receiver {
                        // Every alias must depend on the latest mutation, so a later
                        // use cannot omit or duplicate an ignored append effect.
                        for staged in &mut regs {
                            if matches!(staged, Some(Atom::Expr { expression: Expr::Capture(alias), .. }) if *alias == receiver)
                            {
                                *staged = Some(result.clone());
                            }
                        }
                    } else if has_result {
                        put(&mut regs, (words[next] >> 8) as usize, result)?;
                        cursor = next;
                    } else {
                        // An ignored invoke result still represents an observable call.
                        discarded.push(index);
                    }
                }
                _ => anyhow::bail!("unsupported instruction in allocation window: {op:02x}"),
            }
            cursor += graph.widths[cursor];
        }
    };
    let trace = |stage: &str, error: &anyhow::Error| {
        if std::env::var_os("RDX_ALLOCATION_DIAGNOSTIC").is_some() {
            eprintln!(
                "allocation {}.{} @{pc:04x} {stage}: {error:#}",
                class.descriptor, method.name
            );
        }
    };
    let result = attempt()
        .inspect_err(|error| trace("linear", error))
        .or_else(|_| {
            try_region_staging_mode(
                class,
                method,
                graph,
                words,
                pc,
                stop,
                caller_regs,
                caller_out,
                false,
            )
            .inspect_err(|error| trace("pure-region", error))
        })
        .or_else(|_| {
            try_region_staging_mode(
                class,
                method,
                graph,
                words,
                pc,
                stop,
                caller_regs,
                caller_out,
                true,
            )
            .inspect_err(|error| trace("argument-block", error))
        });
    Ok(result
        .or_else(|_| {
            super::early_noarg_allocation::lower(
                class,
                method,
                graph,
                words,
                pc,
                stop,
                caller_regs,
                caller_out,
            )
        })
        .ok())
}

struct ProjectionBoundary<'a> {
    active:
        &'a std::cell::RefCell<Option<std::rc::Rc<super::structured_argument_region::Projection>>>,
    previous: Option<std::rc::Rc<super::structured_argument_region::Projection>>,
}
impl Drop for ProjectionBoundary<'_> {
    fn drop(&mut self) {
        *self.active.borrow_mut() = self.previous.take();
    }
}

#[cfg(test)]
mod staging_timing_tests {
    use super::*;
    #[test]
    fn caught_input_admission_requires_exact_scoped_binding() {
        let graph = Graph::empty(0);
        let value = |name: &str| Value {
            text: name.into(),
            ty: "Ljava/lang/Throwable;".into(),
            literal: None,
            wide_literal: None,
            raw_bits32: false,
        };
        for name in [
            "__rdx_caught__",
            "__rdx_caught_0__",
            "e12",
            "holder.e12",
            "\"__rdx_caught__\"",
            "__rdx_exception_input_0__",
        ] {
            assert!(!evaluated_structured_input(&value(name), &graph));
        }
        let saved = graph.caught_values.borrow().clone();
        graph
            .caught_values
            .borrow_mut()
            .insert("__rdx_caught__".into());
        assert!(evaluated_structured_input(&value("__rdx_caught__"), &graph));
        assert!(!evaluated_structured_input(
            &value("__rdx_caught_0__"),
            &graph
        ));
        *graph.caught_values.borrow_mut() = saved;
        assert!(!evaluated_structured_input(
            &value("__rdx_caught__"),
            &graph
        ));
        graph.caught_values.borrow_mut().insert("e12".into());
        assert!(evaluated_structured_input(&value("e12"), &graph));
        assert!(!evaluated_structured_input(&value("holder.e12"), &graph));
    }

    fn proof(words: Vec<u16>, stop: usize, input: &str) -> bool {
        let code = crate::native_dex::DexCode {
            registers: 4,
            ins: 0,
            outs: 0,
            tries: 0,
            try_regions: vec![],
            offset: 0,
            instructions: words,
        };
        let ir = crate::native_ir::DecodedMethod::decode(&code).unwrap();
        let regs = (0..4)
            .map(|_| {
                Some(Value {
                    text: input.into(),
                    ty: "I".into(),
                    literal: None,
                    wide_literal: None,
                    raw_bits32: false,
                })
            })
            .collect::<Vec<_>>();
        pure_staging_prefix(&ir, 0, stop, 3, &regs).is_ok()
    }
    #[test]
    fn staging_prefix_rejects_resolution_throwing_reads_and_integer_division() {
        for (words, stop) in [
            (vec![0x001a, 0, 0x000e], 2),
            (vec![0x001c, 0, 0x000e], 2),
            (vec![0x001f, 0, 0x000e], 2),
            (vec![0x0021, 0x000e], 1),
            (vec![0x0044, 0, 0x000e], 2),
            (vec![0x0052, 0, 0x000e], 2),
            (vec![0x0060, 0, 0x000e], 2),
            (vec![0x0071, 0, 0, 0x000e], 3),
            (vec![0x0093, 0, 0x000e], 2),
            (vec![0x0094, 0, 0x000e], 2),
            (vec![0x009e, 0, 0x000e], 2),
            (vec![0x009f, 0, 0x000e], 2),
            (vec![0x00b3, 0x000e], 1),
            (vec![0x00b4, 0x000e], 1),
            (vec![0x00be, 0x000e], 1),
            (vec![0x00bf, 0x000e], 1),
            (vec![0x00d3, 0, 0x000e], 2),
            (vec![0x00d4, 0, 0x000e], 2),
            (vec![0x00db, 0, 0x000e], 2),
            (vec![0x00dc, 0, 0x000e], 2),
        ] {
            assert!(!proof(words, stop, "p0"));
        }
        assert!(!proof(vec![0x0028, 0x000e], 1, "p0"));
    }
    #[test]
    fn staging_inputs_are_values_not_deferred_expressions() {
        assert!(proof(vec![0x1001, 0x000e], 1, "p0"));
        assert!(proof(vec![0x0012, 0x1001, 0x000e], 2, "v12"));
        for input in [
            "this.field",
            "Owner.field",
            "call()",
            "\"text\"",
            "Type.class",
        ] {
            assert!(!proof(vec![0x1001, 0x000e], 1, input));
        }
    }

    #[test]
    fn argument_block_invokes_use_bound_wide_heads_and_reject_partial_pairs() {
        let symbols = crate::native_dex::DexSymbols {
            types: vec!["Lsample/Target;".into()],
            strings: vec!["<init>".into()],
            protos: vec![("V".into(), vec!["J".into()])],
            methods: vec![(0, 0, 0)],
            ..Default::default()
        };
        let value = |text: &str, ty: &str| {
            Some(Value {
                text: text.into(),
                ty: ty.into(),
                literal: None,
                wide_literal: None,
                raw_bits32: false,
            })
        };
        let regs = vec![None, value("p0", "J"), value("1", "<wide-tail>")];
        for invoke in [vec![0x3070, 0, 0x0210], vec![0x0376, 0, 0]] {
            for overwrite in [None, Some(0x0112), Some(0x0212)] {
                let mut words = vec![0x0022, 0];
                words.extend(overwrite);
                words.extend(&invoke);
                let code = crate::native_dex::DexCode {
                    registers: 3,
                    ins: 2,
                    outs: 3,
                    tries: 0,
                    try_regions: vec![],
                    offset: 0,
                    instructions: words,
                };
                let ir = crate::native_ir::DecodedMethod::decode(&code).unwrap();
                let bound = crate::native_calls::BoundCalls::bind(&code, &ir, &symbols).unwrap();
                let prove = |values: &[Option<Value>]| {
                    evaluated_argument_block_inputs(&ir, &bound, 0, code.instructions.len(), values)
                        .is_ok()
                };
                assert_eq!(prove(&regs), overwrite.is_none());
                let mut missing = regs.clone();
                missing[2] = None;
                assert!(!prove(&missing));
                let mut wrong_head = regs.clone();
                wrong_head[1] = value("p0", "I");
                assert!(!prove(&wrong_head));
                let mut deferred = regs.clone();
                deferred[1] = value("Owner.wide", "J");
                assert!(!prove(&deferred));
                let mut poisoned = bound.clone();
                poisoned.calls[0].arguments[0].register = 2;
                assert!(
                    evaluated_argument_block_inputs(
                        &ir,
                        &poisoned,
                        0,
                        code.instructions.len(),
                        &regs
                    )
                    .is_err()
                );
            }
        }
    }

    #[test]
    fn projection_scope_restores_parent_after_success_and_failure() {
        let class = crate::native_dex::DexClass {
            symbols: std::sync::Arc::new(crate::native_dex::DexSymbols {
                strings: vec!["value".into(), "<init>".into()],
                types: vec![
                    "Lsample/A;".into(),
                    "Lsample/Source;".into(),
                    "Lsample/B;".into(),
                ],
                protos: vec![("I".into(), vec![]), ("V".into(), vec!["I".into()])],
                methods: vec![(1, 0, 0), (0, 1, 1), (2, 1, 1)],
                ..Default::default()
            }),
            descriptor: "Lsample/Test;".into(),
            superclass: Some("Ljava/lang/Object;".into()),
            interfaces: vec![],
            access_flags: 1,
            annotations_offset: 0,
            static_values_offset: 0,
            static_values: vec![],
            fields: vec![],
            methods: vec![DexMethod {
                declaring_type: "Lsample/Test;".into(),
                name: "make".into(),
                return_type: "Lsample/A;".into(),
                parameters: vec![],
                thrown_types: vec![],
                access_flags: 9,
                code: Some(crate::native_dex::DexCode {
                    registers: 4,
                    ins: 0,
                    outs: 2,
                    tries: 0,
                    try_regions: vec![],
                    offset: 0,
                    instructions: vec![
                        0x0022, 0, 0x0122, 2, 0x0308, 0, 0x0071, 0, 0, 0x020a, 0x2070, 2, 0x0021,
                        0x2070, 1, 0x0020, 0x0011,
                    ],
                }),
            }],
        };
        let method = &class.methods[0];
        let plan = super::super::structured_argument_region::prove(&class, method, 0, 13).unwrap();
        let original = std::rc::Rc::new(
            super::super::structured_argument_region::Projection::extend(
                &class, method, None, &plan,
            )
            .unwrap(),
        );
        let graph = Graph::empty(method.code.as_ref().unwrap().instructions.len());
        *graph.argument_projection.borrow_mut() = Some(original.clone());
        for fail in [false, true] {
            let replacement = std::rc::Rc::new(original.as_ref().clone());
            let result = (|| -> Result<()> {
                let _scope = ProjectionBoundary {
                    active: &graph.argument_projection,
                    previous: graph.argument_projection.replace(Some(replacement)),
                };
                if fail {
                    anyhow::bail!("nested rendering failure");
                }
                Ok(())
            })();
            assert_eq!(result.is_err(), fail);
            assert!(std::rc::Rc::ptr_eq(
                graph.argument_projection.borrow().as_ref().unwrap(),
                &original
            ));
        }
    }
}
