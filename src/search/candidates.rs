//! Query-local DEX hints. Ordering only: every class remains searchable.
use crate::{
    engine::NativeEngine,
    native_dex::{DexAnnotationSet, DexClass, DexSymbols, DexValue},
};
use regex::Regex;
use std::{
    cell::OnceCell,
    collections::HashMap,
    sync::Arc,
    sync::atomic::{AtomicBool, Ordering},
};

// A cached literal can rule out almost every class. Probe only pool
// entries referenced by the survivors and remember each answer for this
// page. The cells contain no source text and are shared by all owners of
// the same DEX on the coordinator thread.
struct Plan<'a> {
    symbols: Arc<DexSymbols>,
    matcher: &'a Regex,
    strings: Vec<OnceCell<bool>>,
    types: Vec<OnceCell<bool>>,
    protos: Vec<OnceCell<bool>>,
    fields: Vec<OnceCell<bool>>,
    methods: Vec<OnceCell<bool>>,
}

fn probe(slots: &[OnceCell<bool>], index: usize, check: impl FnOnce() -> bool) -> bool {
    slots
        .get(index)
        .is_some_and(|cell| *cell.get_or_init(check))
}

impl<'a> Plan<'a> {
    fn new(symbols: &Arc<DexSymbols>, matcher: &'a Regex, cancel: &AtomicBool) -> Option<Self> {
        if cancel.load(Ordering::Relaxed) {
            return None;
        }
        Some(Self {
            symbols: Arc::clone(symbols),
            matcher,
            strings: vec![OnceCell::new(); symbols.strings.len()],
            types: vec![OnceCell::new(); symbols.types.len()],
            protos: vec![OnceCell::new(); symbols.protos.len()],
            fields: vec![OnceCell::new(); symbols.fields.len()],
            methods: vec![OnceCell::new(); symbols.methods.len()],
        })
    }

    fn string(&self, i: usize) -> bool {
        probe(&self.strings, i, || {
            self.matcher.is_match(&self.symbols.strings[i])
        })
    }

    fn ty(&self, i: usize) -> bool {
        probe(&self.types, i, || {
            let name = &self.symbols.types[i];
            self.matcher.is_match(name) || self.matcher.is_match(&name.replace('/', "."))
        })
    }

    fn proto(&self, i: usize) -> bool {
        probe(&self.protos, i, || {
            let (ret, args) = &self.symbols.protos[i];
            self.matcher.is_match(ret) || args.iter().any(|arg| self.matcher.is_match(arg))
        })
    }

    fn field(&self, i: usize) -> bool {
        probe(&self.fields, i, || {
            let (owner, ty, name) = self.symbols.fields[i];
            self.string(name as usize) || self.ty(owner as usize) || self.ty(ty as usize)
        })
    }

    fn method(&self, i: usize) -> bool {
        probe(&self.methods, i, || {
            let (owner, proto, name) = self.symbols.methods[i];
            self.string(name as usize) || self.ty(owner as usize) || self.proto(proto as usize)
        })
    }

    fn value(&self, value: &DexValue) -> bool {
        match value {
            DexValue::String(i) => self.string(*i as usize),
            DexValue::Type(i) => self.ty(*i as usize),
            DexValue::Field(i) | DexValue::Enum(i) => self.field(*i as usize),
            DexValue::Method(i) => self.method(*i as usize),
            DexValue::MethodType(i) => self.proto(*i as usize),
            DexValue::Array(values) => values.iter().any(|v| self.value(v)),
            DexValue::Annotation { type_idx, elements } => {
                self.ty(*type_idx as usize)
                    || elements
                        .iter()
                        .any(|(name, v)| self.string(*name as usize) || self.value(v))
            }
            _ => false,
        }
    }

    fn annotations(&self, set: &DexAnnotationSet) -> bool {
        set.iter().any(|a| {
            self.ty(a.type_idx as usize)
                || a.elements
                    .iter()
                    .any(|(n, v)| self.string(*n as usize) || self.value(v))
        })
    }

    fn class_matches(&self, class: &DexClass, cancel: &AtomicBool) -> bool {
        let matcher = self.matcher;
        let text = |s: &str| matcher.is_match(s) || matcher.is_match(&s.replace('/', "."));
        if text(&class.descriptor)
            || class.superclass.as_ref().is_some_and(|s| text(s))
            || class.interfaces.iter().any(|s| text(s))
            || class
                .fields
                .iter()
                .any(|f| text(&f.name) || text(&f.field_type))
            || class.static_values.iter().any(|v| self.value(v))
        {
            return true;
        }
        if let Some(a) = class.symbols.annotations.get(&class.annotations_offset)
            && (a
                .class
                .iter()
                .chain(a.fields.iter().flatten())
                .chain(a.methods.iter().flatten())
                .any(|set| self.annotations(set))
                || a.parameters
                    .iter()
                    .flatten()
                    .flatten()
                    .any(|set| self.annotations(set)))
        {
            return true;
        }
        for method in &class.methods {
            if cancel.load(Ordering::Relaxed) {
                return false;
            }
            if text(&method.name)
                || text(&method.return_type)
                || method
                    .parameters
                    .iter()
                    .chain(&method.thrown_types)
                    .any(|s| text(s))
            {
                return true;
            }
            let Some(code) = &method.code else { continue };
            let words = &code.instructions;
            let mut pc = 0;
            while pc < words.len() {
                if cancel.load(Ordering::Relaxed) {
                    return false;
                }
                let Ok((width, payload)) = crate::native_cfg::instruction_width(words, pc) else {
                    break;
                };
                if !payload {
                    let op = words[pc] as u8;
                    let index = words.get(pc + 1).copied().map(usize::from);
                    let matched = match (op, index) {
                        (0x1a, Some(i)) => self.string(i),
                        (0x1b, Some(lo)) => words
                            .get(pc + 2)
                            .is_some_and(|hi| self.string(lo | (usize::from(*hi) << 16))),
                        (0x1c | 0x1f | 0x20 | 0x22..=0x25, Some(i)) => self.ty(i),
                        (0x52..=0x6d, Some(i)) => self.field(i),
                        (0x6e..=0x72 | 0x74..=0x78 | 0xfa | 0xfb, Some(i)) => {
                            self.method(i)
                                || (matches!(op, 0xfa | 0xfb)
                                    && words
                                        .get(pc + 3)
                                        .is_some_and(|p| self.proto(usize::from(*p))))
                        }
                        (0xff, Some(i)) => self.proto(i),
                        _ => false,
                    };
                    if matched {
                        return true;
                    }
                }
                pc += width;
            }
        }
        false
    }
}

fn stable_prioritize<T>(classes: &mut Vec<T>, hints: Vec<bool>) {
    let mut ranked: Vec<_> = classes.drain(..).zip(hints).collect();
    ranked.sort_by_key(|(_, hint)| !*hint);
    classes.extend(ranked.into_iter().map(|(class, _)| class));
}

/// A query builds a DEX plan only when it encounters a possible hit
/// in that DEX. Plans never outlive the search page.
#[derive(Default)]
pub(super) struct Hints<'a>(HashMap<usize, Plan<'a>>);

impl<'a> Hints<'a> {
    pub(super) fn matches(
        &mut self,
        engine: &NativeEngine,
        name: &str,
        matcher: &'a Regex,
        cancel: &AtomicBool,
    ) -> bool {
        let Some(class) = engine.dex_class(name) else {
            return false;
        };
        let key = std::sync::Arc::as_ptr(&class.symbols) as usize;
        let plan = match self.0.entry(key) {
            std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
            std::collections::hash_map::Entry::Vacant(e) => {
                let Some(plan) = Plan::new(&class.symbols, matcher, cancel) else {
                    return false;
                };
                e.insert(plan)
            }
        };
        plan.class_matches(class, cancel)
    }
}

pub(super) fn prioritize(
    engine: &mut NativeEngine,
    cache: &mut super::SearchCache,
    classes: &mut Vec<&String>,
    query: &super::CompiledQuery,
    cancel: &AtomicBool,
    interactive: &mut impl FnMut(&mut NativeEngine, &mut super::SearchCache),
) {
    let matcher = &query.matcher;
    let mut plans = Hints::default();
    let mut hints = Vec::with_capacity(classes.len());
    for (index, name) in classes.iter().enumerate() {
        if index % 128 == 0 {
            interactive(engine, cache);
        }
        if cancel.load(Ordering::Relaxed) {
            return;
        }
        let q = &query.query;
        let rejected = cache.disk.rejects(
            &super::SearchTarget::Class((*name).clone()),
            &q.text,
            q.case_sensitive,
            q.regex,
            true,
        );
        hints.push(!rejected && plans.matches(engine, name, matcher, cancel));
    }
    if !cancel.load(Ordering::Relaxed) {
        stable_prioritize(classes, hints);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::native_dex::{DexCode, DexMethod};

    fn fixture(instructions: Vec<u16>) -> DexClass {
        DexClass {
            symbols: Arc::new(DexSymbols {
                strings: vec![
                    "needleString".into(),
                    "needleField".into(),
                    "needleMethod".into(),
                    "Kelvin".into(),
                ],
                types: vec!["Lsample/Owner;".into(), "Lsample/needleType;".into()],
                protos: vec![("V".into(), vec![])],
                fields: vec![(0, 0, 1)],
                methods: vec![(0, 0, 2)],
                ..Default::default()
            }),
            descriptor: "Lsample/Caller;".into(),
            superclass: None,
            interfaces: vec![],
            access_flags: 0,
            annotations_offset: 0,
            static_values_offset: 0,
            static_values: vec![],
            fields: vec![],
            methods: vec![DexMethod {
                declaring_type: "Lsample/Caller;".into(),
                name: "call".into(),
                return_type: "V".into(),
                parameters: vec![],
                thrown_types: vec![],
                access_flags: 0,
                code: Some(DexCode {
                    registers: 1,
                    ins: 0,
                    outs: 0,
                    tries: 0,
                    try_regions: vec![],
                    instructions,
                    offset: 0,
                }),
            }],
        }
    }

    #[test]
    fn instruction_hints_resolve_each_reference_kind_and_unicode() {
        let cancel = AtomicBool::new(false);
        let absent = Regex::new("absent").unwrap();
        for (instructions, query) in [
            (vec![0x1a, 0, 0x0e], "needleString"),
            (vec![0x1b, 0, 0, 0x0e], "needleString"),
            (vec![0x1c, 1, 0x0e], "needleType"),
            (vec![0x52, 0, 0x0e], "needleField"),
            (vec![0x71, 0, 0, 0x0e], "needleMethod"),
            (vec![0x1a, 3, 0x0e], "(?i)kelvin"),
        ] {
            let class = fixture(instructions);
            let matcher = Regex::new(query).unwrap();
            let plan = Plan::new(&class.symbols, &matcher, &cancel).unwrap();
            assert!(plan.class_matches(&class, &cancel), "{query}");
            assert!(
                !Plan::new(&class.symbols, &absent, &cancel)
                    .unwrap()
                    .class_matches(&class, &cancel)
            );
        }
    }

    #[test]
    fn payload_contents_are_skipped_and_malformed_owners_survive_ranking() {
        let cancel = AtomicBool::new(false);
        let matcher = Regex::new("needleString").unwrap();
        // Array data happens to contain const-string words; these are not instructions.
        let payload = fixture(vec![0x0300, 2, 2, 0, 0x1a, 0]);
        let malformed = fixture(vec![0x0300]);
        let hit = fixture(vec![0x1a, 0]);
        let mut classes = vec![&payload, &malformed, &hit];
        let hints = classes
            .iter()
            .map(|class| {
                Plan::new(&class.symbols, &matcher, &cancel)
                    .unwrap()
                    .class_matches(class, &cancel)
            })
            .collect();
        stable_prioritize(&mut classes, hints);
        assert!(std::ptr::eq(classes[0], &hit));
        assert!(std::ptr::eq(classes[1], &payload));
        assert!(std::ptr::eq(classes[2], &malformed));
    }

    #[test]
    fn ranking_is_stable_and_preserves_exhaustive_fallback() {
        let mut classes = vec!["fallback-a", "hit-a", "malformed", "hit-b", "fallback-b"];
        stable_prioritize(&mut classes, vec![false, true, false, true, false]);
        assert_eq!(
            classes,
            ["hit-a", "hit-b", "fallback-a", "malformed", "fallback-b"]
        );
    }

    #[test]
    fn plans_are_query_local_and_use_unicode_regex_casefold() {
        let symbols = Arc::new(DexSymbols {
            strings: vec!["parseUri".into(), "Kelvin".into(), "ſearch".into()],
            ..Default::default()
        });
        let cancel = AtomicBool::new(false);
        for (query, expected) in [
            ("(?i)parseuri", vec![true, false, false]),
            ("(?i)kelvin", vec![false, true, false]),
            ("(?i)search", vec![false, false, true]),
            ("absent", vec![false; 3]),
        ] {
            let matcher = Regex::new(query).unwrap();
            let plan = Plan::new(&symbols, &matcher, &cancel).unwrap();
            assert!(plan.strings.iter().all(|cell| cell.get().is_none()));
            assert_eq!(
                (0..symbols.strings.len())
                    .map(|i| plan.string(i))
                    .collect::<Vec<_>>(),
                expected
            );
            assert!(!plan.string(usize::MAX));
        }
        cancel.store(true, Ordering::Relaxed);
        assert!(Plan::new(&symbols, &Regex::new("parseUri").unwrap(), &cancel).is_none());
    }
}
