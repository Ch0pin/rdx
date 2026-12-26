//! Exact source-method lookup with bounded, declaration-backed suggestions.
use crate::{
    native_dex::{DexClass, DexMethod},
    native_engine::disassembly::method_id,
};
use anyhow::{Context, Result, ensure};

pub(crate) const EXAMPLE: &str = "pkg.Class.method(Ljava/lang/String;)V";
pub(crate) const SMALI_EXAMPLE: &str = "Lpkg/Class;->method(Ljava/lang/String;)V";

// Use the DEX 040+ SimpleNameChar grammar, including Zs spaces, rather than
// Java identifier rules. Selector identity must preserve legal obfuscation.
// https://source.android.com/docs/core/runtime/dex-format#string-syntax
fn simple_name(value: &str) -> bool {
    !value.is_empty()
        && value.chars().all(|character| {
            matches!(character,
                'A'..='Z' | 'a'..='z' | '0'..='9' | ' ' | '$' | '-' | '_'
                | '\u{00a0}'..='\u{1fff}' | '\u{2000}'..='\u{200a}'
                | '\u{2010}'..='\u{2027}' | '\u{202f}'..='\u{d7ff}'
                | '\u{e000}'..='\u{ffef}' | '\u{10000}'..='\u{10ffff}')
        })
}

fn owner_path(value: &str, separator: char) -> bool {
    value.split(separator).all(simple_name)
}

fn member_name(value: &str) -> bool {
    let inner = value
        .strip_prefix('<')
        .and_then(|value| value.strip_suffix('>'));
    simple_name(inner.unwrap_or(value))
}

/// Consume one descriptor without recursion or declaration lookup.
fn descriptor_end(value: &str, start: usize, allow_void: bool) -> Option<usize> {
    let bytes = value.as_bytes();
    let mut at = start;
    while bytes.get(at) == Some(&b'[') {
        at += 1;
        if at - start > 255 {
            return None;
        }
    }
    match *bytes.get(at)? {
        b'B' | b'C' | b'D' | b'F' | b'I' | b'J' | b'S' | b'Z' => Some(at + 1),
        b'V' if allow_void && at == start => Some(at + 1),
        b'L' => {
            let begin = at + 1;
            let end = begin + value[begin..].find(';')?;
            owner_path(&value[begin..end], '/').then_some(end + 1)
        }
        _ => None,
    }
}

pub(crate) fn is_reference_descriptor(value: &str) -> bool {
    value.starts_with(['[', 'L']) && descriptor_end(value, 0, false) == Some(value.len())
}

pub(crate) fn normalize(id: &str) -> Result<String> {
    ensure!(
        !id.is_empty() && id.len() <= 4096,
        "Method ID must contain 1..4096 bytes"
    );
    let example = format!(
        "INVALID_METHOD_SELECTOR: expected {EXAMPLE} or {SMALI_EXAMPLE}; optional ':' is accepted only immediately before '('"
    );
    let normalized = if let Some((owner, member)) = id.split_once("->") {
        let owner = owner
            .strip_prefix('L')
            .and_then(|s| s.strip_suffix(';'))
            .filter(|s| owner_path(s, '/'))
            .with_context(|| example.clone())?;
        format!("{}.{}", owner.replace('/', "."), member)
    } else {
        id.to_owned()
    };
    let open = normalized.find('(');
    let head = open.map_or(normalized.as_str(), |open| &normalized[..open]);
    let head = if open.is_some() {
        head.strip_suffix(':').unwrap_or(head)
    } else {
        head
    };
    let (owner, member) = head.rsplit_once('.').with_context(|| example.clone())?;
    ensure!(owner_path(owner, '.') && member_name(member), "{example}");
    let mut canonical = format!("{owner}.{member}");
    if let Some(open) = open {
        let tail = &normalized[open + 1..];
        let close = tail.find(')').with_context(|| example.clone())?;
        let parameters = &tail[..close];
        let mut at = 0;
        while at < parameters.len() {
            at = descriptor_end(parameters, at, false).with_context(|| example.clone())?;
        }
        let returned = &tail[close + 1..];
        // Missing return descriptors keep the established same-name suggestion
        // path. Complete external signatures remain exact, without lookup.
        ensure!(
            returned.is_empty() || descriptor_end(returned, 0, true) == Some(returned.len()),
            "{example}"
        );
        canonical.push('(');
        canonical.push_str(parameters);
        canonical.push(')');
        canonical.push_str(returned);
    }
    Ok(canonical)
}

pub(crate) fn owner(id: &str) -> Result<&str> {
    let head = id.split_once('(').map_or(id, |(head, _)| head);
    let (owner, name) = head
        .rsplit_once('.')
        .with_context(|| format!("Expected method ID, e.g. {EXAMPLE}"))?;
    ensure!(
        !owner.is_empty() && !name.is_empty(),
        "Expected method ID, e.g. {EXAMPLE}"
    );
    Ok(owner)
}

/// A selector is complete when it carries parameter and return descriptors.
pub(crate) fn complete(id: &str) -> bool {
    id.split_once('(')
        .is_some_and(|(_, tail)| tail.split_once(')').is_some_and(|(_, ret)| !ret.is_empty()))
}

/// A name with an optional full DEX descriptor, for tools that supply the owner separately.
pub(crate) fn validate_named_method(name: &str, descriptor: Option<&str>) -> Result<()> {
    ensure!(
        name.len() <= 4096 && member_name(name),
        "Expected a DEX method name"
    );
    if let Some(descriptor) = descriptor {
        ensure!(
            descriptor.starts_with('(')
                && complete(descriptor)
                && name.len().saturating_add(descriptor.len()) <= 4096 - "Example.".len(),
            "Expected a full DEX method descriptor including return type, e.g. (I)I or ()V"
        );
        normalize(&format!("Example.{name}{descriptor}")).context(
            "Expected a full DEX method descriptor including return type, e.g. (I)I or ()V",
        )?;
    }
    Ok(())
}

/// Parameter descriptors of a selector, when parentheses are present.
fn parameters(id: &str) -> Option<&str> {
    id.split_once('(')
        .and_then(|(_, tail)| tail.split_once(')'))
        .map(|(parameters, _)| parameters)
}

/// Same-name declarations in the owner and its known superclass chain, in
/// sorted order. Constructors and class initializers use their own class only.
/// The flag reports whether the owner itself was loaded.
fn same_name_declarations<'a>(
    id: &str,
    class_for: &impl Fn(&str) -> Option<&'a DexClass>,
) -> Result<(std::collections::BTreeSet<String>, bool)> {
    let owner_name = owner(id)?;
    let head = id.split_once('(').map_or(id, |(head, _)| head);
    let name = head.rsplit('.').next().unwrap();
    let mut current = owner_name.to_owned();
    let mut seen = std::collections::HashSet::new();
    let mut candidates = std::collections::BTreeSet::new();
    let mut owner_loaded = false;
    while seen.len() < 256 && seen.insert(current.clone()) {
        let Some(class) = class_for(&current) else {
            break;
        };
        owner_loaded |= current == owner_name;
        for method in &class.methods {
            if method.name.as_ref() == name {
                candidates.insert(method_id(method));
            }
        }
        if matches!(name, "<init>" | "<clinit>") {
            break;
        }
        let Some(parent) = &class.superclass else {
            break;
        };
        current = crate::native_engine::disassembly::type_name(parent);
    }
    Ok((candidates, owner_loaded))
}

/// At most 20 IDs and 16 KiB of candidate text.
fn bounded<'a>(candidates: impl IntoIterator<Item = &'a String>) -> Vec<String> {
    let mut bytes = 0;
    candidates
        .into_iter()
        .take(20)
        .take_while(|candidate| {
            bytes += candidate.len();
            bytes <= 16384
        })
        .cloned()
        .collect()
}

pub(crate) const SELECTION_SCOPE: &str = "same-name declarations in the requested class and known superclass chain (up to 256 types); constructors use their own class only";

pub(crate) const GRAPH_SCOPE: &str = "loaded classes, superclasses and inherited interface declarations (up to 256 types); constructors use their own class only";

/// Name-only selectors must account for default methods and overloads that
/// have no entry in the receiver class's own method table. Resolve each
/// descriptor independently using exactly the editor's precedence rules.
pub(crate) fn graph_choices<'a>(
    receiver: &str,
    name: &str,
    descriptor: Option<&str>,
    lookup: impl Fn(&str) -> Option<&'a DexClass>,
) -> Result<std::collections::BTreeMap<String, String>> {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    let mut pending = vec![receiver.to_owned()];
    let mut seen = HashSet::new();
    let mut signatures = BTreeSet::new();
    let mut declared = BTreeMap::new();
    while let Some(owner) = pending.pop() {
        if !seen.insert(owner.clone()) {
            continue;
        }
        ensure!(seen.len() <= 256, "Hierarchy exceeds lookup budget");
        let Some(class) = lookup(&owner) else {
            continue;
        };
        let mut flags = BTreeMap::new();
        for method in class.methods.iter().filter(|m| m.name.as_ref() == name) {
            let signature = format!("({}){}", method.parameters.join(""), method.return_type);
            flags.insert(signature.clone(), method.access_flags);
            signatures.insert(signature);
        }
        declared.insert(owner, flags);
        if name.starts_with('<') {
            break;
        }
        pending.extend(
            class
                .interfaces
                .iter()
                .chain(class.superclass.iter())
                .map(|s| crate::native_engine::disassembly::type_name(s)),
        );
    }
    // Avoid walking unrelated overloads when the exact signature is known.
    if let Some(sig) = descriptor
        && signatures.contains(sig)
    {
        signatures.retain(|candidate| candidate == sig);
    }
    let mut choices = BTreeMap::new();
    for sig in signatures {
        let member = format!("{name}{sig}");
        let target = if name.starts_with('<') {
            receiver.to_owned()
        } else {
            match crate::engine::resolve_member_owner(receiver, &lookup, |owner, _| {
                declared.get(owner)?.get(&sig).copied()
            }) {
                Ok(Some(owner)) => owner,
                Ok(None) => continue,
                Err(_) if descriptor.is_some_and(|d| d != sig) => continue,
                Err(err) => {
                    return Err(err.context("AMBIGUOUS_METHOD: unresolved graph declaration"));
                }
            }
        };
        choices.insert(sig, format!("{target}.{member}"));
    }
    Ok(choices)
}

/// Normalize graph syntax while keeping exact external/inherited identity.
/// The graph catalog validates complete roots against declarations/references.
/// Incomplete selectors receive declaration-backed choices without guessing an overload.
pub(crate) fn graph_selector<'a>(
    requested: &str,
    class_for: impl Fn(&str) -> Option<&'a DexClass>,
) -> Result<String> {
    let id = normalize(requested)?;
    if complete(&id) {
        return Ok(id);
    }
    let (candidates, _) = same_name_declarations(&id, &class_for)?;
    let total = candidates.len();
    let candidates = bounded(&candidates);
    let detail = serde_json::json!({"candidates": candidates, "candidate_count": total,
        "candidates_truncated": candidates.len() < total,
        "scope":"same-name declarations in requested class and known superclass chain (up to 256 types)",
        "hint":"Retry with an exact candidate including parameter and return descriptors; no overload was selected"});
    anyhow::bail!(
        "Expected exact DEX method signature, e.g. {EXAMPLE} or {SMALI_EXAMPLE}; include parameter descriptors in parentheses and a return descriptor after ')' (V for void); {detail}"
    )
}

/// A complete graph root with a loaded owner failed declaration/reference resolution.
pub(crate) fn missing_graph_declaration<'a>(
    id: &str,
    class_for: impl Fn(&str) -> Option<&'a DexClass>,
) -> anyhow::Error {
    let (candidates, _) = same_name_declarations(id, &class_for).unwrap_or_default();
    let shown = bounded(&candidates);
    let detail = serde_json::json!({"candidates":shown,"candidate_count":candidates.len(),
        "candidates_truncated":shown.len()<candidates.len(),"scope":SELECTION_SCOPE,
        "hint":"No declaration matches the complete signature; retry with an exact candidate including parameter and return descriptors; get_methods_of_class lists declarations"});
    anyhow::anyhow!("SYMBOL_NOT_FOUND: method_id={id}; {detail}")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Selection {
    pub method_id: String,
    /// False when an incomplete selector or opt-in unique candidate matched one declaration.
    pub exact: bool,
    /// True when a supplied complete descriptor did not match and was corrected via `resolve="unique_candidate"`.
    pub descriptor_corrected: bool,
}

/// Complete selectors stay exact by default (`unique_candidate_fallback = false`).
/// When `unique_candidate_fallback` is true and a supplied complete descriptor
/// does not match any declaration (or valid external/call-graph target) on the
/// requested loaded owner, resolves only when the owner declares a unique
/// same-name method with no distinct overloads in the hierarchy. Never selects
/// among multiple overloads and never substitutes a different declaring class.
pub(crate) fn select_with_mode<'a>(
    requested: &str,
    unique_candidate_fallback: bool,
    valid_complete_target: impl Fn(&str) -> bool,
    class_for: impl Fn(&str) -> Option<&'a DexClass>,
) -> Result<Selection> {
    let id = normalize(requested)?;
    if complete(&id) {
        if !unique_candidate_fallback {
            return Ok(Selection {
                method_id: id,
                exact: true,
                descriptor_corrected: false,
            });
        }
        let owner_name = owner(&id)?;
        let Some(owner_class) = class_for(owner_name) else {
            return Ok(Selection {
                method_id: id,
                exact: true,
                descriptor_corrected: false,
            });
        };
        if owner_class.methods.iter().any(|m| method_id(m) == id) || valid_complete_target(&id) {
            return Ok(Selection {
                method_id: id,
                exact: true,
                descriptor_corrected: false,
            });
        }
        let head = id.split_once('(').map_or(id.as_str(), |(h, _)| h);
        let name = head.rsplit('.').next().unwrap();
        let own_declarations: std::collections::BTreeSet<String> = owner_class
            .methods
            .iter()
            .filter(|m| m.name.as_ref() == name)
            .map(method_id)
            .collect();
        let (hierarchy_declarations, _) = same_name_declarations(&id, &class_for)?;
        let distinct_descriptors: std::collections::BTreeSet<&str> = hierarchy_declarations
            .iter()
            .filter_map(|m| m.find('(').map(|idx| &m[idx..]))
            .collect();
        if own_declarations.len() == 1 && distinct_descriptors.len() == 1 {
            let only = own_declarations.into_iter().next().unwrap();
            return Ok(Selection {
                method_id: only,
                exact: false,
                descriptor_corrected: true,
            });
        }
        if own_declarations.len() > 1
            || (!own_declarations.is_empty() && distinct_descriptors.len() > 1)
        {
            let shown = bounded(&hierarchy_declarations);
            let total = hierarchy_declarations.len();
            let detail = serde_json::json!({
                "candidates": shown,
                "candidate_count": total,
                "candidates_truncated": shown.len() < total,
                "scope": SELECTION_SCOPE,
                "hint": "Multiple overloads share this name; resolve=\"unique_candidate\" never guesses among overloads. Retry with one exact candidate."
            });
            anyhow::bail!("AMBIGUOUS_METHOD: method_id={id}; {detail}");
        }
        let shown = bounded(&hierarchy_declarations);
        let total = hierarchy_declarations.len();
        let hint = if hierarchy_declarations.is_empty() {
            "No declaration has this name on the requested class; get_methods_of_class lists declarations"
        } else {
            "Requested class declares no method with this name (superclass candidate listed, not substituted automatically); retry with the declaring class candidate"
        };
        let detail = serde_json::json!({
            "candidates": shown,
            "candidate_count": total,
            "candidates_truncated": shown.len() < total,
            "scope": SELECTION_SCOPE,
            "hint": hint,
        });
        anyhow::bail!("SYMBOL_NOT_FOUND: method_id={id}; {detail}");
    }
    let (candidates, owner_loaded) = same_name_declarations(&id, &class_for)?;
    select_incomplete(&id, candidates, owner_loaded, SELECTION_SCOPE)
}

pub(crate) fn select_graph_short<'a>(
    id: &str,
    lookup: impl Fn(&str) -> Option<&'a DexClass>,
) -> Result<Selection> {
    let receiver = owner(id)?;
    let member = &id[receiver.len() + 1..];
    let name = member.split_once('(').map_or(member, |(name, _)| name);
    let choices = graph_choices(receiver, name, None, &lookup)?;
    select_incomplete(
        id,
        choices.into_values().collect(),
        lookup(receiver).is_some(),
        GRAPH_SCOPE,
    )
}

fn select_incomplete(
    id: &str,
    candidates: std::collections::BTreeSet<String>,
    owner_loaded: bool,
    scope: &str,
) -> Result<Selection> {
    ensure!(
        owner_loaded,
        "SYMBOL_NOT_FOUND: class_id={}; an incomplete method selector requires a loaded declaring class; supply the complete signature with a return descriptor, e.g. {EXAMPLE}",
        owner(id)?
    );
    let requested_parameters = parameters(id);
    let matching: Vec<_> = candidates
        .iter()
        .filter(|candidate| requested_parameters.is_none_or(|p| parameters(candidate) == Some(p)))
        .collect();
    if let [only] = matching.as_slice() {
        return Ok(Selection {
            method_id: (*only).clone(),
            exact: false,
            descriptor_corrected: false,
        });
    }
    let (code, shown, hint) = if matching.is_empty() {
        (
            "SYMBOL_NOT_FOUND",
            bounded(&candidates),
            if candidates.is_empty() {
                "No declaration has this name; get_methods_of_class lists declarations"
            } else {
                "No declaration matches the supplied parameters; retry with one listed candidate"
            },
        )
    } else {
        (
            "AMBIGUOUS_METHOD",
            bounded(matching.iter().copied()),
            "Several overloads share this name; retry with one exact candidate including parameter and return descriptors",
        )
    };
    let total = if matching.is_empty() {
        candidates.len()
    } else {
        matching.len()
    };
    let detail = serde_json::json!({"candidates": shown, "candidate_count": total,
        "candidates_truncated": shown.len() < total, "scope": scope, "hint": hint});
    anyhow::bail!("{code}: method_id={id}; {detail}")
}

pub(crate) fn resolve<'a>(class: &'a DexClass, id: &str) -> Result<&'a DexMethod> {
    let mut matches = class.methods.iter().filter(|m| method_id(m) == id);
    if let Some(method) = matches.next() {
        ensure!(matches.next().is_none(), "AMBIGUOUS_METHOD: {id}");
        return Ok(method);
    }
    let head = id.split_once('(').map_or(id, |(head, _)| head);
    let name = head.rsplit_once('.').map_or(head, |(_, name)| name);
    let parameters = id
        .split_once('(')
        .and_then(|(_, tail)| tail.split_once(')').map(|(args, _)| args));
    let mut candidates: Vec<_> = class
        .methods
        .iter()
        .filter(|m| m.name.as_ref() == name)
        .map(|m| {
            (
                parameters.is_none_or(|p| p != m.parameters.join("")),
                method_id(m),
            )
        })
        .collect();
    candidates.sort();
    candidates.dedup();
    let total = candidates.len();
    let mut bytes = 0;
    let suggestions: Vec<_> = candidates
        .into_iter()
        .take(20)
        .map(|(_, id)| id)
        .take_while(|id| {
            bytes += id.len();
            bytes <= 16384
        })
        .collect();
    let detail = serde_json::json!({"candidates":suggestions,"candidate_count":total,
        "candidates_truncated":suggestions.len()<total,"scope":"same-name declarations in requested class",
        "hint":"Use an exact candidate, including return type; get_methods_of_class lists all declarations"});
    anyhow::bail!("SYMBOL_NOT_FOUND: method_id={id}; expected e.g. {EXAMPLE}; {detail}")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn method(parameter: &str, ret: &str) -> DexMethod {
        DexMethod {
            declaring_type: "Lsample/Owner;".into(),
            name: "run".into(),
            parameters: vec![parameter.into()],
            return_type: ret.into(),
            thrown_types: vec![],
            access_flags: 9,
            code: None,
        }
    }
    fn fixture() -> DexClass {
        let mut c = crate::native_dex::parse(include_bytes!("../tests/fixtures/hello.dex"))
            .unwrap()
            .classes
            .remove(0);
        c.methods = vec![method("Ljava/lang/String;", "I"), method("I", "V")];
        c
    }
    #[test]
    fn colon_before_signature_normalizes_constructors_and_smali_members_exactly() {
        for (requested, expected) in [
            ("sample.Target.<init>:()V", "sample.Target.<init>()V"),
            ("Lsample/Target;-><init>:()V", "sample.Target.<init>()V"),
            ("sample.Target.<clinit>:()V", "sample.Target.<clinit>()V"),
            ("sample.Owner.run:(I)V", "sample.Owner.run(I)V"),
            ("Lsample/Owner;->run:(I)V", "sample.Owner.run(I)V"),
        ] {
            assert_eq!(normalize(requested).unwrap(), expected);
            assert_eq!(
                graph_selector(requested, |_| panic!(
                    "exact selectors must not require declaration lookup"
                ))
                .unwrap(),
                expected
            );
        }
        let c = fixture();
        let canonical = normalize("sample.Owner.run:(I)V").unwrap();
        assert_eq!(resolve(&c, &canonical).unwrap().return_type.as_ref(), "V");
        let wrong = normalize("sample.Owner.run:(I)Z").unwrap();
        let error = resolve(&c, &wrong).unwrap_err().to_string();
        assert!(error.contains("sample.Owner.run(I)V"));
        assert!(error.contains("SYMBOL_NOT_FOUND"));
    }

    #[test]
    fn complete_external_descriptors_and_unicode_dollar_names_keep_exact_identity() {
        for id in [
            "external.Api.run([[ILjava/lang/String;)[[Ljava/lang/Object;",
            "external.Σ$Owner.δ$method([BJSZ)D",
            "external.Api.run()V",
            "external.Api.run()F",
        ] {
            assert_eq!(normalize(id).unwrap(), id);
            assert_eq!(
                graph_selector(id, |_| panic!("external target lookup")).unwrap(),
                id
            );
        }
        assert_eq!(
            normalize("Lexternal/Σ$Owner;->δ$method:([BJSZ)D").unwrap(),
            "external.Σ$Owner.δ$method([BJSZ)D"
        );
        let array = format!("external.Api.run({}I)V", "[".repeat(255));
        assert_eq!(normalize(&array).unwrap(), array);
    }

    #[test]
    fn dex_040_spaces_and_angle_wrapped_members_keep_their_exact_spelling() {
        for id in [
            " sample.Owner.run()V",
            "sample.Owner.run ()V",
            "sample.Owner. ()V",
            "sample.Owner.<custom>()V",
            "sample.Owner.<custom name-1>()V",
            "sample.\u{00a0}Owner.method\u{00a0}name(Larg/ Space;)[Lret/N\u{2000};",
        ] {
            assert_eq!(normalize(id).unwrap(), id);
            assert_eq!(
                graph_selector(id, |_| panic!("exact spaced external target lookup")).unwrap(),
                id
            );
        }
        assert_eq!(
            normalize("Lsample/ Owner;-><custom\u{00a0}name>:()V").unwrap(),
            "sample. Owner.<custom\u{00a0}name>()V"
        );
        for character in [
            ' ',
            '\u{00a0}',
            '\u{00a1}',
            '\u{1fff}',
            '\u{2000}',
            '\u{200a}',
            '\u{2010}',
            '\u{2027}',
            '\u{202f}',
            '\u{2030}',
            '\u{d7ff}',
            '\u{e000}',
            '\u{ffef}',
            '\u{10000}',
            '\u{10ffff}',
        ] {
            assert!(
                normalize(&format!(
                    "sample.N{character}.m{character}(Lpkg/N{character};)V"
                ))
                .is_ok(),
                "U+{:04X}",
                character as u32
            );
        }
    }

    #[test]
    fn dex_name_grammar_rejects_controls_reserved_characters_and_invalid_angle_forms() {
        for character in [
            '\0', '\t', '\n', '\r', '\u{007f}', '\u{0085}', '\u{009f}', '\u{200b}', '\u{200f}',
            '\u{2028}', '\u{202e}', '\u{fff0}', '\u{ffff}', '!', ',', ':', '\\',
        ] {
            assert!(
                normalize(&format!("sample.Owner.m{character}n()V")).is_err(),
                "member U+{:04X}",
                character as u32
            );
            assert!(
                normalize(&format!("sample.Owner.m(Lpkg/N{character};)V")).is_err(),
                "type U+{:04X}",
                character as u32
            );
        }
        for member in ["<>", "<custom", "custom>", "<<custom>>", "<custom.name>"] {
            assert!(
                normalize(&format!("sample.Owner.{member}()V")).is_err(),
                "{member}"
            );
        }
    }

    #[test]
    fn custom_angle_member_suggestions_follow_the_known_superclass_chain() {
        let mut parent = fixture();
        parent.descriptor = "Lsample/Parent;".into();
        parent.methods = vec![method("I", "V")];
        parent.methods[0].name = "<custom>".into();
        parent.methods[0].declaring_type = parent.descriptor.clone();
        let mut child = fixture();
        child.superclass = Some(parent.descriptor.clone());
        let error = graph_selector("sample.Owner.<custom>", |name| match name {
            "sample.Owner" => Some(&child),
            "sample.Parent" => Some(&parent),
            _ => None,
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("sample.Parent.<custom>(I)V"));
        assert!(error.contains("no overload was selected"));
    }

    #[test]
    fn malformed_selectors_fail_with_actionable_examples_before_graph_lookup() {
        for id in [
            "run(I)V",
            "sample..Owner.run()V",
            "sample/Owner.run()V",
            "Lsample//Owner;->run()V",
            "Lsample.Owner;->run()V",
            "sample/Owner->run()V",
            "sample.Owner.run::()V",
            "sample.Owner.run:V",
            "sample.Owner.run()V:",
            "sample.Owner.run(I",
            "sample.Owner.runI)V",
            "sample.Owner.run((I)V",
            "sample.Owner.run(I))V",
            "sample.Owner.run()Vextra",
            "sample.Owner.run()",
            "sample.Owner.run(V)V",
            "sample.Owner.run([V)V",
            "sample.Owner.run()[V",
            "sample.Owner.run()VV",
            "sample.Owner.run()L;",
            "sample.Owner.run()Ljava.lang.String;",
            "sample.Owner.run(Ljava/lang/String)V",
            "sample.Owner.run(Lfoo//Bar;)V",
            "sample.Owner.run()Ljava/lang/String",
            "sample.Owner.run()I(I)V",
            "sample.Owner.run( I)V",
            "sample.Owner.run()V\n",
            "Lsample/Owner;->run->other()V",
        ] {
            // A complete parameter list without a return type intentionally
            // follows the existing declaration-backed suggestion route.
            if id == "sample.Owner.run()" {
                assert_eq!(normalize(id).unwrap(), id);
                let error = graph_selector(id, |_| None).unwrap_err().to_string();
                assert!(error.contains(EXAMPLE));
                continue;
            }
            let error = graph_selector(id, |_| panic!("malformed target lookup"))
                .unwrap_err()
                .to_string();
            assert!(error.contains("INVALID_METHOD_SELECTOR"), "{id}: {error}");
            assert!(error.contains(EXAMPLE), "{id}: {error}");
        }
        assert!(normalize("").is_err());
        assert!(normalize(&"x".repeat(4097)).is_err());
        assert!(normalize(&format!("sample.Owner.run({}I)V", "[".repeat(256))).is_err());
    }

    #[test]
    fn incomplete_colon_signature_keeps_overload_suggestions_without_selection() {
        let c = fixture();
        let error = graph_selector("sample.Owner.run:(I)", |name| {
            (name == "sample.Owner").then_some(&c)
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("sample.Owner.run(I)V"));
        assert!(error.contains("sample.Owner.run(Ljava/lang/String;)I"));
        assert!(error.contains("no overload was selected"));
    }
    #[test]
    fn graph_names_offer_overloads_without_selecting_and_keep_external_targets() {
        let c = fixture();
        let lookup = |name: &str| (name == "sample.Owner").then_some(&c);
        for id in [
            "sample.Owner.run",
            "Lsample/Owner;->run",
            "sample.Owner.run(I)",
        ] {
            let error = graph_selector(id, lookup).unwrap_err().to_string();
            assert!(error.contains("sample.Owner.run(I)V"), "{error}");
            assert!(error.contains("sample.Owner.run(Ljava/lang/String;)I"));
            assert!(error.contains("no overload was selected"));
        }
        assert_eq!(
            graph_selector("Lexternal/Api;->run(I)V", lookup).unwrap(),
            "external.Api.run(I)V"
        );
        assert_eq!(
            graph_selector("sample.Owner.run(I)V", lookup).unwrap(),
            "sample.Owner.run(I)V"
        );
    }

    #[test]
    fn graph_constructor_candidates_do_not_include_superclass_constructors() {
        let mut parent = fixture();
        parent.descriptor = "Lsample/Parent;".into();
        parent.methods = vec![method("I", "V")];
        parent.methods[0].name = "<init>".into();
        parent.methods[0].declaring_type = parent.descriptor.clone();
        let mut child = fixture();
        child.superclass = Some(parent.descriptor.clone());
        child.methods[0].name = "<init>".into();
        child.methods[0].return_type = "V".into();
        let error = graph_selector("sample.Owner.<init>", |name| match name {
            "sample.Owner" => Some(&child),
            "sample.Parent" => Some(&parent),
            _ => None,
        })
        .unwrap_err()
        .to_string();
        assert!(error.contains("sample.Owner.<init>(Ljava/lang/String;)V"));
        assert!(!error.contains("sample.Parent.<init>"));
    }

    #[test]
    fn wrong_return_ranks_exact_parameters_and_never_resolves() {
        let c = fixture();
        let error = resolve(&c, "sample.Owner.run(I)Z").unwrap_err().to_string();
        assert!(
            error.find("sample.Owner.run(I)V").unwrap()
                < error.find("sample.Owner.run(Ljava/lang/String;)I").unwrap()
        );
        assert!(error.contains("\"candidate_count\":2"));
        assert_eq!(
            resolve(&c, "sample.Owner.run(I)V")
                .unwrap()
                .return_type
                .as_ref(),
            "V"
        );
    }
    #[test]
    fn missing_descriptor_smali_and_unknown_names_are_explicit() {
        let c = fixture();
        let id = normalize("Lsample/Owner;->run").unwrap();
        assert_eq!(owner(&id).unwrap(), "sample.Owner");
        assert!(
            resolve(&c, &id)
                .unwrap_err()
                .to_string()
                .contains("sample.Owner.run(I)V")
        );
        assert!(
            resolve(&c, "sample.Owner.missing()V")
                .unwrap_err()
                .to_string()
                .contains("\"candidates\":[]")
        );
        assert!(normalize("sample/Owner->run()V").is_err());
    }
    #[test]
    fn suggestions_are_bounded_and_duplicates_are_not_accepted() {
        let mut c = fixture();
        c.methods = (0..30)
            .map(|i| method(&format!("Lsample/T{i};"), "I"))
            .collect();
        let error = resolve(&c, "sample.Owner.run()V").unwrap_err().to_string();
        assert!(error.contains("\"candidate_count\":30"));
        assert!(error.contains("\"candidates_truncated\":true"));
        c.methods = vec![
            method("Ljava/lang/String;", "I"),
            method("Ljava/lang/String;", "I"),
        ];
        assert!(
            resolve(&c, "sample.Owner.run(Ljava/lang/String;)I")
                .unwrap_err()
                .to_string()
                .contains("AMBIGUOUS_METHOD")
        );
    }

    #[test]
    fn unique_candidate_mode_handles_exact_unique_override_overload_superclass_and_external() {
        let mut base = fixture();
        base.descriptor = "Lsample/Base;".into();
        base.superclass = Some("Ljava/lang/Object;".into());
        base.methods = vec![
            DexMethod {
                declaring_type: "Lsample/Base;".into(),
                name: "shared".into(),
                parameters: vec!["I".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
            DexMethod {
                declaring_type: "Lsample/Base;".into(),
                name: "baseOnly".into(),
                parameters: vec!["I".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
            DexMethod {
                declaring_type: "Lsample/Base;".into(),
                name: "overloadedInHierarchy".into(),
                parameters: vec!["J".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
        ];
        let mut sub = fixture();
        sub.descriptor = "Lsample/Sub;".into();
        sub.superclass = Some("Lsample/Base;".into());
        sub.methods = vec![
            DexMethod {
                declaring_type: "Lsample/Sub;".into(),
                name: "only".into(),
                parameters: vec!["I".into()],
                return_type: "I".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
            DexMethod {
                declaring_type: "Lsample/Sub;".into(),
                name: "shared".into(),
                parameters: vec!["I".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
            DexMethod {
                declaring_type: "Lsample/Sub;".into(),
                name: "multi".into(),
                parameters: vec!["I".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
            DexMethod {
                declaring_type: "Lsample/Sub;".into(),
                name: "multi".into(),
                parameters: vec!["Ljava/lang/String;".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
            DexMethod {
                declaring_type: "Lsample/Sub;".into(),
                name: "overloadedInHierarchy".into(),
                parameters: vec!["I".into()],
                return_type: "V".into(),
                thrown_types: vec![],
                access_flags: 1,
                code: None,
            },
        ];
        let lookup = |name: &str| match name {
            "sample.Base" => Some(&base),
            "sample.Sub" => Some(&sub),
            _ => None,
        };

        // Strict mode keeps exact complete descriptors untouched.
        let strict = select_with_mode(
            "sample.Sub.only(Ljava/lang/String;)V",
            false,
            |_| false,
            lookup,
        )
        .unwrap();
        assert_eq!(strict.method_id, "sample.Sub.only(Ljava/lang/String;)V");
        assert!(strict.exact);
        assert!(!strict.descriptor_corrected);

        // Exact match is always preferred first without correction.
        let exact = select_with_mode("sample.Sub.only(I)I", true, |_| false, lookup).unwrap();
        assert_eq!(exact.method_id, "sample.Sub.only(I)I");
        assert!(exact.exact);
        assert!(!exact.descriptor_corrected);

        // Unique declaration on requested owner corrects a wrong complete descriptor.
        let unique = select_with_mode(
            "sample.Sub.only(Ljava/lang/String;)V",
            true,
            |_| false,
            lookup,
        )
        .unwrap();
        assert_eq!(unique.method_id, "sample.Sub.only(I)I");
        assert!(!unique.exact);
        assert!(unique.descriptor_corrected);

        // Overriding a superclass method with the SAME descriptor is still unique on Sub.
        let overridden = select_with_mode(
            "sample.Sub.shared(Ljava/lang/String;)Z",
            true,
            |_| false,
            lookup,
        )
        .unwrap();
        assert_eq!(overridden.method_id, "sample.Sub.shared(I)V");
        assert!(overridden.descriptor_corrected);

        // Multiple overloads on owner -> AMBIGUOUS_METHOD, never guessed.
        let multi = select_with_mode("sample.Sub.multi(Z)V", true, |_| false, lookup)
            .unwrap_err()
            .to_string();
        assert!(multi.contains("AMBIGUOUS_METHOD"), "{multi}");

        // Inherited overload with distinct descriptor -> AMBIGUOUS_METHOD, never guessed.
        let inherited_overload = select_with_mode(
            "sample.Sub.overloadedInHierarchy(Z)V",
            true,
            |_| false,
            lookup,
        )
        .unwrap_err()
        .to_string();
        assert!(
            inherited_overload.contains("AMBIGUOUS_METHOD"),
            "{inherited_overload}"
        );

        // Method declared only on superclass -> never silently substituted.
        let superclass_only = select_with_mode("sample.Sub.baseOnly(Z)V", true, |_| false, lookup)
            .unwrap_err()
            .to_string();
        assert!(
            superclass_only.contains("SYMBOL_NOT_FOUND"),
            "{superclass_only}"
        );
        assert!(
            superclass_only.contains("sample.Base.baseOnly(I)V"),
            "{superclass_only}"
        );

        // External/framework target is preserved verbatim even when unique_candidate is set.
        let external = select_with_mode(
            "android.util.Log.d(Ljava/lang/String;Ljava/lang/String;)I",
            true,
            |_| false,
            lookup,
        )
        .unwrap();
        assert_eq!(
            external.method_id,
            "android.util.Log.d(Ljava/lang/String;Ljava/lang/String;)I"
        );
        assert!(external.exact);
        assert!(!external.descriptor_corrected);

        // Valid inherited call-graph target is preserved when valid_complete_target is true.
        let inherited_graph = select_with_mode(
            "sample.Sub.baseOnly(I)V",
            true,
            |cand| cand == "sample.Sub.baseOnly(I)V",
            lookup,
        )
        .unwrap();
        assert_eq!(inherited_graph.method_id, "sample.Sub.baseOnly(I)V");
        assert!(inherited_graph.exact);
        assert!(!inherited_graph.descriptor_corrected);
    }
}
