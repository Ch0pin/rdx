//! Give generated Java locals and bridges readable, collision-free UI names.
//! Keep class/member links authoritative, including identifiers that really
//! contain "_rdx_". Never edit literal contents, comments or disassembly.
use super::{Edit, header_name};
use crate::engine::CodeLink;
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
};

fn local_name(before: &str, word: &str) -> Option<String> {
    // Match the exact type-derived local naming scheme in display_names.
    // Object _rdx_... by itself is insufficient evidence.
    let before = before.strip_suffix(' ')?;
    let ty = before.trim_end_matches("[]");
    let array = ty.len() != before.len();
    let simple = ty
        .rsplit(|c: char| !c.is_ascii_alphanumeric() && c != '_')
        .next()?;
    if !simple.starts_with("_rdx_") {
        return None;
    }
    let mut suffix = word.strip_prefix(simple)?;
    if array {
        suffix = suffix.strip_prefix("Array")?;
    }
    if !suffix.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let original = header_name(simple)?;
    if super::super::names::member(&original).ok()? != simple {
        return None;
    }
    let stem: String = original
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .collect();
    let array = if array { "Array" } else { "" };
    Some(format!("obj{stem}{array}{suffix}"))
}

// A cast or array parameter may lack a type link. A constructor link may
// name a superclass. Accept only the renderer's specific Java type contexts.
fn type_position(before: &str, after: &str) -> bool {
    let owner = before
        .trim_end_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '$'));
    if after.starts_with("._rdx_checked_")
        || after.starts_with(" _rdx_checked_")
        || after.starts_with(" _rdx_super_")
    {
        return true;
    }
    // When the encoded part is in the package, inspect the punctuation
    // after the full type, including nested classes and array dimensions.
    let mut after = after;
    while let Some(rest) = after.strip_prefix('.') {
        let next =
            rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | '$'));
        if next.len() == rest.len() {
            break;
        }
        after = next;
    }
    let tail = after.trim_start_matches("[]");
    after.starts_with("[]")
        || after.starts_with("... ")
        || (owner.ends_with("new ") && after.starts_with(['(', '[']))
        || ((owner == "package " || owner.ends_with("\npackage ")) && after.starts_with(';'))
        || (owner.ends_with('(')
            && tail.strip_prefix(") ").is_some_and(|s| {
                s.starts_with(['(', '_', '$'])
                    || s.as_bytes().first().is_some_and(u8::is_ascii_alphabetic)
            }))
        || ((owner.ends_with('(') || owner.ends_with(", "))
            && tail.strip_prefix(' ').is_some_and(|s| {
                s.starts_with("_rdx_")
                    || s.strip_prefix('p')
                        .is_some_and(|n| n.as_bytes().first().is_some_and(u8::is_ascii_digit))
            }))
}

// Some reconstructed expressions retain a field or method link but no
// separate link on its owner. Only restore an exact renderer spelling of
// the linked owner. A generated receiver local takes precedence.
fn member_owners<'a>(
    links: &'a [CodeLink],
    source: &str,
    candidates: &[std::ops::Range<usize>],
    locals: &HashMap<&str, String>,
    edits: &mut Vec<Edit<'a>>,
) {
    if candidates.is_empty() {
        return;
    }
    let members: HashMap<_, _> = links
        .iter()
        .filter_map(|link| {
            let (head, _) = link.label.split_once(['(', ':'])?;
            let (owner, _) = head.rsplit_once('.')?;
            Some((link.start, owner))
        })
        .collect();
    let (mut last, mut scalar) = (0, 0);
    for range in candidates {
        let end = range.end;
        scalar += source[last..end].chars().count();
        last = end;
        let Some(&owner) = members.get(&(scalar + 1)) else {
            continue;
        };
        let before = &source[..range.start];
        let name = if before.ends_with('.') {
            owner
        } else {
            if locals.contains_key(&source[range.clone()]) {
                continue;
            }
            owner.rsplit('.').next().unwrap_or(owner)
        };
        if name.chars().any(|c| c.is_control() || c.is_whitespace()) {
            continue;
        }
        let Ok(spelling) = super::super::names::qualified(name, '.') else {
            continue;
        };
        let Some(prefix) = source[..end].strip_suffix(&spelling) else {
            continue;
        };
        if prefix.ends_with(|c: char| c.is_alphanumeric() || matches!(c, '.' | '$' | '_')) {
            continue;
        }
        edits.push(Edit {
            bytes: prefix.len()..end,
            start: scalar - spelling.chars().count(),
            replacement: Cow::Borrowed(name),
        });
    }
}

// Recognize RDX's forwarding/rethrow declaration markers.
// The source-only bridge's link may point to a different DEX method.
fn helper(comment: &str) -> Option<(&'static str, &'static str, &'static str)> {
    match comment {
        "// Source forwarding preserves the original checked throwable identity." => Some((
            "_rdx_checked_",
            "checkedCall",
            "// Generated by RDX for checked calls",
        )),
        "// Preserve the original explicit checked throwable and caller header." => Some((
            "_rdx_checked_throw_",
            "throwChecked",
            "// Generated by RDX for checked exceptions",
        )),
        "// Preserve an original handler throwable without changing the caller header." => Some((
            "_rdx_caught_throw_",
            "rethrowCaught",
            "// Generated by RDX to rethrow caught exceptions",
        )),
        _ if comment.starts_with("// Source forwarding bridge for nonvirtual ")
            && comment.ends_with(" dispatch.") =>
        {
            Some((
                "_rdx_super_",
                "callSuper",
                "// Generated by RDX for superclass calls",
            ))
        }
        _ => None,
    }
}

// Reserve source identifiers before assigning locals. Each suffix is tried
// at most once per stem, even when thousands of DEX names collapse to "obj".
#[derive(Default)]
struct FreshNames {
    used: HashSet<String>,
    next: HashMap<String, usize>,
}
impl FreshNames {
    fn allocate(&mut self, base: &str) -> String {
        if self.used.insert(base.to_owned()) {
            return base.to_owned();
        }
        let next = self.next.entry(base.to_owned()).or_insert(2);
        loop {
            let name = format!("{base}_{next}");
            *next += 1;
            if self.used.insert(name.clone()) {
                return name;
            }
        }
    }
}

pub(super) fn append<'a>(source: &str, links: &'a [CodeLink], edits: &mut Vec<Edit<'a>>) {
    let mut locals = HashMap::new();
    let mut helpers = HashMap::new();
    let mut fresh = FreshNames::default();
    let mut occurrences = Vec::new();
    let mut markers = Vec::new();
    let mut flags = Vec::new();
    let mut owners = Vec::new();
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut known = 0;
    while i < bytes.len() {
        if bytes[i] == b'.'
            && source[i..].starts_with(".method ")
            && (i == 0 || bytes[i - 1] == b'\n')
        {
            let Some(end) = source[i..].find("\n.end method") else {
                break;
            };
            i += end + "\n.end method".len();
            continue;
        }
        if let Some((end, comment)) = crate::search::protected_end(bytes, i) {
            if comment
                && let Some((prefix, base, description)) = helper(&source[i..end])
                && let Some(rest) = source[end..]
                    .strip_prefix("\n    @java.lang.SuppressWarnings(\"unchecked\")\n    private ")
                && let Some((head, _)) = rest.lines().next().and_then(|line| line.split_once('('))
                && let Some(id) = head.split_whitespace().last()
                && let Some(suffix) = id.strip_prefix(prefix)
                && !suffix.is_empty()
                && suffix.bytes().all(|b| b.is_ascii_hexdigit() || b == b'_')
            {
                helpers.insert(id, format!("{base}_{suffix}"));
                markers.push((i..end, Cow::Borrowed(description)));
            }
            i = end;
            continue;
        }
        if !matches!(bytes[i],b'a'..=b'z'|b'A'..=b'Z'|b'_'|b'$') {
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        while i < bytes.len()
            && (bytes[i].is_ascii_alphanumeric() || matches!(bytes[i], b'_' | b'$'))
        {
            i += 1;
        }
        let word = &source[start..i];
        if !word.starts_with("_rdx_") {
            if [
                "obj",
                "checkedCall",
                "throwChecked",
                "rethrowCaught",
                "callSuper",
                "bridge",
                "flag",
            ]
            .iter()
            .any(|prefix| word.starts_with(prefix))
            {
                fresh.used.insert(word.to_owned());
            }
            continue;
        }
        while known < edits.len() && edits[known].bytes.end <= start {
            known += 1;
        }
        if edits.get(known).is_some_and(|e| e.bytes.start < i) {
            continue;
        }
        if type_position(&source[..start], &source[i..])
            && let Some(original) = header_name(word)
            && !original
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
            && super::super::names::member(&original).as_deref().ok() == Some(word)
        {
            markers.push((start..i, Cow::Owned(original)));
            continue;
        }
        let call = bytes.get(i) == Some(&b'(');
        let qualified = start > 0 && bytes[start - 1] == b'.';
        // Some partial reconstructions emit the native rethrow call but
        // omit its source-only definition. Match the exact throw syntax.
        if call && source[..start].ends_with("throw ") {
            for (prefix, base) in [
                ("_rdx_checked_throw_", "throwChecked"),
                ("_rdx_caught_throw_", "rethrowCaught"),
            ] {
                if let Some(id) = word.strip_prefix(prefix)
                    && !id.is_empty()
                    && id.bytes().all(|b| b.is_ascii_digit())
                {
                    helpers.insert(word, format!("{base}_{id}"));
                }
            }
        }
        // display_names can name a boolean result after its helper call.
        if !call
            && source[..start].ends_with("boolean ")
            && let Some(rhs) = source[i..].strip_prefix(" = ")
            && let Some((head, _)) = rhs.lines().next().and_then(|line| line.split_once('('))
            && let Some(method) = head.rsplit('.').next()
            && let Some(suffix) = word.strip_prefix(method)
            && suffix.bytes().all(|b| b.is_ascii_digit())
        {
            flags.push((word, method, suffix));
        }
        if let Some(tail) = source[i..].strip_prefix('.')
            && (qualified
                || tail
                    .trim_start_matches(|c: char| {
                        c.is_ascii_alphanumeric() || matches!(c, '_' | '$')
                    })
                    .starts_with('('))
        {
            owners.push(start..i);
        }
        if !call && qualified {
            continue;
        }
        if !call && let Some(base) = local_name(&source[..start], word) {
            locals.insert(word, base);
        }
        occurrences.push((start..i, call));
    }
    for (word, method, suffix) in flags {
        if helpers.contains_key(method) {
            locals.insert(word, format!("flag{suffix}"));
        }
    }
    member_owners(links, source, &owners, &locals, edits);
    if helpers.is_empty() && locals.is_empty() && markers.is_empty() {
        return;
    }
    let mut names = HashMap::new();
    let mut spans: Vec<_> = links.iter().collect();
    spans.sort_unstable_by_key(|link| (link.start, link.end));
    let mut next = 0;
    let mut additional = Vec::new();
    let (mut last, mut scalar) = (0, 0);
    for (bytes, call) in occurrences {
        let token = &source[bytes.clone()];
        let Some(base) = (if call { &helpers } else { &locals }).get(token) else {
            continue;
        };
        scalar += source[last..bytes.start].chars().count();
        last = bytes.start;
        while next < spans.len() && spans[next].end <= scalar {
            next += 1;
        }
        // A forwarding call links to a different target. Preserve an
        // actual APK member that has the same spelling as a helper.
        if spans.get(next).is_some_and(|link| {
            link.start <= scalar && (!call || super::symbol(link) == Some(token))
        }) {
            continue;
        }
        let name = names.entry((token, call)).or_insert_with(|| {
            let name = fresh.allocate(base);
            if name.len() <= token.len() {
                name
            } else {
                fresh.allocate(if call { "bridge" } else { "obj" })
            }
        });
        additional.push(Edit {
            bytes,
            start: scalar,
            replacement: Cow::Owned(name.clone()),
        });
    }
    let (mut last, mut scalar) = (0, 0);
    for (bytes, description) in markers {
        scalar += source[last..bytes.start].chars().count();
        last = bytes.start;
        additional.push(Edit {
            bytes,
            start: scalar,
            replacement: description,
        });
    }
    edits.extend(additional);
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn collisions_advance_per_stem_and_preserve_reserved_names() {
        let mut names = FreshNames::default();
        names
            .used
            .extend(["obj_2".into(), "obj_4".into(), "flag".into()]);
        assert_eq!(names.allocate("obj"), "obj");
        assert_eq!(names.allocate("obj"), "obj_3");
        assert_eq!(names.allocate("flag"), "flag_2");
        for i in 5..=4000 {
            assert_eq!(names.allocate("obj"), format!("obj_{i}"));
        }
        assert_eq!(names.next["obj"], 4001);
        assert_eq!(names.allocate("flag"), "flag_3");
    }
}
