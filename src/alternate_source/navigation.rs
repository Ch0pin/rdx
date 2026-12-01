//! Navigation identities from the method's original DEX symbols. These are
//! symbol matches in unverified Java, never Java-to-instruction source maps.
use crate::engine::{CodeDefinition, CodeLink};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SOURCE: usize = 1024 * 1024;
const MAX_TOKENS: usize = 100_000;
const MAX_SYMBOLS: usize = 16_384;
const MAX_SYMBOL_BYTES: usize = 512 * 1024;
const MAX_LINKS: usize = 4096;
const MAX_LINK_BYTES: usize = 512 * 1024;

struct Token<'a> {
    text: &'a str,
    start: usize,
    end: usize,
    identifier: bool,
}

fn identifier(c: char) -> bool {
    c == '_' || c == '$' || c.is_alphabetic()
}

fn tokens(source: &str) -> (Vec<Token<'_>>, bool) {
    let mut at = 0;
    let mut chars = 0;
    let mut result = Vec::new();
    while at < source.len() {
        if at >= MAX_SOURCE || result.len() >= MAX_TOKENS {
            return (result, false);
        }
        let rest = &source[at..];
        let c = rest.chars().next().unwrap();
        if c.is_whitespace() {
            at += c.len_utf8();
            chars += 1;
            continue;
        }
        if rest.starts_with("//") {
            let n = rest.find('\n').unwrap_or(rest.len());
            chars += rest[..n].chars().count();
            at += n;
            continue;
        }
        if let Some(comment) = rest.strip_prefix("/*") {
            let Some(end) = comment.find("*/") else {
                return (result, false);
            };
            let n = end + 4;
            chars += rest[..n].chars().count();
            at += n;
            continue;
        }
        let start = at;
        let char_start = chars;
        if matches!(c, '\'' | '"') {
            let text_block = rest.starts_with("\"\"\"");
            let delimiter = if text_block {
                "\"\"\""
            } else {
                &rest[..c.len_utf8()]
            };
            at += delimiter.len();
            let mut closed = false;
            while at < source.len() {
                if source[at..].starts_with('\\') {
                    at += 1;
                    if let Some(next) = source[at..].chars().next() {
                        at += next.len_utf8();
                    }
                } else if source[at..].starts_with(delimiter) {
                    at += delimiter.len();
                    closed = true;
                    break;
                } else {
                    at += source[at..].chars().next().unwrap().len_utf8();
                }
            }
            if !closed {
                return (result, false);
            }
            chars += source[start..at].chars().count();
            // Retain a barrier so names on opposite sides of a literal cannot join.
            result.push(Token {
                text: "",
                start: char_start,
                end: chars,
                identifier: false,
            });
            continue;
        }
        at += c.len_utf8();
        chars += 1;
        let word = identifier(c);
        if word {
            while let Some(next) = source[at..].chars().next() {
                if !(identifier(next) || next.is_numeric()) {
                    break;
                }
                at += next.len_utf8();
                chars += 1;
            }
        }
        result.push(Token {
            text: &source[start..at],
            start: char_start,
            end: chars,
            identifier: word,
        });
    }
    (result, true)
}

fn insert(map: &mut BTreeMap<String, BTreeSet<String>>, spelling: &str, id: &str) {
    if !spelling.is_empty() && spelling.len() <= 4096 {
        map.entry(spelling.into()).or_default().insert(id.into());
    }
}
fn unique<'a>(map: &'a BTreeMap<String, BTreeSet<String>>, key: &str) -> Option<&'a str> {
    let values = map.get(key)?;
    (values.len() == 1).then(|| values.first().unwrap().as_str())
}

pub(super) struct Navigation {
    pub links: Vec<CodeLink>,
    pub definition: Option<CodeDefinition>,
    pub complete: bool,
}

fn push_link(
    links: &mut Vec<CodeLink>,
    bytes: &mut usize,
    start: usize,
    end: usize,
    label: &str,
) -> bool {
    let size = std::mem::size_of::<CodeLink>() + label.len();
    if links.len() >= MAX_LINKS || bytes.saturating_add(size) > MAX_LINK_BYTES {
        return false;
    }
    *bytes += size;
    links.push(CodeLink {
        start,
        end,
        label: label.into(),
    });
    true
}

pub(super) fn project(java: &str, id: &str, original: &[&CodeLink]) -> Navigation {
    let (tokens, mut complete) = tokens(java);
    let mut links = Vec::new();
    let mut definition = None;
    let Some((head, _)) = id.split_once('(') else {
        return Navigation {
            links,
            definition,
            complete: false,
        };
    };
    let Some((owner, name)) = head.rsplit_once('.') else {
        return Navigation {
            links,
            definition,
            complete: false,
        };
    };
    let constructor_name = owner.rsplit(['.', '$']).next().unwrap_or(owner);
    let shown_name = if name == "<init>" {
        constructor_name
    } else {
        name
    };
    let mut parentheses = 0usize;
    let mut declaration = None;
    let mut body_start = None;
    for (i, token) in tokens.iter().enumerate() {
        if token.text == "{" && parentheses == 0 {
            body_start = Some(i);
            break;
        }
        if parentheses == 0
            && token.text == shown_name
            && tokens.get(i + 1).is_some_and(|t| t.text == "(")
        {
            declaration = Some(i);
        }
        match token.text {
            "(" => parentheses += 1,
            ")" => parentheses = parentheses.saturating_sub(1),
            _ => {}
        }
    }
    if name == "<clinit>"
        && tokens.first().is_some_and(|t| t.text == "static")
        && tokens.get(1).is_some_and(|t| t.text == "{")
    {
        declaration = Some(0);
    }
    if let Some(i) = declaration {
        let token = &tokens[i];
        definition = Some(CodeDefinition {
            start: token.start,
            end: token.end,
            kind: "method".into(),
            name: name.into(),
        });
        links.push(CodeLink {
            start: token.start,
            end: token.end,
            label: id.into(),
        });
    }

    let mut methods = BTreeMap::new();
    let mut fields = BTreeMap::new();
    let mut types = BTreeMap::new();
    let add_type = |types: &mut BTreeMap<String, BTreeSet<String>>, owner: &str| {
        insert(types, owner, owner);
        insert(types, &owner.replace('$', "."), owner);
        insert(
            types,
            owner.rsplit(['.', '$']).next().unwrap_or(owner),
            owner,
        );
    };
    let add_descriptors = |types: &mut BTreeMap<String, BTreeSet<String>>, mut descriptor: &str| {
        while let Some(begin) = descriptor.find('L') {
            let Some(end) = descriptor[begin..].find(';') else {
                break;
            };
            add_type(types, &descriptor[begin + 1..begin + end].replace('/', "."));
            descriptor = &descriptor[begin + end + 1..];
        }
    };
    add_type(&mut types, owner);
    if let Some((_, descriptor)) = id.split_once('(') {
        add_descriptors(&mut types, descriptor);
    }
    if original.len() > MAX_SYMBOLS
        || original.iter().map(|link| link.label.len()).sum::<usize>() > MAX_SYMBOL_BYTES
    {
        complete = false;
    }
    if !complete || definition.is_none() {
        return Navigation {
            links,
            definition,
            complete,
        };
    }
    for link in original.iter().take(MAX_SYMBOLS) {
        if let Some((member, descriptor)) = link.label.split_once('(') {
            add_descriptors(&mut types, descriptor);
            if let Some((owner, name)) = member.rsplit_once('.') {
                add_type(&mut types, owner);
                if !name.starts_with('<')
                    && !matches!(
                        name,
                        "if" | "for"
                            | "while"
                            | "switch"
                            | "catch"
                            | "synchronized"
                            | "new"
                            | "this"
                            | "super"
                    )
                {
                    insert(&mut methods, member, &link.label);
                    insert(
                        &mut methods,
                        &format!("{}.{name}", owner.replace('$', ".")),
                        &link.label,
                    );
                    insert(&mut methods, name, &link.label);
                }
            }
        } else if let Some((member, descriptor)) = link.label.split_once(':') {
            add_descriptors(&mut types, descriptor);
            insert(&mut fields, member, &link.label);
            if let Some((owner, name)) = member.rsplit_once('.') {
                insert(&mut fields, name, &link.label);
                insert(
                    &mut fields,
                    &format!("{}.{name}", owner.replace('$', ".")),
                    &link.label,
                );
                add_type(&mut types, owner);
            }
        } else {
            add_type(&mut types, &link.label);
        }
    }
    // On a bounded/incomplete scan, uniqueness cannot be established reliably.
    if !complete || definition.is_none() {
        return Navigation {
            links,
            definition,
            complete,
        };
    }
    let mut link_bytes = links
        .iter()
        .map(|l| std::mem::size_of::<CodeLink>() + l.label.len())
        .sum();
    'references: for (i, token) in tokens.iter().enumerate() {
        if !token.identifier || Some(i) == declaration {
            continue;
        }
        let before = i.checked_sub(1).map(|p| tokens[p].text);
        if before == Some(".") {
            continue;
        }
        let mut spelling = token.text.to_owned();
        let mut j = i;
        for _ in 0..32 {
            let after = tokens.get(j + 1).map(|t| t.text);
            let qualified_owner = spelling.rsplit_once('.').map(|(owner, _)| owner);
            let receiver_is_class = qualified_owner.is_some_and(|owner| {
                types.contains_key(owner) || owner.chars().next().is_some_and(char::is_uppercase)
            });
            if after == Some("(")
                && Some(j) != declaration
                && body_start.is_some_and(|body| i > body)
                && before != Some("new")
            {
                // Qualified owners disambiguate identical method names. Otherwise
                // only one original DEX target may have the printed member name.
                let bare = (j <= i + 2 && !receiver_is_class)
                    .then(|| unique(&methods, tokens[j].text))
                    .flatten();
                if let Some(target) = unique(&methods, &spelling).or(bare)
                    && !push_link(
                        &mut links,
                        &mut link_bytes,
                        tokens[j].start,
                        tokens[j].end,
                        target,
                    )
                {
                    complete = false;
                    break 'references;
                }
            } else if let Some(target) =
                unique(&fields, &spelling).filter(|_| j > i).or_else(|| {
                    (j == i + 2 && !receiver_is_class)
                        .then(|| unique(&fields, tokens[j].text))
                        .flatten()
                })
                && !push_link(
                    &mut links,
                    &mut link_bytes,
                    tokens[j].start,
                    tokens[j].end,
                    target,
                )
            {
                complete = false;
                break 'references;
            }
            let type_context = spelling.contains('.')
                || matches!(before, Some("new" | "instanceof"))
                || after == Some(".") && tokens.get(j + 2).is_some_and(|t| t.text == "class")
                || before == Some("(") && after == Some(")")
                || tokens.get(j + 1).is_some_and(|t| t.identifier);
            if type_context
                && let Some(target) = unique(&types, &spelling)
                && !push_link(
                    &mut links,
                    &mut link_bytes,
                    token.start,
                    tokens[j].end,
                    target,
                )
            {
                complete = false;
                break 'references;
            }
            if after != Some(".") || !tokens.get(j + 2).is_some_and(|t| t.identifier) {
                break;
            }
            j += 2;
            spelling.push('.');
            spelling.push_str(tokens[j].text);
            if spelling.len() > 4096 {
                break;
            }
        }
    }
    links.sort_by_key(|l| (l.start, std::cmp::Reverse(l.end)));
    links.dedup_by(|a, b| a.start == b.start && a.end == b.end && a.label == b.label);
    let mut end = 0;
    links.retain(|link| {
        if link.start < end {
            return false;
        }
        end = link.end;
        true
    });
    Navigation {
        links,
        definition,
        complete,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mapped(java: &str, symbols: &[&str]) -> Navigation {
        let links: Vec<_> = symbols
            .iter()
            .map(|label| CodeLink {
                start: 0,
                end: 1,
                label: (*label).into(),
            })
            .collect();
        project(java, "sample.C.run()V", &links.iter().collect::<Vec<_>>())
    }
    fn spellings(java: &str, navigation: &Navigation, label: &str) -> Vec<String> {
        let chars: Vec<_> = java.chars().collect();
        navigation
            .links
            .iter()
            .filter(|l| l.label == label)
            .map(|l| chars[l.start..l.end].iter().collect())
            .collect()
    }
    #[test]
    fn fallback_java_links_skip_comments_literals_and_unknown_qualified_owners() {
        let java = "// café 🦀 sample.Target.go()\npublic void run() { String s=\"sample.Target.go()\"; sample.Target.go(); r0.go(); wrong.Owner.go(); Other.go(); int x=sample.Target.VALUE; }";
        let result = mapped(java, &["sample.Target.go()V", "sample.Target.VALUE:I"]);
        assert!(result.complete);
        assert_eq!(spellings(java, &result, "sample.C.run()V"), ["run"]);
        assert_eq!(
            spellings(java, &result, "sample.Target.go()V"),
            ["go", "go"]
        );
        assert_eq!(spellings(java, &result, "sample.Target.VALUE:I"), ["VALUE"]);
        assert!(
            result
                .links
                .windows(2)
                .all(|pair| pair[0].end <= pair[1].start)
        );
    }
    #[test]
    fn fallback_java_never_chooses_between_dex_overloads_or_colliding_owners() {
        let java =
            "public void run() { a.A.same(); b.B.same(); x.same(); a.A.over(1); x.over(1); }";
        let result = mapped(
            java,
            &[
                "a.A.same()V",
                "b.B.same()V",
                "a.A.over(I)V",
                "a.A.over(Ljava/lang/String;)V",
            ],
        );
        assert_eq!(spellings(java, &result, "a.A.same()V"), ["same"]);
        assert_eq!(spellings(java, &result, "b.B.same()V"), ["same"]);
        assert!(!result.links.iter().any(|l| l.label.contains(".over(")));
    }

    #[test]
    fn fallback_field_links_require_member_access_and_unique_dex_identity() {
        let java = "public void run() { int value=1; this.value=value; r0.value=2; a.A.value=3; wrong.Owner.value=4; x.other=5; new sample.Outer.Inner(); }";
        let result = mapped(
            java,
            &[
                "a.A.value:I",
                "a.A.other:I",
                "b.B.other:I",
                "sample.Outer$Inner.<init>()V",
            ],
        );
        assert_eq!(
            spellings(java, &result, "a.A.value:I"),
            ["value", "value", "value"]
        );
        assert!(!result.links.iter().any(|l| l.label.contains(".other:")));
        assert_eq!(
            spellings(java, &result, "sample.Outer$Inner"),
            ["sample.Outer.Inner"]
        );
    }
    #[test]
    fn fallback_java_declarations_survive_incomplete_or_bounded_symbol_scans() {
        let broken = "public void run() { String s=\"unterminated";
        let result = mapped(broken, &["sample.Target.go()V"]);
        assert!(!result.complete);
        assert_eq!(spellings(broken, &result, "sample.C.run()V"), ["run"]);
        let large = format!("public void run() {{ {} }}", "x;".repeat(MAX_TOKENS));
        let result = mapped(&large, &["sample.Target.go()V"]);
        assert!(!result.complete);
        assert_eq!(result.links.len(), 1);
        let constructor = project("public C(int i) {}", "sample.C.<init>(I)V", &[]);
        assert_eq!(constructor.definition.unwrap().name, "<init>");
        let initializer = project("static {}", "sample.C.<clinit>()V", &[]);
        assert_eq!(initializer.definition.unwrap().name, "<clinit>");
    }

    #[test]
    fn fallback_java_link_retention_is_bounded_without_losing_method_identity() {
        let java = format!(
            "public void run() {{ {} }}",
            "r0.go();".repeat(MAX_LINKS + 1)
        );
        let result = mapped(&java, &["sample.Target.go()V"]);
        assert!(!result.complete);
        assert_eq!(result.links.len(), MAX_LINKS);
        assert_eq!(spellings(&java, &result, "sample.C.run()V"), ["run"]);
        assert!(
            result
                .links
                .iter()
                .map(|l| std::mem::size_of::<CodeLink>() + l.label.len())
                .sum::<usize>()
                <= MAX_LINK_BYTES
        );
    }
}
