//! Original DEX symbols and readable generated names for the GUI. Engine and export offsets stay in
//! the Java-compatible source. Both coordinate systems count Unicode scalars.
use crate::engine::CodeLink;
use std::{borrow::Cow, ops::Range};

mod cache;
mod generated;
pub(crate) use cache::Patches;

struct Edit<'a> {
    bytes: Range<usize>,
    start: usize,
    replacement: Cow<'a, str>,
}

// Method and field links carry the exact declaring owner and descriptor.
fn symbol(link: &CodeLink) -> Option<&str> {
    if let Some(class) = crate::search::linked_class(link) {
        return Some(class);
    }
    let label = &link.label;
    if label.contains("://") {
        return None;
    }
    let (head, _) = label.split_once(['(', ':'])?;
    Some(head.rsplit_once('.')?.1)
}

// The renderer emits package and import names in Java spelling, sometimes
// also using it for the import link's label. Decode only these header tokens
// and validate the round trip, never arbitrary strings or generated locals.
fn header_name(token: &str) -> Option<String> {
    if token.len() > 4096 || !token.contains("_rdx_") {
        return None;
    }
    let mut name = String::new();
    for part in token.split('.') {
        if !name.is_empty() {
            name.push('.');
        }
        if let Some(hex) = part.strip_prefix("_rdx_") {
            let (pairs, remainder) = hex.as_bytes().as_chunks::<2>();
            if !remainder.is_empty() || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            let bytes = pairs
                .iter()
                .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
                .collect::<Option<Vec<_>>>()?;
            name.push_str(std::str::from_utf8(&bytes).ok()?);
        } else {
            name.push_str(part);
        }
    }
    Some(name)
}

#[derive(Default)]
pub struct ClassNames {
    edits: Vec<(Range<usize>, Range<usize>)>,
    // Generated imports can use the Java spelling for their link label too.
    hidden_headers: Vec<usize>,
}

impl ClassNames {
    pub fn project(source: &str, links: &[CodeLink]) -> Option<(String, Self)> {
        Self::project_recording(source, links, None)
    }

    pub(crate) fn project_recording(
        source: &str,
        links: &[CodeLink],
        mut patches: Option<&mut Patches>,
    ) -> Option<(String, Self)> {
        if links.is_empty() || !source.contains("_rdx_") {
            return None;
        }
        // Imports can be appended after body links by the Java renderer.
        let mut symbols: Vec<_> = links
            .iter()
            .filter_map(|link| {
                if link.end.saturating_sub(link.start) < 7 {
                    return None;
                }
                Some((link.start, link.end, symbol(link)?))
            })
            .collect();
        // A package statement has no link. Only consider the generated header.
        if let Some(package) = source
            .strip_prefix("package ")
            .and_then(|line| line.split_once(';'))
            .map(|(name, _)| name)
            && package.contains("_rdx_")
            && package.len() <= 4096
        {
            symbols.push((8, 8 + package.chars().count(), package));
        }
        symbols.sort_unstable();
        let mut replacements = Vec::new();
        let mut hidden_headers = Vec::new();
        let mut cursor = 0;
        let mut chars = source.char_indices().map(|(i, _)| i).chain([source.len()]);
        for (start, end, name) in symbols {
            if start < cursor {
                continue;
            }
            let Some(left) = chars.nth(start - cursor) else {
                break;
            };
            let Some(right) = chars.nth(end - start - 1) else {
                break;
            };
            cursor = end + 1;
            // Some links include array dimensions. Keep brackets outside the
            // replacement so each dimension retains its own cursor positions.
            let token = source[left..right].trim_end_matches("[]");
            let suffix = right - left - token.len();
            let right = right - suffix;
            if !token.contains("_rdx_") {
                continue;
            }
            let header = (token == name
                && (source[..left].ends_with("import ") || &source[..left] == "package "))
                .then(|| header_name(token))
                .flatten();
            let original = header.map_or_else(
                || {
                    Cow::Borrowed(if token.contains('.') {
                        name
                    } else {
                        name.rsplit('.').next().unwrap_or(name)
                    })
                },
                Cow::Owned,
            );
            // Never decode arbitrary hex-looking text or trust the label alone.
            // A linked Java name must round-trip through the actual renderer.
            if original
                .chars()
                .any(|c| c.is_control() || c.is_whitespace())
                || super::names::qualified(&original, '.').as_deref().ok() != Some(token)
            {
                continue;
            }
            if matches!(original, Cow::Owned(_)) {
                hidden_headers.push(start);
            }
            replacements.push(Edit {
                bytes: left..right,
                start,
                replacement: original,
            });
        }
        generated::append(source, links, &mut replacements);
        if replacements.is_empty() {
            return None;
        }
        replacements.sort_unstable_by_key(|edit| edit.bytes.start);
        let mut text = String::with_capacity(source.len());
        let mut edits = Vec::with_capacity(replacements.len());
        let (mut copied, mut removed) = (0, 0);
        for Edit {
            bytes,
            start,
            replacement,
        } in replacements
        {
            if bytes.start < copied {
                continue;
            }
            let end = start + source[bytes.clone()].chars().count();
            let len = replacement.chars().count();
            // The mapping is reversible at every visible boundary. Each
            // displayed identifier must fit inside its Java spelling.
            if len == 0 || len > end - start {
                continue;
            }
            if let Some(plan) = patches.as_deref_mut() {
                plan.push(
                    bytes.start - copied,
                    bytes.len(),
                    &replacement,
                    hidden_headers.binary_search(&start).is_ok(),
                    edits.len() + 1,
                );
            }
            text.push_str(&source[copied..bytes.start]);
            text.push_str(&replacement);
            copied = bytes.end;
            let shown = start - removed;
            edits.push((start..end, shown..shown + len));
            removed += end - start - len;
        }
        text.push_str(&source[copied..]);
        Some((
            text,
            Self {
                edits,
                hidden_headers,
            },
        ))
    }

    pub(crate) fn hidden_header_label(&self, start: usize) -> bool {
        self.hidden_headers.binary_search(&start).is_ok()
    }

    pub fn heap_bytes(&self) -> usize {
        self.edits.capacity() * std::mem::size_of::<(Range<usize>, Range<usize>)>()
            + self.hidden_headers.capacity() * std::mem::size_of::<usize>()
    }

    pub fn display(&self, pos: usize) -> usize {
        let i = self.edits.partition_point(|(raw, _)| raw.start <= pos);
        if i == 0 {
            return pos;
        }
        let (raw, shown) = &self.edits[i - 1];
        if pos >= raw.end {
            return shown.end + (pos - raw.end);
        }
        shown.start + (pos - raw.start).min(shown.len() - 1)
    }

    pub fn display_range(&self, range: Range<usize>) -> Range<usize> {
        let start = self.display(range.start);
        start
            ..self
                .display(range.end)
                .max(start + usize::from(!range.is_empty()))
    }

    pub fn original(&self, pos: usize) -> usize {
        let i = self.edits.partition_point(|(_, shown)| shown.start <= pos);
        if i == 0 {
            return pos;
        }
        let (raw, shown) = &self.edits[i - 1];
        if pos >= shown.end {
            raw.end + (pos - shown.end)
        } else {
            raw.start + (pos - shown.start)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn header_names_require_complete_hex_pairs_and_valid_utf8() {
        assert_eq!(header_name("X._rdx_30c389").as_deref(), Some("X.0É"));
        for token in ["X._rdx_30c", "X._rdx_3z", "X._rdx_c3"] {
            assert_eq!(header_name(token), None, "{token}");
        }
    }

    #[test]
    fn package_and_import_names_use_their_original_spelling() {
        let source = "package _rdx_31;\nimport X._rdx_30527453;\nclass C {}";
        let start = source.find("X.").unwrap();
        let link = CodeLink {
            start,
            end: start + 15,
            label: "X._rdx_30527453".into(),
        };
        let (shown, map) = ClassNames::project(source, &[link]).unwrap();
        assert_eq!(shown, "package 1;\nimport X.0RtS;\nclass C {}");
        assert_eq!(
            map.original(shown.find("class").unwrap()),
            source.find("class").unwrap()
        );
    }

    #[test]
    fn qualified_arrays_preserve_the_brackets_and_later_offsets() {
        let source = "X._rdx_30525453[][] items;";
        let link = CodeLink {
            start: 0,
            end: source.find(' ').unwrap(),
            label: "X.0RTS".into(),
        };
        let (shown, map) = ClassNames::project(source, &[link]).unwrap();
        assert_eq!(shown, "X.0RTS[][] items;");
        for i in 0..=shown.len() {
            assert_eq!(map.display(map.original(i)), i);
        }
        assert_eq!(
            map.original(shown.find('[').unwrap()),
            source.find('[').unwrap()
        );
    }

    #[test]
    fn original_names_only_replace_proven_class_tokens() {
        let source = "é class _rdx_30527453 { _rdx_30527453() {} X._rdx_c389 v; String s = \"_rdx_30527453\"; }";
        let links: Vec<_> = source
            .match_indices("_rdx_")
            .take(3)
            .zip([("X.0RtS", 13), ("X.0RtS.<init>()V", 13), ("X.É", 11)])
            .map(|((byte, _), (label, len))| {
                let start = source[..byte].chars().count() - usize::from(label == "X.É") * 2;
                CodeLink {
                    start,
                    end: start + len,
                    label: label.into(),
                }
            })
            .collect();
        let (text, map) = ClassNames::project(source, &links).unwrap();
        assert_eq!(
            text,
            "é class 0RtS { 0RtS() {} X.É v; String s = \"_rdx_30527453\"; }"
        );
        for i in 0..=text.chars().count() {
            assert_eq!(map.display(map.original(i)), i);
        }
        for l in links {
            let shown = map.display_range(l.start..l.end);
            assert_eq!(
                map.original(shown.start)..map.original(shown.end),
                l.start..l.end
            );
        }
    }
}

#[cfg(test)]
mod gui_tests {
    use super::*;
    fn link(source: &str, token: &str, nth: usize, label: &str) -> CodeLink {
        let byte = source.match_indices(token).nth(nth).unwrap().0;
        let start = source[..byte].chars().count();
        CodeLink {
            start,
            end: start + token.chars().count(),
            label: label.into(),
        }
    }

    #[test]
    fn qualified_owner_is_recovered_only_from_a_matching_member() {
        let source = "é X._rdx_30315447.A00; X._rdx_30315447.f(); Y._rdx_30315447.A00; _rdx_30315447.A00; // X._rdx_30315447.A00";
        let links = [
            link(source, "A00", 1, "X.01TG.A00:LX/01TG;"),
            link(source, "A00", 0, "X.01TG.A00:LX/01TG;"),
            link(source, "f", 0, "X.01TG.f()V"),
            link(source, "A00", 2, "X.01TG.A00:LX/01TG;"),
        ];
        let (shown, map) = ClassNames::project(source, &links).unwrap();
        assert_eq!(
            shown,
            "é X.01TG.A00; X.01TG.f(); Y._rdx_30315447.A00; _rdx_30315447.A00; // X._rdx_30315447.A00"
        );
        for l in links {
            let r = map.display_range(l.start..l.end);
            assert_eq!(map.original(r.start)..map.original(r.end), l.start..l.end);
        }
    }

    #[test]
    fn short_method_owners_do_not_override_generated_receiver_locals() {
        let source = "_rdx_30315543.A0c(); X._rdx_30557562 _rdx_30557562 = x; _rdx_30557562.f();";
        let links = [
            link(source, "A0c", 0, "X.01UC.A0c()V"),
            link(source, "X._rdx_30557562", 0, "X.0Uub"),
            link(source, "f", 0, "X.0Uub.f()V"),
        ];
        let (shown, _) = ClassNames::project(source, &links).unwrap();
        assert_eq!(shown, "01UC.A0c(); X.0Uub obj0Uub = x; obj0Uub.f();");
    }

    #[test]
    fn member_spelling_comes_from_field_and_method_ids_only() {
        let source = "class Demo { int _rdx_612d62; void _rdx_636c617373() { this._rdx_612d62++; _rdx_636c617373(); } }";
        let links: Vec<_> = (0..2)
            .flat_map(|i| {
                [
                    link(source, "_rdx_612d62", i, "Demo.a-b:I"),
                    link(source, "_rdx_636c617373", i, "Demo.class()V"),
                ]
            })
            .collect();
        let (shown, map) = ClassNames::project(source, &links).unwrap();
        assert_eq!(
            shown,
            "class Demo { int a-b; void class() { this.a-b++; class(); } }"
        );
        for l in links {
            let r = map.display_range(l.start..l.end);
            assert_eq!(map.original(r.start)..map.original(r.end), l.start..l.end);
        }
    }

    #[test]
    fn generated_locals_share_a_fresh_name_and_preserve_dex_and_literals() {
        let source = concat!(
            "class Demo { int obj0Uub;\n",
            "X._rdx_30557562 _rdx_30557562 = (X._rdx_30557562) x;\n",
            "if (test(_rdx_30557562) && ok) return _rdx_30557562;\n",
            "String s=\"_rdx_30557562\"; // _rdx_30557562\n",
            ".method X._rdx_30557562.a()V\n    _rdx_30557562\n.end method\n}"
        );
        let links = [link(source, "X._rdx_30557562", 0, "X.0Uub")];
        let (shown, map) = ClassNames::project(source, &links).unwrap();
        assert!(shown.contains("X.0Uub obj0Uub_2 = (X.0Uub) x;"));
        assert!(shown.contains("if (test(obj0Uub_2) && ok) return obj0Uub_2;"));
        assert_eq!(
            shown.split_once("String s").unwrap().1,
            source.split_once("String s").unwrap().1
        );
        for i in 0..=shown.chars().count() {
            assert_eq!(map.display(map.original(i)), i);
        }
    }

    #[test]
    fn package_aliases_after_diagnostics_and_in_super_constructor_calls() {
        let source = "// fallback details\npackage a._rdx_6e6174697665;\nclass C { Object o = new a._rdx_6e6174697665.D(); a._rdx_6e6174697665.C$Inner[] values() { return (a._rdx_6e6174697665.C$Inner[]) o; } }";
        let links = [link(
            source,
            "a._rdx_6e6174697665.D",
            0,
            "java.lang.Object.<init>()V",
        )];
        let (shown, map) = ClassNames::project(source, &links).unwrap();
        assert_eq!(shown, source.replace("_rdx_6e6174697665", "native"));
        let call = map.display_range(links[0].start..links[0].end);
        assert_eq!(&shown[call], "a.native.D");
    }

    #[test]
    fn bridge_result_has_a_separate_name_and_rethrows_preserve_real_calls() {
        let source = concat!(
            "class C { boolean flag; boolean _rdx_super_1 = obj._rdx_super_1(); return _rdx_super_1;\n",
            "    // Source forwarding bridge for nonvirtual X.f dispatch.\n",
            "    @java.lang.SuppressWarnings(\"unchecked\")\n",
            "    private boolean _rdx_super_1() { throw _rdx_checked_throw_0(x); }\n",
            "    void f() { throw _rdx_checked_throw_0(y); } }"
        );
        let links = [
            link(source, "_rdx_super_1", 1, "X.f()Z"),
            link(
                source,
                "_rdx_checked_throw_0",
                1,
                "A._rdx_checked_throw_0()V",
            ),
        ];
        let (shown, _) = ClassNames::project(source, &links).unwrap();
        assert!(shown.contains("boolean flag_2 = obj.callSuper_1(); return flag_2;"));
        assert!(shown.contains("throw throwChecked_0(x);"));
        assert!(shown.contains("throw _rdx_checked_throw_0(y);"));
    }

    #[test]
    fn helper_declarations_and_calls_have_matching_distinct_names() {
        for (marker, generated, display) in [
            (
                "Source forwarding preserves the original checked throwable identity.",
                "_rdx_checked_a",
                "checkedCall_a",
            ),
            (
                "Source forwarding bridge for nonvirtual X.f dispatch.",
                "_rdx_super_1",
                "callSuper_1",
            ),
            (
                "Preserve the original explicit checked throwable and caller header.",
                "_rdx_checked_throw_0",
                "throwChecked_0",
            ),
            (
                "Preserve an original handler throwable without changing the caller header.",
                "_rdx_caught_throw_1",
                "rethrowCaught_1",
            ),
        ] {
            let source = format!(
                "class Demo {{ void f() {{ {generated}(); }}\n    // {marker}\n    @java.lang.SuppressWarnings(\"unchecked\")\n    private static <E extends java.lang.Throwable> void {generated}() throws E {{}}\n}}"
            );
            let links = [
                link(&source, "Demo", 0, "Demo"),
                link(&source, generated, 0, "Actual.target()V"),
            ];
            let (shown, map) = ClassNames::project(&source, &links).unwrap();
            assert!(shown.contains("// Generated by RDX"));
            assert_eq!(shown.matches(display).count(), 2);
            assert_eq!(shown.lines().count(), source.lines().count());
            let span = map.display_range(links[1].start..links[1].end);
            assert_eq!(&shown[span], display);
        }
    }
}
