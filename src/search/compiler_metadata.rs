//! Byte ranges of compiler annotations in the original Java and DEX source.
use super::protected_end;
use std::ops::Range;

const METADATA: &str = "kotlin.Metadata";
const DEBUG_EXTENSION: &str = "kotlin.jvm.internal.SourceDebugExtension";

fn name_byte(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'.') || !byte.is_ascii()
}

fn name(text: &str) -> &str {
    &text[..text
        .bytes()
        .position(|byte| !name_byte(byte))
        .unwrap_or(text.len())]
}

fn arguments_end(bytes: &[u8], open: usize, cancelled: &impl Fn() -> bool) -> Option<usize> {
    let mut depth = 1;
    let mut i = open + 1;
    let mut next_check = i + 16384;
    while i < bytes.len() {
        if i >= next_check {
            if cancelled() {
                return None;
            }
            next_check = i + 16384;
        }
        if let Some((end, _)) = protected_end(bytes, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'(' => depth += 1,
            b')' => {
                depth -= 1;
                if depth == 0 {
                    return Some(i + 1);
                }
            }
            _ => {}
        }
        i += 1;
    }
    None
}

pub(super) fn ranges(source: &str, cancelled: &impl Fn() -> bool) -> Vec<Range<usize>> {
    // Most matching sources have neither annotation. No lexer work for those
    // sources, and the caller only invokes this after a potential match.
    if !source.contains("Metadata") && !source.contains("SourceDebugExtension") {
        return Vec::new();
    }
    let mut annotations = Vec::new();
    let mut imported_metadata = false;
    let mut imported_debug_extension = false;
    let mut dex_start = None;
    let mut line_head = true;
    let bytes = source.as_bytes();
    let mut i = 0;
    let mut next_check = 0;
    while i < bytes.len() {
        if i >= next_check {
            if cancelled() {
                return Vec::new();
            }
            next_check = i + 16384;
        }
        if let Some((end, _)) = protected_end(bytes, i) {
            i = end;
            line_head = false;
            continue;
        }
        match bytes[i] {
            b'\n' => line_head = true,
            byte if byte.is_ascii_whitespace() => {}
            b'.' if line_head
                && (source[i..].starts_with(".annotation") || source[i..].starts_with(".end")) =>
            {
                let line = source[i..].lines().next().unwrap();
                let mut words = line.split_ascii_whitespace();
                match (words.next(), words.next(), words.next()) {
                    (Some(".annotation"), Some("build" | "runtime" | "system"), Some(ty)) => {
                        dex_start = matches!(
                            ty,
                            METADATA
                                | DEBUG_EXTENSION
                                | "Lkotlin/Metadata;"
                                | "Lkotlin/jvm/internal/SourceDebugExtension;"
                        )
                        .then_some(i);
                    }
                    (Some(".end"), Some("annotation"), trailing)
                        if trailing
                            .is_none_or(|word| word.starts_with("//") || word.starts_with('#')) =>
                    {
                        if let Some(start) = dex_start.take() {
                            let end = i + line.find("annotation").unwrap() + "annotation".len();
                            annotations.push(start..end);
                        }
                    }
                    _ => {}
                }
                line_head = false;
            }
            b'i' if dex_start.is_none()
                && (i == 0 || !name_byte(bytes[i - 1]))
                && source[i..].starts_with("import")
                && bytes.get(i + 6).is_some_and(u8::is_ascii_whitespace) =>
            {
                let imported = source[i + 6..].trim_start();
                let ty = name(imported);
                if imported[ty.len()..].trim_start().starts_with(';') {
                    imported_metadata |= ty == METADATA;
                    imported_debug_extension |= ty == DEBUG_EXTENSION;
                }
                line_head = false;
            }
            b'@' if dex_start.is_none() => {
                let annotation = source[i + 1..].trim_start();
                let ty = name(annotation);
                let rest = &annotation[ty.len()..];
                let after = rest.trim_start();
                let selected = match ty {
                    METADATA | DEBUG_EXTENSION => true,
                    "Metadata" => imported_metadata,
                    "SourceDebugExtension" => imported_debug_extension,
                    _ => false,
                };
                if selected && !after.starts_with('.') {
                    let name_end = source.len() - rest.len();
                    let end = if after.starts_with('(') {
                        arguments_end(bytes, source.len() - after.len(), cancelled)
                    } else {
                        Some(name_end)
                    };
                    if let Some(end) = end {
                        annotations.push(i..end);
                        i = end;
                        line_head = false;
                        continue;
                    }
                    // The rest of an unclosed argument list has no reliable
                    // annotation boundaries.
                    break;
                }
                line_head = false;
            }
            _ => line_head = false,
        }
        i += 1;
    }
    annotations
}

pub(super) fn char_ranges(source: &str, ranges: &[Range<usize>]) -> Vec<Range<usize>> {
    let (mut byte, mut chars) = (0, 0);
    ranges
        .iter()
        .map(|range| {
            let start = chars + source[byte..range.start].chars().count();
            chars = start + source[range.clone()].chars().count();
            byte = range.end;
            start..chars
        })
        .collect()
}
