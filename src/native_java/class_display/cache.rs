//! Replay GUI spellings without tokenizing a class again. One patch per
//! replacement: byte gap, original byte length, displayed length and text.
//! The high bit of the last length marks a hidden Java header label.
use super::ClassNames;
use std::ops::Range;

const HEADER: u16 = 1 << 15;
const MAX_EDITS: usize = 262_144;
const MAX_PATCH_BYTES: usize = 4 * 1024 * 1024;

#[derive(Default)]
pub(crate) struct Patches {
    bytes: Vec<u8>,
    failed: bool,
}

impl Patches {
    pub(super) fn push(
        &mut self,
        gap: usize,
        original: usize,
        text: &str,
        header: bool,
        count: usize,
    ) {
        if self.failed {
            return;
        }
        if count > MAX_EDITS
            || self.bytes.len() + 8 + text.len() > MAX_PATCH_BYTES
            || gap > u32::MAX as usize
            || original > u16::MAX as usize
            || text.len() >= HEADER as usize
        {
            self.failed = true;
            return;
        }
        let len = text.len() as u16 | if header { HEADER } else { 0 };
        self.bytes.extend_from_slice(&(gap as u32).to_le_bytes());
        self.bytes
            .extend_from_slice(&(original as u16).to_le_bytes());
        self.bytes.extend_from_slice(&len.to_le_bytes());
        self.bytes.extend_from_slice(text.as_bytes());
    }
    pub(crate) fn finish(self) -> Option<Vec<u8>> {
        (!self.failed && !self.bytes.is_empty()).then_some(self.bytes)
    }
}

impl ClassNames {
    /// Old, corrupt or uncacheable plans fall back to the regular projection.
    pub(crate) fn replay(source: &str, mut bytes: &[u8]) -> Option<(String, Self)> {
        if bytes.is_empty() || bytes.len() > MAX_PATCH_BYTES {
            return None;
        }
        let mut text = String::with_capacity(source.len());
        let mut edits: Vec<(Range<usize>, Range<usize>)> = Vec::new();
        let mut hidden_headers = Vec::new();
        let mut copied = 0usize;
        let mut raw = 0;
        let mut shown = 0;
        while !bytes.is_empty() {
            if edits.len() >= MAX_EDITS {
                return None;
            }
            let (meta, tail) = bytes.split_at_checked(8)?;
            let gap = u32::from_le_bytes(meta[..4].try_into().ok()?) as usize;
            let size = u16::from_le_bytes(meta[4..6].try_into().ok()?) as usize;
            let len = u16::from_le_bytes(meta[6..8].try_into().ok()?);
            let (value, next) = tail.split_at_checked((len & !HEADER) as usize)?;
            bytes = next;
            let start = copied.checked_add(gap)?;
            let end = start.checked_add(size)?;
            let unchanged = source.get(copied..start)?;
            let original = source.get(start..end)?;
            let replacement = std::str::from_utf8(value).ok()?;
            let old_chars = original.chars().count();
            let new_chars = replacement.chars().count();
            if new_chars == 0
                || new_chars > old_chars
                || replacement.contains(['\n', '\r'])
                || original.contains(['\n', '\r'])
            {
                return None;
            }
            let gap_chars = unchanged.chars().count();
            raw += gap_chars;
            shown += gap_chars;
            if len & HEADER != 0 {
                hidden_headers.push(raw);
            }
            edits.push((raw..raw + old_chars, shown..shown + new_chars));
            text.push_str(unchanged);
            text.push_str(replacement);
            copied = end;
            raw += old_chars;
            shown += new_chars;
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::engine::CodeLink;

    #[test]
    fn replay_matches_visible_text_headers_and_unicode_offsets() {
        let source = "import X._rdx_30315447;\n// 😀\nclass _rdx_c389 { X._rdx_30315447 _rdx_30315447 = X._rdx_30315447.A00; }";
        let link = |token: &str, label: &str, n: usize| {
            let at = source.match_indices(token).nth(n).unwrap().0;
            let start = source[..at].chars().count();
            CodeLink {
                start,
                end: start + token.chars().count(),
                label: label.into(),
            }
        };
        let links = [
            link("X._rdx_30315447", "X._rdx_30315447", 0),
            link("_rdx_c389", "pkg.É", 0),
            link("X._rdx_30315447", "X.01TG", 1),
            link("A00", "X.01TG.A00:LX/01TG;", 0),
        ];
        let (expected, original) = ClassNames::project(source, &links).unwrap();
        let mut patches = Patches::default();
        ClassNames::project_recording(source, &links, Some(&mut patches)).unwrap();
        let data = patches.finish().unwrap();
        let (text, map) = ClassNames::replay(source, &data).unwrap();
        assert_eq!(text, expected);
        assert!(text.contains("class É { X.01TG obj01TG = X.01TG.A00;"));
        assert_eq!(map.edits, original.edits);
        assert_eq!(map.hidden_headers, original.hidden_headers);
        assert!(map.hidden_header_label(7));
        assert!(ClassNames::replay(source, &data[..data.len() - 1]).is_none());
        let mut bad = data;
        bad[..4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(ClassNames::replay(source, &bad).is_none());
    }

    #[test]
    fn oversized_plan_never_publishes_partial_mapping() {
        let mut patches = Patches::default();
        patches.push(0, 13, "01TG", false, 1);
        patches.push(1, 13, "01TG", false, MAX_EDITS + 1);
        assert!(patches.finish().is_none());
    }
}
