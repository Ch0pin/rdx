//! Native resources.arsc index. Layout follows AOSP androidfw ResourceTypes.h.
use crate::{
    engine::{CodeLink, DecompiledCode, source_identity},
    native_resources::{escape, pool, typed, u16_at, u32_at},
};
use anyhow::{Context, Result, ensure};
use std::collections::BTreeMap;
#[path = "resource_contracts.rs"]
mod contracts;
#[path = "resource_usage.rs"]
mod usage;

pub const PREFIX: &str = "resource://";
const MAX_VALUES: usize = 2_000_000;

fn file_value(kind: &str, ty: u8, value: &str) -> Option<String> {
    // Optimizers may relocate file resources to the APK root and strip extensions.
    // These resource types encode files as string values; ordinary string resources
    // must remain text even when their value looks like an archive path.
    let file_type = matches!(
        kind,
        "anim"
            | "animator"
            | "color"
            | "drawable"
            | "font"
            | "interpolator"
            | "layout"
            | "menu"
            | "mipmap"
            | "navigation"
            | "raw"
            | "transition"
            | "xml"
    );
    (ty == 3
        && kind != "string"
        && (value.starts_with("res/") || file_type)
        && !value.starts_with(['@', '?', '#'])
        && !value.contains(['\\', ':'])
        && !value.chars().any(char::is_control)
        && value
            .split('/')
            .all(|part| !matches!(part, "" | "." | "..")))
    .then(|| value.to_owned())
}
#[derive(Clone, Debug)]
pub struct Variant {
    pub configuration: String,
    pub value: String,
    pub file: Option<String>,
    pub reference: Option<u32>,
}
#[derive(Debug)]
pub struct Resource {
    pub id: u32,
    pub package: String,
    pub kind: String,
    pub name: String,
    pub variants: Vec<Variant>,
}
#[derive(Default)]
pub struct ResourceTable {
    pub entries: BTreeMap<u32, Resource>,
    variant_count: usize,
    retained_bytes: usize,
}
fn chunk(b: &[u8], p: usize) -> Result<(u16, usize, &[u8])> {
    let kind = u16_at(b, p)?;
    let header = u16_at(b, p + 2)? as usize;
    let size = u32_at(b, p + 4)? as usize;
    ensure!(header >= 8 && size >= header, "Invalid resource chunk size");
    let end = p.checked_add(size).context("Resource chunk overflow")?;
    Ok((
        kind,
        header,
        b.get(p..end).context("Truncated resource chunk")?,
    ))
}
fn strings(b: &[u8], offset: usize, decoded_limit: usize) -> Result<Vec<String>> {
    let (kind, header, data) = chunk(b, offset)?;
    ensure!(kind == 1, "Expected resource string pool");
    pool(data, header, decoded_limit)
}
fn config(b: &[u8]) -> String {
    if b.iter().all(|x| *x == 0) {
        return "default".into();
    }
    // Preserve every qualifier byte; a resource viewer is not a device matcher.
    let locale = b.get(4..8).unwrap_or(&[]);
    let locale = locale
        .iter()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| *c as char)
        .collect::<String>();
    let hex = b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    if locale.is_empty() {
        format!("config-{hex}")
    } else {
        format!("{locale} / config-{hex}")
    }
}
impl ResourceTable {
    /// Merge one split table while retaining the origin of file-backed values.
    pub fn merge_split(&mut self, other: Self, prefix: &str) -> Result<()> {
        self.merge_split_with_limits(other, prefix, crate::load_limits::LoadLimits::Standard)
    }
    pub(crate) fn merge_split_with_limits(
        &mut self,
        mut other: Self,
        prefix: &str,
        limits: crate::load_limits::LoadLimits,
    ) -> Result<()> {
        let variant_count = self
            .variant_count
            .checked_add(other.variant_count)
            .context("Resource variant count overflow")?;
        let retained_bytes = self
            .retained_bytes
            .checked_add(other.retained_bytes)
            .context("Resource index byte count overflow")?;
        ensure!(
            variant_count <= MAX_VALUES && retained_bytes <= limits.resource_index_bytes(),
            "Combined resource index exceeds native budget"
        );
        for (id, resource) in &other.entries {
            if let Some(existing) = self.entries.get(id) {
                ensure!(
                    existing.package == resource.package
                        && existing.kind == resource.kind
                        && existing.name == resource.name,
                    "Conflicting resource ID 0x{id:08x} across splits"
                );
            }
        }
        self.variant_count = variant_count;
        self.retained_bytes = retained_bytes;
        for (id, mut resource) in std::mem::take(&mut other.entries) {
            for variant in &mut resource.variants {
                if !prefix.is_empty() {
                    variant.configuration = format!(
                        "{} [{}]",
                        variant.configuration,
                        prefix.trim_end_matches('/')
                    );
                    if let Some(file) = &mut variant.file {
                        *file = format!("{prefix}{file}");
                    }
                }
            }
            if let Some(existing) = self.entries.get_mut(&id) {
                existing.variants.extend(resource.variants);
            } else {
                self.entries.insert(id, resource);
            }
        }
        Ok(())
    }
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        Self::parse_with_limits(bytes, crate::load_limits::LoadLimits::Standard)
    }
    pub(crate) fn parse_with_limits(
        bytes: &[u8],
        limits: crate::load_limits::LoadLimits,
    ) -> Result<Self> {
        ensure!(
            bytes.len() as u64 <= limits.resource_table_bytes(),
            "Resource table exceeds {} MiB",
            limits.resource_table_bytes() / (1024 * 1024)
        );
        let (kind, header, b) = chunk(bytes, 0)?;
        ensure!(
            kind == 2 && header >= 12 && b.len() == bytes.len(),
            "Invalid resource table"
        );
        // ARSC pools contain strings across every configuration and locale.
        // Bound each decoded pool by the chosen ARSC profile, independently
        // of the separate XML document and retained resource-index limits.
        let pool_limit = limits.resource_table_bytes() as usize;
        let mut global = Vec::new();
        let mut packages = Vec::new();
        let mut p = header;
        while p < b.len() {
            let (kind, h, c) = chunk(b, p)?;
            match kind {
                1 => global = pool(c, h, pool_limit)?,
                0x200 => packages.push((h, c)),
                _ => {}
            }
            p += c.len();
        }
        ensure!(
            packages.len() == u32_at(b, 8)? as usize,
            "Resource package count mismatch"
        );
        let mut table = Self::default();
        let mut count = 0usize;
        let mut retained = 0usize;
        for (header, b) in packages {
            ensure!(header >= 284, "Invalid resource package header");
            let package_id = u32_at(b, 8)?;
            ensure!(
                (1..=255).contains(&package_id),
                "Unassigned resource package ID"
            );
            let name = (12..268)
                .step_by(2)
                .map(|p| u16_at(b, p))
                .collect::<Result<Vec<_>>>()?;
            let end = name.iter().position(|x| *x == 0).unwrap_or(name.len());
            let package = String::from_utf16(&name[..end])?;
            let types = strings(b, u32_at(b, 268)? as usize, pool_limit)?;
            let keys = strings(b, u32_at(b, 276)? as usize, pool_limit)?;
            let type_offset = if header >= 288 { u32_at(b, 284)? } else { 0 };
            let mut p = header;
            while p < b.len() {
                let (kind, h, c) = chunk(b, p)?;
                p += c.len();
                if kind != 0x201 {
                    continue;
                }
                ensure!(h >= 24, "Invalid resource type header");
                let type_id = c[8] as u32;
                ensure!(
                    type_id > 0 && type_id + type_offset <= 255,
                    "Invalid resource type ID"
                );
                let kind = types
                    .get(type_id as usize - 1)
                    .context("Resource type name missing")?;
                let flags = c[9];
                ensure!(
                    flags & !3 == 0 && flags != 3,
                    "Unsupported resource offset flags"
                );
                let n = u32_at(c, 12)? as usize;
                let start = u32_at(c, 16)? as usize;
                let cfgsize = u32_at(c, 20)? as usize;
                ensure!(
                    cfgsize >= 4 && 20 + cfgsize <= h,
                    "Invalid resource configuration"
                );
                let configuration = config(&c[24..20 + cfgsize]);
                let width = if flags & 2 != 0 { 2 } else { 4 };
                ensure!(
                    n <= 65536 && h + n * width <= start && start <= c.len(),
                    "Invalid resource entry offsets"
                );
                for i in 0..n {
                    let (index, off) = if flags & 1 != 0 {
                        (
                            u16_at(c, h + i * 4)? as u32,
                            u16_at(c, h + i * 4 + 2)? as u32 * 4,
                        )
                    } else if flags & 2 != 0 {
                        let off = u16_at(c, h + i * 2)?;
                        (
                            i as u32,
                            if off == 0xffff {
                                u32::MAX
                            } else {
                                off as u32 * 4
                            },
                        )
                    } else {
                        (i as u32, u32_at(c, h + i * 4)?)
                    };
                    if off == u32::MAX {
                        continue;
                    }
                    count += 1;
                    ensure!(count <= MAX_VALUES, "Resource variant budget exceeded");
                    let e = start
                        .checked_add(off as usize)
                        .context("Entry offset overflow")?;
                    let size = u16_at(c, e)? as usize;
                    let flags = u16_at(c, e + 2)?;
                    let compact = flags & 8 != 0;
                    ensure!(!compact || flags & 1 == 0, "Complex compact resource entry");
                    let key = if compact {
                        size
                    } else {
                        u32_at(c, e + 4)? as usize
                    };
                    let name = keys.get(key).context("Resource key missing")?;
                    let id = (package_id << 24) | ((type_id + type_offset) << 16) | index;
                    let (value, file, reference) = if flags & 1 != 0 {
                        ensure!(size >= 16 && e + size <= c.len(), "Invalid complex entry");
                        let parent = u32_at(c, e + 8)?;
                        let maps = u32_at(c, e + 12)? as usize;
                        ensure!(
                            maps <= 65536 && e + size + maps * 12 <= c.len(),
                            "Invalid resource map"
                        );
                        let mut v = format!("parent=@0x{parent:08x}");
                        for j in 0..maps {
                            let a = e + size + j * 12;
                            ensure!(u16_at(c, a + 4)? == 8, "Invalid map value size");
                            v.push_str(&format!(
                                "\n@0x{:08x} = {}",
                                u32_at(c, a)?,
                                typed(&global, c[a + 7], u32_at(c, a + 8)?)?
                            ));
                        }
                        (v, None, None)
                    } else {
                        let (ty, data) = if compact {
                            ((flags >> 8) as u8, u32_at(c, e + 4)?)
                        } else {
                            ensure!(
                                size >= 8 && u16_at(c, e + size)? == 8,
                                "Invalid resource value size"
                            );
                            (
                                *c.get(e + size + 3).context("Missing resource value type")?,
                                u32_at(c, e + size + 4)?,
                            )
                        };
                        let value = typed(&global, ty, data)?;
                        let file = file_value(kind, ty, &value);
                        (value, file, matches!(ty, 1 | 2).then_some(data))
                    };
                    retained += value.len()
                        + configuration.len()
                        + name.len()
                        + package.len()
                        + kind.len()
                        + 128;
                    ensure!(
                        retained <= limits.resource_index_bytes(),
                        "Decoded resource index exceeds budget"
                    );
                    let resource = table.entries.entry(id).or_insert_with(|| Resource {
                        id,
                        package: package.clone(),
                        kind: kind.clone(),
                        name: name.clone(),
                        variants: vec![],
                    });
                    ensure!(
                        resource.name == *name
                            && resource.kind == *kind
                            && resource.package == package,
                        "Ambiguous resource ID"
                    );
                    resource.variants.push(Variant {
                        configuration: configuration.clone(),
                        value,
                        file,
                        reference,
                    });
                }
            }
        }
        for r in table.entries.values_mut() {
            r.variants.sort_by(|a, b| {
                (a.configuration != "default", &a.configuration)
                    .cmp(&(b.configuration != "default", &b.configuration))
            });
        }
        table.variant_count = count;
        table.retained_bytes = retained;
        Ok(table)
    }
    /// Resolve a scalar using an explicit configuration, falling back only to default.
    pub fn resolve_scalar(&self, raw: &str, package: &str) -> serde_json::Value {
        use serde_json::json;
        let Some(reference) = raw.strip_prefix('@') else {
            return json!({"raw":raw,"status":"literal","value":raw,"variants":[]});
        };
        let id = if let Some(hex) = reference.strip_prefix("0x") {
            u32::from_str_radix(hex, 16).ok()
        } else {
            reference.rsplit_once('/').and_then(|(kind, name)| {
                let (owner, kind) = kind.split_once(':').unwrap_or((package, kind));
                self.entries
                    .values()
                    .find(|r| r.package == owner && r.kind == kind && r.name == name)
                    .map(|r| r.id)
            })
        };
        let Some(id) = id else {
            return json!({"raw":raw,"status":"missing_resource","value":null,"variants":[]});
        };
        if self.entries.get(&id).is_some_and(|resource| {
            !matches!(resource.kind.as_str(), "string" | "integer" | "bool")
        }) {
            return json!({"raw":raw,"resource_id":format!("0x{id:08x}"),"status":"unsupported_type","value":null,"variants":[]});
        }
        fn qualifier(configuration: &str) -> &str {
            configuration
                .rsplit_once(" [")
                .filter(|(_, origin)| origin.ends_with(']'))
                .map(|(qualifier, _)| qualifier)
                .unwrap_or(configuration)
        }
        fn walk(
            table: &ResourceTable,
            id: u32,
            configuration: &str,
            seen: &mut Vec<u32>,
        ) -> (Option<String>, &'static str) {
            if seen.contains(&id) {
                return (None, "alias_cycle");
            }
            if seen.len() >= 32 {
                return (None, "alias_depth_limit");
            }
            seen.push(id);
            let Some(resource) = table.entries.get(&id) else {
                return (None, "missing_resource");
            };
            if !matches!(resource.kind.as_str(), "string" | "integer" | "bool") {
                return (None, "unsupported_type");
            }
            let exact: Vec<_> = resource
                .variants
                .iter()
                .filter(|v| qualifier(&v.configuration) == qualifier(configuration))
                .collect();
            let candidates: Vec<_> = if exact.is_empty() {
                resource
                    .variants
                    .iter()
                    .filter(|v| qualifier(&v.configuration) == "default")
                    .collect()
            } else {
                exact
            };
            let Some(variant) = candidates.first().copied() else {
                return (None, "missing_default");
            };
            if candidates.iter().any(|candidate| {
                candidate.reference != variant.reference || candidate.value != variant.value
            }) {
                return (None, "ambiguous_configuration");
            }
            if let Some(next) = variant.reference {
                return walk(table, next, configuration, seen);
            }
            if resource.kind == "integer"
                && let Some(hex) = variant.value.strip_prefix("0x")
            {
                return match u32::from_str_radix(hex, 16) {
                    Ok(value) => (Some((value as i32).to_string()), "resolved"),
                    Err(_) => (None, "invalid_integer"),
                };
            }
            (Some(variant.value.clone()), "resolved")
        }
        // Alias targets can introduce qualifiers that the referring resource lacks.
        const MAX_CONFIGS: usize = 4096;
        let mut configs = std::collections::BTreeSet::from(["default".to_owned()]);
        let mut pending = vec![id];
        let mut scheduled = std::collections::BTreeSet::from([id]);
        let mut seen = std::collections::BTreeSet::new();
        let mut inventory_truncated = false;
        let mut declared_variants = Vec::new();
        while let Some(next) = pending.pop() {
            if !seen.insert(next) {
                continue;
            }
            if let Some(r) = self.entries.get(&next) {
                if !matches!(r.kind.as_str(), "string" | "integer" | "bool") {
                    continue;
                }
                for v in &r.variants {
                    let configuration = qualifier(&v.configuration).to_owned();
                    if configs.len() < MAX_CONFIGS {
                        configs.insert(configuration);
                    } else if !configs.contains(&configuration) {
                        inventory_truncated = true;
                    }
                    if declared_variants.len() < MAX_CONFIGS {
                        declared_variants.push(json!({"resource_id":format!("0x{:08x}", r.id),"configuration":v.configuration,"raw":v.value,"reference":v.reference}));
                    } else {
                        inventory_truncated = true;
                    }
                    if let Some(target) = v.reference
                        && !scheduled.contains(&target)
                    {
                        if scheduled.len() < 32 {
                            scheduled.insert(target);
                            pending.push(target);
                        } else {
                            inventory_truncated = true;
                        }
                    }
                }
            }
        }
        let variants: Vec<_> = configs
            .into_iter()
            .map(|configuration| {
                let (value, status) = walk(self, id, &configuration, &mut Vec::new());
                json!({"configuration":configuration,"value":value,"status":status})
            })
            .collect();
        let default = variants
            .iter()
            .find(|v| v["configuration"] == "default")
            .unwrap();
        json!({"raw":raw,"resource_id":format!("0x{id:08x}"),"status":default["status"],"value":default["value"],"variants":variants,"declared_variants":declared_variants,"configuration_inventory_truncated":inventory_truncated})
    }
    pub fn label(&self, id: u32) -> Option<String> {
        let r = self.entries.get(&id)?;
        let first = r.variants.first()?;
        let preview = first
            .value
            .chars()
            .take(160)
            .collect::<String>()
            .replace(['\n', '\r'], " ");
        Some(format!(
            "{PREFIX}{id:08x}/{}/{} | {}:{}.{}\nValue: {}\nID {id} / 0x{id:08x}\nConfiguration: {}; {} variant(s)",
            r.kind,
            r.name,
            r.package,
            r.kind,
            r.name,
            preview,
            first.configuration,
            r.variants.len()
        ))
    }
    pub fn document(&self, id: u32) -> Result<DecompiledCode> {
        let r = self
            .entries
            .get(&id)
            .context("Resource ID absent from loaded APK")?;
        let mut s = format!(
            "<!-- {}:{}/{} · 0x{id:08x} -->\n<resources>\n",
            escape(&r.package),
            escape(&r.kind),
            escape(&r.name)
        );
        let mut links = Vec::new();
        let mut references = Vec::new();
        let mut position = s.chars().count();
        for v in &r.variants {
            let prefix = format!(
                "  <item type=\"{}\" name=\"{}\" configuration=\"{}\">",
                escape(&r.kind),
                escape(&r.name),
                escape(&v.configuration)
            );
            position += prefix.chars().count();
            s.push_str(&prefix);
            let start = position;
            let value = escape(&v.value);
            position += value.chars().count();
            s.push_str(&value);
            if v.reference.is_some() {
                references.push(start..position);
            }
            if let Some(file) = &v.file {
                links.push(CodeLink {
                    start,
                    end: position,
                    label: format!("{PREFIX}file/{file}"),
                });
            }
            s.push_str("</item>\n");
            position += 8;
            ensure!(
                s.len() <= 16 * 1024 * 1024,
                "Resource detail exceeds 16 MiB"
            );
        }
        s.push_str("</resources>\n");
        let mut code = DecompiledCode {
            source_hash: source_identity(&s),
            source: s,
            links,
            definitions: vec![],
        };
        self.decorate_xml(&mut code, &references);
        Ok(code)
    }
    /// Present resolved Java integer IDs as qualified R references. Tokens inside
    /// strings/comments, raw DEX methods and metadata spans remain untouched.
    pub fn decorate(&self, code: &mut DecompiledCode, xml: bool) {
        self.decorate_inner(code, xml, None, None);
    }
    pub fn decorate_xml(&self, code: &mut DecompiledCode, references: &[std::ops::Range<usize>]) {
        self.decorate_inner(code, true, Some(references), None);
    }
    pub(crate) fn decorate_java(
        &self,
        code: &mut DecompiledCode,
        classes: &BTreeMap<String, crate::native_dex::DexClass>,
    ) {
        self.decorate_inner(code, false, None, Some(classes));
    }
    fn decorate_inner(
        &self,
        code: &mut DecompiledCode,
        xml: bool,
        references: Option<&[std::ops::Range<usize>]>,
        classes: Option<&BTreeMap<String, crate::native_dex::DexClass>>,
    ) {
        if self.entries.is_empty() {
            return;
        }
        let chars: Vec<char> = code.source.chars().collect();
        let proven = if xml {
            BTreeMap::new()
        } else {
            usage::proven_arguments(code, &chars, classes)
        };
        let mut edits = Vec::new();
        let mut occupied: Vec<_> = code
            .links
            .iter()
            .map(|l| (l.start, l.end))
            .chain(code.definitions.iter().map(|d| (d.start, d.end)))
            .collect();
        occupied.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::new();
        for (start, end) in occupied {
            if let Some(last) = merged.last_mut()
                && start <= last.1
            {
                last.1 = last.1.max(end);
            } else {
                merged.push((start, end));
            }
        }
        let mut i = 0;
        while i < chars.len() {
            // Mixed reconstruction embeds exact DEX methods alongside Java.
            // Their instruction words and operands must remain byte-faithful.
            if !xml && (i == 0 || chars[i - 1] == '\n') {
                let line_end = chars[i..]
                    .iter()
                    .position(|c| *c == '\n')
                    .map_or(chars.len(), |n| i + n);
                let line: String = chars[i..line_end].iter().collect();
                if line.trim_start().starts_with(".method ") {
                    i = line_end;
                    while i < chars.len() {
                        i += 1;
                        let end = chars[i..]
                            .iter()
                            .position(|c| *c == '\n')
                            .map_or(chars.len(), |n| i + n);
                        let terminal = chars[i..end].iter().collect::<String>();
                        i = end;
                        if terminal.trim() == ".end method" {
                            break;
                        }
                    }
                    continue;
                }
                if usage::dex_directive(&line) {
                    i = (line_end + 1).min(chars.len());
                    continue;
                }
            }
            if !xml && (chars[i] == '"' || chars[i] == '\'') {
                let quote = chars[i];
                let text_block = quote == '"'
                    && chars.get(i + 1) == Some(&'"')
                    && chars.get(i + 2) == Some(&'"');
                if text_block {
                    i += 3;
                    while i < chars.len() {
                        if chars[i] == '\\' {
                            i = (i + 2).min(chars.len());
                        } else if chars[i] == '"'
                            && chars.get(i + 1) == Some(&'"')
                            && chars.get(i + 2) == Some(&'"')
                        {
                            i += 3;
                            break;
                        } else {
                            i += 1;
                        }
                    }
                    continue;
                }
                i += 1;
                while i < chars.len() {
                    if chars[i] == '\\' {
                        i = (i + 2).min(chars.len());
                    } else if chars[i] == quote {
                        i += 1;
                        break;
                    } else {
                        i += 1;
                    }
                }
                continue;
            }
            if !xml && chars[i] == '/' && i + 1 < chars.len() && matches!(chars[i + 1], '/' | '*') {
                let block = chars[i + 1] == '*';
                i += 2;
                while i < chars.len() {
                    if !block && chars[i] == '\n' {
                        break;
                    }
                    if block && i + 1 < chars.len() && chars[i] == '*' && chars[i + 1] == '/' {
                        i += 2;
                        break;
                    }
                    i += 1;
                }
                continue;
            }
            let start = i;
            let prefix = xml
                && matches!(chars[i], '@' | '?')
                && chars.get(i + 1) == Some(&'0')
                && chars.get(i + 2) == Some(&'x');
            if prefix {
                i += 1;
            }
            if (xml && !prefix)
                || !chars[i].is_ascii_digit()
                || (!prefix
                    && start > 0
                    && (chars[start - 1].is_alphanumeric()
                        || matches!(chars[start - 1], '_' | '.' | '$')))
            {
                i = start + 1;
                continue;
            }
            let number_start = i;
            let hex = chars[i] == '0' && chars.get(i + 1) == Some(&'x');
            if hex {
                i += 2;
            }
            while i < chars.len()
                && if hex {
                    chars[i].is_ascii_hexdigit()
                } else {
                    chars[i].is_ascii_digit()
                }
            {
                i += 1;
            }
            if i < chars.len()
                && (chars[i].is_alphanumeric() || matches!(chars[i], '_' | '.' | '$'))
            {
                continue;
            }
            if let Some(ranges) = references {
                let n = ranges.partition_point(|range| range.end <= start);
                if !ranges
                    .get(n)
                    .is_some_and(|range| range.start <= start && i <= range.end)
                {
                    continue;
                }
            }
            let raw = chars[number_start..i].iter().collect::<String>();
            let id = if hex {
                u32::from_str_radix(&raw[2..], 16)
            } else {
                raw.parse::<u32>()
            };
            let Ok(id) = id else {
                continue;
            };
            let Some(r) = self.entries.get(&id) else {
                // A known resource parameter can name a missing/split resource.
                // Keep its literal and expose the absence on hover, without
                // inventing an R symbol or assigning identity to arbitrary ints.
                if !xml
                    && id >> 24 != 0
                    && (id >> 16) & 255 != 0
                    && (hex || !raw.starts_with('0'))
                    && let Some(kinds) = proven.get(&(start, i))
                {
                    let n = merged.partition_point(|(_, end)| *end <= start);
                    if merged.get(n).is_none_or(|(begin, _)| *begin >= i) {
                        edits.push((start, i, raw, format!("{PREFIX}{id:08x}/unresolved | Unresolved resource\nID {id} / 0x{id:08x}\nExpected type: {}\nNo entry in the loaded APK's resource table", kinds.join(" / "))));
                    }
                }
                continue;
            };
            if !xml
                && !proven
                    .get(&(start, i))
                    .is_some_and(|kinds| kinds.contains(&r.kind.as_str()))
            {
                continue;
            }
            if !xml
                && code.definitions.iter().any(|definition| {
                    definition.kind == "field"
                        && definition.name == r.name
                        && definition.end <= start
                        && chars[definition.end..start]
                            .iter()
                            .collect::<String>()
                            .trim()
                            == "="
                        && code.links.iter().any(|link| {
                            link.start == definition.start
                                && link.end == definition.end
                                && (link.label
                                    == format!("{}.R${}.{}:I", r.package, r.kind, r.name)
                                    || link.label
                                        == format!("{}.R.{}.{}:I", r.package, r.kind, r.name))
                        })
                })
            {
                // An R field defines this value; replacing its initializer
                // would produce a self reference instead of the encoded ID.
                continue;
            }
            let n = merged.partition_point(|(_, end)| *end <= start);
            if merged.get(n).is_some_and(|(begin, _)| *begin < i) {
                continue;
            }
            let replacement = if xml {
                format!(
                    "{}{}:{}/{}",
                    chars[start],
                    escape(&r.package),
                    escape(&r.kind),
                    escape(&r.name)
                )
            } else {
                // ARSC names need not be legal Java identifiers. Preserve the
                // literal rather than inventing a symbol for such entries.
                if !r.package.split('.').all(crate::native_java::identifier)
                    || !crate::native_java::identifier(&r.kind)
                    || !crate::native_java::identifier(&r.name)
                    || (!hex && raw.len() > 1 && raw.starts_with('0'))
                {
                    continue;
                }
                format!("{}.R.{}.{}", r.package, r.kind, r.name)
            };
            edits.push((start, i, replacement, self.label(id).unwrap()));
        }
        if edits.is_empty() {
            return;
        }
        let mut source = String::new();
        let mut last = 0;
        let mut added = Vec::new();
        let mut shifts = Vec::new();
        let mut delta = 0isize;
        for (start, end, text, label) in &edits {
            source.extend(&chars[last..*start]);
            let at = (*start as isize + delta) as usize;
            source.push_str(text);
            added.push(CodeLink {
                start: at,
                end: at + text.chars().count(),
                label: label.clone(),
            });
            delta += text.chars().count() as isize - (*end - *start) as isize;
            shifts.push((*end, delta));
            last = *end;
        }
        source.extend(&chars[last..]);
        let remap = |p: usize| {
            let n = shifts.partition_point(|(end, _)| *end <= p);
            (p as isize + if n == 0 { 0 } else { shifts[n - 1].1 }) as usize
        };
        for l in &mut code.links {
            l.start = remap(l.start);
            l.end = remap(l.end);
        }
        for d in &mut code.definitions {
            d.start = remap(d.start);
            d.end = remap(d.end);
        }
        code.links.extend(added);
        code.links.sort_by_key(|l| l.start);
        code.source = source;
        code.source_hash = source_identity(&code.source);
    }
}

#[cfg(test)]
mod loading_limit_tests {
    use super::*;
    use crate::load_limits::LoadLimits;

    #[test]
    fn merged_resource_index_keeps_profile_budget() {
        let over_standard = || ResourceTable {
            retained_bytes: LoadLimits::Standard.resource_index_bytes() + 1,
            ..Default::default()
        };
        let mut merged = ResourceTable::default();
        assert!(merged.merge_split(over_standard(), "").is_err());
        assert_eq!(merged.retained_bytes, 0);
        merged
            .merge_split_with_limits(over_standard(), "", LoadLimits::Large)
            .unwrap();
        assert!(
            merged
                .merge_split_with_limits(over_standard(), "", LoadLimits::Large)
                .is_err()
        );
        assert_eq!(
            merged.retained_bytes,
            LoadLimits::Standard.resource_index_bytes() + 1
        );
    }

    #[test]
    fn large_table_input_requires_opt_in_and_still_checks_chunk_bounds() {
        // A valid table envelope containing one unknown extension chunk. Its
        // payload exercises the input limit without allocating a decoded index.
        let size = 64 * 1024 * 1024 + 20;
        let mut bytes = vec![0; size];
        bytes[..2].copy_from_slice(&2u16.to_le_bytes());
        bytes[2..4].copy_from_slice(&12u16.to_le_bytes());
        bytes[4..8].copy_from_slice(&(size as u32).to_le_bytes());
        bytes[12..14].copy_from_slice(&0xfffeu16.to_le_bytes());
        bytes[14..16].copy_from_slice(&8u16.to_le_bytes());
        bytes[16..20].copy_from_slice(&((size - 12) as u32).to_le_bytes());
        assert!(
            ResourceTable::parse(&bytes)
                .err()
                .unwrap()
                .to_string()
                .contains("64 MiB")
        );
        assert!(ResourceTable::parse_with_limits(&bytes, LoadLimits::Large).is_ok());
        bytes[16..20].copy_from_slice(&(size as u32).to_le_bytes());
        assert!(
            ResourceTable::parse_with_limits(&bytes, LoadLimits::Large)
                .err()
                .unwrap()
                .to_string()
                .contains("Truncated resource chunk")
        );
    }
}
