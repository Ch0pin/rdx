//! Bounded in-process native project search. Offsets are Unicode scalar indices.
use crate::{
    apk::{Archive, Preview},
    engine::{CodeDefinition, CodeLink, DecompilerEngine, DefinitionNameIndex, NativeEngine},
};
use regex::{Regex, RegexBuilder};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};

mod candidates;
mod compiler_metadata;
#[cfg(test)]
mod latency_tests;
mod streaming;
pub use streaming::{MAX_WORKERS, resolve_workers};

pub const STANDARD_PACKAGES: &[&str] = &[
    "android.*",
    "androidx.*",
    "com.android.*",
    "kotlin.*",
    "kotlinx.*",
    "java.*",
    "javax.*",
    "jdk.*",
    "sun.*",
    "com.sun.*",
    "dalvik.*",
    "libcore.*",
];

pub fn default_excluded_packages() -> Vec<String> {
    STANDARD_PACKAGES.iter().map(|s| (*s).to_owned()).collect()
}

#[derive(Clone, Debug, PartialEq)]
pub struct SearchQuery {
    pub text: String,
    pub package: String,
    pub case_sensitive: bool,
    pub regex: bool,
    pub classes: bool,
    pub methods: bool,
    pub fields: bool,
    pub code: bool,
    pub resources: bool,
    pub comments: bool,
    pub exclude_compiler_metadata: bool,
    pub excluded_packages: Vec<String>,
}
impl Default for SearchQuery {
    fn default() -> Self {
        Self {
            text: String::new(),
            package: String::new(),
            case_sensitive: false,
            regex: false,
            classes: false,
            methods: false,
            fields: false,
            code: true,
            resources: false,
            comments: false,
            exclude_compiler_metadata: false,
            excluded_packages: default_excluded_packages(),
        }
    }
}
/// Only type tokens and constructors represent the class itself. In particular,
/// a field or method owned by the class must not turn into a class-name hit.
pub(crate) fn linked_class(link: &CodeLink) -> Option<&str> {
    let label = link.label.as_str();
    let name = label
        .split_once(".<init>(")
        .map_or(label, |(owner, _)| owner);
    (!name.is_empty() && !name.contains([':', '(', '/', ';', '['])).then_some(name)
}

pub(crate) fn class_alias_query(text: &str) -> bool {
    // Ordinary simple names are already searchable verbatim. A qualified name
    // can be shortened by imports, and invalid identifiers are encoded in Java.
    text.contains('.') || text.starts_with("_rdx_") || !crate::native_java::identifier(text)
}

pub struct CompiledQuery {
    query: SearchQuery,
    matcher: Regex,
    class_aliases: bool,
    display_names: bool,
}
impl CompiledQuery {
    pub fn new(mut query: SearchQuery) -> Result<Self, String> {
        if query.text.is_empty() {
            return Err("Enter search text.".into());
        }
        if query.text.len() > 4096 {
            return Err("Search text is limited to 4096 bytes.".into());
        }
        if !(query.classes
            || query.methods
            || query.fields
            || query.code
            || query.resources
            || query.comments)
        {
            return Err("Select at least one search scope.".into());
        }
        query.package = query.package.trim().trim_end_matches('.').to_owned();
        let pattern = if query.regex {
            query.text.clone()
        } else {
            regex::escape(&query.text)
        };
        let matcher = RegexBuilder::new(&pattern)
            .case_insensitive(!query.case_sensitive)
            .size_limit(2 * 1024 * 1024)
            .dfa_size_limit(2 * 1024 * 1024)
            .build()
            .map_err(|e| format!("Invalid search expression: {e}"))?;
        let class_aliases = query.code && !query.regex && class_alias_query(&query.text);
        Ok(Self {
            query,
            matcher,
            class_aliases,
            display_names: false,
        })
    }

    /// GUI matching and previews use DEX names. Machine-readable snippets
    /// stay exact slices of the exported Java source.
    pub fn with_display_names(mut self) -> Self {
        self.display_names = true;
        self
    }

    pub(crate) fn find_text<'a>(&self, text: &'a str) -> Option<regex::Match<'a>> {
        self.matcher.find(text)
    }
    fn needs_link_aliases(&self) -> bool {
        (self.class_aliases && (!self.display_names || self.query.text.contains('.')))
            || crate::resource_search::query_id(&self.query.text).is_some()
    }

    fn accepts_class(&self, name: &str) -> bool {
        if self
            .query
            .excluded_packages
            .iter()
            .any(|pattern| package_matches(name, pattern))
        {
            return false;
        }
        let package = name.rsplit_once('.').map_or("", |(p, _)| p);
        self.query.package.is_empty()
            || package == self.query.package
            || package
                .strip_prefix(&self.query.package)
                .is_some_and(|suffix| suffix.starts_with('.'))
    }

    fn ordered_classes<'a>(&self, classes: &'a [String]) -> Vec<&'a String> {
        let mut selected: Vec<_> = classes
            .iter()
            .filter(|name| self.accepts_class(name))
            .collect();
        // Code queries naming a class should show that class immediately, rather
        // than wait behind unrelated source generation. This changes order only:
        // every accepted class remains in the exhaustive search.
        selected.sort_by_key(|name| {
            (
                self.query.code && !self.query.regex && !self.exact_class_match(name),
                is_standard_package(name),
            )
        });
        selected
    }

    fn exact_class_match(&self, name: &str) -> bool {
        [name, name.rsplit('.').next().unwrap_or(name)]
            .iter()
            .any(|candidate| {
                self.matcher
                    .find(candidate)
                    .is_some_and(|m| m.start() == 0 && m.end() == candidate.len())
            })
    }
}

pub(crate) fn is_standard_package(name: &str) -> bool {
    STANDARD_PACKAGES
        .iter()
        .any(|pattern| package_matches(name, pattern))
}

fn package_matches(name: &str, pattern: &str) -> bool {
    let root = pattern.strip_suffix(".*").unwrap_or(pattern);
    name.strip_prefix(root)
        .is_some_and(|suffix| suffix.starts_with('.'))
}

pub fn normalize_exclusion(input: &str) -> Option<String> {
    let root = input.trim().strip_suffix(".*").unwrap_or(input.trim());
    if root.len() > 256
        || root.split('.').any(|part| {
            part.is_empty()
                || !part
                    .chars()
                    .all(|c| c.is_alphanumeric() || c == '_' || c == '$')
        })
    {
        return None;
    }
    Some(format!("{root}.*"))
}
#[derive(Clone, Debug, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize)]
pub enum SearchTarget {
    Class(String),
    Resource(usize),
}
#[derive(Debug)]
pub struct SearchDocument {
    pub target: SearchTarget,
    pub name: String,
    pub source: String,
    pub syntax: String,
    pub links: Vec<CodeLink>,
    pub source_hash: Option<String>,
    pub metadata_complete: bool,
}
impl crate::source_text::TextOwner for SearchDocument {
    fn text(&self) -> &str {
        &self.source
    }
    fn heap_bytes(&self) -> usize {
        self.source.capacity()
    }
}
/// Where a hit was found, shared by every hit of one document. Hits do not
/// retain source: opening one reloads it from the session index, or renders
/// the class again when the index holds no record. `retained` keeps the source
/// only for results whose documents never reach the index, such as usage scans.
#[derive(Debug)]
pub struct HitOrigin {
    pub target: SearchTarget,
    pub name: String,
    pub syntax: String,
    pub source_hash: Option<String>,
    pub retained: Option<Arc<SearchDocument>>,
}
impl HitOrigin {
    fn describe(document: &SearchDocument, retained: Option<Arc<SearchDocument>>) -> Arc<Self> {
        Arc::new(Self {
            target: document.target.clone(),
            name: document.name.clone(),
            syntax: document.syntax.clone(),
            source_hash: document.source_hash.clone(),
            retained,
        })
    }
    /// An indexed document: the hit reloads its source when opened.
    pub fn indexed(document: &SearchDocument) -> Arc<Self> {
        Self::describe(document, None)
    }
    /// A document outside the session index: the hit keeps its source.
    pub fn retaining(document: Arc<SearchDocument>) -> Arc<Self> {
        Self::describe(&document, Some(document.clone()))
    }
}
#[derive(Clone)]
pub struct SearchHit {
    pub origin: Arc<HitOrigin>,
    pub start: usize,
    pub end: usize,
    pub line: usize,
    pub kind: String,
    /// The enclosing declaration the way jadx names result nodes:
    /// `pkg.Class.method(Params) Return`, `pkg.Class.field Type`, or the
    /// class alone outside every member.
    pub node: String,
    pub preview: String,
    /// UTF-8 byte range of this hit within the bounded preview.
    pub preview_match: std::ops::Range<usize>,
}
impl SearchHit {
    /// The result-list node: the enclosing declaration, else `class:line`.
    pub fn title(&self) -> String {
        if self.node.is_empty() {
            format!("{}:{}", self.origin.name, self.line)
        } else {
            self.node.clone()
        }
    }
}
/// Shared by Code search and Find Usages. Keep the hit itself in engine
/// coordinates, converting only the visible preview and its byte highlight.
#[derive(Default)]
pub struct ResultPreviews {
    projected: Option<(String, crate::native_java::class_display::ClassNames)>,
    byte: usize,
    scalar: usize,
    row: usize,
}
impl ResultPreviews {
    pub fn new(doc: &SearchDocument, display_names: bool) -> Self {
        Self::with_plan(doc, display_names, None)
    }

    fn with_plan(doc: &SearchDocument, display_names: bool, plan: Option<&[u8]>) -> Self {
        use crate::native_java::class_display::ClassNames;
        let projected = if display_names && matches!(doc.target, SearchTarget::Class(_)) {
            plan.and_then(|data| ClassNames::replay(&doc.source, data))
                .or_else(|| ClassNames::project(&doc.source, &doc.links))
        } else {
            None
        };
        Self {
            projected,
            ..Self::default()
        }
    }

    /// Calls follow the source order, including repeated hits on a line.
    pub fn at(
        &mut self,
        source: &str,
        row_start: usize,
        byte: usize,
        range: std::ops::Range<usize>,
    ) -> (String, std::ops::Range<usize>) {
        let (source, row_start, byte, len) = if let Some((text, names)) = &self.projected {
            let shown = names.display_range(range);
            if shown.start < self.scalar {
                self.byte = 0;
                self.scalar = 0;
                self.row = 0;
            }
            let delta = text[self.byte..]
                .char_indices()
                .nth(shown.start - self.scalar)
                .map_or(text.len() - self.byte, |(i, _)| i);
            if let Some(i) = text[self.byte..self.byte + delta].rfind('\n') {
                self.row = self.byte + i + 1;
            }
            self.byte += delta;
            self.scalar = shown.start;
            (text.as_str(), self.row, self.byte, shown.len())
        } else {
            (source, row_start, byte, range.len())
        };
        let before: Vec<char> = source[row_start..byte].chars().rev().take(61).collect();
        let mut preview = String::new();
        if before.len() > 60 {
            preview.push('…');
        }
        preview.extend(before.iter().take(60).rev());
        let mut preview = preview.trim_start().to_owned();
        let match_start = preview.len();
        let tail: String = source[byte..]
            .chars()
            .take_while(|c| *c != '\n')
            .take(180)
            .collect();
        let match_end = match_start + tail.char_indices().nth(len).map_or(tail.len(), |(i, _)| i);
        preview.push_str(&tail);
        (preview, match_start..match_end)
    }
}

pub enum SearchUpdate {
    Batch(Vec<SearchHit>),
    Progress {
        scanned: usize,
        total: usize,
        hits: usize,
        skipped: usize,
    },
}
#[derive(Default)]
pub struct SearchSummary {
    pub scanned: usize,
    pub total: usize,
    pub hits: usize,
    pub skipped: usize,
    pub cancelled: bool,
    /// The scan stopped at the result limit with work remaining.
    pub limited: bool,
    /// Where a limited scan continues; `None` once the scan ran to the end.
    pub resume: Option<SearchResume>,
    pub errors: Vec<String>,
    pub error_count: usize,
    /// Numeric source-page position; avoids copying all remaining class names.
    pub page_position: usize,
    pub page_source_offset: usize,
    pub time_budget: bool,
}

/// Where a scan stopped at the result limit, so a later run continues from
/// there instead of starting over.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SearchResume {
    /// Remaining classes: fixed prefix, unranked range, then deferred sources.
    /// The first class may already have reported some of its matches.
    pub classes: Vec<String>,
    /// Only this range still needs DEX hints. Preserve the prefix (including
    /// any partially reported class) and never re-rank the deferred tail.
    pub pending_rank: Option<std::ops::Range<usize>>,
    /// Matches of the first remaining document that were already reported.
    pub skip: usize,
    /// Scalar position of the next hit inside that document. Zero keeps
    /// count-based continuations usable when two matches share a start.
    pub source_from: usize,
    /// Archive entry position where the resource pass continues, when
    /// resources are in scope.
    pub resources_from: Option<usize>,
}

// The matcher retains one extra hit. Seek only across a strict boundary;
// coincident starts still require the number already reported.
fn next_hit_start(hits: &[SearchHit], room: usize) -> usize {
    if room > 0 && hits[room].start > hits[room - 1].start {
        hits[room].start
    } else {
        0
    }
}

/// Scan parameters beyond the query.
#[derive(Clone, Debug, Default)]
pub struct ScanOptions {
    /// Requested render workers; `0` chooses automatically.
    pub workers: usize,
    /// Matches to report before the scan stops; `0` is unlimited.
    pub limit: usize,
    /// Continue a stopped scan instead of starting over.
    pub resume: Option<SearchResume>,
}

/// Search a deterministic class slice through the same worker/cache pipeline as GUI.
/// MCP keeps no additional persistent source memory tier.
#[allow(clippy::too_many_arguments)]
pub(crate) fn source_page(
    engine: &mut NativeEngine,
    classes: &[&String],
    query: &CompiledQuery,
    cancel: &AtomicBool,
    limit: usize,
    source_from: usize,
    deadline: std::time::Instant,
    emit: &mut impl FnMut(SearchUpdate),
) -> SearchSummary {
    let mut cache = SearchCache::default();
    cache.attach(engine, false);
    streaming::run_page(
        engine,
        &mut cache,
        classes,
        query,
        cancel,
        emit,
        &mut |_, _| {},
        resolve_workers(0).min(4),
        limit,
        None,
        None,
        Some(streaming::PageControl {
            source_from,
            deadline,
        }),
    )
}

/// Resource preview/decode rules and query-independent snapshots shared with GUI.
pub(crate) fn source_resource(
    engine: &mut NativeEngine,
    scan: &mut ResourceScan<'_>,
    entry: &crate::apk::Entry,
    query: &CompiledQuery,
    cancel: &AtomicBool,
    remaining: usize,
    source_from: usize,
) -> Result<(Vec<SearchHit>, bool, Option<String>), String> {
    let index = engine.search_index();
    let key = SearchTarget::Resource(entry.index);
    let _claim = index
        .claim(key.clone(), || cancel.load(Ordering::Relaxed))
        .ok_or("Search cancelled")?;
    let value = if let Some(value) = index.load(&key) {
        value
    } else {
        let value = resource_document(engine, scan, entry)?.map(|(document, definitions, note)| {
            (
                Arc::new(document),
                Arc::new(definitions),
                note,
                DisplayPlan::new(),
            )
        });
        if cancel.load(Ordering::Relaxed) {
            return Err("Search cancelled".into());
        }
        index.insert(key, &value);
        value
    };
    match value {
        None => Ok((Vec::new(), true, None)),
        Some((document, definitions, note, plan)) => {
            if source_from > document.source.chars().count() {
                return Err("Invalid source_offset".into());
            }
            Ok((
                matches_after_until(
                    document,
                    plan.get().map(AsRef::as_ref),
                    &definitions,
                    query,
                    remaining,
                    source_from,
                    &|| cancel.load(Ordering::Relaxed),
                ),
                false,
                note,
            ))
        }
    }
}

/// Exclusive byte end and whether the Java token is a comment (otherwise a literal).
pub fn protected_end(bytes: &[u8], start: usize) -> Option<(usize, bool)> {
    let tail = bytes.get(start..)?;
    let delimiter = match *tail.first()? {
        b'/' if tail.starts_with(b"//") => {
            return Some((
                start + tail.iter().position(|&b| b == b'\n').unwrap_or(tail.len()),
                true,
            ));
        }
        b'/' if tail.starts_with(b"/*") => {
            return Some((
                tail[2..]
                    .windows(2)
                    .position(|pair| pair == b"*/")
                    .map_or(bytes.len(), |offset| start + offset + 4),
                true,
            ));
        }
        b'"' if tail.starts_with(b"\"\"\"") => &tail[..3],
        b'"' | b'\'' => &tail[..1],
        _ => return None,
    };
    let mut i = start + delimiter.len();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            i = (i + 2).min(bytes.len());
        } else if bytes[i..].starts_with(delimiter) {
            return Some((i + delimiter.len(), false));
        } else {
            i += 1;
        }
    }
    Some((bytes.len(), false))
}

// Java lexical comments; strings, characters and text blocks shield comment markers.
fn comments(source: &str) -> Vec<(usize, usize)> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if let Some((end, comment)) = protected_end(bytes, i) {
            if comment {
                out.push((i, end));
            }
            i = end;
        } else {
            i += 1;
        }
    }
    out
}

/// Member declarations in source order with the node label each one shows.
pub fn member_nodes(
    document: &SearchDocument,
    definitions: &[CodeDefinition],
) -> Vec<(usize, String)> {
    let members: Vec<_> = definitions
        .iter()
        .filter(|d| matches!(d.kind.as_str(), "method" | "field"))
        .collect();
    if members.is_empty() {
        return Vec::new();
    }
    let starts: HashSet<usize> = members.iter().map(|d| d.start).collect();
    let mut labels = HashMap::new();
    for link in &document.links {
        if starts.contains(&link.start) {
            labels.entry(link.start).or_insert(link.label.as_str());
        }
    }
    let mut nodes: Vec<_> = members
        .into_iter()
        .map(|d| {
            let label = labels.get(&d.start).map_or_else(
                || format!("{}.{}", document.name, d.name),
                |label| member_node(label),
            );
            (d.start, label)
        })
        .collect();
    nodes.sort_by_key(|(start, _)| *start);
    nodes
}

/// `pkg.Class.method(Ljava/lang/String;I)V` → `pkg.Class.method(String, int) void`;
/// `pkg.Class.field:Ljava/lang/String;` → `pkg.Class.field String`.
pub fn member_node(label: &str) -> String {
    if let Some((head, rest)) = label.split_once('(')
        && let Some((parameters, ret)) = rest.rsplit_once(')')
    {
        let parameters: Vec<_> = descriptors(parameters)
            .into_iter()
            .map(simple_type)
            .collect();
        return format!("{head}({}) {}", parameters.join(", "), simple_type(ret));
    }
    match label.rsplit_once(':') {
        Some((head, ty)) => format!("{head} {}", simple_type(ty)),
        None => label.to_owned(),
    }
}

/// Splits a DEX parameter list into its type descriptors.
fn descriptors(mut list: &str) -> Vec<&str> {
    let mut out = Vec::new();
    while !list.is_empty() {
        let dimensions = list.bytes().take_while(|b| *b == b'[').count();
        let end = match list.as_bytes().get(dimensions) {
            Some(b'L') => list[dimensions..]
                .find(';')
                .map_or(list.len(), |i| dimensions + i + 1),
            Some(_) => dimensions + 1,
            None => list.len(),
        };
        let end = if list.is_char_boundary(end) {
            end
        } else {
            list.len()
        };
        out.push(&list[..end]);
        list = &list[end..];
    }
    out
}

/// The simple Java name of one descriptor: `[Ljava/lang/String;` → `String[]`.
fn simple_type(descriptor: &str) -> String {
    let dimensions = descriptor.bytes().take_while(|b| *b == b'[').count();
    let base = &descriptor[dimensions..];
    let name = match base {
        "V" => "void",
        "Z" => "boolean",
        "B" => "byte",
        "S" => "short",
        "C" => "char",
        "I" => "int",
        "J" => "long",
        "F" => "float",
        "D" => "double",
        _ => base
            .strip_prefix('L')
            .and_then(|class| class.strip_suffix(';'))
            .map_or(base, |class| {
                class.rsplit(['/', '.']).next().unwrap_or(class)
            }),
    };
    format!("{name}{}", "[]".repeat(dimensions))
}

/// The member declared before the hit, or the one declared on the hit's own row.
pub fn enclosing_node(nodes: &[(usize, String)], start: usize, rest: &str, class: &str) -> String {
    let next = nodes.partition_point(|(member, _)| *member <= start);
    let same_row = nodes
        .get(next)
        .filter(|(member, _)| member - start <= 512)
        .is_some_and(|(member, _)| !rest.chars().take(member - start).any(|c| c == '\n'));
    let index = if same_row {
        Some(next)
    } else {
        next.checked_sub(1)
    };
    index.map_or_else(|| class.to_owned(), |index| nodes[index].1.clone())
}

#[cfg(test)]
fn matches(
    document: Arc<SearchDocument>,
    definitions: &[CodeDefinition],
    query: &CompiledQuery,
    remaining: usize,
) -> Vec<SearchHit> {
    matches_after(document, definitions, query, remaining, 0)
}

#[cfg(test)]
fn matches_after(
    document: Arc<SearchDocument>,
    definitions: &[CodeDefinition],
    query: &CompiledQuery,
    remaining: usize,
    source_from: usize,
) -> Vec<SearchHit> {
    matches_after_until(
        document,
        None,
        definitions,
        query,
        remaining,
        source_from,
        &|| false,
    )
}

fn matches_after_until(
    document: Arc<SearchDocument>,
    plan: Option<&[u8]>,
    definitions: &[CodeDefinition],
    query: &CompiledQuery,
    remaining: usize,
    source_from: usize,
    cancelled: &impl Fn() -> bool,
) -> Vec<SearchHit> {
    if remaining == 0 || cancelled() {
        return Vec::new();
    }
    let source = &document.source;
    // Search the exact spelling used by the editor. Only the match boundaries
    // are converted back, so jumps, limits and cursors keep engine coordinates.
    let mut previews = ResultPreviews::with_plan(&document, query.display_names, plan);
    let (visible, names) = previews
        .projected
        .as_ref()
        .map_or((source.as_str(), None), |(text, names)| {
            (text.as_str(), Some(names))
        });
    // When the simple name is already in visible text the literal matcher
    // finds it. Only a qualified query needs to inspect shortened type links.
    let class_links = query.class_aliases
        && (!query.display_names || query.query.text.contains('.'))
        && !document.links.is_empty();
    let char_count = if definitions.is_empty()
        && !class_links
        && crate::resource_search::query_id(&query.query.text).is_none()
    {
        0
    } else {
        let (mut from, mut count) = (0, 0);
        while from < source.len() {
            if cancelled() {
                return Vec::new();
            }
            let mut end = (from + 65536).min(source.len());
            while !source.is_char_boundary(end) {
                end -= 1;
            }
            count += source[from..end].chars().count();
            from = end;
        }
        count
    };
    let mut found = BTreeMap::<(usize, usize), String>::new();
    for (index, d) in definitions.iter().enumerate() {
        if index % 256 == 0 && cancelled() {
            return Vec::new();
        }
        let selected = match d.kind.as_str() {
            "class" => {
                query.query.classes || (query.class_aliases && query.exact_class_match(&d.name))
            }
            "method" => query.query.methods,
            "field" => query.query.fields,
            _ => false,
        };
        if selected
            && d.start >= source_from
            && d.start < d.end
            && d.end <= char_count
            && query.matcher.is_match(&d.name)
        {
            let kind = if d.kind == "class" && !query.query.classes {
                "code"
            } else {
                &d.kind
            };
            found.insert((d.start, d.end), kind.to_owned());
            if found.len() > remaining {
                found.pop_last();
            }
        }
    }
    let is_resource = matches!(document.target, SearchTarget::Resource(_));
    let filter_metadata = query.query.exclude_compiler_metadata && !is_resource;
    let mut lazy_metadata = None;
    if query.query.code && !query.query.regex && !is_resource {
        let mut alias_metadata = None;
        let resource_id = crate::resource_search::query_id(&query.query.text);
        for (index, link) in document.links.iter().enumerate() {
            if !class_links && resource_id.is_none() {
                break;
            }
            if index % 256 == 0 && cancelled() {
                return Vec::new();
            }
            let range = link.start..link.end;
            if range.start < source_from || range.is_empty() || range.end > char_count {
                continue;
            }
            let is_resource_alias =
                resource_id.is_some() && crate::resource_search::link_id(link) == resource_id;
            if !(is_resource_alias
                || (class_links
                    && linked_class(link).is_some_and(|name| query.exact_class_match(name))
                    && !names.is_some_and(|map| map.hidden_header_label(link.start))))
            {
                continue;
            }
            if filter_metadata {
                let spans = alias_metadata.get_or_insert_with(|| {
                    let metadata = lazy_metadata
                        .get_or_insert_with(|| compiler_metadata::ranges(visible, cancelled));
                    compiler_metadata::char_ranges(visible, metadata)
                });
                let shown =
                    names.map_or_else(|| range.clone(), |map| map.display_range(range.clone()));
                let next = spans.partition_point(|span| span.end <= shown.start);
                if spans.get(next).is_some_and(|span| span.start < shown.end) {
                    continue;
                }
            }
            found
                .entry((range.start, range.end))
                .or_insert_with(|| "code".into());
            if found.len() > remaining {
                found.pop_last();
            }
        }
    }
    if is_resource || query.query.code || query.query.comments {
        let source = visible;
        // Definition and alias ranges in order. Regex matches arrive ascending
        // and never overlap each other, so one cursor over the earlier ranges
        // finds every overlap in linear time.
        let earlier: Vec<(usize, usize)> = found.keys().copied().collect();
        let mut earlier_index = 0;
        let mut lazy_spans = None;
        let all_text = is_resource || (query.query.code && query.query.comments);
        let mut span_index = 0;
        let mut metadata_index = 0;
        // The GUI knows the start of the next unreported hit. Seek there
        // without slicing the haystack: regex anchors and word boundaries
        // still see the complete text. MCP accepts arbitrary source offsets,
        // which retain their original full-document filtering semantics.
        let mut char_cursor = if query.display_names && source_from > 0 {
            names.map_or(source_from, |map| map.display(source_from))
        } else {
            0
        };
        let mut byte_cursor = source
            .char_indices()
            .nth(char_cursor)
            .map_or(source.len(), |(i, _)| i);
        let mut matches = query.matcher.find_iter(source);
        let mut restart_at = (char_cursor != 0).then_some(byte_cursor);
        for index in 0usize.. {
            if index % 256 == 0 && cancelled() {
                return Vec::new();
            }
            let Some(m) =
                restart_at.map_or_else(|| matches.next(), |at| query.matcher.find_at(source, at))
            else {
                break;
            };
            if restart_at.is_some() {
                let end = m.end();
                restart_at = Some(if m.is_empty() {
                    let Some(next) = source[end..].chars().next() else {
                        break;
                    };
                    end + next.len_utf8()
                } else {
                    end
                });
            }
            if m.is_empty() {
                continue;
            }
            if filter_metadata {
                let spans = lazy_metadata
                    .get_or_insert_with(|| compiler_metadata::ranges(visible, cancelled));
                while metadata_index < spans.len() && spans[metadata_index].end <= m.start() {
                    metadata_index += 1;
                }
                if let Some(span) = spans.get(metadata_index)
                    && span.start < m.end()
                {
                    // Skip matches inside the payload and retry code after it
                    // when a regex consumed both. Keep full-source anchors.
                    restart_at = Some(span.end);
                    continue;
                }
            }
            let spans = lazy_spans.get_or_insert_with(|| {
                if all_text {
                    Vec::new()
                } else {
                    comments(source)
                }
            });
            while span_index < spans.len() && spans[span_index].1 <= m.start() {
                span_index += 1;
            }
            let in_comment = spans
                .get(span_index)
                .is_some_and(|&(start, end)| start <= m.start() && m.end() <= end);
            let overlaps_comment = spans
                .get(span_index)
                .is_some_and(|&(start, end)| start < m.end() && end > m.start());
            if !(all_text
                || (query.query.comments && in_comment)
                || (query.query.code && !overlaps_comment))
            {
                continue;
            }
            char_cursor += source[byte_cursor..m.start()].chars().count();
            let shown_start = char_cursor;
            char_cursor += m.as_str().chars().count();
            byte_cursor = m.end();
            let (start, end) = names.map_or((shown_start, char_cursor), |map| {
                (map.original(shown_start), map.original(char_cursor))
            });
            if start < source_from {
                continue;
            }
            if found.len() >= remaining
                && found
                    .last_key_value()
                    .is_some_and(|(&(last, _), _)| start > last)
            {
                break;
            }
            while earlier_index < earlier.len() && earlier[earlier_index].1 <= start {
                earlier_index += 1;
            }
            if earlier
                .get(earlier_index)
                .is_some_and(|&(first, _)| first < end)
            {
                continue;
            }
            found.insert(
                (start, end),
                if is_resource {
                    "resource"
                } else if in_comment {
                    "comment"
                } else {
                    "code"
                }
                .into(),
            );
            if found.len() > remaining {
                found.pop_last();
            }
        }
    }
    if cancelled() {
        return Vec::new();
    }
    let origin = HitOrigin::indexed(&document);
    let nodes = if found.is_empty() {
        Vec::new()
    } else {
        member_nodes(&document, definitions)
    };
    let (mut byte_cursor, mut char_cursor, mut line, mut row_start) = (0, 0, 1, 0);
    found
        .into_iter()
        .map(|((start, end), kind)| {
            let byte = byte_cursor
                + source[byte_cursor..]
                    .char_indices()
                    .nth(start - char_cursor)
                    .map_or(source.len() - byte_cursor, |(i, _)| i);
            for (i, _) in source[byte_cursor..byte].match_indices('\n') {
                line += 1;
                row_start = byte_cursor + i + 1;
            }
            byte_cursor = byte;
            char_cursor = start;
            let node = enclosing_node(&nodes, start, &source[byte..], &document.name);
            let (preview, preview_match) = previews.at(source, row_start, byte, start..end);
            SearchHit {
                origin: origin.clone(),
                start,
                end,
                line,
                kind,
                node,
                preview,
                preview_match,
            }
        })
        .collect()
}

// Render workers fill this slot during filter construction, before the
// result enters the bounded queue or memory cache. Snapshots can lack it.
type DisplayPlan = std::sync::OnceLock<Arc<[u8]>>;
pub(crate) type CachedValue = Option<(
    Arc<SearchDocument>,
    Arc<Vec<CodeDefinition>>,
    Option<String>,
    DisplayPlan,
)>;

/// Query-independent snapshots, invalidated whenever the caller's project generation changes.
/// Stop admission at capacity rather than evicting the entire cache on each sequential scan.
pub struct SearchCache {
    project_id: Option<u64>,
    entries: HashMap<SearchTarget, CachedValue>,
    bytes: usize,
    budget: usize,
    pub hits: usize,
    pub disk_hits: usize,
    pub index_rejections: usize,
    pub source_fetches: usize,
    disk: crate::search_index::SharedIndex,
    legacy: bool,
}
impl Default for SearchCache {
    fn default() -> Self {
        Self {
            project_id: None,
            entries: HashMap::new(),
            bytes: 0,
            budget: 64 * 1024 * 1024,
            hits: 0,
            disk_hits: 0,
            index_rejections: 0,
            source_fetches: 0,
            disk: crate::search_index::SharedIndex::default(),
            legacy: false,
        }
    }
}
impl SearchCache {
    pub fn legacy_for_benchmark() -> Self {
        Self {
            legacy: true,
            ..Self::default()
        }
    }
    /// Start a fresh index whenever the project changes, sized so that every
    /// class of the project can stay indexed for the rest of the session.
    pub fn reset(&mut self, project_id: u64, classes: usize) {
        if self.project_id != Some(project_id) {
            self.entries.clear();
            self.disk = crate::search_index::SharedIndex::for_project(classes);
            self.disk_hits = 0;
            self.index_rejections = 0;
            self.source_fetches = 0;
            self.bytes = 0;
            self.hits = 0;
            self.project_id = Some(project_id);
        }
    }
    pub(crate) fn attach(&mut self, engine: &NativeEngine, memory: bool) {
        let shared = engine.search_index();
        if !self.disk.same(&shared) {
            self.entries.clear();
            self.bytes = 0;
            self.disk = shared;
        }
        if !memory {
            self.budget = 0;
        }
    }

    fn get(&mut self, key: &SearchTarget) -> Option<CachedValue> {
        let entry = self.entries.get(key).cloned();
        if entry.is_some() {
            self.hits += 1;
        }
        entry
    }
    /// Memory tier first, then the disk index; counts a disk hit when a record loads.
    fn lookup(&mut self, key: &SearchTarget) -> Option<CachedValue> {
        self.lookup_for(key, false)
    }

    fn lookup_for(&mut self, key: &SearchTarget, matching: bool) -> Option<CachedValue> {
        self.get(key).or_else(|| {
            let value = if matching {
                self.disk.load_for_matching(key)
            } else {
                self.disk.load(key)
            };
            if value.is_some() {
                self.disk_hits += 1;
            }
            value
        })
    }
    fn remove(&mut self, key: &SearchTarget) {
        if let Some(value) = self.entries.remove(key) {
            self.bytes = self.bytes.saturating_sub(cached_cost(key, &value));
        }
    }
    fn insert(&mut self, key: SearchTarget, value: CachedValue) {
        if !self.legacy {
            self.disk.insert(key.clone(), &value);
        }
        self.insert_memory(key, value);
    }

    fn insert_prepared(
        &mut self,
        key: SearchTarget,
        value: CachedValue,
        prepared: Option<crate::search_index::PreparedEntry>,
    ) {
        if !self.legacy
            && let Some(prepared) = prepared
        {
            self.disk.insert_prepared(key.clone(), prepared);
        }
        self.insert_memory(key, value);
    }

    fn insert_memory(&mut self, key: SearchTarget, value: CachedValue) {
        let cost = cached_cost(&key, &value);
        if self.entries.len() < 10_000
            && self.bytes.saturating_add(cost) <= self.budget
            && !self.entries.contains_key(&key)
        {
            self.bytes += cost;
            self.entries.insert(key, value);
        }
    }

    fn contains(&self, key: &SearchTarget) -> bool {
        self.entries.contains_key(key) || self.disk.contains(key)
    }

    pub fn index_stats(&self) -> (usize, usize, usize, usize) {
        self.disk.stats()
    }

    fn prefetch_sources(
        &mut self,
        engine: &mut NativeEngine,
        names: &[String],
    ) -> anyhow::Result<HashMap<String, Result<CachedValue, String>>> {
        let batch = engine.decompile_sources(names)?;
        self.source_fetches += batch.items.len();
        let mut ready = HashMap::new();
        for item in batch.items {
            let name = item.class;
            let result = match item.code {
                Some(code) => {
                    let key = SearchTarget::Class(name.clone());
                    let document = Arc::new(SearchDocument {
                        target: key.clone(),
                        name: name.clone(),
                        source: code.source,
                        syntax: "java".into(),
                        links: Vec::new(),
                        source_hash: Some(code.source_hash),
                        metadata_complete: false,
                    });
                    let value = Some((document, Arc::new(Vec::new()), None, DisplayPlan::new()));
                    // Preserve completed work even if a query is cancelled before
                    // every prefetched document is scanned.
                    self.insert(key, value.clone());
                    Ok(value)
                }
                None => Err(format!(
                    "{name}: {}",
                    item.error.unwrap_or_else(|| "Missing batch source".into())
                )),
            };
            ready.insert(name, result);
        }
        // Deferred (oversized) documents retain the ordinary single-source path.
        Ok(ready)
    }
}

fn cached_cost(key: &SearchTarget, value: &CachedValue) -> usize {
    128 + match &key {
        SearchTarget::Class(name) => name.len(),
        _ => 0,
    } + value.as_ref().map_or(0, |(doc, defs, note, plan)| {
        plan.get().map_or(0, |p| p.len())
            + doc.source.len()
            + doc.name.len()
            + doc.syntax.len()
            + doc.source_hash.as_ref().map_or(0, String::len)
            + doc
                .links
                .iter()
                .map(|l| std::mem::size_of::<CodeLink>() + l.label.len())
                .sum::<usize>()
            + defs
                .iter()
                .map(|d| std::mem::size_of::<CodeDefinition>() + d.kind.len() + d.name.len())
                .sum::<usize>()
            + note.as_ref().map_or(0, String::len)
    })
}

// Queue admission charges owned capacities; the cache's historical logical-size
// accounting is kept separate. Shared Arcs are conservatively charged per result.
fn queued_cost(key: &SearchTarget, value: &CachedValue) -> usize {
    128usize
        .saturating_add(match key {
            SearchTarget::Class(name) => name.capacity(),
            _ => 0,
        })
        .saturating_add(value.as_ref().map_or(0, |(doc, defs, note, plan)| {
            doc.source
                .capacity()
                .saturating_add(plan.get().map_or(0, |p| p.len()))
                .saturating_add(doc.name.capacity())
                .saturating_add(doc.syntax.capacity())
                .saturating_add(doc.source_hash.as_ref().map_or(0, String::capacity))
                .saturating_add(
                    doc.links
                        .capacity()
                        .saturating_mul(std::mem::size_of::<CodeLink>()),
                )
                .saturating_add(
                    doc.links
                        .iter()
                        .map(|link| link.label.capacity())
                        .sum::<usize>(),
                )
                .saturating_add(
                    defs.capacity()
                        .saturating_mul(std::mem::size_of::<CodeDefinition>()),
                )
                .saturating_add(
                    defs.iter()
                        .map(|def| def.kind.capacity() + def.name.capacity())
                        .sum::<usize>(),
                )
                .saturating_add(note.as_ref().map_or(0, String::capacity))
        }))
}

type LoadedDocument = Result<Option<(SearchDocument, Vec<CodeDefinition>, Option<String>)>, String>;

// Retry page overflows one owner at a time; only genuinely oversized owners fall back.
fn definition_candidates(
    names: &[String],
    query: &CompiledQuery,
    cancel: &AtomicBool,
    mut lookup: impl FnMut(&[String]) -> anyhow::Result<DefinitionNameIndex>,
) -> anyhow::Result<HashSet<String>> {
    let mut pending = vec![names.to_vec()];
    let mut candidates = HashSet::new();
    while let Some(page) = pending.pop() {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        let index = lookup(&page)?;
        if page.len() > 1 {
            pending.extend(index.unindexed_classes.into_iter().map(|name| vec![name]));
        } else {
            candidates.extend(index.unindexed_classes);
        }
        candidates.extend(
            index
                .entries
                .into_iter()
                .filter(|definition| {
                    let scope = match definition.kind.as_str() {
                        "class" => query.query.classes,
                        "method" => query.query.methods,
                        "field" => query.query.fields,
                        _ => false,
                    };
                    scope && query.matcher.is_match(&definition.name)
                })
                .map(|definition| definition.class),
        );
    }
    Ok(candidates)
}

/// One reader per GUI scan or MCP page. Reopening ZipArchive for every XML
/// file would repeatedly parse the entire central directory of a large APK.
pub(crate) struct ResourceScan<'a> {
    archive: &'a Archive,
    reader: Option<crate::package_container::ResourceReader<'a>>,
}

impl<'a> ResourceScan<'a> {
    pub(crate) fn new(archive: &'a Archive) -> Self {
        Self {
            archive,
            reader: archive.resource_reader(),
        }
    }

    fn preview(
        &mut self,
        engine: &mut NativeEngine,
        entry: &crate::apk::Entry,
    ) -> anyhow::Result<Preview> {
        let xml = entry.path == "AndroidManifest.xml"
            || (entry.path.starts_with("res/") && entry.path.ends_with(".xml"));
        if !xml && entry.size > crate::apk::MAX_PREVIEW_BYTES {
            anyhow::bail!(
                "Resource text coverage incomplete: entry is {} bytes, exceeding the {}-byte archive preview limit",
                entry.size,
                crate::apk::MAX_PREVIEW_BYTES
            );
        }
        let text = if let Some(reader) = &mut self.reader {
            let limit = if xml {
                crate::native_resources::MAX_XML_BYTES as u64
            } else {
                crate::apk::MAX_PREVIEW_BYTES
            };
            let bytes = reader.read_path(&entry.path, limit)?;
            if !xml {
                return crate::apk::preview_bytes(&entry.path, &bytes);
            }
            // Match NativeEngine::read_resource, including application attribute
            // names. Reuse these bytes for the plain-text fallback as well.
            match crate::native_resources::decode_with_attribute_resolver(&bytes, &|id| {
                engine
                    .resource_table()
                    .entries
                    .get(&id)
                    .filter(|r| r.kind == "attr")
                    .map(|r| r.name.as_str())
            }) {
                Ok((text, _)) => text,
                Err(error) => {
                    if entry.size <= crate::apk::MAX_PREVIEW_BYTES
                        && let Ok(preview @ Preview::Text { .. }) =
                            crate::apk::preview_bytes(&entry.path, &bytes)
                    {
                        return Ok(preview);
                    }
                    return Err(error);
                }
            }
        } else if xml {
            match engine.read_resource(&entry.path) {
                Ok(text) => text,
                Err(error) => match self.archive.preview(entry.index) {
                    Ok(preview @ Preview::Text { .. }) => return Ok(preview),
                    _ => return Err(error),
                },
            }
        } else {
            return self.archive.preview(entry.index);
        };
        Ok(Preview::Text {
            text,
            syntax: "xml".into(),
            note: None,
        })
    }
}

/// Text preview of one archive entry as a search document; `None` for binary entries.
fn resource_document(
    engine: &mut NativeEngine,
    scan: &mut ResourceScan<'_>,
    entry: &crate::apk::Entry,
) -> LoadedDocument {
    if is_binary_path(&entry.path) {
        return Ok(None);
    }
    // Oversized .spo assets may be binary libraries. Skip only a confirmed
    // binary prefix, keeping UTF-16 and uncertain/text files in coverage.
    if entry.size > crate::apk::MAX_PREVIEW_BYTES
        && entry
            .path
            .rsplit_once('.')
            .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("spo"))
    {
        let bytes = scan
            .archive
            .preview_prefix(entry)
            .map_err(|e| format!("{}: {e}", entry.path))?;
        if !bytes.starts_with(&[0xff, 0xfe])
            && !bytes.starts_with(&[0xfe, 0xff])
            && bytes.contains(&0)
        {
            return Ok(None);
        }
    }
    scan.preview(engine, entry)
        .and_then(|preview| match preview {
            Preview::Text { text, syntax, note } => Ok(Some((
                SearchDocument {
                    target: SearchTarget::Resource(entry.index),
                    name: entry.path.clone(),
                    source: text,
                    syntax,
                    links: Vec::new(),
                    source_hash: None,
                    metadata_complete: true,
                },
                Vec::new(),
                note,
            ))),
            Preview::Binary { note, .. }
                if note.starts_with("Cannot decode compiled Android XML:") =>
            {
                Err(anyhow::anyhow!("Resource text coverage incomplete: {note}"))
            }
            _ => Ok(None),
        })
        .map_err(|e| format!("{}: {e}", entry.path))
}

/// Source for opening a hit: the session index first, then a fresh render.
/// A rendered fallback joins the index so the next open is a lookup.
pub fn hit_source(
    engine: &mut NativeEngine,
    cache: &mut SearchCache,
    archive: Option<&Archive>,
    origin: &HitOrigin,
) -> Result<Arc<SearchDocument>, String> {
    if let Some(document) = &origin.retained {
        return Ok(document.clone());
    }
    if let Some(Some((document, _, _, _))) = cache.lookup(&origin.target) {
        return Ok(document);
    }
    let loaded = match &origin.target {
        SearchTarget::Class(name) => engine
            .decompile_for_search(name)
            .map(|code| {
                Some((
                    SearchDocument {
                        target: SearchTarget::Class(name.clone()),
                        name: name.clone(),
                        source: code.source,
                        syntax: "java".into(),
                        links: code.links,
                        source_hash: Some(code.source_hash),
                        metadata_complete: true,
                    },
                    code.definitions,
                    None,
                ))
            })
            .map_err(|e| format!("{name}: {e}")),
        SearchTarget::Resource(index) => {
            let archive =
                archive.ok_or_else(|| format!("{}: archive is unavailable", origin.name))?;
            let entry = archive
                .entries
                .iter()
                .find(|entry| entry.index == *index)
                .ok_or_else(|| format!("{}: archive entry is unavailable", origin.name))?;
            resource_document(engine, &mut ResourceScan::new(archive), entry)
        }
    }?;
    let value = loaded.map(|(document, definitions, note)| {
        (
            Arc::new(document),
            Arc::new(definitions),
            note,
            DisplayPlan::new(),
        )
    });
    cache.insert(origin.target.clone(), value.clone());
    match value {
        Some((document, _, _, _)) => Ok(document),
        None => Err(format!("{}: source is not text", origin.name)),
    }
}

// Keep the engine, cache identity, input scope and cancellation explicit at this boundary.
#[allow(clippy::too_many_arguments)]
pub fn run_search(
    engine: &mut NativeEngine,
    cache: &mut SearchCache,
    project_id: u64,
    classes: &[String],
    archive: Option<&Archive>,
    query: &CompiledQuery,
    cancel: &AtomicBool,
    emit: impl FnMut(SearchUpdate),
) -> SearchSummary {
    run_search_interactive(
        engine,
        cache,
        project_id,
        classes,
        archive,
        query,
        cancel,
        emit,
        |_, _| {},
        &ScanOptions::default(),
    )
}

/// Service foreground requests between native engine operations.
#[allow(clippy::too_many_arguments)]
pub fn run_search_interactive(
    engine: &mut NativeEngine,
    cache: &mut SearchCache,
    project_id: u64,
    classes: &[String],
    archive: Option<&Archive>,
    query: &CompiledQuery,
    cancel: &AtomicBool,
    mut emit: impl FnMut(SearchUpdate),
    mut interactive: impl FnMut(&mut NativeEngine, &mut SearchCache),
    options: &ScanOptions,
) -> SearchSummary {
    // A superseded search should not sort the project or pause the indexer.
    if cancel.load(Ordering::Relaxed) {
        return SearchSummary {
            cancelled: true,
            ..Default::default()
        };
    }
    let _interactive = engine.search_index().begin_interactive();
    cache.reset(project_id, classes.len());
    cache.attach(engine, true);
    let q = &query.query;
    let limit = if options.limit == 0 {
        usize::MAX
    } else {
        options.limit
    };
    let resume = options.resume.as_ref();
    // A continuation scans what the stopped run left, in the order it had.
    let mut selected: Vec<&String> = match resume {
        Some(resume) => resume.classes.iter().collect(),
        None if q.classes || q.methods || q.fields || q.code || q.comments => {
            query.ordered_classes(classes)
        }
        None => Vec::new(),
    };
    let mut skip = resume.map_or(0, |resume| resume.skip);
    let mut source_from = resume.map_or(0, |resume| resume.source_from);
    let resources_from = match resume {
        Some(resume) => resume.resources_from,
        None => q.resources.then_some(0),
    };
    let resource_count = resources_from.map_or(0, |from| {
        archive.map_or(0, |a| a.entries.len().saturating_sub(from))
    });
    if cancel.load(Ordering::Relaxed) {
        return SearchSummary {
            cancelled: true,
            total: selected.len(),
            ..Default::default()
        };
    }
    // Comments require source for every candidate. Use the same bounded
    // render pool even when class, method or field definitions are requested.
    // Pure definition searches still use the cheap name prefilter below.
    let stream = !cache.legacy && (q.comments || !(q.classes || q.methods || q.fields));
    if resume.is_none() && !cache.legacy && q.code && !stream {
        candidates::prioritize(
            engine,
            cache,
            &mut selected,
            query,
            cancel,
            &mut interactive,
        );
        if !q.regex {
            selected.sort_by_key(|name| !query.exact_class_match(name));
        }
    }
    let mut class_summary = None;
    if stream {
        let mut result = streaming::run(
            engine,
            cache,
            &selected,
            query,
            cancel,
            &mut |update| {
                emit(match update {
                    SearchUpdate::Progress {
                        scanned,
                        total,
                        hits,
                        skipped,
                    } => SearchUpdate::Progress {
                        scanned,
                        total: total + resource_count,
                        hits,
                        skipped,
                    },
                    other => other,
                });
            },
            &mut interactive,
            options.workers,
            limit,
            resume,
        );
        if !selected.is_empty() {
            skip = 0;
            source_from = 0;
        }
        if result.cancelled || result.limited || resource_count == 0 {
            result.total += resource_count;
            if let Some(resume) = &mut result.resume {
                resume.resources_from = resources_from;
            }
            return result;
        }
        if result.hits >= limit {
            // The classes ended exactly at the limit; the resources remain.
            result.total += resource_count;
            result.limited = true;
            result.resume = Some(SearchResume {
                pending_rank: None,
                classes: Vec::new(),
                skip: 0,
                source_from: 0,
                resources_from,
            });
            return result;
        }
        selected.clear();
        class_summary = Some(result);
    }
    // Names are cheap metadata: only decompile owners whose definitions can match.
    if resume.is_none() && !q.code && !q.comments && !selected.is_empty() {
        let mut candidates = HashSet::new();
        for page in selected.chunks(128) {
            interactive(engine, cache);
            if cancel.load(Ordering::Relaxed) {
                return SearchSummary {
                    cancelled: true,
                    total: selected.len(),
                    ..Default::default()
                };
            }
            let names: Vec<String> = page.iter().map(|name| (*name).clone()).collect();
            match definition_candidates(&names, query, cancel, |names| {
                engine.definition_names(names)
            }) {
                Ok(found) => candidates.extend(found),
                // An unavailable index must never suppress possible results.
                Err(_) => {
                    candidates.extend(names);
                }
            }
        }
        if cancel.load(Ordering::Relaxed) {
            return SearchSummary {
                cancelled: true,
                total: selected.len(),
                ..Default::default()
            };
        }
        selected.retain(|name| candidates.contains(*name));
    }
    let entries: Vec<_> = match (archive, resources_from) {
        (Some(archive), Some(from)) => archive
            .entries
            .get(from..)
            .unwrap_or_default()
            .iter()
            .collect(),
        _ => Vec::new(),
    };
    let mut summary = class_summary.unwrap_or_default();
    let mut resource_scan = archive.map(ResourceScan::new);
    summary.total = summary.scanned + selected.len() + entries.len();
    let mut last_progress = std::time::Instant::now();
    let mut prefetched = HashMap::new();
    let mut batches_available = true;
    let definitions_requested = q.classes || q.methods || q.fields;
    // Where the limit stopped the scan: the item and its reported matches.
    let mut stopped = None;
    for index in 0..selected.len() + entries.len() {
        if summary.hits >= limit {
            stopped = Some((index, 0, 0));
            break;
        }
        interactive(engine, cache);
        if cancel.load(Ordering::Relaxed) {
            summary.cancelled = true;
            break;
        }
        let key = if index < selected.len() {
            SearchTarget::Class(selected[index].clone())
        } else {
            SearchTarget::Resource(entries[index - selected.len()].index)
        };
        let rejected = !cache.legacy
            && cache.disk.rejects(
                &key,
                &q.text,
                q.case_sensitive,
                q.regex,
                definitions_requested,
            );
        if !cache.legacy
            && !rejected
            && !definitions_requested
            && index < selected.len()
            && batches_available
            && !cache.contains(&key)
            && !prefetched.contains_key(selected[index])
        {
            let names: Vec<String> = selected[index..]
                .iter()
                .take(32)
                .filter(|name| {
                    let key = SearchTarget::Class((***name).to_owned());
                    !cache.contains(&key)
                        && !cache.disk.rejects(
                            &key,
                            &q.text,
                            q.case_sensitive,
                            q.regex,
                            definitions_requested,
                        )
                })
                .map(|name| (*name).clone())
                .collect();
            match cache.prefetch_sources(engine, &names) {
                Ok(ready) => prefetched.extend(ready),
                // A rejected native batch still has a complete single-
                // source path; do not repeatedly retry an unavailable operation.
                Err(_) => batches_available = false,
            }
            if cancel.load(Ordering::Relaxed) {
                summary.cancelled = true;
                break;
            }
        }
        let preloaded = if index < selected.len() {
            prefetched.remove(selected[index])
        } else {
            None
        };
        let mut result = if rejected {
            cache.index_rejections += 1;
            Ok(None)
        } else if let Some(loaded) = preloaded {
            loaded
        } else if let Some(cached) = cache.get(&key) {
            Ok(cached)
        } else if !cache.legacy
            && let Some(cached) = cache.disk.load(&key)
        {
            cache.disk_hits += 1;
            Ok(cached)
        } else {
            let loaded: LoadedDocument = if index < selected.len() {
                let name = selected[index];
                cache.source_fetches += 1;
                if !cache.legacy && !definitions_requested {
                    engine
                        .decompile_source(name)
                        .map(|code| {
                            Some((
                                SearchDocument {
                                    target: SearchTarget::Class(name.clone()),
                                    name: name.clone(),
                                    source: code.source,
                                    syntax: "java".into(),
                                    links: Vec::new(),
                                    source_hash: Some(code.source_hash),
                                    metadata_complete: false,
                                },
                                Vec::new(),
                                None,
                            ))
                        })
                        .map_err(|e| format!("{name}: {e}"))
                } else {
                    (if cache.legacy {
                        engine.decompile_with_metadata(name)
                    } else {
                        engine.decompile_for_search(name)
                    })
                    .map(|code| {
                        Some((
                            SearchDocument {
                                target: SearchTarget::Class(name.clone()),
                                name: name.clone(),
                                source: code.source,
                                syntax: "java".into(),
                                links: code.links,
                                source_hash: Some(code.source_hash),
                                metadata_complete: true,
                            },
                            code.definitions,
                            None,
                        ))
                    })
                    .map_err(|e| format!("{name}: {e}"))
                }
            } else {
                let entry = entries[index - selected.len()];
                resource_document(
                    engine,
                    resource_scan.as_mut().expect("entry archive"),
                    entry,
                )
            };
            let loaded = loaded.map(|entry| {
                entry.map(|(doc, defs, note)| {
                    (Arc::new(doc), Arc::new(defs), note, DisplayPlan::new())
                })
            });
            if let Ok(value) = &loaded {
                cache.insert(key.clone(), value.clone());
            }
            loaded
        };
        if let Ok(Some((document, _, _, _))) = &result
            && !document.metadata_complete
            && definitions_requested
        {
            let name = document.name.clone();
            result = engine
                .decompile_for_search(&name)
                .map(|code| {
                    Some((
                        Arc::new(SearchDocument {
                            target: SearchTarget::Class(name.clone()),
                            name: name.clone(),
                            source: code.source,
                            syntax: "java".into(),
                            links: code.links,
                            source_hash: Some(code.source_hash),
                            metadata_complete: true,
                        }),
                        Arc::new(code.definitions),
                        None,
                        DisplayPlan::new(),
                    ))
                })
                .map_err(|e| format!("{name}: {e}"));
            // Match the upgraded source again; never apply old offsets to changed output.
            if let Ok(value) = &result {
                cache.remove(&key);
                cache.disk.remove(&key);
                cache.insert(key.clone(), value.clone());
            }
        }
        // Only the first document of a continuation has reported matches already.
        let prior = std::mem::take(&mut skip);
        let from = std::mem::take(&mut source_from);
        let first_skip = if from == 0 { prior } else { 0 };
        let mut partial = None;
        match result {
            Ok(Some((document, definitions, note, plan))) => {
                let note = note.map(|note| format!("{}: {note}", document.name));
                let room = limit - summary.hits;
                // One match past the room tells a cut document from a complete one.
                let mut batch = matches_after_until(
                    document,
                    plan.get().map(AsRef::as_ref),
                    &definitions,
                    query,
                    room.saturating_add(first_skip).saturating_add(1),
                    from,
                    &|| cancel.load(Ordering::Relaxed),
                );
                let reported = first_skip.min(batch.len());
                batch.drain(..reported);
                if batch.len() > room {
                    let next = next_hit_start(&batch, room);
                    batch.truncate(room);
                    partial = Some((prior.saturating_add(room), next));
                } else if let Some(note) = note {
                    summary.skipped += 1;
                    record_error(&mut summary, note);
                }
                if !batch.is_empty() {
                    summary.hits += batch.len();
                    emit(SearchUpdate::Batch(batch));
                }
            }
            Ok(None) => {
                if !rejected {
                    summary.skipped += 1;
                }
            }
            Err(error) => {
                summary.skipped += 1;
                record_error(&mut summary, error);
            }
        }
        if let Some((reported, next)) = partial {
            // The cut document reports its remaining matches when the scan continues.
            stopped = Some((index, reported, next));
            break;
        }
        summary.scanned += 1;
        if last_progress.elapsed() >= std::time::Duration::from_millis(50)
            || summary.scanned == summary.total
        {
            emit(SearchUpdate::Progress {
                scanned: summary.scanned,
                total: summary.total,
                hits: summary.hits,
                skipped: summary.skipped,
            });
            last_progress = std::time::Instant::now();
        }
    }
    if let Some((index, reported, source_from)) = stopped {
        summary.limited = true;
        summary.resume = Some(if index < selected.len() {
            SearchResume {
                pending_rank: None,
                classes: selected[index..]
                    .iter()
                    .map(|name| (*name).clone())
                    .collect(),
                skip: reported,
                source_from,
                resources_from,
            }
        } else {
            SearchResume {
                pending_rank: None,
                classes: Vec::new(),
                skip: reported,
                source_from,
                resources_from: resources_from.map(|from| from + index - selected.len()),
            }
        });
    }
    summary
}
fn record_error(summary: &mut SearchSummary, error: String) {
    summary.error_count += 1;
    if summary.errors.len() < 8 {
        summary.errors.push(error.chars().take(400).collect());
    }
}
fn is_binary_path(path: &str) -> bool {
    let extension = path
        .rsplit_once('.')
        .map_or("", |(_, e)| e)
        .to_ascii_lowercase();
    matches!(
        extension.as_str(),
        "dex"
            | "hbc"
            | "so"
            | "arsc"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "bmp"
            | "ico"
            | "ttf"
            | "otf"
            | "woff"
            | "woff2"
            | "mp3"
            | "mp4"
            | "ogg"
            | "wav"
            | "zip"
            | "jar"
            | "apk"
            | "pdf"
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    fn document(source: &str) -> Arc<SearchDocument> {
        Arc::new(SearchDocument {
            target: SearchTarget::Class("example.Target".into()),
            name: "example.Target".into(),
            source: source.into(),
            syntax: "java".into(),
            links: Vec::new(),
            source_hash: None,
            metadata_complete: true,
        })
    }

    #[test]
    fn compiler_metadata_filter_preserves_real_java_matches_and_offsets() {
        let source = r#"import kotlin.Metadata;
import kotlin.jvm.internal.SourceDebugExtension;
@Metadata(d1 = {"é needle \" )", "😀",
    "needle"}, /* ) */ d2 = {"needle"})
@SourceDebugExtension(value = {"needle"})
@kotlin.Metadata(d1 = {"needle"})
@kotlin.jvm.internal.SourceDebugExtension("needle")
@demo.Metadata("needle")
@MetadataSuffix("needle")
@GET("needle")
class Target {
    @JavascriptInterface
    void run(@Url String uri) { String value = "needle"; }
}
"#;
        let doc = document(source);
        for (text, regex) in [("needle", false), ("n[ea]+dle", true)] {
            let query = |exclude_compiler_metadata| {
                CompiledQuery::new(SearchQuery {
                    text: text.into(),
                    regex,
                    exclude_compiler_metadata,
                    ..Default::default()
                })
                .unwrap()
            };
            assert_eq!(matches(doc.clone(), &[], &query(false), 100).len(), 10);
            let hits = matches(doc.clone(), &[], &query(true), 100);
            assert_eq!(
                hits.iter().map(|hit| hit.line).collect::<Vec<_>>(),
                [8, 9, 10, 13],
            );
            assert!(hits.iter().all(|hit| {
                &hit.preview[hit.preview_match.clone()] == "needle"
                    && doc
                        .source
                        .chars()
                        .skip(hit.start)
                        .take(hit.end - hit.start)
                        .collect::<String>()
                        == "needle"
            }));
            assert_eq!(
                matches(doc.clone(), &[], &query(true), 1)[0].start,
                hits[0].start,
            );
            assert_eq!(
                matches_after(doc.clone(), &[], &query(true), 1, hits[1].start)[0].start,
                hits[1].start,
            );
        }
        let query = CompiledQuery::new(SearchQuery {
            text: "@(?:Metadata|SourceDebugExtension|GET|Url|JavascriptInterface)\\b".into(),
            regex: true,
            exclude_compiler_metadata: true,
            ..Default::default()
        })
        .unwrap();
        let hits = matches(doc.clone(), &[], &query, 100);
        assert_eq!(
            hits.iter()
                .map(|hit| &hit.preview[hit.preview_match.clone()])
                .collect::<Vec<_>>(),
            ["@GET", "@JavascriptInterface", "@Url"],
        );
        assert_eq!(doc.source, source);
    }

    #[test]
    fn compiler_metadata_filter_preserves_lookalikes_and_quoted_text() {
        let doc = document(
            r#"import example.Metadata;
/* import kotlin.jvm.internal.SourceDebugExtension; */
@Metadata("marker")
@SourceDebugExtension("marker")
@kotlin.Metadata.Other("marker")
@kotlin.Metadata$Other("marker")
@kotlin.Metadata . Other("marker")
@kotlin.Metadataé("marker")
class Target {
    // @kotlin.Metadata("marker")
    String example = "@kotlin.Metadata(\"marker\")";
    String block = """
        @kotlin.Metadata("marker")
        """;
}
"#,
        );
        let query = CompiledQuery::new(SearchQuery {
            text: "marker".into(),
            comments: true,
            exclude_compiler_metadata: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(matches(doc, &[], &query, 100).len(), 9);
    }

    #[test]
    fn compiler_metadata_filter_handles_dex_blocks_and_leaves_resources_searchable() {
        let source = r#".annotation runtime kotlin.Metadata
    d1 = {"needle", ".end annotation"}
.end annotation
    .annotation build Lkotlin/jvm/internal/SourceDebugExtension;
        value = {"needle", "escaped \" needle"}
    .end annotation // trailing needle comment
.annotation runtime example.Metadata
    value = "needle"
.end annotation
.annotation runtime retrofit2.http.GET
    value = "needle"
.end annotation
    const-string v0, "needle"
"#;
        let doc = document(source);
        let query = CompiledQuery::new(SearchQuery {
            text: "needle".into(),
            comments: true,
            exclude_compiler_metadata: true,
            ..Default::default()
        })
        .unwrap();
        let hits = matches(doc, &[], &query, 100);
        assert_eq!(
            hits.iter().map(|hit| hit.line).collect::<Vec<_>>(),
            [6, 8, 11, 13],
        );
        let mut resource = document(source);
        Arc::get_mut(&mut resource).unwrap().target = SearchTarget::Resource(0);
        assert_eq!(matches(resource, &[], &query, 100).len(), 7);
    }

    #[test]
    fn compiler_metadata_filter_skips_crossing_regex_and_numeric_aliases() {
        let source =
            "😀 @kotlin.Metadata(value = \"hidden\", id = R.anim.fade) \nR.anim.fade visible";
        let mut doc = document(source);
        let label = "resource://7f010066/anim/fade";
        Arc::get_mut(&mut doc).unwrap().links = source
            .match_indices("R.anim.fade")
            .map(|(byte, text)| {
                let start = source[..byte].chars().count();
                CodeLink {
                    start,
                    end: start + text.len(),
                    label: label.into(),
                }
            })
            .collect();
        for (text, regex, expected) in [
            ("(?s)hidden.*visible|visible|^$", true, "visible"),
            ("hidden|visible|\\b", true, "visible"),
            ("0x7f010066", false, "R.anim.fade"),
        ] {
            let query = CompiledQuery::new(SearchQuery {
                text: text.into(),
                regex,
                exclude_compiler_metadata: true,
                ..Default::default()
            })
            .unwrap();
            let hits = matches(doc.clone(), &[], &query, 1);
            assert_eq!(hits.len(), 1);
            assert_eq!(hits[0].line, 2);
            assert_eq!(&hits[0].preview[hits[0].preview_match.clone()], expected);
        }
    }

    #[test]
    fn gui_matches_visible_names_and_preserves_real_prefixes_and_offsets() {
        let mut doc = document(
            "import X._rdx_30303031;\n// é\nclass _rdx_30303031 {\n  _rdx_30303031() {}\n  String s = \"_rdx_\";\n  Object _rdx_30557562;\n  // _rdx_\n}",
        );
        let d = Arc::get_mut(&mut doc).unwrap();
        for ((byte, _), label) in d.source.match_indices("_rdx_30303031").zip([
            "X._rdx_30303031",
            "X.0001",
            "X.0001.<init>()V",
        ]) {
            let at = d.source[..byte].chars().count();
            d.links.push(CodeLink {
                start: if label.starts_with("X._") { at - 2 } else { at },
                end: at + 13,
                label: label.into(),
            });
        }
        let query = |text: &str, regex| {
            CompiledQuery::new(SearchQuery {
                text: text.into(),
                regex,
                case_sensitive: true,
                exclude_compiler_metadata: true,
                ..Default::default()
            })
            .unwrap()
            .with_display_names()
        };
        let hits = matches(doc.clone(), &[], &query("_rdx_", false), 20);
        assert_eq!(hits.iter().map(|h| h.line).collect::<Vec<_>>(), [5, 6]);
        for hit in &hits {
            assert_eq!(&hit.preview[hit.preview_match.clone()], "_rdx_");
            assert_eq!(
                doc.source
                    .chars()
                    .skip(hit.start)
                    .take(hit.end - hit.start)
                    .collect::<String>(),
                "_rdx_"
            );
        }
        let resumed = matches_after(doc.clone(), &[], &query("_rdx_", true), 1, hits[0].end);
        assert_eq!(resumed[0].start, hits[1].start);
        for text in ["_rdx_30303031", "X._rdx_30303031", "30303031"] {
            assert!(
                matches(doc.clone(), &[], &query(text, false), 20).is_empty(),
                "{text}"
            );
        }
        for (text, regex, expected) in [
            ("class 0001 {", false, "class 0001 {"),
            (r"class 0+1", true, "class 0001"),
            ("001", false, "001"),
        ] {
            let matches = matches(doc.clone(), &[], &query(text, regex), 20);
            let hit = matches.iter().find(|h| h.line == 3).unwrap();
            assert_eq!(&hit.preview[hit.preview_match.clone()], expected);
            assert!(
                doc.source
                    .chars()
                    .skip(hit.start)
                    .take(hit.end - hit.start)
                    .collect::<String>()
                    .contains("30303031")
            );
        }
        let raw = CompiledQuery::new(SearchQuery {
            text: "_rdx_30303031".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(matches(doc, &[], &raw, 20).len(), 3);
    }

    #[test]
    fn member_only_links_use_the_same_owner_in_search_and_opened_source() {
        let mut doc = document("é obj01TG = X._rdx_30315447.A00;");
        let d = Arc::get_mut(&mut doc).unwrap();
        let start = d.source[..d.source.find("A00").unwrap()].chars().count();
        d.links.push(CodeLink {
            start,
            end: start + 3,
            label: "X.01TG.A00:LX/01TG;".into(),
        });
        let (shown, names) =
            crate::native_java::class_display::ClassNames::project(&d.source, &d.links).unwrap();
        for (text, regex) in [
            ("X.01TG", false),
            ("X.01TG.A00", false),
            (r"X\.01TG\.A00", true),
            ("A00", false),
            ("_rdx_", false),
        ] {
            let query = CompiledQuery::new(SearchQuery {
                text: text.into(),
                regex,
                case_sensitive: true,
                ..Default::default()
            })
            .unwrap()
            .with_display_names();
            let hits = matches(doc.clone(), &[], &query, 3);
            if text == "_rdx_" {
                assert!(hits.is_empty());
                continue;
            }
            assert_eq!(hits.len(), 1);
            let hit = &hits[0];
            assert_eq!(hit.preview, shown);
            let visible = names.display_range(hit.start..hit.end);
            assert_eq!(
                &hit.preview[hit.preview_match.clone()],
                shown
                    .chars()
                    .skip(visible.start)
                    .take(visible.len())
                    .collect::<String>()
            );
        }
    }

    #[test]
    fn original_class_name_matches_linked_java_tokens_with_displayed_offsets() {
        let display = "_rdx_30527453";
        let mut doc = document(
            "é class _rdx_30527453 {\n  _rdx_30527453() {}\n  _rdx_30527453 v;\n  _rdx_30527453 other;\n  _rdx_30525453 variant;\n  void f() {}\n}",
        );
        let d = Arc::get_mut(&mut doc).unwrap();
        let labels = ["X.0RtS", "X.0RtS.<init>()V", "X.0RtS", "Y.0RtS", "X.0RTS"];
        for ((pos, _), label) in d.source.match_indices("_rdx_").zip(labels) {
            let start = d.source[..pos].chars().count();
            d.links.push(CodeLink {
                start,
                end: start + display.len(),
                label: label.into(),
            });
        }
        let start = d.source[..d.source.find("f()").unwrap()].chars().count();
        d.links.push(CodeLink {
            start,
            end: start + 1,
            label: "X.0RtS.f()V".into(),
        });
        let defs = [CodeDefinition {
            start: d.links[0].start,
            end: d.links[0].end,
            kind: "class".into(),
            name: "X.0RtS".into(),
        }];
        let query = |text: &str, sensitive, classes, regex| {
            CompiledQuery::new(SearchQuery {
                text: text.into(),
                case_sensitive: sensitive,
                classes,
                regex,
                ..Default::default()
            })
            .unwrap()
        };
        let q = query("X.0RtS", true, false, false);
        let hits = matches(doc.clone(), &defs, &q, 20);
        let gui = matches(
            doc.clone(),
            &defs,
            &query("X.0RtS", true, false, false).with_display_names(),
            20,
        );
        assert_eq!(gui.len(), hits.len());
        for (ui, raw) in gui.iter().zip(&hits) {
            assert_eq!(&ui.preview[ui.preview_match.clone()], "0RtS");
            assert_eq!((ui.start, ui.end, ui.line), (raw.start, raw.end, raw.line));
        }
        assert_eq!(hits.iter().map(|h| h.line).collect::<Vec<_>>(), [1, 2, 3]);
        for hit in &hits {
            assert_eq!(&hit.preview[hit.preview_match.clone()], display);
            assert_eq!(hit.kind, "code");
        }
        assert_eq!(
            matches_after(doc.clone(), &[], &q, 1, hits[1].end)[0].start,
            hits[2].start
        );
        for (text, sensitive, regex, expected) in [
            ("X.0RtS", false, false, 4),
            ("0RtS", true, false, 4),
            ("X.0RTS", true, false, 1),
            ("X.0rtS", true, false, 0),
            (display, true, false, 4),
            ("X.0RtS", true, true, 0),
        ] {
            assert_eq!(
                matches(
                    doc.clone(),
                    &defs,
                    &query(text, sensitive, false, regex),
                    20
                )
                .len(),
                expected,
                "{text}"
            );
        }
        let mixed = matches(doc.clone(), &defs, &query("X.0RtS", true, true, false), 20);
        assert_eq!(mixed.len(), 3);
        assert_eq!(mixed[0].kind, "class");
        Arc::get_mut(&mut doc).unwrap().links.clear();
        assert_eq!(matches(doc, &defs, &q, 20).len(), 1);
    }

    #[test]
    fn numeric_resource_search_keeps_displayed_offsets_and_literal_hits() {
        let mut doc = document("é 2130772070 R.anim.fade");
        Arc::get_mut(&mut doc).unwrap().links.push(CodeLink {
            start: 13,
            end: 24,
            label: "resource://7f010066/anim/fade".into(),
        });
        for (text, expected) in [("2130772070", 2), ("0x7f010066", 1)] {
            let query = CompiledQuery::new(SearchQuery {
                text: text.into(),
                ..Default::default()
            })
            .unwrap();
            let hits = matches(doc.clone(), &[], &query, 100);
            assert_eq!(hits.len(), expected);
            let hit = hits.last().unwrap();
            assert_eq!((hit.start, hit.end), (13, 24));
            assert_eq!(&hit.preview[hit.preview_match.clone()], "R.anim.fade");
        }
    }
    #[test]
    fn unicode_offsets_literal_and_regex() {
        let doc = document("😀 café\nCAFÉ");
        let q = CompiledQuery::new(SearchQuery {
            text: "café".into(),
            ..Default::default()
        })
        .unwrap();
        let hits = matches(doc.clone(), &[], &q, 100);
        assert_eq!(&hits[0].preview[hits[0].preview_match.clone()], "café");
        assert_eq!(&hits[1].preview[hits[1].preview_match.clone()], "CAFÉ");
        assert_eq!(
            hits.iter()
                .map(|h| (h.start, h.end, h.line))
                .collect::<Vec<_>>(),
            vec![(2, 6, 1), (7, 11, 2)]
        );
        let q = CompiledQuery::new(SearchQuery {
            text: "caf.".into(),
            regex: true,
            case_sensitive: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(matches(doc, &[], &q, 100).len(), 1);
        let long = document(&format!("{}café", "x".repeat(2000)));
        let hits = matches(long, &[], &q, 100);
        assert!(hits[0].preview.contains("café"));
        assert!(hits[0].preview.chars().count() <= 241);
        assert!(
            CompiledQuery::new(SearchQuery {
                text: "[".into(),
                regex: true,
                ..Default::default()
            })
            .is_err()
        );
    }
    #[test]
    fn standard_packages_are_optional_and_searched_last() {
        let classes: Vec<String> = [
            "android.app.Activity",
            "sample.Z",
            "androidx.core.Helper",
            "kotlin.Unit",
            "sample.A",
            "kotlinx.coroutines.Job",
            "com.android.internal.Helper",
            "androidish.Main",
            "com.androidapp.Main",
            "kotlinextra.Main",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        let query = |exclude, package: &str| {
            CompiledQuery::new(SearchQuery {
                text: "x".into(),
                excluded_packages: if exclude {
                    default_excluded_packages()
                } else {
                    Vec::new()
                },
                package: package.into(),
                ..Default::default()
            })
            .unwrap()
        };
        let app = vec![
            &classes[1],
            &classes[4],
            &classes[7],
            &classes[8],
            &classes[9],
        ];
        assert_eq!(query(true, "").ordered_classes(&classes), app);
        let mut all = app;
        all.extend([
            &classes[0],
            &classes[2],
            &classes[3],
            &classes[5],
            &classes[6],
        ]);
        assert_eq!(query(false, "").ordered_classes(&classes), all);
        assert!(query(true, "androidx").ordered_classes(&classes).is_empty());
        assert_eq!(
            query(false, "androidx").ordered_classes(&classes),
            vec![&classes[2]]
        );
        assert_eq!(
            query(true, "sample").ordered_classes(&classes),
            vec![&classes[1], &classes[4]]
        );
    }

    #[test]
    fn exclusions_can_be_removed_individually_and_use_package_boundaries() {
        let mut q = SearchQuery {
            text: "x".into(),
            ..Default::default()
        };
        q.excluded_packages.retain(|p| p != "java.*");
        q.excluded_packages
            .push(normalize_exclusion(" custom.library ").unwrap());
        let query = CompiledQuery::new(q).unwrap();
        assert!(query.accepts_class("java.lang.String"));
        assert!(!query.accepts_class("javax.crypto.Cipher"));
        assert!(!query.accepts_class("android.app.Activity"));
        assert!(!query.accepts_class("custom.library.Foo"));
        assert!(!query.accepts_class("custom.library.sub.Foo"));
        assert!(query.accepts_class("custom.libraryish.Foo"));
        assert!(normalize_exclusion("*").is_none());
        assert!(normalize_exclusion("android..*").is_none());
        assert_eq!(
            normalize_exclusion(" kotlin.* ").as_deref(),
            Some("kotlin.*")
        );
    }
    #[test]
    fn package_boundary() {
        let q = CompiledQuery::new(SearchQuery {
            text: "x".into(),
            package: "com.app".into(),
            ..Default::default()
        })
        .unwrap();
        assert!(q.accepts_class("com.app.Main"));
        assert!(q.accepts_class("com.app.sub.Main"));
        assert!(!q.accepts_class("com.apple.Main"));
        assert!(!q.accepts_class("com.app"));
    }
    #[test]
    fn comments_respect_java_literals() {
        let source = "String a = \"// hit\"; char q = '\"'; /* hit */\nString b = \"\"\"\n// hit\n\"\"\"; // hit";
        let doc = document(source);
        let q = CompiledQuery::new(SearchQuery {
            text: "hit".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(matches(doc.clone(), &[], &q, 100).len(), 2);
        let q = CompiledQuery::new(SearchQuery {
            text: "hit".into(),
            code: false,
            comments: true,
            ..Default::default()
        })
        .unwrap();
        assert_eq!(matches(doc, &[], &q, 100).len(), 2);
    }
    #[test]
    fn definitions_and_hit_bound() {
        let doc = document("class Target { Target field; }");
        let definitions = vec![CodeDefinition {
            start: 6,
            end: 12,
            kind: "class".into(),
            name: "example.Target".into(),
        }];
        let q = CompiledQuery::new(SearchQuery {
            text: "Target".into(),
            classes: true,
            ..Default::default()
        })
        .unwrap();
        let hits = matches(doc.clone(), &definitions, &q, 100);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].kind, "class");
        assert_eq!(matches(doc, &definitions, &q, 1).len(), 1);
    }
    #[test]
    fn hits_name_their_enclosing_member() {
        let source = "package sample;\npublic class Example {\n    private String target;\n    public void run(String p0) {\n        this.target = p0;\n    }\n    public boolean check() {\n        return this.target != null;\n    }\n}\n";
        let mut doc = document(source);
        let at = |needle: &str| source.find(needle).unwrap();
        let mut definitions = vec![CodeDefinition {
            start: at("Example {"),
            end: at("Example {") + 7,
            kind: "class".into(),
            name: "sample.Example".into(),
        }];
        let members = [
            (
                at("target;"),
                6,
                "field",
                "target",
                "sample.Example.target:Ljava/lang/String;",
            ),
            (
                at("run("),
                3,
                "method",
                "run",
                "sample.Example.run(Ljava/lang/String;)V",
            ),
            (
                at("check("),
                5,
                "method",
                "check",
                "sample.Example.check()Z",
            ),
        ];
        for (start, len, kind, name, label) in members {
            Arc::get_mut(&mut doc).unwrap().links.push(CodeLink {
                start,
                end: start + len,
                label: label.into(),
            });
            definitions.push(CodeDefinition {
                start,
                end: start + len,
                kind: kind.into(),
                name: name.into(),
            });
        }
        let query = |text: &str| {
            CompiledQuery::new(SearchQuery {
                text: text.into(),
                code: true,
                ..Default::default()
            })
            .unwrap()
        };
        let nodes: Vec<_> = matches(doc.clone(), &definitions, &query("target"), 100)
            .iter()
            .map(|hit| hit.node.clone())
            .collect();
        assert_eq!(
            nodes,
            [
                "sample.Example.target String",
                "sample.Example.run(String) void",
                "sample.Example.check() boolean",
            ]
        );
        let hits = matches(doc.clone(), &definitions, &query("void"), 100);
        assert_eq!(
            hits[0].node, "sample.Example.run(String) void",
            "a hit before the name on the declaration row belongs to that member"
        );
        assert_eq!(hits[0].title(), "sample.Example.run(String) void");
        let hits = matches(doc.clone(), &definitions, &query("class"), 100);
        assert_eq!(
            hits[0].node, "example.Target",
            "class-level hits name the class"
        );
        let hits = matches(doc, &[], &query("target"), 100);
        assert_eq!(hits[0].node, "example.Target");
        assert_eq!(
            member_node("a.B.f([I[Ljava/lang/String;J)[B"),
            "a.B.f(int[], String[], long) byte[]"
        );
        assert_eq!(member_node("a.B.f:D"), "a.B.f double");
        assert_eq!(member_node("a.B"), "a.B");
    }
    #[test]
    fn overlapping_definitions_are_skipped_once_in_order() {
        // Text matches inside a definition range are reported as that
        // definition only; the check runs once over the ranges in order.
        let doc = document("Target Target; Target TargetTarget Target");
        let definitions = vec![
            CodeDefinition {
                start: 7,
                end: 13,
                kind: "field".into(),
                name: "Target".into(),
            },
            CodeDefinition {
                start: 22,
                end: 34,
                kind: "method".into(),
                name: "TargetTarget".into(),
            },
        ];
        let q = CompiledQuery::new(SearchQuery {
            text: "Target".into(),
            methods: true,
            fields: true,
            ..Default::default()
        })
        .unwrap();
        let hits: Vec<_> = matches(doc, &definitions, &q, usize::MAX)
            .iter()
            .map(|hit| (hit.start, hit.end, hit.kind.clone()))
            .collect();
        assert_eq!(
            hits,
            [
                (0, 6, "code".to_string()),
                (7, 13, "field".to_string()),
                (15, 21, "code".to_string()),
                (22, 34, "method".to_string()),
                (35, 41, "code".to_string()),
            ]
        );
    }
    #[test]
    fn prepared_resource_scan_keeps_archive_checks_across_entries() {
        use std::io::Write;
        let file = tempfile::Builder::new().suffix(".apk").tempfile().unwrap();
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        std::fs::copy(path, file.path()).unwrap();
        let mut zip = zip::ZipWriter::new_append(file.reopen().unwrap()).unwrap();
        for (path, text) in [
            ("res/xml/one.xml", "<root>one</root>"),
            ("assets/example.txt", "two"),
            ("assets/bundle.js.HBC", "binary"),
            ("res/xml/last.xml", "<root>last</root>"),
        ] {
            zip.start_file(path, zip::write::SimpleFileOptions::default())
                .unwrap();
            zip.write_all(text.as_bytes()).unwrap();
        }
        zip.finish().unwrap();
        let mut engine = NativeEngine::start().unwrap();
        engine.open(file.path()).unwrap();
        let archive = Archive::from_prepared(engine.prepared_container().unwrap());
        let mut scan = ResourceScan::new(&archive);
        let mut read = |name: &str| {
            let entry = archive.entries.iter().find(|e| e.path == name).unwrap();
            resource_document(&mut engine, &mut scan, entry)
                .map(|doc| doc.map(|(doc, _, _)| doc.source))
        };
        assert_eq!(
            read("res/xml/one.xml").unwrap().as_deref(),
            Some("<root>one</root>")
        );
        assert_eq!(read("assets/example.txt").unwrap().as_deref(), Some("two"));
        assert!(read("assets/bundle.js.HBC").unwrap().is_none());
        file.as_file().set_len(0).unwrap();
        assert!(read("res/xml/last.xml").unwrap_err().contains("changed"));
    }

    #[test]
    fn limited_scan_spans_classes_and_resources_and_resumes_in_order() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&path).unwrap();
        let archive = Archive::open(&path).unwrap();
        let query = CompiledQuery::new(SearchQuery {
            text: "sample".into(),
            resources: true,
            ..Default::default()
        })
        .unwrap();
        type Key = (bool, String, usize, usize);
        let key = |hit: &SearchHit| -> Key {
            (
                matches!(hit.origin.target, SearchTarget::Resource(_)),
                hit.origin.name.clone(),
                hit.start,
                hit.end,
            )
        };
        let mut scan = |cache: &mut SearchCache, options: &ScanOptions, hits: &mut Vec<Key>| {
            run_search_interactive(
                &mut engine,
                cache,
                1,
                &project.classes,
                Some(&archive),
                &query,
                &AtomicBool::new(false),
                |update| {
                    if let SearchUpdate::Batch(batch) = update {
                        hits.extend(batch.iter().map(key));
                    }
                },
                |_, _| {},
                options,
            )
        };
        let mut expected = Vec::new();
        let full = scan(
            &mut SearchCache::default(),
            &ScanOptions::default(),
            &mut expected,
        );
        assert!(!full.limited && full.resume.is_none(), "{:?}", full.errors);
        assert_eq!(full.scanned, full.total);
        assert!(expected.iter().any(|hit| hit.0) && expected.iter().any(|hit| !hit.0));
        let limits: std::collections::BTreeSet<usize> = [1, 2, 3, expected.len() - 1]
            .into_iter()
            .filter(|&limit| limit < expected.len())
            .collect();
        for limit in limits {
            let mut cache = SearchCache::default();
            let mut actual = Vec::new();
            let mut summary = scan(
                &mut cache,
                &ScanOptions {
                    limit,
                    ..Default::default()
                },
                &mut actual,
            );
            assert!(summary.limited, "limit {limit}");
            assert_eq!(summary.hits, limit, "limit {limit}");
            assert_eq!(actual, expected[..limit], "limit {limit}");
            let mut scanned = summary.scanned;
            let mut runs = 0;
            while let Some(resume) = summary.resume.take() {
                assert!(summary.limited, "limit {limit}");
                summary = scan(
                    &mut cache,
                    &ScanOptions {
                        limit,
                        resume: Some(resume),
                        ..Default::default()
                    },
                    &mut actual,
                );
                scanned += summary.scanned;
                runs += 1;
                assert!(runs <= expected.len() + 1, "limit {limit}: no progress");
            }
            assert!(!summary.limited, "limit {limit}");
            assert_eq!(actual, expected, "limit {limit}");
            assert_eq!(scanned, full.total, "limit {limit}");
        }
    }
    #[test]
    fn cache_reuses_no_hit_documents_and_invalidates_project() {
        let mut cache = SearchCache::default();
        cache.reset(1, 0);
        let key = SearchTarget::Class("example.Target".into());
        let doc = document("class Target {}");
        cache.insert(
            key.clone(),
            Some((doc.clone(), Arc::new(Vec::new()), None, DisplayPlan::new())),
        );
        let query = CompiledQuery::new(SearchQuery {
            text: "absent".into(),
            ..Default::default()
        })
        .unwrap();
        let cached = cache.get(&key).unwrap().unwrap();
        assert!(Arc::ptr_eq(&doc, &cached.0));
        assert!(matches(cached.0, &[], &query, 100).is_empty());
        cache.reset(1, 0);
        assert!(cache.get(&key).is_some());
        assert_eq!(cache.hits, 2);
        cache.remove(&key);
        assert_eq!(cache.bytes, 0);
        cache.reset(2, 0);
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.bytes, 0);
        cache.budget = 1;
        cache.insert(
            key.clone(),
            Some((doc, Arc::new(Vec::new()), None, DisplayPlan::new())),
        );
        assert!(cache.get(&key).is_none());
        assert_eq!(cache.bytes, 0);
        cache.budget = 128;
        let binary = SearchTarget::Resource(0);
        cache.insert(binary.clone(), None);
        assert!(matches!(cache.get(&binary), Some(None)));
        cache.insert(SearchTarget::Resource(1), None);
        assert_eq!(cache.entries.len(), 1);
    }
    #[test]
    fn definition_page_overflow_retries_individual_owners() {
        use crate::engine::DefinitionName;
        let names = vec!["small".to_owned(), "huge".to_owned(), "match".to_owned()];
        let query = CompiledQuery::new(SearchQuery {
            text: "wanted".into(),
            methods: true,
            code: false,
            ..Default::default()
        })
        .unwrap();
        let cancel = AtomicBool::new(false);
        let mut calls = Vec::new();
        let candidates = definition_candidates(&names, &query, &cancel, |page| {
            calls.push(page.to_vec());
            Ok(if page.len() > 1 || page[0] == "huge" {
                DefinitionNameIndex {
                    entries: vec![],
                    unindexed_classes: page.to_vec(),
                }
            } else {
                DefinitionNameIndex {
                    entries: vec![DefinitionName {
                        class: page[0].clone(),
                        kind: "method".into(),
                        name: if page[0] == "match" {
                            "wanted"
                        } else {
                            "other"
                        }
                        .into(),
                    }],
                    unindexed_classes: vec![],
                }
            })
        })
        .unwrap();
        assert_eq!(calls.len(), 4);
        assert_eq!(candidates, HashSet::from(["huge".into(), "match".into()]));
        let calls_before = calls.len();
        let _ = definition_candidates(&names, &query, &cancel, |page| {
            calls.push(page.to_vec());
            cancel.store(true, Ordering::Relaxed);
            Ok(DefinitionNameIndex {
                entries: vec![],
                unindexed_classes: page.to_vec(),
            })
        })
        .unwrap();
        assert_eq!(
            calls.len(),
            calls_before + 1,
            "cancel stops individual retries"
        );
    }
    #[test]
    fn code_search_prioritizes_named_class_without_filtering_other_sources() {
        let classes = vec![
            "aaa.Other".into(),
            "sample.VendingBackupAgent".into(),
            "zzz.Referrer".into(),
        ];
        let query = CompiledQuery::new(SearchQuery {
            text: "vendingbackupagent".into(),
            ..Default::default()
        })
        .unwrap();
        assert_eq!(
            query.ordered_classes(&classes),
            vec![&classes[1], &classes[0], &classes[2]]
        );
        let excluded = CompiledQuery::new(SearchQuery {
            excluded_packages: vec!["sample.*".into()],
            ..query.query.clone()
        })
        .unwrap();
        assert_eq!(
            excluded.ordered_classes(&classes),
            vec![&classes[0], &classes[2]]
        );
        let sensitive = CompiledQuery::new(SearchQuery {
            case_sensitive: true,
            ..query.query.clone()
        })
        .unwrap();
        assert_eq!(
            sensitive.ordered_classes(&classes),
            classes.iter().collect::<Vec<_>>()
        );
        let qualified = CompiledQuery::new(SearchQuery {
            text: "sample.VendingBackupAgent".into(),
            ..query.query.clone()
        })
        .unwrap();
        assert_eq!(qualified.ordered_classes(&classes)[0], &classes[1]);
    }

    #[test]
    #[ignore = "Set RDX_TEST_APK to Play Store APK; measures cold time to first code-search result"]
    fn vending_named_code_search_first_result() {
        let path = std::env::var_os("RDX_TEST_APK").unwrap();
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(std::path::Path::new(&path)).unwrap();
        let query = CompiledQuery::new(SearchQuery {
            text: "VendingBackupAgent".into(),
            ..Default::default()
        })
        .unwrap();
        let mut old_order: Vec<_> = project
            .classes
            .iter()
            .filter(|name| query.accepts_class(name))
            .collect();
        old_order.sort_by_key(|name| is_standard_package(name));
        let old_position = old_order
            .iter()
            .position(|name| name.ends_with(".VendingBackupAgent"))
            .unwrap();
        let cancel = AtomicBool::new(false);
        let mut cache = SearchCache::default();
        let started = std::time::Instant::now();
        let mut first = None;
        let summary = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &query,
            &cancel,
            |update| {
                if let SearchUpdate::Batch(hits) = update {
                    assert!(
                        hits.iter()
                            .any(|hit| hit.origin.name.ends_with(".VendingBackupAgent"))
                    );
                    first = Some(started.elapsed());
                    cancel.store(true, Ordering::Relaxed);
                }
            },
        );
        assert!(first.is_some(), "{:?}", summary.errors);
        assert_eq!(cache.source_fetches, 1);
        eprintln!(
            "Cold first result: {:?}; previous class position: {}; sources generated: {}",
            first.unwrap(),
            old_position + 1,
            cache.source_fetches
        );
    }

    #[test]
    #[ignore = "Set RDX_TEST_APK to Play Store; bounded cold code phrase benchmark"]
    fn screenshots_code_phrase_cold_search() {
        let path = std::env::var_os("RDX_TEST_APK").unwrap();
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(std::path::Path::new(&path)).unwrap();
        let query = CompiledQuery::new(SearchQuery {
            text: "ScreenshotsActivityV2 extends onj implements onm".into(),
            ..Default::default()
        })
        .unwrap();
        let cancel = AtomicBool::new(false);
        let mut cache = SearchCache::default();
        let started = std::time::Instant::now();
        let mut found = false;
        let summary = run_search_interactive(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &query,
            &cancel,
            |update| {
                if let SearchUpdate::Batch(hits) = update {
                    found |= hits
                        .iter()
                        .any(|hit| hit.origin.name.ends_with(".ScreenshotsActivityV2"));
                    if found {
                        cancel.store(true, Ordering::Relaxed);
                    }
                }
            },
            |_, _| {
                if started.elapsed().as_secs() >= 90 {
                    cancel.store(true, Ordering::Relaxed);
                }
            },
            &ScanOptions::default(),
        );
        eprintln!(
            "Phrase search: {:?}; scanned {}; source fetches {}; found {}; errors {:?}",
            started.elapsed(),
            summary.scanned,
            cache.source_fetches,
            found,
            summary.errors
        );
        assert!(found, "phrase search failed within bounded benchmark");
        cancel.store(false, Ordering::Relaxed);
        let before = cache.source_fetches;
        let warm_started = std::time::Instant::now();
        let mut warm_found = false;
        let warm = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &query,
            &cancel,
            |update| {
                if let SearchUpdate::Batch(hits) = update {
                    warm_found |= hits
                        .iter()
                        .any(|hit| hit.origin.name.ends_with(".ScreenshotsActivityV2"));
                    if warm_found {
                        cancel.store(true, Ordering::Relaxed);
                    }
                }
            },
        );
        eprintln!(
            "Warm phrase search: {:?}; scanned {}; new source fetches {}",
            warm_started.elapsed(),
            warm.scanned,
            cache.source_fetches - before
        );
        assert!(warm_found);
    }

    #[test]
    fn native_search_reuses_code_preserves_links_and_cancels() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&path).unwrap();
        let archive = Archive::open(&path).unwrap();
        let mut cache = SearchCache::default();
        let cancel = AtomicBool::new(false);
        let query = CompiledQuery::new(SearchQuery {
            text: "doubleValue".into(),
            ..Default::default()
        })
        .unwrap();
        for round in 0..2 {
            let before = cache.source_fetches;
            let mut hits = Vec::new();
            let result = run_search(
                &mut engine,
                &mut cache,
                1,
                &project.classes,
                Some(&archive),
                &query,
                &cancel,
                |update| {
                    if let SearchUpdate::Batch(batch) = update {
                        hits.extend(batch);
                    }
                },
            );
            assert!(result.errors.is_empty(), "{:?}", result.errors);
            assert_eq!(result.scanned, project.classes.len());
            assert!(hits.len() >= 4);
            let hit = hits
                .iter()
                .find(|h| h.origin.name == "sample.Caller")
                .unwrap();
            assert!(
                engine
                    .navigate(
                        &hit.origin.name,
                        hit.start,
                        hit.origin.source_hash.as_deref().unwrap()
                    )
                    .is_ok()
            );
            // Metadata is complete on the indexed documents the hits reload.
            let document =
                hit_source(&mut engine, &mut cache, Some(&archive), &hit.origin).unwrap();
            assert!(document.metadata_complete);
            if round == 1 {
                assert_eq!(cache.source_fetches, before);
            }
        }
        cancel.store(true, Ordering::Relaxed);
        let stopped = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &query,
            &cancel,
            |_| panic!("cancel before work"),
        );
        assert!(stopped.cancelled);
        assert_eq!(stopped.scanned, 0);
        cancel.store(false, Ordering::Relaxed);
        let query = CompiledQuery::new(SearchQuery {
            text: "doubleValue".into(),
            code: false,
            methods: true,
            ..Default::default()
        })
        .unwrap();
        let result = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            None,
            &query,
            &cancel,
            |_| {},
        );
        assert_eq!(result.hits, 2);
        assert!(result.errors.is_empty());
    }

    #[test]
    fn hits_reload_source_from_the_index_and_render_misses() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk");
        let mut engine = NativeEngine::start().unwrap();
        let project = engine.open(&path).unwrap();
        let archive = Archive::open(&path).unwrap();
        let mut cache = SearchCache::default();
        let cancel = AtomicBool::new(false);
        let query = CompiledQuery::new(SearchQuery {
            text: "sample".into(),
            resources: true,
            ..Default::default()
        })
        .unwrap();
        let mut hits = Vec::new();
        let summary = run_search(
            &mut engine,
            &mut cache,
            1,
            &project.classes,
            Some(&archive),
            &query,
            &cancel,
            |update| {
                if let SearchUpdate::Batch(batch) = update {
                    hits.extend(batch);
                }
            },
        );
        assert!(
            !summary.cancelled && summary.errors.is_empty(),
            "{:?}",
            summary.errors
        );
        let class_hit = hits
            .iter()
            .find(|hit| matches!(hit.origin.target, SearchTarget::Class(_)))
            .expect("class hit");
        let resource_hit = hits
            .iter()
            .find(|hit| matches!(hit.origin.target, SearchTarget::Resource(_)))
            .expect("manifest hit");
        // Hits carry no source; every hit of one document shares one origin.
        assert!(class_hit.origin.retained.is_none());
        assert!(class_hit.origin.source_hash.is_some());
        let siblings = hits
            .iter()
            .filter(|hit| Arc::ptr_eq(&hit.origin, &class_hit.origin))
            .count();
        assert_eq!(
            siblings,
            hits.iter()
                .filter(|hit| hit.origin.name == class_hit.origin.name)
                .count()
        );
        let matched = |document: &SearchDocument, hit: &SearchHit| -> String {
            document
                .source
                .chars()
                .skip(hit.start)
                .take(hit.end - hit.start)
                .collect()
        };
        // Indexed documents come back from the session index with the searched bytes.
        let before = cache.hits + cache.disk_hits;
        let document =
            hit_source(&mut engine, &mut cache, Some(&archive), &class_hit.origin).unwrap();
        assert_eq!(cache.hits + cache.disk_hits, before + 1);
        assert_eq!(document.source_hash, class_hit.origin.source_hash);
        assert_eq!(document.name, class_hit.origin.name);
        assert!(matched(&document, class_hit).eq_ignore_ascii_case("sample"));
        let manifest = hit_source(
            &mut engine,
            &mut cache,
            Some(&archive),
            &resource_hit.origin,
        )
        .unwrap();
        assert_eq!(manifest.name, resource_hit.origin.name);
        assert!(matched(&manifest, resource_hit).eq_ignore_ascii_case("sample"));
        // Without an index record the source is rendered again, then indexed.
        let mut fresh = SearchCache::default();
        fresh.reset(1, project.classes.len());
        let rendered =
            hit_source(&mut engine, &mut fresh, Some(&archive), &class_hit.origin).unwrap();
        assert_eq!(rendered.source_hash, class_hit.origin.source_hash);
        assert_eq!(rendered.source, document.source);
        assert!(fresh.contains(&class_hit.origin.target));
        let rendered = hit_source(
            &mut engine,
            &mut fresh,
            Some(&archive),
            &resource_hit.origin,
        )
        .unwrap();
        assert_eq!(rendered.source, manifest.source);
        assert!(fresh.contains(&resource_hit.origin.target));
        let before = fresh.hits;
        hit_source(&mut engine, &mut fresh, Some(&archive), &class_hit.origin).unwrap();
        assert_eq!(fresh.hits, before + 1);
        // An indexed resource no longer needs the archive.
        let indexed = hit_source(&mut engine, &mut fresh, None, &resource_hit.origin).unwrap();
        assert_eq!(indexed.source, manifest.source);
        // Retained origins answer from the hit itself.
        let retained = HitOrigin::retaining(document.clone());
        let mut empty = SearchCache::default();
        let answered = hit_source(&mut engine, &mut empty, None, &retained).unwrap();
        assert!(Arc::ptr_eq(&answered, &document));
        assert_eq!(empty.hits + empty.disk_hits, 0);
    }
    #[test]
    fn matching_observes_cancellation_during_dense_regex_iteration() {
        let query = CompiledQuery::new(SearchQuery {
            text: "api".into(),
            regex: true,
            comments: true,
            ..Default::default()
        })
        .unwrap();
        let document = document(&"api ".repeat(100_000));
        let checks = std::cell::Cell::new(0);
        let hits = matches_after_until(document, None, &[], &query, 500, 0, &|| {
            checks.set(checks.get() + 1);
            checks.get() >= 3
        });
        assert!(hits.is_empty());
        assert_eq!(
            checks.get(),
            3,
            "cancellation checked after matching has started"
        );
    }
}
