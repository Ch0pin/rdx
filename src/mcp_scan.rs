//! Bounded, deterministic native metadata scans. Never retain the full match set.
use super::*;
use crate::native_dex::{DexAnnotationSet, DexClass, DexValue};
use crate::native_engine::disassembly;

pub(super) struct Page {
    start: usize,
    limit: usize,
    total: usize,
    bytes: usize,
    full: bool,
    items: Vec<Value>,
    hash: Sha256,
}
impl Page {
    pub(super) fn new(args: &Value) -> Result<Self> {
        let limit = args["limit"].as_u64().unwrap_or(100) as usize;
        ensure!((1..=500).contains(&limit), "limit must be 1..500");
        Ok(Self {
            start: args["offset"].as_u64().unwrap_or(0) as usize,
            limit,
            total: 0,
            bytes: 0,
            full: false,
            items: Vec::new(),
            hash: Sha256::new(),
        })
    }
    pub(super) fn add(&mut self, item: Value) -> Result<()> {
        let encoded = serde_json::to_vec(&item)?;
        self.hash.update(&encoded);
        self.hash.update(b"\n");
        if self.total >= self.start && self.items.len() < self.limit && !self.full {
            if self.bytes + encoded.len() > 1024 * 1024 {
                ensure!(
                    !self.items.is_empty(),
                    "RESULT_TOO_LARGE: one record exceeds 1 MiB"
                );
                self.full = true;
            } else {
                self.bytes += encoded.len();
                self.items.push(item);
            }
        }
        self.total += 1;
        Ok(())
    }
    pub(super) fn finish(self) -> Result<Value> {
        ensure!(self.start <= self.total, "Invalid offset");
        let end = self.start + self.items.len();
        Ok(
            json!({"items":self.items,"total":self.total,"offset":self.start,"next_offset":(end<self.total).then_some(end),"complete":true,"source_hash":format!("{:x}",self.hash.finalize()),"page_byte_budget":1048576}),
        )
    }
}
pub(super) fn package_matches(name: &str, args: &Value) -> bool {
    let prefix = args["package_prefix"]
        .as_str()
        .unwrap_or("")
        .trim_end_matches('.');
    prefix.is_empty()
        || name == prefix
        || name
            .strip_prefix(prefix)
            .is_some_and(|s| s.starts_with('.'))
}
fn strings(
    value: &DexValue,
    cancel: &AtomicBool,
    emit: &mut impl FnMut(u32) -> Result<()>,
) -> Result<()> {
    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
    match value {
        DexValue::String(i) => emit(*i)?,
        DexValue::Array(v) => {
            for x in v {
                strings(x, cancel, emit)?;
            }
        }
        DexValue::Annotation { elements, .. } => {
            for (_, x) in elements {
                strings(x, cancel, emit)?;
            }
        }
        _ => {}
    }
    Ok(())
}
/// Enumerate annotation owners in declaration order, including parameter slots.
pub(super) fn annotation_sets(
    class: &DexClass,
    name: &str,
    mut emit: impl FnMut(Value, &DexAnnotationSet) -> Result<()>,
) -> Result<()> {
    let Some(d) = class.symbols.annotations.get(&class.annotations_offset) else {
        return Ok(());
    };
    if let Some(set) = &d.class {
        emit(json!({"class_id":name,"element":"class"}), set)?;
    }
    for (i, f) in class.fields.iter().enumerate() {
        if let Some(Some(set)) = d.fields.get(i) {
            emit(
                json!({"class_id":name,"field_id":format!("{name}.{}:{}",f.name,f.field_type),"element":"field"}),
                set,
            )?;
        }
    }
    for (i, m) in class.methods.iter().enumerate() {
        let id = disassembly::method_id(m);
        if let Some(Some(set)) = d.methods.get(i) {
            emit(
                json!({"class_id":name,"method_id":id,"element":"method"}),
                set,
            )?;
        }
        if let Some(params) = d.parameters.get(i) {
            for (p, set) in params.iter().enumerate() {
                if let Some(set) = set {
                    emit(
                        json!({"class_id":name,"method_id":id,"element":"parameter","parameter_index":p}),
                        set,
                    )?;
                }
            }
        }
    }
    Ok(())
}
pub(super) fn literals(
    engine: &NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let query = required(args, "query")?;
    ensure!(query.len() <= 4096, "Query exceeds 4096 bytes");
    let mut page = Page::new(args)?;
    let mut scanned_classes = 0;
    for name in &project.classes {
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        if !package_matches(name, args) {
            continue;
        }
        scanned_classes += 1;
        let c = engine
            .dex_class(name)
            .context("Missing class during literal scan")?;
        let mut emit = |index: u32, owner: &Value, pc: Option<usize>| -> Result<()> {
            ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
            let value = c
                .symbols
                .strings
                .get(index as usize)
                .context("Invalid string operand")?;
            if !(if args["match_mode"] == "exact" {
                value == query
            } else {
                value.contains(query)
            }) {
                return Ok(());
            }
            let mut item = owner.clone();
            item["class_id"] = json!(name);
            item["dex_class_id"] = json!(name);
            item["string_index"] = json!(index);
            item["code_unit_offset"] = json!(pc);
            item["value"] = json!(value.chars().take(4096).collect::<String>());
            item["value_chars"] = json!(value.chars().count());
            item["value_truncated"] = json!(value.chars().count() > 4096);
            page.add(item)
        };
        let mut statics = c.static_values.iter();
        for f in &c.fields {
            if f.is_static
                && let Some(v) = statics.next()
            {
                let owner = json!({"field_id":format!("{name}.{}:{}",f.name,f.field_type),"method_id":null,"kind":"static_value","parameter_index":null});
                strings(v, cancel, &mut |i| emit(i, &owner, None))?;
            }
        }
        annotation_sets(c, name, |mut owner, set| {
            owner["kind"] = json!(format!("{}_annotation", owner["element"].as_str().unwrap()));
            owner.as_object_mut().unwrap().remove("element");
            for a in set.iter() {
                for (_, v) in &a.elements {
                    strings(v, cancel, &mut |i| emit(i, &owner, None))?;
                }
            }
            Ok(())
        })?;
        for m in &c.methods {
            let Some(code) = &m.code else {
                continue;
            };
            let owner = json!({"method_id":disassembly::method_id(m),"field_id":null,"kind":"instruction","parameter_index":null});
            let words = &code.instructions;
            let mut pc = 0;
            while pc < words.len() {
                ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                let width = disassembly::width(words, pc)
                    .context("Malformed instruction during literal scan")?;
                ensure!(
                    pc + width <= words.len(),
                    "Truncated instruction during literal scan"
                );
                match words[pc] as u8 {
                    0x1a => emit(u32::from(words[pc + 1]), &owner, Some(pc))?,
                    0x1b => emit(
                        u32::from(words[pc + 1]) | (u32::from(words[pc + 2]) << 16),
                        &owner,
                        Some(pc),
                    )?,
                    _ => {}
                }
                pc += width;
            }
        }
    }
    let mut result = page.finish()?;
    result["search_mode"] = json!("streaming");
    result["index_complete"] = json!(false);
    result["scan_complete"] = json!(true);
    result["scanned_project_classes"] = json!(scanned_classes);
    result["project_classes"] = json!(project.classes.len());
    result["coverage"] = json!(
        "All loaded classes matching package_prefix; const-string/jumbo and encoded static/annotation strings. No dynamic string reconstruction."
    );
    result["ordering"] = json!(
        "class declaration order, static values, annotations, instructions; stable while project is unchanged"
    );
    Ok(result)
}

pub(super) const MAX_ASSET_QUERIES: usize = 16;
pub(super) const MAX_ASSET_QUERY_BYTES: usize = 4096;
pub(super) const MAX_ASSET_QUERY_BATCH_BYTES: usize = 16 * 1024;
const MAX_ASSET_BYTES: u64 = 8 * 1024 * 1024;
const MAX_ASSET_DIAGNOSTICS: usize = 100;
const MAX_BATCH_DIAGNOSTICS_BYTES: usize = 128 * 1024;

pub(super) fn asset_queries(args: &Value) -> Result<Vec<&str>> {
    let Some(batch) = args.get("queries") else {
        return Ok(vec![required(args, "query")?]);
    };
    ensure!(args["scope"] == "assets", "queries requires scope=assets");
    ensure!(
        args.get("query").is_none(),
        "Supply either query or queries"
    );
    let items = batch
        .as_array()
        .context("queries must be an array of strings")?;
    ensure!(
        (1..=MAX_ASSET_QUERIES).contains(&items.len()),
        "queries must contain 1..={MAX_ASSET_QUERIES} strings"
    );
    let mut total_bytes = 0;
    let mut queries = Vec::with_capacity(items.len());
    for item in items {
        let query = item.as_str().context("queries must contain strings")?;
        ensure!(
            (1..=MAX_ASSET_QUERY_BYTES).contains(&query.len()),
            "Each asset query must contain 1..={MAX_ASSET_QUERY_BYTES} UTF-8 bytes"
        );
        total_bytes += query.len();
        queries.push(query);
    }
    ensure!(
        total_bytes <= MAX_ASSET_QUERY_BATCH_BYTES,
        "queries exceed the {MAX_ASSET_QUERY_BATCH_BYTES}-byte aggregate limit"
    );
    Ok(queries)
}

fn asset_search_text(text: &str, sensitive: bool) -> std::borrow::Cow<'_, str> {
    if sensitive {
        text.into()
    } else {
        text.to_lowercase().into()
    }
}

/// Stream asset contents one archive member at a time. Never retain a corpus.
pub(super) fn assets(
    engine: &NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    ensure!(
        args.get("config").is_none(),
        "config applies to scope=resource_table; asset files have no ARSC configuration"
    );
    let queries = asset_queries(args)?;
    let batch = args.get("queries").is_some();
    let sensitive = args["case_sensitive"].as_bool().unwrap_or(true);
    let needles: Vec<_> = queries
        .iter()
        .map(|query| asset_search_text(query, sensitive))
        .collect();
    let mut files: Vec<_> = project
        .resources
        .iter()
        .filter(|p| {
            p.split('/').any(|s| s == "assets")
                && p.starts_with(args["asset_prefix"].as_str().unwrap_or(""))
        })
        .collect();
    files.sort();
    files.dedup();
    let total_files = files.len();
    let mut reader = engine.resource_reader()?;
    let mut page = Page::new(args)?;
    let mut totals = vec![0; queries.len()];
    let mut scanned = 0;
    let mut skipped = 0;
    let mut diagnostics = Vec::new();
    let include_details = args["include_skipped_details"].as_bool().unwrap_or(false);
    let mut diagnostics_hash = Sha256::new();
    // Sum encoded rows and delimiters, including the surrounding array.
    let mut diagnostics_bytes = 1;
    let mut diagnostics_budget_limited = false;
    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
    for path in files {
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        let bytes = reader.read_path(path, MAX_ASSET_BYTES);
        let content = bytes
            .as_deref()
            .map_err(ToString::to_string)
            .and_then(|bytes| {
                crate::engine::archive_text(bytes).map_err(|error| error.to_string())
            });
        match content {
            Ok(content) => {
                scanned += 1;
                let mut hits = vec![(0, Vec::new()); queries.len()];
                for (i, line) in content.lines().enumerate() {
                    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
                    let haystack = asset_search_text(line, sensitive);
                    let mut line_preview = None;
                    for (needle, (count, preview)) in needles.iter().zip(&mut hits) {
                        if haystack.contains(needle.as_ref()) {
                            *count += 1;
                            if preview.len() < 8 {
                                let evidence = line_preview.get_or_insert_with(|| {
                                    let mut chars = line.chars();
                                    let text = chars.by_ref().take(512).collect::<String>();
                                    json!({"line":i+1,"text":text,"text_truncated":chars.next().is_some()})
                                });
                                preview.push(evidence.clone());
                            }
                        }
                    }
                }
                let path_text = asset_search_text(path, sensitive);
                let mut source_hash = None;
                for (index, ((count, preview), needle)) in
                    hits.into_iter().zip(&needles).enumerate()
                {
                    let matched_path = path_text.contains(needle.as_ref());
                    if count > 0 || matched_path {
                        let hash = source_hash
                            .get_or_insert_with(|| crate::engine::source_identity(content));
                        let mut row = json!({"resource_path":path,"matched_path":matched_path,"matching_lines":count,
                            "preview":preview,"preview_truncated":count>8,"source_hash":hash.as_str(),"size_bytes":content.len()});
                        if batch {
                            row["query_index"] = json!(index);
                        }
                        totals[index] += 1;
                        page.add(row)?;
                    }
                }
            }
            Err(e) => {
                skipped += 1;
                let diagnostic = json!({"resource_path":path,"reason":e});
                let encoded = serde_json::to_vec(&diagnostic)?;
                diagnostics_hash.update(&encoded);
                diagnostics_hash.update(b"\n");
                if include_details
                    && diagnostics.len() < MAX_ASSET_DIAGNOSTICS
                    && !diagnostics_budget_limited
                {
                    diagnostics_bytes += encoded.len() + 1;
                    if !batch || diagnostics_bytes <= MAX_BATCH_DIAGNOSTICS_BYTES {
                        diagnostics.push(diagnostic);
                    } else {
                        diagnostics_budget_limited = true;
                    }
                }
            }
        }
    }
    ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
    let mut result = page.finish()?;
    if batch {
        group_asset_page(&mut result, &queries, &totals)?;
        result["limit"] = json!(args["limit"].as_u64().unwrap_or(100));
    }
    result["scope"] = json!("assets");
    result["complete"] = json!(skipped == 0);
    result["coverage"] = json!({"files_total":total_files,"text_files_scanned":scanned,"files_skipped":skipped,"skipped_files":if include_details {json!(diagnostics)} else {Value::Null},"skipped_details_included":include_details,"diagnostics_id":format!("{:x}",diagnostics_hash.finalize()),"diagnostics_truncated":include_details && skipped>diagnostics.len(),"skipped_details_hint":if !include_details && skipped>0 {Some("Repeat with include_skipped_details=true to read skipped-file reasons (up to 100)")}else{None},"per_file_byte_limit":MAX_ASSET_BYTES});
    if batch {
        result["coverage"]["skipped_details_byte_budget"] = json!(MAX_BATCH_DIAGNOSTICS_BYTES);
    }
    Ok(result)
}

fn group_asset_page(result: &mut Value, queries: &[&str], totals: &[usize]) -> Result<()> {
    let Some(Value::Array(rows)) = result.as_object_mut().and_then(|page| page.remove("items"))
    else {
        bail!("Missing asset page items");
    };
    let mut items = vec![Vec::new(); queries.len()];
    for mut row in rows {
        let index = row
            .as_object_mut()
            .context("Expected asset row")?
            .remove("query_index")
            .and_then(|index| index.as_u64())
            .context("Missing asset query index")? as usize;
        items
            .get_mut(index)
            .context("Invalid asset query index")?
            .push(row);
    }
    let groups: Vec<_> = queries.iter().zip(totals).zip(items).enumerate().map(|(index, ((query, total), items))| {
        json!({"query_index":index,"query":query,"total":total,"items":items})
    }).collect();
    result["groups"] = json!(groups);
    result["pagination_order"] = json!("resource_path_then_query_index");
    result["offset_unit"] = json!("matching asset-query pairs");
    Ok(())
}
