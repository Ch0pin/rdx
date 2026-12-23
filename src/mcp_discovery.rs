//! Identity-preserving discovery and collision-safe bulk exports.
use super::*;
use crate::native_dex::DexValue;

pub(super) fn check_export_parent(out: &Path) -> Result<()> {
    let parent = out
        .parent()
        .context("Export path has no parent directory")?;
    ensure!(
        parent.is_dir(),
        "Export parent directory missing or not a directory: {}",
        parent.display()
    );
    ensure!(
        !out.exists(),
        "Export directory must be new: {}",
        out.display()
    );
    Ok(())
}
pub(super) fn classes(project: &Project, args: &Value) -> Result<Value> {
    let query = args["query"].as_str().unwrap_or("");
    let sensitive = args["case_sensitive"].as_bool().unwrap_or(true);
    let folded = query.to_lowercase();
    let scope = crate::package_scope::PackageScope::from_args(args)?;
    let items: Vec<_> = project
        .classes
        .iter()
        .filter(|c| {
            scope.matches(c)
                && if sensitive {
                    c.contains(query)
                } else {
                    c.to_lowercase().contains(&folded)
                }
        })
        .map(|c| json!({"class_id":c,"name":c}))
        .collect();
    let absent = items.is_empty();
    let mut result = page(items, args)?;
    result["case_sensitive"] = json!(sensitive);
    result["package_scope"] = scope.describe();
    if absent {
        // Near matches stay project-wide so a class excluded by the scope or
        // queried under an outdated package name is still discoverable, ranking
        // same-simple-name candidates from other packages first.
        let simple = query.rsplit(['.', '/']).next().unwrap_or(query);
        let simple_folded = simple.to_lowercase();
        let mut suggestions: Vec<&String> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        if !simple.is_empty() {
            for c in &project.classes {
                let c_simple = c.rsplit('.').next().unwrap_or(c);
                if c_simple == simple && seen.insert(c.as_str()) {
                    suggestions.push(c);
                }
            }
            for c in &project.classes {
                let c_simple = c.rsplit('.').next().unwrap_or(c);
                if c_simple.to_lowercase() == simple_folded && seen.insert(c.as_str()) {
                    suggestions.push(c);
                }
            }
        }
        for c in &project.classes {
            if c.to_lowercase().contains(&folded) && seen.insert(c.as_str()) {
                suggestions.push(c);
            }
            if suggestions.len() >= 20 {
                break;
            }
        }
        suggestions.truncate(20);
        result["suggestions_scope"] = json!(
            "all loaded classes, prioritizing same-simple-name matches in other packages before case-insensitive substring matches, ignoring package_prefix"
        );
        result["suggestions"] = json!(suggestions);
        result["scope_note"] = json!(if result["suggestions"]
            .as_array()
            .is_some_and(|items| !items.is_empty())
        {
            "No exact match in the requested scope; inspect same-simple-name or near-match candidates from other loaded packages first. Runtime/dynamic loading is also possible if none match."
        } else {
            "No matching definition in the loaded DEX set (check obfuscated packages; runtime/dynamic loading is also possible)."
        });
    }
    Ok(result)
}
pub(super) fn types(
    engine: &NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let requested = required(args, "class_name")?;
    let compact = args["projection"] == "compact";
    let grouped = args["group_by"] == "owner_and_kind";
    ensure!(
        !grouped || compact,
        "group_by=owner_and_kind requires projection=compact"
    );
    let name =
        if requested.starts_with('[') || (requested.starts_with('L') && requested.ends_with(';')) {
            crate::native_engine::disassembly::type_name(requested)
        } else if requested.contains('.') || engine.dex_class(requested).is_some() {
            requested.to_owned()
        } else {
            crate::allocation_references::resolve_target(engine, project, requested, cancel)?
        };
    let mut query = args.clone();
    query.as_object_mut().unwrap().remove("projection");
    query.as_object_mut().unwrap().remove("group_by");
    query["query"] = json!(name);
    query["symbol_kind"] = json!("class");
    query["include_array_components"] = json!(true);
    query["occurrence"] = json!("reference");
    query["match_mode"] = json!("exact");
    // Keep annotation references out of the general identifier index. The
    // decoded DEX directories already provide an exact, bounded projection.
    // Force the complete index/streaming path here: a resumable scan cursor
    // cannot be combined with the annotation page's hit offset.
    query["search_mode"] = json!("index");
    let mut annotation_query = json!({"annotation_type":format!("L{};",name.replace('.',"/")),
        "offset":0,"limit":1});
    if let Some(prefix) = args.get("package_prefix") {
        annotation_query["package_prefix"] = prefix.clone();
    }
    if grouped {
        return grouped_types(
            engine,
            project,
            args,
            &query,
            &annotation_query,
            &name,
            cancel,
        );
    }
    let identifier_page = |query: &Value| {
        if compact {
            engine.search_compact_type_references(query, cancel)
        } else {
            engine.search_identifiers(query, cancel)
        }
    };
    let offset = args["offset"].as_u64().unwrap_or(0) as usize;
    let limit = args["limit"].as_u64().unwrap_or(100) as usize;
    let mut count_query = query.clone();
    count_query["offset"] = json!(0);
    count_query["limit"] = json!(if compact && offset > 0 { 1 } else { limit });
    let count_result = identifier_page(&count_query)?;
    let identifier_count = count_result["total"]
        .as_u64()
        .context("Identifier count unavailable")? as usize;
    let mut result = if offset == 0 || offset >= identifier_count {
        count_result
    } else {
        query["offset"] = json!(offset);
        query["limit"] = json!(limit);
        identifier_page(&query)?
    };
    let mut items = if offset >= identifier_count && offset != 0 {
        Vec::new()
    } else {
        result["items"]
            .as_array()
            .context("Missing identifier items")?
            .clone()
    };
    if !compact {
        for item in &mut items {
            item["reference_kind"] = item["context"].clone();
        }
    }
    let include_annotations =
        items.len() < limit && offset.saturating_add(items.len()) >= identifier_count;
    if include_annotations {
        annotation_query["offset"] = json!(offset.saturating_sub(identifier_count));
        annotation_query["limit"] = json!(limit - items.len());
    }
    let annotations = if compact {
        crate::annotation_usage::search_compact(engine, project, &annotation_query, cancel)?
    } else {
        engine.annotation_usages(project, &annotation_query, cancel)?
    };
    let annotation_count = annotations["total"]
        .as_u64()
        .context("Annotation count unavailable")? as usize;
    let total = identifier_count.saturating_add(annotation_count);
    ensure!(offset <= total, "Invalid matching-occurrence offset");
    if include_annotations {
        for annotation in annotations["items"]
            .as_array()
            .context("Missing annotation items")?
        {
            items.push(if compact {
                compact_annotation_type_item(&name, annotation.clone())
            } else {
                annotation_type_item(&name, annotation)
            });
        }
    }
    // Both sources use a 1 MiB page budget. Apply that budget again to the
    // combined records, in their actual page order, before advancing offset.
    trim_type_page(&mut items, 1024 * 1024)?;
    let source_hash = type_source_hash(
        &name,
        args["package_prefix"].as_str().unwrap_or(""),
        count_result_hash(&result),
        annotations["source_hash"].as_str().unwrap_or(""),
    );
    let end = offset + items.len();
    result["items"] = json!(items);
    result["total"] = json!(total);
    result["offset"] = json!(offset);
    result["next_offset"] = json!((end < total).then_some(end));
    result["exhausted"] = json!(end == total);
    result["pagination_order"] = json!("identifier_references_then_annotation_declaration_order");
    result["annotation_reference_count"] = json!(annotation_count);
    result["source_hash"] = json!(source_hash);
    result["page_byte_budget"] = json!(1024 * 1024);
    result["scope"] = json!(
        "Original DEX instruction and declaration type references, followed by explicit class, field, method, and parameter annotation type references with decoded values. Annotation defaults, nested annotation value types, reflection, and runtime reachability are not inferred."
    );
    if compact {
        result["projection"] = json!("compact");
        result["scope"] = json!(COMPACT_TYPE_SCOPE);
    }
    result["requested_type"] = json!(name);
    result["xml_reference_tool"] = json!("find_layout_references");
    Ok(result)
}

const COMPACT_TYPE_SCOPE: &str = "Original DEX type operands and declarations, followed by explicit class, field, method, and parameter annotation types. Instruction positions are in 16-bit DEX code units. Full projection provides raw words and decoded annotation values.";

fn compact_annotation_type_item(name: &str, mut item: Value) -> Value {
    item["symbol_id"] = json!(name);
    item["reference_kind"] = json!("annotation_type");
    item
}

struct TypeGroups {
    page: scan::Page,
    current: Option<Value>,
    occurrences: usize,
    digest: Sha256,
}

impl TypeGroups {
    fn add(&mut self, item: Value) -> Result<()> {
        let mut owner = serde_json::Map::new();
        for key in [
            "class_id",
            "method_id",
            "field_id",
            "element",
            "dex_entry",
            "member_declaration_index",
            "reference_kind",
        ] {
            if let Some(value) = item.get(key) {
                owner.insert(key.into(), value.clone());
            }
        }
        // Parameter-type declarations group by method. Parameter annotations
        // instead have a distinct annotated owner for each parameter slot.
        if item["element"] == "parameter" {
            owner.insert("parameter_index".into(), item["parameter_index"].clone());
        }
        let owner = Value::Object(owner);
        self.digest.update(serde_json::to_vec(&item)?);
        self.digest.update(b"\n");
        self.occurrences += 1;
        if let Some(current) = self.current.as_mut()
            && current["owner"] == owner
        {
            current["occurrence_count"] = json!(current["occurrence_count"].as_u64().unwrap() + 1);
            return Ok(());
        }
        self.flush()?;
        self.current = Some(json!({"owner":owner,"occurrence_count":1,"first_site":item}));
        Ok(())
    }

    fn flush(&mut self) -> Result<()> {
        if let Some(group) = self.current.take() {
            self.page.add(group)?;
        }
        Ok(())
    }
}

fn grouped_types(
    engine: &NativeEngine,
    project: &Project,
    args: &Value,
    query: &Value,
    annotation_query: &Value,
    name: &str,
    cancel: &AtomicBool,
) -> Result<Value> {
    let mut groups = TypeGroups {
        page: scan::Page::new(args)?,
        current: None,
        occurrences: 0,
        digest: Sha256::new(),
    };
    // The streaming identifier visitor emits each class once; each class's
    // superclass and interfaces, fields, and methods are contiguous. Within
    // a method it emits return, parameter, and instruction sites in that
    // order, independently of which symbol or array operand matched.
    let mut result = engine.visit_type_references(query, cancel, |item| groups.add(item))?;
    let identifiers = groups.occurrences;
    // Annotation owners likewise visit one declaration/parameter slot at a
    // time. Their distinct reference kind keeps the two phases disjoint.
    crate::annotation_usage::visit_type_references(
        engine,
        project,
        annotation_query,
        cancel,
        |item| groups.add(compact_annotation_type_item(name, item)),
    )?;
    groups.flush()?;
    let mut page = groups.page.finish()?;
    result
        .as_object_mut()
        .unwrap()
        .append(page.as_object_mut().unwrap());
    result["source_hash"] = json!(type_source_hash(
        name,
        args["package_prefix"].as_str().unwrap_or(""),
        "owner-and-kind-v1",
        &format!("{:x}", groups.digest.finalize()),
    ));
    result["projection"] = json!("compact");
    result["group_by"] = json!("owner_and_kind");
    result["pagination"] = json!("groups");
    result["offset_unit"] = json!("matching owner and reference-kind groups");
    result["exhausted"] = json!(result["next_offset"].is_null());
    result["pagination_order"] =
        json!("class_then_dex_declaration_order_followed_by_annotation_owners");
    result["occurrence_total"] = json!(groups.occurrences);
    result["annotation_reference_count"] = json!(groups.occurrences - identifiers);
    result["requested_type"] = json!(name);
    result["xml_reference_tool"] = json!("find_layout_references");
    result["scope"] = json!(COMPACT_TYPE_SCOPE);
    result["drill_down"] = json!(
        "first_site gives one exact location for the group. For all individual sites, call find_type_references with projection=full and package_prefix set to owner.class_id, then follow the occurrence pages."
    );
    Ok(result)
}
fn annotation_type_item(name: &str, annotation: &Value) -> Value {
    let mut item = annotation.clone();
    item["symbol_id"] = json!(name);
    item["symbol_name"] = json!(name.rsplit('.').next().unwrap_or(name));
    item["symbol_kind"] = json!("class");
    item["occurrence"] = json!("reference");
    item["context"] = json!("annotation_type");
    item["reference_kind"] = json!("annotation_type");
    item["code_unit_offset"] = Value::Null;
    item
}
fn trim_type_page(items: &mut Vec<Value>, budget: usize) -> Result<()> {
    let mut bytes = 0usize;
    let mut keep = 0usize;
    for item in items.iter() {
        let size = serde_json::to_vec(item)?.len();
        ensure!(
            size <= 1024 * 1024,
            "Type reference record exceeds output budget"
        );
        if bytes.saturating_add(size) > budget {
            break;
        }
        bytes += size;
        keep += 1;
    }
    items.truncate(keep);
    Ok(())
}
fn type_source_hash(
    name: &str,
    prefix: &str,
    identifier_hash: &str,
    annotation_hash: &str,
) -> String {
    let mut hash = Sha256::new();
    for part in [
        "type-references-v2",
        name,
        prefix,
        identifier_hash,
        annotation_hash,
    ] {
        hash.update(part.as_bytes());
        hash.update([0]);
    }
    format!("{:x}", hash.finalize())
}
fn count_result_hash(result: &Value) -> &str {
    result["source_hash"]
        .as_str()
        .or_else(|| result["index_hash"].as_str())
        .unwrap_or("")
}
pub(super) fn metadata(
    engine: &NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    let query = required(args, "query")?;
    let sensitive = args["case_sensitive"].as_bool().unwrap_or(true);
    let folded = query.to_lowercase();
    let mut page = scan::Page::new(args)?;
    for name in &project.classes {
        ensure!(!cancel.load(Ordering::Relaxed), "CANCELLED");
        if !scan::package_matches(name, args) {
            continue;
        }
        let c = engine.dex_class(name).context("Missing project class")?;
        let Some(set) = c
            .symbols
            .annotations
            .get(&c.annotations_offset)
            .and_then(|d| d.class.as_ref())
        else {
            continue;
        };
        for a in set.iter().filter(|a| {
            c.symbols
                .types
                .get(a.type_idx as usize)
                .is_some_and(|t| t.as_ref() == "Lkotlin/Metadata;")
        }) {
            for (key, value) in &a.elements {
                if c.symbols
                    .strings
                    .get(*key as usize)
                    .is_none_or(|k| k != "d2")
                {
                    continue;
                }
                let DexValue::Array(values) = value else {
                    continue;
                };
                for (index, value) in values.iter().enumerate() {
                    let DexValue::String(i) = value else { continue };
                    let text = c
                        .symbols
                        .strings
                        .get(*i as usize)
                        .context("Invalid metadata string")?;
                    if if sensitive {
                        text.contains(query)
                    } else {
                        text.to_lowercase().contains(&folded)
                    } {
                        page.add(json!({"class_id":name,"descriptor":c.descriptor.as_ref(),"annotation":"kotlin.Metadata","string_table":"d2","index":index,"value":text.chars().take(4096).collect::<String>(),"value_truncated":text.chars().count()>4096,"relationship":"metadata_string_evidence","verified_declaration_alias":false}))?;
                    }
                }
            }
        }
    }
    let mut result = page.finish()?;
    result["scope"] = json!(
        "Class kotlin.Metadata d2 strings; table entries may name referenced types or members. Original declaration aliases require decoding d1 and are not inferred."
    );
    Ok(result)
}
pub(super) fn export_package(
    engine: &mut NativeEngine,
    project: &Project,
    args: &Value,
    cancel: &AtomicBool,
) -> Result<Value> {
    exports::synchronous(engine, project, args, cancel)
}

#[cfg(test)]
mod type_reference_tests {
    use super::*;
    #[test]
    fn mixed_identifier_annotation_page_is_contiguous_and_byte_bounded() {
        let annotation = json!({"class_id":"wv.j1","method_id":"wv.j1.a()V","element":"parameter","parameter_index":0,"annotation_type":"Lkd0/y;","values":{"value":{"kind":"string","value":"x"}}});
        let mut page = vec![
            json!({"symbol_id":"kd0.y","context":"instruction"}),
            annotation_type_item("kd0.y", &annotation),
            annotation_type_item("kd0.y", &annotation),
        ];
        let budget = serde_json::to_vec(&page[0]).unwrap().len()
            + serde_json::to_vec(&page[1]).unwrap().len();
        trim_type_page(&mut page, budget).unwrap();
        assert_eq!(page.len(), 2);
        assert_eq!(page[0]["context"], "instruction");
        assert_eq!(page[1]["reference_kind"], "annotation_type");
        assert_eq!(page[1]["parameter_index"], 0);
        assert_eq!(page[1]["values"]["value"]["value"], "x");
        let offset = 1usize;
        let total = 4usize;
        assert_eq!(offset + page.len(), 3);
        assert!(offset + page.len() < total);
    }
    #[test]
    fn composite_hash_changes_with_annotation_values_and_scope() {
        let a = json!({"values":{"value":"one"}});
        let b = json!({"values":{"value":"two"}});
        let hash = |v: &Value| format!("{:x}", Sha256::digest(serde_json::to_vec(v).unwrap()));
        assert_ne!(
            type_source_hash("kd0.y", "wv", "identifiers", &hash(&a)),
            type_source_hash("kd0.y", "wv", "identifiers", &hash(&b))
        );
        assert_ne!(
            type_source_hash("kd0.y", "wv", "identifiers", &hash(&a)),
            type_source_hash("kd0.y", "yv", "identifiers", &hash(&a))
        );
    }
}
