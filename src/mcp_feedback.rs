//! Cheap query feedback: no source rendering or additional indexes.
use super::*;

pub(super) const CLASS_LITERAL_GUIDANCE: &str = "For X.class or const-class references, call find_type_references with the class FQCN or DEX descriptor and inspect full-projection instruction rows for opcode_value=28 (0x1c).";

/// Treat a recognizable literal-shaped query as a suggestion, without changing its search.
pub(super) fn class_literal_hint(result: &mut Value, args: &Value) {
    if args["scope"] == "resources" || args["regex"] == true {
        return;
    }
    let Some(query) = args["query"]
        .as_str()
        .map(str::trim)
        .filter(|text| text.len() <= 4096)
    else {
        return;
    };
    let Some(class_name) = class_literal_target(query) else {
        return;
    };
    let mut suggested_args = class_name.map(|name| json!({"class_name":name}));
    let prefixes = args["package_prefix"].as_array();
    let prefix = args["package_prefix"].as_str().or_else(|| {
        prefixes
            .filter(|items| items.len() == 1)
            .and_then(|items| items[0].as_str())
    });
    let scope_note = if prefixes.is_some_and(|items| items.len() > 1) {
        Some(
            "The source query uses multiple package filters. Run find_type_references for one intended package_prefix at a time.",
        )
    } else if prefix == Some(crate::package_scope::OBFUSCATED_ROOT) {
        Some(
            "The obfuscated-root scope uses a heuristic. Choose explicit package prefixes to scope find_type_references.",
        )
    } else {
        if let (Some(suggested), Some(prefix)) =
            (&mut suggested_args, prefix.filter(|p| !p.is_empty()))
        {
            suggested["package_prefix"] = json!(prefix);
        }
        None
    };
    let mut hint = json!({
        "tool":"find_type_references","arguments":suggested_args,
        "target_status":if class_name.is_some() {"query_candidate"} else {"class_name_required"},
        "opcode":"const-class","opcode_value":0x1c,"message":CLASS_LITERAL_GUIDANCE
    });
    if let Some(note) = scope_note {
        hint["scope_note"] = json!(note);
    }
    result["class_literal_search_hint"] = hint;
}

fn class_literal_target(query: &str) -> Option<Option<&str>> {
    let class_name = |name: &str| {
        name.split('.').all(|segment| {
            let mut chars = segment.chars();
            chars
                .next()
                .is_some_and(|c| c.is_alphabetic() || matches!(c, '$' | '_'))
                && chars.all(|c| c.is_alphanumeric() || matches!(c, '$' | '_'))
        })
    };
    if let Some(name) = query.strip_suffix(".class") {
        let primitive = matches!(
            name,
            "boolean" | "byte" | "char" | "short" | "int" | "long" | "float" | "double" | "void"
        );
        return (!primitive && class_name(name)).then_some(Some(name));
    }
    // Disassembly lines may start with a hexadecimal DEX code-unit offset.
    let instruction = query
        .split_once(':')
        .filter(|(offset, _)| {
            (1..=8).contains(&offset.len()) && offset.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
        .map_or(query, |(_, instruction)| instruction.trim_start());
    if instruction == "const-class" {
        return Some(None);
    }
    let operands = instruction
        .strip_prefix("const-class")?
        .strip_prefix(char::is_whitespace)?
        .trim();
    let is_dex_register = |token: &str| {
        token.strip_prefix(['v', 'p']).is_some_and(|number| {
            !number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())
        })
    };
    let operand = match operands.split_once(',') {
        Some((register, operand)) => {
            if !is_dex_register(register.trim()) {
                return None;
            }
            operand.trim()
        }
        None if is_dex_register(operands) => return None,
        None => operands,
    };
    (class_name(operand) || crate::method_lookup::is_reference_descriptor(operand))
        .then_some(Some(operand))
}

/// Canonical parameter names with the aliases each tool accepts. Schema
/// generation and request normalization share this table, so an alias is
/// always advertised, never inferred. Aliases never change meaning.
pub(super) fn argument_aliases(name: &str) -> Vec<(&'static str, &'static [&'static str])> {
    let mut table: Vec<(&'static str, &'static [&'static str])> = Vec::new();
    if matches!(
        name,
        "get_method_source"
            | "search_method_source"
            | "get_call_graph"
            | "get_hook_targets"
            | "get_guard_summary"
            | "export_source"
            | "resolve_reference"
            | "resolve_switch_case_callers"
    ) {
        table.push(("method_id", &["method_signature", "signature"]));
    }
    if matches!(
        name,
        "get_class_source"
            | "get_method_source"
            | "get_class_disassembly"
            | "get_android_manifest"
            | "get_resource_file"
    ) {
        table.push(("limit", &["max_chars"]));
    }
    if matches!(name, "search_method_source" | "search_class_source") {
        table.push(("start_line", &["line_start"]));
    }
    match name {
        "open_apk" => table.push(("path", &["apk_path"])),
        "run_plugin_analysis" => table.push(("class_id", &["class_name"])),
        "get_resource_file" => table.push(("resource_path", &["path", "file_path"])),
        "export_source" => table.push(("class_name", &["class_id"])),
        "get_call_graph_batch" => {
            table.push((
                "method_ids",
                &["method_id", "method_signature", "signature"],
            ));
        }
        "find_string_references" => table.push(("query", &["value", "string", "literal", "text"])),
        "find_type_references" | "find_layout_references" => {
            table.push(("class_name", &["type_name", "class_id", "type"]));
        }
        "find_integer_references" => table.push(("values", &["value"])),
        "find_config_key_consumers" => table.push(("key", &["query", "value", "config_key"])),
        "search_classes_by_keyword"
        | "search_code"
        | "start_source_search"
        | "search_kotlin_metadata"
        | "search_resource_xml"
        | "search_resources"
        | "get_all_classes"
        | "get_all_resource_file_names"
        | "get_strings"
        | "get_dex_strings" => table.push(("query", &["keyword", "text", "value"])),
        _ => {}
    }
    table
}

pub(super) fn is_stringified_json_array(value: &Value) -> bool {
    value.as_str().is_some_and(|text| {
        let trimmed = text.trim();
        trimmed.starts_with('[')
            && trimmed.ends_with(']')
            && serde_json::from_str::<Value>(trimmed).is_ok_and(|parsed| parsed.is_array())
    })
}

pub(super) fn bounded_received(value: &Value) -> Value {
    match value {
        Value::String(s) if s.len() > 96 => {
            let mut preview: String = s.chars().take(64).collect();
            preview.push('…');
            Value::String(preview)
        }
        Value::Array(_) | Value::Object(_) => {
            if serde_json::to_vec(value).is_ok_and(|bytes| bytes.len() <= 96) {
                value.clone()
            } else if let Some(arr) = value.as_array() {
                json!(format!("<array len={}>", arr.len()))
            } else {
                json!("<object>")
            }
        }
        _ => value.clone(),
    }
}

pub(super) fn property_expected_type(property: &Value) -> Option<&'static str> {
    match &property["type"] {
        Value::String(kind) => match kind.as_str() {
            "string" => Some("string"),
            "integer" => Some("integer"),
            "boolean" => Some("boolean"),
            "array" => Some("array"),
            "object" => Some("object"),
            _ => None,
        },
        Value::Array(kinds) => {
            if kinds == &vec![json!("string"), json!("array")] {
                Some("string | array")
            } else if kinds == &vec![json!("string"), json!("integer")] {
                Some("string | integer")
            } else {
                None
            }
        }
        _ if property.get("anyOf").is_some() => Some("integer | string | array"),
        _ => None,
    }
}

fn edit_distance(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    let (m, n) = (a.len(), b.len());
    if m == 0 {
        return n;
    }
    if n == 0 {
        return m;
    }
    let mut prev2 = vec![0usize; n + 1];
    let mut prev = (0..=n).collect::<Vec<_>>();
    let mut curr = vec![0usize; n + 1];
    for i in 1..=m {
        curr[0] = i;
        for j in 1..=n {
            let cost = usize::from(a[i - 1] != b[j - 1]);
            let mut best = (prev[j] + 1).min(curr[j - 1] + 1).min(prev[j - 1] + cost);
            if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                best = best.min(prev2[j - 2] + 1);
            }
            curr[j] = best;
        }
        std::mem::swap(&mut prev2, &mut prev);
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[n]
}

/// Find the closest valid parameter name and an optional actionable hint.
pub(super) fn suggest_parameter(
    tool: &str,
    unknown: &str,
    properties: &serde_json::Map<String, Value>,
) -> (Option<String>, Option<&'static str>) {
    let has = |k: &str| properties.contains_key(k);
    match unknown {
        "annotation" | "annotations" | "annotation_name" | "annotation_class"
            if has("annotation_type") =>
        {
            return (Some("annotation_type".into()), None);
        }
        "component_types" | "components" if has("component_type") => {
            return (Some("component_type".into()), None);
        }
        "line_offset" => {
            if has("line_start") {
                return (
                    Some("line_start".into()),
                    Some(
                        "Use line_start/line_end for 1-based line ranges or offset/limit for character paging.",
                    ),
                );
            }
            if has("start_line") {
                return (
                    Some("start_line".into()),
                    Some("Use start_line (1-based) or resume_cursor from a previous page."),
                );
            }
            if has("line") {
                return (Some("line".into()), None);
            }
            if has("offset") {
                return (
                    Some("offset".into()),
                    Some("offset counts zero-based items or characters, not lines."),
                );
            }
        }
        "start_line" if has("line_start") => {
            return (
                Some("line_start".into()),
                Some("Use one-based inclusive line_start and optional line_end."),
            );
        }
        "end_line" | "to_line" if has("line_end") => {
            return (
                Some("line_end".into()),
                Some("Use one-based inclusive line_start and line_end."),
            );
        }
        "from_line" => {
            if has("line_start") {
                return (Some("line_start".into()), None);
            }
            if has("start_line") {
                return (Some("start_line".into()), None);
            }
        }
        "max_lines" | "line_limit" | "num_lines" => {
            if has("line_end") {
                return (
                    Some("line_end".into()),
                    Some(
                        "Specify one-based inclusive line_start and line_end, or limit/max_chars for characters.",
                    ),
                );
            }
            if has("limit") {
                return (Some("limit".into()), None);
            }
        }
        "argument_index" | "argument_literal" if tool == "get_call_graph_batch" => {
            return (
                None,
                Some(
                    "argument_index and argument_literal are supported on single-root get_call_graph(projection=\"call_sites\"), not get_call_graph_batch.",
                ),
            );
        }
        "field" | "field_id" | "field_name"
            if matches!(tool, "get_method_source" | "search_method_source") =>
        {
            return (
                None,
                Some(
                    "Select a method with method_id or class_name + method_name; use find_field_references or get_fields_of_class for fields.",
                ),
            );
        }
        "class" | "fqcn" | "target_class" => {
            if has("class_id") {
                return (Some("class_id".into()), None);
            }
            if has("class_name") {
                return (Some("class_name".into()), None);
            }
        }
        "method" | "target_method" => {
            if has("method_id") {
                return (Some("method_id".into()), None);
            }
            if has("method_name") {
                return (Some("method_name".into()), None);
            }
        }
        "package_scope" if has("package_prefix") => {
            return (
                Some("package_prefix".into()),
                Some(if properties["package_prefix"]["type"] == "string" {
                    "Use package_prefix with a single package name."
                } else {
                    "Use package_prefix with a string or native JSON array of strings."
                }),
            );
        }
        "package" | "packages" | "prefix" | "pkg" if has("package_prefix") => {
            return (Some("package_prefix".into()), None);
        }
        "output" | "output_dir" | "output_path" | "dest" if has("out_path") => {
            return (Some("out_path".into()), None);
        }
        "cursor" | "next_cursor" | "page_token" if has("resume_cursor") => {
            return (Some("resume_cursor".into()), None);
        }
        "page_size" | "max_results" if has("limit") => {
            return (Some("limit".into()), None);
        }
        "pattern" | "needle" | "search" if has("query") => {
            return (Some("query".into()), None);
        }
        "ignore_case" | "case_insensitive" if has("case_sensitive") => {
            return (
                Some("case_sensitive".into()),
                Some(
                    "case_sensitive is a boolean (default true); set case_sensitive=false for case-insensitive matching.",
                ),
            );
        }
        "exported" if has("exported_state") => {
            return (Some("exported_state".into()), None);
        }
        _ => {}
    }

    let aliases_set: std::collections::HashSet<&str> = argument_aliases(tool)
        .into_iter()
        .flat_map(|(_, names)| names.iter().copied())
        .collect();
    let norm = |s: &str| -> String {
        s.chars()
            .filter(|c| *c != '_' && *c != '-')
            .flat_map(char::to_lowercase)
            .collect()
    };
    let u_lower = unknown.to_lowercase();
    let u_norm = norm(unknown);
    if u_norm.is_empty() {
        return (None, None);
    }

    // 1. Exact match ignoring underscores/hyphens/case (e.g. outpath -> out_path, typename -> type_name).
    if let Some(found) = properties
        .keys()
        .filter(|k| norm(k) == u_norm)
        .min_by_key(|k| usize::from(aliases_set.contains(k.as_str())))
    {
        return (Some(found.clone()), None);
    }

    // 2. Singular/plural normalization (e.g. component_types -> component_type).
    let singular = |s: &str| -> String {
        if let Some(stem) = s.strip_suffix("ies") {
            format!("{stem}y")
        } else if let Some(stem) = s.strip_suffix('s') {
            stem.to_owned()
        } else {
            s.to_owned()
        }
    };
    let u_sing = singular(&u_norm);
    if let Some(found) = properties
        .keys()
        .filter(|k| singular(&norm(k)) == u_sing)
        .min_by_key(|k| usize::from(aliases_set.contains(k.as_str())))
    {
        return (Some(found.clone()), None);
    }

    // 3. Token prefix/suffix match when unknown >= 4 chars (e.g. annotation -> annotation_type).
    if u_lower.len() >= 4 {
        let token_matches: Vec<&String> = properties
            .keys()
            .filter(|k| {
                let kl = k.to_lowercase();
                kl.starts_with(&format!("{u_lower}_")) || kl.ends_with(&format!("_{u_lower}"))
            })
            .collect();
        let canonical_matches: Vec<&String> = token_matches
            .iter()
            .copied()
            .filter(|k| !aliases_set.contains(k.as_str()))
            .collect();
        if canonical_matches.len() == 1 {
            return (Some(canonical_matches[0].clone()), None);
        }
        if token_matches.len() == 1 {
            return (Some(token_matches[0].clone()), None);
        }
    }

    // 4. Bounded Damerau-Levenshtein distance.
    let max_dist = match u_lower.len() {
        0..=2 => 0,
        3..=4 => 1,
        5..=8 => 2,
        _ => 3,
    };
    if max_dist > 0
        && let Some((_, best)) = properties
            .keys()
            .filter_map(|k| {
                let d = edit_distance(&u_lower, &k.to_lowercase());
                (d <= max_dist).then_some(((d, usize::from(aliases_set.contains(k.as_str()))), k))
            })
            .min_by_key(|(score, _)| *score)
    {
        return (Some(best.clone()), None);
    }
    (None, None)
}

/// Rewrite aliases to their canonical parameter. A bare value for a list
/// parameter becomes a one-element list (unless it is a stringified JSON array,
/// which stays a string so strict array validation rejects it explicitly).
/// An alias supplied alongside its canonical parameter must carry the same value.
pub(super) fn aliases(name: &str, args: &Value) -> Result<Value> {
    let mut args = args.clone();
    if matches!(name, "get_manifest_components" | "get_manifest_summary")
        && let Some(value) = args.get("exported_only")
    {
        let Some(enabled) = value.as_bool() else {
            return Err(super::ArgumentError {
                message: "Invalid exported_only: exported_only must be a boolean; use exported_state for true/false/unresolved filtering".into(),
                details: json!({
                    "tool": name,
                    "parameter": "exported_only",
                    "received": bounded_received(value),
                    "expected_type": "boolean",
                    "hint": "Set exported_only to true or false, or use exported_state (\"true\", \"false\", \"unresolved\")."
                }),
            }
            .into());
        };
        let object = args
            .as_object_mut()
            .context("Arguments must be an object")?;
        object.remove("exported_only");
        // false disables the convenience filter; an explicit exported_state
        // remains authoritative. true must agree with any explicit state.
        if enabled {
            if object
                .get("exported_state")
                .is_some_and(|state| state != "true")
            {
                return Err(super::ArgumentError {
                    message: "CONFLICTING_ARGUMENTS: exported_only=true requires exported_state=\"true\"; omit exported_state or use exported_only=false".into(),
                    details: json!({
                        "tool": name,
                        "parameter": "exported_only",
                        "hint": "Omit exported_state when exported_only=true, or filter directly with exported_state."
                    }),
                }
                .into());
            }
            object.insert("exported_state".into(), json!("true"));
        }
    }
    let table = argument_aliases(name);
    if table.is_empty() {
        return Ok(args);
    }
    let object = args
        .as_object_mut()
        .context("Arguments must be an object")?;
    for (canonical, names) in table {
        let list = matches!(canonical, "method_ids" | "values");
        let integer_alias = matches!(canonical, "limit" | "start_line");
        if list
            && let Some(single) = object
                .get(canonical)
                .filter(|v| !v.is_array() && !is_stringified_json_array(v))
                .cloned()
        {
            object.insert(canonical.into(), json!([single]));
        }
        let code = if canonical.starts_with("method") {
            "CONFLICTING_METHOD_SELECTORS"
        } else {
            "CONFLICTING_ARGUMENTS"
        };
        for alias in names {
            let Some(value) = object.remove(*alias) else {
                continue;
            };
            if list && is_stringified_json_array(&value) {
                return Err(super::ArgumentError {
                    message: format!(
                        "Invalid {alias}: expected array or scalar element, received a stringified JSON array"
                    ),
                    details: json!({
                        "tool": name,
                        "parameter": alias,
                        "received": bounded_received(&value),
                        "expected_type": "array",
                        "hint": "Pass a native JSON array instead of a JSON-encoded string."
                    }),
                }
                .into());
            }
            let value = if list && !value.is_array() {
                json!([value])
            } else {
                value
            };
            if !if integer_alias {
                // The canonical integer validator reports the range and type.
                true
            } else if list {
                value.as_array().is_some_and(|items| {
                    !items.is_empty()
                        && items
                            .iter()
                            .all(|item| item.as_str().is_none_or(|s| !s.is_empty()))
                })
            } else {
                value.as_str().is_some_and(|s| !s.is_empty())
            } {
                return Err(super::ArgumentError {
                    message: format!("{alias} must be a nonempty value for {canonical}"),
                    details: json!({
                        "tool": name,
                        "parameter": alias,
                        "received": bounded_received(&value),
                        "expected_type": if list { "array" } else { "string" }
                    }),
                }
                .into());
            }
            match object.get(canonical) {
                Some(existing) => {
                    if existing != &value {
                        return Err(super::ArgumentError {
                            message: format!(
                                "{code}: {canonical} and its alias {alias} must agree (aliases: {})",
                                names.join(", ")
                            ),
                            details: json!({
                                "tool": name,
                                "parameter": alias,
                                "hint": format!("Supply either '{canonical}' or '{alias}', not conflicting values.")
                            }),
                        }
                        .into());
                    }
                }
                None => {
                    object.insert(canonical.into(), value);
                }
            }
        }
    }
    Ok(args)
}

pub(super) fn selection(items: &[Value], args: &Value, all_registrations: bool) -> Value {
    let pinned = args["apk_sha256"].as_str().is_some_and(|s| !s.is_empty())
        || args["apk_path"]
            .as_str()
            .is_some_and(|s| Path::new(s).is_absolute());
    let candidates: Vec<_> = items
        .iter()
        .filter(|i| {
            i["state"] == "Running" && i["project_id"].as_str().is_some_and(|s| !s.is_empty())
        })
        .map(|i| json!({"instance_id":i["instance_id"],"project_id":i["project_id"]}))
        .collect();
    let unique = pinned && all_registrations && candidates.len() == 1;
    let mut basis = Vec::new();
    for key in ["package_name", "apk_sha256"] {
        if args[key].as_str().is_some_and(|s| !s.is_empty()) {
            basis.push(key);
        }
    }
    if args["apk_path"]
        .as_str()
        .is_some_and(|s| Path::new(s).is_absolute())
    {
        basis.push("absolute_apk_path");
    }
    // This is a ready candidate observed in the inspected scope, not a second
    // global-uniqueness decision. In particular package-only filters still need
    // APK identity verification before correlating with an installed build.
    let exact: Vec<_> = items
        .iter()
        .filter(|item| {
            item["state"] == "Running"
                && ["instance_id", "project_id"]
                    .iter()
                    .all(|key| item[*key].as_str().is_some_and(|s| !s.is_empty()))
                && super::instance_matches(item, args)
        })
        .collect();
    let recommended = !basis.is_empty() && exact.len() == 1;
    json!({"status": if !pinned {"identity_filter_required"} else if candidates.len()>1 {"ambiguous"}
        else if unique {"unique_healthy_match"} else if !candidates.is_empty() {"matching_candidate_discovery_incomplete"}
        else if all_registrations {"no_healthy_match"} else {"discovery_incomplete"},
        "selected": if unique {candidates[0].clone()} else {Value::Null},
        "candidates":candidates,
        "recommended_pin":if recommended {json!({"instance_id":exact[0]["instance_id"],"project_id":exact[0]["project_id"]})} else {Value::Null},
        "reachable_exact_match_count":if basis.is_empty() {Value::Null} else {json!(exact.len())},
        "recommendation_status":if basis.is_empty() {"exact_filter_required"} else if recommended {"single_observed_match"} else if exact.is_empty() {"no_observed_match"} else {"multiple_observed_matches"},
        "recommendation_basis":basis,
        "recommendation_provisional":if recommended {json!(!unique)} else {Value::Null},
        "recommendation_scope":{"kind":"inspected_registrations","before_result_pagination":true},
        "recommendation_note":"A sole ready match in the inspected scope; does not establish global uniqueness or identity of an installed app. Compare APK identity and preserve discovery warnings. Use resolve_instance(package_name, apk_sha256) for strict selection.",
        "exact_match_unique":if !pinned {Value::Null} else if all_registrations || candidates.len()>1 {json!(unique)} else {Value::Null},
        "uniqueness_scope":"All registrations, independently of result pagination; null means unknown",
        "hint":"Candidates are reachable matches in this registration batch. You may explicitly pin an instance_id/project_id pair; multiple instances can open the same APK. Continue registration discovery to establish global uniqueness."})
}

pub(super) fn component_page(mut records: Vec<Value>, args: &Value) -> Result<Value> {
    records.retain(|record| crate::manifest_summary::exported_matches(record, args));
    crate::manifest_summary::project_records(&mut records, args);
    let hash = crate::engine::source_identity(&serde_json::to_string(&records)?);
    let total = records.len();
    let offset = args["offset"].as_u64().unwrap_or(0) as usize;
    let limit = args["limit"].as_u64().unwrap_or(100) as usize;
    let budget = args["max_bytes"].as_u64().unwrap_or(32768) as usize;
    ensure!(
        offset <= total && (1..=500).contains(&limit),
        "Invalid component page"
    );
    ensure!(
        (1024..=1048576).contains(&budget),
        "max_bytes must be 1024..1048576"
    );
    let mut items = Vec::new();
    let mut bytes = 2;
    for record in records.into_iter().skip(offset).take(limit) {
        let size = serde_json::to_vec(&record)?.len() + usize::from(!items.is_empty());
        if bytes + size > budget {
            ensure!(
                !items.is_empty(),
                "MANIFEST_RECORD_TOO_LARGE: component {} exceeds max_bytes={budget}; use projection=compact, fields, or increase max_bytes (maximum 1048576)",
                record["name"]
            );
            break;
        }
        bytes += size;
        items.push(record);
    }
    let end = offset + items.len();
    Ok(
        json!({"items":items,"total":total,"offset":offset,"next_offset":(end<total).then_some(end),
        "source_hash":hash,"items_bytes":bytes,"max_bytes":budget,"byte_budget_scope":"Serialized items array; response metadata is additional"}),
    )
}

pub(super) fn caller_status(result: &mut Value) {
    if let Some(sites) = result["call_sites"].as_array_mut() {
        for site in sites {
            site["caller_reconstruction"] = site["source_mapping"]["reconstruction_status"]
                .as_str()
                .map(|s| json!(s))
                .unwrap_or(json!("not_attempted"));
        }
        result["reconstruction_note"] = json!(
            "DEX call sites establish invokes, not absence of caller guards. not_attempted means this query did not reconstruct the caller; include_source_locations=true requests bounded reconstruction with reasons and locations."
        );
    }
}

pub(super) fn route_hints(
    result: &mut Value,
    resolved_xml: &str,
    args: &Value,
    component_mode: bool,
    cancel: &AtomicBool,
) -> Result<()> {
    let mut diagnostics = if result["total"] == 0 {
        crate::manifest_summary::near_matches(resolved_xml, args, component_mode, || {
            cancel.load(Ordering::Relaxed)
        })
        .map_err(anyhow::Error::msg)?
    } else {
        json!({"status":"not_needed","warnings":[]})
    };
    result["warnings"] = diagnostics
        .as_object_mut()
        .unwrap()
        .remove("warnings")
        .unwrap();
    result["near_match_diagnostics"] = diagnostics;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn recommended_pin_is_a_scoped_candidate_without_weakening_selection() {
        let item = json!({"instance_id":"i","project_id":"p","state":"Running","package_name":"sample.app","apk_sha256":"a".repeat(64)});
        let package = json!({"package_name":"sample.app"});
        for complete in [false, true] {
            let result = selection(std::slice::from_ref(&item), &package, complete);
            assert_eq!(result["status"], "identity_filter_required");
            assert!(result["selected"].is_null() && result["exact_match_unique"].is_null());
            assert_eq!(
                result["recommended_pin"],
                json!({"instance_id":"i","project_id":"p"})
            );
            assert_eq!(result["reachable_exact_match_count"], 1);
            assert_eq!(result["recommendation_provisional"], true);
            assert_eq!(result["recommendation_basis"], json!(["package_name"]));
        }
        let pinned = json!({"package_name":"sample.app","apk_sha256":"a".repeat(64)});
        let partial = selection(std::slice::from_ref(&item), &pinned, false);
        assert!(partial["selected"].is_null());
        assert_eq!(partial["recommended_pin"]["project_id"], "p");
        assert_eq!(partial["recommendation_provisional"], true);
        let all = selection(std::slice::from_ref(&item), &pinned, true);
        assert_eq!(all["selected"], all["recommended_pin"]);
        assert_eq!(all["exact_match_unique"], true);
        assert_eq!(all["recommendation_provisional"], false);
        let two = selection(&[item.clone(), item.clone()], &package, false);
        assert_eq!(two["reachable_exact_match_count"], 2);
        assert!(two["recommended_pin"].is_null());
        for args in [json!({}), json!({"apk_path":"app.apk"})] {
            let result = selection(std::slice::from_ref(&item), &args, true);
            assert!(result["recommended_pin"].is_null());
            assert!(result["reachable_exact_match_count"].is_null());
        }
        let mismatch = selection(
            std::slice::from_ref(&item),
            &json!({"apk_sha256":"b".repeat(64)}),
            true,
        );
        assert_eq!(mismatch["reachable_exact_match_count"], 0);
        assert!(mismatch["recommended_pin"].is_null());
        for state in ["Loading", "Failed"] {
            let mut item = item.clone();
            item["state"] = json!(state);
            assert_eq!(
                selection(&[item], &package, true)["reachable_exact_match_count"],
                0
            );
        }
    }

    #[test]
    fn recommended_path_pin_uses_native_absolute_paths() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("app.apk");
        let item = json!({"instance_id":"i","project_id":"p","state":"Running","apk_path":path});
        let result = selection(&[item], &json!({"apk_path":path}), false);
        assert_eq!(result["recommended_pin"]["project_id"], "p");
        assert_eq!(result["recommendation_basis"], json!(["absolute_apk_path"]));
        assert!(result["selected"].is_null());
    }
    #[test]
    fn discovery_does_not_claim_global_uniqueness_from_one_batch() {
        let args = json!({"apk_path":"/tmp/app.apk","apk_sha256":"abc"});
        let items = vec![json!({"state":"Running","instance_id":"i","project_id":"p"})];
        let partial = selection(&items, &args, false);
        assert_eq!(partial["status"], "matching_candidate_discovery_incomplete");
        assert!(partial["selected"].is_null());
        assert!(partial["exact_match_unique"].is_null());
        assert_eq!(partial["candidates"][0]["project_id"], "p");
        assert_eq!(selection(&items, &args, true)["exact_match_unique"], true);
        assert_eq!(
            selection(&[items[0].clone(), items[0].clone()], &args, false)["exact_match_unique"],
            false
        );
        assert!(selection(&items, &json!({}), true)["selected"].is_null());
        assert_eq!(selection(&[], &args, true)["status"], "no_healthy_match");
    }
    #[test]
    fn signature_aliases_validate_and_dispatch() {
        let mut engine = NativeEngine::default();
        let project = engine
            .open(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"))
            .unwrap();
        let cancel = AtomicBool::new(false);
        for tool in ["get_method_source", "get_call_graph"] {
            let original = json!({"instance_id":"i","project_id":"p","method_id":"sample.Target.doubleValue(I)I"});
            let expected = dispatch(&mut engine, &project, tool, &original, &cancel).unwrap();
            for alias in ["method_signature", "signature"] {
                let mut args = original.clone();
                args[alias] = args.as_object_mut().unwrap().remove("method_id").unwrap();
                validate(tool, &args).unwrap();
                assert_eq!(
                    dispatch(&mut engine, &project, tool, &args, &cancel).unwrap(),
                    expected
                );
                args["method_id"] = json!("different");
                assert!(
                    validate(tool, &args)
                        .unwrap_err()
                        .to_string()
                        .contains("CONFLICTING_METHOD_SELECTORS")
                );
                args[alias] = Value::Null;
                assert!(validate(tool, &args).is_err());
            }
        }
        for tool in [
            "export_source",
            "resolve_reference",
            "resolve_switch_case_callers",
        ] {
            assert_eq!(
                aliases(tool, &json!({"signature":"example.m()V"})).unwrap()["method_id"],
                "example.m()V"
            );
        }
    }
    #[test]
    fn argument_aliases_normalize_lists_and_reject_conflicts() {
        let typed = aliases(
            "find_type_references",
            &json!({"type_name":"sample.Target","limit":5}),
        )
        .unwrap();
        assert_eq!(typed, json!({"class_name":"sample.Target","limit":5}));
        assert_eq!(
            aliases("find_string_references", &json!({"value":"token"})).unwrap()["query"],
            "token"
        );
        assert_eq!(
            aliases("find_config_key_consumers", &json!({"query":"api_key"})).unwrap()["key"],
            "api_key"
        );
        assert_eq!(
            aliases("search_code", &json!({"keyword":"decrypt"})).unwrap()["query"],
            "decrypt"
        );
        assert_eq!(
            aliases("get_dex_strings", &json!({"value":"http"})).unwrap()["query"],
            "http"
        );
        assert_eq!(
            aliases("find_integer_references", &json!({"value":42})).unwrap()["values"],
            json!([42])
        );
        assert_eq!(
            aliases("find_integer_references", &json!({"values":"0x10"})).unwrap()["values"],
            json!(["0x10"])
        );
        assert_eq!(
            aliases(
                "get_call_graph_batch",
                &json!({"method_id":"LandingActivity.m2"})
            )
            .unwrap()["method_ids"],
            json!(["LandingActivity.m2"])
        );
        assert_eq!(
            aliases("get_call_graph_batch", &json!({"signature":["a.B.c()V"]})).unwrap()["method_ids"],
            json!(["a.B.c()V"])
        );
        let same = aliases(
            "find_type_references",
            &json!({"type_name":"sample.Target","class_name":"sample.Target"}),
        )
        .unwrap();
        assert_eq!(same, json!({"class_name":"sample.Target"}));
        let conflict = aliases(
            "find_type_references",
            &json!({"type_name":"sample.Target","class_name":"sample.Other"}),
        )
        .unwrap_err()
        .to_string();
        assert!(conflict.contains("CONFLICTING_ARGUMENTS"), "{conflict}");
        assert!(conflict.contains("type_name"), "{conflict}");
        let conflict = aliases(
            "get_call_graph_batch",
            &json!({"method_id":"a.B.c()V","method_ids":["a.B.d()V"]}),
        )
        .unwrap_err()
        .to_string();
        assert!(
            conflict.contains("CONFLICTING_METHOD_SELECTORS"),
            "{conflict}"
        );
        assert!(
            aliases("find_string_references", &json!({"value":""}))
                .unwrap_err()
                .to_string()
                .contains("nonempty")
        );
        // Aliases are advertised, validated and explained when misspelled.
        let scoped = json!({"instance_id":"i","project_id":"p"});
        let mut args = scoped.clone();
        args["type_name"] = json!("sample.Target");
        validate("find_type_references", &args).unwrap();
        let mut args = scoped.clone();
        args["value"] = json!(7);
        validate("find_integer_references", &args).unwrap();
        let mut args = scoped.clone();
        args["method_id"] = json!("sample.Caller.helper()I");
        validate("get_call_graph_batch", &args).unwrap();
        let mut args = scoped.clone();
        args["typename"] = json!("sample.Target");
        let err = validate("find_type_references", &args).unwrap_err();
        let arg_err = err.downcast_ref::<ArgumentError>().unwrap();
        assert_eq!(arg_err.details["parameter"], "typename");
        assert_eq!(arg_err.details["suggestion"], "type_name");
        assert!(
            err.to_string().contains("Unknown parameter 'typename'")
                && err.to_string().contains("type_name"),
            "{err}"
        );
        let list = tools_list();
        let tools = list["tools"].as_array().unwrap();
        for tool in tools {
            let name = tool["name"].as_str().unwrap();
            let properties = tool["inputSchema"]["properties"].as_object().unwrap();
            for (canonical, names) in argument_aliases(name) {
                assert!(properties.contains_key(canonical), "{name} {canonical}");
                for alias in names {
                    let description = properties[*alias]["description"].as_str().unwrap();
                    assert!(
                        description.starts_with(&format!("Alias for {canonical}")),
                        "{name} {alias}: {description}"
                    );
                }
            }
        }
    }
    #[test]
    fn short_method_selectors_resolve_to_unique_declarations() {
        let mut engine = NativeEngine::default();
        let project = engine
            .open(&Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/navigation.apk"))
            .unwrap();
        let cancel = AtomicBool::new(false);
        let source = dispatch(
            &mut engine,
            &project,
            "get_method_source",
            &json!({"method_id":"Caller.helper"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(source["method_id"], "sample.Caller.helper()I");
        assert_eq!(source["requested_method_id"], "Caller.helper");
        let selection = &source["method_selection"];
        assert_eq!(selection["status"], "unique_candidate");
        assert_eq!(selection["owner_qualified"], true);
        assert_eq!(selection["parameter"], "method_id");
        assert_eq!(selection["method_id"], "sample.Caller.helper()I");
        assert!(
            selection["scope"]
                .as_str()
                .unwrap()
                .contains("superclass chain")
        );
        let exact = dispatch(
            &mut engine,
            &project,
            "get_method_source",
            &json!({"method_id":"sample.Caller.helper()I"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(exact["method_selection"]["status"], "exact");
        assert_eq!(exact["method_selection"]["owner_qualified"], false);
        assert_eq!(exact["text"], source["text"]);
        let ambiguous = dispatch(
            &mut engine,
            &project,
            "get_method_source",
            &json!({"method_id":"Target.doubleValue"}),
            &cancel,
        )
        .unwrap_err()
        .to_string();
        assert!(ambiguous.contains("AMBIGUOUS_METHOD"), "{ambiguous}");
        assert!(
            ambiguous.contains("sample.Target.doubleValue(I)I"),
            "{ambiguous}"
        );
        assert!(
            ambiguous.contains("sample.Target.doubleValue(Ljava/lang/String;)Ljava/lang/String;"),
            "{ambiguous}"
        );
        let narrowed = dispatch(
            &mut engine,
            &project,
            "get_method_source",
            &json!({"method_id":"Target.doubleValue(I)"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(narrowed["method_id"], "sample.Target.doubleValue(I)I");
        let constructor = dispatch(
            &mut engine,
            &project,
            "get_method_source",
            &json!({"method_id":"Lsample/Target;-><init>"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(constructor["method_id"], "sample.Target.<init>()V");
        assert_eq!(constructor["method_selection"]["owner_qualified"], false);
        for (selector, needle) in [
            ("Target.missing", "get_methods_of_class"),
            ("Nope.m", "SYMBOL_NOT_FOUND"),
            (
                "Target.doubleValue(Z)",
                "No declaration matches the supplied parameters",
            ),
        ] {
            let error = dispatch(
                &mut engine,
                &project,
                "get_method_source",
                &json!({"method_id":selector}),
                &cancel,
            )
            .unwrap_err()
            .to_string();
            assert!(error.contains(needle), "{selector}: {error}");
        }
        let graph = dispatch(
            &mut engine,
            &project,
            "get_call_graph",
            &json!({"method_id":"Caller.compute"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(graph["root_method_id"], "sample.Caller.compute()I");
        assert_eq!(graph["method_id"], "sample.Caller.compute()I");
        assert_eq!(graph["requested_method_id"], "Caller.compute");
        assert_eq!(graph["method_selection"]["status"], "unique_candidate");
        let batch = dispatch(
            &mut engine,
            &project,
            "get_call_graph_batch",
            &json!({"method_ids":["Target.doubleValue","Caller.compute"]}),
            &cancel,
        )
        .unwrap();
        assert_eq!(batch["failed_queries"], 1);
        let results = batch["results"].as_array().unwrap();
        assert_eq!(results[0]["method_id"], "Target.doubleValue");
        let error = results[0]["error"].as_str().unwrap();
        assert!(error.contains("AMBIGUOUS_METHOD"), "{error}");
        assert!(error.contains("sample.Target.doubleValue(I)I"), "{error}");
        assert_eq!(results[1]["data"]["method_id"], "sample.Caller.compute()I");
        assert_eq!(
            results[1]["data"]["method_selection"]["status"],
            "unique_candidate"
        );
        let scalar = dispatch(
            &mut engine,
            &project,
            "get_call_graph_batch",
            &json!({"method_id":"Caller.compute"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(scalar["failed_queries"], 0);
        assert_eq!(
            scalar["results"][0]["data"]["root_method_id"],
            "sample.Caller.compute()I"
        );
        let reference = dispatch(
            &mut engine,
            &project,
            "resolve_reference",
            &json!({"class_id":"Caller","method_id":"Caller.helper","source_hash":exact["source_hash"],"source_offset":0}),
            &cancel,
        );
        assert!(
            reference
                .as_ref()
                .err()
                .is_none_or(|e| !e.to_string().contains("another class")),
            "{reference:?}"
        );
        let typed = dispatch(
            &mut engine,
            &project,
            "find_type_references",
            &json!({"type_name":"sample.Target"}),
            &cancel,
        )
        .unwrap();
        let canonical = dispatch(
            &mut engine,
            &project,
            "find_type_references",
            &json!({"class_name":"sample.Target"}),
            &cancel,
        )
        .unwrap();
        assert_eq!(typed["items"], canonical["items"]);
        assert_eq!(typed["total"], canonical["total"]);
        assert!(canonical["total"].as_u64().unwrap() >= 1);
    }
    #[test]
    fn bounded_component_pages_keep_records_and_filters_exact() {
        let records: Vec<_> = (0..12).map(|i| json!({"name":format!("example.C{i}"),"exported_state":{"effective":match i%3 {0=>json!(true),1=>json!(false),_=>Value::Null}},"details":"x".repeat(430)})).collect();
        for (filter, count) in [("true", 4), ("false", 4), ("unresolved", 4)] {
            let mut args = json!({"exported_state":filter,"max_bytes":1024});
            let mut names = Vec::new();
            let mut hash = None;
            loop {
                let result = component_page(records.clone(), &args).unwrap();
                assert_eq!(result["total"], count);
                assert!(serde_json::to_vec(&result["items"]).unwrap().len() <= 1024);
                if let Some(hash) = &hash {
                    assert_eq!(&result["source_hash"], hash);
                }
                hash = Some(result["source_hash"].clone());
                names.extend(
                    result["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|v| v["name"].clone()),
                );
                if result["next_offset"].is_null() {
                    break;
                }
                args["offset"] = result["next_offset"].clone();
            }
            assert_eq!(names.len(), count);
        }
        let large = vec![json!({"name":"Huge","details":"x".repeat(4096)})];
        assert!(
            component_page(large.clone(), &json!({"max_bytes":1024}))
                .unwrap_err()
                .to_string()
                .contains("MANIFEST_RECORD_TOO_LARGE")
        );
        assert_eq!(
            component_page(large, &json!({"max_bytes":1024,"fields":"name"})).unwrap()["items"],
            json!([{"name":"Huge"}])
        );
    }
    #[test]
    fn caller_status_distinguishes_unchecked_and_fallback() {
        let mut result = json!({"call_sites":[{}, {"source_mapping":{"reconstruction_status":"dex-fallback","fallback_reason":"unsupported flow"}}]});
        caller_status(&mut result);
        assert_eq!(
            result["call_sites"][0]["caller_reconstruction"],
            "not_attempted"
        );
        assert_eq!(
            result["call_sites"][1]["caller_reconstruction"],
            "dex-fallback"
        );
        assert_eq!(
            result["call_sites"][1]["source_mapping"]["fallback_reason"],
            "unsupported flow"
        );
    }
}
