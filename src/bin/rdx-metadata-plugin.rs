//! Native presentation plugins over RDX's existing paged metadata APIs.
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::io::{self, BufRead, Write};
const FRAME_LIMIT: usize = 2 * 1024 * 1024 + 8192;

fn read_frame(reader: &mut impl BufRead) -> Result<Value> {
    let mut line = Vec::new();
    loop {
        let bytes = reader.fill_buf()?;
        ensure!(
            !bytes.is_empty(),
            "Plugin input ended before a complete frame"
        );
        let count = bytes
            .iter()
            .position(|b| *b == b'\n')
            .map_or(bytes.len(), |i| i + 1);
        ensure!(
            line.len() + count <= FRAME_LIMIT,
            "Plugin input frame is too large"
        );
        let end = bytes[count - 1] == b'\n';
        line.extend_from_slice(&bytes[..count]);
        reader.consume(count);
        if end {
            return Ok(serde_json::from_slice(&line)?);
        }
    }
}
fn send(out: &mut impl Write, value: &Value) -> Result<()> {
    serde_json::to_writer(&mut *out, value)?;
    writeln!(out)?;
    out.flush()?;
    Ok(())
}
fn query(kind: &str, arguments: &Value) -> Result<(&'static str, Value)> {
    let args = arguments
        .as_object()
        .context("Plugin options must be an object")?;
    let mut query = arguments.clone();
    // Keep the former GUI's whitespace handling for package filters.
    if let Some(prefix) = args.get("package_prefix").and_then(Value::as_str) {
        if prefix.trim().is_empty() {
            query.as_object_mut().unwrap().remove("package_prefix");
        } else {
            query["package_prefix"] = json!(prefix.trim());
        }
    }
    let size = args.get("page_size").and_then(Value::as_u64).unwrap_or(40);
    ensure!((1..=40).contains(&size), "page_size must be 1..40");
    let offset = args.get("offset").and_then(Value::as_u64).unwrap_or(0);
    query.as_object_mut().unwrap().remove("page_size");
    query["offset"] = json!(offset);
    query["limit"] = json!(size);
    let tool = match kind {
        "annotations" => {
            let name = args
                .get("annotation_type")
                .and_then(Value::as_str)
                .context("Supply annotation_type")?
                .trim()
                .trim_start_matches('@');
            ensure!(!name.is_empty(), "Supply annotation_type");
            query["annotation_type"] = json!(name);
            "find_annotation_usages"
        }
        "retrofit" => {
            query["projection"] = json!("services");
            "find_network_stacks"
        }
        _ => anyhow::bail!("Unknown metadata plugin mode"),
    };
    Ok((tool, query))
}
fn short(value: &Value) -> String {
    if value.is_null() {
        return "Not established".into();
    }
    let text = value
        .as_str()
        .map(str::to_owned)
        .unwrap_or_else(|| value.to_string());
    let mut chars = text.chars();
    let first: String = chars.by_ref().take(1000).collect();
    if chars.next().is_some() {
        format!("{first}… (full value in Technical evidence)")
    } else {
        first
    }
}
fn present(kind: &str, args: &Value, mut page: Value) -> Result<Value> {
    let rows = page
        .as_object_mut()
        .and_then(|p| p.remove("items"))
        .and_then(|v| v.as_array().cloned())
        .context("Metadata query returned no items array")?;
    let offset = page["offset"]
        .as_u64()
        .unwrap_or(args["offset"].as_u64().unwrap_or(0));
    ensure!(
        offset == args["offset"].as_u64().unwrap_or(0),
        "Metadata page offset mismatch"
    );
    let next = page["next_offset"].as_u64();
    ensure!(
        next.is_none_or(|n| n > offset),
        "Metadata continuation did not advance"
    );
    let total = page.get("total").cloned().unwrap_or(Value::Null);
    let title = if kind == "annotations" {
        "Annotation Search"
    } else {
        "Retrofit Services"
    };
    let mut items = Vec::with_capacity(rows.len());
    for (index, row) in rows.into_iter().enumerate() {
        let method = row["method_id"].as_str();
        let class = row["class_id"].as_str();
        let owner = method
            .or_else(|| row["field_id"].as_str())
            .or(class)
            .unwrap_or("Unknown owner");
        let mut observations = Vec::new();
        let cells = if kind == "annotations" {
            vec![
                owner.to_owned(),
                short(&row["annotation_type"]),
                format!(
                    "{}{}",
                    short(&row["element"]),
                    row["parameter_index"]
                        .as_u64()
                        .map(|n| format!("[{n}]"))
                        .unwrap_or_default()
                ),
            ]
        } else {
            let path = if row["dynamic_url_parameter"] == true {
                let parameters: Vec<_> = row["parameter_annotations"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter(|a| a["semantic_role"] == "Url")
                    .filter_map(|a| a["parameter_index"].as_u64())
                    .map(|index| format!("parameter[{index}]"))
                    .collect();
                if parameters.is_empty() {
                    "Dynamic URL".into()
                } else {
                    format!("Dynamic URL · {}", parameters.join(", "))
                }
            } else {
                format!(
                    "{} ({})",
                    short(&row["declared_path"]),
                    short(&row["path_status"])
                )
            };
            vec![owner.to_owned(), short(&row["http_verb"]), path]
        };
        if kind == "annotations" {
            observations.push(json!({"label":"Annotation","value":short(&row["annotation_type"])}));
            observations.push(json!({"label":"Applied to","value":short(&row["element"])}));
            if !row["parameter_index"].is_null() {
                observations.push(json!({"label":"Parameter index (zero-based)","value":short(&row["parameter_index"])}));
            }
            observations.push(json!({"label":"Values","value":short(&row["values"])}));
        } else {
            for (label, key) in [
                ("HTTP method", "http_verb"),
                ("Declared path", "declared_path"),
                ("Path status", "path_status"),
                ("Recognized dynamic URL", "dynamic_url_parameter"),
                ("Header parameters", "header_parameters"),
                ("Query parameters", "query_parameters"),
                ("Original HTTP annotations", "original_http_annotations"),
                ("Creation / base URL evidence", "service_creation_sites"),
                ("Base URL link status", "base_url_link_status"),
            ] {
                observations.push(json!({"label":label,"value":short(&row[key])}));
            }
        }
        let location = if let Some(method) = method {
            json!({"label":"Open owner","method_id":method})
        } else if let Some(class) = class {
            json!({"label":"Open owner class","class_id":class})
        } else {
            Value::Null
        };
        items.push(json!({"group_id":format!("{kind}-{}",offset+index as u64),"label":owner,
            "method_id":method,"class_id":class,
            "human":{"title":owner,"observations":observations,"locations":if location.is_null(){vec![]}else{vec![location]}},
            "table_cells":cells,"evidence":row}));
    }
    let incomplete = page["complete"] == false
        || page["coverage_complete"] == false
        || page["coverage"]["complete"] == false;
    let mut notes = Vec::new();
    if page["requested_type_present"] == false {
        notes
            .push("The requested annotation type is absent from the loaded DEX tables.".to_owned());
    }
    if incomplete {
        notes.push("The native query reports incomplete coverage.".to_owned());
    }
    if let Some(note) = page["empty_result_note"].as_str() {
        notes.push(note.to_owned());
    }
    if let Some(warnings) = page["warnings"].as_array() {
        for warning in warnings.iter().take(3) {
            if let Some(message) = warning["message"].as_str().or_else(|| warning.as_str()) {
                notes.push(message.to_owned());
            }
        }
    }
    let count = items.len() as u64;
    Ok(
        json!({"title":title,"summary":format!("{}–{} of {} results",if count==0{0}else{offset+1},offset+count,total.as_u64().map(|n|n.to_string()).unwrap_or_else(||"an unknown total".into())),
        "human_note":if kind=="annotations" {"Original DEX annotation usages and decoded values."}else{"Static service declarations and conditional creation evidence. Candidate URLs are not verified runtime destinations."},
        "scan_note":notes.join(" "),"items":items,"coverage":page,
        "presentation":"rdx.metadata_table.v1","table":{"columns":if kind=="annotations"{vec!["Owner","Annotation","Element"]}else{vec!["Method","Verb","Path / dynamic URL"]}},
        "query_page":{"kind":"rdx_offset_pages","version":1,"offset":offset,"total":total,"next_offset":next}}),
    )
}
fn main() -> Result<()> {
    let kind = std::env::args()
        .nth(1)
        .context("Use annotations or retrofit")?;
    let stdin = io::stdin();
    let mut input = stdin.lock();
    let stdout = io::stdout();
    let mut output = stdout.lock();
    let request = read_frame(&mut input)?;
    let id = request.get("id").cloned().context("Missing request id")?;
    let result = (|| -> Result<Value> {
        ensure!(
            request["protocol"] == 2 && request["method"] == "project.analyze",
            "Expected a project analysis request"
        );
        let args = request
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        let (tool, query) = query(&kind, &args)?;
        send(
            &mut output,
            &json!({"protocol":2,"id":id,"method":"host.query","query_id":1,"tool":tool,"arguments":query}),
        )?;
        let reply = read_frame(&mut input)?;
        ensure!(
            reply["protocol"] == 2 && reply["id"] == id && reply["query_id"] == 1,
            "Host response identity mismatch"
        );
        if let Some(error) = reply.get("error") {
            anyhow::bail!("Host query: {error}");
        }
        present(
            &kind,
            &args,
            reply
                .get("result")
                .cloned()
                .context("Missing host result")?,
        )
    })();
    let response = match result {
        Ok(result) => json!({"protocol":2,"id":id,"result":result}),
        Err(error) => json!({"protocol":2,"id":id,"error":format!("{error:#}")}),
    };
    send(&mut output, &response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn annotation_and_service_evidence_keep_navigation_values_and_native_continuation() {
        let row = json!({"class_id":"app.Api","method_id":"app.Api.load(Ljava/lang/String;)V","element":"parameter","parameter_index":0,"annotation_type":"Lretrofit2/http/Url;","values":{"value":"x"}});
        let out=present("annotations",&json!({"offset":80}),json!({"items":[row.clone()],"offset":80,"total":5000,"next_offset":81,"complete":false,"warnings":[{"message":"partial"}]})).unwrap();
        assert_eq!(out["query_page"]["next_offset"], 81);
        assert_eq!(out["items"][0]["evidence"], row);
        assert_eq!(
            out["items"][0]["human"]["locations"][0]["method_id"],
            row["method_id"]
        );
        assert_eq!(out["coverage"]["complete"], false);
        assert!(out["scan_note"].as_str().unwrap().contains("partial"));
        assert_eq!(out["items"].as_array().unwrap().len(), 1);
        let class=present("annotations",&json!({}),json!({"items":[{"class_id":"app.Owner","element":"field","field_id":"app.Owner.x:I"}],"offset":0,"total":1,"next_offset":null})).unwrap();
        assert_eq!(
            class["items"][0]["human"]["locations"][0]["class_id"],
            "app.Owner"
        );
        let service = json!({"method_id":"app.Api.get()V","http_verb":"GET","declared_path":"/users","path_status":"declared","dynamic_url_parameter":null,"header_parameters":[{"name":"Authorization"}],"query_parameters":[],"service_creation_sites":[]});
        let out = present(
            "retrofit",
            &json!({}),
            json!({"items":[service.clone()],"total":1,"next_offset":null}),
        )
        .unwrap();
        assert_eq!(out["items"][0]["evidence"], service);
        let dynamic = json!({"method_id":"app.Api.download(Ljava/lang/String;)V","http_verb":"GET","dynamic_url_parameter":true,"parameter_annotations":[{"semantic_role":"Url","parameter_index":0}]});
        let shown = present(
            "retrofit",
            &json!({}),
            json!({"items":[dynamic],"total":1,"next_offset":null}),
        )
        .unwrap();
        assert_eq!(
            shown["items"][0]["table_cells"][2],
            "Dynamic URL · parameter[0]"
        );
        assert!(
            out["human_note"]
                .as_str()
                .unwrap()
                .contains("not verified runtime")
        );
    }
    #[test]
    fn query_is_native_bounded_and_formats_exact_annotation_names() {
        let (tool,args)=query("annotations",&json!({"annotation_type":"@android.webkit.JavascriptInterface","element":"method","page_size":1,"offset":7})).unwrap();
        assert_eq!(tool, "find_annotation_usages");
        assert_eq!(
            args["annotation_type"],
            "android.webkit.JavascriptInterface"
        );
        assert_eq!(args["limit"], 1);
        assert_eq!(args["offset"], 7);
        assert!(args.get("page_size").is_none());
        assert_eq!(
            query("retrofit", &json!({})).unwrap().1["projection"],
            "services"
        );
        assert_eq!(
            query("retrofit", &json!({"package_prefix":" demo.Api "}))
                .unwrap()
                .1["package_prefix"],
            "demo.Api"
        );
        assert!(query("annotations", &json!({"annotation_type":"@"})).is_err());
    }
}
