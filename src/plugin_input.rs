//! Bounded JSON Schema subset for local plugin options; never fetch external schemas.
use anyhow::{Context, Result, bail, ensure};
use serde_json::Value;

pub(super) fn check_schema(schema: &Value) -> Result<()> {
    fn walk(s: &Value, depth: usize, nodes: &mut usize) -> Result<()> {
        *nodes += 1;
        ensure!(
            depth <= 16 && *nodes <= 512,
            "Plugin input schema exceeds depth/node limits"
        );
        if s.is_boolean() {
            return Ok(());
        }
        let fields = s
            .as_object()
            .context("Plugin input schema must be an object or boolean")?;
        for (key, value) in fields {
            match key.as_str() {
                "$schema" | "$id" | "title" | "description" => {
                    ensure!(value.is_string(), "Schema {key} must be a string")
                }
                "default" | "examples" | "const" => {}
                "type" => {
                    let valid = |v: &Value| {
                        v.as_str().is_some_and(|s| {
                            matches!(
                                s,
                                "object"
                                    | "array"
                                    | "string"
                                    | "boolean"
                                    | "integer"
                                    | "number"
                                    | "null"
                            )
                        })
                    };
                    ensure!(
                        valid(value)
                            || value
                                .as_array()
                                .is_some_and(|a| !a.is_empty() && a.iter().all(valid)),
                        "Invalid schema type"
                    );
                }
                "properties" => {
                    for child in value
                        .as_object()
                        .context("Schema properties must be an object")?
                        .values()
                    {
                        walk(child, depth + 1, nodes)?;
                    }
                }
                "required" => ensure!(
                    value.as_array().is_some_and(|a| a
                        .iter()
                        .all(|v| v.as_str().is_some_and(|s| !s.is_empty()))),
                    "Schema required must contain property names"
                ),
                "additionalProperties" => ensure!(
                    value.is_boolean(),
                    "Only boolean additionalProperties is supported"
                ),
                "anyOf" | "oneOf" | "allOf" => {
                    let children = value
                        .as_array()
                        .context("Schema alternatives must be an array")?;
                    ensure!(
                        !children.is_empty(),
                        "Schema alternatives must not be empty"
                    );
                    for child in children {
                        walk(child, depth + 1, nodes)?;
                    }
                }
                "items" => walk(value, depth + 1, nodes)?,
                "minLength" | "maxLength" | "minItems" | "maxItems" => ensure!(
                    value.as_u64().is_some(),
                    "Schema {key} must be a nonnegative integer"
                ),
                "minimum" | "maximum" => ensure!(value.is_number(), "Schema {key} must be numeric"),
                "enum" => ensure!(
                    value.as_array().is_some_and(|v| !v.is_empty()),
                    "Schema enum must be nonempty"
                ),
                _ => bail!("Unsupported plugin input-schema keyword: {key}"),
            }
        }
        Ok(())
    }
    walk(schema, 0, &mut 0)
}

pub(super) fn validate(schema: &Value, value: &Value, path: &str) -> Result<()> {
    if let Some(allowed) = schema.as_bool() {
        ensure!(allowed, "{path} is not allowed");
        return Ok(());
    }
    let type_matches = |kind: &str| match kind {
        "object" => value.is_object(),
        "array" => value.is_array(),
        "string" => value.is_string(),
        "boolean" => value.is_boolean(),
        "null" => value.is_null(),
        "number" => value.is_number(),
        "integer" => value.as_i64().is_some() || value.as_u64().is_some(),
        _ => false,
    };
    if let Some(kind) = schema.get("type") {
        ensure!(
            kind.as_str().is_some_and(type_matches)
                || kind
                    .as_array()
                    .is_some_and(|a| a.iter().any(|v| v.as_str().is_some_and(type_matches))),
            "{path} must have type {kind}"
        );
    }
    if let Some(expected) = schema.get("const") {
        ensure!(value == expected, "{path} must equal {expected}");
    }
    if let Some(choices) = schema["enum"].as_array() {
        ensure!(choices.contains(value), "{path} must be one of {choices:?}");
    }
    for key in ["anyOf", "oneOf", "allOf"] {
        if let Some(options) = schema[key].as_array() {
            let matches = options
                .iter()
                .filter(|s| validate(s, value, path).is_ok())
                .count();
            let valid = match key {
                "anyOf" => matches > 0,
                "oneOf" => matches == 1,
                _ => matches == options.len(),
            };
            if !valid {
                let names: Vec<_> = options
                    .iter()
                    .map(|s| {
                        s["title"]
                            .as_str()
                            .map(str::to_owned)
                            .unwrap_or_else(|| format!("required fields {}", s["required"]))
                    })
                    .collect();
                bail!(
                    "{path}: {} ({})",
                    if key == "allOf" {
                        "satisfy all input requirements"
                    } else {
                        "choose one input shape"
                    },
                    names.join("; ")
                );
            }
        }
    }
    if let Some(object) = value.as_object() {
        if let Some(required) = schema["required"].as_array() {
            for name in required.iter().filter_map(Value::as_str) {
                ensure!(
                    object.contains_key(name),
                    "{path}: missing required field {name}"
                );
            }
        }
        let properties = schema["properties"].as_object();
        for (name, field) in object {
            if let Some(child) = properties.and_then(|p| p.get(name)) {
                validate(child, field, &format!("{path}.{name}"))?;
            } else {
                ensure!(
                    schema["additionalProperties"] != false,
                    "{path}: unknown field {name}"
                );
            }
        }
    }
    if let Some(text) = value.as_str() {
        let length = text.chars().count() as u64;
        ensure!(
            schema["minLength"].as_u64().is_none_or(|min| length >= min),
            "{path} needs at least {} characters",
            schema["minLength"]
        );
        ensure!(
            schema["maxLength"].as_u64().is_none_or(|max| length <= max),
            "{path} exceeds {} characters",
            schema["maxLength"]
        );
    }
    if let Some(number) = value.as_f64() {
        ensure!(
            schema["minimum"].as_f64().is_none_or(|min| number >= min),
            "{path} must be at least {}",
            schema["minimum"]
        );
        ensure!(
            schema["maximum"].as_f64().is_none_or(|max| number <= max),
            "{path} must be at most {}",
            schema["maximum"]
        );
    }
    if let Some(items) = value.as_array() {
        let length = items.len() as u64;
        ensure!(
            schema["minItems"].as_u64().is_none_or(|min| length >= min),
            "{path} needs more items"
        );
        ensure!(
            schema["maxItems"].as_u64().is_none_or(|max| length <= max),
            "{path} has too many items"
        );
        if let Some(child) = schema.get("items") {
            for (index, item) in items.iter().enumerate() {
                validate(child, item, &format!("{path}[{index}]"))?;
            }
        }
    }
    Ok(())
}
