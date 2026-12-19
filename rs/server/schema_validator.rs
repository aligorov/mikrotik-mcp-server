use crate::ros_val::RosMap;
use regex::Regex;
use serde::Deserialize;
use serde_json::{Map, Value};
use std::collections::HashMap;
use std::sync::{LazyLock, Mutex};

const MANIFEST_RAW: &str = include_str!("../assets/mcp_manifest.json");
const MAX_PATTERN_CACHE_ENTRIES: usize = 256;

fn cached_pattern_regex(pat: &str) -> Option<Regex> {
    static CACHE: LazyLock<Mutex<HashMap<String, Option<Regex>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let mut guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(re) = guard.get(pat) {
        return re.clone();
    }
    let compiled = Regex::new(pat).ok();
    if guard.len() >= MAX_PATTERN_CACHE_ENTRIES {
        guard.clear();
    }
    guard.insert(pat.to_string(), compiled.clone());
    compiled
}

#[derive(Debug, Deserialize)]
pub struct McpManifest {
    pub tools: Vec<Value>,
    pub resources: Vec<Value>,
    pub templates: Vec<Value>,
    pub prompts: Vec<Value>,
}

pub struct ManifestRegistry {
    pub manifest: McpManifest,
    pub tool_schemas: HashMap<String, Value>,
}

pub static MANIFEST: LazyLock<ManifestRegistry> = LazyLock::new(|| {
    let manifest: McpManifest =
        serde_json::from_str(MANIFEST_RAW).expect("embedded mcp_manifest.json must be valid JSON");
    let mut tool_schemas = HashMap::with_capacity(manifest.tools.len());
    for tool in &manifest.tools {
        if let (Some(name), Some(schema)) = (
            tool.get("name").and_then(Value::as_str),
            tool.get("inputSchema"),
        ) {
            tool_schemas.insert(name.to_string(), schema.clone());
        }
    }
    ManifestRegistry {
        manifest,
        tool_schemas,
    }
});

/// Populate default values from `inputSchema.properties[*].default` and validate
/// incoming tool arguments against the embedded JSON Schema Draft-07 specification.
pub fn prepare_and_validate_tool_args(
    tool_name: &str,
    raw_args: Option<&Value>,
) -> Result<RosMap, String> {
    let schema = MANIFEST
        .tool_schemas
        .get(tool_name)
        .ok_or_else(|| format!("Unknown tool '{tool_name}'"))?;

    let mut args: RosMap = match raw_args {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(m)) => m.clone(),
        _ => return Err("Tool arguments must be a JSON object".to_string()),
    };

    apply_object_defaults(&mut args, schema);
    validate_value(&Value::Object(args.clone()), schema, "")?;
    Ok(args)
}

fn apply_object_defaults(target: &mut RosMap, schema: &Value) {
    let Some(props) = schema.get("properties").and_then(Value::as_object) else {
        return;
    };
    for (k, prop_schema) in props {
        if !target.contains_key(k) {
            if let Some(def) = prop_schema.get("default") {
                target.insert(k.clone(), def.clone());
            }
        } else if let Some(Value::Object(sub_map)) = target.get_mut(k) {
            apply_object_defaults(sub_map, prop_schema);
        }
    }
}

fn format_path(path: &str) -> &str {
    if path.is_empty() {
        "input"
    } else {
        path
    }
}

fn validate_value(val: &Value, schema: &Value, path: &str) -> Result<(), String> {
    if let Some(any_of) = schema.get("anyOf").and_then(Value::as_array) {
        let mut last_err = String::new();
        for branch in any_of {
            match validate_value(val, branch, path) {
                Ok(()) => return Ok(()),
                Err(e) => last_err = e,
            }
        }
        return Err(if last_err.is_empty() {
            format!("{}: value did not match any allowed union branch", format_path(path))
        } else {
            last_err
        });
    }

    if let Some(enum_vals) = schema.get("enum").and_then(Value::as_array) {
        if !enum_vals.iter().any(|ev| ev == val) {
            let allowed: Vec<String> = enum_vals.iter().map(|v| v.to_string()).collect();
            return Err(format!(
                "{}: Invalid enum value {}, expected one of {}",
                format_path(path),
                val,
                allowed.join(" | ")
            ));
        }
    }

    if let Some(type_val) = schema.get("type") {
        let type_matched = match type_val {
            Value::String(t) => value_matches_type(val, t),
            Value::Array(arr) => arr
                .iter()
                .filter_map(Value::as_str)
                .any(|t| value_matches_type(val, t)),
            _ => true,
        };
        if !type_matched {
            return Err(format!(
                "{}: Expected {}, received {}",
                format_path(path),
                type_val,
                json_type_label(val)
            ));
        }
    }

    match val {
        Value::String(s) => {
            if let Some(min_len) = schema.get("minLength").and_then(Value::as_u64) {
                if (s.chars().count() as u64) < min_len {
                    return Err(format!(
                        "{}: String must contain at least {min_len} character(s)",
                        format_path(path)
                    ));
                }
            }
            if let Some(max_len) = schema.get("maxLength").and_then(Value::as_u64) {
                if (s.chars().count() as u64) > max_len {
                    return Err(format!(
                        "{}: String must contain at most {max_len} character(s)",
                        format_path(path)
                    ));
                }
            }
            if let Some(pat) = schema.get("pattern").and_then(Value::as_str) {
                if let Some(re) = cached_pattern_regex(pat) {
                    if !re.is_match(s) {
                        return Err(format!(
                            "{}: Invalid string format (must match {pat})",
                            format_path(path)
                        ));
                    }
                }
            }
        }
        Value::Number(n) => {
            if let Some(f) = n.as_f64() {
                if let Some(min_v) = schema.get("minimum").and_then(Value::as_f64) {
                    if f < min_v {
                        return Err(format!(
                            "{}: Number must be greater than or equal to {min_v}",
                            format_path(path)
                        ));
                    }
                }
                if let Some(max_v) = schema.get("maximum").and_then(Value::as_f64) {
                    if f > max_v {
                        return Err(format!(
                            "{}: Number must be less than or equal to {max_v}",
                            format_path(path)
                        ));
                    }
                }
            }
        }
        Value::Array(arr) => {
            if let Some(min_items) = schema.get("minItems").and_then(Value::as_u64) {
                if (arr.len() as u64) < min_items {
                    return Err(format!(
                        "{}: Array must contain at least {min_items} element(s)",
                        format_path(path)
                    ));
                }
            }
            if let Some(max_items) = schema.get("maxItems").and_then(Value::as_u64) {
                if (arr.len() as u64) > max_items {
                    return Err(format!(
                        "{}: Array must contain at most {max_items} element(s)",
                        format_path(path)
                    ));
                }
            }
            if let Some(item_schema) = schema.get("items") {
                for (i, item) in arr.iter().enumerate() {
                    let sub_path = if path.is_empty() {
                        format!("{i}")
                    } else {
                        format!("{path}.{i}")
                    };
                    validate_value(item, item_schema, &sub_path)?;
                }
            }
        }
        Value::Object(map) => {
            if let Some(req_arr) = schema.get("required").and_then(Value::as_array) {
                for req_key in req_arr.iter().filter_map(Value::as_str) {
                    if !map.contains_key(req_key) {
                        let sub_path = if path.is_empty() {
                            req_key.to_string()
                        } else {
                            format!("{path}.{req_key}")
                        };
                        return Err(format!("{sub_path}: Required"));
                    }
                }
            }

            let props = schema.get("properties").and_then(Value::as_object);
            let additional = schema.get("additionalProperties");
            let prop_names = schema.get("propertyNames");

            for (k, v) in map {
                let sub_path = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                if let Some(pn_schema) = prop_names {
                    validate_value(&Value::String(k.clone()), pn_schema, &sub_path)?;
                }
                if let Some(prop_schema) = props.and_then(|p| p.get(k)) {
                    validate_value(v, prop_schema, &sub_path)?;
                } else if let Some(Value::Bool(false)) = additional {
                    return Err(format!("{}: Unrecognized key '{k}'", format_path(path)));
                } else if let Some(add_schema) = additional.filter(|a| a.is_object()) {
                    validate_value(v, add_schema, &sub_path)?;
                }
            }
        }
        _ => {}
    }

    Ok(())
}

fn value_matches_type(val: &Value, expected: &str) -> bool {
    match expected {
        "string" => val.is_string(),
        "boolean" => val.is_boolean(),
        "number" => val.is_number(),
        "integer" => match val.as_f64() {
            Some(f) => val.is_i64() || val.is_u64() || (f.is_finite() && f.fract() == 0.0),
            None => false,
        },
        "array" => val.is_array(),
        "object" => val.is_object(),
        "null" => val.is_null(),
        _ => true,
    }
}

fn json_type_label(val: &Value) -> &'static str {
    match val {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}
