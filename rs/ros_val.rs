use chrono::{SecondsFormat, Utc};
use regex::Regex;
use serde_json::{Map, Value};
use std::cmp::Ordering;
use std::sync::LazyLock;

pub type RosMap = Map<String, Value>;

pub fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(SecondsFormat::Millis, true)
}

pub fn val_to_str(val: &Value) -> String {
    match val {
        Value::Null => String::new(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        other => serde_json::to_string(other).unwrap_or_default(),
    }
}

pub fn val_as_opt_str(val: Option<&Value>) -> Option<String> {
    let v = val?;
    match v {
        Value::Null => None,
        Value::String(s) => {
            let t = s.trim();
            if t.is_empty() {
                None
            } else {
                Some(t.to_string())
            }
        }
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

pub fn is_truthy_ros_bool(val: Option<&Value>) -> bool {
    match val {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64() == Some(1),
        Some(Value::String(s)) => {
            matches!(s.trim().to_ascii_lowercase().as_str(), "true" | "yes" | "1" | "on")
        }
        _ => false,
    }
}

pub trait RosMapExt {
    fn str_field(&self, key: &str) -> &str;
    fn opt_str(&self, key: &str) -> Option<&str>;
    fn string_val(&self, key: &str) -> String;
    fn opt_string(&self, key: &str) -> Option<String>;
    fn bool_field(&self, key: &str) -> bool;
    fn bool_or(&self, key: &str, default: bool) -> bool;
    fn i64_field(&self, key: &str) -> Option<i64>;
    fn u64_field(&self, key: &str) -> Option<u64>;
    fn f64_field(&self, key: &str) -> Option<f64>;
    fn obj_field(&self, key: &str) -> Option<&RosMap>;
    fn arr_field(&self, key: &str) -> Option<&Vec<Value>>;
    fn str_vec(&self, key: &str) -> Vec<String>;
}

impl RosMapExt for RosMap {
    fn str_field(&self, key: &str) -> &str {
        self.get(key).and_then(|v| v.as_str()).unwrap_or("")
    }

    fn opt_str(&self, key: &str) -> Option<&str> {
        self.get(key)
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    }

    fn string_val(&self, key: &str) -> String {
        self.get(key).map(val_to_str).unwrap_or_default()
    }

    fn opt_string(&self, key: &str) -> Option<String> {
        val_as_opt_str(self.get(key))
    }

    fn bool_field(&self, key: &str) -> bool {
        is_truthy_ros_bool(self.get(key))
    }

    fn bool_or(&self, key: &str, default: bool) -> bool {
        match self.get(key) {
            None | Some(Value::Null) => default,
            Some(Value::Bool(b)) => *b,
            Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
                "true" | "yes" | "1" | "on" => true,
                "false" | "no" | "0" | "off" => false,
                _ => default,
            },
            Some(Value::Number(n)) => n.as_i64().map(|x| x != 0).unwrap_or(default),
            _ => default,
        }
    }

    fn i64_field(&self, key: &str) -> Option<i64> {
        match self.get(key)? {
            Value::Number(n) => n.as_i64().or_else(|| n.as_f64().map(|f| f as i64)),
            Value::String(s) => s.trim().parse::<i64>().ok(),
            _ => None,
        }
    }

    fn u64_field(&self, key: &str) -> Option<u64> {
        match self.get(key)? {
            Value::Number(n) => n.as_u64().or_else(|| n.as_i64().and_then(|i| u64::try_from(i).ok())),
            Value::String(s) => s.trim().parse::<u64>().ok(),
            _ => None,
        }
    }

    fn f64_field(&self, key: &str) -> Option<f64> {
        match self.get(key)? {
            Value::Number(n) => n.as_f64(),
            Value::String(s) => s.trim().parse::<f64>().ok(),
            _ => None,
        }
    }

    fn obj_field(&self, key: &str) -> Option<&RosMap> {
        self.get(key).and_then(|v| v.as_object())
    }

    fn arr_field(&self, key: &str) -> Option<&Vec<Value>> {
        self.get(key).and_then(|v| v.as_array())
    }

    fn str_vec(&self, key: &str) -> Vec<String> {
        match self.get(key) {
            Some(Value::Array(arr)) => arr
                .iter()
                .filter_map(|v| val_as_opt_str(Some(v)))
                .collect(),
            Some(Value::String(s)) if !s.trim().is_empty() => s
                .split(',')
                .map(str::trim)
                .filter(|x| !x.is_empty())
                .map(ToString::to_string)
                .collect(),
            _ => Vec::new(),
        }
    }
}

static DURATION_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(\d+)\s*(w|d|h|m|s|ms)").expect("valid duration regex"));

pub fn parse_router_os_duration_sec(raw: Option<&Value>) -> Option<f64> {
    let v = raw?;
    let text = val_to_str(v).trim().to_ascii_lowercase();
    if text.is_empty() || text == "never" || text == "none" {
        return None;
    }
    let mut total = 0.0_f64;
    let mut matched = false;
    for cap in DURATION_RE.captures_iter(&text) {
        matched = true;
        let num: f64 = cap.get(1)?.as_str().parse().ok()?;
        let unit = cap.get(2)?.as_str();
        match unit {
            "w" => total += num * 7.0 * 86_400.0,
            "d" => total += num * 86_400.0,
            "h" => total += num * 3_600.0,
            "m" => total += num * 60.0,
            "s" => total += num,
            "ms" => total += num / 1000.0,
            _ => {}
        }
    }
    if matched {
        Some(total)
    } else {
        None
    }
}

pub fn parse_duration_str_sec(raw: &str) -> Option<f64> {
    parse_router_os_duration_sec(Some(&Value::String(raw.to_string())))
}

/// Natural numeric-aware string comparison matching JS `localeCompare(..., { numeric: true })`.
pub fn natural_cmp(a: &str, b: &str) -> Ordering {
    let mut ia = a.chars().peekable();
    let mut ib = b.chars().peekable();
    loop {
        match (ia.peek().copied(), ib.peek().copied()) {
            (None, None) => return Ordering::Equal,
            (None, Some(_)) => return Ordering::Less,
            (Some(_), None) => return Ordering::Greater,
            (Some(ca), Some(cb)) if ca.is_ascii_digit() && cb.is_ascii_digit() => {
                let mut sa = String::new();
                while let Some(&c) = ia.peek() {
                    if c.is_ascii_digit() {
                        sa.push(c);
                        ia.next();
                    } else {
                        break;
                    }
                }
                let mut sb = String::new();
                while let Some(&c) = ib.peek() {
                    if c.is_ascii_digit() {
                        sb.push(c);
                        ib.next();
                    } else {
                        break;
                    }
                }
                let na = sa.trim_start_matches('0');
                let nb = sb.trim_start_matches('0');
                let ord = na.len().cmp(&nb.len()).then_with(|| na.cmp(nb));
                if ord != Ordering::Equal {
                    return ord;
                }
            }
            (Some(ca), Some(cb)) => {
                ia.next();
                ib.next();
                let ord = ca.cmp(&cb);
                if ord != Ordering::Equal {
                    return ord;
                }
            }
        }
    }
}

pub fn sort_items_by_order_by(items: &[RosMap], order_by: &str) -> Vec<RosMap> {
    let specs: Vec<(bool, String)> = order_by
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .take(3)
        .map(|tok| {
            if let Some(rest) = tok.strip_prefix('-') {
                (true, rest.to_string())
            } else {
                (false, tok.to_string())
            }
        })
        .collect();
    let mut out = items.to_vec();
    if specs.is_empty() {
        return out;
    }
    out.sort_by(|a, b| {
        for (desc, field) in &specs {
            let av = a.get(field);
            let bv = b.get(field);
            let a_none = matches!(av, None | Some(Value::Null));
            let b_none = matches!(bv, None | Some(Value::Null));
            if a_none && b_none {
                continue;
            }
            if a_none {
                return if *desc { Ordering::Greater } else { Ordering::Less };
            }
            if b_none {
                return if *desc { Ordering::Less } else { Ordering::Greater };
            }
            let as_s = val_to_str(av.unwrap());
            let bs_s = val_to_str(bv.unwrap());
            if as_s == bs_s {
                continue;
            }
            let ord = match (as_s.trim().parse::<f64>(), bs_s.trim().parse::<f64>()) {
                (Ok(an), Ok(bn)) if !as_s.trim().is_empty() && !bs_s.trim().is_empty() && an.is_finite() && bn.is_finite() => {
                    an.partial_cmp(&bn).unwrap_or(Ordering::Equal)
                }
                _ => natural_cmp(&as_s, &bs_s),
            };
            if ord != Ordering::Equal {
                return if *desc { ord.reverse() } else { ord };
            }
        }
        Ordering::Equal
    });
    out
}
