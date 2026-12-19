use serde_json::Value;
use std::collections::BTreeMap;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplyType {
    Re,
    Done,
    Trap,
    Fatal,
    Empty,
    Unknown,
}

impl ReplyType {
    pub fn parse_word(word: &str) -> Self {
        match word {
            "!re" => Self::Re,
            "!done" => Self::Done,
            "!trap" => Self::Trap,
            "!fatal" => Self::Fatal,
            "!empty" => Self::Empty,
            _ => Self::Unknown,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Re => "!re",
            Self::Done => "!done",
            Self::Trap => "!trap",
            Self::Fatal => "!fatal",
            Self::Empty => "!empty",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone)]
pub struct DecodedSentence {
    pub words: Vec<String>,
    pub reply_type: ReplyType,
    pub attributes: BTreeMap<String, String>,
    pub tag: Option<String>,
}

pub const MAX_API_WORD_BYTES: usize = 16 * 1024 * 1024;

pub fn encode_word_length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len < 0x4000 {
        let val = (len as u32) | 0x8000;
        vec![((val >> 8) & 0xff) as u8, (val & 0xff) as u8]
    } else if len < 0x20_0000 {
        let val = (len as u32) | 0xc0_0000;
        vec![
            ((val >> 16) & 0xff) as u8,
            ((val >> 8) & 0xff) as u8,
            (val & 0xff) as u8,
        ]
    } else if len < 0x1000_0000 {
        let val = (len as u32) | 0xe000_0000;
        vec![
            ((val >> 24) & 0xff) as u8,
            ((val >> 16) & 0xff) as u8,
            ((val >> 8) & 0xff) as u8,
            (val & 0xff) as u8,
        ]
    } else {
        let u = len as u32;
        let mut out = Vec::with_capacity(5);
        out.push(0xf0);
        out.extend_from_slice(&u.to_be_bytes());
        out
    }
}

pub fn encode_sentence(words: &[String]) -> Vec<u8> {
    let total_cap: usize = words
        .iter()
        .fold(1usize, |acc, w| acc.saturating_add(w.len().saturating_add(5)));
    let mut out = Vec::with_capacity(total_cap);
    for w in words {
        let bytes = w.as_bytes();
        let capped = bytes.len().min(u32::MAX as usize);
        out.extend_from_slice(&encode_word_length(capped));
        out.extend_from_slice(&bytes[..capped]);
    }
    out.push(0x00);
    out
}

pub fn decode_word_length(buf: &[u8], offset: usize) -> Result<Option<(usize, usize)>, String> {
    if offset >= buf.len() {
        return Ok(None);
    }
    let b0 = buf[offset];
    if (b0 & 0x80) == 0x00 {
        return Ok(Some((b0 as usize, 1)));
    }
    if (b0 & 0xc0) == 0x80 {
        if offset + 2 > buf.len() {
            return Ok(None);
        }
        let b1 = buf[offset + 1];
        let len = (((b0 & 0x3f) as usize) << 8) | (b1 as usize);
        if len < 0x80 {
            return Err("Non-canonical 2-byte RouterOS API word length".to_string());
        }
        return Ok(Some((len, 2)));
    }
    if (b0 & 0xe0) == 0xc0 {
        if offset + 3 > buf.len() {
            return Ok(None);
        }
        let len = (((b0 & 0x1f) as usize) << 16)
            | ((buf[offset + 1] as usize) << 8)
            | (buf[offset + 2] as usize);
        if len < 0x4000 {
            return Err("Non-canonical 3-byte RouterOS API word length".to_string());
        }
        return Ok(Some((len, 3)));
    }
    if (b0 & 0xf0) == 0xe0 {
        if offset + 4 > buf.len() {
            return Ok(None);
        }
        let len = (((b0 & 0x0f) as usize) << 24)
            | ((buf[offset + 1] as usize) << 16)
            | ((buf[offset + 2] as usize) << 8)
            | (buf[offset + 3] as usize);
        if len < 0x20_0000 {
            return Err("Non-canonical 4-byte RouterOS API word length".to_string());
        }
        return Ok(Some((len, 4)));
    }
    if b0 == 0xf0 {
        if offset + 5 > buf.len() {
            return Ok(None);
        }
        let len = u32::from_be_bytes([
            buf[offset + 1],
            buf[offset + 2],
            buf[offset + 3],
            buf[offset + 4],
        ]) as usize;
        if len < 0x1000_0000 {
            return Err("Non-canonical 5-byte RouterOS API word length".to_string());
        }
        return Ok(Some((len, 5)));
    }
    Err(format!("Invalid RouterOS API length prefix byte: 0x{b0:02x}"))
}

pub fn parse_sentence(words: Vec<String>) -> DecodedSentence {
    let reply_type = words
        .first()
        .map(|w| ReplyType::parse_word(w))
        .unwrap_or(ReplyType::Unknown);
    let mut attributes = BTreeMap::new();
    let mut tag = None;

    for w in words.iter().skip(1) {
        if let Some(t) = w.strip_prefix(".tag=") {
            tag = Some(t.to_string());
            continue;
        }
        if let Some(rest) = w.strip_prefix('=') {
            if let Some(sep) = rest.find('=') {
                attributes.insert(rest[..sep].to_string(), rest[sep + 1..].to_string());
            } else {
                attributes.insert(rest.to_string(), String::new());
            }
        }
    }

    DecodedSentence {
        words,
        reply_type,
        attributes,
        tag,
    }
}

#[derive(Default)]
pub struct SentenceStreamParser {
    buffer: Vec<u8>,
    current_words: Vec<String>,
    current_sentence_bytes: usize,
}

impl SentenceStreamParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, chunk: &[u8]) -> Result<Vec<DecodedSentence>, String> {
        self.buffer.extend_from_slice(chunk);
        let mut sentences = Vec::new();
        let mut offset = 0;

        while offset < self.buffer.len() {
            let Some((word_len, bytes_read)) = decode_word_length(&self.buffer, offset)? else {
                break;
            };

            if word_len > MAX_API_WORD_BYTES {
                return Err(format!(
                    "RouterOS API word length {word_len} exceeds {MAX_API_WORD_BYTES} byte safety limit"
                ));
            }

            if word_len == 0 {
                offset += bytes_read;
                if !self.current_words.is_empty() {
                    let words = std::mem::take(&mut self.current_words);
                    self.current_sentence_bytes = 0;
                    sentences.push(parse_sentence(words));
                }
                continue;
            }

            let word_end = offset + bytes_read + word_len;
            if word_end > self.buffer.len() {
                break;
            }

            const MAX_SENTENCE_WORDS: usize = 4_096;
            if self.current_words.len() >= MAX_SENTENCE_WORDS {
                return Err(format!(
                    "RouterOS API sentence exceeds {MAX_SENTENCE_WORDS} word safety limit"
                ));
            }
            let word = String::from_utf8_lossy(&self.buffer[offset + bytes_read..word_end]).into_owned();
            // Account for UTF-8 replacement expansion and per-String struct overhead.
            let accounted = word.len().saturating_add(24);
            self.current_sentence_bytes = self.current_sentence_bytes.saturating_add(accounted);
            if self.current_sentence_bytes > MAX_API_WORD_BYTES * 2 {
                return Err("RouterOS API sentence exceeds 32 MiB safety limit".to_string());
            }
            self.current_words.push(word);
            offset = word_end;
        }

        if offset > 0 {
            self.buffer.drain(..offset);
        }

        Ok(sentences)
    }

    pub fn reset(&mut self) {
        self.buffer.clear();
        self.current_words.clear();
        self.current_sentence_bytes = 0;
    }
}

pub fn normalize_api_command(command: &str) -> String {
    let trimmed = command.trim();
    let mut collapsed = String::with_capacity(trimmed.len() + 1);
    let mut prev_slash = false;
    for ch in trimmed.chars() {
        if ch == '/' {
            if !prev_slash {
                collapsed.push('/');
            }
            prev_slash = true;
        } else {
            collapsed.push(ch);
            prev_slash = false;
        }
    }
    if collapsed.starts_with('/') {
        collapsed
    } else {
        format!("/{collapsed}")
    }
}

#[derive(Debug, Clone, Default)]
pub struct BuildSentenceOptions {
    pub command: String,
    pub params: Option<BTreeMap<String, String>>,
    pub queries: Option<Vec<String>>,
    pub proplist: Option<String>,
    pub order_by: Option<String>,
    pub tag: Option<String>,
}

pub fn build_sentence_words(opts: &BuildSentenceOptions) -> Vec<String> {
    let mut words = vec![normalize_api_command(&opts.command)];

    if let Some(params) = &opts.params {
        for (k, v) in params {
            let key = k.strip_prefix('=').unwrap_or(k.as_str());
            words.push(format!("={key}={v}"));
        }
    }

    if let Some(prop) = &opts.proplist {
        let trimmed = prop.trim();
        if !trimmed.is_empty() {
            words.push(format!("=.proplist={trimmed}"));
        }
    }

    if let Some(ob) = &opts.order_by {
        let trimmed = ob.trim();
        if !trimmed.is_empty() {
            words.push(format!("=order-by={trimmed}"));
        }
    }

    if let Some(queries) = &opts.queries {
        for q in queries {
            let trimmed = q.trim();
            if trimmed.is_empty() {
                continue;
            }
            if trimmed.starts_with('?') {
                words.push(trimmed.to_string());
            } else {
                words.push(format!("?{trimmed}"));
            }
        }
    }

    if let Some(tag) = &opts.tag {
        words.push(format!(".tag={tag}"));
    }

    words
}

pub fn proplist_to_csv(proplist: Option<&Value>) -> Option<String> {
    match proplist? {
        Value::String(s) => {
            let clean = s.trim();
            (!clean.is_empty()).then(|| clean.to_string())
        }
        Value::Array(arr) => {
            let parts: Vec<String> = arr
                .iter()
                .filter_map(|v| v.as_str().map(str::trim).filter(|s| !s.is_empty()).map(ToString::to_string))
                .collect();
            (!parts.is_empty()).then(|| parts.join(","))
        }
        _ => None,
    }
}
