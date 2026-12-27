//! User-supplied dictionaries that map communities to their meaning in a
//! particular network.
//!
//! A dictionary is a TOML (or JSON) document:
//!
//! ```toml
//! name = "example-as64496"
//! description = "Fictional transit network used for documentation"
//!
//! [[community]]
//! pattern = "64496:100"
//! meaning = "Learned from a customer"
//! category = "informational"
//!
//! [[community]]
//! pattern = "64496:1000-1999"
//! meaning = "Learned at site code {2}"
//!
//! [[community]]
//! regex = '^64496:300([1-3])$'
//! meaning = "Prepend {1} time(s) to all peers"
//! category = "action"
//! ```
//!
//! Each entry has exactly one of `pattern` (see [`crate::pattern`]) or `regex`,
//! a `meaning`, and optional `category` and `reference`. In `meaning`,
//! `{community}` is replaced by the canonical community and `{0}`, `{1}`, … by
//! the values described in [`Pattern::captures`].

use std::fmt;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::community::Community;
use crate::pattern::Pattern;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDictionary {
    name: Option<String>,
    description: Option<String>,
    #[serde(default, rename = "community")]
    communities: Vec<RawEntry>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RawEntry {
    pattern: Option<String>,
    regex: Option<String>,
    meaning: String,
    category: Option<String>,
    reference: Option<String>,
}

/// One dictionary entry.
#[derive(Debug, Clone)]
pub struct Entry {
    /// What the entry matches.
    pub pattern: Pattern,
    /// Meaning template.
    pub meaning: String,
    /// Optional free-form category such as `informational` or `action`.
    pub category: Option<String>,
    /// Optional pointer to the network's documentation.
    pub reference: Option<String>,
}

/// A loaded dictionary.
#[derive(Debug, Clone)]
pub struct Dictionary {
    /// Name shown next to meanings; defaults to the file name.
    pub name: String,
    /// Optional description.
    pub description: Option<String>,
    /// Entries in file order.
    pub entries: Vec<Entry>,
}

/// A dictionary entry that matched a community.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DictMatch {
    /// Name of the dictionary.
    pub dictionary: String,
    /// Pattern or regex text of the entry.
    pub pattern: String,
    /// Meaning with placeholders expanded.
    pub meaning: String,
    /// Category, if the entry has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub category: Option<String>,
    /// Reference, if the entry has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
}

/// Error loading a dictionary.
#[derive(Debug)]
pub enum DictError {
    /// The file could not be read.
    Io {
        /// Path of the file.
        path: String,
        /// Underlying error.
        source: std::io::Error,
    },
    /// The document is not valid TOML/JSON or has unknown keys.
    Syntax {
        /// Dictionary source name.
        source_name: String,
        /// Parser message.
        message: String,
    },
    /// An entry is invalid.
    Entry {
        /// Dictionary source name.
        source_name: String,
        /// 1-based entry number.
        index: usize,
        /// What is wrong.
        message: String,
    },
}

impl fmt::Display for DictError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            DictError::Io { path, source } => write!(f, "{path}: {source}"),
            DictError::Syntax {
                source_name,
                message,
            } => write!(f, "{source_name}: {}", message.trim_end()),
            DictError::Entry {
                source_name,
                index,
                message,
            } => write!(f, "{source_name}: entry {index}: {message}"),
        }
    }
}

impl std::error::Error for DictError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            DictError::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

impl Dictionary {
    /// Parses a TOML dictionary. `source_name` is used in errors and as the default name.
    pub fn from_toml(text: &str, source_name: &str) -> Result<Self, DictError> {
        let raw: RawDictionary = toml::from_str(text).map_err(|e| DictError::Syntax {
            source_name: source_name.to_string(),
            message: e.to_string(),
        })?;
        Self::build(raw, source_name)
    }

    /// Parses a JSON dictionary with the same structure as the TOML form.
    pub fn from_json(text: &str, source_name: &str) -> Result<Self, DictError> {
        let raw: RawDictionary = serde_json::from_str(text).map_err(|e| DictError::Syntax {
            source_name: source_name.to_string(),
            message: e.to_string(),
        })?;
        Self::build(raw, source_name)
    }

    /// Loads a dictionary file; `.json` files are read as JSON, everything else as TOML.
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self, DictError> {
        let path = path.as_ref();
        let text = std::fs::read_to_string(path).map_err(|source| DictError::Io {
            path: path.display().to_string(),
            source,
        })?;
        let name = path.display().to_string();
        let is_json = path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("json"));
        let mut dict = if is_json {
            Self::from_json(&text, &name)?
        } else {
            Self::from_toml(&text, &name)?
        };
        if dict.name == name {
            if let Some(stem) = path.file_stem().and_then(|s| s.to_str()) {
                dict.name = stem.to_string();
            }
        }
        Ok(dict)
    }

    fn build(raw: RawDictionary, source_name: &str) -> Result<Self, DictError> {
        let mut entries = Vec::with_capacity(raw.communities.len());
        for (i, e) in raw.communities.into_iter().enumerate() {
            let entry_err = |message: String| DictError::Entry {
                source_name: source_name.to_string(),
                index: i + 1,
                message,
            };
            let pattern = match (e.pattern, e.regex) {
                (Some(p), None) => Pattern::parse(&p),
                (None, Some(r)) => Pattern::regex(&r),
                (Some(_), Some(_)) => {
                    return Err(entry_err(
                        "set either `pattern` or `regex`, not both".into(),
                    ))
                }
                (None, None) => return Err(entry_err("missing `pattern` or `regex`".into())),
            }
            .map_err(|err| entry_err(err.to_string()))?;
            if e.meaning.trim().is_empty() {
                return Err(entry_err("`meaning` must not be empty".into()));
            }
            entries.push(Entry {
                pattern,
                meaning: e.meaning,
                category: e.category,
                reference: e.reference,
            });
        }
        Ok(Self {
            name: raw.name.unwrap_or_else(|| source_name.to_string()),
            description: raw.description,
            entries,
        })
    }

    /// Every entry matching the community, in file order.
    pub fn lookup(&self, c: Community) -> Vec<DictMatch> {
        self.entries
            .iter()
            .filter_map(|e| {
                let caps = e.pattern.captures(c)?;
                Some(DictMatch {
                    dictionary: self.name.clone(),
                    pattern: e.pattern.source().to_string(),
                    meaning: expand(&e.meaning, &caps, c),
                    category: e.category.clone(),
                    reference: e.reference.clone(),
                })
            })
            .collect()
    }
}

fn expand(template: &str, caps: &[String], c: Community) -> String {
    let mut out = String::with_capacity(template.len());
    let mut rest = template;
    while let Some(start) = rest.find('{') {
        out.push_str(&rest[..start]);
        let after = &rest[start + 1..];
        let Some(end) = after.find('}') else {
            out.push_str(&rest[start..]);
            return out;
        };
        let key = &after[..end];
        let replacement = if key == "community" {
            Some(c.to_string())
        } else {
            key.parse::<usize>().ok().and_then(|i| caps.get(i).cloned())
        };
        match replacement {
            Some(r) => out.push_str(&r),
            None => {
                out.push('{');
                out.push_str(key);
                out.push('}');
            }
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE_STANDARD: &str = include_str!("../examples/dictionaries/example-as64496.toml");
    const EXAMPLE_LARGE: &str = include_str!("../examples/dictionaries/example-as65536-large.toml");

    fn c(s: &str) -> Community {
        s.parse().unwrap()
    }

    #[test]
    fn bundled_examples_load() {
        let d = Dictionary::from_toml(EXAMPLE_STANDARD, "a").unwrap();
        assert_eq!(d.name, "example-as64496");
        assert!(d.entries.len() >= 5);
        let l = Dictionary::from_toml(EXAMPLE_LARGE, "b").unwrap();
        assert_eq!(l.name, "example-as65536-large");
    }

    #[test]
    fn lookup_with_templates() {
        let d = Dictionary::from_toml(EXAMPLE_STANDARD, "a").unwrap();
        let m = d.lookup(c("64496:1042"));
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].meaning, "Learned at site code 1042");
        let m = d.lookup(c("64496:3002"));
        assert_eq!(
            m[0].meaning,
            "Prepend AS64496 2 time(s) when announcing to all peers"
        );
        assert_eq!(m[0].category.as_deref(), Some("action"));
        assert!(d.lookup(c("64497:100")).is_empty());
        let l = Dictionary::from_toml(EXAMPLE_LARGE, "b").unwrap();
        let m = l.lookup(c("65536:4:64511"));
        assert_eq!(m[0].meaning, "Action: do not announce to AS64511");
    }

    #[test]
    fn expand_placeholders() {
        let caps = vec!["64496:7".to_string(), "64496".to_string(), "7".to_string()];
        let x = c("64496:7");
        assert_eq!(expand("{community} {1}/{2}", &caps, x), "64496:7 64496/7");
        assert_eq!(expand("{9} {x} {", &caps, x), "{9} {x} {");
        assert_eq!(expand("plain", &caps, x), "plain");
        assert_eq!(expand("{0}}", &caps, x), "64496:7}");
    }

    #[test]
    fn json_dictionary() {
        let d = Dictionary::from_json(
            r#"{"name":"j","community":[{"pattern":"rt:64496:*","meaning":"VRF {2}"}]}"#,
            "x.json",
        )
        .unwrap();
        assert_eq!(d.lookup(c("rt:64496:9"))[0].meaning, "VRF 9");
    }

    #[test]
    fn default_name_and_errors() {
        let d = Dictionary::from_toml("", "fallback").unwrap();
        assert_eq!(d.name, "fallback");
        assert!(d.entries.is_empty());
        let bad = [
            "[[community]]\nmeaning = \"x\"\n",
            "[[community]]\npattern = \"1:1\"\nregex = \"x\"\nmeaning = \"x\"\n",
            "[[community]]\npattern = \"1:1\"\nmeaning = \"  \"\n",
            "[[community]]\npattern = \"1:x\"\nmeaning = \"m\"\n",
            "[[community]]\nregex = \"(\"\nmeaning = \"m\"\n",
            "[[community]]\npattern = \"1:1\"\nmeaning = \"m\"\ncolour = \"red\"\n",
            "unknown = 1\n",
            "not toml at all [",
        ];
        for text in bad {
            assert!(
                Dictionary::from_toml(text, "t").is_err(),
                "{text:?} accepted"
            );
        }
        let e = Dictionary::from_toml(
            "[[community]]\npattern = \"1:1\"\nmeaning = \"m\"\n[[community]]\nmeaning = \"x\"\n",
            "t",
        )
        .unwrap_err();
        assert_eq!(e.to_string(), "t: entry 2: missing `pattern` or `regex`");
    }

    #[test]
    fn load_from_disk() {
        let dir = std::env::temp_dir().join(format!("bgpcomm-dict-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("mynet.toml");
        std::fs::write(
            &path,
            "[[community]]\npattern = \"64500:1\"\nmeaning = \"m\"\n",
        )
        .unwrap();
        let d = Dictionary::load(&path).unwrap();
        assert_eq!(d.name, "mynet");
        assert!(Dictionary::load(dir.join("missing.toml")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
