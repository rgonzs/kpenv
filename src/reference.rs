use anyhow::{Result, bail};
use regex::Regex;
use std::sync::LazyLock;

static REFERENCES: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"\{\{\s*kp://[^}]*?\s*\}\}|kp://[^\s\"'`{}$]+"#).expect("valid reference pattern")
});

#[derive(Debug, PartialEq, Eq)]
pub struct Reference {
    pub path: Vec<String>,
    pub field: String,
}

fn standard_field(name: &str) -> Option<&'static str> {
    match name.to_ascii_lowercase().as_str() {
        "password" => Some("Password"),
        "username" => Some("UserName"),
        "title" => Some("Title"),
        "url" => Some("URL"),
        "notes" => Some("Notes"),
        _ => None,
    }
}

impl Reference {
    pub fn parse(input: &str) -> Result<Self> {
        let Some(value) = input.strip_prefix("kp://") else {
            bail!("expected a kp:// reference")
        };
        if value.chars().any(char::is_control) {
            bail!("reference contains control characters")
        }
        let (path, custom) = match value.split_once("?attr=") {
            Some((path, field)) => (path, Some(field)),
            None => (value, None),
        };
        let mut path: Vec<String> = path
            .trim_matches('/')
            .split('/')
            .map(str::to_owned)
            .collect();
        if path.iter().any(String::is_empty) {
            bail!("reference contains an empty path component")
        }
        let field = if let Some(field) = custom {
            if field.is_empty() {
                bail!("attribute must not be empty")
            }
            field.to_owned()
        } else if path.len() > 1 {
            if let Some(field) = standard_field(path.last().expect("nonempty path")) {
                path.pop();
                field.to_owned()
            } else {
                "Password".to_owned()
            }
        } else {
            "Password".to_owned()
        };
        Ok(Self { path, field })
    }
}

pub fn contains_references(text: &str) -> bool {
    REFERENCES.is_match(text)
}

pub fn replace_references(
    text: &str,
    mut resolve: impl FnMut(&str) -> Result<String>,
) -> Result<String> {
    let mut output = zeroize::Zeroizing::new(String::with_capacity(text.len()));
    let mut end = 0;
    for matched in REFERENCES.find_iter(text) {
        output.push_str(&text[end..matched.start()]);
        let reference = matched
            .as_str()
            .trim_start_matches("{{")
            .trim_end_matches("}}")
            .trim();
        let value = zeroize::Zeroizing::new(resolve(reference)?);
        output.push_str(&value);
        end = matched.end();
    }
    output.push_str(&text[end..]);
    Ok(std::mem::take(&mut *output))
}

pub fn collect_references(text: &str) -> Vec<String> {
    REFERENCES
        .find_iter(text)
        .map(|matched| {
            matched
                .as_str()
                .trim_start_matches("{{")
                .trim_end_matches("}}")
                .trim()
                .to_owned()
        })
        .collect()
}
