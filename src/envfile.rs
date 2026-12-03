use anyhow::{Result, bail};

pub fn parse(text: &str) -> Result<Vec<(String, String)>> {
    let mut variables = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").unwrap_or(line);
        let Some((key, value)) = line.split_once('=') else {
            bail!("line {}: expected KEY=VALUE", index + 1)
        };
        let key = key.trim();
        if key.is_empty()
            || !key
                .bytes()
                .enumerate()
                .all(|(i, c)| c == b'_' || c.is_ascii_alphabetic() || (i > 0 && c.is_ascii_digit()))
        {
            bail!("line {}: invalid variable name", index + 1)
        }
        let value = value.trim();
        let value = if value.starts_with(['\'', '"']) {
            if value.len() < 2 || !value.ends_with(value.chars().next().expect("nonempty value")) {
                bail!("line {}: unterminated quoted value", index + 1)
            }
            &value[1..value.len() - 1]
        } else {
            value.split_once(" #").map_or(value, |(v, _)| v.trim_end())
        };
        if value.contains('\0') {
            bail!("line {}: value contains a null byte", index + 1)
        }
        if key == "KPENV_PASSWORD" {
            bail!("KPENV_PASSWORD must not be defined in an env file")
        }
        variables.push((key.to_owned(), value.to_owned()));
    }
    Ok(variables)
}
