use crate::write_private;
use anyhow::{Context, Result, bail};
use std::{
    env, fs,
    path::{Path, PathBuf},
};

pub fn expand_path(path: &Path) -> Result<PathBuf> {
    let value = path.to_string_lossy();
    if value == "~" {
        return home();
    }
    if let Some(rest) = value.strip_prefix("~/") {
        return Ok(home()?.join(rest));
    }
    Ok(path.to_path_buf())
}

fn home() -> Result<PathBuf> {
    env::var_os("HOME")
        .map(PathBuf::from)
        .context("HOME is not set")
}

pub fn path() -> Result<PathBuf> {
    match env::var_os("KPENV_CONFIG") {
        Some(path) => expand_path(Path::new(&path)),
        None => Ok(home()?.join(".config/kpenv/config")),
    }
}

fn content() -> Result<String> {
    match fs::read_to_string(path()?) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(error).context("could not read configuration"),
    }
}

pub fn database(explicit: Option<&Path>) -> Result<PathBuf> {
    if let Some(path) = explicit {
        return expand_path(path);
    }
    for (index, line) in content()?.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            bail!("config line {}: expected key = value", index + 1)
        };
        if key.trim() == "db" {
            let value = value.trim().trim_matches(['\'', '"']);
            if !value.is_empty() {
                return expand_path(Path::new(value));
            }
        }
    }
    bail!("missing database: use --db, KPENV_DB, or `kpenv config set-db <path>`")
}

pub fn set_database(database: &Path) -> Result<PathBuf> {
    let database = expand_path(database)?
        .canonicalize()
        .context("database is not accessible")?;
    if !database.is_file() {
        bail!("database must be a file")
    }
    let value = database
        .to_str()
        .context("database path must be valid UTF-8")?;
    if value.contains(['\n', '\r', '\'', '"']) {
        bail!("database path contains unsupported characters")
    }
    let text = content()?;
    let mut lines: Vec<&str> = text
        .lines()
        .filter(|line| {
            !line
                .split_once('=')
                .is_some_and(|(key, _)| key.trim() == "db")
        })
        .collect();
    let setting = format!("db = {value}");
    lines.push(&setting);
    let path = path()?;
    if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent)?;
    }
    write_private(&path, format!("{}\n", lines.join("\n")).as_bytes())?;
    Ok(path)
}
