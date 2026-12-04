pub mod config;
pub mod discovery;
pub mod envfile;
pub mod hardening;
pub mod mobile;
pub mod protocol;
pub mod reference;
pub mod resolver;
pub mod worker;

use anyhow::{Context, Result};
use std::{io::Write, path::Path};

pub fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    #[cfg(unix)]
    {
        use std::{fs, os::unix::fs::PermissionsExt};
        file.as_file()
            .set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(data)?;
    file.as_file().sync_all()?;
    file.persist(path)
        .context("could not replace output file")?;
    Ok(())
}
