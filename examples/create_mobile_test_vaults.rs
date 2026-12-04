//! Disposable fake credentials for Android interoperability tests. Never use personal files.
use anyhow::{Context, Result};
use keepass::{Database, DatabaseKey};
use std::{fs, path::PathBuf};
fn main() -> Result<()> {
    let dir = PathBuf::from(
        std::env::args_os()
            .nth(1)
            .context("provide an empty test directory")?,
    );
    fs::create_dir_all(&dir)?;
    if fs::read_dir(&dir)?.next().is_some() {
        anyhow::bail!("test directory must be empty")
    }
    let key = [37u8; 32];
    kpenv::write_private(&dir.join("local.key"), &key)?;
    let mut config = kpenv::config::Config {
        default_database: Some("personal".into()),
        ..Default::default()
    };
    for (name, password, secret, with_key) in [
        ("personal", "fixture-password", "personal-test-secret", true),
        ("work", "other-password", "work-test-secret", false),
    ] {
        let mut db = Database::new();
        {
            let mut root = db.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Entry");
            entry.set_protected("Password", secret);
        }
        let path = dir.join(format!("{name}.kdbx"));
        let mut factors = DatabaseKey::new().with_password(password);
        if with_key {
            factors = factors.with_keyfile(&mut key.as_slice())?;
        }
        db.save(&mut fs::File::create(&path)?, factors)?;
        config.databases.insert(
            name.into(),
            kpenv::config::Profile {
                kdbx_path: path,
                key_path: with_key.then(|| dir.join("local.key")),
                ..Default::default()
            },
        );
    }
    kpenv::write_private(
        &dir.join("config"),
        toml::to_string_pretty(&config)?.as_bytes(),
    )?;
    println!("Disposable KDBX fixtures ready.");
    Ok(())
}
