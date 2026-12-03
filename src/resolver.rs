use crate::reference::Reference;
use anyhow::{Context, Result, bail};
use keepass::{ChallengeResponseKey, Database, DatabaseKey};
use std::{fs::File, path::Path};
use zeroize::Zeroizing;

pub struct Resolver {
    database: Database,
}

impl Resolver {
    pub fn open(path: &Path, password: Zeroizing<String>, key_file: Option<&Path>) -> Result<Self> {
        Self::open_with_factors(path, Some(password), key_file, None)
    }

    pub fn open_with_factors(
        path: &Path,
        password: Option<Zeroizing<String>>,
        key_file: Option<&Path>,
        challenge: Option<ChallengeResponseKey>,
    ) -> Result<Self> {
        if password.is_none() && key_file.is_none() {
            bail!("a password or key file is required by keepass-rs")
        }
        let mut file = File::open(path).context("could not read database")?;
        if challenge.is_some()
            && !matches!(
                Database::get_version(&mut file)?,
                keepass::config::DatabaseVersion::KDB4(_)
            )
        {
            bail!("YubiKey challenge-response requires a KDBX4 database")
        }
        use std::io::{Seek, SeekFrom};
        file.seek(SeekFrom::Start(0))?;
        let mut key = DatabaseKey::new();
        if let Some(password) = &password {
            key = key.with_password(password);
        }
        if let Some(challenge) = challenge {
            key = key.with_challenge_response_key(challenge);
        }

        if let Some(path) = key_file {
            key = key.with_keyfile(&mut File::open(path).context("could not read key file")?)?;
        }
        let database = Database::open(&mut file, key).context("could not unlock database")?;
        Ok(Self { database })
    }

    pub fn resolve(&self, input: &str) -> Result<String> {
        let reference = Reference::parse(input)?;
        let mut group = self.database.root();
        for component in &reference.path[..reference.path.len() - 1] {
            let mut matches = group.groups().filter(|g| g.name == *component);
            let next = matches.next().context("group not found")?;
            if matches.next().is_some() {
                bail!("ambiguous group path")
            }
            let id = next.id();
            drop(matches);
            group = self.database.group(id).context("group not found")?;
        }
        let title = reference.path.last().context("missing entry title")?;
        let mut matches = group
            .entries()
            .filter(|e| e.get_title() == Some(title.as_str()));
        let entry = matches.next().context("entry not found")?;
        if matches.next().is_some() {
            bail!("ambiguous entry path")
        }
        entry
            .get(&reference.field)
            .map(str::to_owned)
            .context("attribute not found")
    }
}
