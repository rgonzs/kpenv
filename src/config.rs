use crate::write_private;
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    env, fs,
    net::IpAddr,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq, clap::ValueEnum)]
#[serde(rename_all = "kebab-case")]
pub enum Unlock {
    #[default]
    Manual,
    MobileFirst,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Defaults {
    pub unlock: Option<Unlock>,
    pub mobile_timeout: Option<u64>,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Profile {
    pub kdbx_path: PathBuf,
    pub key_path: Option<PathBuf>,
    pub yubikey_slot: Option<u8>,
    pub yubikey_serial: Option<u32>,
    pub no_password: bool,
    pub unlock: Option<Unlock>,
    pub mobile_timeout: Option<u64>,
    pub mobile_id: Option<String>,
    pub mobile_device: Option<String>,
}
#[derive(Clone, Default, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Mobile {
    pub bind_address: Option<IpAddr>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    pub default_database: Option<String>,
    #[serde(default)]
    pub defaults: Defaults,
    #[serde(default)]
    pub mobile: Mobile,
    #[serde(default)]
    pub databases: BTreeMap<String, Profile>,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            version: 1,
            default_database: None,
            defaults: Defaults::default(),
            mobile: Mobile::default(),
            databases: BTreeMap::new(),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MobileOptions {
    pub state_dir: PathBuf,
    pub bind_address: IpAddr,
    pub device: String,
    pub vault_id: String,
    pub vault_label: String,
    pub timeout: u64,
}
impl MobileOptions {
    pub fn validate(&self) -> Result<()> {
        crate::protocol::validate_hex(&self.device)?;
        crate::protocol::validate_uuid(&self.vault_id)?;
        crate::protocol::validate_label(&self.vault_label)?;
        check_timeout(self.timeout)
    }
}
pub struct Selected {
    pub name: Option<String>,
    pub profile: Profile,
    pub defaults: Defaults,
    pub mobile: Mobile,
}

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
    let path = match env::var_os("KPENV_CONFIG") {
        Some(p) => PathBuf::from(p),
        None => home()?.join(".config/kpenv/config"),
    };
    let path = expand_path(&path)?;
    Ok(if path.is_absolute() {
        path
    } else {
        env::current_dir()?.join(path)
    })
}
pub fn state_dir() -> Result<PathBuf> {
    Ok(path()?
        .parent()
        .context("config has no parent")?
        .join("mobile"))
}
pub fn private_dir(path: &Path) -> Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)?;
    Ok(())
}
fn content() -> Result<String> {
    match fs::read_to_string(path()?) {
        Ok(v) => Ok(v),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e.into()),
    }
}
pub fn load() -> Result<Config> {
    let text = content()?;
    if text.trim().is_empty() {
        return Ok(Config::default());
    }
    // The legacy format permits unquoted paths and must not be guessed as TOML.
    if text
        .lines()
        .any(|l| l.trim().starts_with("db =") || l.trim().starts_with("db="))
    {
        bail!(
            "legacy configuration: run `kpenv config migrate --name personal`; paths now use --db-path or KPENV_DB_PATH"
        )
    }
    let c: Config = toml::from_str(&text).context("invalid TOML configuration")?;
    c.validate()?;
    Ok(c)
}
fn check_timeout(t: u64) -> Result<()> {
    if !(1..=300).contains(&t) {
        bail!("mobile_timeout must be 1..300 seconds")
    }
    Ok(())
}
fn check_name(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 80
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        bail!("profile names must contain only letters, digits, _ or - (1..80)")
    }
    Ok(())
}
impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.version != 1 {
            bail!("unsupported configuration version")
        }
        if let Some(t) = self.defaults.mobile_timeout {
            check_timeout(t)?;
        }
        if let Some(n) = &self.default_database
            && !self.databases.contains_key(n)
        {
            bail!("default_database refers to an unknown profile")
        }
        for (name, p) in &self.databases {
            check_name(name)?;
            if p.kdbx_path.as_os_str().is_empty() {
                bail!("profile {name}: kdbx_path is required")
            }
            if p.yubikey_slot.is_some_and(|s| !(1..=2).contains(&s))
                || p.yubikey_serial.is_some() && p.yubikey_slot.is_none()
            {
                bail!("profile {name}: invalid YubiKey selection")
            }
            if let Some(t) = p.mobile_timeout {
                check_timeout(t)?;
            }
            if let Some(id) = &p.mobile_id {
                crate::protocol::validate_uuid(id)?;
            }
            if let Some(id) = &p.mobile_device {
                crate::protocol::validate_hex(id)?;
            }
        }
        Ok(())
    }
}
pub fn save(c: &Config) -> Result<PathBuf> {
    c.validate()?;
    let p = path()?;
    private_dir(p.parent().context("config has no parent")?)?;
    write_private(&p, toml::to_string_pretty(c)?.as_bytes())?;
    Ok(p)
}
pub fn select(name: Option<&str>, explicit_path: Option<&Path>) -> Result<Selected> {
    if let Some(p) = explicit_path {
        return Ok(Selected {
            name: None,
            profile: Profile {
                kdbx_path: expand_path(p)?,
                ..Default::default()
            },
            defaults: Defaults::default(),
            mobile: Mobile::default(),
        });
    }
    let c = load()?;
    let name = name
        .or(c.default_database.as_deref())
        .context("missing database: use --db <profile>, --db-path <path>, or default_database")?;
    let mut p = c
        .databases
        .get(name)
        .with_context(|| format!("unknown database profile: {name}; use --db-path for a file"))?
        .clone();
    let base = path()?
        .parent()
        .context("config has no parent")?
        .to_path_buf();
    let resolve = |p: &Path| -> Result<PathBuf> {
        let p = expand_path(p)?;
        Ok(if p.is_absolute() { p } else { base.join(p) })
    };
    p.kdbx_path = resolve(&p.kdbx_path)?;
    p.key_path = p.key_path.as_deref().map(resolve).transpose()?;
    Ok(Selected {
        name: Some(name.into()),
        profile: p,
        defaults: c.defaults,
        mobile: c.mobile,
    })
}
pub fn set_database(name: &str, database: &Path) -> Result<PathBuf> {
    check_name(name)?;
    let database = expand_path(database)?
        .canonicalize()
        .context("database is not accessible")?;
    if !database.is_file() {
        bail!("database must be a file")
    }
    let mut c = load()?;
    c.databases.entry(name.into()).or_default().kdbx_path = database;
    if c.default_database.is_none() {
        c.default_database = Some(name.into());
    }
    save(&c)
}
pub fn migrate(name: &str) -> Result<PathBuf> {
    check_name(name)?;
    let text = content()?;
    let mut db = None;
    for line in text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
    {
        let (k, v) = line
            .split_once('=')
            .context("invalid legacy configuration")?;
        if k.trim() != "db" || db.is_some() {
            bail!("migration refuses unknown or duplicate legacy settings; review them manually")
        }
        db = Some(expand_path(Path::new(v.trim().trim_matches(['\'', '"'])))?);
    }
    let db = db.context("no legacy db setting")?;
    // Legacy relative paths were relative to the caller, not the configuration.
    let db = if db.is_absolute() {
        db
    } else {
        env::current_dir()?.join(db)
    };
    let backup = path()?.with_extension("legacy.bak");
    if backup.exists() {
        bail!("migration backup already exists")
    }
    // create_new avoids replacing a preexisting backup, including concurrent migration.
    use std::io::Write;
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(&backup)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    let mut c = Config {
        default_database: Some(name.into()),
        ..Default::default()
    };
    c.databases.insert(
        name.into(),
        Profile {
            kdbx_path: db,
            ..Default::default()
        },
    );
    save(&c)
}
