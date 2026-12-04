use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use kpenv::{
    config, envfile,
    reference::{collect_references, replace_references},
    worker::{self, ResolveRequest, Values},
    write_private,
};
use std::{
    fs,
    io::{self, Read, Write},
    path::PathBuf,
    process::Command,
};
use zeroize::Zeroizing;

#[derive(Parser)]
#[command(
    version,
    about = "Resolve KeePass references directly from KDBX databases"
)]
struct Cli {
    #[command(subcommand)]
    command: Action,
}

#[derive(Args)]
struct DatabaseOptions {
    #[arg(long)]
    db: Option<String>,
    /// Open an unregistered KDBX file.
    #[arg(long, conflicts_with = "db")]
    db_path: Option<PathBuf>,
    /// Save the mobile connection QR as a standard black-on-white SVG.
    #[arg(long)]
    qr_output: Option<PathBuf>,
    #[arg(long, env = "KPENV_UNLOCK")]
    unlock: Option<config::Unlock>,
    #[arg(long, env = "KPENV_MOBILE_TIMEOUT", value_parser = clap::value_parser!(u64).range(1..=300))]
    mobile_timeout: Option<u64>,
    /// Additional key file used to unlock the database.
    #[arg(long, visible_alias = "file-key", env = "KPENV_KEYFILE")]
    key_file: Option<PathBuf>,
    /// Omit the password factor; requires a key file.
    #[arg(long)]
    no_password: bool,
    /// Use HMAC-SHA1 challenge-response from YubiKey slot 1 or 2.
    #[arg(long, env = "KPENV_YUBIKEY_SLOT", value_parser = clap::value_parser!(u8).range(1..=2))]
    yubikey_slot: Option<u8>,
    /// Select a YubiKey by serial number; required when multiple devices exist.
    #[arg(long, env = "KPENV_YUBIKEY_SERIAL")]
    yubikey_serial: Option<u32>,
}

impl DatabaseOptions {
    fn resolve(&self, references: Vec<String>) -> Result<Values> {
        if references.is_empty() {
            return Ok(Values::new());
        }
        let env_db = std::env::var("KPENV_DB").ok();
        let env_path = std::env::var_os("KPENV_DB_PATH").map(PathBuf::from);
        let explicit = self.db.is_some() || self.db_path.is_some();
        if !explicit && env_db.is_some() && env_path.is_some() {
            bail!("KPENV_DB and KPENV_DB_PATH are mutually exclusive")
        }
        let name = self
            .db
            .as_deref()
            .or(if explicit { None } else { env_db.as_deref() });
        let db_path = self
            .db_path
            .as_deref()
            .or(if explicit { None } else { env_path.as_deref() });
        let selected = config::select(name, db_path)?;
        let p = selected.profile;
        let unlock = self
            .unlock
            .or(p.unlock)
            .or(selected.defaults.unlock)
            .unwrap_or_default();
        let no_password = self.no_password || p.no_password;
        let key_file = self
            .key_file
            .as_deref()
            .map(config::expand_path)
            .transpose()?
            .or(p.key_path);
        let slot = self.yubikey_slot.or(p.yubikey_slot);
        let serial = self.yubikey_serial.or(p.yubikey_serial);
        if no_password && key_file.is_none() {
            bail!("--no-password requires a key file")
        }
        if serial.is_some() && slot.is_none() {
            bail!("YubiKey serial requires a slot")
        }
        if no_password && unlock == config::Unlock::MobileFirst {
            bail!("no_password conflicts with mobile-first")
        }
        let mobile = if unlock == config::Unlock::MobileFirst
            && std::env::var_os("KPENV_PASSWORD").is_none()
        {
            Some(config::MobileOptions {
                state_dir: config::state_dir()?,
                bind_address: kpenv::mobile::select_bind(selected.mobile.bind_address)?,
                device: p
                    .mobile_device
                    .context("register a paired mobile for this profile")?,
                vault_id: p
                    .mobile_id
                    .context("register this vault with `kpenv mobile register`")?,
                vault_label: selected
                    .name
                    .context("mobile unlock requires a registered profile")?,
                timeout: self
                    .mobile_timeout
                    .or(p.mobile_timeout)
                    .or(selected.defaults.mobile_timeout)
                    .unwrap_or(60),
            })
        } else {
            None
        };
        Ok(worker::resolve_with_qr_output(
            ResolveRequest {
                database: p.kdbx_path,
                key_file,
                no_password,
                yubikey_slot: slot,
                yubikey_serial: serial,
                mobile,
                references,
            },
            self.qr_output.as_deref(),
        )?
        .values)
    }
}

fn resolved_value(values: &Values, reference: &str) -> Result<String> {
    values
        .get(reference)
        .map(|value| value.to_string())
        .context("reference was not requested")
}

#[derive(Subcommand)]
enum Action {
    Read {
        #[command(flatten)]
        database: DatabaseOptions,
        reference: String,
    },
    Inject {
        #[command(flatten)]
        database: DatabaseOptions,
        #[arg(short = 'i', long)]
        input: Option<PathBuf>,
        #[arg(short = 'o', long)]
        output: Option<PathBuf>,
    },
    Run {
        #[command(flatten)]
        database: DatabaseOptions,
        #[arg(long, default_value = ".env")]
        env_file: PathBuf,
        #[arg(required = true, last = true)]
        command: Vec<std::ffi::OsString>,
    },
    Mobile {
        #[command(subcommand)]
        command: MobileAction,
    },
    Config {
        #[command(subcommand)]
        command: ConfigAction,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    SetDb {
        path: PathBuf,
        #[arg(long, default_value = "personal")]
        name: String,
    },
    Migrate {
        #[arg(long, default_value = "personal")]
        name: String,
    },
    Show,
}
#[derive(Subcommand)]
enum MobileAction {
    Pair {
        #[arg(long)]
        bind: Option<std::net::IpAddr>,
        #[arg(long)]
        qr_output: Option<PathBuf>,
    },
    List,
    Revoke {
        device: String,
    },
    Register {
        #[arg(long)]
        db: String,
        #[arg(long)]
        device: String,
        #[arg(long)]
        qr_output: Option<PathBuf>,
    },
}

fn execute(cli: Cli) -> Result<()> {
    match cli.command {
        Action::Read {
            database,
            reference,
        } => {
            kpenv::reference::Reference::parse(&reference)?;
            let values = database.resolve(vec![reference.clone()])?;
            let value = values
                .get(&reference)
                .context("reference was not resolved")?;
            writeln!(io::stdout().lock(), "{}", value.as_str())?;
        }
        Action::Inject {
            database,
            input,
            output,
        } => {
            let text = Zeroizing::new(match input {
                Some(path) => fs::read_to_string(path).context("could not read template")?,
                None => {
                    let mut text = String::new();
                    io::stdin().read_to_string(&mut text)?;
                    text
                }
            });
            let values = database.resolve(collect_references(&text))?;
            let result = Zeroizing::new(replace_references(&text, |reference| {
                resolved_value(&values, reference)
            })?);
            if let Some(path) = output {
                write_private(&path, result.as_bytes())?;
            } else {
                io::stdout().lock().write_all(result.as_bytes())?;
            }
        }
        Action::Run {
            database,
            env_file,
            command,
        } => {
            let text =
                Zeroizing::new(fs::read_to_string(env_file).context("could not read env file")?);
            let variables = envfile::parse(&text)?;
            let references = variables
                .iter()
                .flat_map(|(_, value)| collect_references(value))
                .collect();
            let values = database.resolve(references)?;
            let mut child = Command::new(&command[0]);
            child.args(&command[1..]).env_remove("KPENV_PASSWORD");
            for (key, value) in variables {
                let value = Zeroizing::new(replace_references(&value, |reference| {
                    resolved_value(&values, reference)
                })?);
                if value.contains('\0') {
                    bail!("resolved environment value contains a null byte")
                }
                child.env(key, value.as_str());
            }
            drop(values);
            #[cfg(unix)]
            {
                use std::os::unix::process::CommandExt;
                return Err(child.exec()).context("could not execute command");
            }
            #[cfg(not(unix))]
            {
                let status = child.status().context("could not execute command")?;
                std::process::exit(status.code().unwrap_or(1));
            }
        }
        Action::Config {
            command: ConfigAction::SetDb { path, name },
        } => {
            println!("Saved to {}", config::set_database(&name, &path)?.display());
        }
        Action::Config {
            command: ConfigAction::Show,
        } => {
            println!("Config file: {}", config::path()?.display());
            print!("{}", toml::to_string_pretty(&config::load()?)?);
        }
        Action::Config {
            command: ConfigAction::Migrate { name },
        } => {
            println!("Migrated to {}", config::migrate(&name)?.display());
        }
        Action::Mobile { command } => {
            let dir = config::state_dir()?;
            match command {
                MobileAction::Pair { bind, qr_output } => {
                    let c = config::load()?;
                    let address = kpenv::mobile::select_bind(bind.or(c.mobile.bind_address))?;
                    eprintln!("Using LAN address: {address}");
                    kpenv::mobile::pair(&dir, address, qr_output.as_deref())?;
                    // Persist only a user-selected static address. Automatic mode resolves
                    // the current address each time, so DHCP changes need no config edit.
                    if bind.is_some() {
                        let mut c = config::load()?;
                        c.mobile.bind_address = Some(address);
                        config::save(&c)?;
                    }
                }
                MobileAction::List => {
                    let state = kpenv::mobile::identity(&dir)?;
                    println!("PC: {}", kpenv::mobile::spki(&state.certificate)?);
                    for (id, peer) in state.peers {
                        println!("{id}  {}", peer.label);
                    }
                }
                MobileAction::Revoke { device } => kpenv::mobile::revoke(&dir, &device)?,
                MobileAction::Register {
                    db,
                    device,
                    qr_output,
                } => kpenv::mobile::register(&db, &device, qr_output.as_deref())?,
            }
        }
    }
    Ok(())
}

fn main() {
    if std::env::args_os()
        .nth(1)
        .is_some_and(|argument| argument == worker::INTERNAL_COMMAND)
    {
        if std::env::args_os().len() != 2 {
            eprintln!("kpenv: resolver mode accepts input only through its private pipe");
            std::process::exit(2);
        }
        std::process::exit(worker::entry());
    }
    if let Err(error) = execute(Cli::parse()) {
        eprintln!("kpenv: {error:#}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_unlock_options_before_accessing_devices() {
        assert!(
            Cli::try_parse_from(["kpenv", "read", "--yubikey-slot", "3", "kp://Entry"]).is_err()
        );
        assert!(
            Cli::try_parse_from(["kpenv", "read", "--mobile-timeout", "0", "kp://Entry"]).is_err()
        );
        assert!(
            Cli::try_parse_from([
                "kpenv",
                "read",
                "--db",
                "personal",
                "--db-path",
                "file",
                "kp://Entry"
            ])
            .is_err()
        );
    }
}
