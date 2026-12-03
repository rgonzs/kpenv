use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand};
use keepass::ChallengeResponseKey;
use kpenv::{
    config, envfile,
    reference::{contains_references, replace_references},
    resolver::Resolver,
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
    #[arg(long, env = "KPENV_DB")]
    db: Option<PathBuf>,
    /// Additional key file used to unlock the database.
    #[arg(long, visible_alias = "file-key", env = "KPENV_KEYFILE")]
    key_file: Option<PathBuf>,
    /// Omit the password factor; requires a key file.
    #[arg(long, requires = "key_file")]
    no_password: bool,
    /// Use HMAC-SHA1 challenge-response from YubiKey slot 1 or 2.
    #[arg(long, env = "KPENV_YUBIKEY_SLOT", value_parser = clap::value_parser!(u8).range(1..=2))]
    yubikey_slot: Option<u8>,
    /// Select a YubiKey by serial number; required when multiple devices exist.
    #[arg(long, env = "KPENV_YUBIKEY_SERIAL", requires = "yubikey_slot")]
    yubikey_serial: Option<u32>,
}

impl DatabaseOptions {
    fn open(&self) -> Result<Resolver> {
        let database = config::database(self.db.as_deref())?;
        let challenge = self
            .yubikey_slot
            .map(|slot| -> Result<_> {
                let device = ChallengeResponseKey::get_yubikey(self.yubikey_serial)
                    .context("could not select YubiKey")?;
                eprintln!(
                    "Using YubiKey {} slot {slot}; touch the key if required.",
                    device.serial_number
                );
                Ok(ChallengeResponseKey::YubikeyChallenge(
                    device,
                    slot.to_string(),
                ))
            })
            .transpose()?;
        let password = if self.no_password {
            None
        } else {
            Some(Zeroizing::new(match std::env::var("KPENV_PASSWORD") {
                Ok(value) => value,
                Err(std::env::VarError::NotPresent) => {
                    rpassword::prompt_password("Master password: ")?
                }
                Err(error) => return Err(error).context("KPENV_PASSWORD must be valid UTF-8"),
            }))
        };
        let key_file = self
            .key_file
            .as_deref()
            .map(config::expand_path)
            .transpose()?;
        Resolver::open_with_factors(&database, password, key_file.as_deref(), challenge)
    }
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
    Config {
        #[command(subcommand)]
        command: ConfigAction,
    },
}

#[derive(Subcommand)]
enum ConfigAction {
    SetDb { path: PathBuf },
    Show,
}

fn execute(cli: Cli) -> Result<()> {
    match cli.command {
        Action::Read {
            database,
            reference,
        } => {
            kpenv::reference::Reference::parse(&reference)?;
            let value = Zeroizing::new(database.open()?.resolve(&reference)?);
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
            let result = Zeroizing::new(if contains_references(&text) {
                let resolver = database.open()?;
                replace_references(&text, |reference| resolver.resolve(reference))?
            } else {
                text.to_string()
            });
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
            let resolver = variables
                .iter()
                .any(|(_, value)| contains_references(value))
                .then(|| database.open())
                .transpose()?;
            let mut child = Command::new(&command[0]);
            child.args(&command[1..]).env_remove("KPENV_PASSWORD");
            for (key, value) in variables {
                let value = Zeroizing::new(match &resolver {
                    Some(resolver) => {
                        replace_references(&value, |reference| resolver.resolve(reference))?
                    }
                    None => value,
                });
                if value.contains('\0') {
                    bail!("resolved environment value contains a null byte")
                }
                child.env(key, value.as_str());
            }
            drop(resolver);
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
            command: ConfigAction::SetDb { path },
        } => {
            println!("Saved to {}", config::set_database(&path)?.display());
        }
        Action::Config {
            command: ConfigAction::Show,
        } => {
            println!("Config file: {}", config::path()?.display());
            println!(
                "Database: {}",
                config::database(
                    std::env::var_os("KPENV_DB")
                        .as_deref()
                        .map(std::path::Path::new)
                )?
                .display()
            );
        }
    }
    Ok(())
}

fn main() {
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
            Cli::try_parse_from(["kpenv", "read", "--yubikey-serial", "123", "kp://Entry"])
                .is_err()
        );
        assert!(Cli::try_parse_from(["kpenv", "read", "--no-password", "kp://Entry"]).is_err());
        assert!(
            Cli::try_parse_from([
                "kpenv",
                "read",
                "--no-password",
                "--yubikey-slot",
                "2",
                "kp://Entry"
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "kpenv",
                "read",
                "--file-key",
                "key",
                "--no-password",
                "kp://Entry"
            ])
            .is_ok()
        );
        assert!(
            Cli::try_parse_from([
                "kpenv",
                "read",
                "--key-file",
                "key",
                "--yubikey-slot",
                "2",
                "--yubikey-serial",
                "123",
                "kp://Entry"
            ])
            .is_ok()
        );
    }
}
