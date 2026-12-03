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
    fn resolve(&self, references: Vec<String>) -> Result<Values> {
        if references.is_empty() {
            return Ok(Values::new());
        }
        let database = config::database(self.db.as_deref())?;
        let key_file = self
            .key_file
            .as_deref()
            .map(config::expand_path)
            .transpose()?;
        Ok(worker::resolve(ResolveRequest {
            database,
            key_file,
            no_password: self.no_password,
            yubikey_slot: self.yubikey_slot,
            yubikey_serial: self.yubikey_serial,
            references,
        })?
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
