use crate::{
    hardening::{self, ProtectionReport},
    reference::Reference,
    resolver::Resolver,
};
use anyhow::{Context, Result, bail};
use keepass::ChallengeResponseKey;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::{self, Read, Write},
    path::PathBuf,
    process::{Child, Command, Stdio},
};
use zeroize::Zeroizing;

pub const INTERNAL_COMMAND: &str = "__resolve";
const MAX_FRAME: usize = 1024 * 1024;
pub type Values = BTreeMap<String, Zeroizing<String>>;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolveRequest {
    pub database: PathBuf,
    pub key_file: Option<PathBuf>,
    pub no_password: bool,
    pub yubikey_slot: Option<u8>,
    pub yubikey_serial: Option<u32>,
    #[serde(default)]
    pub mobile: Option<crate::config::MobileOptions>,
    pub references: Vec<String>,
}

impl ResolveRequest {
    fn validate(&self) -> Result<()> {
        if self.references.is_empty() || self.references.len() > 256 {
            bail!("a batch must contain 1 to 256 references")
        }
        if self.no_password && self.key_file.is_none() {
            bail!("key-file-only resolution requires a key file")
        }
        if self
            .yubikey_slot
            .is_some_and(|slot| !(1..=2).contains(&slot))
            || (self.yubikey_serial.is_some() && self.yubikey_slot.is_none())
        {
            bail!("invalid YubiKey selection")
        }
        if let Some(m) = &self.mobile {
            m.validate()?;
            if self.no_password {
                bail!("mobile unlock conflicts with no_password")
            }
        }
        for reference in &self.references {
            if reference.len() > 4096 {
                bail!("reference is too long")
            }
            Reference::parse(reference)?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum WorkerResponse {
    Ready { protections: ProtectionReport },
    MobileEndpoint { endpoint: crate::mobile::Endpoint },
    Values { values: Values },
    Error { message: String },
}

pub fn send_frame(writer: &mut impl Write, message: &impl Serialize) -> Result<()> {
    let bytes = Zeroizing::new(serde_json::to_vec(message)?);
    if bytes.len() > MAX_FRAME {
        bail!("resolver message exceeds 1 MiB")
    }
    writer.write_all(&(bytes.len() as u32).to_be_bytes())?;
    writer.write_all(&bytes)?;
    writer.flush()?;
    Ok(())
}

pub fn receive_frame<T: DeserializeOwned>(reader: &mut impl Read) -> Result<T> {
    let mut size = [0u8; 4];
    reader.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_FRAME {
        bail!("invalid resolver message length")
    }
    let mut bytes = Zeroizing::new(vec![0u8; size]);
    reader.read_exact(&mut bytes)?;
    Ok(serde_json::from_slice(&bytes)?)
}

struct ChildGuard {
    child: Child,
    waited: bool,
}
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !self.waited {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

pub struct Resolution {
    pub values: Values,
    pub protections: ProtectionReport,
}

pub fn resolve(request: ResolveRequest) -> Result<Resolution> {
    resolve_with_qr_output(request, None)
}
pub fn resolve_with_qr_output(
    mut request: ResolveRequest,
    qr_output: Option<&std::path::Path>,
) -> Result<Resolution> {
    request.references = request
        .references
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    request.validate()?;
    let child = Command::new(std::env::current_exe()?)
        .arg(INTERNAL_COMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .context("could not start the protected resolver")?;
    let mut child = ChildGuard {
        child,
        waited: false,
    };
    let mut input = child
        .child
        .stdin
        .take()
        .context("resolver input pipe is unavailable")?;
    let mut output = child
        .child
        .stdout
        .take()
        .context("resolver output pipe is unavailable")?;
    let protections = match receive_frame(&mut output)
        .context("resolver did not initialize its memory protections")?
    {
        WorkerResponse::Ready { protections } if protections.worker_pid == child.child.id() => {
            protections
        }
        WorkerResponse::Error { message } => bail!("{message}"),
        _ => bail!("invalid resolver initialization response"),
    };
    send_frame(&mut input, &request)?;
    drop(input);
    let response = loop {
        let response =
            receive_frame(&mut output).context("protected resolver terminated unexpectedly")?;
        if let WorkerResponse::MobileEndpoint { endpoint } = response {
            eprintln!(
                "Waiting for paired mobile approval. Open Android to find this request, or scan the connection QR:"
            );
            crate::mobile::display_to(&endpoint, qr_output)?;
        } else {
            break response;
        }
    };
    let status = child.child.wait()?;
    child.waited = true;
    match response {
        WorkerResponse::Values { values } if status.success() => {
            if values.keys().ne(request.references.iter()) {
                bail!("resolver returned an unexpected reference set")
            }
            Ok(Resolution {
                values,
                protections,
            })
        }
        WorkerResponse::Error { message } => bail!("{message}"),
        _ => bail!("protected resolver failed ({status})"),
    }
}

fn terminal_available() -> bool {
    #[cfg(unix)]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/tty")
            .is_ok()
    }
    #[cfg(windows)]
    {
        std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("CONIN$")
            .is_ok()
    }
}
fn manual_password() -> Result<String> {
    if !terminal_available() {
        bail!(
            "no terminal available for password fallback; unlock manually in a terminal or provide KPENV_PASSWORD"
        )
    }
    rpassword::prompt_password("Master password: ").context("could not read master password")
}

fn resolve_inside(request: ResolveRequest, output: &mut impl Write) -> Result<Values> {
    request.validate()?;
    let mut remote_used = false;
    let password = if request.no_password {
        None
    } else {
        Some(match std::env::var("KPENV_PASSWORD") {
            Ok(password) => Zeroizing::new(password),
            Err(std::env::VarError::NotPresent) => {
                let remote = request
                    .mobile
                    .as_ref()
                    .map(|m| {
                        crate::mobile::receive(m, |endpoint| {
                            send_frame(output, &WorkerResponse::MobileEndpoint { endpoint })
                        })
                    })
                    .transpose()?
                    .flatten();
                match remote {
                    Some(password) => {
                        remote_used = true;
                        password
                    }
                    None => Zeroizing::new(manual_password()?),
                }
            }
            Err(error) => return Err(error).context("KPENV_PASSWORD must be valid UTF-8"),
        })
    };
    let challenge = request
        .yubikey_slot
        .map(|slot| {
            let device = ChallengeResponseKey::get_yubikey(request.yubikey_serial)
                .context("could not select YubiKey")?;
            eprintln!(
                "Using YubiKey {} slot {slot}; touch the key if required.",
                device.serial_number
            );
            Ok::<_, anyhow::Error>(ChallengeResponseKey::YubikeyChallenge(
                device,
                slot.to_string(),
            ))
        })
        .transpose()?;
    let resolver = match Resolver::open_with_factors(
        &request.database,
        password,
        request.key_file.as_deref(),
        challenge.clone(),
    ) {
        Ok(resolver) => resolver,
        Err(_) if remote_used && terminal_available() => {
            eprintln!("Could not open KDBX with the supplied factors. Try the password manually.");
            Resolver::open_with_factors(
                &request.database,
                Some(Zeroizing::new(manual_password()?)),
                request.key_file.as_deref(),
                challenge,
            )?
        }
        Err(error) => return Err(error),
    };
    let mut values = Values::new();
    for reference in request.references {
        values.insert(
            reference.clone(),
            Zeroizing::new(resolver.resolve(&reference)?),
        );
    }
    Ok(values)
}

fn serve(
    input: &mut impl Read,
    output: &mut impl Write,
    protect: impl FnOnce() -> Result<ProtectionReport>,
) -> Result<()> {
    let protections = protect()?;
    send_frame(output, &WorkerResponse::Ready { protections })?;
    let request = receive_frame(input)?;
    let values = resolve_inside(request, output)?;
    send_frame(output, &WorkerResponse::Values { values })?;
    Ok(())
}

pub fn entry() -> i32 {
    std::panic::set_hook(Box::new(|_| {
        eprintln!("kpenv: protected resolver failed internally")
    }));
    let mut output = io::stdout().lock();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
        serve(&mut io::stdin().lock(), &mut output, hardening::apply)
    }))
    .unwrap_or_else(|_| Err(anyhow::anyhow!("protected resolver failed internally")));
    match result {
        Ok(()) => 0,
        Err(error) => {
            let _ = send_frame(
                &mut output,
                &WorkerResponse::Error {
                    message: format!("{error:#}"),
                },
            );
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protection_failure_prevents_reading_any_request() {
        struct Unreadable;
        impl Read for Unreadable {
            fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
                panic!("request was read before protection")
            }
        }
        let mut output = Vec::new();
        assert!(serve(&mut Unreadable, &mut output, || bail!("protection failed")).is_err());
        assert!(output.is_empty());
    }

    #[test]
    fn frames_are_bounded_and_do_not_write_partial_messages() {
        assert!(receive_frame::<WorkerResponse>(&mut u32::MAX.to_be_bytes().as_slice()).is_err());
        assert!(receive_frame::<WorkerResponse>(&mut [0, 0, 0, 3, b'{'].as_slice()).is_err());
        let mut output = Vec::new();
        assert!(
            send_frame(
                &mut output,
                &WorkerResponse::Error {
                    message: "x".repeat(MAX_FRAME)
                }
            )
            .is_err()
        );
        assert!(output.is_empty());
    }

    #[test]
    fn invalid_factors_and_password_fields_are_rejected() {
        let mut request = ResolveRequest {
            database: "test.kdbx".into(),
            key_file: None,
            no_password: true,
            yubikey_slot: None,
            yubikey_serial: None,
            mobile: None,
            references: vec!["kp://Entry".into()],
        };
        assert!(request.validate().is_err());
        request.no_password = false;
        request.yubikey_slot = Some(3);
        assert!(request.validate().is_err());
        let mut encoded = serde_json::to_value(&request).unwrap();
        encoded["password"] = "not part of the protocol".into();
        assert!(serde_json::from_value::<ResolveRequest>(encoded).is_err());
    }
}
