//! Versioned LAN contract. Never derive Debug for messages containing credentials.
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use std::io::{Read, Write};
use zeroize::Zeroizing;

pub const MAX_FRAME: usize = 16384;
pub const MAX_PASSWORD: usize = 4096;
pub fn validate_hex(s: &str) -> Result<()> {
    if s.len() != 64
        || !s
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        bail!("invalid identity or request ID")
    }
    Ok(())
}
pub fn validate_uuid(s: &str) -> Result<()> {
    if uuid::Uuid::parse_str(s)
        .map(|u| u.to_string() != s)
        .unwrap_or(true)
    {
        bail!("invalid vault ID")
    }
    Ok(())
}
pub fn validate_label(s: &str) -> Result<()> {
    if s.trim().is_empty() || s.chars().count() > 80 || s.chars().any(char::is_control) {
        bail!("invalid display label")
    }
    Ok(())
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Message {
    PairRequest {
        version: u32,
        pairing_token: Zeroizing<String>,
        mobile_label: String,
    },
    PairResult {
        version: u32,
        status: String,
    },
    UnlockRequest {
        version: u32,
        request_id: String,
        vault_id: String,
        vault_label: String,
        expires_in_seconds: u64,
    },
    UnlockResponse {
        version: u32,
        request_id: String,
        vault_id: String,
        status: String,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "present_password"
        )]
        password: Option<Zeroizing<String>>,
    },
    UnlockResult {
        version: u32,
        request_id: String,
        vault_id: String,
        status: String,
    },
}
fn present_password<'de, D: serde::Deserializer<'de>>(
    d: D,
) -> std::result::Result<Option<Zeroizing<String>>, D::Error> {
    // Explicit null is not an omitted password field.
    Zeroizing::<String>::deserialize(d).map(Some)
}
impl Message {
    pub fn validate(&self) -> Result<()> {
        match self {
            Self::PairRequest {
                version,
                pairing_token,
                mobile_label,
            } => {
                version_one(*version)?;
                validate_hex(pairing_token)?;
                validate_label(mobile_label)?;
            }
            Self::PairResult { version, status } => {
                version_one(*version)?;
                if !["accepted", "rejected"].contains(&status.as_str()) {
                    bail!("invalid pairing result")
                }
            }
            Self::UnlockRequest {
                version,
                request_id,
                vault_id,
                vault_label,
                expires_in_seconds,
            } => {
                version_one(*version)?;
                validate_hex(request_id)?;
                validate_uuid(vault_id)?;
                validate_label(vault_label)?;
                if !(1..=300).contains(expires_in_seconds) {
                    bail!("invalid timeout")
                }
            }
            Self::UnlockResponse {
                version,
                request_id,
                vault_id,
                status,
                password,
            } => {
                version_one(*version)?;
                validate_hex(request_id)?;
                validate_uuid(vault_id)?;
                match (status.as_str(), password) {
                    ("approved", Some(p)) if p.len() <= MAX_PASSWORD => (),
                    ("rejected" | "credential_unavailable", None) => (),
                    _ => bail!("invalid unlock response"),
                }
            }
            Self::UnlockResult {
                version,
                request_id,
                vault_id,
                status,
            } => {
                version_one(*version)?;
                validate_hex(request_id)?;
                validate_uuid(vault_id)?;
                if status != "received" {
                    bail!("invalid acknowledgement")
                }
            }
        }
        Ok(())
    }
}
fn version_one(v: u32) -> Result<()> {
    if v != 1 {
        bail!("unsupported protocol version")
    }
    Ok(())
}
pub fn decode(bytes: &[u8]) -> Result<Message> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        bail!("invalid LAN frame length")
    }
    let m: Message =
        serde_json::from_slice(bytes).map_err(|_| anyhow::anyhow!("invalid protocol message"))?;
    m.validate()?;
    Ok(m)
}
pub fn read(r: &mut impl Read) -> Result<Message> {
    let mut header = [0; 4];
    r.read_exact(&mut header)
        .context("could not read LAN frame")?;
    let len = u32::from_be_bytes(header) as usize;
    if len == 0 || len > MAX_FRAME {
        bail!("invalid LAN frame length")
    }
    let mut bytes = Zeroizing::new(vec![0; len]);
    r.read_exact(&mut bytes).context("incomplete LAN frame")?;
    decode(&bytes)
}
pub fn write(w: &mut impl Write, m: &Message) -> Result<()> {
    m.validate()?;
    let bytes = Zeroizing::new(serde_json::to_vec(m)?);
    if bytes.len() > MAX_FRAME {
        bail!("LAN frame too large")
    }
    w.write_all(&(bytes.len() as u32).to_be_bytes())?;
    w.write_all(&bytes)?;
    w.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn shared_fixtures() {
        for line in include_str!("../docs/protocol/fixtures.jsonl").lines() {
            #[derive(Deserialize)]
            struct Case {
                valid: bool,
                message: String,
            }
            let c: Case = serde_json::from_str(line).unwrap();
            assert_eq!(
                decode(c.message.as_bytes()).is_ok(),
                c.valid,
                "{}",
                c.message
            );
        }
    }
    #[test]
    fn bounded_frames() {
        assert!(read(&mut u32::MAX.to_be_bytes().as_slice()).is_err());
        assert!(read(&mut [0, 0, 0, 2, b'{'].as_slice()).is_err());
    }
}
