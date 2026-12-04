//! Direct LAN pairing and password delivery. TLS keys stay inside this process.
use crate::{
    config::{self, MobileOptions},
    protocol::{self, Message},
    write_private,
};
use anyhow::{Context, Result, bail};
use rand::RngCore;
use rustls::{
    DigitallySignedStruct, ServerConfig, ServerConnection, SignatureScheme, StreamOwned,
    client::danger::HandshakeSignatureValid,
    pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, UnixTime},
    server::danger::{ClientCertVerified, ClientCertVerifier},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs, io,
    net::{IpAddr, SocketAddr, TcpListener, TcpStream},
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;
use x509_parser::prelude::FromDer;
use zeroize::Zeroizing;

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
pub fn random_id() -> String {
    let mut b = [0; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    hex(&b)
}
pub fn spki(cert: &[u8]) -> Result<String> {
    let (rest, c) = x509_parser::certificate::X509Certificate::from_der(cert)
        .map_err(|_| anyhow::anyhow!("invalid certificate"))?;
    if !rest.is_empty()
        || !c.validity().is_valid()
        || c.public_key().algorithm.algorithm.to_id_string() != "1.2.840.10045.2.1"
    {
        bail!("invalid or expired EC identity")
    }
    Ok(hex(&Sha256::digest(c.public_key().raw)))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub label: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub certificate: Vec<u8>,
    key: Zeroizing<Vec<u8>>,
    pub peers: BTreeMap<String, Peer>,
}
fn with_state<T>(dir: &Path, update: bool, f: impl FnOnce(&mut State) -> Result<T>) -> Result<T> {
    config::private_dir(dir)?;
    let mut options = fs::OpenOptions::new();
    options.read(true).write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let lock = options.open(dir.join("state.lock"))?;
    fs2::FileExt::lock_exclusive(&lock)?;
    let path = dir.join("identity.json");
    let mut created = false;
    let mut state = if path.exists() {
        let metadata = fs::symlink_metadata(&path)?;
        if !metadata.is_file() {
            bail!("identity must be a regular private file")
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if metadata.permissions().mode() & 0o077 != 0 {
                bail!("identity file permissions must be 0600")
            }
        }
        let bytes = Zeroizing::new(fs::read(&path)?);
        serde_json::from_slice::<State>(&bytes)
            .map_err(|_| anyhow::anyhow!("invalid identity state"))?
    } else {
        created = true;
        let generated = rcgen::generate_simple_self_signed(vec!["kpenv.local".into()])?;
        State {
            certificate: generated.cert.der().to_vec(),
            key: Zeroizing::new(generated.signing_key.serialize_der()),
            peers: BTreeMap::new(),
        }
    };
    let result = f(&mut state)?;
    if created || update {
        write_private(&path, &Zeroizing::new(serde_json::to_vec(&state)?))?;
    }
    Ok(result)
}
pub fn identity(dir: &Path) -> Result<State> {
    with_state(dir, false, |s| {
        Ok(State {
            certificate: s.certificate.clone(),
            key: s.key.clone(),
            peers: s.peers.clone(),
        })
    })
}
pub fn revoke(dir: &Path, device: &str) -> Result<()> {
    protocol::validate_hex(device)?;
    with_state(dir, true, |s| {
        if s.peers.remove(device).is_none() {
            bail!("unknown mobile device")
        }
        Ok(())
    })
}

#[derive(Debug)]
struct PinnedClient {
    expected: Option<String>,
    roots: Vec<rustls::DistinguishedName>,
}
impl ClientCertVerifier for PinnedClient {
    fn offer_client_auth(&self) -> bool {
        true
    }
    fn client_auth_mandatory(&self) -> bool {
        true
    }
    fn root_hint_subjects(&self) -> &[rustls::DistinguishedName] {
        &self.roots
    }
    fn verify_client_cert(
        &self,
        end: &CertificateDer<'_>,
        intermediate: &[CertificateDer<'_>],
        _: UnixTime,
    ) -> std::result::Result<ClientCertVerified, rustls::Error> {
        let id = spki(end.as_ref())
            .map_err(|_| rustls::Error::General("invalid mobile certificate".into()))?;
        if !intermediate.is_empty()
            || self
                .expected
                .as_ref()
                .is_some_and(|expected| expected != &id)
        {
            return Err(rustls::Error::General("untrusted mobile identity".into()));
        }
        Ok(ClientCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        m: &[u8],
        c: &CertificateDer<'_>,
        d: &DigitallySignedStruct,
    ) -> std::result::Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            m,
            c,
            d,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}
pub fn server_config(state: &State, expected: Option<String>) -> Result<Arc<ServerConfig>> {
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let mut c = ServerConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_client_cert_verifier(Arc::new(PinnedClient {
            expected,
            roots: vec![],
        }))
        .with_single_cert(
            vec![CertificateDer::from(state.certificate.clone())],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(state.key.to_vec())),
        )?;
    c.max_early_data_size = 0;
    c.send_tls13_tickets = 0;
    Ok(Arc::new(c))
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub protocol: String,
    pub version: u32,
    pub host: IpAddr,
    pub port: u16,
    pub pc_spki_sha256: String,
}
pub fn save_qr<T: Serialize>(value: &T, output: &Path) -> Result<()> {
    if !output
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("svg"))
    {
        bail!("QR output must have a .svg extension")
    }
    let json = Zeroizing::new(serde_json::to_string(value)?);
    let code = qrcode::QrCode::new(json.as_bytes())?;
    let svg = Zeroizing::new(
        code.render::<qrcode::render::svg::Color>()
            .dark_color(qrcode::render::svg::Color("#000000"))
            .light_color(qrcode::render::svg::Color("#ffffff"))
            .min_dimensions(520, 520)
            .quiet_zone(true)
            .build(),
    );
    write_private(output, svg.as_bytes())?;
    Ok(())
}
pub fn display_to<T: Serialize>(value: &T, output: Option<&Path>) -> Result<()> {
    if let Some(path) = output {
        let path = config::expand_path(path)?;
        save_qr(value, &path)?;
        eprintln!(
            "QR image saved to {} (open this SVG to scan without terminal font artifacts)",
            path.display()
        );
        eprintln!("{}", serde_json::to_string(value)?);
        Ok(())
    } else {
        display(value)
    }
}
pub fn display<T: Serialize>(value: &T) -> Result<()> {
    let json = serde_json::to_string(value)?;
    let code = qrcode::QrCode::new(json.as_bytes())?;
    eprintln!(
        "{}",
        code.render::<qrcode::render::unicode::Dense1x2>()
            .quiet_zone(true)
            .build()
    );
    eprintln!("{json}");
    Ok(())
}
fn lan_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => v.is_private() && !v.is_loopback() && !v.is_unspecified(),
        IpAddr::V6(v) => v.is_unique_local(),
    }
}
fn tunnel_interface(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    ["utun", "tun", "tap", "wg", "tailscale", "zerotier", "zt"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}
fn automatic_interface(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    !tunnel_interface(&name)
        && ![
            "docker", "veth", "virbr", "vmnet", "vboxnet", "bridge", "br-", "awdl", "llw",
        ]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}
fn choose_bind(preferred: Option<IpAddr>, interfaces: &[(&str, IpAddr)]) -> Result<IpAddr> {
    if let Some(ip) = preferred {
        if !lan_address(ip)
            || !interfaces
                .iter()
                .any(|(name, address)| *address == ip && !tunnel_interface(name))
        {
            bail!(
                "mobile bind must be an assigned private LAN address, excluding loopback/tunnel interfaces; remove a stale [mobile].bind_address to enable automatic detection"
            )
        }
        return Ok(ip);
    }
    let mut candidates = BTreeMap::<&str, std::collections::BTreeSet<IpAddr>>::new();
    for (name, ip) in interfaces {
        if lan_address(*ip) && automatic_interface(name) {
            candidates.entry(name).or_default().insert(*ip);
        }
    }
    // Prefer IPv4 on a single dual-stack interface, but never choose between NICs.
    if candidates.len() == 1 {
        let addresses = candidates.values().next().expect("one interface");
        let v4: Vec<_> = addresses
            .iter()
            .filter(|ip| ip.is_ipv4())
            .copied()
            .collect();
        if v4.len() == 1 {
            return Ok(v4[0]);
        }
        if v4.is_empty() && addresses.len() == 1 {
            return Ok(*addresses.first().expect("one address"));
        }
    }
    if candidates.is_empty() {
        bail!(
            "no private LAN address detected; connect to a LAN or configure [mobile].bind_address"
        )
    }
    let options = candidates
        .iter()
        .flat_map(|(name, ips)| ips.iter().map(move |ip| format!("{name}={ip}")))
        .collect::<Vec<_>>()
        .join(", ");
    bail!(
        "multiple LAN addresses detected ({options}); choose one using `mobile pair --bind <IP>` or [mobile].bind_address"
    )
}
/// Resolve an explicit/configured address or detect a single unambiguous LAN NIC.
/// No packets are sent and no external service is contacted.
pub fn select_bind(preferred: Option<IpAddr>) -> Result<IpAddr> {
    let interfaces = if_addrs::get_if_addrs()?;
    let entries: Vec<_> = interfaces
        .iter()
        .map(|i| (i.name.as_str(), i.ip()))
        .collect();
    choose_bind(preferred, &entries)
}
pub fn validate_bind(ip: IpAddr) -> Result<()> {
    select_bind(Some(ip)).map(|_| ())
}

fn listen(ip: IpAddr) -> Result<TcpListener> {
    validate_bind(ip)?;
    let listener =
        TcpListener::bind(SocketAddr::new(ip, 0)).context("could not bind LAN interface")?;
    listener.set_nonblocking(true)?;
    Ok(listener)
}
fn accept(listener: &TcpListener, deadline: Instant) -> Result<Option<TcpStream>> {
    loop {
        if Instant::now() >= deadline {
            return Ok(None);
        }
        match listener.accept() {
            Ok((s, peer)) => {
                if !lan_address(peer.ip()) {
                    bail!("connection originated outside private LAN policy")
                }
                s.set_nonblocking(false)?;
                return Ok(Some(s));
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(25))
            }
            Err(e) => return Err(e.into()),
        }
    }
}
fn budget(socket: &TcpStream, deadline: Instant, max: Duration) -> Result<()> {
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .context("mobile request expired")?
        .min(max);
    socket.set_read_timeout(Some(remaining))?;
    socket.set_write_timeout(Some(remaining))?;
    Ok(())
}
fn handshake(
    socket: TcpStream,
    config: Arc<ServerConfig>,
    deadline: Instant,
) -> Result<StreamOwned<ServerConnection, TcpStream>> {
    // A watchdog enforces a total deadline even if a peer trickles TLS/JSON bytes.
    budget(&socket, deadline, Duration::from_secs(5))?;
    let conn = ServerConnection::new(config)?;
    let mut stream = StreamOwned::new(conn, socket);
    while stream.conn.is_handshaking() {
        stream
            .conn
            .complete_io(&mut stream.sock)
            .context("mobile TLS authentication failed")?;
    }
    Ok(stream)
}
struct Watchdog {
    cancel: Option<std::sync::mpsc::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Watchdog {
    fn new(socket: &TcpStream, deadline: Instant) -> Result<Self> {
        let socket = socket.try_clone()?;
        let (tx, rx) = std::sync::mpsc::channel();
        let thread = std::thread::spawn(move || {
            if rx
                .recv_timeout(deadline.saturating_duration_since(Instant::now()))
                .is_err()
            {
                let _ = socket.shutdown(std::net::Shutdown::Both);
            }
        });
        Ok(Self {
            cancel: Some(tx),
            thread: Some(thread),
        })
    }
}
impl Drop for Watchdog {
    fn drop(&mut self) {
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

pub fn pair(dir: &Path, bind: IpAddr, qr_output: Option<&Path>) -> Result<()> {
    let state = identity(dir)?;
    let listener = listen(bind)?;
    let token = Zeroizing::new(random_id());
    let deadline = Instant::now() + Duration::from_secs(120);
    #[derive(Serialize)]
    struct PairQr<'a> {
        protocol: &'a str,
        version: u32,
        host: IpAddr,
        port: u16,
        pc_spki_sha256: String,
        pairing_token: &'a str,
        #[serde(skip_serializing_if = "Option::is_none")]
        pc_label: Option<String>,
    }
    eprintln!(
        "Scan this temporary pairing QR on your phone. It expires in 120 seconds; do not share it."
    );
    display_to(
        &PairQr {
            protocol: "kpenv-pair",
            version: 1,
            host: bind,
            port: listener.local_addr()?.port(),
            pc_spki_sha256: spki(&state.certificate)?,
            pairing_token: &token,
            pc_label: computer_name(),
        },
        qr_output,
    )?;
    let socket = accept(&listener, deadline)?.context("pairing expired")?;
    let _watch = Watchdog::new(&socket, deadline)?;
    let mut stream = handshake(socket, server_config(&state, None)?, deadline)?;
    let Message::PairRequest {
        pairing_token,
        mobile_label,
        ..
    } = protocol::read(&mut stream)?
    else {
        bail!("expected pairing request")
    };
    if token.as_bytes().ct_eq(pairing_token.as_bytes()).unwrap_u8() != 1 {
        bail!("invalid pairing token")
    }
    let cert = stream
        .conn
        .peer_certificates()
        .and_then(|c| c.first())
        .context("missing client identity")?;
    let id = spki(cert.as_ref())?;
    eprintln!("Authorize mobile {mobile_label} ({id})?");
    let confirmation = rpassword::prompt_password("Type 'pair' to authorize: ")?;
    if confirmation != "pair" || Instant::now() >= deadline {
        let _ = protocol::write(
            &mut stream,
            &Message::PairResult {
                version: 1,
                status: "rejected".into(),
            },
        );
        bail!("pairing rejected or expired")
    }
    with_state(dir, true, |s| {
        s.peers.insert(
            id.clone(),
            Peer {
                label: mobile_label,
            },
        );
        Ok(())
    })?;
    protocol::write(
        &mut stream,
        &Message::PairResult {
            version: 1,
            status: "accepted".into(),
        },
    )?;
    eprintln!("Paired mobile: {id}");
    Ok(())
}

fn computer_name() -> Option<String> {
    let output = std::process::Command::new("hostname").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let name = String::from_utf8(output.stdout).ok()?;
    let name = name.trim();
    protocol::validate_label(name).ok()?;
    if name.encode_utf16().count() > 80 {
        return None;
    }
    Some(name.to_owned())
}

fn connectivity_failure(error: &anyhow::Error) -> bool {
    error
        .chain()
        .filter_map(|cause| cause.downcast_ref::<io::Error>())
        .any(|e| {
            matches!(
                e.kind(),
                io::ErrorKind::UnexpectedEof
                    | io::ErrorKind::ConnectionReset
                    | io::ErrorKind::ConnectionAborted
                    | io::ErrorKind::BrokenPipe
                    | io::ErrorKind::TimedOut
                    | io::ErrorKind::WouldBlock
            )
        })
}

pub fn receive(
    options: &MobileOptions,
    ready: impl FnOnce(Endpoint) -> Result<()>,
) -> Result<Option<Zeroizing<String>>> {
    options.validate()?;
    let state = identity(&options.state_dir)?;
    if !state.peers.contains_key(&options.device) {
        bail!("configured mobile device is not paired")
    }
    let listener = listen(options.bind_address)?;
    let deadline = Instant::now() + Duration::from_secs(options.timeout);
    let endpoint = Endpoint {
        protocol: "kpenv-unlock".into(),
        version: 1,
        host: options.bind_address,
        port: listener.local_addr()?.port(),
        pc_spki_sha256: spki(&state.certificate)?,
    };
    ready(endpoint.clone())?;
    let advertisement = match crate::discovery::Advertisement::announce(
        &endpoint,
        &options.device,
        deadline.saturating_duration_since(Instant::now()),
    ) {
        Ok(advertisement) => Some(advertisement),
        Err(_) => {
            eprintln!("LAN discovery unavailable; use the connection QR instead.");
            None
        }
    };
    let accepted = accept(&listener, deadline)?;
    drop(listener);
    // Withdraw once claimed, expired or cancelled. TCP authentication remains mandatory.
    drop(advertisement);
    let Some(socket) = accepted else {
        return Ok(None);
    };
    let _watch = Watchdog::new(&socket, deadline)?;
    let mut stream = match handshake(
        socket,
        server_config(&state, Some(options.device.clone()))?,
        deadline,
    ) {
        Ok(stream) => stream,
        Err(error) if connectivity_failure(&error) => return Ok(None),
        Err(error) => return Err(error),
    };
    // Re-check revocation after TLS and again before consuming the password.
    if !identity(&options.state_dir)?
        .peers
        .contains_key(&options.device)
    {
        bail!("mobile device was revoked")
    }
    budget(&stream.sock, deadline, Duration::from_secs(options.timeout))?;
    let request_id = random_id();
    let remaining = deadline
        .saturating_duration_since(Instant::now())
        .as_secs()
        .clamp(1, 300);
    protocol::write(
        &mut stream,
        &Message::UnlockRequest {
            version: 1,
            request_id: request_id.clone(),
            vault_id: options.vault_id.clone(),
            vault_label: options.vault_label.clone(),
            expires_in_seconds: remaining,
        },
    )?;
    let reply = match protocol::read(&mut stream) {
        Ok(m) => m,
        Err(error) if Instant::now() >= deadline || connectivity_failure(&error) => {
            return Ok(None);
        }
        Err(e) => return Err(e),
    };
    if Instant::now() >= deadline {
        return Ok(None);
    }
    if !identity(&options.state_dir)?
        .peers
        .contains_key(&options.device)
    {
        bail!("mobile device was revoked")
    }
    match reply {
        Message::UnlockResponse {
            request_id: rid,
            vault_id,
            status,
            password,
            ..
        } if rid == request_id && vault_id == options.vault_id => match status.as_str() {
            "approved" => {
                let _ = protocol::write(
                    &mut stream,
                    &Message::UnlockResult {
                        version: 1,
                        request_id,
                        vault_id,
                        status: "received".into(),
                    },
                );
                Ok(password)
            }
            "credential_unavailable" => Ok(None),
            "rejected" => bail!("mobile approval rejected; command cancelled"),
            _ => bail!("invalid mobile response"),
        },
        _ => bail!("response does not match this unlock request"),
    }
}

pub fn register(profile: &str, device: &str, qr_output: Option<&Path>) -> Result<()> {
    protocol::validate_hex(device)?;
    let state = identity(&config::state_dir()?)?;
    if !state.peers.contains_key(device) {
        bail!("unknown mobile device")
    }
    let mut c = config::load()?;
    let p = c
        .databases
        .get_mut(profile)
        .context("unknown database profile")?;
    let id = p
        .mobile_id
        .get_or_insert_with(|| uuid::Uuid::new_v4().to_string())
        .clone();
    p.mobile_device = Some(device.into());
    p.unlock = Some(config::Unlock::MobileFirst);
    config::save(&c)?;
    #[derive(Serialize)]
    struct Registration<'a> {
        protocol: &'a str,
        version: u32,
        pc_spki_sha256: String,
        vault_id: String,
        vault_label: &'a str,
    }
    display_to(
        &Registration {
            protocol: "kpenv-register",
            version: 1,
            pc_spki_sha256: spki(&state.certificate)?,
            vault_id: id,
            vault_label: profile,
        },
        qr_output,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{ClientConfig, ClientConnection, RootCertStore, pki_types::ServerName};
    fn tls_exchange(trusted: bool, client_certificate: bool) -> (bool, bool) {
        let server_dir = tempfile::tempdir().unwrap();
        let client_dir = tempfile::tempdir().unwrap();
        let server = identity(server_dir.path()).unwrap();
        let client = identity(client_dir.path()).unwrap();
        let expected = if trusted {
            spki(&client.certificate).unwrap()
        } else {
            "a".repeat(64)
        };
        let config = server_config(&server, Some(expected)).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        let handle = std::thread::spawn(move || -> Result<()> {
            let (socket, _) = listener.accept()?;
            let mut stream = handshake(socket, config, Instant::now() + Duration::from_secs(3))?;
            let message = protocol::read(&mut stream)?;
            protocol::write(&mut stream, &message)
        });
        let mut roots = RootCertStore::empty();
        roots.add(CertificateDer::from(server.certificate)).unwrap();
        let builder =
            ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_root_certificates(roots);
        let c = if client_certificate {
            builder
                .with_client_auth_cert(
                    vec![CertificateDer::from(client.certificate)],
                    PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(client.key.to_vec())),
                )
                .unwrap()
        } else {
            builder.with_no_client_auth()
        };
        let connection =
            ClientConnection::new(Arc::new(c), ServerName::try_from("kpenv.local").unwrap())
                .unwrap();
        let socket = TcpStream::connect(address).unwrap();
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        let mut stream = StreamOwned::new(connection, socket);
        let ok = protocol::write(
            &mut stream,
            &Message::PairResult {
                version: 1,
                status: "accepted".into(),
            },
        )
        .and_then(|_| protocol::read(&mut stream))
        .is_ok();
        (ok, handle.join().unwrap().is_ok())
    }
    #[test]
    fn tls_requires_paired_key_and_client_proof() {
        assert_eq!(tls_exchange(true, true), (true, true));
        assert_eq!(tls_exchange(false, true), (false, false));
        assert_eq!(tls_exchange(true, false), (false, false));
    }
    #[test]
    fn automatic_bind_is_unambiguous_and_keeps_explicit_pins() {
        let a: IpAddr = "192.168.1.20".parse().unwrap();
        let b: IpAddr = "10.0.0.2".parse().unwrap();
        let v6: IpAddr = "fd00::2".parse().unwrap();
        assert_eq!(
            choose_bind(
                None,
                &[("en0", a), ("en0", v6), ("utun0", b), ("bridge100", b)]
            )
            .unwrap(),
            a
        );
        assert_eq!(choose_bind(None, &[("en0", v6)]).unwrap(), v6);
        assert!(choose_bind(None, &[("en0", a), ("en1", b)]).is_err());
        assert!(choose_bind(None, &[("en0", a), ("en0", b)]).is_err());
        assert!(choose_bind(None, &[("wg0", b)]).is_err());
        assert!(choose_bind(None, &[]).is_err());
        assert_eq!(choose_bind(Some(b), &[("en0", a), ("en1", b)]).unwrap(), b);
        assert!(choose_bind(Some(b), &[("en0", a)]).is_err());
    }

    #[test]
    fn lan_policy_rejects_public_and_wildcard_bindings() {
        for ip in ["0.0.0.0", "127.0.0.1", "8.8.8.8", "::1", "::"] {
            assert!(validate_bind(ip.parse().unwrap()).is_err());
        }
    }
}
