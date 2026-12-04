# kpenv Mobile Unlock Protocol — v1 draft

Status: implemented v1 preview for Rust/Android; iOS interoperability and physical-device security validation remain pending.
This version defines the contract for the Rust CLI and Kotlin Multiplatform client.
Changes to wire semantics require a version change and compatibility fixtures.

## Trust and responsibilities

The PC owns the KDBX, key file and USB YubiKey. The phone stores only a recoverable
password protected by OS biometric cryptography, plus device identities. The PC
worker acquires the password directly; it never traverses the CLI parent IPC,
arguments or environment. An approval authorizes delivery to a paired PC, not
attestation of the command running on that PC. No external server is involved.

## Transport and framing

- TCP over TLS 1.3, no early data/0-RTT, no plaintext fallback.
- Normal unlock connections require mutual authentication. Trust only explicitly
  paired identities, matching SHA-256 of the DER SubjectPublicKeyInfo, not an
  arbitrary certificate accepted by the OS. Check proof of private-key possession.
- Current crypto profile: self-signed X.509 EC P-256 identities, pinned by SPKI,
  TLS 1.3 and ECDSA P-256/SHA-256 CertificateVerify. Rust uses rustls/ring; Android
  uses platform Conscrypt and a non-exportable Android Keystore key. No CA-issued
  chain or hostname is used as a substitute for the stored peer key. Android
  checks certificate validity and self-signature; Rust checks validity, SPKI and
  TLS proof of possession. iOS provider validation is still pending.
- Frames: four-byte unsigned big-endian UTF-8 byte length followed by exactly that
  many JSON bytes. Length must be 1..16384. Reject malformed UTF-8, duplicate keys,
  unknown fields, unexpected message types, wrong types and unsupported versions.
- All messages include `version: 1`. No compression, HTTP, remote assets or redirects.
- Password UTF-8 size is at most 4096 bytes; empty password is valid. Do not
  trim, normalize or transform passwords. Reject passwords outside the limit
  explicitly; users can always unlock manually instead.
- UUID fields use canonical lowercase UUID strings. Request IDs have 256 bits
  from the OS CSPRNG, encoded as 64 lowercase hexadecimal characters.
- Limits: one selected paired mobile per request, one accepted response, a fixed
  total deadline (default 60 seconds, allowed 1..300), bounded connection count and
  handshake/read timeouts capped by the remaining deadline. Failed connections
  never extend the deadline. Provisional concurrent handshake limit: 2.

## Pairing (separate, explicitly started mode)

1. PC generates/persists its identity and opens a temporary LAN listener.
2. QR contains `protocol: "kpenv-pair"`, `version: 1`, literal LAN host, port,
   `pc_spki_sha256` (64 lowercase hex), `pairing_token` (256 random bits, 64 hex).
   It may also contain `pc_label`, the validated system hostname for display only.
   Older phone apps that reject unknown QR fields must be updated first. A new
   phone app accepts older QRs without a label and displays a shortened identity.
   It contains no KDBX password and expires after 120 seconds on the PC's clock.
3. Phone connects using TLS, pinning the QR identity before sending the token.
   Pairing alone permits no prior mobile certificate; normal unlock never does.
4. Inside TLS, phone proves possession of its identity key via TLS client
   authentication. The pairing listener accepts an unpaired client identity only
   in this explicitly opened mode. A `pair_request` conveys the one-use token and
   mobile display label; the PC derives the public identity from TLS, not the label.
5. PC verifies token, displays the candidate mobile identity/label and requires
   local confirmation before trusting it. Consume token atomically on acceptance;
   retries cannot register a second device. Reject/timeout closes pairing mode.
6. PC sends `pair_result` with `status: "accepted"` or `"rejected"`. Phone persists
   trust only after acceptance. If acknowledgement is lost, re-pair explicitly;
   never silently trust a partially completed exchange.

Pairing token equality must use constant-time comparison. Never log QR payloads
or tokens. Persist private identities outside TOML, using OS protection. Discovery
is untrusted: mDNS or QR connection hints cannot replace a stored identity.
Revocation removes the trusted public identity locally. Removing a phone does not
remotely erase its stored password. Reinstallation/rekey requires re-pairing.

### Pairing wire messages

Inside the pinned, client-authenticated pairing TLS session:

```json
{"version":1,"type":"pair_request","pairing_token":"<64 lowercase hex>","mobile_label":"Mi teléfono"}
```

```json
{"version":1,"type":"pair_result","status":"accepted"}
```

`mobile_label` follows the same 1..80-character display-text rules as vault labels.
`pair_result.status` is `accepted` or `rejected`. The token is the only secret in
this request and must not appear in errors. Peer public identities come from the
TLS handshake. No password or vault registration is accepted on this endpoint.
Pairing mode must be explicitly closed before exposing the normal unlock endpoint.

## Vault registration

A vault is identified by paired PC identity plus a random UUID `vault_id`, matching
TOML `mobile_id`. Registration is explicit: initially the user enters the UUID,
label and password in the mobile UI. Later a registration QR may carry the UUID
and PC identity, never the password. A phone never guesses by filename, path,
label or current KDBX file hash. A renamed profile can retain its UUID; replacing
its KDBX requires the user to review the association. Password rotation updates
this record explicitly. Aliases are untrusted display text, max 80 characters,
with control characters rejected.

## Unlock exchange

Phone opens the connection to the PC listener; TLS authenticates both sides first.
PC sends:

```json
{"version":1,"type":"unlock_request","request_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","vault_id":"d3847899-29dd-42ab-891c-c44ae1b05b39","vault_label":"personal","expires_in_seconds":60}
```

The phone maps `(TLS PC identity, vault_id)` to its credential. User sees the
paired PC's locally stored name and vault label; names never establish identity.
Biometry must authorize the actual decrypt/read operation, not just set a boolean.
After biometric release, send on the same TLS connection:

```json
{"version":1,"type":"unlock_response","request_id":"0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef","vault_id":"d3847899-29dd-42ab-891c-c44ae1b05b39","status":"approved","password":"<secret>"}
```

Other statuses: `rejected`, `credential_unavailable`. They MUST omit `password`.
`approved` MUST contain a string password, including the valid empty string.
No response can change a request's identity, vault or expiration. Reconnection
requires a new request and approval; never replay a cached approval.

PC validates the response and its local monotonic deadline, atomically consumes
it and closes the listener. It may send `unlock_result` with the same IDs and
`status: "received"` before closing. This acknowledgement means delivery, not
successful KDBX opening. Phone treats a missing acknowledgement as delivery
unknown; never resend automatically. Do not expose detailed KDBX errors to mobile.

## State machine and errors

PC: `listening -> authenticated -> waiting -> consumed | rejected | expired |
cancelled | failed`. Terminal states cannot transition back. At expiry, close
connections and invalidate request before prompting manually. Explicit rejection
cancels the command; credential unavailable or ordinary connectivity failure can
fall back manually. Authentication/integrity/protocol violations abort, not weaken
trust. If no terminal exists, fallback exits with an actionable error.

Phone: `received -> awaiting_biometry -> sending -> received_ack | delivery_unknown`,
or `rejected | unavailable | expired`. Approval after its local deadline is not
sent; PC remains authoritative. Use elapsed monotonic time, not wall clock sync.
Switching apps or locking the device cancels pending secret release in the first
version. Each simultaneous request has independent IDs and explicit approval.

## LAN policy and data handling

Bind a selected LAN interface only; no UPnP, public listener or relay. Validate
IPv4/IPv6 scope and route policy. Private IP does not prove physical proximity;
VPN/bridges can extend a LAN. Firewalls/client isolation may prevent connectivity.

Do not log payloads, passwords, tokens or decrypted data. Error messages use stable
codes without serialized requests. Clear owned buffers best-effort; Android/iOS,
JSON and TLS libraries may copy data, so complete zeroization is not guaranteed.
Exclude credentials from backup, diagnostics, screenshots and clipboard flows.
Never trust a phone response just because it is on the same Wi-Fi.

## Compatibility tests and release gates

Share valid/invalid JSON fixtures across Rust/Kotlin; test framing limits,
unknown/duplicate fields, wrong IDs/versions, replay, late responses, cancellation,
wrong/revoked identities and races with manual fallback. TLS tests must exercise
real certificate authentication, not only mocks. Validate Android biometry with
CryptoObject and iOS Keychain policy on physical devices before release. Emulator
results validate behavior, not hardware security. No real credentials during
transport prototyping. Rust/Android interoperability is covered by shared fixtures and the disposable
emulator workflow in `mobile/scripts/interop.py`. iOS is not yet validated.

Android TLS signing keys authorize `DIGEST_NONE` as well as SHA-256 because
Conscrypt computes the TLS digest before signing; this does not disable the
TLS transcript hash. See [Android KeyGenParameterSpec.Builder](https://developer.android.com/reference/android/security/keystore/KeyGenParameterSpec.Builder#setDigests(java.lang.String...)).

## Foreground DNS-SD discovery (v1 hint schema)

A mobile-first worker advertises `_kpenv-unlock._tcp.local.` only while waiting
for its one client. The service instance and hostname are `kpenv-<sid>`, where sid
is a fresh 128-bit random lowercase hex nonce per command. SRV/A/AAAA carry the
selected private LAN address and ephemeral TCP port. Advertisements are restricted
to the bound LAN interface. Pairing and vault registration are never advertised.

TXT contains exactly these public hints, with no vault labels, UUIDs or passwords:

| Key | Value |
| --- | --- |
| `v` | `1` |
| `pc` | SHA-256 SPKI identity of the PC, 64 lowercase hex |
| `sid` | Per-command random nonce, 32 lowercase hex |
| `target` | SHA-256 of ASCII `kpenv-discovery-v1:<sid>:<mobile-SPKI-SHA256>` |
| `expires` | Advisory expiry as Unix epoch seconds |

The target tag filters announcements for the intended already paired phone
without broadcasting a stable mobile fingerprint. It is not an authentication
secret, MAC or proof of trust. The PC identity is public and can be spoofed in
DNS-SD; the phone must authenticate that identity over TLS after user selection.
TXT version, lengths, IDs, private addresses, port and expiry are validated before
showing a candidate. Only locally paired PCs addressed to this phone are listed.
Expiry hints are limited to 300 seconds and converted to a non-extending monotonic
UI deadline. Incorrectly synchronized clocks can prevent discovery; QR remains
available. The worker's original monotonic deadline remains authoritative.

Opening a discovered candidate enters the existing TLS flow. The app displays
vault/request details only after authentication and does not release a password
until explicit biometric approval. Discovery does not connect automatically and
does not consume approvals. Several independent worker instances can be listed;
the user selects one at a time.

The worker withdraws its advertisement upon connection/expiry and shuts down its
mDNS thread. A crash can leave cached records temporarily visible, but a stale
hint can never reopen an expired request or bypass TLS. Android stops discovery
and service-info subscriptions in `onStop`, clears its list, and resumes in
`onStart`. No foreground/background Android service, push or notification is used.
If multicast discovery fails, QR and SVG connection hints remain usable.
