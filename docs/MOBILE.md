# Android and LAN unlock setup

This preview implements TOML profiles, strict framed JSON, TLS 1.3 mutual
identity authentication, QR pairing, biometric credential storage and delivery
directly to the protected CLI worker. Android runs in the foreground and discovers active requests using mDNS/DNS-SD;
iOS is not implemented. Validate with disposable KDBX files first.

## 1. Configure profiles

```sh
kpenv config set-db ~/personal.kdbx --name personal
kpenv config set-db ~/work.kdbx --name work
kpenv config show
```

Edit `~/.config/kpenv/config` (or `KPENV_CONFIG`) to set each profile's optional
`key_path`, `yubikey_slot`, `yubikey_serial` and `no_password`. Local factors stay
on the PC. Use `[defaults]` only for `unlock` and `mobile_timeout`. Existing legacy
configuration requires explicit `kpenv config migrate --name personal`.

## 2. Pair your Android phone

Build/install the Android app as described in [mobile/README.md](../mobile/README.md).
Use a phone with strong biometrics enrolled and keep PC and phone on a LAN that
allows connections between clients. The PC address must be assigned to a private
LAN interface. Loopback, public, wildcard and common tunnel bindings are rejected.
IPv6 currently requires a ULA address. IP classification is not proof of proximity.

```sh
kpenv mobile pair
```

The CLI automatically detects a single eligible private LAN interface, preferring
IPv4 on a dual-stack interface. It excludes loopback and common tunnel/virtual
interfaces. If several interfaces/addresses remain, it asks for an explicit
choice instead of guessing:

```sh
kpenv mobile pair --bind 192.168.1.20
```

Selection priority: explicit `--bind` > `[mobile].bind_address` > automatic
detection. An invalid configured address is an error, not a silent override.
Remove `bind_address` from TOML to return to automatic mode.

Scan the temporary QR using **Escanear QR** in the app. It can also accept the QR
JSON manually under **Inicio → Pegar contenido del QR**. Verify the phone displayed in the PC terminal and type `pair` to
confirm within 120 seconds. An explicit `--bind` is saved in
`[mobile].bind_address`. An automatically detected address is not persisted, so
future pairing/unlock requests detect the current LAN address again.
Phone trust is saved only after the PC accepts. No password is exchanged here.
The phone displays the PC's system hostname when available, or a shortened PC
identity otherwise. Update the phone app before pairing with a PC that sends a
hostname. Previously paired PCs keep their saved names; pairing them again updates
the name without removing their stored vault credentials.

```sh
kpenv mobile list
```

Copy the mobile identity from the list for the next command. Pairing QR tokens
are secrets until expiry: do not share or save terminal captures containing them.

## 3. Register each vault's password

```sh
kpenv mobile register --db personal --device <mobile-identity>
```

This creates a stable `mobile_id`, associates `mobile_device`, and sets that
profile's `unlock = "mobile-first"`. Scan the registration QR, enter the KDBX
password on Android and approve storage with your fingerprint. Empty passwords
are valid. The key protecting the password requires biometrics for every use;
changing enrolled biometrics may invalidate it. When Android Keystore confirms
permanent invalidation during an unlock attempt, the app closes the request
without delivering a password and offers to delete that credential. Deletion
requires confirmation; cancelling keeps the stored record. Other authentication
errors do not offer this recovery. Pairing and the KDBX remain unchanged. Scan the
vault registration QR again after deletion to store its password with a new key.

Repeat for `work` or any other profile. Credentials are addressed by paired PC
identity + vault UUID, never by filename or alias. Moving/renaming the same KDBX
can retain the UUID; replacing it with another KDBX requires reviewing the
association. To change a password, delete its mobile entry and scan its
registration QR again. The app does not edit the KDBX password itself.

## 4. Unlock

```sh
kpenv read --db personal kp://Group/Entry
# Or use the profile selected by default_database:
kpenv read kp://Group/Entry
```

Open Android app 0.3.0 or newer while the CLI worker waits. In **Inicio → Solicitudes en la
red**, choose **Ver solicitud** on the paired PC, review the authenticated vault
request, then choose **Aprobar con huella**. No unlock QR is needed when discovery
works. Pairing and initial vault registration still use their QR codes.

The CLI also writes a connection QR to stderr as a fallback. Scan it if multicast
is blocked by your Wi-Fi or OS permissions. The password
is delivered via a mutually authenticated TLS channel directly to the worker.
The worker adds local key file/YubiKey factors, opens the KDBX and exits.
The QR is only a connection hint; it cannot authorize a new PC.

Default wait is 60 seconds, overridden by `mobile_timeout`,
`KPENV_MOBILE_TIMEOUT` or `--mobile-timeout`. Expiry invalidates the session and
closes the listener before terminal fallback. Rejection cancels the command.
`KPENV_PASSWORD` takes priority and avoids network waiting; `--unlock manual`
always selects the manual policy. A no-password profile requires a key file and
cannot use mobile-first.

## QR images when a terminal font breaks scanning

Some terminals leave horizontal gaps between Unicode half-block characters. The
JSON remains valid but the rendered QR can become unreadable, even with inverted
scanning enabled. Export a standard black-on-white SVG instead:

```sh
kpenv mobile register --db personal --device <mobile-identity> --qr-output personal.svg
kpenv mobile pair --qr-output pairing.svg
kpenv read --db personal --qr-output unlock.svg kp://Group/Entry
```

Open the SVG in a browser and scan the image with its full white border. This
bypasses font metrics, line spacing, terminal colors and line wrapping. SVG files
are written privately (0600 on Unix). Pairing SVGs contain a one-use pairing token:
keep them private and delete them when finished. Their token expires with the
pairing session. Registration SVGs contain identification metadata, not passwords.
Connection SVGs are usable only while that worker is waiting; they grant no trust.

## Revocation, recovery and storage

```sh
kpenv mobile revoke <mobile-identity>
kpenv read --db personal --unlock manual kp://Group/Entry
```

The app can remove a PC and its passwords locally; revoke it separately on the
PC as well. Neither operation remotely erases a lost device. Password changes
and manual access remain available without the phone. A revoked mobile configured
in a mobile-first profile is an error; use manual policy until it is reconfigured.

Android stores the TLS identity in Android Keystore, and vault passwords as
AES-GCM ciphertext under separate auth-per-operation Keystore keys. Backup is
disabled. Secret screens are protected with FLAG_SECURE. The TLS identity has no
biometric requirement: the password key enforces biometric approval, allowing
network authentication before asking for the fingerprint.

The PC currently stores its private TLS identity in `mobile/identity.json` next
to the configuration, under a private directory and mode 0600 on Unix. It is a
software identity, not a hardware-backed/OS Keychain identity. Protect this file
and its backups as a secret; file-based access on Windows depends on the profile
directory ACL. A stolen PC identity can impersonate the PC to an already paired
phone. Deleting it requires re-pairing all phones. Never place it in source control.

No plaintext password is logged, passed in process arguments, sent through
parent-worker IPC or written to configuration. Runtime/JSON/TLS libraries may
make memory copies; complete erasure is not guaranteed. A compromised paired PC
can capture the password after approval.

## Troubleshooting

- Use Android app 0.2.1 or newer for QR from dark terminal themes. Its scanner
  supports normal/inverted codes and portrait/landscape. Keep the complete QR and
  its quiet border inside the square frame; enlarge the terminal window if lines
  wrap, and adjust distance/font size if the camera cannot focus.
- Guest Wi-Fi/client isolation, firewall rules and OS local-network permissions
  can block access even on the same Wi-Fi. The CLI does not modify firewalls.
- Automatic mode re-detects the address on each command. If you pinned a static
  `[mobile].bind_address`, update it after an IP change or remove it to use
  automatic detection. Multiple eligible interfaces require explicit selection.
- Invalid identities, certificates, protocol versions and malformed messages
  abort; they never enable an unauthenticated transport.
- Opening the QR scanner or leaving the app cancels pending network operations.
- Delivery acknowledgement confirms reception, not successful KDBX opening.
  A missing acknowledgement never triggers an automatic resend.

## Foreground discovery

Discovery starts automatically while the app is open and stops when you leave it.
**Buscar de nuevo** restarts discovery. Only PCs paired locally and announcements
addressed to this phone appear. The list contains connection hints; TLS identity
verification happens when opening one, and vault details are obtained afterwards.
Announcements contain no vault names, IDs or passwords.

Each CLI command publishes its own temporary service. Choose one request at a
time; other commands keep their original deadlines. Closing the app cancels an
opened request and stops browsing; there are no notifications or background work.
Discovery can be blocked by multicast filtering, guest network isolation, firewall
or OS permissions. It also depends on reasonably synchronized clocks for stale
record filtering; QR/SVG remains the alternative. The underlying worker deadline
and mutual TLS rules are unchanged.
