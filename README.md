# kpenv

Resolve `kp://` references directly from KeePass KDBX databases using [keepass-rs](https://github.com/sseemayer/keepass-rs). KeePassXC and its CLI are not required.

## Status

The Rust core supports `read`, `inject`, `run`, database configuration, key files, and YubiKey challenge-response. The original Go implementation and browser experiment are preserved in `legacy/`. Each command resolves its references in a temporary protected process running the same executable.

## Profiles and mobile unlock

The CLI supports named TOML profiles and foreground mDNS discovery and direct LAN password delivery from the
Kotlin Multiplatform Android companion. See [mobile setup](docs/MOBILE.md),
[the staged plan](PLAN.md) and [the wire contract](docs/protocol/PROTOCOL.md).
The implementation is a preview; iOS and physical-device validation remain pending.
`kpenv mobile pair` automatically selects a single eligible LAN interface; use
`--bind` to resolve ambiguity or pin an address.

## Build

Install a current stable Rust toolchain, then run:

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

The executable is `target/release/kpenv`.

GitHub Actions also builds an optimized binary for each runner after its checks pass. Download it from **Actions → workflow run → Artifacts** as `kpenv-<OS>-<architecture>`. Each artifact contains a `.tar.gz` archive with `kpenv` (`kpenv.exe` on Windows); the archive preserves Unix executable permissions. Artifacts are retained for 30 days and are not signed or notarized. These are native builds for the runner's architecture, not universal binaries.

## Database and credentials

Select a named profile using `--db personal`, `KPENV_DB=personal`, or
`default_database` in `~/.config/kpenv/config`. Use `KPENV_CONFIG` for another
configuration file. Open a path without a profile using `--db-path` or
`KPENV_DB_PATH`. Explicit CLI selection overrides environment selection;
`KPENV_DB` and `KPENV_DB_PATH` conflict when both are otherwise effective.

```sh
kpenv config set-db ~/secrets.kdbx --name personal
kpenv config show
kpenv read --db personal kp://Group/Entry
kpenv read --db-path ./other.kdbx kp://Group/Entry
```

The configuration is versioned TOML. Existing `db = ...` configuration requires
`kpenv config migrate --name personal`, which creates a private `.legacy.bak`
backup and refuses unknown settings. Existing scripts using `--db <file>` must
switch to `--db-path <file>`; profile names are never guessed as filesystem paths.
Profile paths are relative to the configuration directory and support initial
`~/`. Direct CLI paths are relative to the current directory. Environment-variable
interpolation in paths is not supported.

```toml
version = 1
default_database = "personal"

[defaults]
unlock = "manual"
mobile_timeout = 60

[databases.personal]
kdbx_path = "~/secrets.kdbx"
# key_path = "~/secrets.key"
# yubikey_slot = 2
# yubikey_serial = 12345678
```

Factors belong to each profile. Option precedence is CLI > environment > profile >
policy defaults > built-in defaults. `--unlock manual` bypasses mobile;
`--unlock mobile-first` (or `KPENV_UNLOCK`) enables mobile waiting for a registered
profile. `--mobile-timeout` / `KPENV_MOBILE_TIMEOUT` overrides the wait (1..300
seconds). `KPENV_PASSWORD`, when present, always supplies the password directly.
Mobile timeout/unavailability falls back to terminal input; explicit rejection or
an authentication/protocol violation cancels. Without a terminal, fallback fails
with a clear error. No factors are silently omitted.

The master password is read without echo from the terminal. `KPENV_PASSWORD` is also accepted for automation; it is excluded from the environment of commands launched by `run`. An env file cannot define that variable. An optional key file is selected with `--key-file` (alias `--file-key`) or `KPENV_KEYFILE`. Use `--no-password` for databases whose credentials do not include a password; this requires a key file. An empty `KPENV_PASSWORD` supplies an empty password factor, which is different from omitting the password factor.

### Key files and YubiKey

These options work with `read`, `inject`, and `run`:

```sh
# Password plus key file (prompts for the password).
kpenv read --db-path secrets.kdbx --key-file database.key kp://Group/Entry

# Key file without a password factor.
kpenv read --db-path secrets.kdbx --key-file database.key --no-password kp://Group/Entry

# Password plus a YubiKey configured for HMAC-SHA1 challenge-response.
kpenv read --db-path secrets.kdbx --yubikey-slot 2 kp://Group/Entry

# All three factors; select a device explicitly when multiple keys are attached.
kpenv run --db-path secrets.kdbx --key-file database.key \
  --yubikey-slot 2 --yubikey-serial 12345678 --env-file .env -- ./my-app
```

`KPENV_YUBIKEY_SLOT` and `KPENV_YUBIKEY_SERIAL` provide the same defaults as the corresponding flags. Slots are limited to `1` or `2`; a serial number requires a slot. With a slot specified, a missing, ambiguous, or failing device causes an error; kpenv never retries without the YubiKey factor. Device selection happens only when a secret must be resolved.

YubiKey support uses the library's native HMAC-SHA1 challenge-response implementation for KDBX4. It does not use FIDO2, OTP text, PIV, or an external CLI. The slot must already be configured to match the database, and may require touching the device. kpenv does not provision or modify the YubiKey. This keepass-rs version requires a password or key-file component, so YubiKey-only databases without either component are not supported.

On macOS, the build selects the `rusb` backend and builds its bundled libusb because the upstream `nusb` backend currently fails to compile there. Building requires Xcode Command Line Tools. Other platforms use the upstream USB backend and may require USB access rules or drivers. Hardware access has not been verified on those platforms.

Automated tests exercise challenge-response using the library's local test secret, without accessing USB hardware. Unlocking with a physical YubiKey still requires manual verification.

The application reads databases only; it never saves or modifies a KDBX file. Only `config set-db` and `inject -o` write files.

## References

```text
kp://Group/Subgroup/Entry             -> Password
kp://Group/Entry/username             -> UserName
kp://Group/Entry/url                  -> URL
kp://Group/Entry/notes                -> Notes
kp://Group/Entry/title                -> Title
kp://Group/Entry?attr=MyAttribute     -> exact custom attribute name
```

Paths start below the database root group. Duplicate group or entry names on the requested path produce an ambiguity error. Missing entries and attributes produce errors. Field values are returned as stored; KeePass placeholder expansion, including cross-entry references, is not implemented.

## Commands

```sh
kpenv read kp://Servers/Postgres/username
kpenv inject -i config.tpl -o config
kpenv run --env-file .env -- ./my-app
```

Templates can contain `{{ kp://Servers/Postgres/password }}` or standalone `kp://` references. Use braces when a reference is next to punctuation. `inject` reads stdin when `-i` is omitted and writes stdout when `-o` is omitted. File output is replaced atomically with mode `0600` on Unix.

Env files support blank lines, comments, `export KEY=value`, and single or double quoted values. Values are literal: shell expansion, escape interpretation, and multiline values are not supported.

```dotenv
DB_USER=kp://Servers/Postgres/username
DB_PASSWORD=kp://Servers/Postgres/password
LOG_LEVEL=info
```

On Unix, `run` replaces itself with the target process, preserving signal and exit behavior. Resolved values exist in the target process environment. Treat generated files and command output as secrets.

## Memory protection

Commands that need secrets start the same executable in the internal `__resolve` mode with private stdin/stdout pipes. That worker applies OS protections before reading the request or acquiring credentials. It opens the database once, resolves the requested batch, sends only those values, and terminates. The parent waits for termination before returning output or executing the target command. Commands with no references do not start a worker.

The master password is acquired inside the worker, either from the terminal without echo or from the paired mobile over TLS. It is never passed in arguments, included in the private parent/worker request protocol, or sent back to the parent. `KPENV_PASSWORD` is an exception to isolation from the parent: when supplied externally, the operating system already places it in the CLI's environment before either process starts. It is still removed from the target command's environment. Prefer the terminal prompt for local use.

| Platform | Worker protections |
| --- | --- |
| macOS | Core size soft/hard limits set to zero and verified; `PT_DENY_ATTACH` rejects debugger attachment. |
| Linux | Core size soft/hard limits set to zero and verified; `PR_SET_DUMPABLE=0` is applied and verified to restrict dumps and ptrace access. |
| Windows | WER `NOHEAP` is set and verified; process DACL denies memory read/write, injection-related and permission-changing access to Everyone and Owner Rights. A detected existing debugger causes refusal. |

Initialization fails closed if the required calls fail; there is no unprotected resolution fallback. macOS can terminate a worker that is already being traced when `PT_DENY_ATTACH` is applied. Protecting the worker does not require an agent, GUI, Apple signing identity, or modification of keepass-rs.

`run` launches the target from the original parent process, not from the protected worker. The target therefore retains the parent's resource limits and normal debugging behavior. The protected process never executes user commands. It handles one request, retains no session, and exits even after a resolution error. The parent kills and reaps it if pipe handling fails.

The protocol accepts up to 256 unique references, limits frames to 1 MiB, rejects unknown fields, and verifies that the returned keys exactly match the requested batch. No values are returned for a failed batch. Protocol buffers, returned values, and template substitution buffers use `Zeroizing` where owned by kpenv.

## Security scope

These protections reduce memory exposure; they do not encrypt all process memory or guarantee protection against administrators, root, kernel access, or an already compromised executable. Windows DACLs do not revoke handles that were opened before the restriction, and privileged debuggers can bypass ordinary access controls. WER `NOHEAP` limits ordinary heap collection; it does not disable every crash dump mechanism, local dump policy, stack capture, or administrator-directed dump. Windows is not equivalent to the Unix dump controls.

The decrypted database and credential processing are confined to the worker in the CLI flow. Requested values necessarily exist in the parent and in the target process environment or output. Those processes are not hardened by this change. The low-level `Resolver` library API does not independently isolate or harden its caller.

The password buffer uses `Zeroizing`, and keepass-rs protects some of its allocations. The library, standard library, and OS can make additional copies that kpenv cannot erase. This implementation does not provide locked memory, complete zeroization, or a long-lived encrypted session. It has no background agent or Quick Unlock.

## Validation

Tests generate disposable encrypted databases and cover passwords, key files, challenge-response, batch resolution, private output permissions, stdin templates, worker initialization, protocol limits, error handling, and exclusion of `KPENV_PASSWORD` from target environments. Unix tests verify that a nonzero caller core limit is preserved in the target when the inherited hard limit permits it. They do not use personal databases or USB hardware.

The GitHub Actions matrix runs the full native build, tests, formatting and Clippy checks on macOS, Linux and Windows. Cross-compiling a protection module is a compilation check only; it does not establish native security behavior. Physical YubiKey access still requires manual verification.
