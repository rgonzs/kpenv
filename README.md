# kpenv

Resolve `kp://` references directly from KeePass KDBX databases using [keepass-rs](https://github.com/sseemayer/keepass-rs). KeePassXC and its CLI are not required.

## Status

The Rust core supports `read`, `inject`, `run`, database configuration, key files, and YubiKey challenge-response. The original Go implementation and browser experiment are preserved in `legacy/`. Each command unlocks the database independently.

## Build

Install a current stable Rust toolchain, then run:

```sh
cargo build --release --locked
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
```

The executable is `target/release/kpenv`.

## Database and credentials

Database selection: `--db`, then `KPENV_DB`, then `db = /path/to/database.kdbx` in `~/.config/kpenv/config`. Set `KPENV_CONFIG` to use a different configuration file. Paths support a leading `~/`; environment-variable interpolation inside paths is not supported.

```sh
kpenv config set-db ~/secrets.kdbx
kpenv config show
```

The master password is read without echo from the terminal. `KPENV_PASSWORD` is also accepted for automation; it is excluded from the environment of commands launched by `run`. An env file cannot define that variable. An optional key file is selected with `--key-file` (alias `--file-key`) or `KPENV_KEYFILE`. Use `--no-password` for databases whose credentials do not include a password; this requires a key file. An empty `KPENV_PASSWORD` supplies an empty password factor, which is different from omitting the password factor.

### Key files and YubiKey

These options work with `read`, `inject`, and `run`:

```sh
# Password plus key file (prompts for the password).
kpenv read --db secrets.kdbx --key-file database.key kp://Group/Entry

# Key file without a password factor.
kpenv read --db secrets.kdbx --key-file database.key --no-password kp://Group/Entry

# Password plus a YubiKey configured for HMAC-SHA1 challenge-response.
kpenv read --db secrets.kdbx --yubikey-slot 2 kp://Group/Entry

# All three factors; select a device explicitly when multiple keys are attached.
kpenv run --db secrets.kdbx --key-file database.key \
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

## Security scope

The password buffer owned by the application uses `Zeroizing`; the library controls its own allocations. This does not guarantee that all secret copies are erased. The database is opened once per command and remains in memory only for resolution. This version has no background agent, Quick Unlock, or persistent credentials.

Tests generate disposable encrypted databases and cover passwords, key files, challenge-response, references, command execution, output permissions, configuration, and credential exclusion from child environments. They do not use personal databases or USB hardware. Physical YubiKey access requires manual verification.
