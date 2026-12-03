# kpenv

KeePassXC equivalent of 1Password's `op run` / `op inject`. Wraps `keepassxc-cli`.

## References

```
kp://Group/Subgroup/Entry             -> password
kp://Group/Entry/username             -> also: url, notes, title
kp://Group/Entry?attr=MyAttribute     -> custom attribute
```

## Database location

Precedence (highest first): `--db`, `KPENV_DB`, then the config file `~/.config/kpenv/config`
(override its location with `KPENV_CONFIG`):

```
# ~/.config/kpenv/config
db = ~/secrets.kdbx
```

```bash
kpenv config set-db ~/secrets.kdbx   # writes the file (0600, absolute path); keeps your other keys
kpenv config show                    # shows the db in use and where it comes from
```

## Usage

```bash
kpenv config set-db ~/secrets.kdbx      # once; or use KPENV_DB / --db
# .env:  DB_PASS=kp://Servers/Postgres/password

kpenv run --env-file .env -- ./my-app   # secrets live only in the child's environment
kpenv inject -i config.tpl -o config    # output is 0600; use {{ kp://... }} inside text
kpenv read kp://Servers/Postgres/username
```

- Master password: echo-less prompt (only when a secret really has to be resolved), or `KPENV_PASSWORD` (CI). It is sent to `keepassxc-cli` via stdin, never argv.
- Key file: `--key-file` or `KPENV_KEYFILE`.
- In `inject` templates, references embedded in text must be wrapped in `{{ }}`.
- `run` propagates the child's exit code and signals, and never passes `KPENV_PASSWORD` to the child.
- `inject -o` writes atomically (temp file + rename) and the result is always 0600.
- Database/entry names are passed to `keepassxc-cli` after `--`, so names starting with `-` are safe.

## Secret cache (optional)

Avoid typing the master password on every run. The cache is **off by default** and **never stores the master
password**: it only keeps the secret *values* you already resolved, for a limited time.

```bash
kpenv run --cache -- npm start     # first run prompts; later runs are served from the cache
kpenv config set-cache 15m         # make it the default (`off` to disable)
kpenv cache status                 # 3 cached secret(s); next expiry in 14m10s
kpenv cache clear                  # wipe everything and stop the agent
```

Flags: `--cache`, `--no-cache`, `--cache-ttl 15m` (sliding: renewed each time a secret is used) and
`--cache-max 8h` (absolute lifetime, never extended). Config keys: `cache = 15m`, `cache_max = 8h`.

How it works:
- A small background agent (the same binary, `kpenv agent`, internal) starts on demand and exits by itself
  once it has been empty for ~30 s. Clients resolve secrets with `keepassxc-cli` themselves (prompting only
  on a miss) and then hand the values to the agent. The agent never sees the master password.
- Cache keys are opaque hashes of database path + file mtime/size + reference, so the agent does not learn
  names, and **saving a change in KeePassXC automatically invalidates the cached values**.
- Expiry uses the wall clock and is checked on every request, so time spent suspended counts.
- Transport is an `AF_UNIX` socket in a private per-user directory (`$XDG_RUNTIME_DIR/kpenv` or
  `$TMPDIR/kpenv-<uid>`, created 0700; symlinked or wrongly-owned directories are refused). Every request
  carries a random token stored 0600 next to the socket. A file lock guarantees a single agent.
- Values are kept in `[]byte`, locked in RAM when possible (`mlock`) and zeroed on expiry. Core dumps are disabled.
- If the agent cannot start, kpenv warns and continues without the cache.

Limits (be aware):
- While values are cached, any process running as your user can ask the agent for them (same model as `ssh-agent`).
- Zeroing and `mlock` are best effort: Go may have made transient copies (for example while decoding a request).
- Linux and macOS only for now (the project does not build on Windows yet). `sudo kpenv ...` runs as root and
  does not see your agent.

## Build

```bash
go build -o kpenv . && go test ./...
```
