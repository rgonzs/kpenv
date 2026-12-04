use keepass::{Database, DatabaseKey};
use kpenv::{envfile, reference::Reference, resolver::Resolver};
use std::{
    fs,
    process::{Command, Output},
};
use tempfile::TempDir;
use zeroize::Zeroizing;

fn fixture() -> (TempDir, std::path::PathBuf) {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("test.kdbx");
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut group = root.add_group();
        group.name = "Servers".into();
        let mut entry = group.add_entry();
        entry.set_unprotected("Title", "Postgres");
        entry.set_unprotected("UserName", "alice");
        entry.set_protected("Password", "test-secret");
        entry.set_protected("Token", "custom-token");
        entry.set_unprotected("Notes", "first line\nsecond line");
    }
    database
        .save(
            &mut fs::File::create(&path).unwrap(),
            DatabaseKey::new().with_password("fixture-password"),
        )
        .unwrap();
    (directory, path)
}

fn cli(directory: &TempDir, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kpenv"))
        .env_remove("KPENV_DB")
        .env_remove("KPENV_KEYFILE")
        .env_remove("KPENV_YUBIKEY_SLOT")
        .env_remove("KPENV_YUBIKEY_SERIAL")
        .env("KPENV_CONFIG", directory.path().join("config"))
        .env("KPENV_PASSWORD", "fixture-password")
        .current_dir(directory.path())
        .args(args)
        .output()
        .unwrap()
}

#[test]
fn reads_real_encrypted_database_and_rejects_wrong_password() {
    let (_directory, path) = fixture();
    let resolver = Resolver::open(&path, Zeroizing::new("fixture-password".into()), None).unwrap();
    assert_eq!(
        resolver.resolve("kp://Servers/Postgres").unwrap(),
        "test-secret"
    );
    assert_eq!(
        resolver.resolve("kp://Servers/Postgres/username").unwrap(),
        "alice"
    );
    assert_eq!(
        resolver
            .resolve("kp://Servers/Postgres?attr=Token")
            .unwrap(),
        "custom-token"
    );
    assert_eq!(
        resolver.resolve("kp://Servers/Postgres/notes").unwrap(),
        "first line\nsecond line"
    );
    assert!(resolver.resolve("kp://Servers/Missing").is_err());
    assert!(
        resolver
            .resolve("kp://Servers/Postgres?attr=Absent")
            .is_err()
    );
    assert!(Resolver::open(&path, Zeroizing::new("wrong-password".into()), None).is_err());
}

#[test]
fn requires_configured_key_file() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("keyed.kdbx");
    let key_path = directory.path().join("key");
    let key_data = [42u8; 32];
    fs::write(&key_path, key_data).unwrap();
    let database = Database::new();
    let key = DatabaseKey::new()
        .with_password("password")
        .with_keyfile(&mut key_data.as_slice())
        .unwrap();
    database
        .save(&mut fs::File::create(&path).unwrap(), key)
        .unwrap();
    assert!(Resolver::open(&path, Zeroizing::new("password".into()), Some(&key_path)).is_ok());
    assert!(Resolver::open(&path, Zeroizing::new("password".into()), None).is_err());
}

#[test]
fn cli_reads_injects_and_runs_without_external_keepass_cli() {
    let (directory, path) = fixture();
    let db = path.to_str().unwrap();
    let read = cli(
        &directory,
        &["read", "--db-path", db, "kp://Servers/Postgres"],
    );
    assert!(
        read.status.success(),
        "{}",
        String::from_utf8_lossy(&read.stderr)
    );
    assert_eq!(read.stdout, b"test-secret\n");
    fs::write(
        directory.path().join("template"),
        "user={{ kp://Servers/Postgres/username }}; token=kp://Servers/Postgres?attr=Token",
    )
    .unwrap();
    let inject = cli(
        &directory,
        &["inject", "--db-path", db, "-i", "template", "-o", "output"],
    );
    assert!(
        inject.status.success(),
        "{}",
        String::from_utf8_lossy(&inject.stderr)
    );
    assert_eq!(
        fs::read_to_string(directory.path().join("output")).unwrap(),
        "user=alice; token=custom-token"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(directory.path().join("output"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        fs::write(
            directory.path().join(".env"),
            "DB_PASS=kp://Servers/Postgres\n",
        )
        .unwrap();
        let run = cli(
            &directory,
            &[
                "run",
                "--db-path",
                db,
                "--",
                "/bin/sh",
                "-c",
                "test \"$DB_PASS\" = test-secret && test -z \"${KPENV_PASSWORD+x}\" && exit 23",
            ],
        );
        assert_eq!(run.status.code(), Some(23));
    }
}

#[test]
fn plain_templates_and_env_files_do_not_require_database_credentials() {
    let directory = tempfile::tempdir().unwrap();
    fs::write(directory.path().join("template"), "plain text").unwrap();
    let output = cli(&directory, &["inject", "-i", "template"]);
    assert!(output.status.success());
    assert_eq!(output.stdout, b"plain text");
    #[cfg(unix)]
    {
        fs::write(directory.path().join(".env"), "A=value\n").unwrap();
        assert!(
            cli(
                &directory,
                &["run", "--", "/bin/sh", "-c", "test \"$A\" = value"]
            )
            .status
            .success()
        );
    }
}

#[test]
fn config_round_trip_creates_named_toml_profile() {
    let (directory, path) = fixture();

    assert!(
        cli(&directory, &["config", "set-db", path.to_str().unwrap()])
            .status
            .success()
    );
    assert!(
        fs::read_to_string(directory.path().join("config"))
            .unwrap()
            .contains("[databases.personal]")
    );
    let read = cli(&directory, &["read", "kp://Servers/Postgres/username"]);
    assert!(read.status.success());
    assert_eq!(read.stdout, b"alice\n");
}

#[test]
fn validates_references_and_environment() {
    for reference in [
        "kp://",
        "kp://G//E",
        "kp://E?attr=",
        "kp://E\n",
        "https://E",
    ] {
        assert!(Reference::parse(reference).is_err(), "{reference:?}");
    }
    assert_eq!(
        Reference::parse("kp://G/E/username").unwrap().field,
        "UserName"
    );
    assert_eq!(
        Reference::parse("kp://G/E?attr=username").unwrap().field,
        "username"
    );
    assert!(envfile::parse("KPENV_PASSWORD=secret").is_err());
    assert!(envfile::parse("BAD KEY=value").is_err());
    assert!(envfile::parse("A='unterminated").is_err());
    assert_eq!(
        envfile::parse("# comment\nexport A=\"x y\"\nB=value # comment\n").unwrap(),
        vec![("A".into(), "x y".into()), ("B".into(), "value".into())]
    );
}

#[test]
fn duplicate_entries_are_rejected() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("duplicates.kdbx");
    let mut database = Database::new();
    for _ in 0..2 {
        database
            .root_mut()
            .add_entry()
            .set_unprotected("Title", "Duplicate");
    }
    database
        .save(
            &mut fs::File::create(&path).unwrap(),
            DatabaseKey::new().with_password("password"),
        )
        .unwrap();
    let resolver = Resolver::open(&path, Zeroizing::new("password".into()), None).unwrap();
    assert!(
        resolver
            .resolve("kp://Duplicate")
            .unwrap_err()
            .to_string()
            .contains("ambiguous")
    );
}

#[test]
fn failed_resolution_does_not_replace_existing_output() {
    let (directory, path) = fixture();
    fs::write(
        directory.path().join("template"),
        "{{ kp://Servers/Postgres }} {{ kp://Missing }}",
    )
    .unwrap();
    fs::write(directory.path().join("output"), "original").unwrap();
    let result = cli(
        &directory,
        &[
            "inject",
            "--db-path",
            path.to_str().unwrap(),
            "-i",
            "template",
            "-o",
            "output",
        ],
    );
    assert!(!result.status.success());
    assert!(result.stdout.is_empty());
    assert_eq!(
        fs::read_to_string(directory.path().join("output")).unwrap(),
        "original"
    );
    assert!(!String::from_utf8_lossy(&result.stderr).contains("test-secret"));
}

#[test]
fn cli_supports_key_files_with_and_without_password() {
    let directory = tempfile::tempdir().unwrap();
    let key_path = directory.path().join("database.key");
    let key_data = [27u8; 32];
    fs::write(&key_path, key_data).unwrap();
    for with_password in [false, true] {
        let path = directory.path().join("keyed.kdbx");
        let mut database = Database::new();
        {
            let mut root = database.root_mut();
            let mut entry = root.add_entry();
            entry.set_unprotected("Title", "Entry");
            entry.set_protected("Password", "key-file-secret");
        }
        let mut key = DatabaseKey::new()
            .with_keyfile(&mut key_data.as_slice())
            .unwrap();
        if with_password {
            key = key.with_password("fixture-password");
        }
        database
            .save(&mut fs::File::create(&path).unwrap(), key)
            .unwrap();
        let mut args = vec![
            "read",
            "--db-path",
            path.to_str().unwrap(),
            "--file-key",
            key_path.to_str().unwrap(),
        ];
        if !with_password {
            args.push("--no-password");
        }
        args.push("kp://Entry");
        let result = cli(&directory, &args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(result.stdout, b"key-file-secret\n");
        fs::write(&key_path, [99u8; 32]).unwrap();
        assert!(!cli(&directory, &args).status.success());
        fs::write(&key_path, key_data).unwrap();
    }
}

#[test]
fn challenge_response_factor_is_required_to_unlock() {
    use keepass::ChallengeResponseKey;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("challenge.kdbx");
    let challenge =
        || ChallengeResponseKey::LocalChallenge("0123456789abcdef0123456789abcdef01234567".into());
    let mut database = Database::new();
    let mut root = database.root_mut();
    let mut entry = root.add_entry();
    entry.set_unprotected("Title", "Entry");
    entry.set_protected("Password", "challenge-secret");
    database
        .save(
            &mut fs::File::create(&path).unwrap(),
            DatabaseKey::new()
                .with_password("password")
                .with_challenge_response_key(challenge()),
        )
        .unwrap();
    let password = || Some(Zeroizing::new("password".into()));
    let resolver = Resolver::open_with_factors(&path, password(), None, Some(challenge())).unwrap();
    assert_eq!(resolver.resolve("kp://Entry").unwrap(), "challenge-secret");
    assert!(Resolver::open_with_factors(&path, password(), None, None).is_err());
    let wrong =
        ChallengeResponseKey::LocalChallenge("ffffffffffffffffffffffffffffffffffffffff".into());
    assert!(Resolver::open_with_factors(&path, password(), None, Some(wrong)).is_err());
}

#[test]
fn profiles_select_multiple_bases_and_explicit_path_overrides_environment() {
    let (directory, path) = fixture();
    let second = directory.path().join("second.kdbx");
    let mut db = Database::new();
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected("Title", "Other");
        e.set_protected("Password", "other-secret");
    }
    db.save(
        &mut fs::File::create(&second).unwrap(),
        DatabaseKey::new().with_password("other-password"),
    )
    .unwrap();
    fs::write(directory.path().join("config"),format!("version = 1\ndefault_database = 'personal'\n[databases.personal]\nkdbx_path = '{}'\n[databases.work]\nkdbx_path = '{}'\n",path.display(),second.display())).unwrap();
    assert_eq!(
        cli(
            &directory,
            &["read", "--db", "personal", "kp://Servers/Postgres"]
        )
        .stdout,
        b"test-secret\n"
    );
    let other = Command::new(env!("CARGO_BIN_EXE_kpenv"))
        .env("KPENV_CONFIG", directory.path().join("config"))
        .env("KPENV_PASSWORD", "other-password")
        .args(["read", "--db", "work", "kp://Other"])
        .output()
        .unwrap();
    assert!(
        other.status.success(),
        "{}",
        String::from_utf8_lossy(&other.stderr)
    );
    assert_eq!(other.stdout, b"other-secret\n");
    let unknown = cli(&directory, &["read", "--db", "missing", "kp://Entry"]);
    assert!(!unknown.status.success());
    let explicit = Command::new(env!("CARGO_BIN_EXE_kpenv"))
        .env("KPENV_CONFIG", directory.path().join("config"))
        .env("KPENV_DB", "missing")
        .env("KPENV_PASSWORD", "fixture-password")
        .arg("read")
        .arg("--db-path")
        .arg(&path)
        .arg("kp://Servers/Postgres")
        .output()
        .unwrap();
    assert!(explicit.status.success());
}

#[test]
fn legacy_migration_is_explicit_and_preserves_private_backup() {
    let (directory, path) = fixture();
    let old = format!("# old\ndb = {}\n", path.display());
    fs::write(directory.path().join("config"), &old).unwrap();
    assert!(
        !cli(&directory, &["read", "kp://Servers/Postgres"])
            .status
            .success()
    );
    let migrate = cli(&directory, &["config", "migrate", "--name", "personal"]);
    assert!(
        migrate.status.success(),
        "{}",
        String::from_utf8_lossy(&migrate.stderr)
    );
    assert_eq!(
        fs::read_to_string(directory.path().join("config.legacy.bak")).unwrap(),
        old
    );
    assert_eq!(
        cli(&directory, &["read", "kp://Servers/Postgres"]).stdout,
        b"test-secret\n"
    );
}

#[test]
fn invalid_toml_and_profile_policies_fail_before_secret_resolution() {
    let (directory, path) = fixture();
    for invalid in [
        format!(
            "version = 2\n[databases.personal]\nkdbx_path = '{}'\n",
            path.display()
        ),
        format!(
            "version = 1\n[defaults]\nkey_path = 'unexpected'\n[databases.personal]\nkdbx_path = '{}'\n",
            path.display()
        ),
        format!(
            "version = 1\n[databases.personal]\nkdbx_path = '{}'\nmobile_timeout = 0\n",
            path.display()
        ),
        format!(
            "version = 1\n[databases.personal]\nkdbx_path = '{}'\nyubikey_serial = 1\n",
            path.display()
        ),
    ] {
        fs::write(directory.path().join("config"), invalid).unwrap();
        let result = cli(
            &directory,
            &["read", "--db", "personal", "kp://Servers/Postgres"],
        );
        assert!(!result.status.success());
        assert!(result.stdout.is_empty());
    }
}

#[test]
fn profile_key_file_without_password_needs_no_cli_factor_arguments() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("vault.kdbx");
    let key_path = directory.path().join("local.key");
    let key = [9u8; 32];
    fs::write(&key_path, key).unwrap();
    let mut db = Database::new();
    {
        let mut root = db.root_mut();
        let mut e = root.add_entry();
        e.set_unprotected("Title", "Entry");
        e.set_protected("Password", "profile-secret");
    }
    db.save(
        &mut fs::File::create(&path).unwrap(),
        DatabaseKey::new()
            .with_keyfile(&mut key.as_slice())
            .unwrap(),
    )
    .unwrap();
    fs::write(directory.path().join("config"),"version = 1\ndefault_database = 'keyed'\n[databases.keyed]\nkdbx_path = 'vault.kdbx'\nkey_path = 'local.key'\nno_password = true\n").unwrap();
    let result = cli(&directory, &["read", "kp://Entry"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"profile-secret\n");
}

#[test]
fn password_environment_bypasses_mobile_and_lan_configuration() {
    let (directory, path) = fixture();
    fs::write(directory.path().join("config"),format!("version = 1\ndefault_database = 'personal'\n[defaults]\nunlock = 'mobile-first'\n[databases.personal]\nkdbx_path = '{}'\n",path.display())).unwrap();
    let result = cli(&directory, &["read", "kp://Servers/Postgres"]);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, b"test-secret\n");
}

#[test]
fn registration_can_export_private_black_on_white_svg() {
    let (directory, path) = fixture();
    assert!(
        cli(&directory, &["config", "set-db", path.to_str().unwrap()])
            .status
            .success()
    );
    assert!(cli(&directory, &["mobile", "list"]).status.success());
    let identity = directory.path().join("mobile/identity.json");
    let mut state: serde_json::Value =
        serde_json::from_slice(&fs::read(&identity).unwrap()).unwrap();
    let device = "a".repeat(64);
    state["peers"][&device] = serde_json::json!({"label":"Disposable fixture"});
    kpenv::write_private(&identity, &serde_json::to_vec(&state).unwrap()).unwrap();
    let image = directory.path().join("registration.svg");
    let result = cli(
        &directory,
        &[
            "mobile",
            "register",
            "--db",
            "personal",
            "--device",
            &device,
            "--qr-output",
            image.to_str().unwrap(),
        ],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(result.stdout.is_empty());
    let svg = fs::read_to_string(&image).unwrap();
    assert!(svg.contains("http://www.w3.org/2000/svg"));
    assert!(svg.contains("#000000") && svg.contains("#ffffff"));
    assert!(!String::from_utf8_lossy(&result.stderr).contains('█'));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            fs::metadata(image).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}
