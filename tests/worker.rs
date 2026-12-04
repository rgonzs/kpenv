use keepass::{Database, DatabaseKey};
use kpenv::{
    hardening::{DumpProtection, ProcessProtection},
    worker::{INTERNAL_COMMAND, ResolveRequest, WorkerResponse, receive_frame, send_frame},
};
use std::{
    fs,
    process::{Command, Stdio},
};
use tempfile::TempDir;

fn fixture() -> (TempDir, ResolveRequest) {
    let directory = tempfile::tempdir().unwrap();
    let database_path = directory.path().join("test.kdbx");
    let mut database = Database::new();
    {
        let mut root = database.root_mut();
        let mut entry = root.add_entry();
        entry.set_unprotected("Title", "Entry");
        entry.set_unprotected("UserName", "alice");
        entry.set_protected("Password", "worker-secret");
    }
    database
        .save(
            &mut fs::File::create(&database_path).unwrap(),
            DatabaseKey::new().with_password("fixture-password"),
        )
        .unwrap();
    (
        directory,
        ResolveRequest {
            database: database_path,
            key_file: None,
            no_password: false,
            yubikey_slot: None,
            yubikey_serial: None,
            mobile: None,
            references: vec!["kp://Entry".into(), "kp://Entry/username".into()],
        },
    )
}

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_kpenv"));
    command
        .env("KPENV_PASSWORD", "fixture-password")
        .env_remove("KPENV_DB")
        .env_remove("KPENV_KEYFILE")
        .env_remove("KPENV_YUBIKEY_SLOT")
        .env_remove("KPENV_YUBIKEY_SERIAL");
    command
}

#[test]
fn worker_applies_native_protection_and_resolves_a_batch() {
    let (_directory, request) = fixture();
    let mut child = command()
        .arg(INTERNAL_COMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    let WorkerResponse::Ready { protections } = receive_frame(&mut output).unwrap() else {
        panic!("worker was not protected")
    };
    assert_eq!(protections.worker_pid, child.id());
    assert_ne!(protections.worker_pid, std::process::id());
    #[cfg(target_os = "macos")]
    {
        assert_eq!(protections.dumps, DumpProtection::CoreDisabled);
        assert_eq!(protections.process, ProcessProtection::DenyAttach);
    }
    #[cfg(target_os = "linux")]
    {
        assert_eq!(protections.dumps, DumpProtection::CoreDisabled);
        assert_eq!(protections.process, ProcessProtection::NotDumpable);
    }
    #[cfg(windows)]
    {
        assert_eq!(protections.dumps, DumpProtection::WerHeapExcluded);
        assert_eq!(protections.process, ProcessProtection::RestrictedDacl);
    }
    send_frame(&mut input, &request).unwrap();
    drop(input);
    let WorkerResponse::Values { values } = receive_frame(&mut output).unwrap() else {
        panic!("missing values")
    };
    assert_eq!(values["kp://Entry"].as_str(), "worker-secret");
    assert_eq!(values["kp://Entry/username"].as_str(), "alice");
    assert!(child.wait().unwrap().success());
}

#[test]
fn inject_from_stdin_resolves_through_the_worker() {
    use std::io::Write;
    let (_directory, request) = fixture();
    let mut child = command()
        .args(["inject", "--db-path"])
        .arg(&request.database)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    input
        .write_all(b"user={{ kp://Entry/username }} password={{ kp://Entry }}")
        .unwrap();
    drop(input);
    let output = child.wait_with_output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.stdout, b"user=alice password=worker-secret");
}

#[test]
fn invalid_batch_does_not_produce_partial_values_or_replace_output() {
    let (directory, request) = fixture();
    let template = directory.path().join("template");
    let output = directory.path().join("output");
    fs::write(&template, "{{ kp://Entry }} {{ kp://Missing }}").unwrap();
    fs::write(&output, "original").unwrap();
    let result = command()
        .arg("inject")
        .arg("--db-path")
        .arg(&request.database)
        .arg("-i")
        .arg(&template)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    assert!(!result.status.success());
    assert_eq!(fs::read_to_string(output).unwrap(), "original");
    assert!(result.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&result.stderr).contains("worker-secret"));
}

#[cfg(unix)]
fn set_test_limit(command: &mut Command) {
    use std::os::unix::process::CommandExt;
    // Alter only the spawned test process, never the test runner's limits.
    unsafe {
        command.pre_exec(|| {
            let mut limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::getrlimit(libc::RLIMIT_CORE, &mut limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            limit.rlim_cur = limit.rlim_max.min(1024);
            if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

#[cfg(unix)]
#[test]
fn run_does_not_inherit_worker_resource_limits() {
    let (directory, request) = fixture();
    let env_file = directory.path().join("test.env");
    fs::write(&env_file, "PASSWORD=kp://Entry\n").unwrap();
    let mut baseline = Command::new("/bin/sh");
    baseline.args(["-c", "ulimit -c"]);
    set_test_limit(&mut baseline);
    let baseline = baseline.output().unwrap();
    assert!(baseline.status.success());
    let mut run = command();
    run.arg("run")
        .arg("--db-path")
        .arg(&request.database)
        .arg("--env-file")
        .arg(env_file)
        .args([
            "--",
            "/bin/sh",
            "-c",
            "test \"$PASSWORD\" = worker-secret && test -z \"${KPENV_PASSWORD+x}\" && ulimit -c",
        ]);
    set_test_limit(&mut run);
    let result = run.output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert_eq!(result.stdout, baseline.stdout);
}

#[cfg(windows)]
#[test]
fn run_preserves_windows_child_exit_code_and_removes_master_password() {
    let (directory, request) = fixture();
    let env_file = directory.path().join("test.env");
    fs::write(&env_file, "PASSWORD=kp://Entry\n").unwrap();
    let output = command().arg("run").arg("--db-path").arg(&request.database).arg("--env-file").arg(env_file)
        .args(["--", "cmd.exe", "/D", "/C", "if defined KPENV_PASSWORD (exit /b 1) else if not \"%PASSWORD%\"==\"worker-secret\" (exit /b 2) else (exit /b 23)"])
        .output().unwrap();
    assert_eq!(
        output.status.code(),
        Some(23),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

#[test]
fn worker_rejects_oversized_frames() {
    use std::io::Write;
    let mut child = command()
        .arg(INTERNAL_COMMAND)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = child.stdin.take().unwrap();
    let mut output = child.stdout.take().unwrap();
    assert!(matches!(
        receive_frame::<WorkerResponse>(&mut output).unwrap(),
        WorkerResponse::Ready { .. }
    ));
    input.write_all(&u32::MAX.to_be_bytes()).unwrap();
    drop(input);
    let response = receive_frame::<WorkerResponse>(&mut output).unwrap();
    assert!(matches!(response, WorkerResponse::Error { .. }));
    assert!(!child.wait().unwrap().success());
}
