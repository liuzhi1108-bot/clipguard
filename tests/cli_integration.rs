use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Stdio};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_clipguard"))
}

fn temp_vault(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("clipguard_test_{}_{}", std::process::id(), name));
    let _ = fs::remove_dir_all(&dir);
    dir.join("session.json")
}

#[test]
fn cli_mask_unmask_status_clear_end_to_end() {
    let vault = temp_vault("e2e");
    let raw = "ssh root@203.0.113.99 && export GEMINI_API_KEY=AIzaSyTestKey1234567890abcd && cat /Users/bob/.env\n";

    // 1. mask via stdin/stdout
    let mut child = Command::new(bin())
        .args(["mask", "--vault", vault.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn clipguard mask");
    child.stdin.as_mut().unwrap().write_all(raw.as_bytes()).unwrap();
    let out = child.wait_with_output().unwrap();
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let masked = String::from_utf8(out.stdout).unwrap();
    assert!(!masked.contains("203.0.113.99"));
    assert!(!masked.contains("AIzaSyTestKey"));
    assert!(!masked.contains("/Users/bob"));
    assert!(masked.contains("<IP_1>"));
    assert!(masked.contains("<SECRET_1>"));
    assert!(masked.contains("<HOME_1>/.env"));

    // Verify 0600 permissions on Unix
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&vault).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "vault file must be owner-only 0600");
    }

    // 2. status must not leak raw secrets
    let st = Command::new(bin())
        .args(["status", "--vault", vault.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(st.status.success());
    let st_out = String::from_utf8(st.stdout).unwrap();
    assert!(st_out.contains("3 mapping(s)"));
    assert!(!st_out.contains("203.0.113.99"));
    assert!(!st_out.contains("AIzaSyTestKey"));

    // 3. unmask restores exact original text
    let mut child2 = Command::new(bin())
        .args(["unmask", "--vault", vault.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child2.stdin.as_mut().unwrap().write_all(masked.as_bytes()).unwrap();
    let out2 = child2.wait_with_output().unwrap();
    assert!(out2.status.success());
    let restored = String::from_utf8(out2.stdout).unwrap();
    assert_eq!(restored, raw);

    // 4. clear securely removes vault
    let clr = Command::new(bin())
        .args(["clear", "--vault", vault.to_str().unwrap()])
        .output()
        .unwrap();
    assert!(clr.status.success());
    assert!(!vault.exists());
    let _ = fs::remove_dir_all(vault.parent().unwrap());
}

#[test]
fn cli_scan_exit_codes_and_safe_previews() {
    // Dirty input -> exit 1, never prints raw key
    let mut c1 = Command::new(bin())
        .args(["scan", "--extra", "SecretProjectX"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c1.stdin
        .as_mut()
        .unwrap()
        .write_all(b"token=ghp_1234567890abcdefghijklmnop SecretProjectX")
        .unwrap();
    let o1 = c1.wait_with_output().unwrap();
    assert_eq!(o1.status.code(), Some(1));
    let s1 = String::from_utf8(o1.stdout).unwrap();
    assert!(s1.contains("FOUND 2"));
    assert!(!s1.contains("ghp_1234567890abcdefghijklmnop"));
    assert!(!s1.contains("SecretProjectX"));

    // Clean input -> exit 0
    let mut c2 = Command::new(bin())
        .args(["scan"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    c2.stdin
        .as_mut()
        .unwrap()
        .write_all(b"Listening on http://127.0.0.1:8765 (all clear)")
        .unwrap();
    let o2 = c2.wait_with_output().unwrap();
    assert_eq!(o2.status.code(), Some(0));
}

#[test]
fn cli_env_file_mask_and_unmask_with_out_file() {
    let vault = temp_vault("envfile");
    let dir = vault.parent().unwrap().to_path_buf();
    fs::create_dir_all(&dir).unwrap();
    let env_in = dir.join(".env.production");
    let env_masked = dir.join("env.safe");
    let env_restored = dir.join("env.restored");

    let raw = "# app env\nNODE_ENV=production\nPORT=8080\nDATABASE_URL=postgres://app:TopSecret9@198.51.100.10:5432/app\nCUSTOM_HMAC=hmac_live_abcdef987654\n";
    fs::write(&env_in, raw).unwrap();

    let o1 = Command::new(bin())
        .args([
            "mask",
            "--file",
            env_in.to_str().unwrap(),
            "--out",
            env_masked.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(o1.status.success(), "stderr: {}", String::from_utf8_lossy(&o1.stderr));
    let masked_str = fs::read_to_string(&env_masked).unwrap();
    assert!(masked_str.contains("NODE_ENV=production"));
    assert!(masked_str.contains("PORT=8080"));
    assert!(!masked_str.contains("TopSecret9"));
    assert!(!masked_str.contains("198.51.100.10"));
    assert!(!masked_str.contains("hmac_live_abcdef987654"));

    let o2 = Command::new(bin())
        .args([
            "unmask",
            "--file",
            env_masked.to_str().unwrap(),
            "--out",
            env_restored.to_str().unwrap(),
            "--vault",
            vault.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(o2.status.success());
    assert_eq!(fs::read_to_string(&env_restored).unwrap(), raw);
    let _ = fs::remove_dir_all(&dir);
}
