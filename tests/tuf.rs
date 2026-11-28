//! Freshness (charter M2), end to end: a project publishes a TUF repository
//! with `quorum tuf`, users pin its root, and `quorum check` refuses releases
//! that aren't the latest, stale metadata, rollbacks and bad signatures.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    dir: PathBuf,
}

impl Env {
    fn q(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_quorum"))
            .arg("--home")
            .arg(self.dir.join("home"))
            .args(args)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.q(args);
        assert!(
            o.status.success(),
            "{args:?}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    fn p(&self, rel: &str) -> String {
        self.dir.join(rel).to_string_lossy().into_owned()
    }

    fn write(&self, rel: &str, data: &[u8]) -> String {
        let p = self.dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, data).unwrap();
        p.to_string_lossy().into_owned()
    }

    /// Both rebuilders attest `hello-<v>.exe` for release `v`.
    fn rebuild(&self, v: &str) -> String {
        let file = self.write(
            &format!("dl/hello-{v}.exe"),
            format!("MZ hello {v}\n").as_bytes(),
        );
        for who in ["alice", "bob"] {
            let out = self.p(&format!("feed/{v}/{who}/attestation.dsse.json"));
            std::fs::create_dir_all(Path::new(&out).parent().unwrap()).unwrap();
            self.ok(&[
                "attest",
                "--key",
                &self.p(&format!("keys/{who}.pem")),
                "--release",
                v,
                "--out",
                &out,
                &file,
            ]);
        }
        file
    }

    fn release(&self, v: &str, extra: &[&str]) {
        let mut args = vec![
            "tuf".to_string(),
            "release".into(),
            self.p("feed/tuf"),
            "--release".into(),
            v.into(),
            "--targets-key".into(),
            self.p("keys/targets.pem"),
            "--snapshot-key".into(),
            self.p("keys/snapshot.pem"),
            "--timestamp-key".into(),
            self.p("keys/timestamp.pem"),
        ];
        args.extend(extra.iter().map(|s| s.to_string()));
        self.ok(&args.iter().map(String::as_str).collect::<Vec<_>>());
    }

    fn check(&self, file: &str, extra: &[&str]) -> (Option<i32>, String) {
        let mut args = vec!["check", file];
        args.extend(extra);
        let o = self.q(&args);
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        )
    }

    fn snapshot_repo(&self, to: &str) {
        copy_dir(&self.dir.join("feed/tuf"), &self.dir.join(to));
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn copy_dir(from: &Path, to: &Path) {
    let _ = std::fs::remove_dir_all(to);
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn pin_from(init_output: &str) -> String {
    init_output
        .lines()
        .find_map(|l| l.strip_prefix("Users pin it with: --tuf-root-sha256 "))
        .expect("init prints the pin")
        .trim()
        .to_string()
}

/// Project "hello": rebuilders alice and bob, threshold 2, a TUF repo whose
/// latest release is 1.0, and its root pinned.
fn setup(name: &str) -> Env {
    let dir = std::env::temp_dir().join(format!("quorum-tuf-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let env = Env { dir };
    for k in ["root", "targets", "snapshot", "timestamp", "alice", "bob"] {
        env.ok(&["keygen", &env.p(&format!("keys/{k}"))]);
    }
    for who in ["alice", "bob"] {
        let pem = std::fs::read(env.dir.join(format!("keys/{who}.pub.pem"))).unwrap();
        env.write(&format!("feed/builder-keys/{who}.pem"), &pem);
    }
    let init = env.ok(&[
        "tuf",
        "init",
        &env.p("feed/tuf"),
        "--root-key",
        &env.p("keys/root.pem"),
        "--targets-key",
        &env.p("keys/targets.pub.pem"),
        "--snapshot-key",
        &env.p("keys/snapshot.pub.pem"),
        "--timestamp-key",
        &env.p("keys/timestamp.pub.pem"),
    ]);
    env.release("1.0", &[]);
    env.rebuild("1.0");
    env.ok(&[
        "project",
        "add",
        "hello",
        "--feed",
        "in-toto",
        "--source",
        &env.p("feed"),
        "--release-prefix",
        "hello-",
        "--tuf",
        &env.p("feed/tuf"),
        "--tuf-root-sha256",
        &pin_from(&init),
    ]);
    for who in ["alice", "bob"] {
        env.ok(&["trust", "add", who, "--yes"]);
    }
    env.ok(&["trust", "threshold", "2"]);
    env
}

#[test]
fn the_latest_release_passes() {
    let env = setup("latest");
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("latest  1.0 (TUF root v1"), "{out}");
    assert!(out.contains("PASS: 2"), "{out}");
}

#[test]
fn an_older_release_is_outdated_unless_asked_for() {
    let env = setup("outdated");
    let old = env.p("dl/hello-1.0.exe");
    let new = env.rebuild("2.0");
    env.release("2.0", &[]);
    // 1.0 is still genuinely attested by both rebuilders, but no longer current.
    let (code, out) = env.check(&old, &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("FAIL: OUTDATED: 1.0 isn't the latest hello release; 2.0 is"),
        "{out}"
    );
    let (code, out) = env.check(&old, &["--allow-old"]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("OLD RELEASE"), "{out}");
    let (code, out) = env.check(&new, &[]);
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn replaying_old_metadata_is_a_rollback() {
    let env = setup("rollback");
    env.snapshot_repo("old-tuf");
    env.rebuild("2.0");
    env.release("2.0", &[]);
    let (code, _) = env.check(&env.p("dl/hello-2.0.exe"), &[]); // the client sees 2.0
    assert_eq!(code, Some(0));
    // An attacker serves the whole repository as it was at 1.0: every file
    // genuinely signed, and still within its expiry.
    copy_dir(&env.dir.join("old-tuf"), &env.dir.join("feed/tuf"));
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &["--allow-old"]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("ROLLBACK: timestamp v1 offered, but v2 was seen before"),
        "{out}"
    );
}

#[test]
fn expired_metadata_is_refused() {
    let env = setup("frozen");
    env.release("1.0", &["--timestamp-expires", "0s"]);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("FROZEN: timestamp metadata expired"), "{out}");
    // A refresh fixes it.
    env.ok(&[
        "tuf",
        "refresh",
        &env.p("feed/tuf"),
        "--timestamp-key",
        &env.p("keys/timestamp.pem"),
    ]);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn wrong_keys_and_tampering_are_refused() {
    let env = setup("tamper");
    // A timestamp signed with the wrong role's key.
    env.ok(&[
        "tuf",
        "refresh",
        &env.p("feed/tuf"),
        "--timestamp-key",
        &env.p("keys/targets.pem"),
    ]);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("0 valid signature(s) from timestamp keys; 1 needed"),
        "{out}"
    );
    env.ok(&[
        "tuf",
        "refresh",
        &env.p("feed/tuf"),
        "--timestamp-key",
        &env.p("keys/timestamp.pem"),
    ]);
    // release.json edited without re-signing.
    env.write("feed/tuf/targets/release.json", br#"{"release":"9.9"}"#);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("release.json's sha256 doesn't match"), "{out}");
}

#[test]
fn the_root_must_match_its_pin() {
    let env = setup("pin");
    let o = env.q(&[
        "project",
        "add",
        "hello2",
        "--feed",
        "in-toto",
        "--source",
        &env.p("feed"),
        "--tuf",
        &env.p("feed/tuf"),
        "--tuf-root-sha256",
        &"0".repeat(64),
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("its SHA-256 isn't"));
    let list = env.ok(&["project", "list"]);
    assert!(!list.contains("hello2"), "nothing created: {list}");
}

#[test]
fn clients_follow_root_rotation_and_refuse_forged_roots() {
    let env = setup("rotate");
    env.ok(&["keygen", &env.p("keys/root2")]);
    env.ok(&["keygen", &env.p("keys/timestamp2")]);
    // A forged root v2: the real v1 with its version changed, its signatures
    // kept. (`quorum tuf rotate-root` refuses to write such a thing.)
    env.snapshot_repo("before-rotation");
    let mut forged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(env.dir.join("feed/tuf/1.root.json")).unwrap())
            .unwrap();
    forged["signed"]["version"] = 2.into();
    env.write(
        "feed/tuf/2.root.json",
        &serde_json::to_vec(&forged).unwrap(),
    );
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("root v2: not signed by the trusted root's keys"),
        "{out}"
    );

    // The real rotation: new root key and a new timestamp key, signed by old and new.
    copy_dir(&env.dir.join("before-rotation"), &env.dir.join("feed/tuf"));
    env.ok(&[
        "tuf",
        "rotate-root",
        &env.p("feed/tuf"),
        "--old-root-key",
        &env.p("keys/root.pem"),
        "--root-key",
        &env.p("keys/root2.pem"),
        "--timestamp-key",
        &env.p("keys/timestamp2.pub.pem"),
    ]);
    env.ok(&[
        "tuf",
        "refresh",
        &env.p("feed/tuf"),
        "--timestamp-key",
        &env.p("keys/timestamp2.pem"),
    ]);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("TUF root v2"), "{out}");
    // The old timestamp key no longer counts.
    env.ok(&[
        "tuf",
        "refresh",
        &env.p("feed/tuf"),
        "--timestamp-key",
        &env.p("keys/timestamp.pem"),
    ]);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
}
