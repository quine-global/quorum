//! Freshness (charter M2), end to end: a project publishes a TUF repository
//! made with tuftool (awslabs/tough) and refreshed daily with `quorum tuf
//! refresh`; users pin its root, and `quorum check` refuses releases that
//! aren't the latest, stale metadata, rollbacks and bad signatures.
//!
//! Needs tuftool on PATH (or $TUFTOOL): `cargo install --locked tuftool@0.17.0`;
//! `nix develop` has it.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use base64::Engine;

fn tool(name: &str) -> PathBuf {
    let var = name.to_uppercase().replace('-', "_");
    if let Some(p) = std::env::var_os(&var) {
        return p.into();
    }
    std::env::split_paths(&std::env::var_os("PATH").unwrap_or_default())
        .map(|d| d.join(name))
        .find(|p| p.is_file())
        .unwrap_or_else(|| panic!("{name} not found: install it (see tests/tuf.rs) or set ${var}"))
}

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

    fn tuftool(&self, args: &[&str]) -> String {
        let o = Command::new(tool("tuftool")).args(args).output().unwrap();
        assert!(
            o.status.success(),
            "tuftool {args:?}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).into_owned()
    }

    /// tuftool takes Ed25519 keys as DER, not PEM.
    fn der(&self, key: &str) -> String {
        let pem = std::fs::read_to_string(self.dir.join(format!("keys/{key}.pem"))).unwrap();
        let b64: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let der = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .unwrap();
        self.write(&format!("keys/{key}.der"), &der)
    }

    /// The highest version of `role` in the repository so far.
    fn version(&self, role: &str) -> u64 {
        let md = self.dir.join("feed/tuf/metadata");
        if role == "timestamp" {
            return std::fs::read(md.join("timestamp.json"))
                .map(|d| {
                    serde_json::from_slice::<serde_json::Value>(&d).unwrap()["signed"]["version"]
                        .as_u64()
                        .unwrap()
                })
                .unwrap_or(0);
        }
        (1..)
            .take_while(|n| md.join(format!("{n}.{role}.json")).exists())
            .last()
            .unwrap_or(0)
    }

    /// Publishes `v` as the latest release, with tuftool (create, then update),
    /// signed per `root` (a root.json) with the timestamp key `ts`.
    fn release_with(&self, v: &str, root: &str, ts: &str) {
        self.write(
            "release-in/release.json",
            format!(r#"{{"release":"{v}"}}"#).as_bytes(),
        );
        let fresh = !self.dir.join("feed/tuf/metadata").exists();
        let (tv, sv, tsv) = (
            (self.version("targets") + 1).to_string(),
            (self.version("snapshot") + 1).to_string(),
            (self.version("timestamp") + 1).to_string(),
        );
        let md = format!("file://{}", self.p("feed/tuf/metadata"));
        let (rt, kt, ks, kts, inp, out) = (
            self.p(root),
            self.p("keys/targets.der"),
            self.p("keys/snapshot.der"),
            self.p(&format!("keys/{ts}.der")),
            self.p("release-in"),
            self.p("feed/tuf"),
        );
        let mut args = vec![
            if fresh { "create" } else { "update" },
            "--root",
            &rt,
            "-k",
            &kt,
            "-k",
            &ks,
            "-k",
            &kts,
            "--add-targets",
            &inp,
            "--targets-expires",
            "in 12 weeks",
            "--targets-version",
            &tv,
            "--snapshot-expires",
            "in 2 weeks",
            "--snapshot-version",
            &sv,
            "--timestamp-expires",
            "in 1 day",
            "--timestamp-version",
            &tsv,
            "--outdir",
            &out,
        ];
        if !fresh {
            args.extend(["--metadata-url", &md]);
        }
        self.tuftool(&args);
    }

    fn release(&self, v: &str) {
        self.release_with(v, "root.json", "timestamp");
    }

    /// `quorum tuf refresh` with the timestamp key `ts`.
    fn refresh(&self, ts: &str, expires: &str) -> Output {
        self.q(&[
            "tuf",
            "refresh",
            &self.p("feed/tuf/metadata"),
            "--timestamp-key",
            &self.p(&format!("keys/{ts}.pem")),
            "--timestamp-expires",
            expires,
        ])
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

fn sha256(path: &Path) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(std::fs::read(path).unwrap()))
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
    // The root, with tuftool: one key a role, threshold 1.
    let root = env.p("root.json");
    env.tuftool(&["root", "init", &root]);
    env.tuftool(&["root", "expire", &root, "in 52 weeks"]);
    for role in ["root", "targets", "snapshot", "timestamp"] {
        env.tuftool(&["root", "set-threshold", &root, role, "1"]);
        env.tuftool(&[
            "root",
            "add-key",
            &root,
            "-k",
            &env.der(role),
            "--role",
            role,
        ]);
    }
    env.tuftool(&["root", "sign", &root, "-k", &env.p("keys/root.der")]);
    env.release("1.0");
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
        &sha256(&env.dir.join("feed/tuf/metadata/1.root.json")),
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
    env.release("2.0");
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
    env.release("2.0");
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
    assert!(env.refresh("timestamp", "0s").status.success());
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("FROZEN: timestamp metadata expired"), "{out}");
    // The daily refresh fixes it.
    assert!(env.refresh("timestamp", "1d").status.success());
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn wrong_keys_and_tampering_are_refused() {
    let env = setup("tamper");
    // The refresh won't sign with a key the role doesn't have...
    let o = env.refresh("targets", "1d");
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("isn't one of the root's timestamp keys"));
    // ...and the client refuses a timestamp changed after signing.
    let ts = env.dir.join("feed/tuf/metadata/timestamp.json");
    let mut t: serde_json::Value = serde_json::from_slice(&std::fs::read(&ts).unwrap()).unwrap();
    t["signed"]["expires"] = "2099-01-01T00:00:00Z".into();
    std::fs::write(&ts, serde_json::to_vec(&t).unwrap()).unwrap();
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("0 valid signature(s) from timestamp keys; 1 needed"),
        "{out}"
    );
    assert!(env.refresh("timestamp", "1d").status.success());
    // release.json edited without re-signing.
    for e in std::fs::read_dir(env.dir.join("feed/tuf/targets")).unwrap() {
        std::fs::write(e.unwrap().path(), br#"{"release":"9.9"}"#).unwrap();
    }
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
    // A forged root v2: the real v1 with its version changed, its signatures kept.
    env.snapshot_repo("before-rotation");
    let md = env.dir.join("feed/tuf/metadata");
    let mut forged: serde_json::Value =
        serde_json::from_slice(&std::fs::read(md.join("1.root.json")).unwrap()).unwrap();
    forged["signed"]["version"] = 2.into();
    std::fs::write(md.join("2.root.json"), serde_json::to_vec(&forged).unwrap()).unwrap();
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("root v2: not signed by the trusted root's keys"),
        "{out}"
    );

    // The real rotation, with tuftool: root v2 with a new root key and a new
    // timestamp key, signed by the new root key and cross-signed by the old.
    copy_dir(&env.dir.join("before-rotation"), &env.dir.join("feed/tuf"));
    let keyid = |role: &str| -> String {
        let r: serde_json::Value =
            serde_json::from_slice(&std::fs::read(env.dir.join("root.json")).unwrap()).unwrap();
        r["signed"]["roles"][role]["keyids"][0]
            .as_str()
            .unwrap()
            .to_string()
    };
    let (old_root, old_ts) = (keyid("root"), keyid("timestamp"));
    let root2 = env.p("root2.json");
    std::fs::copy(env.dir.join("root.json"), &root2).unwrap();
    env.tuftool(&["root", "bump-version", &root2]);
    env.tuftool(&[
        "root",
        "add-key",
        &root2,
        "-k",
        &env.der("root2"),
        "--role",
        "root",
    ]);
    env.tuftool(&[
        "root",
        "add-key",
        &root2,
        "-k",
        &env.der("timestamp2"),
        "--role",
        "timestamp",
    ]);
    env.tuftool(&["root", "remove-key", &root2, &old_root, "root"]);
    env.tuftool(&["root", "remove-key", &root2, &old_ts, "timestamp"]);
    env.tuftool(&["root", "sign", &root2, "-k", &env.p("keys/root2.der")]);
    env.tuftool(&[
        "root",
        "sign",
        &root2,
        "-k",
        &env.p("keys/root.der"),
        "--cross-sign",
        &env.p("root.json"),
    ]);
    // tuftool's way to move a repository to a new root.
    let (tv, sv, tsv) = (
        (env.version("targets") + 1).to_string(),
        (env.version("snapshot") + 1).to_string(),
        (env.version("timestamp") + 1).to_string(),
    );
    env.tuftool(&[
        "transfer-metadata",
        "--current-root",
        &env.p("root.json"),
        "--new-root",
        &root2,
        "-k",
        &env.p("keys/targets.der"),
        "-k",
        &env.p("keys/snapshot.der"),
        "-k",
        &env.p("keys/timestamp2.der"),
        "--metadata-url",
        &format!("file://{}", env.p("feed/tuf/metadata")),
        "--targets-url",
        &format!("file://{}", env.p("feed/tuf/targets")),
        "--targets-expires",
        "in 12 weeks",
        "--targets-version",
        &tv,
        "--snapshot-expires",
        "in 2 weeks",
        "--snapshot-version",
        &sv,
        "--timestamp-expires",
        "in 1 day",
        "--timestamp-version",
        &tsv,
        "--outdir",
        &env.p("feed/tuf"),
    ]);
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(0), "{out}");
    assert!(out.contains("TUF root v2"), "{out}");
    // The old timestamp key no longer counts.
    assert!(!env.refresh("timestamp", "1d").status.success());
    assert!(env.refresh("timestamp2", "1d").status.success());
    let (code, out) = env.check(&env.p("dl/hello-1.0.exe"), &[]);
    assert_eq!(code, Some(0), "{out}");
}
