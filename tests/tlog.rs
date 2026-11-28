//! Transparency (charter M3), end to end: a log of attestations with
//! witnesses; checks count only logged attestations, refuse rewritten
//! history and uncosigned checkpoints; the monitor finds equivocation.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Env {
    dir: PathBuf,
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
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

    fn attest(&self, who: &str, files: &[&str]) {
        let out = self.p(&format!("feed/1.0/{who}/attestation.dsse.json"));
        std::fs::create_dir_all(Path::new(&out).parent().unwrap()).unwrap();
        let key = self.p(&format!("keys/{who}.pem"));
        let mut args = vec!["attest", "--key", &key, "--release", "1.0", "--out", &out];
        args.extend(files);
        self.ok(&args);
    }

    fn log_add(&self, log: &str, who: &str) -> String {
        self.ok(&[
            "log",
            "add",
            &self.p(log),
            "--key",
            &self.p("keys/log.pem"),
            "--rebuilder",
            who,
            "--release",
            "1.0",
            &self.p(&format!("feed/1.0/{who}/attestation.dsse.json")),
        ])
    }

    /// Both witnesses check `log` and cosign it; their lines are attached.
    fn witness(&self, log: &str) -> Result<(), String> {
        let lk = self.vkey("log");
        for w in ["w1", "w2"] {
            let o = self.q(&[
                "log",
                "witness",
                &self.p(log),
                "--log-key",
                &lk,
                "--name",
                w,
                "--key",
                &self.p(&format!("keys/{w}.pem")),
                "--state",
                &self.p(&format!("witness-state/{w}-{}.json", log.replace('/', "_"))),
                "--out",
                &self.p(&format!("cosig-{w}")),
            ]);
            if !o.status.success() {
                return Err(String::from_utf8_lossy(&o.stderr).into_owned());
            }
        }
        self.ok(&[
            "log",
            "attach",
            &self.p(log),
            &self.p("cosig-w1"),
            &self.p("cosig-w2"),
        ]);
        Ok(())
    }

    fn vkey(&self, who: &str) -> String {
        let mut args = vec!["log", "vkey"];
        let key = self.p(&format!("keys/{who}.pem"));
        args.extend(["--key", &key, "--name"]);
        let name = if who == "log" {
            "example.org/hello-log".to_string()
        } else {
            who.to_string()
        };
        args.push(&name);
        if who != "log" {
            args.push("--witness");
        }
        self.ok(&args).trim().to_string()
    }

    fn check(&self) -> (Option<i32>, String) {
        let o = self.q(&["check", &self.p("dl/hello-1.0.exe")]);
        (
            o.status.code(),
            String::from_utf8_lossy(&o.stdout).into_owned(),
        )
    }
}

/// Project "hello" (alice, bob; threshold 2), a log holding both
/// attestations, cosigned by witnesses w1 and w2, both of which the user pins.
fn setup(name: &str) -> Env {
    let dir = std::env::temp_dir().join(format!("quorum-tlog-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let env = Env { dir };
    for k in ["alice", "bob", "log", "w1", "w2"] {
        env.ok(&["keygen", &env.p(&format!("keys/{k}"))]);
    }
    for who in ["alice", "bob"] {
        let pem = std::fs::read(env.dir.join(format!("keys/{who}.pub.pem"))).unwrap();
        env.write(&format!("feed/builder-keys/{who}.pem"), &pem);
    }
    let file = env.write("dl/hello-1.0.exe", b"MZ hello 1.0\n");
    env.attest("alice", &[&file]);
    env.attest("bob", &[&file]);
    env.ok(&[
        "log",
        "init",
        &env.p("log"),
        "--key",
        &env.p("keys/log.pem"),
        "--origin",
        "example.org/hello-log",
    ]);
    env.log_add("log", "alice");
    env.log_add("log", "bob");
    env.witness("log").unwrap();
    let (lk, w1, w2) = (env.vkey("log"), env.vkey("w1"), env.vkey("w2"));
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
        "--log",
        &env.p("log"),
        "--log-key",
        &lk,
        "--witness",
        &w1,
        "--witness",
        &w2,
    ]);
    for who in ["alice", "bob"] {
        env.ok(&["trust", "add", who, "--yes"]);
    }
    env.ok(&["trust", "threshold", "2"]);
    env
}

#[test]
fn logged_and_cosigned_passes() {
    let env = setup("pass");
    let (code, out) = env.check();
    assert_eq!(code, Some(0), "{out}");
    assert!(
        out.contains("log     example.org/hello-log: 2 entries, cosigned by w1, w2"),
        "{out}"
    );
}

#[test]
fn an_unlogged_attestation_doesnt_count() {
    let env = setup("unlogged");
    // bob signs a new attestation (another file listed too) without logging it.
    let extra = env.write("dl/notes.txt", b"notes\n");
    env.attest("bob", &[&env.p("dl/hello-1.0.exe"), &extra]);
    let (code, out) = env.check();
    assert_eq!(code, Some(1), "{out}");
    let bob = out
        .lines()
        .find(|l| l.trim_start().starts_with("bob"))
        .unwrap();
    assert!(bob.contains("NOT LOGGED"), "{out}");
}

#[test]
fn a_checkpoint_without_the_witnesses_is_refused() {
    let env = setup("uncosigned");
    let extra = env.write("dl/notes.txt", b"notes\n");
    env.attest("bob", &[&env.p("dl/hello-1.0.exe"), &extra]);
    env.log_add("log", "bob"); // a new checkpoint, not cosigned yet
    let (code, out) = env.check();
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("cosigned by 0 of the witnesses you pinned; 2 needed"),
        "{out}"
    );
    env.witness("log").unwrap();
    let (code, out) = env.check();
    assert_eq!(code, Some(0), "{out}");
}

#[test]
fn rewritten_history_is_a_fork() {
    let env = setup("fork");
    assert_eq!(env.check().0, Some(0)); // the client has seen 2 entries
    // The operator rebuilds the log with bob first, then alice: the same
    // entries, another history. Witnesses who kept state refuse it...
    env.ok(&[
        "log",
        "init",
        &env.p("log2"),
        "--key",
        &env.p("keys/log.pem"),
        "--origin",
        "example.org/hello-log",
    ]);
    env.log_add("log2", "bob");
    env.log_add("log2", "alice");
    std::fs::remove_dir_all(env.dir.join("log")).unwrap();
    std::fs::rename(env.dir.join("log2"), env.dir.join("log")).unwrap();
    let err = env.witness("log").unwrap_err();
    assert!(err.contains("FORK"), "{err}");
    // ...and even with witnesses that would cosign it (new ones, or colluding),
    // the client remembers what it saw.
    std::fs::remove_dir_all(env.dir.join("witness-state")).unwrap();
    env.witness("log").unwrap();
    let (code, out) = env.check();
    assert_eq!(code, Some(1), "{out}");
    assert!(
        out.contains("FORK: the log's first 2 entries aren't the ones you saw before"),
        "{out}"
    );
}

#[test]
fn leaves_that_dont_match_the_signed_root_are_refused() {
    let env = setup("leaves");
    let mut leaves = std::fs::read(env.dir.join("log/leaves")).unwrap();
    leaves[0] ^= 1;
    std::fs::write(env.dir.join("log/leaves"), leaves).unwrap();
    let (code, out) = env.check();
    assert_eq!(code, Some(1), "{out}");
    assert!(out.contains("don't add up to its signed root"), "{out}");
}

#[test]
fn the_monitor_finds_equivocation() {
    let env = setup("monitor");
    let s = env.ok(&["log", "monitor"]);
    assert!(s.contains("OK: no conflicting hashes"), "{s}");
    // alice also signs a different hello-1.0.exe for some audience, and it's logged.
    let evil = env.write("evil/hello-1.0.exe", b"MZ hello 1.0, special edition\n");
    env.attest("alice", &[&evil]);
    env.log_add("log", "alice");
    env.witness("log").unwrap();
    let o = env.q(&["log", "monitor"]);
    let s = String::from_utf8_lossy(&o.stdout);
    assert_eq!(o.status.code(), Some(1), "{s}");
    assert!(
        s.contains("EQUIVOCATION: alice signed 2 different hashes for 1.0/hello-1.0.exe"),
        "{s}"
    );
    assert!(s.contains("DISAGREEMENT: 1.0/hello-1.0.exe"), "{s}");
}

#[test]
fn role_keys_cant_be_swapped() {
    let env = setup("roles");
    let o = env.q(&[
        "project",
        "add",
        "hello2",
        "--feed",
        "in-toto",
        "--source",
        &env.p("feed"),
        "--log",
        &env.p("log"),
        "--log-key",
        &env.vkey("w1"),
    ]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("is a witness key"));
}
