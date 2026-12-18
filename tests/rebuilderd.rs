//! End-to-end, offline: the quorum binary against rebuilderd instances served
//! here, one speaking the v1 API and one only v0 (as reproducible.archlinux.org
//! does), each signing in-toto links with its own Ed25519 key.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};

use ed25519_dalek::pkcs8::{EncodePublicKey, spki::der::pem::LineEnding};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PKG: &str = "hello-1.0-1-x86_64.pkg.tar.zst";
const BODY: &[u8] = b"a package\n";

type Routes = Arc<Mutex<HashMap<String, Vec<u8>>>>;

/// Serves `routes` (path and query → body; anything else is a 404) until the test ends.
fn serve(routes: Routes) -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = l.local_addr().unwrap();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            let mut r = BufReader::new(s.try_clone().unwrap());
            let mut line = String::new();
            r.read_line(&mut line).unwrap();
            let path = line.split(' ').nth(1).unwrap_or("").to_string();
            loop {
                let mut h = String::new();
                if r.read_line(&mut h).unwrap() <= 2 {
                    break;
                }
            }
            let body = routes.lock().unwrap().get(&path).cloned();
            let (status, body) = match body {
                Some(b) => ("200 OK", b),
                None => ("404 Not Found", b"not found".to_vec()),
            };
            let _ = write!(
                s,
                "HTTP/1.1 {status}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = s.write_all(&body);
        }
    });
    format!("http://{addr}")
}

/// A rebuilderd instance: its key, and the links it signs.
struct Instance {
    key: SigningKey,
    url: String,
    routes: Routes,
    v1: bool,
}

impl Instance {
    fn new(seed: u8, v1: bool) -> Self {
        let routes: Routes = Arc::default();
        let url = serve(routes.clone());
        let key = SigningKey::from_bytes(&[seed; 32]);
        let pem = key
            .verifying_key()
            .to_public_key_pem(LineEnding::CRLF)
            .unwrap();
        let keys = serde_json::to_vec(&json!({"current": [pem]})).unwrap();
        let at = if v1 {
            "/api/v1/meta/public-keys"
        } else {
            "/api/v0/public-keys"
        };
        routes.lock().unwrap().insert(at.into(), keys);
        Instance {
            key,
            url,
            routes,
            v1,
        }
    }

    /// A link, signed with `by`, saying `file` rebuilt to `sha256`.
    fn link(by: &SigningKey, file: &str, sha256: &str) -> Vec<u8> {
        let digests = json!({"sha256": sha256, "sha512": "00"});
        let signed = json!({
            "_type": "link", "name": format!("rebuild {file}"),
            "materials": {file: digests}, "products": {file: digests},
            "environment": null, "byproducts": {}, "command": [],
        });
        // serde_json's maps are sorted and its output compact: canonical, for these values.
        let sig = by.sign(&serde_json::to_vec(&signed).unwrap());
        let keyid = hex::encode(Sha256::digest(by.verifying_key().as_bytes()));
        serde_json::to_vec(&json!({
            "signatures": [{"keyid": keyid, "sig": hex::encode(sig.to_bytes())}],
            "signed": signed,
        }))
        .unwrap()
    }

    /// Knows nothing of package `name`: an empty list, as rebuilderd answers.
    fn publish_none(&self, name: &str) {
        let (path, body) = if self.v1 {
            (
                format!("/api/v1/packages/binary?name={name}&distribution=archlinux&limit=1000"),
                json!({"total": 0, "records": []}),
            )
        } else {
            (
                format!("/api/v0/pkgs/list?name={name}&distro=archlinux"),
                json!([]),
            )
        };
        self.routes
            .lock()
            .unwrap()
            .insert(path, serde_json::to_vec(&body).unwrap());
    }

    /// Lists `file` with `status`, and `link` as its attestation if any.
    fn publish(&self, file: &str, status: &str, link: Option<Vec<u8>>) {
        let name = file.split('-').next().unwrap();
        let mut r = self.routes.lock().unwrap();
        let url = format!("https://mirror.example/{file}");
        if self.v1 {
            let rec = json!({
                "url": url, "status": status, "build_id": 7, "artifact_id": 9,
                "attestation_log_id": if link.is_some() { json!(3) } else { Value::Null },
            });
            r.insert(
                format!("/api/v1/packages/binary?name={name}&distribution=archlinux&limit=1000"),
                serde_json::to_vec(&json!({"total": 1, "records": [rec]})).unwrap(),
            );
            if let Some(l) = link {
                r.insert("/api/v1/builds/7/artifacts/9/attestation".into(), l);
            }
        } else {
            let rec = json!({
                "artifact_url": url, "status": status, "build_id": 7,
                "has_attestation": link.is_some(),
            });
            r.insert(
                format!("/api/v0/pkgs/list?name={name}&distro=archlinux"),
                serde_json::to_vec(&json!([rec])).unwrap(),
            );
            if let Some(l) = link {
                r.insert("/api/v0/builds/7/attestation".into(), l);
            }
        }
    }
}

struct Env {
    dir: PathBuf,
    alpha: Instance,
    beta: Instance,
}

impl Env {
    /// alpha (v1) and beta (v0), both reproducing PKG, pinned, threshold 2.
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("quorum-rbd-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("dl")).unwrap();
        std::fs::write(dir.join("dl").join(PKG), BODY).unwrap();
        let hash = hex::encode(Sha256::digest(BODY));
        let (alpha, beta) = (Instance::new(1, true), Instance::new(2, false));
        for i in [&alpha, &beta] {
            i.publish(PKG, "GOOD", Some(Instance::link(&i.key, PKG, &hash)));
        }
        let env = Env { dir, alpha, beta };
        env.ok(&["project", "add", "arch", "--preset", "archlinux"]);
        env.ok(&[
            "trust",
            "-p",
            "arch",
            "add",
            "alpha",
            "--url",
            &env.alpha.url,
            "--yes",
        ]);
        env.ok(&[
            "trust",
            "-p",
            "arch",
            "add",
            "beta",
            "--url",
            &env.beta.url,
            "--yes",
        ]);
        env.ok(&["trust", "-p", "arch", "threshold", "2"]);
        env
    }

    fn q(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_quorum"))
            .arg("--home")
            .arg(self.dir.join("home"))
            .args(args)
            .current_dir(&self.dir)
            .output()
            .unwrap()
    }

    fn ok(&self, args: &[&str]) -> String {
        let o = self.q(args);
        assert!(o.status.success(), "{args:?}: {}", out(&o));
        out(&o)
    }

    fn check(&self, file: &str) -> (Option<i32>, String) {
        let o = self.q(&[
            "check",
            "-p",
            "arch",
            &self.dir.join(file).to_string_lossy(),
        ]);
        (o.status.code(), out(&o))
    }
}

fn out(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn line<'a>(s: &'a str, who: &str) -> &'a str {
    s.lines()
        .find(|l| l.trim_start().starts_with(who))
        .unwrap_or_else(|| panic!("no line for {who}:\n{s}"))
}

#[test]
fn two_instances_v1_and_v0_pass() {
    let env = Env::new("pass");
    let (code, s) = env.check(&format!("dl/{PKG}"));
    assert_eq!(code, Some(0), "{s}");
    assert!(
        line(&s, "alpha").contains("OK") && line(&s, "beta").contains("OK"),
        "{s}"
    );
    assert!(s.contains("PASS: 2 pinned rebuilder(s)"), "{s}");
}

#[test]
fn a_changed_package_is_a_mismatch() {
    let env = Env::new("mismatch");
    std::fs::create_dir_all(env.dir.join("evil")).unwrap();
    std::fs::write(env.dir.join("evil").join(PKG), b"a package, with extras\n").unwrap();
    let (code, s) = env.check(&format!("evil/{PKG}"));
    assert_eq!(code, Some(1), "{s}");
    assert!(
        line(&s, "alpha").contains("MISMATCH") && line(&s, "beta").contains("MISMATCH"),
        "{s}"
    );
}

#[test]
fn a_link_signed_by_another_key_or_unsigned_rebuild_doesnt_count() {
    let env = Env::new("forged");
    let hash = hex::encode(Sha256::digest(BODY));
    // beta serves alpha's signature: not beta's word.
    env.beta.publish(
        PKG,
        "GOOD",
        Some(Instance::link(&env.alpha.key, PKG, &hash)),
    );
    let (code, s) = env.check(&format!("dl/{PKG}"));
    assert_eq!(code, Some(1), "{s}");
    assert!(line(&s, "beta").contains("BAD SIGNATURE"), "{s}");

    // alpha failed to reproduce it: reported, no vote either way.
    env.alpha.publish(PKG, "BAD", None);
    let (_, s) = env.check(&format!("dl/{PKG}"));
    assert!(
        line(&s, "alpha").contains("NOT REPRODUCED") && line(&s, "alpha").contains("BAD"),
        "{s}"
    );
    assert!(!s.contains("DIFFERENT hash"), "{s}");
}

#[test]
fn unknown_packages_and_pinning_need_an_instance() {
    let env = Env::new("unknown");
    std::fs::write(env.dir.join("dl/other-2.0-1-x86_64.pkg.tar.zst"), BODY).unwrap();
    env.alpha.publish_none("other");
    env.beta.publish_none("other");
    let (_, s) = env.check("dl/other-2.0-1-x86_64.pkg.tar.zst");
    assert!(
        line(&s, "alpha").contains("NO ATTESTATION") && line(&s, "beta").contains("NO ATTESTATION"),
        "{s}"
    );

    let o = env.q(&["trust", "-p", "arch", "add", "gamma", "--yes"]);
    assert!(
        !o.status.success() && out(&o).contains("--url"),
        "{}",
        out(&o)
    );
    // The same instance key under a second name: one key, one vote.
    let o = env.q(&[
        "trust",
        "-p",
        "arch",
        "add",
        "alpha2",
        "--url",
        &env.alpha.url,
        "--yes",
    ]);
    assert!(out(&o).contains("can only count once"), "{}", out(&o));
}
