//! Freshness through TUF (<https://theupdateframework.github.io/specification/latest/>).
//!
//! A project's TUF repository signs one target, `release.json`
//! (`{"release": "2.0"}`): which release is the latest. The client follows
//! the specification's update workflow (section 5): it walks the root chain
//! from the root the user pinned (rotation), refuses expired metadata (freeze
//! attacks) and versions lower than ones it has seen (rollback), checks every
//! role's threshold, and checks lengths and hashes along the way. So a
//! correctly attested but older release can't be passed off as current.
//!
//! Layout (consistent snapshots supported when reading, not written):
//!   <N>.root.json  timestamp.json  snapshot.json  targets.json  targets/release.json
//!
//! Keys: `ed25519` (hex public key) and `ecdsa`/`ecdsa-sha2-nistp256` (PEM),
//! signatures in hex, as securesystemslib writes them.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;
use std::time::SystemTime;

use anyhow::{Context, Result, anyhow, bail};
use ed25519_dalek::pkcs8::{DecodePrivateKey, DecodePublicKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

use crate::cjson;
use crate::keyring::PubKey;
use crate::source::Source;
use crate::time;

pub const SPEC_VERSION: &str = "1.0.31";
/// Root versions to walk at most in one update.
const MAX_ROOT_ROTATIONS: u64 = 1024;
pub const RELEASE_TARGET: &str = "release.json";

// ── metadata and signatures ─────────────────────────────────────────────────

struct Meta {
    signed: Value,
    /// (keyid, signature bytes)
    sigs: Vec<(String, Vec<u8>)>,
}

fn parse(bytes: &[u8], typ: &str) -> Result<Meta> {
    let v: Value =
        serde_json::from_slice(bytes).with_context(|| format!("{typ} metadata isn't JSON"))?;
    let signed = v
        .get("signed")
        .cloned()
        .with_context(|| format!("{typ} metadata has no \"signed\""))?;
    let got = signed["_type"].as_str().unwrap_or("");
    if got != typ {
        bail!("expected {typ} metadata, got {got:?}");
    }
    let sigs = v["signatures"]
        .as_array()
        .with_context(|| format!("{typ} metadata has no signatures"))?
        .iter()
        .filter_map(|s| {
            Some((
                s["keyid"].as_str()?.to_string(),
                hex::decode(s["sig"].as_str()?).ok()?,
            ))
        })
        .collect();
    Ok(Meta { signed, sigs })
}

impl Meta {
    fn version(&self) -> Result<u64> {
        self.signed["version"]
            .as_u64()
            .context("metadata without a version")
    }

    fn expires(&self) -> Result<SystemTime> {
        time::parse(
            self.signed["expires"]
                .as_str()
                .context("metadata without an expiry")?,
        )
    }

    fn check_fresh(&self, typ: &str, now: SystemTime) -> Result<()> {
        let exp = self.expires()?;
        if exp <= now {
            bail!(
                "FROZEN: {typ} metadata expired {}: the server may be replaying old data, \
                 or the project hasn't refreshed it",
                time::format(exp)
            );
        }
        Ok(())
    }
}

/// A key as it appears in root metadata.
fn tuf_key(v: &Value) -> Result<PubKey> {
    let typ = v["keytype"].as_str().unwrap_or("");
    let scheme = v["scheme"].as_str().unwrap_or("");
    let public = v["keyval"]["public"]
        .as_str()
        .context("key without keyval.public")?;
    match (typ, scheme) {
        ("ed25519", "ed25519") => {
            let bytes: [u8; 32] = hex::decode(public)?
                .try_into()
                .map_err(|_| anyhow!("Ed25519 public key isn't 32 bytes"))?;
            Ok(PubKey::Ed25519(ed25519_dalek::VerifyingKey::from_bytes(
                &bytes,
            )?))
        }
        ("ecdsa" | "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256") => Ok(PubKey::P256(
            p256::ecdsa::VerifyingKey::from_public_key_pem(public)
                .context("bad ECDSA P-256 key")?,
        )),
        _ => bail!("unsupported key type {typ:?} / scheme {scheme:?}"),
    }
}

fn verify_sig(key: &PubKey, msg: &[u8], sig: &[u8]) -> bool {
    match key {
        PubKey::Ed25519(k) => ed25519_dalek::Signature::from_slice(sig)
            .map(|s| k.verify_strict(msg, &s).is_ok())
            .unwrap_or(false),
        PubKey::P256(k) => {
            use p256::ecdsa::signature::Verifier;
            p256::ecdsa::Signature::from_der(sig)
                .or_else(|_| p256::ecdsa::Signature::from_slice(sig))
                .map(|s| k.verify(msg, &s).is_ok())
                .unwrap_or(false)
        }
        PubKey::Pgp(_) => false,
    }
}

/// Checks that `meta` is signed by at least `role`'s threshold of `root`'s
/// keys for it. A key counts once, however many key IDs it is listed under.
fn verify_role(meta: &Meta, root: &Value, role: &str) -> Result<()> {
    let r = &root["roles"][role];
    let threshold = r["threshold"]
        .as_u64()
        .with_context(|| format!("root has no {role} threshold"))?;
    if threshold == 0 {
        bail!("{role} threshold is 0");
    }
    let keyids: Vec<&str> = r["keyids"]
        .as_array()
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default();
    let msg = cjson::encode(&meta.signed)?;
    let mut counted: HashSet<String> = HashSet::new();
    for (keyid, sig) in &meta.sigs {
        if !keyids.contains(&keyid.as_str()) {
            continue;
        }
        let Ok(key) = tuf_key(&root["keys"][keyid.as_str()]) else {
            continue;
        };
        if verify_sig(&key, &msg, sig) {
            counted.insert(key.fingerprint());
        }
    }
    if (counted.len() as u64) < threshold {
        bail!(
            "{} metadata has {} valid signature(s) from {role} keys; {threshold} needed",
            meta.signed["_type"].as_str().unwrap_or(role),
            counted.len()
        );
    }
    Ok(())
}

/// Checks `length` and any `hashes` (sha256, sha512) that `info` lists for `data`.
fn check_hashes(data: &[u8], info: &Value, what: &str) -> Result<()> {
    if let Some(len) = info.get("length").and_then(Value::as_u64)
        && data.len() as u64 != len
    {
        bail!("{what} is {} bytes; the metadata says {len}", data.len());
    }
    if let Some(hashes) = info.get("hashes").and_then(Value::as_object) {
        let mut known = 0;
        for (alg, want) in hashes {
            let got = match alg.as_str() {
                "sha256" => hex::encode(Sha256::digest(data)),
                "sha512" => hex::encode(Sha512::digest(data)),
                _ => continue,
            };
            known += 1;
            if !want.as_str().is_some_and(|w| w.eq_ignore_ascii_case(&got)) {
                bail!("{what}'s {alg} doesn't match the metadata");
            }
        }
        if known == 0 {
            bail!("{what}: no hash algorithm we know (sha256, sha512)");
        }
    }
    Ok(())
}

// ── the client ──────────────────────────────────────────────────────────────

pub struct Fresh {
    pub latest: String,
    pub root_version: u64,
    pub timestamp_expires: SystemTime,
}

fn read_local(dir: &Path, name: &str, typ: &str) -> Result<Option<Meta>> {
    match fs::read(dir.join(name)) {
        Ok(b) => Ok(Some(
            parse(&b, typ).with_context(|| format!("the trusted {name}"))?,
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e.into()),
    }
}

fn save(dir: &Path, name: &str, data: &[u8]) -> Result<()> {
    let tmp = dir.join(format!("{name}.tmp"));
    fs::write(&tmp, data)?;
    fs::rename(&tmp, dir.join(name))?;
    Ok(())
}

/// SHA-256 of a root file: what users pin.
pub fn root_pin(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Pins `data` as the project's trusted root, after checking it's a root
/// signed by its own threshold.
pub fn pin_root(dir: &Path, data: &[u8]) -> Result<u64> {
    let root = parse(data, "root")?;
    verify_role(&root, &root.signed, "root")
        .context("the root isn't signed by its own root keys")?;
    fs::create_dir_all(dir)?;
    for f in ["timestamp.json", "snapshot.json", "targets.json"] {
        let _ = fs::remove_file(dir.join(f));
    }
    save(dir, "root.json", data)?;
    root.version()
}

/// Updates the trusted metadata in `dir` from `src`, and returns the latest release.
pub fn update(dir: &Path, src: &Source, now: SystemTime) -> Result<Fresh> {
    // 5.2, 5.3: the root chain.
    let mut root = read_local(dir, "root.json", "root")?.context("no pinned TUF root")?;
    let first_version = root.version()?;
    loop {
        let next = root.version()? + 1;
        if next > first_version + MAX_ROOT_ROTATIONS {
            bail!("more than {MAX_ROOT_ROTATIONS} root versions in one update");
        }
        let Some(data) = src.get(&format!("{next}.root.json"))? else {
            break;
        };
        let new = parse(&data, "root")?;
        verify_role(&new, &root.signed, "root")
            .with_context(|| format!("root v{next}: not signed by the trusted root's keys"))?;
        verify_role(&new, &new.signed, "root")
            .with_context(|| format!("root v{next}: not signed by its own keys"))?;
        if new.version()? != next {
            bail!("{next}.root.json says it's version {}", new.version()?);
        }
        // 5.3.11: new timestamp or snapshot keys: what we hold no longer counts.
        let rotated = ["timestamp", "snapshot"]
            .iter()
            .any(|r| new.signed["roles"][r]["keyids"] != root.signed["roles"][r]["keyids"]);
        if rotated {
            let _ = fs::remove_file(dir.join("timestamp.json"));
            let _ = fs::remove_file(dir.join("snapshot.json"));
        }
        save(dir, "root.json", &data)?;
        root = new;
    }
    root.check_fresh("root", now)?;
    let consistent = root.signed["consistent_snapshot"]
        .as_bool()
        .unwrap_or(false);

    // 5.4: timestamp.
    let data = src
        .get("timestamp.json")?
        .context("the project serves no timestamp.json")?;
    let mut ts = parse(&data, "timestamp")?;
    verify_role(&ts, &root.signed, "timestamp")?;
    let snap_info = |m: &Meta| m.signed["meta"]["snapshot.json"].clone();
    if let Some(old) = read_local(dir, "timestamp.json", "timestamp")? {
        let (nv, ov) = (ts.version()?, old.version()?);
        if nv < ov {
            bail!("ROLLBACK: timestamp v{nv} offered, but v{ov} was seen before");
        }
        let (ns, os) = (
            snap_info(&ts)["version"].as_u64(),
            snap_info(&old)["version"].as_u64(),
        );
        if ns < os {
            bail!("ROLLBACK: timestamp points at snapshot v{ns:?}, but v{os:?} was seen before");
        }
        if nv == ov {
            ts = old; // nothing new
        } else {
            save(dir, "timestamp.json", &data)?;
        }
    } else {
        save(dir, "timestamp.json", &data)?;
    }
    ts.check_fresh("timestamp", now)?;

    // 5.5: snapshot.
    let sinfo = snap_info(&ts);
    let sv = sinfo["version"]
        .as_u64()
        .context("timestamp without a snapshot version")?;
    let path = if consistent {
        format!("{sv}.snapshot.json")
    } else {
        "snapshot.json".into()
    };
    let data = src
        .get(&path)?
        .with_context(|| format!("the project serves no {path}"))?;
    check_hashes(&data, &sinfo, "snapshot.json")?;
    let snap = parse(&data, "snapshot")?;
    verify_role(&snap, &root.signed, "snapshot")?;
    if snap.version()? != sv {
        bail!("snapshot is v{}, the timestamp says v{sv}", snap.version()?);
    }
    if let Some(old) = read_local(dir, "snapshot.json", "snapshot")?
        && let Some(files) = old.signed["meta"].as_object()
    {
        for (name, info) in files {
            let was = info["version"].as_u64().unwrap_or(0);
            match snap.signed["meta"][name]["version"].as_u64() {
                None => bail!("ROLLBACK: snapshot dropped {name}"),
                Some(v) if v < was => {
                    bail!("ROLLBACK: {name} v{v} offered, but v{was} was seen before")
                }
                _ => {}
            }
        }
    }
    snap.check_fresh("snapshot", now)?;
    save(dir, "snapshot.json", &data)?;

    // 5.6: targets (top level only; delegations aren't supported).
    let tinfo = snap.signed["meta"]["targets.json"].clone();
    let tv = tinfo["version"]
        .as_u64()
        .context("snapshot without a targets version")?;
    let path = if consistent {
        format!("{tv}.targets.json")
    } else {
        "targets.json".into()
    };
    let data = src
        .get(&path)?
        .with_context(|| format!("the project serves no {path}"))?;
    check_hashes(&data, &tinfo, "targets.json")?;
    let targets = parse(&data, "targets")?;
    verify_role(&targets, &root.signed, "targets")?;
    if targets.version()? != tv {
        bail!(
            "targets is v{}, the snapshot says v{tv}",
            targets.version()?
        );
    }
    targets.check_fresh("targets", now)?;
    save(dir, "targets.json", &data)?;

    // 5.7: the release target.
    let info = targets.signed["targets"][RELEASE_TARGET].clone();
    if info.is_null() {
        bail!("the project's targets don't list {RELEASE_TARGET}");
    }
    let path = match info["hashes"]["sha256"].as_str() {
        Some(h) if consistent => format!("targets/{h}.{RELEASE_TARGET}"),
        _ => format!("targets/{RELEASE_TARGET}"),
    };
    let data = src
        .get(&path)?
        .with_context(|| format!("the project serves no {path}"))?;
    check_hashes(&data, &info, RELEASE_TARGET)?;
    let release: Value = serde_json::from_slice(&data).context("release.json isn't JSON")?;
    let latest = release["release"]
        .as_str()
        .context("release.json has no \"release\"")?
        .to_string();
    Ok(Fresh {
        latest,
        root_version: root.version()?,
        timestamp_expires: ts.expires()?,
    })
}

// ── the producer ────────────────────────────────────────────────────────────

pub struct SignKey {
    sk: ed25519_dalek::SigningKey,
}

impl SignKey {
    pub fn load(path: &Path) -> Result<Self> {
        let pem =
            fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
        let sk = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem)
            .with_context(|| format!("{}: not an Ed25519 PKCS#8 private key", path.display()))?;
        Ok(SignKey { sk })
    }

    fn public(&self) -> Value {
        key_json(&self.sk.verifying_key())
    }

    fn keyid(&self) -> Result<String> {
        keyid(&self.public())
    }
}

fn key_json(k: &ed25519_dalek::VerifyingKey) -> Value {
    json!({"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": hex::encode(k.as_bytes())}})
}

/// securesystemslib's key ID: SHA-256 of the key's canonical JSON.
fn keyid(key: &Value) -> Result<String> {
    Ok(hex::encode(Sha256::digest(cjson::encode(key)?)))
}

/// An Ed25519 public key from a PEM file: SPKI, or a private key's public half.
pub fn load_public(path: &Path) -> Result<Value> {
    let pem = fs::read_to_string(path).with_context(|| format!("reading {}", path.display()))?;
    if let Ok(k) = ed25519_dalek::VerifyingKey::from_public_key_pem(&pem) {
        return Ok(key_json(&k));
    }
    Ok(SignKey::load(path)?.public())
}

fn sign(signed: Value, keys: &[&SignKey]) -> Result<Vec<u8>> {
    use ed25519_dalek::Signer;
    let msg = cjson::encode(&signed)?;
    let mut sigs = Vec::new();
    for k in keys {
        sigs.push(json!({"keyid": k.keyid()?, "sig": hex::encode(k.sk.sign(&msg).to_bytes())}));
    }
    let mut out = serde_json::to_vec_pretty(&json!({"signed": signed, "signatures": sigs}))?;
    out.push(b'\n');
    Ok(out)
}

fn expiry(now: SystemTime, d: std::time::Duration) -> String {
    time::format(now + d)
}

fn role(keys: &[Value], threshold: u64) -> Result<Value> {
    Ok(
        json!({"keyids": keys.iter().map(keyid).collect::<Result<Vec<_>>>()?, "threshold": threshold}),
    )
}

pub struct RootSpec<'a> {
    pub root_keys: &'a [SignKey],
    pub root_threshold: u64,
    pub targets: Vec<Value>,
    pub snapshot: Vec<Value>,
    pub timestamp: Vec<Value>,
    pub expires: std::time::Duration,
}

fn root_signed(version: u64, spec: &RootSpec, now: SystemTime) -> Result<Value> {
    let mut keys = BTreeMap::new();
    let root_pub: Vec<Value> = spec.root_keys.iter().map(SignKey::public).collect();
    for k in root_pub
        .iter()
        .chain(&spec.targets)
        .chain(&spec.snapshot)
        .chain(&spec.timestamp)
    {
        keys.insert(keyid(k)?, k.clone());
    }
    Ok(json!({
        "_type": "root",
        "spec_version": SPEC_VERSION,
        "version": version,
        "expires": expiry(now, spec.expires),
        "consistent_snapshot": false,
        "keys": keys,
        "roles": {
            "root": role(&root_pub, spec.root_threshold)?,
            "targets": role(&spec.targets, 1)?,
            "snapshot": role(&spec.snapshot, 1)?,
            "timestamp": role(&spec.timestamp, 1)?,
        },
    }))
}

/// A new repository: 1.root.json (and root.json). Returns the root file.
pub fn init(dir: &Path, spec: &RootSpec, now: SystemTime) -> Result<Vec<u8>> {
    if dir.join("1.root.json").exists() {
        bail!("{} already holds a TUF repository", dir.display());
    }
    if (spec.root_keys.len() as u64) < spec.root_threshold {
        bail!(
            "root threshold {} but {} root key(s)",
            spec.root_threshold,
            spec.root_keys.len()
        );
    }
    fs::create_dir_all(dir.join("targets"))?;
    let refs: Vec<&SignKey> = spec.root_keys.iter().collect();
    let data = sign(root_signed(1, spec, now)?, &refs)?;
    fs::write(dir.join("1.root.json"), &data)?;
    fs::write(dir.join("root.json"), &data)?;
    Ok(data)
}

fn current_version(dir: &Path, name: &str) -> Result<u64> {
    match fs::read(dir.join(name)) {
        Ok(b) => Ok(serde_json::from_slice::<Value>(&b)?["signed"]["version"]
            .as_u64()
            .unwrap_or(0)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(0),
        Err(e) => Err(e.into()),
    }
}

pub struct Expiries {
    pub targets: std::time::Duration,
    pub snapshot: std::time::Duration,
    pub timestamp: std::time::Duration,
}

/// Publishes `release` as the latest: targets/release.json, then new targets,
/// snapshot and timestamp.
pub fn release(
    dir: &Path,
    release: &str,
    keys: [&SignKey; 3],
    exp: &Expiries,
    now: SystemTime,
) -> Result<()> {
    let [tk, sk, tsk] = keys;
    if !dir.join("1.root.json").exists() {
        bail!(
            "{} isn't a TUF repository (`quorum tuf init`)",
            dir.display()
        );
    }
    let body = serde_json::to_vec(&json!({"release": release}))?;
    fs::create_dir_all(dir.join("targets"))?;
    fs::write(dir.join("targets").join(RELEASE_TARGET), &body)?;
    let tv = current_version(dir, "targets.json")? + 1;
    let targets = sign(
        json!({
            "_type": "targets",
            "spec_version": SPEC_VERSION,
            "version": tv,
            "expires": expiry(now, exp.targets),
            "targets": {RELEASE_TARGET: {
                "length": body.len(),
                "hashes": {"sha256": hex::encode(Sha256::digest(&body))},
                "custom": {"release": release},
            }},
        }),
        &[tk],
    )?;
    fs::write(dir.join("targets.json"), &targets)?;
    write_snapshot(dir, tv, sk, exp.snapshot, now)?;
    write_timestamp(dir, tsk, exp.timestamp, now)
}

fn write_snapshot(
    dir: &Path,
    targets_version: u64,
    key: &SignKey,
    exp: std::time::Duration,
    now: SystemTime,
) -> Result<()> {
    let sv = current_version(dir, "snapshot.json")? + 1;
    let snap = sign(
        json!({
            "_type": "snapshot",
            "spec_version": SPEC_VERSION,
            "version": sv,
            "expires": expiry(now, exp),
            "meta": {"targets.json": {"version": targets_version}},
        }),
        &[key],
    )?;
    fs::write(dir.join("snapshot.json"), snap)?;
    Ok(())
}

fn write_timestamp(
    dir: &Path,
    key: &SignKey,
    exp: std::time::Duration,
    now: SystemTime,
) -> Result<()> {
    let snap = fs::read(dir.join("snapshot.json"))
        .context("no snapshot.json yet (`quorum tuf release`)")?;
    let sv = serde_json::from_slice::<Value>(&snap)?["signed"]["version"]
        .as_u64()
        .unwrap_or(0);
    let tv = current_version(dir, "timestamp.json")? + 1;
    let ts = sign(
        json!({
            "_type": "timestamp",
            "spec_version": SPEC_VERSION,
            "version": tv,
            "expires": expiry(now, exp),
            "meta": {"snapshot.json": {
                "version": sv,
                "length": snap.len(),
                "hashes": {"sha256": hex::encode(Sha256::digest(&snap))},
            }},
        }),
        &[key],
    )?;
    fs::write(dir.join("timestamp.json"), ts)?;
    Ok(())
}

/// Re-signs the timestamp (and the snapshot, given its key) with new expiry
/// dates: what a project does regularly, so clients can tell fresh from stale.
pub fn refresh(
    dir: &Path,
    snapshot_key: Option<&SignKey>,
    timestamp_key: &SignKey,
    exp: &Expiries,
    now: SystemTime,
) -> Result<()> {
    if let Some(sk) = snapshot_key {
        let tv = current_version(dir, "targets.json")?;
        if tv == 0 {
            bail!("no targets.json yet (`quorum tuf release`)");
        }
        write_snapshot(dir, tv, sk, exp.snapshot, now)?;
    }
    write_timestamp(dir, timestamp_key, exp.timestamp, now)
}

/// A new root version: signed by the current root keys (old_keys, at least
/// its threshold) and by the new root keys.
pub fn rotate_root(
    dir: &Path,
    old_keys: &[SignKey],
    spec: &RootSpec,
    now: SystemTime,
) -> Result<u64> {
    let v = (1..)
        .take_while(|n| dir.join(format!("{n}.root.json")).exists())
        .last()
        .context("no N.root.json files here")?;
    let next = v + 1;
    let mut signers: Vec<&SignKey> = old_keys.iter().collect();
    for k in spec.root_keys {
        if !signers.iter().any(|s| s.keyid().ok() == k.keyid().ok()) {
            signers.push(k);
        }
    }
    let data = sign(root_signed(next, spec, now)?, &signers)?;
    // Check it the way clients will before publishing it.
    let old = parse(&fs::read(dir.join(format!("{v}.root.json")))?, "root")?;
    let new = parse(&data, "root")?;
    verify_role(&new, &old.signed, "root")
        .context("not signed by enough of the current root keys")?;
    verify_role(&new, &new.signed, "root").context("not signed by enough of the new root keys")?;
    fs::write(dir.join(format!("{next}.root.json")), &data)?;
    fs::write(dir.join("root.json"), &data)?;
    Ok(next)
}

/// The key types and roles of a root, for showing before pinning.
pub fn describe_root(data: &[u8]) -> Result<String> {
    let root = parse(data, "root")?;
    let r = &root.signed["roles"];
    let n = |role: &str| {
        format!(
            "{role} {}/{}",
            r[role]["threshold"].as_u64().unwrap_or(0),
            r[role]["keyids"].as_array().map(Vec::len).unwrap_or(0)
        )
    };
    Ok(format!(
        "root v{}, expires {}; thresholds: {}, {}, {}, {}",
        root.version()?,
        root.signed["expires"].as_str().unwrap_or("?"),
        n("root"),
        n("targets"),
        n("snapshot"),
        n("timestamp")
    ))
}

/// The keys a role has in the newest root here.
pub fn current_role_keys(dir: &Path, role: &str) -> Result<Vec<Value>> {
    let v = (1..)
        .take_while(|n| dir.join(format!("{n}.root.json")).exists())
        .last()
        .context("no N.root.json files here")?;
    let root = parse(&fs::read(dir.join(format!("{v}.root.json")))?, "root")?;
    root.signed["roles"][role]["keyids"]
        .as_array()
        .context("no such role")?
        .iter()
        .map(|id| {
            let id = id.as_str().unwrap_or("");
            let k = root.signed["keys"][id].clone();
            if k.is_null() {
                bail!("root lists key {id} without the key")
            } else {
                Ok(k)
            }
        })
        .collect()
}
