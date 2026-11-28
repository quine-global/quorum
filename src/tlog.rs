//! A transparency log of rebuilders' attestations (charter M3).
//!
//! A static, append-only log served as plain files:
//!   checkpoint            a signed note (C2SP tlog-checkpoint), with witness cosignatures
//!   leaves                the leaf hashes, 32 bytes each, in order
//!   entries/<index>.json  each leaf's data: one attestation, as canonical JSON
//!
//! The tree is hashed as RFC 6962. Clients and witnesses download all leaf
//! hashes (v0: fine for some 100k entries; C2SP tiles would scale further),
//! check the root against the signed checkpoint, and check the log only
//! grew since they last looked: the same history for everyone, or a FORK.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::Path;

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::cjson;
use crate::feed::{Attestation, FeedKind};
use crate::merkle::{self, Hash};
use crate::note::{self, Checkpoint, Verifier};
use crate::source::Source;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogConfig {
    /// The log's base URL (https://…) or directory.
    pub url: String,
    /// The log's verifier key (`quorum log init` prints it).
    pub key: String,
    /// Witnesses' verifier keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witnesses: Vec<String>,
    /// How many of them must have cosigned a checkpoint.
    #[serde(default)]
    pub witness_threshold: usize,
}

/// A leaf's data for an attestation: canonical, so anyone holding the
/// attestation can recompute it.
pub fn entry(kind: FeedKind, rebuilder: &str, release: &str, att: &Attestation) -> Result<Vec<u8>> {
    let v = match att {
        Attestation::Dsse(data) => json!({
            "kind": "in-toto", "rebuilder": rebuilder, "release": release,
            "attestation": STANDARD.encode(data),
        }),
        Attestation::PgpSums { sums, sig } => json!({
            "kind": "guix-sigs", "rebuilder": rebuilder, "release": release,
            "attestation": STANDARD.encode(sums), "signature": STANDARD.encode(sig),
        }),
    };
    debug_assert!(matches!(
        (kind, att),
        (FeedKind::InToto, Attestation::Dsse(_))
            | (FeedKind::GuixSigs, Attestation::PgpSums { .. })
    ));
    cjson::encode(&v)
}

pub struct Parsed {
    pub rebuilder: String,
    pub release: String,
    pub att: Attestation,
}

pub fn parse_entry(data: &[u8]) -> Result<Parsed> {
    let v: Value = serde_json::from_slice(data).context("entry isn't JSON")?;
    let s = |k: &str| {
        v[k].as_str()
            .map(String::from)
            .with_context(|| format!("entry without {k}"))
    };
    let att = STANDARD.decode(s("attestation")?)?;
    let att = match v["kind"].as_str() {
        Some("in-toto") => Attestation::Dsse(att),
        Some("guix-sigs") => Attestation::PgpSums {
            sums: att,
            sig: STANDARD.decode(s("signature")?)?,
        },
        other => bail!("entry of unknown kind {other:?}"),
    };
    Ok(Parsed {
        rebuilder: s("rebuilder")?,
        release: s("release")?,
        att,
    })
}

fn split_leaves(data: &[u8]) -> Result<Vec<Hash>> {
    if !data.len().is_multiple_of(32) {
        bail!("the leaves file isn't a whole number of hashes");
    }
    Ok(data.chunks(32).map(|c| c.try_into().unwrap()).collect())
}

/// The log as it stands, verified: every leaf hash, under a checkpoint
/// signed by the log and enough witnesses.
pub struct View {
    pub checkpoint: Checkpoint,
    pub leaves: Vec<Hash>,
    pub witnesses: Vec<(String, u64)>,
}

/// Fetches and verifies the log. With `state` (a file holding the last
/// verified size and root), also checks that the log only grew since, and
/// records the new head.
pub fn fetch(cfg: &LogConfig, state: Option<&Path>) -> Result<View> {
    let src = Source::parse(&cfg.url);
    let log = Verifier::parse(&cfg.key).context("the log's key")?;
    if log.is_witness() {
        bail!("the log key {} is a witness key (cosignature/v1)", log.name);
    }
    let witnesses: Vec<Verifier> = cfg
        .witnesses
        .iter()
        .map(|w| Verifier::parse(w).context("a witness key"))
        .collect::<Result<_>>()?;
    if let Some(w) = witnesses.iter().find(|w| !w.is_witness()) {
        bail!(
            "{} isn't a witness key (`quorum log vkey --witness`)",
            w.name
        );
    }
    let cp = src
        .get("checkpoint")?
        .context("the log serves no checkpoint")?;
    let cp = String::from_utf8(cp).context("the checkpoint isn't text")?;
    let v = note::verify_checkpoint(&cp, &log, &witnesses, cfg.witness_threshold)?;
    let leaves = split_leaves(&src.get("leaves")?.unwrap_or_default())?;
    if leaves.len() as u64 != v.checkpoint.size {
        bail!(
            "the log serves {} leaf hashes; its checkpoint says {}",
            leaves.len(),
            v.checkpoint.size
        );
    }
    if merkle::root(&leaves) != v.checkpoint.root {
        bail!("the log's leaf hashes don't add up to its signed root");
    }
    if let Some(state) = state {
        if let Ok(old) = fs::read(state) {
            let old: Value = serde_json::from_slice(&old).context("the saved log state")?;
            let size = old["size"].as_u64().unwrap_or(0);
            let root = old["root"].as_str().unwrap_or("");
            if v.checkpoint.size < size {
                bail!(
                    "FORK: the log shrank to {} entries; it had {size} when you last checked",
                    v.checkpoint.size
                );
            }
            if hex::encode(merkle::root(&leaves[..size as usize])) != root {
                bail!(
                    "FORK: the log's first {size} entries aren't the ones you saw before: its history changed"
                );
            }
        }
        if let Some(dir) = state.parent().filter(|d| !d.as_os_str().is_empty()) {
            fs::create_dir_all(dir)?;
        }
        let tmp = state.with_extension("tmp");
        fs::write(
            &tmp,
            serde_json::to_vec(
                &json!({"size": v.checkpoint.size, "root": hex::encode(v.checkpoint.root)}),
            )?,
        )?;
        fs::rename(&tmp, state)?;
    }
    Ok(View {
        checkpoint: v.checkpoint,
        leaves,
        witnesses: v.witnesses,
    })
}

impl View {
    pub fn contains(&self) -> HashSet<Hash> {
        self.leaves.iter().copied().collect()
    }
}

pub fn fetch_entry(cfg: &LogConfig, index: usize) -> Result<Vec<u8>> {
    Source::parse(&cfg.url)
        .get(&format!("entries/{index}.json"))?
        .with_context(|| format!("the log serves no entry {index}"))
}

// ── the log operator ────────────────────────────────────────────────────────

pub fn init(dir: &Path, origin: &str, key: &ed25519_dalek::SigningKey) -> Result<String> {
    if dir.join("checkpoint").exists() {
        bail!("{} already holds a log", dir.display());
    }
    fs::create_dir_all(dir.join("entries"))?;
    fs::write(dir.join("leaves"), [])?;
    let cp = Checkpoint {
        origin: origin.into(),
        size: 0,
        root: merkle::root(&[]),
    };
    fs::write(dir.join("checkpoint"), note::sign_checkpoint(&cp, key)?)?;
    note::log_vkey(origin, &key.verifying_key())
}

/// Appends entries and signs the new checkpoint (without cosignatures: those
/// were for the old one). Entries already in the log are skipped.
pub fn append(
    dir: &Path,
    key: &ed25519_dalek::SigningKey,
    entries: &[Vec<u8>],
) -> Result<(u64, usize)> {
    let old =
        fs::read_to_string(dir.join("checkpoint")).context("no log here (`quorum log init`)")?;
    let origin = note::body_of(&old)?.origin;
    let mut leaves = split_leaves(&fs::read(dir.join("leaves"))?)?;
    let mut present: HashSet<Hash> = leaves.iter().copied().collect();
    let mut added = 0;
    for e in entries {
        let h = merkle::leaf_hash(e);
        if !present.insert(h) {
            continue;
        }
        fs::write(
            dir.join("entries").join(format!("{}.json", leaves.len())),
            e,
        )?;
        leaves.push(h);
        added += 1;
    }
    fs::write(dir.join("leaves"), leaves.concat())?;
    let cp = Checkpoint {
        origin,
        size: leaves.len() as u64,
        root: merkle::root(&leaves),
    };
    fs::write(dir.join("checkpoint"), note::sign_checkpoint(&cp, key)?)?;
    Ok((cp.size, added))
}

/// Adds witnesses' cosignature lines to the checkpoint.
pub fn attach(dir: &Path, lines: &str) -> Result<()> {
    let cp = fs::read_to_string(dir.join("checkpoint"))?;
    fs::write(dir.join("checkpoint"), note::add_signatures(&cp, lines)?)?;
    Ok(())
}

// ── witnesses ───────────────────────────────────────────────────────────────

/// What a witness does: verify the log's checkpoint and that it extends the
/// one this witness cosigned last (`state`), then cosign it.
pub fn witness(
    url: &str,
    log_key: &str,
    name: &str,
    key: &ed25519_dalek::SigningKey,
    state: &Path,
    now: u64,
) -> Result<(String, Checkpoint)> {
    let cfg = LogConfig {
        url: url.into(),
        key: log_key.into(),
        witnesses: vec![],
        witness_threshold: 0,
    };
    let view = fetch(&cfg, Some(state))?;
    let cp = Source::parse(url)
        .get("checkpoint")?
        .context("no checkpoint")?;
    let line = note::cosign(&String::from_utf8(cp)?, name, key, now)?;
    Ok((line, view.checkpoint))
}

// ── monitoring ──────────────────────────────────────────────────────────────

/// What one verified entry claims: (release, rebuilder, file, sha256).
pub type Claim = (String, String, String, String);

/// Conflicts among claims: a rebuilder signing two hashes for one file
/// (equivocation), and rebuilders disagreeing about a file.
pub fn conflicts(claims: &[Claim]) -> (Vec<String>, Vec<String>) {
    let mut by_rebuilder: BTreeMap<(&str, &str, &str), Vec<&str>> = BTreeMap::new();
    let mut by_file: BTreeMap<(&str, &str), BTreeMap<&str, Vec<&str>>> = BTreeMap::new();
    for (rel, who, file, hash) in claims {
        let hs = by_rebuilder.entry((rel, who, file)).or_default();
        if !hs.contains(&hash.as_str()) {
            hs.push(hash);
        }
        let ws = by_file
            .entry((rel, file))
            .or_default()
            .entry(hash)
            .or_default();
        if !ws.contains(&who.as_str()) {
            ws.push(who);
        }
    }
    let equivocations = by_rebuilder
        .iter()
        .filter(|(_, hs)| hs.len() > 1)
        .map(|((rel, who, file), hs)| {
            format!(
                "{who} signed {} different hashes for {rel}/{file}: {}",
                hs.len(),
                hs.join(", ")
            )
        })
        .collect();
    let disagreements = by_file
        .iter()
        .filter(|(_, hs)| hs.len() > 1)
        .map(|((rel, file), hs)| {
            let parts: Vec<String> = hs
                .iter()
                .map(|(h, ws)| format!("{h} ({})", ws.join(", ")))
                .collect();
            format!("{rel}/{file}: {}", parts.join(" vs "))
        })
        .collect();
    (equivocations, disagreements)
}
