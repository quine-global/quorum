//! Signed notes (<https://c2sp.org/signed-note>), checkpoints
//! (<https://c2sp.org/tlog-checkpoint>) and witness cosignatures
//! (<https://c2sp.org/tlog-cosignature>), Ed25519 only.
//!
//! A note is text ending in a newline, a blank line, then signature lines
//! `— <name> <base64(key hash (4) ‖ signature)>`. A verifier key is written
//! `<name>+<key hash, 8 hex>+<base64(algorithm ‖ public key)>`.

use anyhow::{Context, Result, bail};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use sha2::{Digest, Sha256};

const ALG_ED25519: u8 = 0x01;
const ALG_COSIGNATURE_V1: u8 = 0x04;
const DASH: &str = "\u{2014} ";

#[derive(Clone)]
pub struct Verifier {
    pub name: String,
    alg: u8,
    hash: [u8; 4],
    key: ed25519_dalek::VerifyingKey,
}

fn key_hash(name: &str, alg: u8, key: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(name.as_bytes());
    h.update(b"\n");
    h.update([alg]);
    h.update(key);
    h.finalize()[..4].try_into().unwrap()
}

fn check_key_name(name: &str) -> Result<()> {
    if name.is_empty() || name.contains(['+', ' ', '\n', '\u{2014}']) {
        bail!("bad key name {name:?}: no spaces or '+'");
    }
    Ok(())
}

impl Verifier {
    /// `<name>+<hash>+<base64>`, as `quorum log init` and `quorum log vkey` print.
    pub fn parse(vkey: &str) -> Result<Self> {
        let mut parts = vkey.trim().splitn(3, '+');
        let (Some(name), Some(hash_hex), Some(b64)) = (parts.next(), parts.next(), parts.next())
        else {
            bail!("bad verifier key {vkey:?} (want name+hash+key)");
        };
        check_key_name(name)?;
        let raw = STANDARD.decode(b64).context("bad verifier key base64")?;
        let (alg, key) = raw.split_first().context("empty verifier key")?;
        if *alg != ALG_ED25519 && *alg != ALG_COSIGNATURE_V1 {
            bail!(
                "verifier key algorithm {alg:#04x}: only Ed25519 (0x01) and cosignature/v1 (0x04)"
            );
        }
        let key: [u8; 32] = key.try_into().ok().context("Ed25519 keys are 32 bytes")?;
        let hash = key_hash(name, *alg, &key);
        if hex::encode(hash) != hash_hex.to_ascii_lowercase() {
            bail!("verifier key {name}: its key hash doesn't match");
        }
        Ok(Verifier {
            name: name.into(),
            alg: *alg,
            hash,
            key: ed25519_dalek::VerifyingKey::from_bytes(&key)?,
        })
    }

    pub fn is_witness(&self) -> bool {
        self.alg == ALG_COSIGNATURE_V1
    }
}

pub fn vkey(name: &str, alg: u8, key: &ed25519_dalek::VerifyingKey) -> Result<String> {
    check_key_name(name)?;
    let mut raw = vec![alg];
    raw.extend_from_slice(key.as_bytes());
    Ok(format!(
        "{name}+{}+{}",
        hex::encode(key_hash(name, alg, key.as_bytes())),
        STANDARD.encode(raw)
    ))
}

pub fn log_vkey(name: &str, key: &ed25519_dalek::VerifyingKey) -> Result<String> {
    vkey(name, ALG_ED25519, key)
}

pub fn witness_vkey(name: &str, key: &ed25519_dalek::VerifyingKey) -> Result<String> {
    vkey(name, ALG_COSIGNATURE_V1, key)
}

/// A checkpoint's body: origin, tree size, root hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    pub origin: String,
    pub size: u64,
    pub root: [u8; 32],
}

impl Checkpoint {
    pub fn body(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            STANDARD.encode(self.root)
        )
    }

    fn parse_body(body: &str) -> Result<Self> {
        let mut lines = body.lines();
        let origin = lines
            .next()
            .filter(|o| !o.is_empty())
            .context("checkpoint without an origin")?;
        let size = lines
            .next()
            .context("checkpoint without a size")?
            .parse()
            .context("bad tree size")?;
        let root: [u8; 32] = STANDARD
            .decode(lines.next().context("checkpoint without a root hash")?)?
            .try_into()
            .ok()
            .context("root hash isn't 32 bytes")?;
        Ok(Checkpoint {
            origin: origin.into(),
            size,
            root,
        })
    }
}

/// Splits a note into its text (up to and including the last newline before
/// the blank line) and signature lines.
fn split(note: &str) -> Result<(&str, Vec<&str>)> {
    let i = note
        .find("\n\n")
        .context("a note needs a blank line before its signatures")?;
    let (text, sigs) = (&note[..i + 1], &note[i + 2..]);
    Ok((text, sigs.lines().filter(|l| !l.is_empty()).collect()))
}

fn sig_bytes(line: &str) -> Option<(&str, Vec<u8>)> {
    let rest = line.strip_prefix(DASH)?;
    let (name, b64) = rest.split_once(' ')?;
    Some((name, STANDARD.decode(b64).ok()?))
}

fn cosigned_message(body: &str, time: u64) -> String {
    format!("cosignature/v1\ntime {time}\n{body}")
}

pub struct Verified {
    pub checkpoint: Checkpoint,
    /// Witnesses whose cosignature verified, with the time they signed.
    pub witnesses: Vec<(String, u64)>,
}

/// Verifies a checkpoint note: signed by `log`, and cosigned by at least
/// `threshold` of `witnesses` (each counted once).
pub fn verify_checkpoint(
    note: &str,
    log: &Verifier,
    witnesses: &[Verifier],
    threshold: usize,
) -> Result<Verified> {
    let (text, sigs) = split(note)?;
    let checkpoint = Checkpoint::parse_body(text)?;
    if checkpoint.origin != log.name {
        bail!(
            "checkpoint origin {:?} isn't the log's ({})",
            checkpoint.origin,
            log.name
        );
    }
    let mut log_ok = false;
    let mut seen: Vec<(String, u64)> = Vec::new();
    for line in sigs {
        let Some((name, raw)) = sig_bytes(line) else {
            continue;
        };
        if raw.len() < 4 {
            continue;
        }
        let (hash, rest) = raw.split_at(4);
        if name == log.name && hash == log.hash && rest.len() == 64 {
            let sig = ed25519_dalek::Signature::from_slice(rest);
            log_ok |= sig.is_ok_and(|s| log.key.verify_strict(text.as_bytes(), &s).is_ok());
        }
        for w in witnesses {
            if name == w.name
                && hash == w.hash
                && rest.len() == 72
                && !seen.iter().any(|(n, _)| n == &w.name)
            {
                let time = u64::from_be_bytes(rest[..8].try_into().unwrap());
                let ok = ed25519_dalek::Signature::from_slice(&rest[8..]).is_ok_and(|s| {
                    w.key
                        .verify_strict(cosigned_message(text, time).as_bytes(), &s)
                        .is_ok()
                });
                if ok {
                    seen.push((w.name.clone(), time));
                }
            }
        }
    }
    if !log_ok {
        bail!("checkpoint not signed by the log's key ({})", log.name);
    }
    if seen.len() < threshold {
        bail!(
            "checkpoint cosigned by {} of the witnesses you pinned; {threshold} needed",
            seen.len()
        );
    }
    Ok(Verified {
        checkpoint,
        witnesses: seen,
    })
}

/// A new checkpoint note, signed by the log.
pub fn sign_checkpoint(cp: &Checkpoint, key: &ed25519_dalek::SigningKey) -> Result<String> {
    use ed25519_dalek::Signer;
    let body = cp.body();
    let mut raw = key_hash(&cp.origin, ALG_ED25519, key.verifying_key().as_bytes()).to_vec();
    raw.extend_from_slice(&key.sign(body.as_bytes()).to_bytes());
    Ok(format!(
        "{body}\n{DASH}{} {}\n",
        cp.origin,
        STANDARD.encode(raw)
    ))
}

/// A witness's cosignature line for `note`'s checkpoint, at `time` (Unix seconds).
pub fn cosign(
    note: &str,
    name: &str,
    key: &ed25519_dalek::SigningKey,
    time: u64,
) -> Result<String> {
    use ed25519_dalek::Signer;
    check_key_name(name)?;
    let (text, _) = split(note)?;
    let mut raw = key_hash(name, ALG_COSIGNATURE_V1, key.verifying_key().as_bytes()).to_vec();
    raw.extend_from_slice(&time.to_be_bytes());
    raw.extend_from_slice(&key.sign(cosigned_message(text, time).as_bytes()).to_bytes());
    Ok(format!("{DASH}{name} {}\n", STANDARD.encode(raw)))
}

/// Adds signature lines to a note, keeping one per name (the newest wins).
pub fn add_signatures(note: &str, lines: &str) -> Result<String> {
    let (text, mut sigs) = split(note)?;
    for new in lines.lines().filter(|l| l.starts_with(DASH)) {
        let name = sig_bytes(new)
            .map(|(n, _)| n.to_string())
            .context("bad signature line")?;
        sigs.retain(|old| sig_bytes(old).map(|(n, _)| n) != Some(name.as_str()));
        sigs.push(new);
    }
    Ok(format!("{text}\n{}\n", sigs.join("\n")))
}

pub fn body_of(note: &str) -> Result<Checkpoint> {
    Checkpoint::parse_body(split(note)?.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_cosign_verify() {
        let log = ed25519_dalek::SigningKey::from_bytes(&[1; 32]);
        let w1 = ed25519_dalek::SigningKey::from_bytes(&[2; 32]);
        let w2 = ed25519_dalek::SigningKey::from_bytes(&[3; 32]);
        let cp = Checkpoint {
            origin: "example.org/log".into(),
            size: 3,
            root: [9; 32],
        };
        let note = sign_checkpoint(&cp, &log).unwrap();
        let lv =
            Verifier::parse(&log_vkey("example.org/log", &log.verifying_key()).unwrap()).unwrap();
        let wv1 = Verifier::parse(&witness_vkey("w1", &w1.verifying_key()).unwrap()).unwrap();
        let wv2 = Verifier::parse(&witness_vkey("w2", &w2.verifying_key()).unwrap()).unwrap();
        assert!(verify_checkpoint(&note, &lv, std::slice::from_ref(&wv1), 1).is_err());
        let note =
            add_signatures(&note, &cosign(&note, "w1", &w1, 1_700_000_000).unwrap()).unwrap();
        let v = verify_checkpoint(&note, &lv, &[wv1.clone(), wv2.clone()], 1).unwrap();
        assert_eq!(v.checkpoint, cp);
        assert_eq!(v.witnesses, vec![("w1".to_string(), 1_700_000_000)]);
        assert!(verify_checkpoint(&note, &lv, &[wv1.clone(), wv2.clone()], 2).is_err());
        // A cosignature over a different checkpoint doesn't count.
        let other = sign_checkpoint(
            &Checkpoint {
                size: 4,
                ..cp.clone()
            },
            &log,
        )
        .unwrap();
        let moved = add_signatures(&other, &cosign(&note, "w1", &w1, 1).unwrap()).unwrap();
        assert!(verify_checkpoint(&moved, &lv, &[wv1], 1).is_err());
        // Nor does an edited body.
        let edited = note.replacen("\n3\n", "\n4\n", 1);
        assert!(verify_checkpoint(&edited, &lv, &[], 0).is_err());
    }

    #[test]
    fn vkeys_round_trip_and_check_their_hash() {
        let k = ed25519_dalek::SigningKey::from_bytes(&[5; 32]);
        let v = log_vkey("log.example", &k.verifying_key()).unwrap();
        assert!(Verifier::parse(&v).is_ok());
        let mut parts: Vec<&str> = v.split('+').collect();
        parts[1] = "00000000";
        assert!(Verifier::parse(&parts.join("+")).is_err());
    }
}
