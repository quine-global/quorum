//! OpenPGP certificates of builders: which keys may sign, and until when.
//!
//! Only self-signatures count (third-party certifications are ignored), and
//! every signature is checked cryptographically before it is used.

use std::time::{Duration, SystemTime};

use anyhow::{Context, Result, bail};
use pgp::composed::{Deserializable, DetachedSignature, SignedPublicKey};
use pgp::packet::Signature;
use pgp::types::{KeyDetails, Timestamp, VerifyingKey};

/// A builder's certificate, with its validity worked out once.
pub struct Cert {
    pub key: SignedPublicKey,
    pub fingerprint: String,
    pub user_ids: Vec<String>,
    /// A valid key revocation signature exists: nothing it signed counts.
    pub revoked: bool,
    pub expires: Option<SystemTime>,
    subkeys: Vec<SubkeyInfo>,
}

struct SubkeyInfo {
    index: usize,
    can_sign: bool,
    revoked: bool,
    expires: Option<SystemTime>,
}

/// How a data signature checked out against a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SigStatus {
    Good {
        created: Option<SystemTime>,
    },
    /// Cryptographically good, but made by a key that has since expired.
    /// `made_while_valid`: the signature predates the expiry.
    Expired {
        created: Option<SystemTime>,
        made_while_valid: bool,
    },
    Revoked,
    Bad,
}

/// Who a signature says made it (fingerprints, else 16-hex key IDs), unverified:
/// only for messages.
pub fn claimed_issuers(armored_sig: &[u8]) -> Vec<String> {
    let Ok((iter, _)) = DetachedSignature::from_armor_many(armored_sig) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for sig in iter.flatten() {
        let fprs = sig.signature.issuer_fingerprint();
        if fprs.is_empty() {
            out.extend(
                sig.signature
                    .issuer_key_id()
                    .iter()
                    .map(|id| hex::encode_upper(id.as_ref())),
            );
        } else {
            out.extend(fprs.iter().map(|f| hex::encode_upper(f.as_bytes())));
        }
    }
    out.dedup();
    out
}

/// Uppercase hex, the way guix.sigs and GnuPG print fingerprints.
pub fn fingerprint_hex(key: &impl KeyDetails) -> String {
    hex::encode_upper(key.fingerprint().as_bytes())
}

/// Parses every certificate in an armored (or binary) key file.
pub fn parse_certs(data: &[u8]) -> Result<Vec<Cert>> {
    let keys: Vec<SignedPublicKey> = match SignedPublicKey::from_armor_many(data) {
        Ok((iter, _headers)) => iter.collect::<Result<_, _>>()?,
        Err(_) => SignedPublicKey::from_bytes_many(data)?.collect::<Result<_, _>>()?,
    };
    if keys.is_empty() {
        bail!("no OpenPGP certificate found");
    }
    Ok(keys.into_iter().map(Cert::new).collect())
}

fn to_time(t: Timestamp) -> SystemTime {
    t.into()
}

fn expiry(created: Timestamp, sig: &Signature) -> Option<SystemTime> {
    sig.key_expiration_time()
        .filter(|d| d.as_secs() != 0)
        .map(|d| to_time(created) + Duration::from_secs(d.as_secs().into()))
}

fn newest<'a>(sigs: impl Iterator<Item = &'a Signature>) -> Option<&'a Signature> {
    sigs.max_by_key(|s| s.created().map(|t| t.as_secs()).unwrap_or(0))
}

impl Cert {
    fn new(key: SignedPublicKey) -> Self {
        let primary = &key.primary_key;
        let created = primary.created_at();

        let mut user_ids = Vec::new();
        let mut self_sigs = Vec::new();
        for user in &key.details.users {
            let good: Vec<&Signature> = user
                .signatures
                .iter()
                .filter(|s| {
                    s.verify_certification(primary, pgp::types::Tag::UserId, &user.id)
                        .is_ok()
                })
                .collect();
            if !good.is_empty() {
                user_ids.push(String::from_utf8_lossy(user.id.id()).into_owned());
            }
            self_sigs.extend(good);
        }
        self_sigs.extend(
            key.details
                .direct_signatures
                .iter()
                .filter(|s| s.verify_key(primary).is_ok()),
        );
        let expires = newest(self_sigs.into_iter()).and_then(|s| expiry(created, s));

        let revoked = key
            .details
            .revocation_signatures
            .iter()
            .any(|s| s.verify_key(primary).is_ok());

        let subkeys =
            key.public_subkeys
                .iter()
                .enumerate()
                .map(|(index, sub)| {
                    let good: Vec<&Signature> = sub
                        .signatures
                        .iter()
                        .filter(|s| s.verify_subkey_binding(primary, &sub.key).is_ok())
                        .collect();
                    let revoked = good
                        .iter()
                        .any(|s| s.typ() == Some(pgp::packet::SignatureType::SubkeyRevocation));
                    let binding =
                        newest(good.iter().copied().filter(|s| {
                            s.typ() == Some(pgp::packet::SignatureType::SubkeyBinding)
                        }));
                    // A signing subkey must also sign back to the primary key, or
                    // anyone could attach somebody else's subkey to their cert.
                    let can_sign = binding.is_some_and(|b| {
                        b.key_flags().sign()
                            && b.embedded_signature().is_some_and(|back| {
                                back.verify_primary_key_binding(&sub.key, primary).is_ok()
                            })
                    });
                    SubkeyInfo {
                        index,
                        can_sign,
                        revoked,
                        expires: binding.and_then(|b| expiry(sub.key.created_at(), b)),
                    }
                })
                .collect();

        Cert {
            fingerprint: fingerprint_hex(primary),
            user_ids,
            revoked,
            expires,
            subkeys,
            key,
        }
    }

    /// Checks a detached, armored signature over `content`.
    /// The primary key's and every subkey's fingerprint.
    pub fn all_fingerprints(&self) -> Vec<String> {
        std::iter::once(self.fingerprint.clone())
            .chain(
                self.key
                    .public_subkeys
                    .iter()
                    .map(|s| fingerprint_hex(&s.key)),
            )
            .collect()
    }

    pub fn check(&self, armored_sig: &[u8], content: &[u8], now: SystemTime) -> Result<SigStatus> {
        let (iter, _) =
            DetachedSignature::from_armor_many(armored_sig).context("parsing the signature")?;
        let sigs: Vec<DetachedSignature> = iter.collect::<Result<_, _>>()?;
        // A .asc may hold several signatures; the best one by this cert wins.
        let mut best = SigStatus::Bad;
        for sig in &sigs {
            let status = self.check_one(sig, content, now);
            if crate::rank(&status) > crate::rank(&best) {
                best = status;
            }
        }
        Ok(best)
    }

    fn check_one(&self, sig: &DetachedSignature, content: &[u8], now: SystemTime) -> SigStatus {
        // A signature of another type (e.g. a key certification) is no data signature.
        if !matches!(
            sig.signature.typ(),
            Some(pgp::packet::SignatureType::Binary | pgp::packet::SignatureType::Text)
        ) {
            return SigStatus::Bad;
        }
        let created = sig.signature.created().map(to_time);
        let primary = &self.key.primary_key;
        let mut found: Option<(bool, Option<SystemTime>)> = None; // (revoked, expires)
        if primary_can_sign(&self.key) && verify(sig, primary, content) {
            found = Some((false, self.expires));
        } else {
            for info in self.subkeys.iter().filter(|i| i.can_sign) {
                if verify(sig, &self.key.public_subkeys[info.index].key, content) {
                    // A subkey can't outlive its primary key.
                    let expires = match (info.expires, self.expires) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    };
                    found = Some((info.revoked, expires));
                    break;
                }
            }
        }
        let Some((sub_revoked, expires)) = found else {
            return SigStatus::Bad;
        };
        if self.revoked || sub_revoked {
            return SigStatus::Revoked;
        }
        match expires {
            Some(exp) if exp <= now => SigStatus::Expired {
                created,
                made_while_valid: created.is_some_and(|c| c < exp),
            },
            _ => SigStatus::Good { created },
        }
    }
}

fn verify(sig: &DetachedSignature, key: &impl VerifyingKey, content: &[u8]) -> bool {
    sig.verify(key, content).is_ok()
}

/// The primary key may sign data unless its self-signatures say otherwise.
fn primary_can_sign(key: &SignedPublicKey) -> bool {
    let primary = &key.primary_key;
    let flags = key
        .details
        .users
        .iter()
        .flat_map(|u| {
            u.signatures.iter().filter(|s| {
                s.verify_certification(primary, pgp::types::Tag::UserId, &u.id)
                    .is_ok()
            })
        })
        .chain(
            key.details
                .direct_signatures
                .iter()
                .filter(|s| s.verify_key(primary).is_ok()),
        );
    match newest(flags) {
        // No key flags at all: older keys, where the primary signs.
        Some(s) => {
            let f = s.key_flags();
            f.sign()
                || !(f.certify() || f.encrypt_comms() || f.encrypt_storage() || f.authentication())
        }
        None => false,
    }
}
