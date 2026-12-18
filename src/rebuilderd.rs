//! rebuilderd (<https://github.com/kpcyrd/rebuilderd>): an instance rebuilds a
//! distribution's packages and, for each one that comes out bit for bit the
//! same, signs an in-toto link ("rebuild <file>") listing the file and its
//! SHA-256 among its products. One instance is one rebuilder, pinned by the
//! instance's Ed25519 key (`/api/v1/meta/public-keys`, or `/api/v0/public-keys`
//! on older ones, such as reproducible.archlinux.org).
//!
//! A failed rebuild ("BAD") isn't signed, so it's reported, but it can't veto
//! a file: only a signed link with a different hash can.

use anyhow::{Context, Result, bail};
use ed25519_dalek::Signature;
use serde_json::Value;

use crate::cjson;
use crate::keyring::PubKey;
use crate::source::Source;

/// What an instance says about a file.
pub enum Lookup {
    /// Reproduced: the signed link, as the instance serves it.
    Attested(Vec<u8>),
    /// Rebuilt, without a signed link: its status ("BAD", "UNKWN", …).
    NotReproduced(String),
    /// It has no rebuild of this exact file.
    NotRebuilt,
}

/// The package name in a distribution's file name:
/// `<name>-<ver>-<rel>-<arch>.pkg.tar.*` (Arch), `<name>_<ver>_<arch>.deb`
/// (Debian), `<name>-<ver>-r<rel>.apk` (Alpine).
pub fn package_name(file: &str) -> Option<&str> {
    let name = if let Some(i) = file.find(".pkg.tar") {
        file[..i].rsplitn(4, '-').nth(3)
    } else if file.ends_with(".deb") {
        file.split('_').next().filter(|_| file.contains('_'))
    } else if let Some(stem) = file.strip_suffix(".apk") {
        stem.rsplitn(3, '-').nth(2)
    } else {
        None
    };
    name.filter(|n| !n.is_empty())
}

/// An instance's current public key(s), as PEM.
pub fn public_keys(url: &str) -> Result<Vec<u8>> {
    let src = Source::parse(url);
    let data = match src.get("api/v1/meta/public-keys")? {
        Some(d) => d,
        None => src
            .get("api/v0/public-keys")?
            .with_context(|| format!("{url} serves no public keys: is it a rebuilderd?"))?,
    };
    let v: Value = serde_json::from_slice(&data).context("public keys: not JSON")?;
    let pems: Vec<&str> = v["current"]
        .as_array()
        .context("public keys without \"current\"")?
        .iter()
        .filter_map(Value::as_str)
        .collect();
    if pems.is_empty() {
        bail!("{url} lists no current public key");
    }
    Ok(pems.concat().replace("\r\n", "\n").into_bytes())
}

/// Finds this exact file (by name) on the instance, and its signed link.
pub fn lookup(url: &str, distribution: &str, file: &str) -> Result<Lookup> {
    let pkg =
        package_name(file).with_context(|| format!("can't tell the package name from {file:?}"))?;
    let src = Source::parse(url);
    let base = |u: &str| u.rsplit('/').next().unwrap_or("").to_string();
    let q = |s: &str| query(s);

    // v1: binary packages, each with its build and artifact.
    let v1 = format!(
        "api/v1/packages/binary?name={}&distribution={}&limit=1000",
        q(pkg),
        q(distribution)
    );
    if let Some(data) = src.get(&v1)? {
        let v: Value = serde_json::from_slice(&data).context("v1 packages: not JSON")?;
        let recs: Vec<&Value> = v["records"]
            .as_array()
            .context("v1 packages without records")?
            .iter()
            .filter(|r| r["url"].as_str().map(base).as_deref() == Some(file))
            .collect();
        for r in &recs {
            if let (Some(b), Some(a), true) = (
                r["build_id"].as_i64(),
                r["artifact_id"].as_i64(),
                !r["attestation_log_id"].is_null(),
            ) && let Some(link) =
                src.get(&format!("api/v1/builds/{b}/artifacts/{a}/attestation"))?
            {
                return Ok(Lookup::Attested(link));
            }
        }
        return Ok(match recs.first() {
            Some(r) => {
                Lookup::NotReproduced(r["status"].as_str().unwrap_or("not rebuilt yet").into())
            }
            None => Lookup::NotRebuilt,
        });
    }

    // v0: packages, each with its latest build.
    let v0 = format!(
        "api/v0/pkgs/list?name={}&distro={}",
        q(pkg),
        q(distribution)
    );
    let data = src
        .get(&v0)?
        .with_context(|| format!("{url} answers neither rebuilderd's v1 nor v0 API"))?;
    let v: Value = serde_json::from_slice(&data).context("v0 packages: not JSON")?;
    let recs: Vec<&Value> = v
        .as_array()
        .context("v0 packages: not a list")?
        .iter()
        .filter(|r| r["artifact_url"].as_str().map(base).as_deref() == Some(file))
        .collect();
    for r in &recs {
        if r["has_attestation"].as_bool() == Some(true)
            && let Some(b) = r["build_id"].as_i64()
            && let Some(link) = src.get(&format!("api/v0/builds/{b}/attestation"))?
        {
            return Ok(Lookup::Attested(link));
        }
    }
    Ok(match recs.first() {
        Some(r) => Lookup::NotReproduced(r["status"].as_str().unwrap_or("not rebuilt yet").into()),
        None => Lookup::NotRebuilt,
    })
}

/// Percent-encodes a query value: package names may hold `+`.
fn query(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

pub enum Outcome {
    /// Signed by a pinned key: `(name, sha256)` of each product.
    Good(Vec<(String, String)>),
    /// No signature by a pinned key: the key IDs the link names.
    Bad(Vec<String>),
}

/// Checks a signed in-toto link (in-toto 0.9 metadata: Ed25519 over the
/// canonical JSON of `signed`); reads its products only if a pinned key signed it.
pub fn verify(data: &[u8], keys: &[&PubKey]) -> Result<Outcome> {
    let v: Value = serde_json::from_slice(data).context("link: not JSON")?;
    let signed = &v["signed"];
    if signed["_type"].as_str() != Some("link") {
        bail!("not an in-toto link");
    }
    let msg = cjson::encode(signed)?;
    let sigs = v["signatures"]
        .as_array()
        .context("link without signatures")?;
    let good = sigs.iter().any(|s| {
        let Some(sig) = s["sig"].as_str().and_then(|h| hex::decode(h).ok()) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&sig) else {
            return false;
        };
        keys.iter().any(|k| match k {
            PubKey::Ed25519(vk) => vk.verify_strict(&msg, &sig).is_ok(),
            _ => false,
        })
    });
    if !good {
        return Ok(Outcome::Bad(
            sigs.iter()
                .filter_map(|s| s["keyid"].as_str().map(String::from))
                .collect(),
        ));
    }
    let products = signed["products"]
        .as_object()
        .context("link without products")?;
    Ok(Outcome::Good(
        products
            .iter()
            .filter_map(|(n, d)| {
                d["sha256"]
                    .as_str()
                    .map(|h| (n.clone(), h.to_ascii_lowercase()))
            })
            .collect(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keyring;

    const PACMAN: &str = "pacman-7.1.0.r9.g54d9411-4-x86_64.pkg.tar.zst";

    #[test]
    fn package_names() {
        assert_eq!(package_name(PACMAN), Some("pacman"));
        assert_eq!(
            package_name("lib32-gcc-libs-15.1.1+r7-1-x86_64.pkg.tar.zst"),
            Some("lib32-gcc-libs")
        );
        assert_eq!(package_name("libc6_2.41-12_amd64.deb"), Some("libc6"));
        assert_eq!(package_name("musl-1.2.5-r10.apk"), Some("musl"));
        assert_eq!(package_name("hello.exe"), None);
        assert_eq!(package_name("x-1-x86_64.pkg.tar.zst"), None);
    }

    #[test]
    fn query_values_are_encoded() {
        assert_eq!(query("gtk+3"), "gtk%2B3");
        assert_eq!(query("archlinux"), "archlinux");
    }

    /// reproducible.archlinux.org's genuine link for pacman, and its key: a
    /// PEM with an explicit NULL parameter, which rebuilderd writes.
    #[test]
    fn archlinux_link_verifies() {
        let link = include_bytes!(
            "../tests/fixtures/rebuilderd/pacman-7.1.0.r9.g54d9411-4-x86_64.pkg.tar.zst.link.json"
        );
        let keys =
            keyring::parse(include_bytes!("../tests/fixtures/rebuilderd/archlinux.pem")).unwrap();
        let refs: Vec<&PubKey> = keys.iter().collect();
        let Outcome::Good(products) = verify(link, &refs).unwrap() else {
            panic!("the instance's own signature didn't verify");
        };
        assert_eq!(
            products,
            vec![(
                PACMAN.to_string(),
                "e7b847d2989de38ec17ce9e2ca2a7b585ca61604dda0c73bc285b44005b234b1".to_string()
            )]
        );

        // One byte of the claim changed: no longer theirs.
        let edited = String::from_utf8(link.to_vec())
            .unwrap()
            .replacen("e7b847", "e7b848", 2);
        assert!(matches!(
            verify(edited.as_bytes(), &refs).unwrap(),
            Outcome::Bad(_)
        ));
    }
}
