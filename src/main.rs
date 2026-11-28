//! quorum: trust a file when enough rebuilders you chose reproduced it.
//!
//! Each project has a feed (where its rebuilders publish signed attestations
//! of the hashes they built) and, in your trust store, the rebuilders you
//! pinned and a threshold. A file passes when at least `threshold` pinned
//! rebuilders signed its exact hash and none signed a different one.

mod dsse;
mod feed;
mod keyring;
mod pgp;
mod source;
mod store;
mod sums;

use std::io::{BufRead, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::SystemTime;

use anyhow::{Context, Result, bail};
use clap::{Parser, Subcommand};

use feed::{Attestation, FeedKind};
use keyring::PubKey;
use pgp::SigStatus;
use source::Source;
use store::{Project, ProjectFile, Rebuilder};

#[derive(Parser)]
#[command(version, about)]
struct Cli {
    /// Trust store [default: %APPDATA%\quorum, or $QUORUM_HOME]
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Check files against the project's pinned rebuilders
    Check {
        /// Project [default: the only one]
        #[arg(short, long)]
        project: Option<String>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
        /// The release [default: from the file name, with the project's release_prefix]
        #[arg(long)]
        release: Option<String>,
        /// Check the file under this name [default: its file name]
        #[arg(long = "as")]
        as_name: Option<String>,
        /// Count OpenPGP signatures from keys that have expired since (never revoked ones)
        #[arg(long)]
        allow_expired: bool,
    },
    /// Manage projects: which feed their attestations come from
    Project {
        #[command(subcommand)]
        cmd: ProjectCmd,
    },
    /// Manage which rebuilders you trust for a project
    Trust {
        /// Project [default: the only one]
        #[arg(short, long, global = true)]
        project: Option<String>,
        #[command(subcommand)]
        cmd: TrustCmd,
    },
    /// Make an Ed25519 key pair for signing attestations: <prefix>.pem and <prefix>.pub.pem
    Keygen { prefix: PathBuf },
    /// Write a signed attestation that you rebuilt these files (for an in-toto feed)
    Attest {
        /// Your private key (PKCS#8 PEM, Ed25519), e.g. from `quorum keygen`
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        release: String,
        /// Where to write it [default: standard output]; publish it as
        /// <release>/<your name>/attestation.dsse.json
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(required = true)]
        files: Vec<PathBuf>,
    },
}

#[derive(Subcommand)]
enum ProjectCmd {
    /// Add a project
    Add {
        name: String,
        /// A known project's settings: bitcoin-core
        #[arg(long, conflicts_with_all = ["feed", "source"])]
        preset: Option<String>,
        #[arg(long, value_enum, required_unless_present = "preset")]
        feed: Option<FeedKind>,
        /// The feed's base URL (https://…) or a local directory
        #[arg(long, required_unless_present = "preset")]
        source: Option<String>,
        /// Infer the release from file names starting with this
        #[arg(long)]
        release_prefix: Option<String>,
    },
    List,
    Remove {
        name: String,
    },
}

#[derive(Subcommand)]
enum TrustCmd {
    /// Show pinned rebuilders and the threshold
    List,
    /// Pin a rebuilder: fetch their key from the feed (or --key-file) and pin its fingerprint
    Add {
        name: String,
        /// The fingerprint you expect, from a source other than the feed; refuses a mismatch
        #[arg(long)]
        fingerprint: Option<String>,
        /// Take the key from this file instead of the feed
        #[arg(long)]
        key_file: Option<PathBuf>,
        /// Pin without asking (only sensible with --fingerprint)
        #[arg(long)]
        yes: bool,
    },
    Remove {
        name: String,
    },
    /// How many pinned rebuilders must agree
    Threshold {
        n: usize,
    },
    /// Re-fetch pinned rebuilders' keys from the feed; fingerprints must not change
    Refresh,
}

fn main() -> ExitCode {
    match run(Cli::parse()) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

fn run(cli: Cli) -> Result<bool> {
    let home = match cli.home {
        Some(h) => h,
        None => store::default_home()?,
    };
    match cli.cmd {
        Cmd::Check {
            project,
            files,
            release,
            as_name,
            allow_expired,
        } => {
            if as_name.is_some() && files.len() > 1 {
                bail!("--as needs a single file");
            }
            let p = open_project(&home, project.as_deref())?;
            let mut ok = true;
            for f in &files {
                ok &= check(&p, f, release.as_deref(), as_name.as_deref(), allow_expired)?;
            }
            Ok(ok)
        }
        Cmd::Project { cmd } => project_cmd(&home, cmd).map(|_| true),
        Cmd::Trust { project, cmd } => {
            let mut p = open_project(&home, project.as_deref())?;
            trust_cmd(&mut p, cmd).map(|_| true)
        }
        Cmd::Keygen { prefix } => keygen(&prefix).map(|_| true),
        Cmd::Attest {
            key,
            release,
            out,
            files,
        } => attest(&key, &release, out.as_deref(), &files).map(|_| true),
    }
}

fn open_project(home: &Path, name: Option<&str>) -> Result<Project> {
    match name {
        Some(n) => Project::open(home, n),
        None => match store::list(home)?.as_slice() {
            [only] => Project::open(home, only),
            [] => bail!("no projects yet: `quorum project add …`"),
            many => bail!("several projects ({}): pass --project", many.join(", ")),
        },
    }
}

fn project_cmd(home: &Path, cmd: ProjectCmd) -> Result<()> {
    match cmd {
        ProjectCmd::Add {
            name,
            preset,
            feed,
            source,
            release_prefix,
        } => {
            let file = match preset.as_deref() {
                Some("bitcoin-core") => ProjectFile {
                    feed: FeedKind::GuixSigs,
                    source: source::GUIX_SIGS_URL.into(),
                    release_prefix: Some(release_prefix.unwrap_or_else(|| "bitcoin-".into())),
                    threshold: None,
                    rebuilders: vec![],
                },
                Some(other) => bail!("no preset {other:?} (there is: bitcoin-core)"),
                None => ProjectFile {
                    feed: feed.context("--feed")?,
                    source: source.context("--source")?,
                    release_prefix,
                    threshold: None,
                    rebuilders: vec![],
                },
            };
            let p = Project::create(home, &name, file)?;
            println!(
                "Added {} ({:?} feed at {}). Next: `quorum trust -p {} add <rebuilder>`.",
                p.name, p.file.feed, p.file.source, p.name
            );
        }
        ProjectCmd::List => {
            for n in store::list(home)? {
                let p = Project::open(home, &n)?;
                println!(
                    "{:<20} {:?}  {}  {} rebuilder(s), threshold {}",
                    n,
                    p.file.feed,
                    p.file.source,
                    p.file.rebuilders.len(),
                    p.threshold()
                );
            }
        }
        ProjectCmd::Remove { name } => {
            Project::remove(home, &name)?;
            println!("Removed {name} and its pinned keys.");
        }
    }
    Ok(())
}

fn normalize_fpr(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase()
}

fn same_fpr(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b)
}

fn pinned_keys(p: &Project, r: &Rebuilder) -> Result<Vec<PubKey>> {
    let keys = keyring::parse(&p.read_key(&r.name)?)?;
    Ok(keys
        .into_iter()
        .filter(|k| r.fingerprints.iter().any(|f| same_fpr(f, &k.fingerprint())))
        .collect())
}

fn trust_cmd(p: &mut Project, cmd: TrustCmd) -> Result<()> {
    let src = Source::parse(&p.file.source);
    let now = SystemTime::now();
    match cmd {
        TrustCmd::List => {
            println!(
                "Project:   {} ({:?} feed at {})",
                p.name, p.file.feed, p.file.source
            );
            println!(
                "Threshold: {} pinned rebuilder(s) must agree",
                p.threshold()
            );
            if p.file.rebuilders.is_empty() {
                println!(
                    "No pinned rebuilders yet: `quorum trust -p {} add <name>`.",
                    p.name
                );
            }
            for r in &p.file.rebuilders {
                let note = match pinned_keys(p, r) {
                    Ok(keys) => keys
                        .iter()
                        .map(|k| k.validity(now))
                        .collect::<Vec<_>>()
                        .join("; "),
                    Err(e) => format!("key unreadable: {e:#}"),
                };
                println!("  {:<20} {}  {}", r.name, r.fingerprints.join(","), note);
            }
        }
        TrustCmd::Add {
            name,
            fingerprint,
            key_file,
            yes,
        } => {
            store::check_name("rebuilder name", &name)?;
            if p.rebuilder(&name).is_some() {
                bail!("{name} is already pinned (`trust refresh` updates keys)");
            }
            let (data, from) = match &key_file {
                Some(f) => (
                    std::fs::read(f).with_context(|| format!("reading {}", f.display()))?,
                    f.display().to_string(),
                ),
                None => {
                    let path = p.file.feed.key_path(&name);
                    let data = src
                        .get(&path)?
                        .with_context(|| format!("no {path} in {}", src.describe()))?;
                    (data, format!("{path} from {}", src.describe()))
                }
            };
            let keys = keyring::parse(&data)?;
            println!("{from}:");
            for k in &keys {
                println!(
                    "  {}  {}  {}",
                    k.fingerprint(),
                    k.kind(),
                    k.label().unwrap_or("")
                );
            }
            let pinned: Vec<String> = match fingerprint.as_deref().map(normalize_fpr) {
                Some(want) => {
                    let Some(k) = keys.iter().find(|k| same_fpr(&k.fingerprint(), &want)) else {
                        bail!("none of these keys has fingerprint {want}; not pinning {name}");
                    };
                    vec![k.fingerprint()]
                }
                None => keys.iter().map(PubKey::fingerprint).collect(),
            };
            // One key, one vote: the threshold counts people, not names.
            for other in &p.file.rebuilders {
                if let Some(f) = pinned
                    .iter()
                    .find(|f| other.fingerprints.iter().any(|o| same_fpr(o, f)))
                {
                    bail!(
                        "{f} is already pinned as {}; a key can only count once",
                        other.name
                    );
                }
            }
            if !yes {
                println!(
                    "Check the fingerprint(s) somewhere other than the feed (the rebuilder,\n\
                     their website, a key you already hold): pinning means trusting what they sign."
                );
                if !confirm(&format!("Pin {name} with {}?", pinned.join(", ")))? {
                    bail!("not pinned");
                }
            }
            p.write_key(&name, &data)?;
            p.file.rebuilders.push(Rebuilder {
                name: name.clone(),
                fingerprints: pinned,
            });
            p.save()?;
            println!(
                "Pinned {name}. {} rebuilder(s), threshold {}.",
                p.file.rebuilders.len(),
                p.threshold()
            );
        }
        TrustCmd::Remove { name } => {
            let before = p.file.rebuilders.len();
            p.file.rebuilders.retain(|r| r.name != name);
            if p.file.rebuilders.len() == before {
                bail!("{name} isn't pinned");
            }
            p.save()?;
            let _ = std::fs::remove_file(p.key_path(&name));
            println!("Removed {name}.");
        }
        TrustCmd::Threshold { n } => {
            if n == 0 {
                bail!("the threshold must be at least 1");
            }
            p.file.threshold = Some(n);
            p.save()?;
            println!("Threshold set to {n}.");
            if n > p.file.rebuilders.len() {
                println!(
                    "Note: only {} rebuilder(s) are pinned, so nothing can pass yet.",
                    p.file.rebuilders.len()
                );
            }
        }
        TrustCmd::Refresh => {
            let mut failed = false;
            for r in p.file.rebuilders.clone() {
                let res = (|| -> Result<String> {
                    let data = src
                        .get(&p.file.feed.key_path(&r.name))?
                        .context("no longer in the feed")?;
                    let keys = keyring::parse(&data)?;
                    if let Some(missing) = r
                        .fingerprints
                        .iter()
                        .find(|f| !keys.iter().any(|k| same_fpr(&k.fingerprint(), f)))
                    {
                        bail!("pinned key {missing} is gone; kept the cached key");
                    }
                    p.write_key(&r.name, &data)?;
                    Ok(keys
                        .iter()
                        .filter(|k| r.fingerprints.iter().any(|f| same_fpr(f, &k.fingerprint())))
                        .map(|k| k.validity(now))
                        .collect::<Vec<_>>()
                        .join("; "))
                })();
                match res {
                    Ok(note) => println!("  {:<20} updated  {note}", r.name),
                    Err(e) => {
                        failed = true;
                        println!("  {:<20} NOT updated: {e:#}", r.name)
                    }
                }
            }
            if failed {
                bail!("some keys weren't refreshed");
            }
        }
    }
    Ok(())
}

fn confirm(question: &str) -> Result<bool> {
    print!("{question} [y/N] ");
    std::io::stdout().flush()?;
    let mut line = String::new();
    std::io::stdin().lock().read_line(&mut line)?;
    Ok(matches!(line.trim(), "y" | "Y" | "yes"))
}

// ── checking ────────────────────────────────────────────────────────────────

enum Verdict {
    Match(SigStatus),
    Mismatch(String),
    NotListed,
    NoAttestation,
    /// With the key(s) the attestation says it was signed by.
    BadSignature(Vec<String>),
    /// A rebuild attestation for another release, moved here.
    WrongRelease(String),
    Error(String),
}

fn check(
    p: &Project,
    file: &Path,
    release: Option<&str>,
    as_name: Option<&str>,
    allow_expired: bool,
) -> Result<bool> {
    let name = match as_name {
        Some(n) => n.to_string(),
        None => file
            .file_name()
            .context("not a file")?
            .to_string_lossy()
            .into_owned(),
    };
    let release = match release {
        Some(r) => r.to_string(),
        None => p
            .file
            .release_prefix
            .as_deref()
            .and_then(|pre| sums::release_from_name(&name, pre))
            .with_context(|| format!("can't tell the release from {name:?}; pass --release"))?,
    };
    store::check_name("release", &release)?;
    let threshold = p.threshold();
    if p.file.rebuilders.is_empty() {
        bail!(
            "no pinned rebuilders: `quorum trust -p {} add <name>`",
            p.name
        );
    }
    if threshold > p.file.rebuilders.len() {
        bail!(
            "threshold {threshold} but only {} pinned rebuilder(s): pin more, or lower it with `trust threshold`",
            p.file.rebuilders.len()
        );
    }

    let src = Source::parse(&p.file.source);
    let hash = sums::sha256_file(file)?;
    println!("{name}");
    println!("  sha256  {hash}");
    println!(
        "  {} {release}, attestations from {}",
        p.name,
        src.describe()
    );

    let now = SystemTime::now();
    // Every key (and subkey) of every pinned rebuilder, to say whose a stray signature is.
    let owners: Vec<(String, String)> = p
        .file
        .rebuilders
        .iter()
        .flat_map(|r| {
            pinned_keys(p, r)
                .unwrap_or_default()
                .iter()
                .flat_map(PubKey::all_fingerprints)
                .map(|f| (f, r.name.clone()))
                .collect::<Vec<_>>()
        })
        .collect();
    let whose = |id: &str| -> String {
        let found = owners.iter().find(|(f, _)| {
            !id.is_empty()
                && (same_fpr(f, id) || f.to_ascii_uppercase().ends_with(&id.to_ascii_uppercase()))
        });
        match found {
            Some((_, owner)) => format!("{id}, {owner}'s key"),
            None => id.to_string(),
        }
    };

    let mut counted = 0usize;
    let mut conflicts = 0usize;
    for r in &p.file.rebuilders {
        let verdict = judge(p, &src, r, &release, &name, &hash, now);
        let signed =
            |c: &Option<SystemTime>| c.map(|c| format!("signed {}", date(c))).unwrap_or_default();
        let (label, detail, counts) = match &verdict {
            Verdict::Match(SigStatus::Good { created }) => ("OK", signed(created), true),
            Verdict::Match(SigStatus::Expired {
                created,
                made_while_valid,
            }) => {
                let counts = allow_expired && *made_while_valid;
                let why = if !made_while_valid {
                    ", after the key expired: never counts"
                } else if !allow_expired {
                    ", key expired since: not counted without --allow-expired"
                } else {
                    ", key expired since"
                };
                (
                    if counts { "OK" } else { "EXPIRED KEY" },
                    format!("{}{why}", signed(created)),
                    counts,
                )
            }
            Verdict::Match(SigStatus::Revoked) => ("REVOKED KEY", "never counts".into(), false),
            Verdict::Match(SigStatus::Bad) => (
                "BAD SIGNATURE",
                "not signed by the pinned key".into(),
                false,
            ),
            Verdict::BadSignature(ids) if ids.is_empty() => (
                "BAD SIGNATURE",
                "not signed by the pinned key".into(),
                false,
            ),
            Verdict::BadSignature(ids) => (
                "BAD SIGNATURE",
                format!(
                    "not by the pinned key (made by {})",
                    ids.iter().map(|i| whose(i)).collect::<Vec<_>>().join("; ")
                ),
                false,
            ),
            Verdict::WrongRelease(theirs) => (
                "WRONG RELEASE",
                format!("their signed attestation is for {theirs}, not {release}"),
                false,
            ),
            Verdict::Mismatch(theirs) => ("MISMATCH", format!("they signed {theirs}"), false),
            Verdict::NotListed => (
                "NOT LISTED",
                "their attestation doesn't include this file".into(),
                false,
            ),
            Verdict::NoAttestation => ("NO ATTESTATION", format!("nothing for {release}"), false),
            Verdict::Error(e) => ("ERROR", e.clone(), false),
        };
        conflicts += usize::from(matches!(verdict, Verdict::Mismatch(_)));
        counted += usize::from(counts);
        println!("  {:<20} {:<15} {}", r.name, label, detail);
    }

    let ok = counted >= threshold && conflicts == 0;
    if ok {
        println!(
            "PASS: {counted} pinned rebuilder(s) reproduced this exact file (threshold {threshold})."
        );
    } else if conflicts > 0 {
        println!(
            "FAIL: {conflicts} pinned rebuilder(s) signed a DIFFERENT hash for {name}. Don't run it: \
             your file doesn't match what they built."
        );
    } else {
        println!(
            "FAIL: only {counted} pinned rebuilder(s) vouch for this file; the threshold is {threshold}."
        );
    }
    Ok(ok)
}

fn judge(
    p: &Project,
    src: &Source,
    r: &Rebuilder,
    release: &str,
    name: &str,
    hash: &str,
    now: SystemTime,
) -> Verdict {
    let res = (|| -> Result<Verdict> {
        let Some(att) = p.file.feed.fetch(src, release, &r.name, name)? else {
            return Ok(Verdict::NoAttestation);
        };
        let keys = pinned_keys(p, r)?;
        let (status, entries) = match att {
            Attestation::PgpSums { sums: data, sig } => {
                let mut status = SigStatus::Bad;
                for k in &keys {
                    if let PubKey::Pgp(c) = k {
                        let s = c.check(&sig, &data, now)?;
                        if rank(&s) > rank(&status) {
                            status = s;
                        }
                    }
                }
                match status {
                    SigStatus::Bad => return Ok(Verdict::BadSignature(pgp::claimed_issuers(&sig))),
                    // A revoked key's word doesn't count, for or against.
                    SigStatus::Revoked => return Ok(Verdict::Match(SigStatus::Revoked)),
                    _ => {}
                }
                // Only now, with the signature checked, read what it says.
                (status, sums::parse(&data))
            }
            Attestation::Dsse(data) => {
                let refs: Vec<&PubKey> = keys.iter().collect();
                match dsse::verify(&data, &refs)? {
                    dsse::Outcome::Bad(ids) => return Ok(Verdict::BadSignature(ids)),
                    dsse::Outcome::Good(st) => {
                        if let Some(theirs) = st.release.filter(|t| t != release) {
                            return Ok(Verdict::WrongRelease(theirs));
                        }
                        let subjects = st.subjects.into_iter().map(|(n, h)| (h, n)).collect();
                        (SigStatus::Good { created: None }, subjects)
                    }
                }
            }
        };
        // entries: (sha256, name), as sums::parse gives them.
        let theirs: Vec<String> = entries
            .into_iter()
            .filter(|(_, n)| n == name)
            .map(|(h, _)| h)
            .collect();
        Ok(match theirs.iter().find(|h| h.as_str() != hash) {
            _ if theirs.is_empty() => Verdict::NotListed,
            Some(other) => Verdict::Mismatch(other.clone()),
            None => Verdict::Match(status),
        })
    })();
    res.unwrap_or_else(|e| Verdict::Error(format!("{e:#}")))
}

pub fn rank(s: &SigStatus) -> u8 {
    match s {
        SigStatus::Bad => 0,
        SigStatus::Revoked => 1,
        SigStatus::Expired {
            made_while_valid: false,
            ..
        } => 2,
        SigStatus::Expired { .. } => 3,
        SigStatus::Good { .. } => 4,
    }
}

// ── making attestations ─────────────────────────────────────────────────────

fn keygen(prefix: &Path) -> Result<()> {
    use ed25519_dalek::pkcs8::{EncodePrivateKey, EncodePublicKey, spki::der::pem::LineEnding};
    let secret = PathBuf::from(format!("{}.pem", prefix.display()));
    let public = PathBuf::from(format!("{}.pub.pem", prefix.display()));
    for f in [&secret, &public] {
        if f.exists() {
            bail!("{} exists; not overwriting a key", f.display());
        }
    }
    if let Some(dir) = secret.parent().filter(|d| !d.as_os_str().is_empty()) {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).map_err(|e| anyhow::anyhow!("no randomness: {e}"))?;
    let sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pem = sk.to_pkcs8_pem(LineEnding::LF)?;
    write_private(&secret, pem.as_bytes())?;
    let pk = sk.verifying_key().to_public_key_pem(LineEnding::LF)?;
    std::fs::write(&public, &pk)?;
    let fpr = keyring::parse(pk.as_bytes())?[0].fingerprint();
    println!("Private key: {} (keep it secret)", secret.display());
    println!(
        "Public key:  {} (publish it as builder-keys/<your name>.pem)",
        public.display()
    );
    println!("Fingerprint: {fpr}");
    Ok(())
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path)?.write_all(data)?;
    Ok(())
}

fn attest(key: &Path, release: &str, out: Option<&Path>, files: &[PathBuf]) -> Result<()> {
    use ed25519_dalek::pkcs8::{DecodePrivateKey, EncodePublicKey, spki::der::pem::LineEnding};
    store::check_name("release", release)?;
    let pem = std::fs::read_to_string(key).with_context(|| format!("reading {}", key.display()))?;
    let sk = ed25519_dalek::SigningKey::from_pkcs8_pem(&pem)
        .context("not an Ed25519 PKCS#8 private key")?;
    let fpr = keyring::parse(
        sk.verifying_key()
            .to_public_key_pem(LineEnding::LF)?
            .as_bytes(),
    )?[0]
        .fingerprint();
    let mut subjects = Vec::new();
    for f in files {
        let name = f
            .file_name()
            .context("not a file")?
            .to_string_lossy()
            .into_owned();
        subjects.push((name, sums::sha256_file(f)?));
    }
    let env = dsse::sign_rebuild(&sk, &fpr, release, &subjects)?;
    match out {
        Some(o) => {
            std::fs::write(o, &env)?;
            eprintln!(
                "Wrote {} ({} file(s), release {release}, key {fpr}).",
                o.display(),
                subjects.len()
            );
        }
        None => print!("{env}"),
    }
    Ok(())
}

/// YYYY-MM-DD, without a date crate (Howard Hinnant's days-to-civil).
pub fn date(t: SystemTime) -> String {
    let Ok(d) = t.duration_since(SystemTime::UNIX_EPOCH) else {
        return "?".into();
    };
    let z = (d.as_secs() / 86400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{day:02}")
}

#[cfg(test)]
mod tests {
    #[test]
    fn dates() {
        use std::time::{Duration, UNIX_EPOCH};
        assert_eq!(super::date(UNIX_EPOCH), "1970-01-01");
        assert_eq!(
            super::date(UNIX_EPOCH + Duration::from_secs(20_000 * 86400)),
            "2024-10-04"
        );
    }
}
