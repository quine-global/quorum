# quorum

Trust a file when **enough rebuilders you chose** reproduced it.

Each project publishes, through a *feed*, what its rebuilders built: each
rebuilder signs the hashes of the files they rebuilt from source. In your own
trust store, you pin the rebuilders you believe (by key fingerprint) and set a
threshold. A file passes when at least *threshold* pinned rebuilders signed
its exact hash, and none of them signed a different one.

It's a single executable with no GnuPG or Python, so it runs on a stock
Windows machine, as well as Linux and macOS. It's milestone M1 of
[quine-global/charter](https://github.com/quine-global/charter): user-chosen
trust for Windows software.

## Example: Bitcoin Core

```
quorum project add bitcoin-core --preset bitcoin-core
quorum trust add achow101 --fingerprint 152812300785C96444D3334D17565732E08E5E41 --yes
quorum trust add fanquake --fingerprint E777299FC265DD04793070EB944D35F9AC3DB76A --yes
quorum trust add hebasto  --fingerprint D1DBF2C4B96F2DEBF4C16654410108112E7EA81F --yes
quorum check bitcoin-32.1-win64-setup.exe
```

```
bitcoin-32.1-win64-setup.exe
  sha256  d4cc64d500fa7713b5e2f3b9d46a215def3c4ed91aa46bf13e4de1a042bf9aa2
  bitcoin-core 32.1, attestations from https://raw.githubusercontent.com/bitcoin-core/guix.sigs/main
  achow101             OK              signed 2026-10-27
  fanquake             OK              signed 2026-10-27
  hebasto              OK              signed 2026-10-27
PASS: 3 pinned rebuilder(s) reproduced this exact file (threshold 3).
```

Without `--fingerprint`, `trust add` shows the key and asks. Check the
fingerprint somewhere other than the feed (the rebuilder, their website, a
key you already hold): pinning means trusting what they sign.

## Example: your own project

Rebuilders make a key once, then attest each release they rebuild:

```
quorum keygen keys/alice          # keys/alice.pem (secret), keys/alice.pub.pem
quorum attest --key keys/alice.pem --release 1.0 \
    --out feed/1.0/alice/attestation.dsse.json  hello-1.0.exe
```

The project publishes the feed (a git repo, a web server, a shared folder):

```
feed/
  builder-keys/alice.pem
  builder-keys/bob.pem
  1.0/alice/attestation.dsse.json
  1.0/bob/attestation.dsse.json
```

Users:

```
quorum project add hello --feed in-toto --source https://example.org/feed --release-prefix hello-
quorum trust -p hello add alice
quorum trust -p hello add bob
quorum trust -p hello threshold 2
quorum check -p hello hello-1.0.exe
```

## Feeds

| Feed | Layout | Signatures |
|---|---|---|
| `guix-sigs` | `<release>/<rebuilder>/all.SHA256SUMS{,.asc}` (else `noncodesigned.*`), keys in `builder-keys/<rebuilder>.gpg`: Bitcoin Core's [guix.sigs](https://github.com/bitcoin-core/guix.sigs) | OpenPGP, detached |
| `in-toto` | `<release>/<rebuilder>/attestation.dsse.json`, keys in `builder-keys/<rebuilder>.pem` | [DSSE](https://github.com/secure-systems-lab/dsse) envelopes holding [in-toto Statements](https://github.com/in-toto/attestation) |

For `in-toto`, a rebuilder's key is an SPKI PEM public key: Ed25519 (what
`quorum keygen` makes), or ECDSA P-256 with SHA-256, DER or raw signatures
(what cosign and much other tooling use). Its fingerprint is the SHA-256 of
the key's DER encoding, which is what the PEM file holds in base64, so
anyone can check it without quorum:
`grep -v -- ----- key.pem | base64 -d | sha256sum`, or
`openssl pkey -pubin -in key.pem -outform DER | sha256sum` (Ed25519 needs
OpenSSL 1.1.1 or later; macOS's LibreSSL can't read it).

Any in-toto Statement counts, whatever its predicate (SLSA provenance, say):
what matters is its subjects, the file names and their SHA-256. Statements
from `quorum attest` also carry the release
(`https://quineglobal.com/quorum/rebuild/v0`), and an attestation moved to
another release's folder is refused (`WRONG RELEASE`).

## Results, per rebuilder

| Result | Meaning | Counts |
|---|---|---|
| `OK` | Their signed attestation lists this file with this hash | yes |
| `MISMATCH` | They signed a **different** hash for this file | fails the check |
| `BAD SIGNATURE` | Not signed by the key you pinned (names the key that did sign, and whose it is if you pinned it for someone else) | no |
| `WRONG RELEASE` | Their attestation is for another release | no |
| `EXPIRED KEY` | OpenPGP key expired since | only with `--allow-expired`, if signed before the expiry |
| `REVOKED KEY` | OpenPGP key revoked | never |
| `NOT LISTED` | Their attestation doesn't include this file | no |
| `NO ATTESTATION` | Nothing from them for this release | no |

Exit codes: 0 pass, 1 fail, 2 error.

## The trust store

```
<home>/projects/<project>/project.toml     feed, source, release_prefix, threshold, pinned rebuilders
<home>/projects/<project>/keys/<name>.key   each rebuilder's key file, as fetched when pinned
```

`<home>` is `--home`, `$QUORUM_HOME`, or `%APPDATA%\quorum`
(`~/.config/quorum` on Linux, `~/Library/Application Support/quorum` on macOS).

Checks use the cached key files, never what the feed serves later, so a
change to the feed's keys can't add or swap a key you trust. `trust refresh`
takes in new expiry dates, subkeys and revocations, and only while every
pinned fingerprint is still there. A key can be pinned for one rebuilder
only: the threshold counts keys, so it can't be met twice by one key.

## Building

```
cargo build --release
cargo test
```

For Windows, from macOS or Linux, with
[cargo-zigbuild](https://github.com/rust-cross/cargo-zigbuild):

```
rustup target add x86_64-pc-windows-gnu
cargo zigbuild --release --target x86_64-pc-windows-gnu
```

On Windows, HTTPS goes through SChannel and the Windows certificate store;
elsewhere through rustls. TLS only protects the download: trust comes from
the signatures.

## Freshness: is this the latest release?

Rebuilders' signatures say a file is genuine, not that it's current: an old
release with a known hole stays genuinely attested forever. A project can
also publish a [TUF](https://theupdateframework.io/) repository whose one
target, `release.json`, says which release is the latest. Its timestamp is
signed again daily, so a server that stops updating, or replays old data,
gets noticed.

The project, once:

```
quorum keygen keys/root        # keep offline
quorum keygen keys/targets; quorum keygen keys/snapshot; quorum keygen keys/timestamp
quorum tuf init tuf --root-key keys/root.pem --targets-key keys/targets.pub.pem \
    --snapshot-key keys/snapshot.pub.pem --timestamp-key keys/timestamp.pub.pem
# prints: Users pin it with: --tuf-root-sha256 <hex>. Publish that on your website too.
```

For each release, and daily (cron, CI):

```
quorum tuf release tuf --release 2.0 --targets-key keys/targets.pem \
    --snapshot-key keys/snapshot.pem --timestamp-key keys/timestamp.pem
quorum tuf refresh tuf --timestamp-key keys/timestamp.pem      # daily; add --snapshot-key weekly
```

Publish the `tuf/` folder (`1.root.json`, `timestamp.json`, `snapshot.json`,
`targets.json`, `targets/release.json`). Users add it to the project:

```
quorum project add hello --feed in-toto --source https://example.org/feed \
    --release-prefix hello- --tuf https://example.org/tuf --tuf-root-sha256 <hex>
```

From then on, `quorum check` first updates the TUF metadata, following the
specification's client workflow: it follows root key rotations
(`quorum tuf rotate-root`), checks every role's signature threshold, lengths
and hashes, and refuses:

- `OUTDATED`: the file is from a release that isn't the latest
  (`--allow-old` checks it anyway, on purpose);
- `FROZEN`: expired metadata;
- `ROLLBACK`: versions lower than ones it has seen;
- signatures from keys the role doesn't have, and roots the trusted root didn't sign.

Supported: Ed25519 and ECDSA P-256 keys, consistent snapshots (when reading),
top-level targets only (no delegations). Written by `quorum tuf`: Ed25519,
no consistent snapshots. Reading repositories made by python-tuf or tuf-on-ci
should work but hasn't been tested.

## Transparency: the same story for everyone

A rebuilder could sign one hash for most people and another for a target.
With a transparency log, an attestation counts only if it's in an
append-only log that everyone sees, so a second hash would be there for
anyone to find.

The log is static files (any web server or git repo):

```
checkpoint            signed note (C2SP tlog-checkpoint), plus witness cosignatures (C2SP tlog-cosignature)
leaves                leaf hashes, 32 bytes each (RFC 6962 tree)
entries/<n>.json      the attestations
```

The log operator:

```
quorum log init log --key keys/log.pem --origin example.org/hello-log   # prints the log's verifier key
quorum log add log --key keys/log.pem --rebuilder alice --release 1.0 feed/1.0/alice/attestation.dsse.json
# guix.sigs: … all.SHA256SUMS --signature all.SHA256SUMS.asc
```

Independent witnesses check that the log only grew since they last looked,
and cosign. The operator attaches their lines:

```
quorum log vkey --key keys/w1.pem --name w1.example --witness            # once: the witness's verifier key
quorum log witness https://example.org/log --log-key <log vkey> --name w1.example \
    --key keys/w1.pem --state w1-state.json --out w1.cosig
quorum log attach log w1.cosig w2.cosig
```

Users add the log to the project:

```
quorum project add hello … --log https://example.org/log --log-key <log vkey> \
    --witness <w1 vkey> --witness <w2 vkey>      # --witness-threshold: default all
```

`quorum check` then verifies the checkpoint (the log's signature and the
witness threshold), that the leaves add up to its root, and that the log
extends the one it saw last time (else `FORK`). A rebuilder's `OK` counts
only if their exact attestation is in the log (else `NOT LOGGED`). A
`MISMATCH` fails the check either way.

`quorum log monitor` reads every entry, verifies the ones by your pinned
rebuilders, and reports `EQUIVOCATION` (a rebuilder signed two hashes for one
file), `DISAGREEMENT` (rebuilders differ about a file) and `MISLABELLED`
(an attestation logged under another release).

Checked against Go's reference code (`golang.org/x/mod/sumdb/note` and
`sumdb/tlog`): it accepts quorum's verifier keys and checkpoint signatures,
and computes the same tree root. Cosignatures follow C2SP tlog-cosignature
but haven't been checked against another implementation. v0 downloads all
leaf hashes (fine for some 100,000 entries); C2SP tiles would scale further.

## Reproducible: rebuild quorum.exe yourself

`quorum.exe` builds byte for byte the same on any Linux machine with Nix:

```
nix build github:quine-global/quorum/<commit>#windows
sha256sum result/bin/quorum.exe
```

It uses the official Rust toolchain with the Windows target's standard
library (fenix, pinned by `flake.lock`), linked by zig, with the crates
vendored from `Cargo.lock` and build paths remapped. At commit `21161095`,
two machines (and one of them twice, `nix build --rebuild`) got
`ed426feea1487d925651a120b28cbc1e7ad51cd74661f29bdc3813c88c3a3574`, and that
exact file passes a Bitcoin Core check on Windows.

So the verifier can be verified the same way: rebuild it, compare, and
trust it once enough people you trust got the same hash.

## Not yet (see the charter)

- **Attested releases of quorum (M5).** Rebuilders don't publish signed
  attestations of quorum's own builds yet.
- One person could pin two keys under two names; pin people you know are
  distinct.
- Tested against: Bitcoin Core 32.1 and 22.0 (guix.sigs), its own
  attestations, ECDSA P-256 signatures made with LibreSSL, on macOS and
  Windows. Not yet against attestations made by cosign itself.
