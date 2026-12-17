# Dependency overrides

## azul's crates, from git until they're on crates.io

`signed_note`, `tlog_core`, `tlog_checkpoint` and `tlog_tiles` come from
[cloudflare/azul](https://github.com/cloudflare/azul) at a pinned commit,
through `[patch.crates-io]` in `Cargo.toml`. Their 0.4.0 isn't on crates.io
(its latest there is 0.2.0, April 2025, and `tlog_core` and
`tlog_checkpoint` were never published): tracked in
[cloudflare/azul#16](https://github.com/cloudflare/azul/issues/16) (our
request: [comment](https://github.com/cloudflare/azul/issues/16#issuecomment-7802222646)).

They're why quorum is on ed25519-dalek 3, p256 0.14 and sha2 0.11: the 0.2
crates were on ed25519-dalek 2, whose key types and spki 0.7 traits don't
mix with the newer line (Dependabot's ed25519-dalek bump, #2, broke the
build on 2026-12-06 for that; `4e0d9e9` undid it).

**The pin:** `daba8ea94a90cf35993cea6429f5c7dcd2f13064` (azul's main,
2026-12-16), in `Cargo.toml` and `Cargo.lock`, and its content hash in
`flake.nix` (`azulHashes`), so Nix fetches it in its sandbox and a
rebuilder's machine needs no git. Moving it: change the `rev`s,
`cargo update -p signed_note`, put a dummy hash in `flake.nix` and take
the real one from the forge's CI error ("got: sha256-…"), and note that
quorum.exe's hash changes. It's GitHub, not the forge, so anyone can
rebuild quorum.exe.

**Backup:** azul is mirrored on the forge
([quine-global/azul](https://forge.in.quineglobal.com/quine-global/azul),
a pull mirror, every 8 hours). If it ever leaves GitHub, put a copy on
GitHub under quine-global and point the `[patch]` there.

**Once they're on crates.io:** delete the `[patch.crates-io]` section,
`cargo update -p signed_note -p tlog_core -p tlog_checkpoint -p
tlog_tiles`, test, and delete this file.
