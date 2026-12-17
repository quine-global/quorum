# Dependencies held back

Some dependencies stay on an older major version until a release we depend
on reaches crates.io. Don't merge a bump of them (Dependabot will keep
proposing one) before what's below has happened. The forge's Dependabot
can't ignore them yet.

## ed25519-dalek 2, p256 0.13

(sha2 0.11 and getrandom 0.4 went in on their own, 2026-12-17: quorum's
own code uses them, but the crates below still bring sha2 0.10 and
getrandom 0.2, so the exe carries both until this upgrade. Next: azul's
0.4 crates through `[patch.crates-io]`, pinned to a commit, removed once
they're on crates.io.)

**Waiting for:** azul's 0.4 crates on crates.io: `signed_note`,
`tlog_core`, `tlog_checkpoint` and `tlog_tiles`. Tracked in
[cloudflare/azul#16](https://github.com/cloudflare/azul/issues/16) (our
request: [comment](https://github.com/cloudflare/azul/issues/16#issuecomment-7802222646)).

Both come from [cloudflare/azul](https://github.com/cloudflare/azul). On
crates.io their latest is 0.2.0 (April 2025), which uses ed25519-dalek 2 and
sha2 0.10. azul's main branch already has both at 0.4.0, on ed25519-dalek
3.0.0, p256 0.14.0 and sha2 0.11 (checked 2026-12-17), but hasn't published
them. azul also split `tlog_tiles`
([#230](https://github.com/cloudflare/azul/issues/230)): the Merkle proofs
quorum uses (`check_tree`, `prove_tree`, `record_hash`, in `src/tlog.rs`)
are now in `tlog_core`, and `Checkpoint` (`src/note.rs`) in
`tlog_checkpoint`, neither yet on crates.io.

**Why they move together:** ed25519-dalek 3 and p256 0.14 parse keys
through spki 0.8; ed25519-dalek 2 and p256 0.13 through spki 0.7. Cargo
builds both majors side by side, but their types and traits don't mix:
`signed_note::new_ed25519_verifier_key` takes ed25519-dalek 2's
`VerifyingKey` (`src/note.rs`), and `src/keyring.rs` reads P-256 keys
through `ed25519_dalek::pkcs8`. Bumping ed25519-dalek alone (Dependabot's
#2, merged 2026-12-06) broke the build; `4e0d9e9` undid it.

**When they're out:** in one commit, move to signed_note, tlog_core,
tlog_checkpoint and tlog_tiles 0.4 (imports in `src/tlog.rs` and
`src/note.rs` change), ed25519-dalek 3, and p256 0.14; adapt `src/note.rs` to
signed_note's 0.4 API and the `p256::` uses in `src/keyring.rs`,
`src/dsse.rs` and `src/tuf.rs`; then `nix flake check` and
`nix build .#windows` (the release exe's hash changes).

azul is mirrored on the forge
([quine-global/azul](https://forge.in.quineglobal.com/quine-global/azul),
a pull mirror, every 8 hours) in case its 0.4 crates never reach crates.io:
then this upgrade can take them from there, pinned to a commit.

Not a git dependency on azul meanwhile: the Nix build vendors crates from
`Cargo.lock`, and a release shouldn't carry unreleased code.
