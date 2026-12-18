# Prior art: what else does this, and why quorum exists

quorum's rule: **trust a file when at least *k* of the *n* rebuilders you
pinned signed its exact hash, and none of them signed a different one.** Before
building on, we looked for anything that already does it, or that could be
changed to. This is what we found and decided (2026-12-17/18).

## The search

Every repository on four GitHub topics, as of 2026-12-18:

| Topic | Repositories | Covered |
|---|---|---|
| [reproducible-builds](https://github.com/topics/reproducible-builds) | 819 | all |
| [deterministic-systems](https://github.com/topics/deterministic-systems) | 237 | all |
| [repeatable-builds](https://github.com/topics/repeatable-builds) | 3 | all |
| [verification](https://github.com/topics/verification) | 6,977 | the 1,000 the search API returns, by stars, plus 22 keyword searches within it (rebuild, attestation, threshold, in-toto, sigstore, supply chain, provenance, …) |

2,717 repositories, filtered for verifying artifacts, rebuilds, attestations
and thresholds, then the ~20 serious candidates read in full. quorum is on all
four topics (search didn't list it on `verification` yet).

## What's there

Almost all of it *makes* builds reproducible (earthly, CPM.cmake,
libfaketime, ducible, deterministic-zip, repro-env, zb, …). The rest, against
quorum's rule:

| Project | What it is | Why it isn't quorum |
|---|---|---|
| [in-toto/witness](https://github.com/in-toto/witness) (627★, CNCF) | Attestation and policy engine (in-toto, Rego); Windows builds; a policy can be signed by any key, the user's own included | A step passes on **one** functionary's attestation ([`StepResult.Analyze`](https://github.com/in-toto/go-witness/blob/73b206a51d860beb28b120be4cef116248ae1359/policy/step.go#L66): `len(r.Passed) > 0`): no *k*-of-*n*, no veto. And it reads Witness collections, which no rebuilder of Bitcoin Core or Arch publishes |
| [kpcyrd/rebuilderd](https://github.com/kpcyrd/rebuilderd) (433★) | Rebuilds a distribution's packages, signs an in-toto link per reproduced file | The evidence, not the decision: no client weighs several instances. quorum reads it (the `rebuilderd` feed) |
| [nix-community/lila](https://github.com/nix-community/lila) | Collects Nix builders' output hashes on a server | A dashboard of agreement, Nix store paths only; no check against keys you pinned |
| [obfusk/rbtlog](https://github.com/obfusk/rbtlog) (archived) | Transparency log of Android APK rebuilds (IzzyOnDroid) | Evidence, for Android app-store clients |
| [fepitre/package-rebuilder](https://github.com/fepitre/package-rebuilder) (last push 2022) | Rebuilds Debian, Fedora, Qubes packages into in-toto links | Evidence, for apt-/dnf-in-toto |
| [theadamdanielsson/ggufpacker](https://github.com/theadamdanielsson/ggufpacker) | Rebuilds a GGUF model quant, attests it bit for bit | One rebuilder, one kind of file, no trust policy |
| [Halfblood-Prince/trustcheck](https://github.com/Halfblood-Prince/trustcheck) | Policy over PyPI's Sigstore attestations | Trusts the *publisher's* provenance; no independent rebuilds |
| [typesafe-docs/action-dist-verify](https://github.com/typesafe-docs/action-dist-verify) | Rebuilds a GitHub Action's `dist/` and diffs it | You rebuild it yourself; nothing signed |
| [kpcyrd/i-probably-didnt-backdoor-this](https://github.com/kpcyrd/i-probably-didnt-backdoor-this) | The argument for rebuilds, with instructions | The same philosophy; the answer is "rebuild it yourself" |
| Other "quorum"s (BludIsosceles/quorum, wanqili857-byte/quorum, evidence-quorum, power_house, …) | — | Agreement among AI agents or models, or blockchain replicas |

## The real precedents, on none of those topics

- **[in-toto](https://github.com/in-toto/in-toto)'s step `threshold`**
  (the Python reference implementation): *k* links from distinct authorized
  functionaries, and all of them must report the same materials and products
  ([`verify_threshold_constraints`](https://github.com/in-toto/in-toto/blob/e352b43ad7cb8915d84c36d791aa61346152a0a3/in_toto/verifylib.py#L1190)).
  That's quorum's rule, MISMATCH veto included.
- **[in-toto/apt-transport-in-toto](https://github.com/in-toto/apt-transport-in-toto)**
  uses it: apt refuses a Debian package unless a threshold of rebuilders'
  links agree. Debian only, inside apt, with the layout (and so who counts)
  signed by its owner; 9★, last push 2024-09. Its Fedora sibling,
  dnf-plugin-in-toto, is gone.

So the rule isn't new. Nobody offers it for any file, on Windows, against
the evidence rebuilders actually publish, with trust the user pins.

## Could we change one of them instead?

| Option | Verdict |
|---|---|
| **in-toto (Python) under quorum**: quorum fetches, writes and signs a layout from the user's pins, runs `in-toto-verify` | No. The rule is ~350 of quorum's ~3,900 lines (`check`, `judge`); the rest (feeds, pinning, TUF, the log) stays, and Python joins it on Windows (the charter's M1 is one `.exe`). guix.sigs isn't in-toto links, and rebuilderd's link names (`rebuild <file>`) can't be a layout's fixed steps |
| **A threshold in Witness** | Worth doing, **upstream**, but it doesn't replace quorum: Witness would still read only Witness collections, and writing a policy (functionary key IDs, base64 Rego, `witness sign`) is a DevOps tool's job, not someone checking a download. quorum's `trust add` and its feeds are that missing layer |
| **apt-transport-in-toto** | No: Debian-only and dormant |
| **rebuilderd** | It's the other end (it makes the evidence); quorum now reads it instead |

## Decided

1. **Keep quorum** as the end-user client: it reads the evidence that exists
   (guix.sigs, rebuilderd, cosign / in-toto), pins trust in plain commands,
   and ships as one Windows executable.
2. **Propose a step threshold to Witness**, as an issue before any code: *k*
   collections from distinct functionaries, all reporting the same products,
   with in-toto's semantics as the reference. Useful to Witness users on its
   own, whatever becomes of quorum:
   [in-toto/go-witness#850](https://github.com/in-toto/go-witness/issues/850).
3. **If it lands:** a `witness` feed in quorum, and optionally exporting a
   project's pins and threshold as a Witness policy (or an in-toto layout),
   so `witness verify` reaches the same answer: two front ends to one trust
   model, not rivals.
4. **Prior art to watch:** rebuilderd instances beyond Arch's (each one is
   another rebuilder to pin), and lila, as a possible feed.
