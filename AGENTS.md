# Lateo POC working agreement

This file is the durable operating guide for human contributors and coding agents. It applies to `lateo-im/lateo-poc`; protocol and product documents in `lateo-im/lateo` remain the canonical design reference.

## Sources of truth

At the start of every operative session:

1. Fetch and inspect the current `main` branch. Old ZIP files, local snapshots, chat summaries, and earlier PR descriptions are not authoritative substitutes.
2. Read this file, [`ROADMAP.md`](ROADMAP.md), the active issue, and any active release-readiness record.
3. Use GitHub issues, PRs, milestones, and CI runs for live status. The roadmap records sequencing, not a continuously updated task board.
4. Inspect the actual environment. Do not assume that packages, liboqs builds, environment variables, temporary directories, or processes survived a previous session.
5. Report architectural or protocol ambiguities to the orchestrator. Do not resolve them silently.

The orchestrator coordinates scope and architectural decisions. Operative sessions may be long-lived for a workstream or release, but each issue and PR remains atomic.

## Non-negotiable project constraints

- No global user identity; use pairwise, unidirectional queues and blind relays.
- Production private keys are generated and stored only on clients.
- Do not sign messages: repudiability is an intentional property.
- Do not invent cryptographic primitives or modify liboqs, libmceliece, or their RNGs to simulate deterministic cryptography.
- Do not change algorithm profiles, wire formats, protocol state transitions, or cryptographic parameters outside the approved issue scope.
- Protocol objects use deterministic CBOR. JSON is confined to administrative relay transport and test-vector manifests.
- Production randomness must remain secure. Deterministic hooks are test-only; no process-wide RNG replacement or global `os.urandom` monkeypatching.
- Fixed keys, seeds, ciphertexts, shared secrets, and signatures in fixtures or vectors must be public and explicitly marked test-only.
- Never commit production secrets, credentials, caches, build outputs, binaries, or private key material outside explicitly approved public test-only fixtures and vectors.
- Do not hide compatibility warnings, skip tests silently, or claim independent cryptographic validation from Lateo-generated regression vectors.
- Preserve user-edited documents. Always edit the current repository baseline rather than restoring an older copy.

## Environment and validation

`bootstrap.py` is the single environment entry point for local development and CI. It must remain safe to rerun and must not depend on persistent sandbox state.

Before importing `oqs` or `lateo_poc`, make the verified liboqs and libmceliece shared libraries visible as documented in the README. The bootstrap itself must never trigger liboqs-python's unpinned on-demand installer. Classic McEliece uses only the pinned libmceliece non-`pc` 6960119 adapter; liboqs remains limited to sntrup761 and SLH-DSA.

A clean-checkout GitHub Actions run is the canonical validation. Local validation is useful but does not replace it. Report exactly which commands were executed and their results. If something was not run, say so explicitly.

## Atomic PR contract

Each PR must stay within its issue and must include:

1. A unified patch verified against the current `main` branch.
2. An English PR title.
3. An English PR description with these sections:
   - `Summary`
   - `Design notes`
   - `Validation`
   - `Limitations and follow-up`
4. A concise list of the commands actually executed and their outcomes. This may be included in `Validation`; do not duplicate it in a second validation section.

English is required for issues, PR titles and descriptions, review comments, code comments, and non-obvious docstrings. Keep PR descriptions complete but focused: do not include local workstation paths, irrelevant session logs, or step-by-step GitHub UI instructions.

Every limitation must have a disposition:

- **Resolved**: identify the later PR or CI result that closed it.
- **Must fix before release**: explain the release-blocking reason.
- **Accepted POC limitation**: state why it is safe or appropriate for this proof of concept and document it in the release notes when user-visible.
- **Deferred**: identify the later workstream or follow-up issue; do not leave ownership implicit.

Do not rewrite merged PR descriptions merely to improve style. Preserve them as historical records and use the active release-readiness record for post-merge dispositions. Correct a material factual error explicitly when necessary.

## Release and handoff rules

Release readiness happens after the workstream's final code PR is merged and before the release tag is created. Review all limitations accumulated during the workstream, verify the final CI run, and prepare English release notes. Do not attach obsolete archives from earlier snapshots.

At the end of an operative session, leave the repository and tracker self-explanatory: merge state, CI state, open follow-ups, and the next approved action must be discoverable without reading chat history. A chat summary is only a fallback handoff mechanism, never the canonical project record.
