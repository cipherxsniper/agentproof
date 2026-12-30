# Mission: make agentproof survive its own attacker
Repo: cipherxsniper/agentproof. Work on a new branch. Do not push,
publish or deploy. Read all code, SECURITY.md and tests first.

## Phase 1: fix proven holes (failing test first, each)
1. Non-string dict keys cause false "tampered" results.
2. Duplicate JSON keys pass verify. Reject them.
3. Non-object lines raise AttributeError instead of failing cleanly.
4. verify_chain_history accepts a replaced prior segment from the
   current key holder. Require old-key authorization of the new key,
   and accept externally pinned anchors.
5. Tail truncation passes verify_log. Fix the README claim.
Apply shared fixes to tools/agentproof_eval.py too.

## Phase 2: witnessed checkpoints
RFC 6962 Merkle tree with inclusion and consistency proofs. Signed
checkpoints. A witness with its own key that co-signs only consistent
growth and keeps proof of any fork or rollback. Offline proof bundles.

## Phase 3: Sentinel
`agentproof redteam`: a seeded, deterministic adversary that mutates,
truncates, reorders, re-signs, forks and splices logs, with and without
the signing key. State invariants explicitly. Any forgery that verifies
is minimized and saved as a regression test. Report attack classes
caught, missed and out of scope.

## Rules
- Python 3.9+, Linux and Windows; only `cryptography`.
- Existing v0.3.0 logs must still verify. No new signature primitives.
- THREAT_MODEL.md states what is still NOT proven. No claim without a test.
- SECURITY.md: flag the proofchain.com address for me to confirm.
- Stop after Phase 1 and show me the diff.
