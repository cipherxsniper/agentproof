"""
agentproof.replay -- fixture-based replay verification.

verify_log() (core.py) proves the chain wasn't tampered with: every
hash links to its predecessor, every signature is valid. It does NOT
prove the *decisions* recorded in the chain were correct - a log can
be perfectly hash-chained and signed while still recording a policy
decision that doesn't match what the declared policy rules would
actually produce for that context.

replay_log() closes that gap for the two entry types where it's
checkable without needing the original raw payloads (which are
deliberately never stored, only hashed):

  - policy_decision: re-run the SAME rule set against the recorded
    context and confirm the recomputed decision matches what the log
    claims. Catches a log edited to claim an approval that the
    declared policy would never have granted.

  - tool calls and HTTP calls: if the caller supplies the real request and
    response used during the original run (a "fixture"), replay checks them
    against what the entry committed to. This proves the recorded evidence
    corresponds to specific known payloads, not just "some hash".

A fixture that is wrong, misspelled, never used, or that cannot be checked
makes the replay fail: a check that did not happen is never reported as a pass.

This does NOT replay an http_call against the live network - agentproof
never re-executes side-effecting actions. It only confirms the log is
internally consistent with a supplied policy engine and/or fixture data.
"""

from pathlib import Path
from typing import Optional, Union

from . import _format as F
from .adapters import _hash_json
from .core import _resolve_pub, _seed
from .recorder import _committed, sha256_value

_ROLES = {"request": "args", "args": "args", "response": "result", "result": "result"}


def _check_fixture(i, etype, data, fixture, root):
    """Returns (number of claims checked, None) or (0, reason)."""
    where = f"entry {i} ({etype})"
    if not isinstance(fixture, dict) or not set(fixture) - {"openings"}:
        return 0, f"{where}: the fixture must be a dict with request/args and/or response/result"
    unknown = set(fixture) - set(_ROLES) - {"openings"}
    if unknown:
        return 0, f"{where}: unknown fixture field(s) {sorted(map(str, unknown))}"
    openings = fixture.get("openings") or {}
    stored = {role: (kind, value) for role, kind, value in _committed(data)}
    checked = 0
    for name in (k for k in fixture if k != "openings"):
        role = _ROLES[name]
        if role not in stored:
            return 0, f"{where}: a {name} fixture was supplied, but the entry records no {role}"
        kind, value = stored[role]
        if kind == "sha256":
            good = value in (sha256_value(fixture[name]), _hash_json(fixture[name]))
        else:
            opening = openings.get(role) or openings.get(name) or (root and F.open_commitment(root, role, value))
            if not opening:
                return 0, (f"{where}: the {name} fixture cannot be checked, because the entry stores a commitment. Pass the "
                           f"signing key, or the opening key in the fixture's \"openings\"")
            good = F.check_commitment(value, role, fixture[name], opening)
        if not good:
            return 0, f"{where}: supplied {name} fixture does not match what the log recorded"
        checked += 1
    return checked, None


def replay_log(
    log_path: Union[str, Path],
    policy_engine=None,
    fixtures: Optional[dict] = None,
    pubkey_bytes: Optional[bytes] = None,
    signing_key=None,
    keyfile=None,
):
    """
    Replay a signed log against known-good inputs and confirm every
    checkable decision/evidence entry matches what's recorded.

    policy_engine: an agentproof.policy.PolicyEngine instance configured
        with the SAME rules used during the original run. Every
        policy_decision entry in the log is re-evaluated against its
        own recorded context; if the recomputed decision (allowed +
        rule_name) doesn't match what's stored, replay fails at that
        entry. If not provided, policy_decision entries are skipped
        (not verified, not counted as failures).

    fixtures: optional dict mapping entry index (0-based, position in
        the log) -> {"request": <raw request>, "response": <raw
        response>}; "args" and "result" mean the same. For a function
        wrapped by Recorder.record or wrap_tool_call the request is
        {"args": [...], "kwargs": {...}}. Every fixture must be used and
        must match, or the replay fails.

    Entries that store commitments need the signing key (signing_key,
    keyfile, or both omitted with pubkey_bytes omitted too), or per-value
    opening keys: {"request": ..., "openings": {"args": <hex key>}}.

    Returns (True, "<n> claim(s) replayed and matched ...") on success, or
    (False, "<reason>") on the first mismatch. The chain and signatures are
    verified in the same pass: replay is meaningless on a broken log.
    """
    pub = _resolve_pub(pubkey_bytes, signing_key, keyfile)
    root = None
    if signing_key is not None or keyfile is not None or pubkey_bytes is None:
        root = F.commitment_root(_seed(signing_key, keyfile))
    fixtures = dict(fixtures or {})
    entries = []
    rep = F.scan(Path(log_path).expanduser(), pub, lambda i, x: entries.append((i, x.entry)) if (
        i in fixtures or x.entry.get("type") == "policy_decision") else None)
    if not rep.ok:
        return False, f"chain verification failed before replay: {rep.reason}"

    checked = 0
    for i, entry in entries:
        etype, data = entry.get("type"), entry.get("data")
        data = data if isinstance(data, dict) else {}

        if etype == "policy_decision" and policy_engine is not None:
            claimed_allowed, claimed_rule = data.get("allowed"), data.get("rule_name")
            decision = policy_engine.evaluate(data.get("action_type"), data.get("context", {}))
            if decision.allowed != claimed_allowed or decision.rule_name != claimed_rule:
                return False, (
                    f"entry {i} (policy_decision): log claims allowed="
                    f"{claimed_allowed}, rule={claimed_rule!r}, but replaying "
                    f"the supplied policy against the recorded context "
                    f"produces allowed={decision.allowed}, rule={decision.rule_name!r}"
                )
            checked += 1
        if i in fixtures:
            n, problem = _check_fixture(i, etype, data, fixtures.pop(i), root)
            if problem:
                return False, problem
            checked += n
    if fixtures:
        return False, f"fixture(s) for entries that do not exist: {sorted(map(repr, fixtures))} (the log has {rep.count})"
    return True, f"{checked} claim(s) replayed and matched across {rep.count} entries"
