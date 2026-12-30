"""
Sentinel phase 1 — regression tests for five proven holes, each written to
fail against the pre-fix code and pass once fixed:

  1. Non-string dict keys cause false "tampered" results.
  2. Duplicate JSON keys pass verify.
  3. Non-object lines raise AttributeError instead of failing cleanly.
  4. verify_chain_history accepts a replaced prior segment from the
     current key holder (no old-key authorization, no external anchor pin).
  5. Tail truncation passes verify_log — documents the real, inherent
     limitation the README overclaimed; paired with a wording fix, not a
     behavior change (anchoring already exists to close this gap).
"""
import base64
import importlib.util
import json
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from agentproof import (
    ProofChainError,
    export_public_key,
    generate_key,
    make_anchor,
    rotate_key,
    sign_event,
    verify_chain_history,
    verify_log,
)
from agentproof.core import UNAUTHENTICATED_ROTATION_MARKER

HERE = Path(__file__).resolve().parent.parent


@pytest.fixture
def tmp_log():
    with tempfile.TemporaryDirectory() as d:
        yield Path(d) / "test.log"


@pytest.fixture
def key():
    return generate_key()


# --- 1. non-string dict keys -------------------------------------------------

def test_non_string_dict_keys_do_not_cause_false_tamper(tmp_log, key):
    raw, _ = key
    # 1, 2, 10 sort differently as ints (1, 2, 10) than as the strings
    # json.loads hands back on verify ("1", "10", "2") -- that mismatch in
    # canonical byte order is exactly what used to make this a false positive.
    sign_event(tmp_log, "weird", {"counters": {1: "a", 2: "b", 10: "c"}}, signing_key=raw)
    ok, msg = verify_log(tmp_log, signing_key=raw)
    assert ok is True, msg


# --- 2. duplicate JSON keys ---------------------------------------------------

def test_duplicate_json_keys_rejected(tmp_log, key):
    raw, _ = key
    entry = sign_event(tmp_log, "tool_call", {"amount": 1}, signing_key=raw)

    # Hand-craft a line with a duplicate "data" key: a fake value first, then
    # the real signed value last. Python's last-wins json.loads reconstructs
    # exactly what was signed (so a naive check-the-hash-matches approach
    # would pass this) -- but a different reader using first-wins semantics
    # would see the fake value. The ambiguity itself must be rejected.
    tampered = (
        '{"type": "tool_call", "data": {"amount": 999}, "data": {"amount": 1}, '
        f'"prev_hash": "genesis", "signed_at": {json.dumps(entry["signed_at"])}, '
        f'"signature": {json.dumps(entry["signature"])}, '
        f'"entry_hash": {json.dumps(entry["entry_hash"])}}}'
    )
    # sanity: this is in fact ambiguous under naive last-wins parsing vs. the
    # original signed content
    assert json.loads(tampered)["data"] == {"amount": 1}
    tmp_log.write_text(tampered + "\n")

    ok, msg = verify_log(tmp_log, signing_key=raw)
    assert ok is False
    assert "duplicate" in msg.lower()


# --- 3. non-object lines ------------------------------------------------------

def test_non_object_line_fails_cleanly(tmp_log, key):
    raw, _ = key
    sign_event(tmp_log, "tool_call", {"i": 0}, signing_key=raw)
    with open(tmp_log, "a") as f:
        f.write(json.dumps([1, 2, 3]) + "\n")  # valid JSON, not an object

    ok, msg = verify_log(tmp_log, signing_key=raw)  # must not raise AttributeError
    assert ok is False
    assert "object" in msg.lower()


def test_non_object_line_scalar_fails_cleanly(tmp_log, key):
    raw, _ = key
    sign_event(tmp_log, "tool_call", {"i": 0}, signing_key=raw)
    with open(tmp_log, "a") as f:
        f.write(json.dumps("just a string") + "\n")

    ok, msg = verify_log(tmp_log, signing_key=raw)
    assert ok is False
    assert "object" in msg.lower()


# --- 4. verify_chain_history / unauthorized rotation --------------------------

def test_verify_chain_history_rejects_rotation_without_authorization(tmp_path, key):
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    new_log = tmp_path / "segment_b.log"
    sign_event(old_log, "step", {"i": 0}, signing_key=old_raw)

    old_final_hash = json.loads(old_log.read_text().strip().splitlines()[-1])["entry_hash"]
    old_pub_b64 = export_public_key(signing_key=old_raw)
    new_raw, _ = generate_key()

    # Build the rotation entry the pre-fix rotate_key would have produced:
    # a self-declared predecessor pubkey/hash, signed only by the NEW key,
    # with nothing proving the OLD key ever authorized this new key.
    sign_event(
        new_log,
        "key_rotation",
        {
            "prev_chain_log": str(old_log),
            "prev_chain_final_hash": old_final_hash,
            "prev_chain_pubkey": old_pub_b64,
        },
        signing_key=new_raw,
    )

    ok, msg = verify_chain_history(new_log, signing_key=new_raw)
    assert ok is False
    assert "authoriz" in msg.lower()


def test_verify_chain_history_rejects_forged_authorization(tmp_path, key):
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    new_log = tmp_path / "segment_b.log"
    sign_event(old_log, "step", {"i": 0}, signing_key=old_raw)

    old_final_hash = json.loads(old_log.read_text().strip().splitlines()[-1])["entry_hash"]
    old_pub_b64 = export_public_key(signing_key=old_raw)
    new_raw, _ = generate_key()
    new_pub_b64 = export_public_key(signing_key=new_raw)

    # attacker does NOT hold old_raw, but signs a plausible-looking
    # "authorization" with a key of their own choosing
    attacker_raw, _ = generate_key()
    attacker_priv = Ed25519PrivateKey.from_private_bytes(attacker_raw)
    forged_msg = json.dumps(
        {
            "action": "authorize_successor",
            "prev_chain_final_hash": old_final_hash,
            "new_pubkey": new_pub_b64,
        },
        sort_keys=True,
    ).encode()
    forged_authorization = base64.b64encode(attacker_priv.sign(forged_msg)).decode()

    sign_event(
        new_log,
        "key_rotation",
        {
            "prev_chain_log": str(old_log),
            "prev_chain_final_hash": old_final_hash,
            "prev_chain_pubkey": old_pub_b64,  # claims the real old key...
            "prev_chain_authorization": forged_authorization,  # ...but signed by someone else
        },
        signing_key=new_raw,
    )

    ok, msg = verify_chain_history(new_log, signing_key=new_raw)
    assert ok is False
    assert "authoriz" in msg.lower()


def test_rotate_key_still_links_segments_with_real_authorization(tmp_path, key):
    """The legitimate path (real old key authorizes the new key) must keep working."""
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    new_log = tmp_path / "segment_b.log"
    for i in range(3):
        sign_event(old_log, "step", {"i": i}, signing_key=old_raw)

    new_raw, _ = generate_key()
    rotate_key(old_log, new_log, new_signing_key=new_raw, old_signing_key=old_raw)
    for i in range(3):
        sign_event(new_log, "step", {"i": 100 + i}, signing_key=new_raw)

    ok, msg = verify_chain_history(new_log, signing_key=new_raw)
    assert ok is True, msg
    assert "7 entries verified" in msg
    assert "2 segments" in msg


def test_verify_chain_history_pinned_anchor_rejects_fabricated_predecessor(tmp_path, key):
    """
    Even with a valid old-key authorization, the *current key holder* can
    replace the entire prior segment (delete it, re-sign a different history
    under the same old key, re-rotate) and the rotation looks perfectly
    self-consistent. An anchor published externally BEFORE the replacement
    closes this: pinning it must catch the swap even though the chain
    re-verifies cleanly on its own.
    """
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    new_log = tmp_path / "segment_b.log"
    for i in range(2):
        sign_event(old_log, "step", {"i": i}, signing_key=old_raw)

    real_anchor = make_anchor(old_log, label="published-externally")

    new_raw, _ = generate_key()
    rotate_key(old_log, new_log, new_signing_key=new_raw, old_signing_key=old_raw)

    # current key holder now rewrites the "old" segment's history entirely
    # and re-rotates against it -- same (compromised or malicious) old key,
    # totally different content
    old_log.unlink()
    for i in range(2):
        sign_event(old_log, "step", {"i": 999 + i}, signing_key=old_raw)
    new_log.unlink()
    rotate_key(old_log, new_log, new_signing_key=new_raw, old_signing_key=old_raw)

    # without a pin, this residual gap is real and documented -- the
    # replacement is internally consistent and verifies on its own
    ok_unpinned, _ = verify_chain_history(new_log, signing_key=new_raw)
    assert ok_unpinned is True

    # pinning the externally published anchor for the real old segment
    # must catch the replacement
    ok_pinned, msg = verify_chain_history(
        new_log, signing_key=new_raw, anchors={str(old_log): real_anchor}
    )
    assert ok_pinned is False


# --- 5. tail truncation (documents the limitation; no behavior change) --------

def test_rotation_authorization_cannot_be_copied_to_a_different_new_key(tmp_path, key):
    """
    A valid authorization binds (prev_chain_final_hash, new_pubkey) under
    the old key's signature. Copying a real authorization + its
    prev_chain_pubkey/prev_chain_final_hash onto a rotation entry that is
    actually signed by a DIFFERENT new key must fail -- the authorization
    was never produced for that key.
    """
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    legit_new_log = tmp_path / "segment_b.log"
    attacker_log = tmp_path / "segment_c.log"

    sign_event(old_log, "step", {"i": 0}, signing_key=old_raw)
    legit_new_raw, _ = generate_key()
    rotate_key(old_log, legit_new_log, new_signing_key=legit_new_raw, old_signing_key=old_raw)

    # steal the real rotation entry's data wholesale (the valid
    # authorization + its matching claims) and splice it onto a segment
    # signed by a totally different key the old key never authorized
    stolen_data = json.loads(legit_new_log.read_text().strip().splitlines()[0])["data"]
    attacker_raw, _ = generate_key()
    sign_event(attacker_log, "key_rotation", stolen_data, signing_key=attacker_raw)

    ok, msg = verify_chain_history(attacker_log, signing_key=attacker_raw)
    assert ok is False
    assert "authoriz" in msg.lower()


def test_rotation_authorization_cannot_be_copied_to_a_different_checkpoint(tmp_path, key):
    """
    Same idea, other axis: a real authorization is bound to a specific
    prev_chain_final_hash. If the same old key later advances further and
    rotates again, the EARLIER authorization must not be replayable to
    vouch for the SAME new key against a claim of the LATER checkpoint
    (or any checkpoint other than the one it actually signed).
    """
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    new_log = tmp_path / "segment_b.log"

    sign_event(old_log, "step", {"i": 0}, signing_key=old_raw)
    early_hash = json.loads(old_log.read_text().strip().splitlines()[-1])["entry_hash"]
    old_pub_b64 = export_public_key(signing_key=old_raw)
    new_raw, _ = generate_key()
    new_pub_b64 = export_public_key(signing_key=new_raw)

    # produce a REAL authorization signature for the early checkpoint
    early_auth_msg = json.dumps(
        {"action": "authorize_successor", "prev_chain_final_hash": early_hash, "new_pubkey": new_pub_b64},
        sort_keys=True,
    ).encode()
    old_priv = Ed25519PrivateKey.from_private_bytes(old_raw)
    early_authorization = base64.b64encode(old_priv.sign(early_auth_msg)).decode()

    # the old chain advances further after that authorization was minted
    sign_event(old_log, "step", {"i": 1}, signing_key=old_raw)
    later_hash = json.loads(old_log.read_text().strip().splitlines()[-1])["entry_hash"]

    # attacker reuses the EARLY authorization but claims the LATER checkpoint
    sign_event(
        new_log,
        "key_rotation",
        {
            "prev_chain_log": str(old_log),
            "prev_chain_final_hash": later_hash,
            "prev_chain_pubkey": old_pub_b64,
            "prev_chain_authorization": early_authorization,
        },
        signing_key=new_raw,
    )

    ok, msg = verify_chain_history(new_log, signing_key=new_raw)
    assert ok is False
    assert "authoriz" in msg.lower()


# --- downgrade attack: legacy (unauthenticated) rotations -------------------

def test_forged_rotation_without_authorization_fails_by_default(tmp_path, key):
    """
    The literal downgrade attack: forge a rotation entry claiming an
    arbitrary predecessor, with no old-key authorization at all. Must be
    rejected by default -- no flag, no anchor pin.
    """
    old_raw, _ = key
    old_log = tmp_path / "segment_a.log"
    new_log = tmp_path / "segment_b.log"
    sign_event(old_log, "step", {"i": 0}, signing_key=old_raw)

    old_final_hash = json.loads(old_log.read_text().strip().splitlines()[-1])["entry_hash"]
    old_pub_b64 = export_public_key(signing_key=old_raw)
    new_raw, _ = generate_key()

    sign_event(
        new_log,
        "key_rotation",
        {
            "prev_chain_log": str(old_log),
            "prev_chain_final_hash": old_final_hash,
            "prev_chain_pubkey": old_pub_b64,
            # no prev_chain_authorization at all
        },
        signing_key=new_raw,
    )

    ok, msg = verify_chain_history(new_log, signing_key=new_raw)
    assert ok is False
    assert "authoriz" in msg.lower()

    # explicit escape hatch: caller opts in, and the result SAYS so
    ok2, msg2 = verify_chain_history(new_log, signing_key=new_raw, allow_unauthenticated_rotation=True)
    assert ok2 is True
    assert UNAUTHENTICATED_ROTATION_MARKER in msg2

    # alternative escape hatch: a pinned anchor on the prior segment
    anchor = make_anchor(old_log)
    ok3, msg3 = verify_chain_history(new_log, signing_key=new_raw, anchors={str(old_log): anchor})
    assert ok3 is True
    assert UNAUTHENTICATED_ROTATION_MARKER in msg3

    # a pin that doesn't actually match the real segment still fails, even
    # with the pin "present" -- presence alone isn't the proof, holding is
    bad_anchor = dict(anchor, log_head_hash="0" * len(anchor["log_head_hash"]))
    ok4, msg4 = verify_chain_history(new_log, signing_key=new_raw, anchors={str(old_log): bad_anchor})
    assert ok4 is False


# --- 3. verify logs generated by the unmodified master branch ---------------

@pytest.fixture(scope="module")
def master_worktree():
    """A real checkout of origin's master branch (pre-Phase-1 code), via
    `git worktree`, so logs generated with it are genuine legacy artifacts
    -- not hand-crafted approximations of what old code would have written."""
    repo_root = HERE
    wt_path = Path(tempfile.gettempdir()) / f"ap_master_wt_{uuid.uuid4().hex[:8]}"
    r = subprocess.run(
        ["git", "worktree", "add", "--detach", str(wt_path), "master"],
        cwd=repo_root, capture_output=True, text=True,
    )
    if r.returncode != 0:
        pytest.skip(f"could not create master worktree: {r.stderr}")
    try:
        yield wt_path
    finally:
        subprocess.run(["git", "worktree", "remove", "--force", str(wt_path)], cwd=repo_root, capture_output=True)


@pytest.fixture
def master_logs(master_worktree, tmp_path):
    """Plain log + a rotated 2-segment chain, both generated by running the
    unmodified master branch's own sign_event/rotate_key."""
    script = f"""
import sys, json, base64
sys.path.insert(0, {str(master_worktree)!r})
from agentproof import sign_event, rotate_key, generate_key, export_public_key

old_raw, _ = generate_key()
old_pub_b64 = export_public_key(signing_key=old_raw)
plain_log = {str(tmp_path / "plain_master.log")!r}
for i in range(3):
    sign_event(plain_log, "step", {{"i": i}}, signing_key=old_raw)

seg_a = {str(tmp_path / "segment_a_master.log")!r}
seg_b = {str(tmp_path / "segment_b_master.log")!r}
for i in range(2):
    sign_event(seg_a, "step", {{"i": i}}, signing_key=old_raw)
new_raw, _ = generate_key()
new_pub_b64 = export_public_key(signing_key=new_raw)
entry = rotate_key(seg_a, seg_b, new_signing_key=new_raw, old_signing_key=old_raw)
for i in range(2):
    sign_event(seg_b, "step", {{"i": 100 + i}}, signing_key=new_raw)

print(json.dumps({{
    "rotation_data_keys": sorted(entry["data"].keys()),
    "old_pub_b64": old_pub_b64,
    "new_pub_b64": new_pub_b64,
}}))
"""
    r = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    info = json.loads(r.stdout.strip().splitlines()[-1])
    return {
        "plain_log": tmp_path / "plain_master.log",
        "segment_a": tmp_path / "segment_a_master.log",
        "segment_b": tmp_path / "segment_b_master.log",
        "old_pub": base64.b64decode(info["old_pub_b64"]),
        "new_pub": base64.b64decode(info["new_pub_b64"]),
        "rotation_data_keys": info["rotation_data_keys"],
    }


def test_master_branch_rotation_entry_has_no_authorization_field(master_logs):
    # sanity: confirms we're really exercising the pre-fix shape, not a stand-in
    assert "prev_chain_authorization" not in master_logs["rotation_data_keys"]


def test_master_generated_plain_log_still_verifies(master_logs):
    ok, msg = verify_log(master_logs["plain_log"], pubkey_bytes=master_logs["old_pub"])
    assert ok is True
    assert "3 entries verified" in msg


def test_master_generated_rotation_rejected_then_allowed_explicitly(master_logs):
    seg_b, old_seg, new_pub = master_logs["segment_b"], master_logs["segment_a"], master_logs["new_pub"]

    ok, msg = verify_chain_history(seg_b, pubkey_bytes=new_pub)
    assert ok is False
    assert "authoriz" in msg.lower()

    ok2, msg2 = verify_chain_history(seg_b, pubkey_bytes=new_pub, allow_unauthenticated_rotation=True)
    assert ok2 is True
    assert UNAUTHENTICATED_ROTATION_MARKER in msg2
    assert "5 entries verified" in msg2
    assert "2 segments" in msg2

    anchor = make_anchor(old_seg)
    ok3, msg3 = verify_chain_history(seg_b, pubkey_bytes=new_pub, anchors={str(old_seg): anchor})
    assert ok3 is True
    assert UNAUTHENTICATED_ROTATION_MARKER in msg3


def test_tail_truncation_is_not_caught_by_verify_log_alone(tmp_log, key):
    """
    Hash-chaining catches edits/inserts/reorders and interior deletions (a
    later entry's prev_hash stops matching). Dropping the trailing entries
    leaves nothing downstream to notice -- verify_log has no way to know
    entries used to exist. This is the real, inherent reason anchoring
    (anchor.py) exists, and why the README/docstring wording was fixed to
    stop claiming "any deletion" is caught.
    """
    raw, _ = key
    for i in range(5):
        sign_event(tmp_log, "step", {"i": i}, signing_key=raw)

    lines = tmp_log.read_text().strip().splitlines()
    tmp_log.write_text("\n".join(lines[:3]) + "\n")  # drop the last 2 entries

    ok, msg = verify_log(tmp_log, signing_key=raw)
    assert ok is True
    assert "3 entries verified" in msg


def test_make_anchor_rejects_duplicate_key_in_last_line(tmp_log, key):
    """anchor.py reads the log's tail by hand too -- same ambiguity class as
    verify_log, so a duplicated entry_hash key in the final line must not
    let make_anchor silently mint an anchor off the wrong value."""
    raw, _ = key
    entry = sign_event(tmp_log, "step", {"i": 0}, signing_key=raw)
    real_hash = entry["entry_hash"]
    fake_hash = "0" * len(real_hash)
    tampered = (
        f'{{"type": "step", "data": {{"i": 0}}, "prev_hash": "genesis", '
        f'"signed_at": {json.dumps(entry["signed_at"])}, '
        f'"signature": {json.dumps(entry["signature"])}, '
        f'"entry_hash": {json.dumps(fake_hash)}, "entry_hash": {json.dumps(real_hash)}}}'
    )
    assert json.loads(tampered)["entry_hash"] == real_hash
    tmp_log.write_text(tampered + "\n")

    with pytest.raises(ProofChainError):
        make_anchor(tmp_log)


def test_readme_no_longer_overclaims_deletion_detection():
    readme = (HERE / "README.md").read_text()
    assert "any edit, deletion, or insertion breaks" not in readme


# --- shared fixes applied to tools/agentproof_eval.py --------------------------

@pytest.fixture
def eval_tool():
    spec = importlib.util.spec_from_file_location("agentproof_eval", HERE / "tools" / "agentproof_eval.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_eval_tool_duplicate_keys_rejected(eval_tool):
    key = eval_tool.ed_pub.__module__  # no-op touch to keep import used
    raw = bytes(range(32))
    # build a legitimately signed single-entry chain, then splice a duplicate key
    entry = {"type": "model.exam_result", "data": {"right": 1}, "prev_hash": "genesis",
              "signed_at": "2026-01-01T00:00:00+00:00"}
    msg = eval_tool.canonical(entry)
    sig = base64.b64encode(eval_tool.ed_sign(raw, msg)).decode()
    entry_hash = __import__("hashlib").sha256(msg + sig.encode()).hexdigest()

    tampered = (
        '{"type": "model.exam_result", "data": {"right": 999}, "data": {"right": 1}, '
        '"prev_hash": "genesis", "signed_at": "2026-01-01T00:00:00+00:00", '
        f'"signature": {json.dumps(sig)}, "entry_hash": {json.dumps(entry_hash)}}}'
    )
    assert json.loads(tampered)["data"] == {"right": 1}

    pub = eval_tool.ed_pub(raw)
    ok, why = eval_tool.verify_lines([tampered], pub)
    assert ok is False
    assert "duplicate" in why.lower()


def test_eval_tool_non_object_line_fails_cleanly(eval_tool):
    raw = bytes(range(32))
    pub = eval_tool.ed_pub(raw)
    ok, why = eval_tool.verify_lines([json.dumps([1, 2, 3])], pub)
    assert ok is False
    assert "object" in why.lower()


def test_eval_tool_canonical_is_key_order_stable(eval_tool):
    # same guarantee as core.sign_event: canonicalizing must not depend on
    # whether a nested dict's keys happen to be ints vs. the strings a JSON
    # round-trip will hand back later.
    a = eval_tool.canonical({"counters": {1: "a", 2: "b", 10: "c"}})
    b = eval_tool.canonical(json.loads(json.dumps({"counters": {1: "a", 2: "b", 10: "c"}})))
    assert a == b
