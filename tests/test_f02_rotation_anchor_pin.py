"""
Ported from PR #2 (sentinel-phase1): `verify_chain_history(..., anchors=...)`.

The handover signature (F02) proves the newer key was genuinely approved by whoever held the older key
at rotation time -- it does not prove which bytes that older key signed BEFORE the handover. Someone who
still holds (or regains) the older key can delete a real older segment, sign a different one in its
place, and hand over to the same newer key again: internally consistent, and verify_chain_history cannot
tell on its own (same residual gap test_anchor.py documents for a single segment). Pinning an anchor
(`{os.path.realpath(path): anchor_dict}`) on a linked older segment closes it, same as for a single log.

Runnable directly (python tests/test_f02_rotation_anchor_pin.py) and under pytest.
"""
import os
import tempfile

from agentproof import generate_key, make_anchor, rotate_key, sign_event, verify_chain_history


def _fresh(d, name):
    return os.path.join(d, name)


def test_pinned_anchor_rejects_a_replaced_older_segment_even_with_a_fresh_handover():
    d = tempfile.mkdtemp(prefix="ap_rot_anchor_")
    old_raw, _ = generate_key()
    old_log, new_log = _fresh(d, "a.log"), _fresh(d, "b.log")

    for i in range(2):
        sign_event(old_log, "step", {"i": i}, signing_key=old_raw)
    real_anchor = make_anchor(old_log, label="published-externally")

    new_raw, _ = generate_key()
    rotate_key(old_log, new_log, new_signing_key=new_raw, old_signing_key=old_raw)

    # the current (here: same, compromised-or-malicious) old key holder deletes the real
    # older segment, signs a different one in its place, and re-rotates to the SAME new key
    os.remove(old_log)
    os.remove(new_log)
    for i in range(2):
        sign_event(old_log, "step", {"i": 999 + i}, signing_key=old_raw)
    rotate_key(old_log, new_log, new_signing_key=new_raw, old_signing_key=old_raw)

    # without a pin this is the documented, residual gap: internally consistent, passes
    ok_unpinned, _ = verify_chain_history(new_log, signing_key=new_raw)
    assert ok_unpinned is True

    # pinning the externally published anchor for the real older segment catches the swap
    ok_pinned, msg = verify_chain_history(
        new_log, signing_key=new_raw, anchors={os.path.realpath(old_log): real_anchor}
    )
    assert ok_pinned is False, msg


def test_pinned_anchor_also_covers_the_newest_segment():
    d = tempfile.mkdtemp(prefix="ap_rot_anchor_")
    raw, _ = generate_key()
    log = _fresh(d, "a.log")
    for i in range(3):
        sign_event(log, "step", {"i": i}, signing_key=raw)
    anchor = make_anchor(log)

    # truncate the newest segment's tail -- expected_head would also catch this, but the
    # anchors= path should too, since it is checked for every segment, not just linked ones
    lines = open(log).read().strip().splitlines()
    open(log, "w").write("\n".join(lines[:2]) + "\n")

    ok, msg = verify_chain_history(log, signing_key=raw, anchors={os.path.realpath(log): anchor})
    assert ok is False, msg


def test_no_anchors_argument_is_fully_backward_compatible():
    d = tempfile.mkdtemp(prefix="ap_rot_anchor_")
    old_raw, _ = generate_key()
    old_log, new_log = _fresh(d, "a.log"), _fresh(d, "b.log")
    sign_event(old_log, "step", {"i": 0}, signing_key=old_raw)
    new_raw, _ = generate_key()
    rotate_key(old_log, new_log, new_signing_key=new_raw, old_signing_key=old_raw)

    ok, msg = verify_chain_history(new_log, signing_key=new_raw)
    assert ok is True, msg
    ok2, msg2 = verify_chain_history(new_log, signing_key=new_raw, anchors=None)
    assert ok2 is True, msg2
    ok3, msg3 = verify_chain_history(new_log, signing_key=new_raw, anchors={})
    assert ok3 is True, msg3


if __name__ == "__main__":
    test_pinned_anchor_rejects_a_replaced_older_segment_even_with_a_fresh_handover()
    print("PASS: pinned anchor rejects a replaced older segment")
    test_pinned_anchor_also_covers_the_newest_segment()
    print("PASS: pinned anchor also covers the newest segment")
    test_no_anchors_argument_is_fully_backward_compatible()
    print("PASS: anchors=None/{} is a no-op")
    print("ALL PASS")
