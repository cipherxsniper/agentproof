"""
Writes test-vectors/. Every file is signed with keys made in memory for this run and thrown away.
The committed vectors are frozen: regenerate only when the format changes, and review the diff.
"""
import base64
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]
from agentproof import _format as F  # noqa: E402
from agentproof import generate_key  # noqa: E402
from helpers import b64, raw_v2_line, v1_line, v2_body  # noqa: E402

OUT = ROOT / "test-vectors"
K, K2 = generate_key()[0], generate_key()[0]
P, P2 = F.ed_pub(K), F.ed_pub(K2)
T = "2026-01-01T00:00:00+00:00"
manifest = []


def put(name, content, rule, ok, note, check="log", pub=P, **more):
    (OUT / name).write_bytes(content)
    manifest.append({"file": name, "check": check, "pubkey": b64(pub), "valid": ok, "rule": rule, "note": note, **more})


def v1(datas, key=K, **extra):
    out, prev = [], "genesis"
    for d in datas:
        line, prev = v1_line(key, "step", d, prev, T, **extra)
        out.append(line.encode())
    return out


def v2(datas, key=K):
    out, prev = [], "genesis"
    for d in datas:
        line, prev = raw_v2_line(key, v2_body("step", d, prev, T))
        out.append(line)
    return out


def join(lines, end=b"\n"):
    return b"".join(x + end for x in lines)


def rehash(line, sig):
    """Replace the signature text of a v1 line and recompute entry_hash, as anyone without the key can."""
    e = json.loads(line)
    body = json.dumps({k: v for k, v in e.items() if k not in ("signature", "entry_hash")}, sort_keys=True).encode()
    e["signature"], e["entry_hash"] = sig, hashlib.sha256(body + sig.encode()).hexdigest()
    return json.dumps(e).encode()


def body(**changes):
    b = {"data": {}, "prev_hash": "genesis", "signed_at": T, "type": "step", "v": 2, **changes}
    return json.dumps({k: v for k, v in b.items() if v is not ...}, sort_keys=True)


def main():
    OUT.mkdir(exist_ok=True)
    for old in OUT.glob("*.json*"):
        old.unlink()
    D = [{"i": 0}, {"i": 1, "text": "café 😀 \u2028", "nested": {"b": [1, None, True], "a": ""}}, {"i": 2}]
    a1, a2 = v1(D), v2(D)
    one = a1[0].decode()
    sig = json.loads(one)["signature"]
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

    # valid
    put("ok-v1.jsonl", join(a1), "chain", True, "three v1 entries")
    put("ok-v2.jsonl", join(a2), "chain", True, "three v2 entries")
    mixed = a1[:1]
    mixed.append(raw_v2_line(K, v2_body("step", {"i": 1}, json.loads(a1[0])["entry_hash"], T))[0])
    put("ok-v1-then-v2.jsonl", join(mixed), "version", True, "a v1 log continued by a v2 writer")
    put("ok-crlf.jsonl", join(a2, b"\r\n"), "lines", True, "CRLF line ends")
    put("ok-blank-lines.jsonl", b"\n" + join(a2, b"\n \n"), "lines", True, "blank lines are skipped and not counted")
    put("ok-no-final-newline.jsonl", join(a2)[:-1], "lines", True, "a complete last line without its newline")
    floats = [{"x": 3.0}, {"x": 0.1}, {"x": 1e16}, {"x": 1e-7}, {"x": -0.0}, {"x": 1.5e300}]
    put("ok-v1-floats.jsonl", join(v1(floats)), "v1-numbers", True, "Python float spellings: 3.0, 1e+16, 1e-07, -0.0")
    put("ok-v2-floats.jsonl", join(v2(floats)), "v2-bytes", True, "v2 signs the stored bytes, so spelling never matters")
    put("ok-v2-foreign-spelling.jsonl", raw_v2_line(K, body(data=...)[:1] + '"data":{"x":3.00,"y":1E2,"z":"\u00e9"}, ' + body(data=...)[1:])[0] + b"\n",
        "v2-bytes", True, "a non-Python writer: other number spellings, raw UTF-8, other spacing in data")
    put("ok-big-integers.jsonl", join(v1([{"x": 2 ** 53 + 1}, {"x": -10 ** 30}])), "v1-numbers", True, "integers beyond 2^53 must not be rounded")
    put("ok-v1-nan.jsonl", join(v1([{"x": float("nan"), "y": float("-inf")}])), "v1-numbers", True, "v1 writers could emit NaN and Infinity")
    put("ok-key-order.jsonl", join(v1([{"\uffff": 1, "\U0001f600": 2, "a": 3, "B": 4, "10": 5, "9": 6, "__proto__": 7}])), "v1-order", True,
        "v1 sorts keys by code point, not by UTF-16 unit; numeric-looking and __proto__ keys are ordinary")
    put("ok-lone-surrogate.jsonl", join(v1([{"x": "\ud800"}])), "json", True, "an escaped lone surrogate is legal JSON")

    # invalid: lines and JSON
    put("bad-empty.jsonl", b"", "empty", False, "an empty log proves nothing")
    for n, c in {"array": b"[]", "number": b"5", "null": b"null", "empty-object": b"{}"}.items():
        put(f"bad-line-{n}.jsonl", c + b"\n", "json", False, "a line must be a JSON object with the required fields")
    put("bad-torn-tail.jsonl", join(a2)[:-60], "json", False, "a partly written last line")
    put("bad-bom.jsonl", b"\xef\xbb\xbf" + join(a2), "json", False, "byte order mark")
    put("bad-utf8.jsonl", join(a1).replace(b'"step"', b'"st\xffep"', 1), "json", False, "invalid UTF-8")
    put("bad-deep.jsonl", b'{"a":' * 600 + b"1" + b"}" * 600 + b"\n", "limits", False, "nested deeper than 500 levels")
    put("bad-duplicate-key.jsonl", one.replace('"data": {', '"data": {"i": 999}, "data": {', 1).encode() + b"\n", "duplicate-keys", False,
        "a second data key: last-wins readers see the signed value, first-wins readers see 999")
    put("bad-duplicate-key-nested.jsonl", one.replace('"i": 0', '"i": 999, "i": 0').encode() + b"\n", "duplicate-keys", False, "the same inside data")
    put("bad-duplicate-key-escaped.jsonl", one.replace('"i": 0', '"\\u0069": 999, "i": 0').encode() + b"\n", "duplicate-keys", False,
        "keys are compared after unescaping")
    # invalid: chain
    put("bad-edited.jsonl", join(a2).replace(b'"i": 1', b'"i": 7'), "entry-hash", False, "one value edited")
    put("bad-removed-middle.jsonl", join([a2[0], a2[2]]), "chain", False, "an entry removed from the middle")
    put("bad-reordered.jsonl", join([a2[0], a2[2], a2[1]]), "chain", False, "two entries swapped")
    put("bad-first-removed.jsonl", join(a2[1:]), "chain", False, "the first entry must have prev_hash genesis")
    put("bad-other-key.jsonl", join(v2(D, K2)), "signature", False, "signed by a different key")
    # invalid: signatures and keys
    put("bad-signature-junk.jsonl", rehash(one, sig[:10] + "!*" + sig[10:]) + b"\n", "base64", False, "junk characters, entry_hash recomputed")
    put("bad-signature-bits.jsonl", rehash(one, sig[:85] + alphabet[alphabet.index(sig[85]) + 1] + "==") + b"\n", "base64", False,
        "non-zero unused bits in the last character")
    put("bad-signature-padding.jsonl", rehash(one, sig.rstrip("=")) + b"\n", "base64", False, "missing padding")
    raw = base64.b64decode(sig)
    high = raw[:32] + int.to_bytes(int.from_bytes(raw[32:], "little") + F._L, 32, "little")
    put("bad-signature-high-s.jsonl", rehash(one, b64(high)) + b"\n", "signature", False, "S + L: a second signature made without the key")
    weak = b"\x01" + b"\x00" * 31
    e = json.loads(one)
    put("bad-weak-key.jsonl", rehash(json.dumps(e), b64(weak + b"\x00" * 32)) + b"\n", "public-key", False,
        "under this small-order public key anyone can sign anything", pub=weak)
    # invalid: v1 numbers
    s = v1([{"x": 3.0, "n": 0}])[0]
    put("bad-v1-respelled-float.jsonl", s.replace(b"3.0", b"3.00") + b"\n", "v1-numbers", False, "same value, different bytes than the signed text")
    put("bad-v1-respelled-int.jsonl", s.replace(b'"n": 0', b'"n": -0') + b"\n", "v1-numbers", False, "-0 is not how a v1 writer spells 0")
    # invalid: v2 layout. Each of these is correctly signed by the key holder, and still not a v2 entry.
    put("bad-version-3.jsonl", raw_v2_line(K, body(v=3))[0] + b"\n", "version", False, "unknown version")
    put("bad-version-1.jsonl", raw_v2_line(K, body(v=1))[0] + b"\n", "version", False, "v1 entries carry no version field")
    put("bad-version-float.jsonl", raw_v2_line(K, body(v=2.0))[0] + b"\n", "version", False, "2.0 is not 2")
    put("bad-version-removed.jsonl", a2[0].replace(b', "v": 2', b"") + b"\n", "version", False, "downgrade attempt")
    put("bad-v2-extra-field.jsonl", raw_v2_line(K, body(extra=1))[0] + b"\n", "v2-layout", False, "unknown top-level field")
    put("bad-v2-missing-type.jsonl", raw_v2_line(K, body(type=...))[0] + b"\n", "v2-layout", False, "missing field")
    put("bad-v2-type-not-text.jsonl", raw_v2_line(K, body(type=5))[0] + b"\n", "v2-layout", False, "type must be a string")
    put("bad-v2-time.jsonl", raw_v2_line(K, body(signed_at="yesterday"))[0] + b"\n", "v2-layout", False, "signed_at must be a UTC timestamp")
    put("bad-v2-nan.jsonl", raw_v2_line(K, body(data={"x": float("nan")}))[0] + b"\n", "v2-numbers", False, "NaN is not JSON")
    put("bad-v2-overflow.jsonl", raw_v2_line(K, body(data={"x": 7}).replace("7", "1e999"))[0] + b"\n", "v2-numbers", False, "a number no reader can hold")
    put("bad-v2-trailing-space.jsonl", a2[0] + b" \n", "v2-layout", False, "bytes after the closing brace are not covered by the signature")
    e = json.loads(a2[0])
    put("bad-v2-moved-fields.jsonl", json.dumps({"signature": e.pop("signature"), "entry_hash": e.pop("entry_hash"), **e}).encode() + b"\n", "v2-layout",
        False, "signature and entry_hash must be last, in that order")

    # rotation
    def seal(key, etype, data, prev="genesis"):
        return F.seal(key, etype, data, prev, T)
    s0, e0 = seal(K, "step", {"i": 0})
    h, eh = seal(K, F.HANDOVER, {"old_pubkey": b64(P), "new_pubkey": b64(P2)}, e0["entry_hash"])
    link = {"prev_chain_log": "rotation-old.jsonl", "prev_chain_entries": 2, "prev_chain_final_hash": eh["entry_hash"], "prev_chain_pubkey": b64(P)}
    r, er = seal(K2, F.ROTATION, link)
    s1, _ = seal(K2, "step", {"i": 1}, er["entry_hash"])
    put("rotation-old.jsonl", join([s0, h]), "rotation", True, "closed by a handover to the new key")
    put("rotation-new.jsonl", join([r, s1]), "rotation", True, "continues rotation-old.jsonl", check="history", pub=P2)
    late, _ = seal(K, "step", {}, eh["entry_hash"])
    put("bad-after-handover.jsonl", join([s0, h, late]), "rotation", False, "nothing may follow a handover")
    put("bad-handover-wrong-old-key.jsonl", join([s0, seal(K, F.HANDOVER, {"old_pubkey": b64(P2), "new_pubkey": b64(P)}, e0["entry_hash"])[0]]),
        "rotation", False, "old_pubkey is not the key that signed the log")
    put("bad-rotation-not-first.jsonl", join([s0, seal(K, F.ROTATION, link, e0["entry_hash"])[0]]), "rotation", False, "key_rotation must be the first entry")
    vic, ev = seal(K, "step", {"victim": True})
    put("rotation-victim.jsonl", join([vic]), "chain", True, "someone else's log, never handed over")
    put("bad-rotation-hijack.jsonl", join([seal(K2, F.ROTATION, {**link, "prev_chain_log": "rotation-victim.jsonl", "prev_chain_entries": 1,
        "prev_chain_final_hash": ev["entry_hash"]})[0]]), "rotation", False, "claims the victim's log without a handover", check="history", pub=P2)
    ln, _ = v1_line(K2, "key_rotation", {"prev_chain_log": "/home/x/rotation-victim.jsonl", "prev_chain_final_hash": ev["entry_hash"],
                                         "prev_chain_pubkey": b64(P)}, "genesis", T)
    put("bad-rotation-legacy-link.jsonl", ln.encode() + b"\n", "rotation-legacy", False, "a v1 link: unauthenticated, never fully verified", check="history", pub=P2)
    ln, _ = v1_line(K, "key_rotation", {"prev_chain_log": "bad-rotation-cycle.jsonl", "prev_chain_final_hash": "0" * 64, "prev_chain_pubkey": b64(P)}, "genesis", T)
    put("bad-rotation-cycle.jsonl", ln.encode() + b"\n", "rotation", False, "names itself as its predecessor", check="history")

    # anchors and expected values, all against ok-v2.jsonl or its first entry
    heads = [json.loads(x)["entry_hash"] for x in a2]
    put("bad-truncated.jsonl", join(a2[:1]), "truncation", False, "valid by itself; caught only by the expected head", check="expect",
        expected_head=heads[2], expected_count=3)

    def anchor(ok, note, file="ok-v2.jsonl", **c):
        manifest.append({"file": file, "check": "anchor", "pubkey": b64(P), "valid": ok, "rule": "anchor", "note": note,
                         "anchor": {"version": 1, "log_head_hash": heads[1], "entry_count": 2, "anchored_at": T, "label": None, **c}})
    anchor(True, "the log grew after the anchor")
    anchor(True, "blank lines do not shift positions", file="ok-blank-lines.jsonl")
    anchor(False, "a different hash at that position", entry_count=3)
    anchor(False, "entries removed", file="bad-truncated.jsonl")
    for c in (0, -1, 2.5, "2", True, None):
        anchor(False, "entry_count must be a whole number of at least 1", entry_count=c)
    anchor(False, "unknown anchor version", version=2)

    doc = {"format": "agentproof test vectors 1",
           "checks": {"log": "verify the file against pubkey", "expect": "same, and it must end at expected_head / expected_count",
                      "anchor": "same, and the anchor must hold", "history": "also verify every earlier segment, looked up in this folder"},
           "vectors": manifest}
    (OUT / "manifest.json").write_bytes((json.dumps(doc, indent=1, ensure_ascii=True) + "\n").encode())
    print(f"{len(manifest)} vectors, {sum(m['valid'] for m in manifest)} valid")


if __name__ == "__main__":
    main()
