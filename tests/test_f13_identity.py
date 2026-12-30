"""Finding 13: a key must only be bound to the domain that really vouches for it."""
import http.server
import json
import threading
import urllib.request

import pytest

from agentproof import attest, read_identity, sign_identity, verify_dns_binding, verify_domain_binding, well_known_document
from agentproof import ProofChain
from helpers import b64, keypair, v1_line

PUB = b64(keypair()[1])
OK = lambda url: json.dumps(well_known_document(PUB))

BAD_DOMAINS = ["acme.com@evil.com", "evil.com/x?", "acme.com:8443", "acme.com#", "user:pw@evil.com", "-x.com", "a..com", "", "localhost",
               "127.0.0.1", "[::1]", "1.2.3", "acme.com.", "acme_.com", "acme.com\n", "a b.com", "аcme.com", "x" * 64 + ".com", "0x7f.1", 5, None]


@pytest.mark.parametrize("domain", BAD_DOMAINS)
def test_bad_domains_are_never_fetched_or_looked_up(domain, tmp_path):
    calls = []
    assert not verify_domain_binding(domain, PUB, fetch=lambda u: calls.append(u) or OK(u))[0]
    assert not verify_dns_binding(domain, PUB, txt_lookup=lambda n: calls.append(n) or [f"v=ap1; k={PUB}"])[0]
    assert calls == []
    with pytest.raises(ValueError):
        sign_identity(ProofChain(tmp_path / "a", signing_key=keypair()[0]), domain, "domain")


def test_a_signed_claim_to_a_trick_domain_is_not_returned_as_identity(tmp_path):
    raw, pub = keypair()
    p = tmp_path / "a.jsonl"
    for bad in ("acme.com@evil.com", 5):
        p.write_text(v1_line(raw, "identity", {"attest_version": "ap1", "identity": bad, "kind": "domain", "pubkey_b64": b64(pub)})[0] + "\n")
        ok, info = read_identity(p, pubkey_bytes=pub)
        assert not ok and "error" in info


def test_good_binding_and_case():
    assert verify_domain_binding("acme.com", PUB, fetch=OK)[0]
    assert verify_domain_binding("Sub.Acme-1.co.uk", PUB, fetch=OK)[0]


@pytest.mark.parametrize("doc", [
    {"keys": PUB + "xx"}, {"attest_version": "ap1", "keys": PUB}, {"attest_version": "ap1", "keys": {PUB: 1}}, {"keys": [PUB]},
    {"attest_version": "ap2", "keys": [PUB]}, [PUB], PUB, None, 5, {"attest_version": "ap1", "keys": [PUB, 5]},
    {"attest_version": "ap1", "keys": [PUB], "identity": "other.com"}])
def test_malformed_documents_do_not_bind(doc):
    assert not verify_domain_binding("acme.com", PUB, fetch=lambda u: json.dumps(doc))[0]


def test_duplicate_keys_and_bad_public_keys_do_not_bind():
    assert not verify_domain_binding("acme.com", PUB, fetch=lambda u: '{"attest_version":"ap1","keys":["x"],"keys":["%s"]}' % PUB)[0]
    for bad in ("", "B", PUB[:-1], PUB + "\n", None):
        assert not verify_domain_binding("acme.com", bad, fetch=lambda u: json.dumps({"attest_version": "ap1", "keys": [bad]}))[0]
        assert not verify_dns_binding("acme.com", bad, txt_lookup=lambda n: [f"v=ap1; k={bad}"])[0]


@pytest.mark.parametrize("txt,ok", [
    (f"v=ap1; k={PUB}", True), (f'"v=ap1; k={PUB}"', True), (f"v=ap1;k={PUB};", True), (f"k={PUB}", False), (f"v=ap2; k={PUB}", False),
    (f"k={PUB}; v=ap1", False), (f"v=ap1; note=k={PUB}", False), (f"v=ap1; k={PUB}; k={PUB}", False), (f"v=ap10; k={PUB}", False), (5, False)])
def test_txt_records_need_the_version_tag(txt, ok):
    assert verify_dns_binding("acme.com", PUB, txt_lookup=lambda n: [txt])[0] is ok


@pytest.mark.parametrize("target,allowed", [("https://acme.com/moved.json", True), ("http://acme.com/x", False), ("https://evil.com/x", False),
                                            ("https://acme.com:444/x", False), ("https://acme.com@evil.com/x", False), ("ftp://acme.com/x", False),
                                            ("https://www.acme.com/x", False)])
def test_redirects_stay_on_the_same_https_host(target, allowed):
    h = attest._SameHostRedirect()
    req = urllib.request.Request("https://acme.com/.well-known/agentproof.json")
    if allowed:
        assert h.redirect_request(req, None, 302, "x", {}, target).full_url == target
    else:
        with pytest.raises(ValueError):
            h.redirect_request(req, None, 302, "x", {}, target)


def test_default_fetch_really_uses_the_redirect_guard(monkeypatch):
    """A live loopback server that redirects to another host, driven through the real opener."""
    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append(self.path)
            self.send_response(302)
            self.send_header("Location", f"http://localhost:{port}/stolen")
            self.end_headers()

        def log_message(self, *a):
            pass
    hits = []
    s = http.server.HTTPServer(("127.0.0.1", 0), H)
    port = s.server_port
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        with pytest.raises(ValueError, match="redirect"):
            attest._opener().open(f"http://127.0.0.1:{port}/start", timeout=5)
        assert hits == ["/start"]
        with pytest.raises(ValueError):
            attest._default_https_fetch(f"http://127.0.0.1:{port}/start")
    finally:
        s.shutdown()


def test_oversized_document_is_an_error_not_a_truncation(monkeypatch):
    import io

    class R(io.BytesIO):
        pass
    monkeypatch.setattr(attest, "_opener", lambda: type("O", (), {"open": staticmethod(lambda req, timeout: R(b"x" * 70000))}))
    with pytest.raises(ValueError, match="larger"):
        attest._default_https_fetch("https://acme.com/x")
