"""
agentproof.attest — bind a signing key to a real-world identity.

`verify_log(pubkey_bytes=...)` proves a signature came from *a* key, but nothing
says *whose* key it is — anyone can generate a keypair and sign. This module adds
identity in two layers:

1. **Self-attested identity claim** (in-chain). The signer signs an "identity"
   event binding its public key to a claimed identity (a domain, email, URL, or
   org). `read_identity` returns the claim and confirms it was signed by that very
   key. This proves "whoever holds this key *claims* to be X" — structured and
   signed, but not yet that they *are* X.

2. **Independent domain binding** (out-of-band). To prove the key really belongs
   to a domain, the domain owner vouches for it through a channel only they
   control:
     - **`.well-known`** — host `https://<domain>/.well-known/agentproof.json`
       listing the public key(s). TLS already proves domain control, so a
       successful HTTPS fetch that lists the key is a real binding.
     - **DNS TXT** — publish `_agentproof.<domain>  TXT  "v=ap1; k=<pubkey>"`.
       Only the domain owner can set DNS, so finding the key there binds it.

I/O (HTTP fetch, DNS lookup) is injectable, so verification is testable offline
and the module keeps the project's "stdlib only" footprint (the default fetcher
is `urllib`; DNS TXT has no stdlib resolver, so a lookup callable is required or
a best-effort system `nslookup` is used).
"""
import base64
import re
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Optional, Tuple

from . import _format as F
from .core import ProofChain, _resolve_pub, export_public_key

ATTEST_VERSION = "ap1"
IDENTITY_EVENT = "identity"
_IDENT_RE = re.compile(r"^[A-Za-z0-9._~:/@+-]{1,253}$")
VALID_KINDS = ("domain", "email", "url", "org")
_LABEL = r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?"
# At least two labels, and the last one is not a number, so no IP address in any spelling gets through.
_DOMAIN_RE = re.compile(rf"(?:{_LABEL}\.)+(?!\d+\Z|0x)[a-z0-9](?:[a-z0-9-]{{0,61}}[a-z0-9])\Z")


def valid_domain(domain) -> str:
    """
    The lower-case host name, or ValueError. Plain ASCII host names only: no user info, port, path,
    trailing dot or IP address. Write an international name in its xn-- form, so that look-alike letters
    are visible.
    """
    d = domain.lower() if isinstance(domain, str) and domain.isascii() else None
    if d is None or len(d) > 253 or not _DOMAIN_RE.match(d):
        raise ValueError(f"not a valid domain name: {ascii(domain)[:80]}")
    return d


def _check_identity(identity, kind):
    if kind not in VALID_KINDS:
        raise ValueError(f"kind must be one of {VALID_KINDS}, got {ascii(kind)[:40]}")
    if not isinstance(identity, str) or not _IDENT_RE.fullmatch(identity):
        raise ValueError(f"identity {ascii(identity)[:80]} is empty or has disallowed characters")
    if kind == "domain":
        valid_domain(identity)


def make_identity_claim(identity: str, kind: str, pubkey_b64: str) -> dict:
    """Build (do not sign) an identity-claim payload."""
    _check_identity(identity, kind)
    return {
        "attest_version": ATTEST_VERSION,
        "identity": identity,
        "kind": kind,
        "pubkey_b64": pubkey_b64,
        "issued_at": datetime.now(timezone.utc).isoformat(),
    }


def sign_identity(chain: ProofChain, identity: str, kind: str = "domain") -> dict:
    """
    Sign an identity claim into `chain`, binding the chain's own key to
    `identity`. The claim's pubkey is derived from the signing key, so the claim
    always matches the key that signs it. Returns the signed entry.
    """
    pub_b64 = export_public_key(
        signing_key=chain._signing_key, keyfile=chain._keyfile,
        env_var=chain._env_var, keyfile_env_var=chain._keyfile_env_var,
    )
    claim = make_identity_claim(identity, kind, pub_b64)
    return chain.sign_event(IDENTITY_EVENT, claim)


def read_identity(
    log_path,
    pubkey_bytes: Optional[bytes] = None,
    signing_key=None,
    keyfile=None,
    env_var: str = "AGENTPROOF_SIGNING_KEY",
    keyfile_env_var: str = "AGENTPROOF_KEYFILE",
) -> Tuple[bool, dict]:
    """
    Verify `log_path` and return its identity claim.

    Returns (True, claim_dict) if the chain verifies and contains an identity
    event whose claimed pubkey matches the verifying key; (False, {"error": ...})
    otherwise. `claim_dict` carries identity / kind / pubkey_b64 / issued_at.
    """
    pub = _resolve_pub(pubkey_bytes, signing_key, keyfile, env_var, keyfile_env_var)
    claims = []
    rep = F.scan(Path(log_path).expanduser(), pub,
                 lambda i, x: claims.append(x.entry.get("data")) if x.entry.get("type") == IDENTITY_EVENT else None)
    if not rep.ok:
        return False, {"error": f"chain invalid: {rep.reason}"}
    if not claims:
        return False, {"error": "no identity claim found in log"}
    claim = claims[0]
    if not isinstance(claim, dict):
        return False, {"error": "identity claim is malformed"}
    try:
        _check_identity(claim.get("identity"), claim.get("kind"))
    except ValueError as e:
        return False, {"error": f"identity claim is malformed: {e}"}

    # the claim must name the key that actually signed the chain
    if claim.get("pubkey_b64") != base64.b64encode(pub).decode():
        return False, {"error": "identity claim names a different key than the one that signed the chain"}
    return True, claim


# --------------------------------------------------------------------------- #
# .well-known channel (HTTPS; TLS proves domain control)
# --------------------------------------------------------------------------- #

def well_known_url(domain: str) -> str:
    return f"https://{domain}/.well-known/agentproof.json"


def well_known_document(pubkeys_b64, identity: Optional[str] = None) -> dict:
    """The JSON a domain owner hosts at /.well-known/agentproof.json."""
    if isinstance(pubkeys_b64, str):
        pubkeys_b64 = [pubkeys_b64]
    doc = {"attest_version": ATTEST_VERSION, "keys": list(pubkeys_b64)}
    if identity:
        doc["identity"] = identity
    return doc


class _SameHostRedirect(urllib.request.HTTPRedirectHandler):
    """
    Follow a redirect only to https on the very same host and port. TLS proves control of the host that
    was asked; a redirect elsewhere would let some other host, or a plain-http network, answer for it.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        from urllib.parse import urlsplit
        old, new = urlsplit(req.full_url), urlsplit(newurl)
        if new.scheme != "https" or new.netloc.lower() != old.netloc.lower():
            raise ValueError("refused a redirect to another host or to a non-https address")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener():
    return urllib.request.build_opener(_SameHostRedirect)


def _default_https_fetch(url: str, timeout: float = 8.0, max_bytes: int = 65536) -> str:
    """Minimal stdlib HTTPS GET. HTTPS only, same-host redirects only, size- and time-bounded."""
    if not url.lower().startswith("https://"):
        raise ValueError("domain binding is only checked over HTTPS")
    req = urllib.request.Request(url, headers={"User-Agent": "agentproof-attest"})
    with _opener().open(req, timeout=timeout) as resp:
        body = resp.read(max_bytes + 1)
    if len(body) > max_bytes:
        raise ValueError(f"document is larger than {max_bytes} bytes")
    return body.decode("utf-8")


def _check_key(pubkey_b64) -> None:
    F.check_pubkey(F.b64_strict(pubkey_b64, 32, "public key"))


def verify_domain_binding(
    domain: str,
    pubkey_b64: str,
    fetch: Optional[Callable[[str], str]] = None,
) -> Tuple[bool, str]:
    """
    Confirm `domain` vouches for `pubkey_b64` via its /.well-known/agentproof.json.
    `fetch(url) -> text` is injectable (defaults to a stdlib HTTPS GET that only
    follows same-host https redirects; one you supply should do the same).
    Returns (True, detail) iff the published document is a well-formed "ap1"
    document that lists exactly this key.
    """
    try:
        domain = valid_domain(domain)
        _check_key(pubkey_b64)
    except ValueError as e:
        return False, str(e)
    url = well_known_url(domain)
    try:
        text = (fetch or _default_https_fetch)(url)
    except Exception as e:  # noqa: BLE001
        return False, f"could not fetch {url}: {type(e).__name__}: {e}"
    try:
        doc = F.strict_json(text.encode("utf-8") if isinstance(text, str) else text)[0]
    except (F.FormatError, AttributeError, UnicodeError) as e:
        return False, f"{url} did not return valid JSON: {e}"
    if not isinstance(doc, dict) or doc.get("attest_version") != ATTEST_VERSION:
        return False, f"{url} is not an {ATTEST_VERSION} document"
    keys = doc.get("keys")
    if not isinstance(keys, list) or not all(isinstance(k, str) for k in keys):
        return False, f'{url} is malformed: "keys" must be a list of strings'
    try:
        other = valid_domain(doc.get("identity")) != domain
    except ValueError:
        other = False                       # an organisation or e-mail identity says nothing about the domain
    if other:
        return False, f"{url} says it speaks for a different domain"
    if pubkey_b64 in keys:
        return True, f"{domain} vouches for this key at {url}"
    return False, f"{domain}'s well-known document does not list this key"


# --------------------------------------------------------------------------- #
# DNS TXT channel (no stdlib resolver — lookup is injectable)
# --------------------------------------------------------------------------- #

def dns_txt_record(domain: str, pubkey_b64: str) -> Tuple[str, str]:
    """Return (name, value) the domain owner should publish as a TXT record."""
    return (f"_agentproof.{domain}", f"v={ATTEST_VERSION}; k={pubkey_b64}")


def _parse_txt_keys(txt_values) -> set:
    """Keys from records of the form `v=ap1; k=<key>`. The version tag must come first, and each tag once."""
    out = set()
    for v in txt_values or []:
        if not isinstance(v, str):
            continue
        tags = [t.strip().partition("=")[::2] for t in v.strip().strip('"').split(";") if t.strip()]
        names = [name.strip() for name, _ in tags]
        if tags and names[0] == "v" and tags[0][1].strip() == ATTEST_VERSION and len(set(names)) == len(names):
            out.update(value.strip() for name, value in tags if name.strip() == "k")
    return out


def _system_txt_lookup(name: str) -> list:
    """Best-effort TXT lookup via the system `nslookup` (used only if no lookup given)."""
    import subprocess
    try:
        out = subprocess.run(["nslookup", "-type=TXT", name],
                             capture_output=True, text=True, timeout=10)
        return re.findall(r'text\s*=\s*"([^"]*)"', out.stdout) or \
            re.findall(r'"([^"]*)"', out.stdout)
    except Exception:  # noqa: BLE001
        return []


def verify_dns_binding(
    domain: str,
    pubkey_b64: str,
    txt_lookup: Optional[Callable[[str], list]] = None,
) -> Tuple[bool, str]:
    """
    Confirm `domain` vouches for `pubkey_b64` via a `_agentproof.<domain>` TXT
    record. `txt_lookup(name) -> list[str]` is injectable; the default shells to
    the system `nslookup` (best effort — pass a real resolver for production).
    """
    try:
        domain = valid_domain(domain)
        _check_key(pubkey_b64)
    except ValueError as e:
        return False, str(e)
    name, _ = dns_txt_record(domain, pubkey_b64)
    lookup = txt_lookup or _system_txt_lookup
    try:
        values = lookup(name)
    except Exception as e:  # noqa: BLE001
        return False, f"TXT lookup for {name} failed: {type(e).__name__}: {e}"
    if pubkey_b64 in _parse_txt_keys(values):
        return True, f"{domain} vouches for this key via DNS TXT at {name}"
    return False, f"no matching key in TXT records at {name}"
