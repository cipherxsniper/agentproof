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
import json
import re
from datetime import datetime, timezone
from typing import Callable, Optional, Tuple

from .core import ProofChain, export_public_key, verify_log

ATTEST_VERSION = "ap1"
IDENTITY_EVENT = "identity"
_IDENT_RE = re.compile(r"^[A-Za-z0-9._~:/@+-]{1,253}$")
VALID_KINDS = ("domain", "email", "url", "org")


def make_identity_claim(identity: str, kind: str, pubkey_b64: str) -> dict:
    """Build (do not sign) an identity-claim payload."""
    if kind not in VALID_KINDS:
        raise ValueError(f"kind must be one of {VALID_KINDS}, got {kind!r}")
    if not identity or not _IDENT_RE.match(identity):
        raise ValueError(f"identity {identity!r} is empty or has disallowed characters")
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
    from pathlib import Path
    log_path = Path(log_path).expanduser()
    ok, msg = verify_log(
        log_path, pubkey_bytes=pubkey_bytes, signing_key=signing_key,
        keyfile=keyfile, env_var=env_var, keyfile_env_var=keyfile_env_var,
    )
    if not ok:
        return False, {"error": f"chain invalid: {msg}"}

    claim = None
    for line in log_path.read_text().strip().splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        if entry.get("type") == IDENTITY_EVENT:
            claim = entry.get("data") or {}
            break
    if claim is None:
        return False, {"error": "no identity claim found in log"}

    # the claim must name the key that actually signed the chain
    if pubkey_bytes is not None:
        expected_b64 = base64.b64encode(pubkey_bytes).decode()
    else:
        expected_b64 = export_public_key(
            signing_key=signing_key, keyfile=keyfile,
            env_var=env_var, keyfile_env_var=keyfile_env_var,
        )
    if claim.get("pubkey_b64") != expected_b64:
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


def _default_https_fetch(url: str, timeout: float = 8.0, max_bytes: int = 65536) -> str:
    """Minimal stdlib HTTPS GET. HTTPS only; size- and time-bounded."""
    import urllib.request
    if not url.lower().startswith("https://"):
        raise ValueError("domain binding is only checked over HTTPS")
    req = urllib.request.Request(url, headers={"User-Agent": "agentproof-attest"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - https enforced above
        return resp.read(max_bytes + 1)[:max_bytes].decode("utf-8", "replace")


def verify_domain_binding(
    domain: str,
    pubkey_b64: str,
    fetch: Optional[Callable[[str], str]] = None,
) -> Tuple[bool, str]:
    """
    Confirm `domain` vouches for `pubkey_b64` via its /.well-known/agentproof.json.
    `fetch(url) -> text` is injectable (defaults to a stdlib HTTPS GET). Returns
    (True, detail) iff the published document lists the key.
    """
    fetch = fetch or _default_https_fetch
    url = well_known_url(domain)
    try:
        text = fetch(url)
    except Exception as e:  # noqa: BLE001
        return False, f"could not fetch {url}: {type(e).__name__}: {e}"
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        return False, f"{url} did not return valid JSON"
    keys = doc.get("keys") or []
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
    out = set()
    for v in txt_values or []:
        v = v.strip().strip('"')
        m = re.search(r"\bk=([A-Za-z0-9+/=]+)", v)
        if m:
            out.add(m.group(1))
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
    name, _ = dns_txt_record(domain, pubkey_b64)
    lookup = txt_lookup or _system_txt_lookup
    try:
        values = lookup(name)
    except Exception as e:  # noqa: BLE001
        return False, f"TXT lookup for {name} failed: {type(e).__name__}: {e}"
    if pubkey_b64 in _parse_txt_keys(values):
        return True, f"{domain} vouches for this key via DNS TXT at {name}"
    return False, f"no matching key in TXT records at {name}"
