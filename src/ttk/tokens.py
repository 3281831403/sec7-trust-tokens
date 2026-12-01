"""Trust token issuance and redemption pipeline.

A request walks four ordered stages: the issuer descriptor is parsed and
normalised, the signed challenge is parsed and verified, a batch of tokens is
issued against the issuer budget, and each token then moves through its
lifecycle before it may be redeemed.  Every function is pure: the state handed
in is never mutated and a failed stage returns it unchanged.
"""

from __future__ import annotations

import hashlib
import hmac

VERSIONS = (1, 2)
STATUSES = ("issued", "held", "spent", "expired")
ISSUER_PARAMS = ("key", "v", "b")
CHALLENGE_FIELDS = ("nonce", "exp", "sig")
_HEX = "0123456789abcdef"


def _norm_origin(value):
    if not isinstance(value, str):
        raise ValueError("invalid issuer")
    scheme, sep, rest = value.strip().partition("://")
    scheme = scheme.lower()
    if not sep or scheme != "https" or not rest:
        raise ValueError("invalid issuer")
    if "\\" in rest:
        raise ValueError("invalid issuer")
    authority = rest
    for stop in ("/", "?", "#"):
        authority = authority.split(stop, 1)[0]
    if "@" in authority or authority.startswith("["):
        raise ValueError("invalid issuer")
    host, colon, port = authority.partition(":")
    host = host.rstrip(".").lower()
    labels = host.split(".")
    if not host or any(not label or len(label) > 63 for label in labels):
        raise ValueError("invalid issuer")
    if not colon:
        return "https://" + host
    if not (port.isascii() and port.isdigit()):
        raise ValueError("invalid issuer")
    number = int(port)
    if not 0 < number < 65536:
        raise ValueError("invalid issuer")
    if number == 443:
        return "https://" + host
    return "https://" + host + ":" + str(number)


def parse_issuer(raw):
    """Parse ``<origin>;key=<id>;v=<1|2>;b=<1..64>`` into a descriptor."""
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError("invalid issuer")
    parts = raw.split(";")
    origin = _norm_origin(parts[0])
    seen = {}
    warnings = []
    for part in parts[1:]:
        part = part.strip()
        if not part:
            continue
        name, sep, value = part.partition("=")
        name = name.strip().lower()
        if not sep or not name:
            raise ValueError("invalid issuer")
        if name not in ISSUER_PARAMS:
            warnings.append("unknown:" + name)
            continue
        if name in seen:
            warnings.append("duplicate:" + name)
            continue
        seen[name] = value.strip()
    key_id = seen.get("key", "").lower()
    if key_id and not (len(key_id) == 8 and all(ch in _HEX for ch in key_id)):
        warnings.append("key-invalid")
        key_id = ""
    version = 1
    if "v" in seen:
        if seen["v"] in ("1", "2"):
            version = int(seen["v"])
        else:
            warnings.append("version-invalid")
    batch = 1
    if "b" in seen:
        text = seen["b"]
        if text.isascii() and text.isdigit() and 1 <= int(text) <= 64:
            batch = int(text)
        else:
            warnings.append("batch-invalid")
    return {
        "origin": origin,
        "key_id": key_id,
        "version": version,
        "batch": batch,
        "warnings": sorted(set(warnings)),
    }


def parse_challenge(raw):
    """Parse ``nonce=<32 hex>;exp=<seconds>;sig=<64 hex>``."""
    if not isinstance(raw, str):
        raise ValueError("invalid challenge")
    fields = {}
    warnings = []
    for part in raw.split(";"):
        part = part.strip()
        if not part:
            continue
        name, sep, value = part.partition("=")
        name = name.strip().lower()
        if not sep or name not in CHALLENGE_FIELDS:
            raise ValueError("invalid challenge")
        if name in fields:
            warnings.append("duplicate:" + name)
            continue
        fields[name] = value.strip()
    for name in CHALLENGE_FIELDS:
        if name not in fields:
            raise ValueError("invalid challenge")
    nonce = fields["nonce"].lower()
    if len(nonce) != 32 or any(ch not in _HEX for ch in nonce):
        raise ValueError("invalid challenge")
    expires = fields["exp"]
    if not (expires.isascii() and expires.isdigit()):
        raise ValueError("invalid challenge")
    signature = fields["sig"].lower()
    if len(signature) != 64 or any(ch not in _HEX for ch in signature):
        raise ValueError("invalid challenge")
    return {
        "nonce": nonce,
        "expires_at": int(expires),
        "signature": signature,
        "warnings": sorted(set(warnings)),
    }


def _signing_input(challenge):
    nonce = str(challenge["nonce"]).strip().lower()
    return "ttk1:" + nonce + ":" + str(int(challenge["expires_at"]))


def _mac(challenge, key):
    digest = hmac.new(
        key.encode("utf-8"), _signing_input(challenge).encode("ascii"), hashlib.sha256
    )
    return digest.hexdigest()


def sign_challenge(challenge, key):
    """Return the lowercase hex signature for one parsed challenge."""
    if not isinstance(challenge, dict) or not isinstance(key, str) or not key:
        raise ValueError("invalid signing input")
    return _mac(challenge, key)


def verify_challenge(challenge, key, now):
    """Check signature and freshness; both codes are reported together."""
    if not isinstance(challenge, dict):
        raise ValueError("invalid challenge")
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    codes = []
    if now > int(challenge.get("expires_at", 0)):
        codes.append("expired")
    expected = ""
    if isinstance(key, str) and key:
        expected = _mac(challenge, key)
    provided = str(challenge.get("signature", "")).lower()
    if not expected or not hmac.compare_digest(expected, provided):
        codes.append("signature-invalid")
    codes = sorted(set(codes))
    return {"ok": not codes, "codes": codes}


def _copy(state):
    return {
        "tokens": {key: dict(value) for key, value in state["tokens"].items()},
        "budget": dict(state["budget"]),
        "nonces": dict(state["nonces"]),
    }


def _check_state(state):
    if not isinstance(state, dict):
        raise ValueError("invalid state")
    for name in ("tokens", "budget", "nonces"):
        if not isinstance(state.get(name), dict):
            raise ValueError("invalid state")
    for token in state["tokens"].values():
        if not isinstance(token, dict) or token.get("status") not in STATUSES:
            raise ValueError("invalid state")


def issue(state, issuer, challenge, key, count, now):
    """Issue ``count`` tokens for one verified challenge."""
    _check_state(state)
    if not isinstance(issuer, dict):
        raise ValueError("invalid issuer")
    if not isinstance(count, int) or isinstance(count, bool) or count < 1:
        raise ValueError("invalid count")
    if not isinstance(challenge, dict):
        raise ValueError("invalid challenge")
    nonce = str(challenge.get("nonce", "")).strip().lower()
    if not nonce or "expires_at" not in challenge:
        raise ValueError("invalid challenge")
    verdict = verify_challenge(challenge, key, now)
    if not verdict["ok"]:
        return {"state": _copy(state), "codes": verdict["codes"], "tokens": ()}
    if nonce in state["nonces"]:
        return {"state": _copy(state), "codes": ["replay"], "tokens": ()}
    if not str(issuer.get("key_id", "")):
        return {"state": _copy(state), "codes": ["issuer-untrusted"], "tokens": ()}
    used = state["budget"].get(issuer["origin"], 0)
    if count > issuer["batch"] - used:
        return {"state": _copy(state), "codes": ["batch-exhausted"], "tokens": ()}
    new = _copy(state)
    ids = []
    for index in range(count):
        digest = hashlib.sha256((nonce + ":" + str(index)).encode("ascii")).hexdigest()
        token_id = digest[:16]
        new["tokens"][token_id] = {
            "status": "issued",
            "issuer": issuer["origin"],
            "expires_at": int(challenge["expires_at"]),
        }
        ids.append(token_id)
    new["budget"][issuer["origin"]] = used + count
    new["nonces"][nonce] = count
    return {"state": new, "codes": [], "tokens": tuple(ids)}


def hold(state, token_id, now):
    """Move one token from issued to held; repeating the call is a no-op."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    token = state["tokens"].get(token_id)
    if token is None:
        return {"state": _copy(state), "codes": ["unknown-token"]}
    if token["status"] == "spent":
        return {"state": _copy(state), "codes": ["token-spent"]}
    if token["status"] == "expired" or now > token["expires_at"]:
        return {"state": _copy(state), "codes": ["token-expired"]}
    if token["status"] == "held":
        return {"state": _copy(state), "codes": []}
    new = _copy(state)
    new["tokens"][token_id]["status"] = "held"
    return {"state": new, "codes": []}


def redeem(state, token_id, now):
    """Spend one held token; every refusal leaves the state untouched."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    token = state["tokens"].get(token_id)
    if token is None:
        return {"state": _copy(state), "codes": ["unknown-token"]}
    if token["status"] == "spent":
        return {"state": _copy(state), "codes": ["token-spent"]}
    if token["status"] == "expired" or now > token["expires_at"]:
        return {"state": _copy(state), "codes": ["token-expired"]}
    if token["status"] != "held":
        return {"state": _copy(state), "codes": ["hold-required"]}
    new = _copy(state)
    new["tokens"][token_id]["status"] = "spent"
    return {"state": new, "codes": []}


def advance(state, now):
    """Expire every live token past its deadline; safe to call repeatedly."""
    _check_state(state)
    if not isinstance(now, int) or isinstance(now, bool):
        raise ValueError("invalid time")
    new = _copy(state)
    expired = []
    for token_id in sorted(new["tokens"]):
        token = new["tokens"][token_id]
        if token["status"] in ("issued", "held") and now > token["expires_at"]:
            token["status"] = "expired"
            expired.append(token_id)
    return {"state": new, "expired": tuple(expired)}


def summary(state):
    """Aggregate one state by status and by issuer."""
    _check_state(state)
    by_status = {name: 0 for name in STATUSES}
    by_issuer = {}
    for token in state["tokens"].values():
        status = token["status"]
        if status in by_status:
            by_status[status] += 1
        issuer = token["issuer"]
        by_issuer[issuer] = by_issuer.get(issuer, 0) + 1
    return {
        "total": len(state["tokens"]),
        "by_status": by_status,
        "by_issuer": by_issuer,
        "budget": dict(state["budget"]),
    }
