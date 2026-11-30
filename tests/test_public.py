"""Public smoke tests for the trust token pipeline."""

from __future__ import annotations

from ttk import (
    advance,
    hold,
    issue,
    parse_challenge,
    parse_issuer,
    redeem,
    sign_challenge,
    verify_challenge,
)

NONCE = "0123456789abcdef0123456789abcdef"
OTHER = "fedcba9876543210fedcba9876543210"


def _state():
    return {"tokens": {}, "budget": {}, "nonces": {}}


def _issuer(**over):
    base = {
        "origin": "https://issuer.example",
        "key_id": "ab12cd34",
        "version": 2,
        "batch": 4,
        "warnings": [],
    }
    base.update(over)
    return base


def _signed(nonce=NONCE, expires_at=1700, key="k1"):
    challenge = {"nonce": nonce, "expires_at": expires_at, "signature": ""}
    challenge["signature"] = sign_challenge(challenge, key)
    return challenge


def test_issuer_descriptor_is_normalised() -> None:
    parsed = parse_issuer("HTTPS://Issuer.Example:443/;key=AB12CD34;v=2;b=8")
    assert parsed["origin"] == "https://issuer.example"
    assert parsed["key_id"] == "ab12cd34"
    assert parsed["version"] == 2
    assert parsed["batch"] == 8
    assert parsed["warnings"] == []
    other = parse_issuer("https://issuer.example;v=1;v=2;zz=9;b=0")
    assert other["version"] == 1
    assert other["batch"] == 1
    assert other["warnings"] == ["batch-invalid", "duplicate:v", "unknown:zz"]


def test_challenge_verifies_up_to_the_expiry_second() -> None:
    challenge = _signed()
    assert verify_challenge(challenge, "k1", 1700) == {"ok": True, "codes": []}
    assert verify_challenge(challenge, "k1", 1701) == {"ok": False, "codes": ["expired"]}
    forged = dict(challenge, signature="f" * 64)
    assert verify_challenge(forged, "k1", 1600) == {"ok": False, "codes": ["signature-invalid"]}


def test_issue_spends_the_batch_budget_once() -> None:
    issued = issue(_state(), _issuer(), _signed(), "k1", 3, 1600)
    assert issued["codes"] == []
    assert len(issued["tokens"]) == 3
    assert issued["state"]["budget"] == {"https://issuer.example": 3}
    replay = issue(issued["state"], _issuer(), _signed(), "k1", 1, 1600)
    assert replay["codes"] == ["replay"]
    assert replay["tokens"] == ()
    assert replay["state"]["budget"] == {"https://issuer.example": 3}
    over = issue(issued["state"], _issuer(), _signed(nonce=OTHER), "k1", 2, 1600)
    assert over["codes"] == ["batch-exhausted"]
    assert over["state"] == issued["state"]


def test_redeem_requires_a_prior_hold() -> None:
    issued = issue(_state(), _issuer(), _signed(), "k1", 1, 1600)
    token = issued["tokens"][0]
    early = redeem(issued["state"], token, 1600)
    assert early["codes"] == ["hold-required"]
    assert early["state"] == issued["state"]
    held = hold(issued["state"], token, 1600)
    assert held["codes"] == []
    assert hold(held["state"], token, 1600)["state"] == held["state"]
    spent = redeem(held["state"], token, 1601)
    assert spent["codes"] == []
    assert spent["state"]["tokens"][token]["status"] == "spent"
    again = redeem(spent["state"], token, 1602)
    assert again["codes"] == ["token-spent"]
    assert again["state"] == spent["state"]


def test_advance_expires_every_live_token() -> None:
    issued = issue(_state(), _issuer(), _signed(), "k1", 2, 1600)
    first, second = issued["tokens"]
    held = hold(issued["state"], first, 1600)["state"]
    moved = advance(held, 1701)
    assert moved["expired"] == tuple(sorted((first, second)))
    assert {tok["status"] for tok in moved["state"]["tokens"].values()} == {"expired"}
    assert advance(moved["state"], 1800) == {"state": moved["state"], "expired": ()}