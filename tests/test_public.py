"""Public smoke tests for the CMP message protection exercise."""

from __future__ import annotations

import hashlib

import pytest

from cmpprot import (
    STAGES,
    canonical,
    parse_body,
    parse_header,
    profile,
    protection_value,
    run_exchange,
    seal,
    verify,
)

TXN = hashlib.sha256(b"txn-one").hexdigest()[:32]
OTHER = hashlib.sha256(b"txn-two").hexdigest()[:32]
N1 = hashlib.sha256(b"nonce-one").hexdigest()[:32]
N2 = hashlib.sha256(b"nonce-two").hexdigest()[:32]
N3 = hashlib.sha256(b"nonce-three").hexdigest()[:32]
KEY = hashlib.sha256(b"ra-key").hexdigest()[:32]
CA_KEY = hashlib.sha256(b"ca-key").hexdigest()[:32]
RA = "ra.example.com"
CA = "ca.example.net"
KEYS = [KEY, CA_KEY]


def header(
    sender=RA,
    recipient=CA,
    transaction=TXN,
    nonce=N1,
    protection="signature",
    key_id=KEY,
    implicit_confirm=True,
):
    return {
        "sender": sender,
        "recipient": recipient,
        "transaction": transaction,
        "nonce": nonce,
        "protection": protection,
        "key_id": key_id,
        "implicit_confirm": implicit_confirm,
    }


def body(kind="ir", status="", payload="init"):
    return {"type": kind, "status": status, "payload": payload}


def request(**kwargs):
    return seal(header(**kwargs), body("ir", "", "init"))


def response(**kwargs):
    fields = dict(
        sender=CA,
        recipient=RA,
        nonce=N2,
        key_id=CA_KEY,
        implicit_confirm=False,
    )
    fields.update(kwargs)
    return seal(header(**fields), body("ip", "accepted", "issued"))


def digest(kind= "signature", key_id=KEY, sender=RA, recipient=CA, nonce=N1):
    line = "|".join((sender, recipient, TXN, nonce, "ir", "", "init"))
    return hashlib.sha256((kind + "|" + key_id + "|" + line).encode("ascii")).hexdigest()


def test_headers_fold_and_freeze():
    prof = profile()
    assert prof["stages"] == list(STAGES)
    assert prof["kinds"] == ["signature", "mac"]
    assert prof["max_messages"] == 3
    folded = parse_header(header(sender="RA.Example.COM", recipient="CA.Example.NET"))
    assert folded["sender"] == RA and folded["recipient"] == CA
    assert folded["implicit_confirm"] is True
    with pytest.raises(ValueError):
        parse_header(header(sender=CA))
    with pytest.raises(ValueError):
        parse_header(header(transaction="A" * 32))
    with pytest.raises(ValueError):
        parse_header(header(protection="none"))
    with pytest.raises(ValueError):
        parse_header(dict(header(), extra=1))
    with pytest.raises(ValueError):
        parse_header(header(implicit_confirm=1))
    with pytest.raises(ValueError):
        parse_header(header(key_id=KEY.upper()))
    assert parse_body(body("ip", "accepted", ""))["status"] == "accepted"
    with pytest.raises(ValueError):
        parse_body(body("ip", "ok", ""))
    with pytest.raises(ValueError):
        parse_body(body("ip", "accepted", "bad\npayload"))
    with pytest.raises(ValueError):
        parse_body(dict(body(), extra=1))


def test_protection_digest_and_verify():
    expected = digest()
    assert protection_value(header(), body("ir", "", "init")) == expected
    message = request()
    assert message["value"] == expected
    assert verify(message) is True
    assert canonical(header(), body("ir", "", "init")) == "|".join(
        (RA, CA, TXN, N1, "ir", "", "init")
    )
    with pytest.raises(ValueError):
        verify(dict(message, value="0" * 64))
    with pytest.raises(ValueError):
        verify(dict(message, body=body("ir", "", "tampered")))
    assert seal(header(), body("ir", "", "init")) == message


def test_protection_kind_and_trusted_keys():
    assert run_exchange([request(), response()], KEYS)["state"] == "confirmed"
    mac_request = seal(header(protection="mac"), body("ir", "", "init"))
    mac_response = seal(
        header(
            sender=CA,
            recipient=RA,
            nonce=N2,
            protection="mac",
            key_id=CA_KEY,
            implicit_confirm=False,
        ),
        body("ip", "accepted", "issued"),
    )
    strict = run_exchange([mac_request, mac_response], KEYS)
    assert strict["state"] == "rejected" and strict["stage"] == "protection"
    relaxed = run_exchange([mac_request, mac_response], KEYS, policy="relaxed")
    assert relaxed["state"] == "confirmed"
    untrusted = run_exchange([request(), response()], [KEY])
    assert untrusted["stage"] == "protection"
    with pytest.raises(ValueError):
        run_exchange([request(), response()], ["not-hex"])


def test_transaction_and_nonce_binding():
    swapped = run_exchange([response(), request()], KEYS)
    assert swapped["stage"] == "header" and swapped["transaction"] == ""
    wrong_txn = seal(
        header(sender=CA, recipient=RA, nonce=N2, transaction=OTHER),
        body("ip", "accepted", "issued"),
    )
    bound = run_exchange([request(), wrong_txn], KEYS)
    assert bound["stage"] == "transaction"
    reused = seal(
        header(sender=CA, recipient=RA, nonce=N1),
        body("ip", "accepted", "issued"),
    )
    assert run_exchange([request(), reused], KEYS)["stage"] == "transaction"
    with pytest.raises(ValueError):
        seal(
            header(sender=CA, recipient=CA, nonce=N2),
            body("ip", "accepted", "issued"),
        )


def test_exchange_confirmation_matrix():
    out = run_exchange([request(), response()], KEYS)
    assert out["state"] == "confirmed" and out["stages"] == list(STAGES)
    assert out["transaction"] == TXN and out["confirmed"] is True

    explicit = request(implicit_confirm=False)
    missing = run_exchange([explicit, response()], KEYS)
    assert missing["state"] == "rejected" and missing["stage"] == "confirm"
    cert = seal(
        header(sender=RA, recipient=CA, nonce=N3, implicit_confirm=False),
        body("certconf", "", ""),
    )
    done = run_exchange([explicit, response(), cert], KEYS)
    assert done["state"] == "confirmed" and done["confirmed"] is True

    refused = seal(
        header(sender=CA, recipient=RA, nonce=N2, key_id=CA_KEY, implicit_confirm=False),
        body("ip", "rejected", "policy"),
    )
    assert run_exchange([request(), refused], KEYS)["state"] == "refused"

    fault = run_exchange(
        [
            request(),
            seal(
                header(sender=CA, recipient=RA, nonce=N2, transaction=OTHER),
                body("ip", "accepted", "issued"),
            ),
        ],
        KEYS,
    )
    assert fault["stage"] == "transaction" and fault["transaction"] == ""
    assert fault["stages"] == list(STAGES[:3])
    with pytest.raises(ValueError):
        run_exchange([request(), response()], KEYS, policy="loose")