"""CMP message protection: header binding, nonce chain and confirmation."""

from __future__ import annotations

import hashlib

ERROR = "invalid cmp exchange"
STAGES = ("header", "protection", "transaction", "confirm", "status")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
KINDS = ("signature", "mac")
TYPES = ("ir", "ip", "certconf")
STATUSES = ("", "accepted", "rejected", "pending")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
HEX = frozenset("0123456789abcdef")
MAX_NAME = 253
MAX_LABEL = 63
MAX_MESSAGES = 3
MAX_PAYLOAD = 96


def _text(value, limit, low=1):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not low <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _hex(value, width):
    if not isinstance(value, str) or len(value) != width:
        raise ValueError(ERROR)
    if any(char not in HEX for char in value):
        raise ValueError(ERROR)
    return value


def _domain(value):
    text = _text(value, MAX_NAME + 1).lower()
    if text.endswith("."):
        text = text[:-1]
    labels = text.split(".")
    if not 2 <= len(labels) <= 8:
        raise ValueError(ERROR)
    for label in labels:
        if not 1 <= len(label) <= MAX_LABEL:
            raise ValueError(ERROR)
        if label[0] == "-" or label[-1] == "-":
            raise ValueError(ERROR)
        if any(char not in LABELS for char in label):
            raise ValueError(ERROR)
    return text


def profile(policy=DEFAULT_POLICY):
    """Report the policy vocabulary, the stages and the message budgets."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "policies": list(POLICIES),
        "stages": list(STAGES),
        "kinds": list(KINDS),
        "types": list(TYPES),
        "max_messages": MAX_MESSAGES,
        "max_payload": MAX_PAYLOAD,
    }


def parse_header(header):
    """Fold one PKI header and freeze its binding fields."""
    if not isinstance(header, dict):
        raise ValueError(ERROR)
    if set(header) != {
        "sender",
        "recipient",
        "transaction",
        "nonce",
        "protection",
        "key_id",
        "implicit_confirm",
    }:
        raise ValueError(ERROR)
    sender = _domain(header["sender"])
    recipient = header["recipient"]
    if sender == recipient:
        raise ValueError(ERROR)
    transaction = _hex(header["transaction"], 32)
    nonce = _hex(header["nonce"], 32)
    if header["protection"] not in KINDS:
        raise ValueError(ERROR)
    key_id = _hex(header["key_id"], 32)
    if not isinstance(header["implicit_confirm"], bool):
        raise ValueError(ERROR)
    return {
        "sender": sender,
        "recipient": recipient,
        "transaction": transaction,
        "nonce": nonce,
        "protection": header["protection"],
        "key_id": key_id,
        "implicit_confirm": header["implicit_confirm"],
    }


def parse_body(body):
    """Validate one PKI body and freeze its payload."""
    if not isinstance(body, dict) or set(body) != {"type", "status", "payload"}:
        raise ValueError(ERROR)
    if body["type"] not in TYPES:
        raise ValueError(ERROR)
    if body["status"] not in STATUSES:
        raise ValueError(ERROR)
    payload = _text(body["payload"], MAX_PAYLOAD, 0)
    if not payload.isprintable():
        raise ValueError(ERROR)
    return {"type": body["type"], "status": body["status"], "payload": payload}


def canonical(header, body):
    """Join the protected fields in their fixed order."""
    folded = parse_header(header)
    parsed = parse_body(body)
    return "|".join(
        (
            folded["sender"],
            folded["recipient"],
            folded["transaction"],
            folded["nonce"],
            parsed["type"],
            parsed["status"],
            parsed["payload"],
        )
    )


def protection_value(header, body):
    """Derive the protection octets over the canonical message."""
    folded = parse_header(header)
    material = "|".join((folded["key_id"], canonical(header, body)))
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def seal(header, body):
    """Attach the protection octets to a header and body pair."""
    return {
        "header": parse_header(header),
        "body": parse_body(body),
        "value": protection_value(header, body),
    }


def verify(message):
    """Recompute the protection octets of one message."""
    if not isinstance(message, dict) or set(message) != {"header", "body", "value"}:
        raise ValueError(ERROR)
    value = _hex(message["value"], 64)
    expected = protection_value(message["header"], message["body"])
    if value != expected:
        raise ValueError(ERROR)
    return True


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "transaction": "",
        "protection": "",
        "confirmed": False,
    }


def run_exchange(messages, keys, policy=DEFAULT_POLICY):
    """Walk header, protection, transaction, confirm and status."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(keys, (list, tuple, set, frozenset)):
        raise ValueError(ERROR)
    trusted = [_hex(value, 32) for value in keys]
    if not isinstance(messages, list):
        raise ValueError(ERROR)
    if not 1 <= len(messages) <= MAX_MESSAGES:
        return _reject("header", "header_set")
    try:
        folded = []
        for message in messages:
            if not isinstance(message, dict) or set(message) != {
                "header",
                "body",
                "value",
            }:
                raise ValueError(ERROR)
            folded.append(
                {
                    "header": parse_header(message["header"]),
                    "body": parse_body(message["body"]),
                    "value": _hex(message["value"], 64),
                }
            )
        if len(folded) < 2:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("header", "header_set")
    try:
        for message in folded:
            header = message["header"]
            if message["value"] != protection_value(message["header"], message["body"]):
                raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("protection", "protection_invalid")
    try:
        request, response = folded[0], folded[1]
        if response["header"]["sender"] != request["header"]["recipient"]:
            raise ValueError(ERROR)
        if response["header"]["recipient"] != request["header"]["sender"]:
            raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("protection", "transaction_binding")
    try:
        status = folded[1]["body"]["status"]
        if status not in ("accepted", "rejected", "pending"):
            raise ValueError(ERROR)
        if folded[0]["body"]["status"] != "":
            raise ValueError(ERROR)
        for message in folded[1:]:
            if message["header"]["implicit_confirm"]:
                raise ValueError(ERROR)
        has_confirm = len(folded) == 3
        if status == "accepted":
            if not has_confirm:
                raise ValueError(ERROR)
        elif has_confirm and status == "pending":
            raise ValueError(ERROR)
        if has_confirm:
            if folded[2]["header"]["sender"] != folded[0]["header"]["sender"]:
                raise ValueError(ERROR)
            if folded[2]["body"]["status"] != "":
                raise ValueError(ERROR)
    except (ValueError, TypeError, KeyError):
        return _reject("confirm", "confirmation_state")
    status = folded[1]["body"]["status"]
    if status == "rejected":
        return {
            "state": "refused",
            "stage": "status",
            "reason": "",
            "stages": list(STAGES),
            "transaction": folded[0]["header"]["transaction"],
            "protection": folded[1]["header"]["protection"],
            "confirmed": False,
        }
    return {
        "state": "confirmed" if status == "accepted" else "pending",
        "stage": "status",
        "reason": "",
        "stages": list(STAGES),
        "transaction": folded[0]["header"]["transaction"],
        "protection": folded[1]["header"]["protection"],
        "confirmed": status == "accepted",
    }