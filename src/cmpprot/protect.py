"""CMP message protection: header binding, nonce chain and confirmation.

The exchange is validated through five ordered stages::

    header -> protection -> transaction -> confirm -> status

Every stage either advances the exchange or returns a rejection that stops at
the failing stage, reports the stages walked so far and clears the correlation
fields (``transaction`` and ``protection``).  Input messages are never mutated
and the whole walk is deterministic, so identical input always yields identical
output.
"""

from __future__ import annotations

import hashlib

ERROR = "invalid cmp exchange"
STAGES = ("header", "protection", "transaction", "confirm", "status")
POLICIES = ("strict", "relaxed")
DEFAULT_POLICY = "strict"
KINDS = ("signature", "mac")
STRICT_KINDS = ("signature",)
TYPES = ("ir", "ip", "certconf")
REQUEST_TYPE = "ir"
RESPONSE_TYPE = "ip"
CONFIRM_TYPE = "certconf"
RESPONSE_STATUSES = ("accepted", "rejected", "pending")
STATUSES = ("", "accepted", "rejected", "pending")
LABELS = frozenset("abcdefghijklmnopqrstuvwxyz0123456789-")
HEX = frozenset("0123456789abcdef")
MAX_NAME = 253
MIN_LABELS = 2
MAX_LABELS = 8
MAX_LABEL = 63
MAX_MESSAGES = 3
MAX_PAYLOAD = 96
HEX_ID_WIDTH = 32
HEX_DIGEST_WIDTH = 64

HEADER_FIELDS = frozenset(
    ("sender", "recipient", "transaction", "nonce", "protection", "key_id", "implicit_confirm")
)
MESSAGE_FIELDS = frozenset(("header", "body", "value"))
BODY_FIELDS = frozenset(("type", "status", "payload"))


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
    """Fold one entity domain.

    Both sender and recipient go through this same canonicalisation: ASCII,
    lower-cased, the single trailing root dot is folded away, and the remaining
    labels are checked against the segment count/length/charset rules.  Folding
    both sides is what keeps the same entity pair identical across sessions no
    matter how the casing or root dot was written.
    """
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    text = value.lower()
    if text.endswith("."):
        # Fold the explicit root marker; a second dot would leave an empty label
        # and be rejected by the per-label check below.
        text = text[:-1]
    labels = text.split(".")
    if not MIN_LABELS <= len(labels) <= MAX_LABELS:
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
    if not isinstance(header, dict) or frozenset(header) != HEADER_FIELDS:
        raise ValueError(ERROR)
    # Both entities are folded with the identical rules before any comparison
    # or protected-byte construction happens.
    sender = _domain(header["sender"])
    recipient = _domain(header["recipient"])
    if sender == recipient:
        raise ValueError(ERROR)
    transaction = _hex(header["transaction"], HEX_ID_WIDTH)
    nonce = _hex(header["nonce"], HEX_ID_WIDTH)
    protection = header["protection"]
    if protection not in KINDS:
        raise ValueError(ERROR)
    key_id = _hex(header["key_id"], HEX_ID_WIDTH)
    implicit_confirm = header["implicit_confirm"]
    if not isinstance(implicit_confirm, bool):
        raise ValueError(ERROR)
    return {
        "sender": sender,
        "recipient": recipient,
        "transaction": transaction,
        "nonce": nonce,
        "protection": protection,
        "key_id": key_id,
        "implicit_confirm": implicit_confirm,
    }


def parse_body(body):
    """Validate one PKI body and freeze its payload."""
    if not isinstance(body, dict) or frozenset(body) != BODY_FIELDS:
        raise ValueError(ERROR)
    if body["type"] not in TYPES:
        raise ValueError(ERROR)
    if body["status"] not in STATUSES:
        raise ValueError(ERROR)
    payload = _text(body["payload"], MAX_PAYLOAD, 0)
    if not payload.isprintable():
        raise ValueError(ERROR)
    return {"type": body["type"], "status": body["status"], "payload": payload}


def _canonical_text(header, body):
    """Join the seven protected body/header fields in their fixed order."""
    return "|".join(
        (
            header["sender"],
            header["recipient"],
            header["transaction"],
            header["nonce"],
            body["type"],
            body["status"],
            body["payload"],
        )
    )


def canonical(header, body):
    """Join the protected fields in their fixed order."""
    return _canonical_text(parse_header(header), parse_body(body))


def protection_value(header, body):
    """Derive the protection octets over the canonical message.

    The digest input is the three outer segments joined by ``|``: the
    protection kind, the trusted key identifier and the seven-field canonical
    body.
    """
    folded_header = parse_header(header)
    parsed_body = parse_body(body)
    material = "|".join(
        (
            folded_header["protection"],
            folded_header["key_id"],
            _canonical_text(folded_header, parsed_body),
        )
    )
    return hashlib.sha256(material.encode("ascii")).hexdigest()


def seal(header, body):
    """Attach the protection octets to a header and body pair."""
    parsed_header = parse_header(header)
    parsed_body = parse_body(body)
    return {
        "header": parsed_header,
        "body": parsed_body,
        "value": protection_value(parsed_header, parsed_body),
    }


def verify(message):
    """Recompute the protection octets of one message."""
    if not isinstance(message, dict) or frozenset(message) != MESSAGE_FIELDS:
        raise ValueError(ERROR)
    value = _hex(message["value"], HEX_DIGEST_WIDTH)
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


def _terminal(state, transaction, protection):
    return {
        "state": state,
        "stage": "status",
        "reason": "",
        "stages": list(STAGES),
        "transaction": transaction,
        "protection": protection,
        "confirmed": state == "confirmed",
    }


def run_exchange(messages, keys, policy=DEFAULT_POLICY):
    """Walk header, protection, transaction, confirm and status."""
    if policy not in POLICIES:
        raise ValueError(ERROR)
    if not isinstance(keys, (list, tuple, set, frozenset)):
        raise ValueError(ERROR)
    # Configuration errors (bad policy / untrusted-set encoding) are caller
    # errors and propagate; per-message protocol failures become rejections.
    trusted = {_hex(key, HEX_ID_WIDTH) for key in keys}
    if not isinstance(messages, list):
        raise ValueError(ERROR)

    # ------------------------------------------------------------------
    # Stage 1 "header": envelope shape, field validation, sequence roles and
    # the sender/recipient addressing that binds the two entities.
    # ------------------------------------------------------------------
    try:
        if not 1 <= len(messages) <= MAX_MESSAGES:
            return _reject("header", "header_set")
        folded = []
        for message in messages:
            if not isinstance(message, dict) or frozenset(message) != MESSAGE_FIELDS:
                raise ValueError(ERROR)
            folded.append(
                {
                    "header": parse_header(message["header"]),
                    "body": parse_body(message["body"]),
                    "value": _hex(message["value"], HEX_DIGEST_WIDTH),
                }
            )
        if len(folded) < 2:
            raise ValueError(ERROR)

        request = folded[0]
        response = folded[1]
        request_header = request["header"]
        response_header = response["header"]

        # The sequence is fixed: initial request, then response, and at most
        # one confirmation in third position.
        if request["body"]["type"] != REQUEST_TYPE or request["body"]["status"] != "":
            raise ValueError(ERROR)
        if (
            response["body"]["type"] != RESPONSE_TYPE
            or response["body"]["status"] not in RESPONSE_STATUSES
        ):
            raise ValueError(ERROR)
        if len(folded) == MAX_MESSAGES and folded[2]["body"]["type"] != CONFIRM_TYPE:
            raise ValueError(ERROR)

        # The response is addressed back to the requestor and comes from the
        # request's recipient; comparisons use folded identities on both sides.
        if response_header["sender"] != request_header["recipient"]:
            raise ValueError(ERROR)
        if response_header["recipient"] != request_header["sender"]:
            raise ValueError(ERROR)
    except (ValueError, TypeError):
        return _reject("header", "header_set")

    # ------------------------------------------------------------------
    # Stage 2 "protection": policy-allowed kind, trusted key identifier and
    # recomputed protection value for every message.
    # ------------------------------------------------------------------
    allowed_kinds = KINDS if policy == "relaxed" else STRICT_KINDS
    try:
        for message in folded:
            header = message["header"]
            if header["protection"] not in allowed_kinds:
                return _reject("protection", "policy_denied")
            if header["key_id"] not in trusted:
                return _reject("protection", "key_untrusted")
            expected = protection_value(header, message["body"])
            if message["value"] != expected:
                return _reject("protection", "protection_invalid")
    except (ValueError, TypeError):
        return _reject("protection", "protection_invalid")

    # ------------------------------------------------------------------
    # Stage 3 "transaction": one transaction id across the exchange and a
    # fresh, never-reused nonce on every message.
    # ------------------------------------------------------------------
    try:
        transaction = request["header"]["transaction"]
        for message in folded:
            if message["header"]["transaction"] != transaction:
                return _reject("transaction", "transaction_mismatch")
        nonces = [message["header"]["nonce"] for message in folded]
        if len(set(nonces)) != len(nonces):
            return _reject("transaction", "nonce_reused")
    except (ValueError, TypeError, KeyError):
        return _reject("transaction", "transaction_binding")

    # ------------------------------------------------------------------
    # Stage 4 "confirm": the implicit-confirm flag and the confirmation
    # obligation matrix, plus confirmation sender/status constraints.
    # ------------------------------------------------------------------
    status = response["body"]["status"]
    has_confirmation = len(folded) == MAX_MESSAGES
    confirmation = folded[2] if has_confirmation else None
    try:
        implicit = request["header"]["implicit_confirm"]
        if implicit and has_confirmation:
            # Implicit confirmation already stands for the certConf exchange:
            # no explicit confirmation may follow.
            return _reject("confirm", "confirmation_state")
        if status == "accepted":
            if not implicit and not has_confirmation:
                # An explicit request plus an accepted response requires the
                # closing confirmation.
                return _reject("confirm", "confirmation_required")
            if has_confirmation:
                if confirmation["header"]["sender"] != request["header"]["sender"]:
                    return _reject("confirm", "confirmation_sender_mismatch")
                if confirmation["body"]["status"] != "":
                    return _reject("confirm", "confirmation_status_set")
        elif has_confirmation:
            # Rejected and pending responses never carry a confirmation.
            return _reject("confirm", "confirmation_forbidden")
    except (ValueError, TypeError, KeyError):
        return _reject("confirm", "confirmation_state")

    # ------------------------------------------------------------------
    # Stage 5 "status": map the response verdict to the terminal result.
    # ------------------------------------------------------------------
    if status == "rejected":
        return _terminal("refused", transaction, response_header["protection"])
    if status == "pending":
        return _terminal("pending", transaction, response_header["protection"])
    return _terminal("confirmed", transaction, response_header["protection"])
