"""Verifiable secret sharing with Feldman commitments and a dealing ceremony.

A dealer commits to the coefficients of a random polynomial over the scalar
field, hands out one evaluation per shareholder, and any threshold sized subset
recovers the constant term.  The ceremony moves through opened, dealt,
published and recovered phases, and a share is only accepted when its
commitment equation holds.
"""

from __future__ import annotations

import hashlib
import re

_P = 1000000007
_Q = 500000003
_G = 4
_MAX_TOTAL = 16
_MAX_INDEX = 255
_SHARE_TEXT = re.compile(r"^vss1 ([0-9a-f]{2}) ([0-9a-f]{8})\Z")


def _check_secret(secret):
    if type(secret) is not int or not (1 <= secret < _Q):
        raise ValueError("invalid secret")
    return secret


def _check_seed(seed):
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError("invalid seed")
    return bytes(seed)


def _coefficients(secret, seed, threshold):
    values = [secret]
    for degree in range(1, threshold):
        raw = hashlib.sha256(
            b"vss-coeff|" + seed + bytes([degree])
        ).digest()
        values.append(int.from_bytes(raw, "big") % (_Q - 1) + 1)
    return values


def _evaluate(coefficients, index):
    value = 0
    for degree in range(len(coefficients) - 1, -1, -1):
        value = (value * index + coefficients[degree]) % _Q
    return value


def _commit(coefficients):
    return [pow(_G, coefficient, _P) for coefficient in coefficients]


def begin_dealing(threshold, total):
    """Stage one: validate the parameters and open a dealing session."""
    if type(threshold) is not int or type(total) is not int:
        raise ValueError("invalid parameters")
    if not (3 <= total <= _MAX_TOTAL):
        raise ValueError("invalid parameters")
    if not (2 <= threshold <= total):
        raise ValueError("invalid parameters")
    return {
        "phase": "opened",
        "threshold": threshold,
        "total": total,
        "secret": None,
        "commitments": [],
        "shares": {},
        "collected": {},
    }


def deal_secret(state, secret, seed):
    """Stage two: build the polynomial, its commitments and every share."""
    if not isinstance(state, dict) or state.get("phase") != "opened":
        raise ValueError("bad phase")
    secret = _check_secret(secret)
    seed = _check_seed(seed)
    coefficients = _coefficients(secret, seed, state["threshold"])
    shares = {
        index: _evaluate(coefficients, index)
        for index in range(1, state["total"] + 1)
    }
    dealt = dict(state)
    dealt["phase"] = "dealt"
    dealt["secret"] = secret
    dealt["commitments"] = _commit(coefficients)
    dealt["shares"] = shares
    return dealt


def publish_commitments(state):
    """Stage three: publish the coefficient commitments to shareholders."""
    if not isinstance(state, dict) or state.get("phase") != "dealt":
        raise ValueError("bad phase")
    published = dict(state)
    published["phase"] = "published"
    published["commitments"] = list(state["commitments"])
    return published


def verify_share(commitments, index, value):
    """Check one share against the published commitments."""
    if not isinstance(commitments, (list, tuple)) or not commitments:
        raise ValueError("invalid commitments")
    if type(index) is not int or not (1 <= index <= _MAX_INDEX):
        raise ValueError("invalid index")
    if type(value) is not int or not (0 <= value < _Q):
        raise ValueError("invalid share")
    accumulated = 1
    for degree, commitment in enumerate(commitments):
        if type(commitment) is not int or not (1 <= commitment < _P):
            raise ValueError("invalid commitments")
        accumulated = (
            accumulated * pow(commitment, pow(index, degree, _Q), _P)
        ) % _P
    return pow(_G, value, _P) == accumulated


def collect_share(state, index, value):
    """Stage four: accept one verified share, rejecting replays and fakes."""
    if not isinstance(state, dict) or state.get("phase") != "published":
        raise ValueError("bad phase")
    if type(index) is not int or not (1 <= index <= state["total"]):
        raise ValueError("invalid index")
    if type(value) is not int or not (0 <= value < _Q):
        raise ValueError("invalid share")
    if index in state["collected"]:
        raise ValueError("duplicate share")
    if not verify_share(state["commitments"], index, value):
        raise ValueError("invalid share")
    collected = dict(state)
    collected["collected"] = dict(state["collected"])
    collected["collected"][index] = value
    return collected


def _lagrange(points):
    total = 0
    for position, (x_value, y_value) in enumerate(points):
        numerator = 1
        denominator = 1
        for other, (x_other, _) in enumerate(points):
            if other == position:
                continue
            numerator = numerator * (-x_other) % _Q
            denominator = denominator * (x_value - x_other) % _Q
        total = (
            total + y_value * numerator % _Q * pow(denominator, -1, _Q)
        ) % _Q
    return total


def recover_secret(state):
    """Stage five: interpolate the constant term from the collected shares."""
    if not isinstance(state, dict) or state.get("phase") != "published":
        raise ValueError("bad phase")
    if len(state["collected"]) < state["threshold"]:
        raise ValueError("not enough shares")
    points = sorted(state["collected"].items())
    secret = _lagrange(points)
    if pow(_G, secret, _P) != state["commitments"][0]:
        raise ValueError("inconsistent shares")
    recovered = dict(state)
    recovered["phase"] = "recovered"
    recovered["secret"] = secret
    return recovered


def encode_share(index, value):
    """Render one share as fixed width canonical text."""
    if type(index) is not int or not (1 <= index <= _MAX_INDEX):
        raise ValueError("invalid share")
    if type(value) is not int or not (0 <= value < _Q):
        raise ValueError("invalid share")
    return "vss1 %02x %08x" % (index, value)


def decode_share(text):
    """Parse one canonical share record back into an index and a value."""
    if not isinstance(text, str):
        raise ValueError("invalid share")
    match = _SHARE_TEXT.match(text)
    if match is None:
        raise ValueError("invalid share")
    index = int(match.group(1), 16)
    value = int(match.group(2), 16)
    if not (1 <= index <= _MAX_INDEX):
        raise ValueError("invalid share")
    if not (0 <= value < _Q):
        raise ValueError("invalid share")
    return index, value