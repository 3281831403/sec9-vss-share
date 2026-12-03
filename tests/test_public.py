"""Public contract tests for verifiable secret sharing."""

from __future__ import annotations

import pytest

from vssshare import (
    begin_dealing,
    collect_share,
    deal_secret,
    decode_share,
    encode_share,
    publish_commitments,
    recover_secret,
    verify_share,
)

SEED = bytes(range(32))
SEED2 = bytes(range(1, 33))
SECRET = 123456789
FIELD = 500000003
COMMITMENTS = [554030327, 161611097, 664286568]
SHARES = {
    1: 455308681,
    2: 161497300,
    3: 242022652,
    4: 196884734,
    5: 26083546,
}


def _published() -> tuple:
    dealt = deal_secret(begin_dealing(3, 5), SECRET, SEED)
    return dealt, publish_commitments(dealt)


def test_public_dealing_parameters() -> None:
    state = begin_dealing(3, 5)
    assert state["phase"] == "opened"
    assert state["threshold"] == 3
    assert state["total"] == 5
    assert state["shares"] == {}
    assert begin_dealing(3, 3)["threshold"] == 3
    with pytest.raises(ValueError):
        begin_dealing(1, 5)
    with pytest.raises(ValueError):
        begin_dealing(2, 2)
    with pytest.raises(ValueError):
        begin_dealing(2, 17)
    with pytest.raises(ValueError):
        begin_dealing(4, 3)


def test_public_dealing_output() -> None:
    dealt = deal_secret(begin_dealing(3, 5), SECRET, SEED)
    assert dealt["phase"] == "dealt"
    assert dealt["commitments"] == COMMITMENTS
    assert len(dealt["commitments"]) == 3
    assert dealt["shares"] == SHARES
    assert dealt["secret"] == SECRET
    with pytest.raises(ValueError):
        deal_secret(dealt, SECRET, SEED)
    with pytest.raises(ValueError):
        deal_secret(begin_dealing(3, 5), 0, SEED)
    with pytest.raises(ValueError):
        deal_secret(begin_dealing(3, 5), SECRET, SEED[:31])


def test_public_share_verification_and_collection() -> None:
    dealt, published = _published()
    assert published["phase"] == "published"
    for index, value in SHARES.items():
        assert verify_share(COMMITMENTS, index, value) is True
    assert verify_share(COMMITMENTS, 1, SHARES[1] + 1) is False
    with pytest.raises(ValueError):
        verify_share(COMMITMENTS, 0, SHARES[1])
    collected = collect_share(published, 1, SHARES[1])
    assert collected["collected"] == {1: SHARES[1]}
    assert published["collected"] == {}
    with pytest.raises(ValueError):
        collect_share(collected, 1, SHARES[1])
    with pytest.raises(ValueError):
        collect_share(published, 2, (SHARES[2] + 1) % FIELD)
    with pytest.raises(ValueError):
        collect_share(published, 6, SHARES[1])


def test_public_recovery_and_consistency() -> None:
    dealt, published = _published()
    collected = published
    for index in (1, 3, 5):
        collected = collect_share(collected, index, SHARES[index])
    recovered = recover_secret(collected)
    assert recovered["phase"] == "recovered"
    assert recovered["secret"] == SECRET
    with pytest.raises(ValueError):
        recover_secret(published)
    partial = collect_share(collect_share(published, 1, SHARES[1]), 2, SHARES[2])
    with pytest.raises(ValueError):
        recover_secret(partial)
    tampered = dict(collected)
    tampered["collected"] = dict(collected["collected"])
    tampered["collected"][1] = (SHARES[1] + 1) % FIELD
    with pytest.raises(ValueError):
        recover_secret(tampered)
    with pytest.raises(ValueError):
        recover_secret(recovered)


def test_public_share_record() -> None:
    assert encode_share(1, 455308681) == "vss1 01 1b237589"
    assert encode_share(7, 1) == "vss1 07 00000001"
    assert decode_share("vss1 01 1b237589") == (1, 455308681)
    assert decode_share(encode_share(5, 26083546)) == (5, 26083546)
    for bad in (
        "VSS1 01 1b237589",
        "vss1 01 1b237589 ",
        "vss1 1 1b237589",
        "vss1 01 1b23758",
        "vss1 00 1b237589",
        "vss1 01 1dcd6503",
    ):
        with pytest.raises(ValueError):
            decode_share(bad)
    with pytest.raises(ValueError):
        encode_share(0, 1)