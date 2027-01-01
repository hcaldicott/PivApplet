# SPDX-License-Identifier: MPL-2.0
"""
Whether the card counts the PIN as verified after the PIN and PUK commands,
and what SET PIN RETRIES does with try counts that a PIN can't have.
"""
import pytest
from yubikit.piv import DEFAULT_MANAGEMENT_KEY, SLOT

from piv import (
    PIN, PUK, SECURITY_STATUS, WRONG_P1P2, expect_bad_pin, expect_status,
    new_key, sign,
)

WRONG_PIN = "111111"
WRONG_PUK = "11111111"
NEW_PIN = "654321"
TRIES = 5
PUK_TRIES = 3

INS_SET_PIN_RETRIES = 0xFA


@pytest.fixture
def signer(session, build):
    """Sign with a key which needs the PIN, giving the key's public half."""
    slot, alg = SLOT.AUTHENTICATION, build.algs[0]
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    key = new_key(alg)
    session.put_key(slot, key)
    return lambda: sign(session, slot, alg)(key.public_key())


def test_wrong_pin_in_change_ends_verification(session, signer):
    session.verify_pin(PIN)
    signer()
    expect_bad_pin(TRIES - 1, session.change_pin, WRONG_PIN, NEW_PIN)
    expect_status(SECURITY_STATUS, signer)
    session.verify_pin(PIN)
    signer()


def test_change_pin_verifies_new_pin(session, signer):
    """The spec sets the security status after a change, verified or not."""
    session.change_pin(PIN, NEW_PIN)
    signer()
    session.verify_pin(NEW_PIN)
    session.change_pin(NEW_PIN, PIN)
    signer()
    assert session.get_pin_attempts() == TRIES


def test_wrong_puk_in_change_keeps_pin_verified(session, signer):
    session.verify_pin(PIN)
    expect_bad_pin(PUK_TRIES - 1, session.change_puk, WRONG_PUK, "87654321")
    signer()


def test_change_puk_doesnt_verify_pin(session, signer):
    session.change_puk(PUK, "87654321")
    expect_status(SECURITY_STATUS, signer)


def test_wrong_puk_in_unblock_ends_verification(session, signer):
    session.verify_pin(PIN)
    expect_bad_pin(PUK_TRIES - 1, session.unblock_pin, WRONG_PUK, NEW_PIN)
    expect_status(SECURITY_STATUS, signer)
    session.verify_pin(PIN)
    signer()


@pytest.mark.parametrize("pin_tries, puk_tries", [
    (0, 3), (5, 0), (0, 0), (0x80, 3), (5, 0x80), (0xFF, 0xFF),
])
def test_bad_retry_counts_change_nothing(session, signer, pin_tries,
                                         puk_tries):
    session.change_pin(PIN, NEW_PIN)
    session.change_puk(PUK, "87654321")
    session.verify_pin(NEW_PIN)
    expect_status(WRONG_P1P2, session.protocol.send_apdu, 0,
                  INS_SET_PIN_RETRIES, pin_tries, puk_tries)
    signer()
    assert session.get_pin_attempts() == TRIES
    session.verify_pin(NEW_PIN)
    session.unblock_pin("87654321", PIN)
    session.verify_pin(PIN)


def test_set_retries(session, signer):
    """New counts bring back the default PIN and PUK, not yet verified."""
    session.change_pin(PIN, NEW_PIN)
    session.set_pin_attempts(4, 6)
    expect_status(SECURITY_STATUS, signer)
    assert session.get_pin_attempts() == 4
    expect_bad_pin(3, session.verify_pin, NEW_PIN)
    session.verify_pin(PIN)
    signer()
    for left in reversed(range(6)):
        expect_bad_pin(left, session.unblock_pin, WRONG_PUK, PIN)
