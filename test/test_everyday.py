# SPDX-License-Identifier: MPL-2.0
"""
Everyday use of the card through Yubico's library: PIN and PUK, management
key, key agreement and self-signed certificates.
"""
from datetime import datetime, timedelta, timezone
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding
import pytest
from ykman.piv import generate_self_signed_certificate
from yubikit.core import Tlv
from yubikit.core.smartcard import AID
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, OBJECT_ID, SLOT,
)

from piv import (
    NOT_FOUND, PIN, PUK, SECURITY_STATUS, WRONG_DATA, certificate,
    expect_bad_pin, expect_status, new_key,
)

WRONG_PIN = "111111"
WRONG_PUK = "11111111"
TRIES = 5
PUK_TRIES = 3

INS_RESET = 0xFB


def block_pin(session):
    for left in reversed(range(TRIES)):
        expect_bad_pin(left, session.verify_pin, WRONG_PIN)
    # The right one doesn't work any more either.
    expect_bad_pin(0, session.verify_pin, PIN)


def generate(session, slot, alg):
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    return session.generate_key(slot, alg)


def self_signed(session, slot, key):
    now = datetime.now(timezone.utc)
    cert = generate_self_signed_certificate(
        session, slot, key, "CN=test", now, now + timedelta(hours=1))
    cert.verify_directly_issued_by(cert)
    assert cert.public_key() == key
    return cert


def test_new_card(session):
    """A new card has an identity and all of its PIN tries."""
    assert session.version[0] == 5
    assert session.get_pin_attempts() == TRIES
    chuid = Tlv.parse_dict(session.get_object(OBJECT_ID.CHUID))
    assert len(chuid[0x34]) == 16 and any(chuid[0x34])
    assert session.get_object(OBJECT_ID.CAPABILITY)
    expect_status(NOT_FOUND, session.get_object, OBJECT_ID.AUTHENTICATION)


def test_self_signed_with_pin(session, alg):
    slot = SLOT.AUTHENTICATION
    key = generate(session, slot, alg)
    expect_status(SECURITY_STATUS, self_signed, session, slot, key)
    session.verify_pin(PIN)
    cert = self_signed(session, slot, key)
    session.put_certificate(slot, cert)
    assert session.get_certificate(slot) == cert


def test_self_signed_without_pin(session, alg):
    """Slot 9E doesn't ask for a PIN."""
    key = generate(session, SLOT.CARD_AUTH, alg)
    self_signed(session, SLOT.CARD_AUTH, key)


def test_unblock_pin(session):
    session.verify_pin(PIN)
    block_pin(session)
    session.unblock_pin(PUK, PIN)
    session.verify_pin(PIN)
    assert session.get_pin_attempts() == TRIES


def test_change_pin(session):
    new = "9919919"
    session.change_pin(PIN, new)
    expect_bad_pin(TRIES - 1, session.verify_pin, PIN)
    session.verify_pin(new)
    session.change_pin(new, PIN)
    session.verify_pin(PIN)


def test_change_puk(session):
    new = "87654321"
    session.change_puk(PUK, new)
    block_pin(session)
    expect_bad_pin(PUK_TRIES - 1, session.unblock_pin, PUK, PIN)
    expect_bad_pin(0, session.verify_pin, PIN)
    session.unblock_pin(new, PIN)
    session.verify_pin(PIN)
    session.change_puk(new, PUK)


def test_reset_needs_blocked_pins(session, build):
    """A reset needs both the PIN and the PUK to be blocked."""
    def reset():
        session.protocol.send_apdu(0, INS_RESET, 0, 0)

    slot, alg = SLOT.AUTHENTICATION, build.algs[0]
    key = generate(session, slot, alg)
    session.verify_pin(PIN)
    session.put_certificate(slot, self_signed(session, slot, key))
    expect_status(SECURITY_STATUS, reset)
    block_pin(session)
    expect_status(SECURITY_STATUS, reset)
    for left in reversed(range(PUK_TRIES)):
        expect_bad_pin(left, session.unblock_pin, WRONG_PUK, PIN)
    expect_bad_pin(0, session.unblock_pin, PUK, PIN)
    reset()
    session.verify_pin(PIN)
    expect_status(NOT_FOUND, session.get_object, OBJECT_ID.AUTHENTICATION)


def test_change_management_key(session, build):
    """With a random management key, the default one can't manage the card."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    kind = session.management_key_type
    new = os.urandom(kind.key_len)
    session.set_management_key(kind, new)
    session.protocol.select(AID.PIV)
    expect_status(WRONG_DATA, session.authenticate, DEFAULT_MANAGEMENT_KEY)
    expect_status(SECURITY_STATUS, session.generate_key, SLOT.CARD_AUTH,
                  build.algs[0])
    session.authenticate(new)
    session.set_management_key(kind, DEFAULT_MANAGEMENT_KEY)
    generate(session, SLOT.CARD_AUTH, build.algs[0])


@pytest.mark.builds(algs=[KEY_TYPE.ECCP256, KEY_TYPE.ECCP384])
def test_key_agreement(session, alg):
    """What pivy-tool box and unbox rely on."""
    slot = SLOT.KEY_MANAGEMENT
    key = generate(session, slot, alg)
    peer = new_key(alg)
    expect_status(SECURITY_STATUS, session.calculate_secret, slot,
                  peer.public_key())
    session.verify_pin(PIN)
    assert (session.calculate_secret(slot, peer.public_key())
            == peer.exchange(ec.ECDH(), key))


def test_import(session, alg):
    """Import into a retired slot, with a certificate, and use the key."""
    slot = SLOT.RETIRED1
    key = new_key(alg)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_key(slot, key)
    session.put_certificate(slot, certificate(key))
    public = session.get_certificate(slot).public_key()
    session.verify_pin(PIN)
    if alg == KEY_TYPE.RSA2048:
        pad = padding.PKCS1v15()
        sig = session.sign(slot, alg, b"hello", hashes.SHA256(), pad)
        public.verify(sig, b"hello", pad, hashes.SHA256())
        secret = public.encrypt(b"hello world", pad)
        session.verify_pin(PIN)
        assert session.decrypt(slot, secret, pad) == b"hello world"
    else:
        sig = session.sign(slot, alg, b"hello", hashes.SHA256())
        public.verify(sig, b"hello", ec.ECDSA(hashes.SHA256()))
