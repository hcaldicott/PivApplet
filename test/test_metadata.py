# SPDX-License-Identifier: MPL-2.0
"""Keys, signatures, metadata, certificates and PIN policies."""
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
import pytest
from yubikit.core import Tlv
from yubikit.core.smartcard import AID, ApduError
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, OBJECT_ID,
    PIN_POLICY, SLOT,
)

from conftest import VERSION
from piv import (
    NO_REFERENCE, NOT_FOUND, NOT_SUPPORTED, PIN, SECURITY_STATUS, WRONG_DATA,
    certificate, expect_status, metadata, new_key, sign,
)

EC = [KEY_TYPE.ECCP256, KEY_TYPE.ECCP384]
GENERATED, IMPORTED = b"\x01", b"\x02"


def test_label(session, build):
    response = session.protocol.select(AID.PIV)
    label = Tlv.parse_dict(Tlv.unpack(0x61, response))[0x50]
    assert label.decode() == f"PivApplet v{VERSION}/{build.flags}"


def test_empty_slots(session):
    for ref in (0x8D, 0x95, 0x96, SLOT.SIGNATURE):
        expect_status(NO_REFERENCE, metadata, session, ref)


@pytest.fixture
def new_management_key(session, build):
    """Change it to a random one."""
    key = os.urandom(24)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.set_management_key(
        MANAGEMENT_KEY_TYPE.TDES if "D" in build.flags
        else MANAGEMENT_KEY_TYPE.AES192, key)
    return key


def test_management_key(session, request):
    assert set(metadata(session, 0x9B)) == {1, 2, 5}
    assert session.get_management_key_metadata().default_value
    key = request.getfixturevalue("new_management_key")
    assert not session.get_management_key_metadata().default_value
    session.authenticate(key)


def check_generated(session, slot, alg):
    generated = session.generate_key(slot, alg)
    meta = session.get_slot_metadata(slot)
    assert meta.generated and meta.public_key == generated
    assert meta.key_type == alg
    assert metadata(session, slot)[3] == GENERATED


@pytest.mark.builds(needs="R")
def test_rsa_key(session, new_management_key):
    slot = SLOT.SIGNATURE
    session.authenticate(new_management_key)
    check_generated(session, slot, KEY_TYPE.RSA2048)
    session.authenticate(new_management_key)
    session.put_key(slot, rsa.generate_private_key(65537, 2048))
    # The RSA import carries CRT parameters only.
    expect_status(NOT_SUPPORTED, session.get_slot_metadata, slot)


@pytest.mark.builds(algs=EC)
def test_ec_key(session, build, alg, new_management_key):
    """Generate a key, and replace it with an imported one twice."""
    slot = SLOT.SIGNATURE
    session.authenticate(new_management_key)
    check_generated(session, slot, alg)
    for _ in range(2):
        session.authenticate(new_management_key)
        key = new_key(alg)
        session.put_key(slot, key)
        if build.no_xy:
            expect_status(NOT_SUPPORTED, session.get_slot_metadata, slot)
            if "C" in build.flags:
                check_cert(session, key, slot, alg)
        else:
            check_imported(session, key, slot, alg)
        session.verify_pin(PIN)
        sign(session, slot, alg)(key.public_key())
        expect_status(SECURITY_STATUS, sign, session, slot, alg)


def check_imported(session, key, slot, alg):
    meta = session.get_slot_metadata(slot)
    assert meta.public_key == key.public_key() and meta.key_type == alg
    assert not meta.generated and meta.pin_policy == PIN_POLICY.ALWAYS
    assert metadata(session, slot)[3] == IMPORTED


def check_cert(session, key, slot, alg):
    """Only a certificate which matches the key may provide its public key."""
    cert = certificate(key)
    wrong = certificate(ec.generate_private_key(key.curve))
    other = ec.SECP256R1() if key.key_size == 384 else ec.SECP384R1()
    wrong_curve = certificate(ec.generate_private_key(other))
    obj = OBJECT_ID.from_slot(slot)
    expect_status(NOT_FOUND, session.get_certificate, slot)
    for bad in (wrong, wrong_curve):
        expect_status(WRONG_DATA, session.put_certificate, slot, bad)
        expect_status(NOT_SUPPORTED, session.get_slot_metadata, slot)
    expect_status(WRONG_DATA, session.put_certificate, slot, cert,
                  compress=True)
    for bad in (b"\x70", b"\x70\x82\xff\xff", b"\x70\x80\x00\x00",
                b"\x70\x03\x30\x01\x30\x71\x01\x00\xfe\x00"):
        expect_status(WRONG_DATA, session.put_object, obj, bad)
    expect_status(NOT_SUPPORTED, session.get_slot_metadata, slot)
    session.put_certificate(slot, cert)
    assert session.get_certificate(slot) == cert
    check_imported(session, key, slot, alg)
    expect_status(SECURITY_STATUS, session.sign, slot, alg, b"test",
                  hashes.SHA256())
    expect_status(WRONG_DATA, session.put_certificate, slot, wrong)
    assert session.get_certificate(slot) == cert
    assert session.get_slot_metadata(slot).public_key == key.public_key()
    renewal = certificate(key)
    session.put_certificate(slot, renewal)
    assert session.get_certificate(slot) == renewal
    session.delete_certificate(slot)
    expect_status(NOT_FOUND, session.get_certificate, slot)
    assert session.get_slot_metadata(slot).public_key == key.public_key()
    expect_status(WRONG_DATA, session.put_certificate, slot, wrong)
    session.put_certificate(slot, cert)
    assert session.get_slot_metadata(slot).public_key == key.public_key()


@pytest.mark.parametrize("key_type, flag", [
    (MANAGEMENT_KEY_TYPE.TDES, "D"), (MANAGEMENT_KEY_TYPE.AES256, "a")],
    ids=["TDES", "AES256"])
def test_reset(session, build, key_type, flag):
    """A reset must bring back the default management key and PIN."""
    if flag not in build.flags:
        pytest.skip(f"no {key_type.name} in this build")
    slot, alg = SLOT.SIGNATURE, build.algs[0]
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_key(slot, new_key(alg))
    session.set_management_key(key_type, os.urandom(key_type.key_len))
    session.reset()
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.verify_pin(PIN)
    expect_status(NO_REFERENCE, session.get_slot_metadata, slot)
    key = new_key(alg)
    session.put_key(slot, key)
    session.verify_pin(PIN)
    sign(session, slot, alg)(key.public_key())
    expect_status(SECURITY_STATUS, sign, session, slot, alg)


def test_failed_generate(session, alg):
    """A GENERATE which fails must leave the existing key and its PIN alone."""
    slot = SLOT.SIGNATURE
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    key = session.generate_key(slot, alg, pin_policy=PIN_POLICY.ALWAYS)
    never = bytes(Tlv(0xAA, bytes([PIN_POLICY.NEVER])))
    good_alg = bytes(Tlv(0x80, bytes([alg])))
    for name, status, body in (
            ("no algorithm", WRONG_DATA, never),
            ("unknown algorithm", WRONG_DATA,
             never + bytes(Tlv(0x80, b"\x55"))),
            ("bad algorithm length", WRONG_DATA,
             never + bytes(Tlv(0x80, b"\x11\x11"))),
            ("bad touch policy", NOT_SUPPORTED,
             good_alg + never + bytes(Tlv(0xAB, b"\x02"))),
            ("bad PIN policy", NOT_SUPPORTED,
             good_alg + never + bytes(Tlv(0xAA, b"\x09")))):
        before = metadata(session, slot)
        expect_status(status, session.protocol.send_apdu,
                      0, 0x47, 0, slot, bytes(Tlv(0xAC, body)))
        assert metadata(session, slot) == before, name
        expect_status(SECURITY_STATUS, sign, session, slot, alg)
    session.verify_pin(PIN)
    sign(session, slot, alg)(key)
    # A policy in a command which works must still be applied.
    key = session.generate_key(slot, alg, pin_policy=PIN_POLICY.NEVER)
    assert session.get_slot_metadata(slot).pin_policy == PIN_POLICY.NEVER
    session.protocol.select(AID.PIV)
    sign(session, slot, alg)(key)


def sign_hash_command(digest):
    return bytes(Tlv(0x7C, bytes(Tlv(0x82)) + bytes(Tlv(0x81, digest))))


@pytest.mark.builds(algs=EC)
def test_hash_lengths(session, build, alg):
    """
    Every hash length must work with both curves, chained or not. Only builds
    with P-384 can sign a SHA-384 hash, even with a P-256 key.
    """
    slot = SLOT.CARD_AUTH
    send = session.protocol.send_apdu
    key = new_key(alg)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_key(slot, key, pin_policy=PIN_POLICY.NEVER)
    for algo in (hashes.SHA1(), hashes.SHA256(), hashes.SHA384()):
        size = algo.digest_size
        if size == 48 and "e" not in build.flags:
            expect_status(NOT_SUPPORTED, send, 0, 0x87, alg, slot,
                          sign_hash_command(bytes(size)))
            continue
        for digest in (os.urandom(size), b"\xff" * size,
                       bytes(size - 1) + b"\x01"):
            body = sign_hash_command(digest)
            for split in (0, 7, len(body) - 3):
                if split:
                    send(0x10, 0x87, alg, slot, body[:split])
                resp = send(0, 0x87, alg, slot, body[split:])
                sig = Tlv.unpack(0x82, Tlv.unpack(0x7C, resp))
                key.public_key().verify(
                    sig, digest, ec.ECDSA(utils.Prehashed(algo)))
    for size in (0, 19, 31, 33, 47, 49):
        expect_status(WRONG_DATA, send, 0, 0x87, alg, slot,
                      sign_hash_command(bytes(size)))


def pin_policy(session, slot, alg):
    """Work out the policy from when the key asks for the PIN."""
    args = [padding.PKCS1v15()] if alg == KEY_TYPE.RSA1024 else []

    def can_sign():
        try:
            session.sign(slot, alg, b"test", hashes.SHA256(), *args)
        except ApduError as exc:
            if exc.sw != SECURITY_STATUS:
                raise
            return False
        return True

    session.protocol.select(AID.PIV)  # forgets the PIN and management key
    if can_sign():
        return PIN_POLICY.NEVER
    session.verify_pin(PIN)
    assert can_sign()
    return PIN_POLICY.ONCE if can_sign() else PIN_POLICY.ALWAYS


@pytest.mark.builds(algs=[KEY_TYPE.ECCP256, KEY_TYPE.RSA2048])
@pytest.mark.parametrize("slot, default", [
    (SLOT.AUTHENTICATION, PIN_POLICY.ONCE),
    (SLOT.SIGNATURE, PIN_POLICY.ALWAYS),
    (SLOT.KEY_MANAGEMENT, PIN_POLICY.ONCE),
    (SLOT.CARD_AUTH, PIN_POLICY.NEVER),
    (SLOT.RETIRED1, PIN_POLICY.ONCE),
], ids=["9A", "9C", "9D", "9E", "82"])
def test_default_policy(session, alg, slot, default):
    """A new key must not inherit the PIN policy of the one before it."""
    if alg == KEY_TYPE.RSA2048:
        alg = KEY_TYPE.RSA1024  # much quicker to generate
    key = new_key(alg)
    tag = bytes(Tlv(0x80, bytes([alg]))) + b"\xaa\x01\x00"
    actions = {
        "import": lambda: session.put_key(slot, key),
        "generate": lambda: session.generate_key(slot, alg),
        "generate, explicit default": lambda: session.protocol.send_apdu(
            0, 0x47, 0, slot, bytes(Tlv(0xAC, tag))),
    }
    old = (PIN_POLICY.ALWAYS if default == PIN_POLICY.NEVER
           else PIN_POLICY.NEVER)
    for name, action in actions.items():
        session.authenticate(DEFAULT_MANAGEMENT_KEY)
        session.put_key(slot, key, pin_policy=old)
        assert pin_policy(session, slot, alg) == old
        session.authenticate(DEFAULT_MANAGEMENT_KEY)
        action()
        assert pin_policy(session, slot, alg) == default, name
