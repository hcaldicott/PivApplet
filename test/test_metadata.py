# SPDX-License-Identifier: MPL-2.0
"""Keys, signatures, metadata, certificates and PIN policies."""
import os

from cryptography.hazmat.primitives.asymmetric import rsa
import pytest
from yubikit.core import Tlv
from yubikit.core.smartcard import AID
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, PIN_POLICY,
    SLOT,
)

from conftest import VERSION
from piv import (
    NO_REFERENCE, NOT_SUPPORTED, PIN, SECURITY_STATUS, expect_status,
    metadata, new_key, sign,
)

EC = [KEY_TYPE.ECCP256, KEY_TYPE.ECCP384]
GENERATED, IMPORTED = b"\x01", b"\x02"


def test_label(session, build):
    response = session.protocol.select(AID.PIV)
    label = Tlv.parse_dict(Tlv.unpack(0x61, response))[0x50]
    assert label.decode() == f"PivApplet v{VERSION}/{build.flags}"


def test_empty_slots(session):
    expect_status(NO_REFERENCE, metadata, session, SLOT.SIGNATURE)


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
