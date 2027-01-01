# SPDX-License-Identifier: MPL-2.0
"""
What the card stops using mustn't stay in its memory: a private key which was
replaced by one of another type, the old management key, and what the objects
held before a reset or before they were written again.
"""
import os

from cryptography.hazmat.primitives import serialization
import pytest
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, OBJECT_ID, SLOT,
)

from conftest import FULL
from piv import PIN, certificate, expect_bad_pin, new_key
from simulator import get

pytestmark = pytest.mark.builds(variants=[FULL])

WRONG_PIN = "111111"
WRONG_PUK = "11111111"
INS_RESET = 0xFB
SLOT_9A = 0
SLOT_9B = 1
TAG_KEYHIST = 0x0C


def private_key(card):
    return get(get(card.instance, "slots")[SLOT_9A], "asym").getPrivate()


def other_type(build, alg):
    others = [a for a in build.algs if a != alg]
    if not others:
        pytest.skip("this build has one key type")
    return others[0]


def test_generate_clears_replaced_key(card, session, build):
    """Generating a key of another type clears the one which was there."""
    alg = build.algs[0]
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.generate_key(SLOT.AUTHENTICATION, alg)
    old = private_key(card)
    assert old.isInitialized()
    session.generate_key(SLOT.AUTHENTICATION, other_type(build, alg))
    assert not private_key(card).equals(old)
    assert not old.isInitialized()


@pytest.mark.builds(needs="RE")
def test_replaced_key_deleted_after_response(card, session):
    """
    The card deletes a replaced key once it has sent all of the new one. A
    FEITIAN A40CR never answers if it's asked to while making an RSA-2048 key.
    """
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.generate_key(SLOT.AUTHENTICATION, KEY_TYPE.ECCP256)
    sw = card.send(0x47, 0x00, 0x9A, bytes.fromhex("AC03800107"))[1]
    assert sw & 0xFF00 == 0x6100
    assert get(card.instance, "collectLater")
    assert card.send(0xC0, 0x00, 0x00)[1] == 0x9000
    assert not get(card.instance, "collectLater")


def test_import_clears_replaced_key(card, session, build):
    """Importing a key of another type clears the one which was there."""
    alg = build.algs[0]
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_key(SLOT.AUTHENTICATION, new_key(alg))
    old = private_key(card)
    assert old.isInitialized()
    session.put_key(SLOT.AUTHENTICATION, new_key(other_type(build, alg)))
    assert not old.isInitialized()


def test_refused_type_keeps_key(card, session, build):
    """A key type which we refuse doesn't cost the slot its key."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.generate_key(SLOT.AUTHENTICATION, build.algs[0])
    old = private_key(card)
    assert card.send(0x47, 0x00, 0x9A, bytes.fromhex("AC03800155"))[1] != 0x9000
    assert private_key(card).equals(old)
    assert old.isInitialized()


def test_new_management_key_type_clears_old(card, session):
    """A management key of another type clears the one which it replaces."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    kind = session.management_key_type
    others = [k for k in (MANAGEMENT_KEY_TYPE.AES256, MANAGEMENT_KEY_TYPE.TDES)
              if k != kind]
    old = get(get(card.instance, "slots")[SLOT_9B], "sym")
    for other in others:
        try:
            session.set_management_key(other, os.urandom(other.key_len))
        except Exception:
            continue
        assert not old.isInitialized()
        return
    pytest.skip("this build has one management key type")


def test_reset_wipes_objects(card, session):
    """After a reset nothing is left of what the objects held."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_object(OBJECT_ID.KEY_HISTORY, b"\xAA" * 40)
    session.put_object(OBJECT_ID.SECURITY, b"\xBB" * 300)
    files = get(card.instance, "files")
    held = [get(f, "data") for f in files if f is not None]
    held = [d for d in held if d is not None]
    assert any(0xBB in bytes(d) for d in held)
    for left in reversed(range(5)):
        expect_bad_pin(left, session.verify_pin, WRONG_PIN)
    for left in reversed(range(3)):
        expect_bad_pin(left, session.unblock_pin, WRONG_PUK, PIN)
    session.protocol.send_apdu(0, INS_RESET, 0, 0)
    for data in held:
        assert 0xAA not in bytes(data) and 0xBB not in bytes(data)
    assert not any(bytes(get(f, "data") or b"").count(0xBB)
                   for f in get(card.instance, "files") if f is not None)


def test_shorter_object_leaves_no_tail(card, session):
    """Shorter contents leave nothing of the longer ones after their end."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_object(OBJECT_ID.KEY_HISTORY, b"\xAA" * 200)
    session.put_object(OBJECT_ID.KEY_HISTORY, b"\xCC" * 10)
    data = bytes(get(get(card.instance, "files")[TAG_KEYHIST], "data"))
    assert 0xCC in data and 0xAA not in data
    session.put_object(OBJECT_ID.KEY_HISTORY, b"")
    data = bytes(get(get(card.instance, "files")[TAG_KEYHIST], "data"))
    assert 0xCC not in data


def test_bigger_object_wipes_old_array(card, session):
    """Contents too big for the object's array wipe the array they replace."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_object(OBJECT_ID.KEY_HISTORY, b"\xAA" * 40)
    old = get(get(card.instance, "files")[TAG_KEYHIST], "data")
    session.put_object(OBJECT_ID.KEY_HISTORY, b"\xCC" * (len(old) + 50))
    assert 0xAA not in bytes(old)
    assert session.get_object(OBJECT_ID.KEY_HISTORY) == b"\xCC" * (len(old) + 50)


def test_replaced_certificate_is_wiped(card, session, build):
    """Nothing is left of an imported key's certificate once it's replaced."""
    key = new_key(build.algs[0])
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_key(SLOT.AUTHENTICATION, key)
    first = certificate(key, 300)
    session.put_certificate(SLOT.AUTHENTICATION, first)
    slot = get(card.instance, "slots")[SLOT_9A]
    old = get(get(slot, "cert"), "data")
    mark = first.public_bytes(serialization.Encoding.DER)[-16:]
    assert mark in bytes(old)
    second = certificate(key, 20)
    session.put_certificate(SLOT.AUTHENTICATION, second)
    assert session.get_certificate(SLOT.AUTHENTICATION) == second
    arrays = [old, get(get(slot, "cert"), "data")]
    if "C" in build.flags:
        arrays.append(get(card.instance, "certScratch"))
    for held in arrays:
        assert held is None or mark not in bytes(held)
