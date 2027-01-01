# SPDX-License-Identifier: MPL-2.0
"""
What the card stops using mustn't stay in its memory: a private key which was
replaced by one of another type, and the old management key.
"""
import os

import pytest
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, SLOT,
)

from conftest import FULL
from piv import new_key
from simulator import get

pytestmark = pytest.mark.builds(variants=[FULL])

SLOT_9A = 0
SLOT_9B = 1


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

