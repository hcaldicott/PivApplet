# SPDX-License-Identifier: MPL-2.0
"""
A command which is refused part way mustn't leave its data behind. What's left
would be taken as the start of the next command, which would then fail too.
"""
import pytest
from yubikit.core import Tlv
from yubikit.piv import DEFAULT_MANAGEMENT_KEY, OBJECT_ID

from conftest import FULL
from piv import NOT_SUPPORTED
from simulator import get

pytestmark = pytest.mark.builds(variants=[FULL])

CHAIN = 0x10
PUT_DATA = 0xDB, 0x3F, 0xFF
OK = 0x9000
GOOD = bytes.fromhex("5C035FC10C5303010203")


@pytest.mark.parametrize("name", ["5EC10C", "5FC17F", "5FFF7F"])
def test_refused_put_data(card, session, name):
    """An object which we don't have, sent in two parts."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    body = bytes(Tlv(0x5C, bytes.fromhex(name))) + bytes(Tlv(0x53, bytes(200)))
    assert card.send(*PUT_DATA, body[:100], cla=CHAIN)[1] == OK
    assert card.send(*PUT_DATA, body[100:])[1] == NOT_SUPPORTED
    assert get(card.instance, "incoming").atEnd()
    assert card.send(*PUT_DATA, GOOD)[1] == OK
    assert session.get_object(OBJECT_ID.KEY_HISTORY) == bytes([1, 2, 3])


def test_chain_refused_half_way(card, session):
    """A part which is refused ends the chain, and drops the parts before."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    assert card.send(*PUT_DATA, GOOD[:5], cla=CHAIN)[1] == OK
    assert card.send(0xDB, 0x00, 0x00, GOOD[5:])[1] == 0x6A86
    assert get(card.instance, "incoming").atEnd()
    assert card.send(*PUT_DATA, GOOD)[1] == OK
    assert session.get_object(OBJECT_ID.KEY_HISTORY) == bytes([1, 2, 3])
