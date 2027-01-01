# SPDX-License-Identifier: MPL-2.0
"""Write and read objects up to the biggest which YubiKit can send."""
import os
import random

from cryptography.hazmat.primitives import serialization
import pytest
from yubikit.core import TRANSPORT, Tlv
from yubikit.piv import DEFAULT_MANAGEMENT_KEY, OBJECT_ID, PivSession, SLOT

from piv import MAX_OBJECT, certificate, new_key


@pytest.fixture(params=[
    pytest.param(TRANSPORT.NFC, id="chained"),
    pytest.param(TRANSPORT.USB, id="extended")])
def admin(card, build, request):
    """Log in, over a connection with one way to send long commands."""
    if request.param == TRANSPORT.USB and "x" not in build.flags:
        pytest.skip("no extended length commands in this build")
    card.transport = request.param
    session = PivSession(card)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    return session


def test_large_objects(admin):
    for size in (1800, 2000, 2100, 200, 2100, 2400, 2800, 1, MAX_OBJECT):
        data = os.urandom(size)
        admin.put_object(OBJECT_ID.KEY_HISTORY, data)
        assert admin.get_object(OBJECT_ID.KEY_HISTORY) == data, size


def test_large_certificate(admin, alg):
    """Pad a certificate to nearly fill an object, with its other tags."""
    key = new_key(alg)
    size = len(certificate(key, 2000).public_bytes(
        serialization.Encoding.DER))
    # Leave 9 bytes for the other tags, and 8 as ECDSA signatures vary. The
    # serial number can be a few bytes shorter too.
    cert = certificate(key, 2000 + MAX_OBJECT - 9 - 8 - size)
    admin.put_key(SLOT.AUTHENTICATION, key)
    admin.put_certificate(SLOT.AUTHENTICATION, cert)
    assert admin.get_certificate(SLOT.AUTHENTICATION) == cert


def test_split_commands(session):
    """However a command is split, the card must put it back together."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    rand = random.Random(1)  # the same splits every time
    obj = OBJECT_ID.KEY_HISTORY
    for _ in range(30):
        data = rand.randbytes(rand.randint(1, MAX_OBJECT))
        body = (bytes(Tlv(0x5C, obj.to_bytes(3, "big"))) +
                bytes(Tlv(0x53, data)))
        most = rand.choice((20, 100, 255))
        while body:
            size = rand.randint(1, most)
            part, body = body[:size], body[size:]
            session.protocol.send_apdu(0x10 if body else 0, 0xDB, 0x3F, 0xFF,
                                       part)
        assert session.get_object(obj) == data
