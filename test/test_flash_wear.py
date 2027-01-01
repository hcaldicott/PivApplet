# SPDX-License-Identifier: MPL-2.0
"""
Everyday use of low transient builds must fit in a real card's memory. Anything
which doesn't goes into buffers in flash, which wears out.
"""
import pytest
from yubikit.piv import DEFAULT_MANAGEMENT_KEY, KEY_TYPE, SLOT

from conftest import LIMITED
from piv import PIN, certificate, new_key, sign

pytestmark = pytest.mark.builds(needs="L", variants=LIMITED)

SLOTS = {
    KEY_TYPE.ECCP256: SLOT.SIGNATURE,
    KEY_TYPE.ECCP384: SLOT.AUTHENTICATION,
    KEY_TYPE.RSA2048: SLOT.KEY_MANAGEMENT,
}


def test_everyday_use(card, session, build, alg):
    slot, key = SLOTS[alg], new_key(alg)
    is_rsa = alg == KEY_TYPE.RSA2048
    # RSA and attestation together leave a buffer of 368 bytes, which a
    # P-384 certificate only just fits in, or just doesn't.
    tight = "R" in build.flags and "A" in build.flags
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    if is_rsa:
        session.put_key(slot, key)  # too big to do without them
    else:
        with card.no_flash_writes("import"):
            session.put_key(slot, key)
    for _ in range(3):
        with card.no_flash_writes("signing"):
            session.verify_pin(PIN)
            sign(session, slot, alg)(key.public_key())

    cert = certificate(key)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    if is_rsa or build.ram < 1493 or (tight and alg == KEY_TYPE.ECCP384):
        # Nothing promises that this fits, but it has to work.
        session.put_certificate(slot, cert)
        assert session.get_certificate(slot) == cert
    else:
        with card.no_flash_writes("writing a certificate"):
            session.put_certificate(slot, cert)
        with card.no_flash_writes("reading a certificate"):
            assert session.get_certificate(slot) == cert

    if is_rsa and "E" in build.flags:
        # The new public key doesn't fit beside EC support.
        session.generate_key(slot, alg)
    else:
        with card.no_flash_writes("generating a key"):
            session.generate_key(slot, alg)
    with card.no_flash_writes("reading metadata"):
        session.get_slot_metadata(slot)
    if tight:
        # There isn't room to make the attestation certificate either.
        session.attest_key(slot)
    elif "A" in build.flags:
        with card.no_flash_writes("attesting"):
            session.attest_key(slot)
        with card.no_flash_writes("signing after attesting"):
            session.verify_pin(PIN)
            sign(session, slot, alg)
