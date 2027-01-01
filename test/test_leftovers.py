# SPDX-License-Identifier: MPL-2.0
"""Interrupt a key import, then look for the key in persistent memory."""
from jpype import JByte
import pytest

from conftest import FULL
from simulator import get

pytestmark = pytest.mark.builds(variants=[FULL])

KEY = bytes((i * 7 + 3) % 256 for i in range(200))


class Import:
    """Send the first part of a key, with no RAM available for buffers."""

    def __init__(self, card):
        self.card = card
        card.select()
        data = card.applet.BaseBuffer.class_.getDeclaredField("data")
        data.setAccessible(True)
        self.chunks = []
        for buf in card.buffers():
            chunk = JByte[1024]
            self.chunks.append(chunk)
            data.set(buf, chunk)
            buf.isTransient = False
            buf.offsetStep = 64
        flags = get(card.instance, "flags")
        flags[get(card.instance, "F_ADMIN")] = True
        assert self.send(cla=0x10) == 0x9000
        assert self.key_in_flash(), "nothing to wipe to begin with"

    def send(self, cla):
        return self.card.send(0xFE, 0x11, 0x9A, KEY, cla=cla)[1]

    def key_in_flash(self):
        return any(KEY[:16] in bytes(chunk) for chunk in self.chunks)


@pytest.fixture
def interrupted(card):
    return Import(card)


def test_power_loss(card, interrupted):
    card.power_cycle()
    assert not interrupted.key_in_flash()


def test_select_again(card, interrupted):
    card.select()
    assert not interrupted.key_in_flash()


def test_buffer_dropped(card, interrupted):
    """Dropping a chunk must wipe it, as we can't find it again later."""
    get(card.instance, "incoming").resetAndFree()
    get(card.instance, "bufmgr").cullNonTransient()
    card.select()
    assert not interrupted.key_in_flash()


def test_failed_import(interrupted):
    interrupted.send(cla=0)
    assert not interrupted.key_in_flash()


def test_every_import_in_turn(card):
    """Each of those must work after the others, on the same card."""
    for interrupt in (card.power_cycle, card.select):
        attempt = Import(card)
        interrupt()
        assert not attempt.key_in_flash()
    attempt = Import(card)
    attempt.send(cla=0)
    assert not attempt.key_in_flash()
