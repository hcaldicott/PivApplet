# SPDX-License-Identifier: MPL-2.0
"""The buffer classes directly, including when they're full."""
import random

from jpype import JByte, JClass
import pytest

from conftest import FULL
from simulator import get

pytestmark = pytest.mark.builds(variants=[FULL])


@pytest.fixture
def mgr(applet):
    return applet.BufferManager()


@pytest.fixture
def iso_exception(applet):
    return applet.java("javacard.framework.ISOException")


def read_all(sglist):
    data = JByte[int(sglist.available())]
    assert sglist.read(data, 0, len(data)) == len(data)
    return bytes(data)


@pytest.mark.parametrize("cls, names", [
    ("TransientBuffer", ("ptrs", "state")),
    ("TlvWriter", ("stackPos", "target"))])
def test_working_state_in_ram(applet, mgr, cls, names):
    """Arrays used by every command must not wear out persistent memory."""
    obj = applet.TlvWriter(mgr) if cls == "TlvWriter" else \
        applet.TransientBuffer()
    system = applet.java("javacard.framework.JCSystem")
    for name in names:
        assert (system.isTransient(get(obj, name)) !=
                system.NOT_A_TRANSIENT_OBJECT), name


def test_repoint(applet, mgr):
    """Pointing a buffer elsewhere must give back the chunk it owned."""
    a, b = applet.TransientBuffer(), applet.TransientBuffer()
    mgr.alloc(64, a)
    a.setBuffer(JByte[64], 0, 64)
    mgr.alloc(64, b)
    assert b.offset() == 0, "chunk not released by setBuffer"
    b.setApdu(0, 64)
    a.free()
    mgr.alloc(64, a)
    assert a.offset() == 0, "chunk not released by setApdu"


def test_slice_not_reused(applet, mgr):
    """Allocating into a slice must not hand back the slice's memory."""
    a, other = applet.TransientBuffer(), JByte[64]
    a.setBuffer(other, 0, 64)
    mgr.alloc(32, a)
    same = JClass("java.util.Objects").equals  # the same array, not contents
    assert not same(a.data(), other) and a.parent() is not None


def test_reserve_stays_in_chunk(applet, mgr):
    """A reserve which fits in the current chunk must stay there."""
    sglist = applet.SGList(mgr)
    half = applet.BaseBuffer.RAM_ALLOC_SIZE // 2
    sglist.write(JByte[half], 0, half)
    sglist.startReserve(40, applet.TransientBuffer())
    assert sglist.wPtrBuf() == 0


@pytest.mark.parametrize("how", ["write", "reserve"])
def test_full_list(applet, mgr, iso_exception, how):
    """A full list must fail cleanly and be usable again after a reset."""
    sglist, into = applet.SGList(mgr), applet.TransientBuffer()
    data = JByte[16]
    with pytest.raises(iso_exception):
        for _ in range(4096):
            if how == "reserve":
                sglist.startReserve(16, into)
                sglist.endReserve(16)
            else:
                sglist.write(data, 0, 16)
    sglist.reset()
    sglist.write(data, 0, 16)
    assert sglist.available() == 16


@pytest.mark.parametrize("push, header", [
    ("push", b"\x30\x14"), ("push256", b"\x30\x81\x14"),
    ("push64k", b"\x30\x82\x00\x14")])
def test_split_tag_length(applet, push, header):
    """A length must be filled in even if it's split between two buffers."""
    for lead in range(1, 3 * 128):
        mgr = applet.BufferManager()
        writer, out = applet.TlvWriter(mgr), applet.SGList(mgr)
        writer.start(out)
        # Use up what follows, so that the writer can't just expand.
        writer.writeByte(0)
        mgr.alloc(16, applet.TransientBuffer())
        for _ in range(1, lead):
            writer.writeByte(0)
        getattr(writer, push)(0x30)
        for i in range(20):
            writer.writeByte(i)
        writer.pop()
        writer.end()
        assert read_all(out) == bytes(lead) + header + bytes(range(20)), lead


class TooLong(Exception):
    """A short tag ended up with contents which are too long for it."""


class RandomTags:
    """Write random nested tags, along with a simple encoder."""

    def __init__(self, seed, writer, reserved, max_depth):
        self.rand = random.Random(seed)
        self.writer = writer
        self.reserved = reserved
        self.max_depth = max_depth
        self.budget = self.rand.randint(20, 319)
        self.steps = []

    def some(self, most):
        return self.rand.randbytes(self.rand.randint(1, most))

    def contents(self, depth, max_depth):
        want = b""
        for _ in range(self.rand.randint(1, 6)):
            if self.budget <= 0:
                break
            kind = self.rand.randrange(5 if depth < max_depth else 4)
            if kind == 0:
                data = self.rand.randbytes(1)
                self.steps.append("byte")
                self.writer.writeByte(signed(data))
                self.budget -= 1
            elif kind == 1:
                data = self.some(40)
                self.steps.append(f"write:{len(data)}")
                self.writer.write(data, 0, len(data))
                self.budget -= len(data)
            elif kind == 2:
                size = self.rand.randint(8, 107)
                data = self.some(size)
                self.steps.append(f"reserve:{size}:{len(data)}")
                self.writer.startReserve(size, self.reserved)
                start = self.reserved.wpos()
                self.reserved.data()[start:start + len(data)] = data
                self.writer.endReserve(len(data))
                self.budget -= size
            elif kind == 3:
                data = self.rand.randbytes(2)
                self.steps.append("short")
                self.writer.writeShort(signed(data))
                self.budget -= 2
            else:
                data = self.tag(depth, max_depth)
            want += data
        return want

    def tag(self, depth, max_depth):
        big = depth < 2 or self.rand.randrange(3) == 0
        tag = self.rand.randint(0x30, 0x37)
        left = self.budget
        if not big:
            self.budget = min(self.budget, 15)
        start = self.budget
        self.steps.append("push64k{" if big else "push{")
        (self.writer.push64k if big else self.writer.push)(tag)
        inner = self.contents(depth + 1, max_depth if big else depth + 1)
        self.writer.pop()
        self.steps.append("}")
        self.budget = left - (start - self.budget) - 4
        if not big and len(inner) > 127:
            raise TooLong
        size = len(inner)
        return bytes([tag]) + (b"\x82" + size.to_bytes(2, "big") if big
                               else bytes([size])) + inner


def signed(data):
    return int.from_bytes(data, "big", signed=True)


def test_random_tags(applet, mgr):
    """
    TlvWriter must agree with a simple encoder. The same cases run every time.
    """
    cases, compared = 20000, 0
    max_depth = get(applet.TlvWriter(mgr), "STACK_SIZE") - 1
    out, writer = applet.SGList(mgr), applet.TlvWriter(mgr)
    reserved = applet.TransientBuffer()
    for seed in range(cases):
        out.resetAndFree()
        writer.free()
        reserved.free()
        tags = RandomTags(seed, writer, reserved, max_depth)
        try:
            writer.start(out)
            want = tags.tag(0, max_depth)
            writer.end()
            got = read_all(out)
        except TooLong:
            continue
        except Exception as exc:
            pytest.fail(f"case {seed}, {exc!r}: {' '.join(tags.steps)}")
        assert got == want, f"case {seed}: {' '.join(tags.steps)}"
        compared += 1
    assert compared >= cases / 2
