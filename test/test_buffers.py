# SPDX-License-Identifier: MPL-2.0
"""The buffer classes directly, including when they're full."""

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


@pytest.mark.parametrize("cls, names", [
    ("TransientBuffer", ("ptrs", "state")), ("TlvWriter", ("tmp", "target"))])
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
