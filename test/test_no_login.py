# SPDX-License-Identifier: MPL-2.0
"""
A host which hasn't logged in mustn't be able to make the card keep its data,
or write to persistent memory in other ways: that memory wears out, and anyone
near the card can send commands.
"""
import pytest
from yubikit.piv import KEY_TYPE

from conftest import FULL
from piv import SECURITY_STATUS, WRONG_P1P2
from simulator import get

pytestmark = pytest.mark.builds(variants=[FULL])

CHAIN = 0x10
GENERAL_AUTH, PUT_DATA, IMPORT, GENERATE, ATTEST = 0x87, 0xDB, 0xFE, 0x47, 0xF9
OK, WRONG_LENGTH = 0x9000, 0x6700
PART = b"\xab" * 200
CHALLENGE = bytes.fromhex("7C028100")


@pytest.fixture
def host(card, build):
    card.select()
    # The algorithm of the management key depends on the build.
    card.mgmt_alg = 0x03 if "D" in build.flags else 0x0A
    return card


def holding(card):
    """Is the card holding on to any part of a chained command?"""
    return get(card.instance, "incoming").wPtr() != 0


def refuses(card, status, *command, **kwargs):
    actual = card.send(*command, **kwargs)[1]
    assert f"{actual:04x}" == f"{status:04x}"
    return not holding(card)


def begin_login(card):
    return card.send(GENERAL_AUTH, card.mgmt_alg, 0x9B, CHALLENGE)[1]


def test_put_data(host):
    assert refuses(host, SECURITY_STATUS, PUT_DATA, 0x3F, 0xFF, PART,
                   cla=CHAIN)
    assert refuses(host, SECURITY_STATUS, PUT_DATA, 0x3F, 0xFF,
                   bytes.fromhex("5C035FC109530100"))


def test_import(host):
    assert refuses(host, SECURITY_STATUS, IMPORT, 0x11, 0x9A, PART, cla=CHAIN)
    assert not get(get(host.instance, "bufmgr"), "holdsKey")


def test_login_length(host):
    """Only as much data as a management key can need is accepted."""
    login = GENERAL_AUTH, host.mgmt_alg, 0x9B
    assert begin_login(host) == OK
    assert host.send(*login, PART[:64], cla=CHAIN)[1] == OK and holding(host)
    assert refuses(host, WRONG_LENGTH, *login, PART[:1], cla=CHAIN)
    assert refuses(host, WRONG_LENGTH, *login, PART, cla=CHAIN)
    assert refuses(host, WRONG_LENGTH, *login, PART)
    assert begin_login(host) == OK


@pytest.mark.parametrize("other", [0x07, 0x11, 0x14, 0x08, 0x55], ids=hex)
def test_wrong_algorithm(host, other):
    """A slot is only given data for the kind of key it has."""
    assert refuses(host, WRONG_P1P2, GENERAL_AUTH, other, 0x9B, PART,
                   cla=CHAIN)


def test_empty_slot(host):
    """Slot 9E needs no PIN."""
    assert refuses(host, WRONG_P1P2, GENERAL_AUTH, 0x11, 0x9E, PART, cla=CHAIN)


@pytest.mark.builds(needs="A")
def test_attestation_serial(host, applet):
    """ATTEST is open to anyone, so its serial number must be in RAM."""
    system = applet.java("javacard.framework.JCSystem")
    assert (system.isTransient(get(host.instance, "challenge")) !=
            system.NOT_A_TRANSIENT_OBJECT)
    fields = {str(f.getName())
              for f in applet.PivApplet.class_.getDeclaredFields()}
    assert "certSerial" not in fields


@pytest.mark.builds(needs="AE")
def test_attestation_ends_login(host, build):
    """It shares that RAM with a login, which must start again."""
    flags = get(host.instance, "flags")
    admin = get(host.instance, "F_ADMIN")
    flags[admin] = True
    alg = bytes([KEY_TYPE.ECCP256])
    assert host.send(GENERATE, 0, 0x9A, b"\xac\x03\x80\x01" + alg)[1] == OK
    flags[admin] = False
    assert begin_login(host) == OK
    waiting = get(host.instance, "chalValid")
    assert waiting[0]
    status = host.send(ATTEST, 0x9A, 0)[1]
    assert status == OK or status >> 8 == 0x61
    assert not waiting[0]
