# SPDX-License-Identifier: MPL-2.0
"""
The real yubico-piv-tool and pivy-tool, using a card in a virtual reader. The
other tests cover far more, but only with Yubico's Python library.
"""
import os
import re
import subprocess

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
import pytest

from conftest import FULL
from piv import PIN, PUK
from virtual_reader import Reader

pytestmark = [
    # The builds for the A40CR, and one with everything
    pytest.mark.builds(variants=[FULL], profiles=[
        "jc304-EexLaDC", "jc304-EeAxLaDC", "jc304-REexLaDC",
        "jc304-REeAxLaDC", "jc304-REeAxaD"]),
    # There's only one reader, so one pytest-xdist worker does all of these.
    pytest.mark.xdist_group("reader"),
]

WRONG_PIN = "111111"


@pytest.fixture(scope="session")
def reader():
    if "PIVAPPLET_TEST_CONTAINER" not in os.environ:
        pytest.skip("only in the container, so as not to use a real reader")
    with Reader() as reader:
        yield reader


@pytest.fixture
def inserted(reader, card):
    with reader.inserted(card):
        yield reader


class Tool:
    def __init__(self, *command):
        self.command = command

    def __call__(self, *args, stdin=b"", ok=True):
        result = subprocess.run(
            [*self.command, *args], input=stdin, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, timeout=60)
        output = (result.stdout + result.stderr).decode(errors="replace")
        assert (result.returncode == 0) == ok, output
        return result.stdout


@pytest.fixture
def yubico(inserted):
    return Tool("yubico-piv-tool", "-r", inserted.name)


@pytest.fixture
def pivy(inserted):
    """pivy-tool, for the only card there is."""
    found = Tool("pivy-tool")("-p", "list").decode().splitlines()
    cards = [line.split(":") for line in found if inserted.name in line]
    assert len(cards) == 1, found
    tool = Tool("pivy-tool", "-P", PIN, "-g", cards[0][1])
    tool.guid = cards[0][1]
    return tool


def public_key(pem):
    return serialization.load_pem_public_key(pem)


def self_signed(pem, key):
    cert = x509.load_pem_x509_certificate(pem)
    cert.verify_directly_issued_by(cert)
    assert cert.public_key() == key
    return cert


def test_yubico_reader(yubico):
    out = Tool("yubico-piv-tool", "-r", "")("-a", "list-readers").decode()
    assert Reader.name in out.splitlines()


def test_yubico_certificate(yubico):
    """Make a key in 9A with a certificate, and see it in the status."""
    status = yubico("-a", "status").decode()
    assert re.search(r"^CHUID:\s+\w{20}", status, re.M)
    assert re.search(r"^CCC:\s+\w{20}", status, re.M)
    assert re.search(r"^PIN tries left:\s+5$", status, re.M)
    assert "Slot 9a" not in status
    pem = yubico("-a", "generate", "-s", "9a", "-A", "ECCP256")
    request = ("-a", "selfsign-certificate", "-s", "9a", "-S", "/CN=test/")
    yubico(*request, stdin=pem, ok=False)
    cert = yubico("-a", "verify-pin", "-P", PIN, *request, stdin=pem)
    self_signed(cert, public_key(pem))
    yubico("-a", "import-certificate", "-s", "9a", stdin=cert)
    status = yubico("-a", "status").decode()
    assert re.search(r"^Slot 9a:", status, re.M)
    assert re.search(r"Algorithm:\s+ECCP256$", status, re.M)
    assert re.search(r"Subject DN:\s+CN=test$", status, re.M)


@pytest.mark.parametrize("name, flag, kind, size", [
    ("RSA1024", "R", rsa.RSAPublicKey, 1024),
    ("RSA2048", "R", rsa.RSAPublicKey, 2048),
    ("ECCP384", "e", ec.EllipticCurvePublicKey, 384)],
    ids=["RSA1024", "RSA2048", "ECCP384"])
def test_yubico_algorithms(yubico, build, name, flag, kind, size):
    if flag not in build.flags:
        pytest.skip(f"no {name} in this build")
    pem = yubico("-a", "generate", "-s", "9e", "-A", name)
    key = public_key(pem)
    assert isinstance(key, kind) and key.key_size == size
    self_signed(yubico("-a", "selfsign-certificate", "-s", "9e",
                       "-S", "/CN=test/", stdin=pem), key)


def verify_pin(yubico, pin, ok=True):
    yubico("-a", "verify-pin", "-P", pin, ok=ok)


def block_pin(yubico):
    for _ in range(5):
        verify_pin(yubico, WRONG_PIN, ok=False)
    verify_pin(yubico, PIN, ok=False)


def unblock_pin(yubico, puk, ok=True):
    yubico("-a", "unblock-pin", "-P", puk, "-N", PIN, ok=ok)
    verify_pin(yubico, PIN, ok=ok)


def test_yubico_pin(yubico):
    verify_pin(yubico, PIN)
    block_pin(yubico)
    unblock_pin(yubico, PUK)
    new = "9919919"
    yubico("-a", "change-pin", "-P", PIN, "-N", new)
    verify_pin(yubico, PIN, ok=False)
    verify_pin(yubico, new)
    yubico("-a", "change-pin", "-P", new, "-N", PIN)
    verify_pin(yubico, PIN)


def test_yubico_puk(yubico):
    new = "87654321"
    yubico("-a", "change-puk", "-P", PUK, "-N", new)
    block_pin(yubico)
    unblock_pin(yubico, PUK, ok=False)
    unblock_pin(yubico, new)
    yubico("-a", "change-puk", "-P", new, "-N", PUK)


def test_yubico_reset(yubico):
    block_pin(yubico)
    yubico("-a", "reset", ok=False)
    for _ in range(5):
        unblock_pin(yubico, "11111111", ok=False)
    unblock_pin(yubico, PUK, ok=False)
    yubico("-a", "reset")
    verify_pin(yubico, PIN)


@pytest.mark.builds(needs="A")
def test_yubico_attestation(yubico):
    key = public_key(yubico("-a", "generate", "-s", "9e", "-A", "ECCP256"))
    f9 = x509.load_pem_x509_certificate(
        yubico("-a", "read-certificate", "-s", "f9"))
    cert = x509.load_pem_x509_certificate(yubico("-a", "attest", "-s", "9e"))
    cert.verify_directly_issued_by(f9)
    assert cert.public_key() == key
    oids = {ext.oid.dotted_string for ext in cert.extensions}
    assert {"1.3.6.1.4.1.41482.3.3", "1.3.6.1.4.1.41482.3.8"} <= oids


def test_pivy_list(pivy):
    out = pivy("list").decode()
    assert re.search(f"device: {Reader.name}", out)
    assert re.search(r"applet: PivApplet v[0-9.]+", out)
    assert re.search(r"yubico: .*\(v5\.\d+\.\d+\)$", out, re.M)


def test_pivy_admin_key(pivy, yubico):
    """With a random admin key, the default one can't make keys."""
    generate = ("-a", "generate", "-s", "9e", "-A", "ECCP256")
    pivy("set-admin", "random")
    yubico(*generate, ok=False)
    pivy("set-admin", "default")
    yubico(*generate)


def test_pivy_box(pivy):
    """Encrypt something to a key in 9D, which only the card can decrypt."""
    pivy("generate", "-a", "eccp256", "9d")
    box = pivy("box", "9d", stdin=b"hello world\n")
    assert b"hello" not in box
    assert Tool("pivy-tool")("-P", PIN, "unbox", stdin=box) == \
        b"hello world\n"


@pytest.mark.parametrize("kind", ["RSA2048", "ECCP256"])
def test_pivy_import(pivy, build, kind):
    """pivy makes a certificate for a key which it imports."""
    if kind == "RSA2048":
        if "R" not in build.flags:
            pytest.skip("no RSA in this build")
        key = rsa.generate_private_key(65537, 2048)
    else:
        key = ec.generate_private_key(ec.SECP256R1())
    pivy("import", "82", stdin=key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption()))
    self_signed(pivy("cert", "82"), key.public_key())
