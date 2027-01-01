# SPDX-License-Identifier: MPL-2.0
"""Exercise metadata on a fresh in-process simulator only. No reader access."""
import os
from pathlib import Path
import re
import subprocess
import sys

from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives import hashes
from yubikit.core import TRANSPORT, Tlv
from yubikit.core.smartcard import AID, ApduError
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, PIN_POLICY,
    PivSession, SLOT,
)


class Simulator:
    transport = TRANSPORT.NFC

    def __init__(self, process):
        self.process = process

    def send_and_receive(self, apdu):
        print(bytes(apdu).hex(), file=self.process.stdin, flush=True)
        for line in self.process.stdout:
            if line.startswith("REPLY "):
                resp = bytes.fromhex(line[6:])
                return resp[:-2], int.from_bytes(resp[-2:], "big")
        raise RuntimeError("Simulator terminated")


def expect_status(status, action):
    try:
        action()
    except ApduError as exc:
        if exc.sw != status:
            raise
    else:
        raise AssertionError(f"Expected {status:04x}")


def metadata(session, slot):
    return Tlv.parse_dict(session.protocol.send_apdu(0, 0xF7, 0, slot))


def test(session, no_xy):
    version = re.search(r'^VER = "([^"]+)"', Path("build.rb").read_text(), re.M)
    response = session.protocol.select(AID.PIV)
    label = Tlv.parse_dict(Tlv.unpack(0x61, response))[0x50]
    assert label.startswith(b"PivApplet v" + version[1].encode() + b"/"), label
    print("PASS applet label", label.decode())

    slot = SLOT.SIGNATURE
    assert set(metadata(session, 0x9B)) == {1, 2, 5}
    assert session.get_management_key_metadata().default_value
    expect_status(0x6A88, lambda: session.get_slot_metadata(slot))
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    replacement = os.urandom(24)
    session.set_management_key(MANAGEMENT_KEY_TYPE.TDES, replacement)
    assert not session.get_management_key_metadata().default_value
    print("PASS management metadata, changed default, empty slot")
    session.authenticate(replacement)
    if b"R" in label.split(b"/")[-1]:
        generated = session.generate_key(slot, KEY_TYPE.RSA2048)
        meta = session.get_slot_metadata(slot)
        assert meta.generated and meta.public_key == generated
        assert metadata(session, slot)[3] == bytes([1])
        session.authenticate(replacement)
        session.put_key(slot, rsa.generate_private_key(65537, 2048))
        # The RSA import carries CRT parameters only.
        expect_status(0x6A81, lambda: session.get_slot_metadata(slot))
        print("PASS RSA2048 generated key metadata, import without public key")
        session.authenticate(replacement)
    for alg, curve in [(KEY_TYPE.ECCP256, ec.SECP256R1()), (KEY_TYPE.ECCP384, ec.SECP384R1())]:
        generated = session.generate_key(slot, alg)
        meta = session.get_slot_metadata(slot)
        assert meta.generated and meta.public_key == generated
        assert metadata(session, slot)[3] == bytes([1])
        print("PASS", alg.name, "generated key metadata")
        for _ in range(2):
            session.authenticate(replacement)
            key = ec.generate_private_key(curve)
            session.put_key(slot, key)
            if no_xy:
                expect_status(0x6A81, lambda: session.get_slot_metadata(slot))
                verifier = key.public_key()
            else:
                meta = session.get_slot_metadata(slot)
                assert not meta.generated and meta.key_type == alg
                assert metadata(session, slot)[3] == bytes([2])
                assert meta.pin_policy == PIN_POLICY.ALWAYS
                assert meta.public_key == key.public_key()
                verifier = meta.public_key
            session.verify_pin("123456")  # fresh simulator only
            message = os.urandom(32)
            digest = hashes.SHA384() if curve.key_size == 384 else hashes.SHA256()
            sig = session.sign(slot, alg, message, digest)
            verifier.verify(sig, message, ec.ECDSA(digest))
            print("PASS", alg.name, "import, signature, metadata",
                  "unavailable (6A81)" if no_xy else "verified")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run tests with Python assertions enabled")
    with subprocess.Popen(["java", "-cp", os.environ["CLASSPATH"], "Card"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as process:
        try:
            test(PivSession(Simulator(process)), "--no-xy" in sys.argv)
        finally:
            process.stdin.close()
