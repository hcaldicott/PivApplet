# SPDX-License-Identifier: MPL-2.0
"""Exercise metadata on a fresh in-process simulator only. No reader access."""
from datetime import datetime, timedelta, timezone
import os
from pathlib import Path
import re
import subprocess
import sys

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives import hashes
from yubikit.core import TRANSPORT, Tlv
from yubikit.core.smartcard import AID, ApduError
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, MANAGEMENT_KEY_TYPE, PIN_POLICY,
    OBJECT_ID, PivSession, SLOT,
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


def certificate(key):
    now = datetime.now(timezone.utc)
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "Test")])
    return (x509.CertificateBuilder().subject_name(subject).issuer_name(subject)
            .serial_number(x509.random_serial_number()).public_key(key.public_key())
            .not_valid_before(now).not_valid_after(now + timedelta(hours=1))
            .sign(key, hashes.SHA256()))


def check_cert(session, key, slot, alg):
    cert = certificate(key)
    wrong = certificate(ec.generate_private_key(key.curve))
    other = ec.SECP256R1() if key.key_size == 384 else ec.SECP384R1()
    wrong_curve = certificate(ec.generate_private_key(other))
    obj = OBJECT_ID.from_slot(slot)
    expect_status(0x6A82, lambda: session.get_certificate(slot))
    for bad in (wrong, wrong_curve):
        expect_status(0x6A80, lambda: session.put_certificate(slot, bad))
        expect_status(0x6A81, lambda: session.get_slot_metadata(slot))
    expect_status(0x6A80, lambda: session.put_certificate(slot, cert, compress=True))
    for bad in (b"\x70", b"\x70\x82\xff\xff", b"\x70\x80\x00\x00",
                b"\x70\x03\x30\x01\x30\x71\x01\x00\xfe\x00"):
        expect_status(0x6A80, lambda: session.put_object(obj, bad))
    expect_status(0x6A81, lambda: session.get_slot_metadata(slot))
    session.put_certificate(slot, cert)
    assert session.get_certificate(slot) == cert
    meta = session.get_slot_metadata(slot)
    assert meta.public_key == key.public_key() and meta.key_type == alg
    assert not meta.generated and meta.pin_policy == PIN_POLICY.ALWAYS
    assert metadata(session, slot)[3] == bytes([2])
    expect_status(0x6982, lambda: session.sign(slot, alg, b"test", hashes.SHA256()))
    expect_status(0x6A80, lambda: session.put_certificate(slot, wrong))
    assert session.get_certificate(slot) == cert
    assert session.get_slot_metadata(slot).public_key == key.public_key()
    renewal = certificate(key)
    session.put_certificate(slot, renewal)
    assert session.get_certificate(slot) == renewal
    session.delete_certificate(slot)
    expect_status(0x6A82, lambda: session.get_certificate(slot))
    assert session.get_slot_metadata(slot).public_key == key.public_key()
    expect_status(0x6A80, lambda: session.put_certificate(slot, wrong))
    session.put_certificate(slot, cert)
    assert session.get_slot_metadata(slot).public_key == key.public_key()
    print("PASS certificate binding, mismatch, renewal, deletion, PIN", alg.name)


def test(session, no_xy):
    version = re.search(r'^VER = "([^"]+)"', Path("build.rb").read_text(), re.M)
    response = session.protocol.select(AID.PIV)
    label = Tlv.parse_dict(Tlv.unpack(0x61, response))[0x50]
    assert label.startswith(b"PivApplet v" + version[1].encode() + b"/"), label
    print("PASS applet label", label.decode())

    slot = SLOT.SIGNATURE
    fallback = b"C" in label.split(b"/")[-1]
    for ref in (0x8D, 0x95, 0x96):
        expect_status(0x6A88, lambda: metadata(session, ref))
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
                if fallback:
                    check_cert(session, key, slot, alg)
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
            expect_status(0x6982, lambda: session.sign(slot, alg, message, digest))
            print("PASS", alg.name, "import, signature, metadata",
                  "unavailable (6A81)" if no_xy and not fallback else "verified")


def check_reset(session, key_type):
    slot = SLOT.SIGNATURE
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    size = 24 if key_type == MANAGEMENT_KEY_TYPE.TDES else 32
    session.set_management_key(key_type, os.urandom(size))
    session.reset()
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.verify_pin("123456")
    expect_status(0x6A88, lambda: session.get_slot_metadata(slot))
    key = ec.generate_private_key(ec.SECP256R1())
    session.put_key(slot, key)
    session.verify_pin("123456")
    message = os.urandom(32)
    digest = hashes.SHA256()
    sig = session.sign(slot, KEY_TYPE.ECCP256, message, digest)
    key.public_key().verify(sig, message, ec.ECDSA(digest))
    expect_status(0x6982, lambda: session.sign(
        slot, KEY_TYPE.ECCP256, message, digest))
    print("PASS reset with management key", key_type.name)


def check_failed_generate(session, alg):
    """A GENERATE which fails must leave the existing key and its PIN alone."""
    slot = SLOT.SIGNATURE
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    key = session.generate_key(slot, alg, pin_policy=PIN_POLICY.ALWAYS)
    args = ([padding.PKCS1v15(), hashes.SHA256()] if alg == KEY_TYPE.RSA2048
            else [ec.ECDSA(hashes.SHA256())])
    sign = lambda: session.sign(slot, alg, b"test", hashes.SHA256(),
                                *args[:-1])
    never = bytes(Tlv(0xAA, bytes([PIN_POLICY.NEVER])))
    good_alg = bytes(Tlv(0x80, bytes([alg])))
    for name, status, body in (
            ("no algorithm", 0x6A80, never),
            ("unknown algorithm", 0x6A80, never + bytes(Tlv(0x80, b"\x55"))),
            ("bad algorithm length", 0x6A80,
             never + bytes(Tlv(0x80, b"\x11\x11"))),
            ("bad touch policy", 0x6A81,
             good_alg + never + bytes(Tlv(0xAB, b"\x02"))),
            ("bad PIN policy", 0x6A81,
             good_alg + never + bytes(Tlv(0xAA, b"\x09")))):
        before = metadata(session, slot)
        expect_status(status, lambda: session.protocol.send_apdu(
            0, 0x47, 0, slot, bytes(Tlv(0xAC, body))))
        assert metadata(session, slot) == before, name
        expect_status(0x6982, sign)
    session.verify_pin("123456")
    key.verify(sign(), b"test", *args)
    # A policy in a command which works must still be applied.
    key = session.generate_key(slot, alg, pin_policy=PIN_POLICY.NEVER)
    assert session.get_slot_metadata(slot).pin_policy == PIN_POLICY.NEVER
    session.protocol.select(AID.PIV)
    key.verify(sign(), b"test", *args)
    print("PASS failed generate keeps PIN policy", alg.name)


def check_repeated_writes(session):
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    for size in (1800, 2000, 2100, 200, 2100):
        data = os.urandom(size)
        session.put_object(OBJECT_ID.KEY_HISTORY, data)
        assert session.get_object(OBJECT_ID.KEY_HISTORY) == data
    print("PASS repeated large object writes")


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("Run tests with Python assertions enabled")
    with subprocess.Popen(["java", "-cp", os.environ["CLASSPATH"], "Card"],
                          stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          text=True) as process:
        try:
            session = PivSession(Simulator(process))
            test(session, "--no-xy" in sys.argv)
            session.reset()
            for key_type in (MANAGEMENT_KEY_TYPE.TDES,
                             MANAGEMENT_KEY_TYPE.AES256):
                check_reset(session, key_type)
            label = Tlv.parse_dict(Tlv.unpack(
                0x61, session.protocol.select(AID.PIV)))[0x50]
            algs = [KEY_TYPE.ECCP256, KEY_TYPE.ECCP384]
            if b"R" in label.split(b"/")[-1]:
                algs.append(KEY_TYPE.RSA2048)
            for alg in algs:
                check_failed_generate(session, alg)
            check_repeated_writes(session)
        finally:
            process.stdin.close()
