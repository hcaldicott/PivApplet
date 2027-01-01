# SPDX-License-Identifier: MPL-2.0
"""Things which several of the tests need to do with a card."""
from datetime import datetime, timedelta, timezone
import os

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
import pytest
from yubikit.core import InvalidPinError, Tlv
from yubikit.core.smartcard import ApduError
from yubikit.piv import KEY_TYPE

PIN = "123456"
PUK = "12345678"

SECURITY_STATUS = 0x6982
WRONG_DATA = 0x6A80
NOT_SUPPORTED = 0x6A81
NOT_FOUND = 0x6A82
WRONG_P1P2 = 0x6A86
NO_REFERENCE = 0x6A88

# The biggest object which YubiKit can write with one extended length command
MAX_OBJECT = 3046


def expect_status(status, action, *args, **kwargs):
    with pytest.raises(ApduError) as caught:
        action(*args, **kwargs)
    assert f"{caught.value.sw:04x}" == f"{status:04x}"


def expect_bad_pin(remaining, action, *args):
    with pytest.raises(InvalidPinError) as caught:
        action(*args)
    assert caught.value.attempts_remaining == remaining


RSA = (KEY_TYPE.RSA1024, KEY_TYPE.RSA2048)


def new_key(alg):
    if alg in RSA:
        return rsa.generate_private_key(65537, alg.bit_len)
    return ec.generate_private_key(
        ec.SECP384R1() if alg == KEY_TYPE.ECCP384 else ec.SECP256R1())


def sign(session, slot, alg):
    """Sign something, and return a function to check it with a public key."""
    message = os.urandom(32)
    digest = hashes.SHA384() if alg == KEY_TYPE.ECCP384 else hashes.SHA256()
    args = [padding.PKCS1v15()] if alg in RSA else []
    sig = session.sign(slot, alg, message, digest, *args)
    args = [*args, digest] if args else [ec.ECDSA(digest)]
    return lambda public_key: public_key.verify(sig, message, *args)


def metadata(session, slot):
    return Tlv.parse_dict(session.protocol.send_apdu(0, 0xF7, 0, slot))


def common_name(text):
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, text)])


def certificate(key, padding_size=None):
    """A self-signed certificate, with an extension to pad it if asked."""
    now = datetime.now(timezone.utc)
    subject = common_name("Test")
    builder = (x509.CertificateBuilder().subject_name(subject)
               .issuer_name(subject).serial_number(x509.random_serial_number())
               .public_key(key.public_key()).not_valid_before(now)
               .not_valid_after(now + timedelta(hours=1)))
    if padding_size is not None:
        oid = x509.ObjectIdentifier("1.3.6.1.4.1.55555.1")
        builder = builder.add_extension(
            x509.UnrecognizedExtension(oid, bytes(padding_size)),
            critical=False)
    return builder.sign(key, hashes.SHA256())
