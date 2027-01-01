# SPDX-License-Identifier: MPL-2.0
"""Attest generated keys only, with a certificate chain that verifies."""
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding
import pytest
from yubikit.core import Tlv
from yubikit.piv import (
    DEFAULT_MANAGEMENT_KEY, KEY_TYPE, OBJECT_ID, PIN_POLICY, SLOT,
)

from piv import (
    NO_REFERENCE, NOT_SUPPORTED, WRONG_P1P2, certificate, common_name,
    expect_status, new_key,
)

pytestmark = pytest.mark.builds(needs="A")

KEY_SLOT = SLOT.AUTHENTICATION


def issued_by(cert, issuer):
    cert.verify_directly_issued_by(issuer)
    return cert


def attestation_cert(session):
    obj = Tlv.parse_dict(session.get_object(OBJECT_ID.ATTESTATION))
    return x509.load_der_x509_certificate(obj[0x70])


def extension(cert, number):
    oid = x509.ObjectIdentifier(f"1.3.6.1.4.1.41482.3.{number}")
    return cert.extensions.get_extension_for_oid(oid).value.value


def attest(session, issuer, alg):
    """Make a key, and check everything in its attestation."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    key = session.generate_key(KEY_SLOT, alg, pin_policy=PIN_POLICY.ALWAYS)
    cert = issued_by(session.attest_key(KEY_SLOT), issuer)
    assert isinstance(cert.signature_hash_algorithm, hashes.SHA256)
    assert cert.public_key() == key
    assert extension(cert, 3) == bytes(session.version)
    assert extension(cert, 8) == bytes([PIN_POLICY.ALWAYS, 1])
    assert cert.not_valid_after_utc == issuer.not_valid_after_utc


@pytest.fixture(params=["new", "reset"])
def own(session, request):
    """The card's own certificate in F9, as installed and after a reset."""
    if request.param == "reset":
        session.reset()
    cert = attestation_cert(session)
    return issued_by(cert, cert)


@pytest.mark.builds(needs="AE")
def test_own_certificate(session, own, alg):
    expect_status(NO_REFERENCE, session.attest_key, KEY_SLOT)
    # Often enough to see short integers in the signatures too.
    for _ in range(1 if alg == KEY_TYPE.RSA2048 else 20):
        attest(session, own, alg)
    if alg == KEY_TYPE.RSA2048:
        attest(session, own, KEY_TYPE.RSA1024)


def test_no_certificate(session, build):
    """Making an RSA key takes too long to do it during a reset."""
    if "E" in build.flags:
        pytest.skip("there's always a certificate in this build")
    session.reset()
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.generate_key(KEY_SLOT, build.algs[0])
    expect_status(WRONG_P1P2, session.attest_key, KEY_SLOT)


@pytest.mark.builds(needs="AE")
def test_imported_keys_refused(session, build, alg):
    own = attestation_cert(session)
    key = new_key(alg)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    session.put_key(KEY_SLOT, key)
    expect_status(NOT_SUPPORTED, session.attest_key, KEY_SLOT)
    session.put_certificate(KEY_SLOT, certificate(key))
    expect_status(NOT_SUPPORTED, session.attest_key, KEY_SLOT)
    session.delete_certificate(KEY_SLOT)
    attest(session, own, build.algs[0])


LONG_NAME = x509.Name(
    [x509.NameAttribute(x509.NameOID.COMMON_NAME, "A much longer name" * 3)] +
    [x509.NameAttribute(x509.NameOID.ORGANIZATION_NAME,
                        "A much longer name" * 3)] * 3)


def sign_by_ca(f9_key, subject):
    """A root certificate, and one from it for F9, as a business would have."""
    ca = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(timezone.utc).replace(microsecond=0)
    root_name = common_name("Test root")

    def issue(subject, serial, key, days):
        return (x509.CertificateBuilder().subject_name(subject)
                .issuer_name(root_name).serial_number(serial).public_key(key)
                .not_valid_before(now)
                .not_valid_after(now + timedelta(days=days))
                .sign(ca, hashes.SHA256()))

    return (issue(root_name, 1, ca.public_key(), 9),
            issue(subject, 2, f9_key, 5))


@pytest.mark.parametrize("subject", [common_name("Lab card"), LONG_NAME],
                         ids=["short-name", "long-name"])
def test_ca_signed_certificate(session, build, alg, subject):
    """Replace the key and certificate in F9, and attest every kind of key."""
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    root, f9 = sign_by_ca(session.generate_key(SLOT.ATTESTATION, alg), subject)
    der = f9.public_bytes(serialization.Encoding.DER)
    session.put_object(OBJECT_ID.ATTESTATION,
                       bytes(Tlv(0x70, der)) + b"\x71\x01\x00\xfe\x00")
    issued_by(attestation_cert(session), root)
    for key_alg in build.algs:
        attest(session, f9, key_alg)


@pytest.mark.builds(needs="AE")
def test_unreadable_certificate(session, build, alg):
    """If the certificate can't be read, use the built-in name instead."""
    own = attestation_cert(session)
    session.authenticate(DEFAULT_MANAGEMENT_KEY)
    f9_key = session.generate_key(SLOT.ATTESTATION, alg)
    _, f9 = sign_by_ca(f9_key, LONG_NAME)
    session.generate_key(KEY_SLOT, build.algs[0])
    der = bytes(Tlv(0x70, f9.public_bytes(serialization.Encoding.DER)))
    for bad in (b"", b"\x70", b"\x70\x82", b"\x70\x84\x01\x02\x03\x04",
                b"\x70\x82\xff\xff\x30", bytes(Tlv(0x70, b"\x1f\x8b\x08")),
                der[:40], der[:100], bytes(Tlv(0x70, der[4:60]))):
        session.put_object(OBJECT_ID.ATTESTATION, bad)
        cert = session.attest_key(KEY_SLOT)
        assert cert.issuer == own.subject
        algo = cert.signature_hash_algorithm
        args = ([padding.PKCS1v15(), algo] if alg == KEY_TYPE.RSA2048
                else [ec.ECDSA(algo)])
        f9_key.verify(cert.signature, cert.tbs_certificate_bytes, *args)
