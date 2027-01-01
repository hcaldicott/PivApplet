# PIV metadata interoperability

The applet follows the [Yubico GET METADATA format](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html).
For the management key in slot 9B, tag 05 indicates whether the key has its default value.
Only asymmetric slots report origin, encoded as 01 for generated and 02 for imported keys.

The usual EC import contains only a private component. During an authenticated import
the applet uses the card's native [full-point key agreement](https://docs.oracle.com/en/java/javacard/3.2/jcapi/api_classic/javacard/security/KeyAgreement.html#ALG_EC_SVDP_DH_PLAIN_XY)
with the curve's fixed base point to populate the public component. Metadata reads
only use the stored public component.

| Slot state | GET METADATA |
| --- | --- |
| Empty asymmetric slot | `6A88` |
| Generated EC key | Public key and generated origin |
| Imported EC key with native XY support | Matching public key and imported origin |
| Imported EC key with a verified certificate in a fallback build | Matching public key and imported origin |
| Private key present but public component unavailable | `6A81` |

This full-point (XY) key agreement was added in Java Card 3.0.5, so many older cards
don't offer it, even if they can sign with EC keys. The
[FEITIAN A40CR](feitian-a40cr.md#importing-keys-and-certificates), a Java Card
3.0.4 card, is one of them. The applet asks the card when a key is imported, so the
version of the SDK used to build it makes no difference. Without XY, reading the
metadata of an imported EC key fails with `6A81` unless the build has the fallback
below. Generated keys aren't affected.

## Optional certificate fallback

Enable `PIV_CERT_METADATA_FALLBACK` with `PIV_SUPPORT_EC` to add the `C`
build flag. The default is off. For example, the `REexLaDC` profile is `REexLaD`
with this option.

The fallback handles P-256 and P-384 in slots 9A, 9C, 9D and 9E when native
full-point derivation is unavailable. It does not change RSA imports or
generated key metadata.

1. Import the private key with management authentication. During import
   the applet makes one internal signature over 32 random bytes generated
   on the card. This provisioning operation uses the incoming key without
   a PIN. No caller can supply that message or retrieve the proof. Each
   affected slot uses 137 bytes of proof storage plus object overhead.
2. Write the matching certificate with management authentication. Use an
   uncompressed DER X.509 certificate and an uncompressed EC point. The
   applet locates the named-curve public key in SubjectPublicKeyInfo and
   verifies the stored proof. The certificate write does not sign anything.
   This tests key correspondence only. Validate the chain, validity period
   and intended key usage separately.
3. Read GET METADATA. Origin is imported and the public point is available.
   Normal signing still follows the slot PIN policy.

Use ordinary certificate import for the first write. In ykman 5.9.2,
`certificates import --verify` requests metadata before writing and fails
with `6A81` while the key is pending. Leaving it out is safe here, as the
applet makes the same check. Use `--verify` after the first successful
binding. A direct YubiKit client can use `put_key`, then
`put_certificate`, then `get_slot_metadata`. Avoid certificate compression.

A mismatch returns `6A80` and preserves the previous verified association.
A replacement key hides the previous certificate while the new key is pending.
Deleting the certificate keeps the verified public key and its metadata.
On cards with object deletion, the applet then releases the old certificate
and the proof. The applet stages the incoming certificate separately, so allow space
for the old and new objects during renewal. A provider that cannot create
the internal proof may still support signing with metadata unavailable.
