# PIV metadata interoperability

The applet follows the [Yubico GET METADATA format](https://docs.yubico.com/yesdk/users-manual/application-piv/apdu/metadata.html).
For the management key in slot 9B, tag 05 indicates whether the key has its default value.
Only asymmetric slots report origin, encoded as 01 for generated and 02 for imported keys.

The usual EC import contains only a private component. During an authenticated import
the applet uses the card's native [full-point key agreement](https://docs.oracle.com/en/java/javacard/3.2/jcapi/api_classic/javacard/security/KeyAgreement.html#ALG_EC_SVDP_DH_PLAIN_XY)
with the curve's fixed base point to populate the public component. Metadata reads
only use the stored public component. Re-import is required for previously imported
keys lacking that component. Never remove an existing applet without a recovery plan.

| Slot state | GET METADATA |
| --- | --- |
| Empty asymmetric slot | `6A88` |
| Generated EC key | Public key and generated origin |
| Imported EC key with native XY support | Matching public key and imported origin |
| Imported EC key with a verified certificate in a fallback build | Matching public key and imported origin |
| Private key present but public component unavailable | `6A81` |

The XY API was standardised in Java Card 3.0.5. Compiling with the 3.0.4 SDK
does not establish hardware support. A card may support ECDSA signing without
supporting XY. In that case, clients must handle unavailable imported-key metadata.
## Optional certificate fallback

Enable `PIV_CERT_METADATA_FALLBACK` with `PIV_SUPPORT_EC` to add the `C`
build flag. The default is off. The `REexLaDC` profile adds this option to
`REexLaD`. It permits NFC access without VCI and is intended for lab testing.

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
with `6A81` while the key is pending. Use `--verify` after the first
successful binding. A direct YubiKit client can use `put_key`, then
`put_certificate`, then `get_slot_metadata`. Avoid certificate compression.

A mismatch returns `6A80` and preserves the previous verified association.
A replacement key hides the previous certificate while the new key is pending.
Deleting the certificate keeps the verified public key and its metadata.
On cards with object deletion, the applet then releases the old certificate
and the proof. The applet stages the incoming certificate separately, so allow space
for the old and new objects during renewal. A provider that cannot create
the internal proof may still support signing with metadata unavailable.


## Local tests

Build with the project toolchain and the Java Card 3.0.4 SDK. For the small EC
profile used during development, run the following from the repository root.
This profile allows contactless access without VCI and is intended for lab use.

```sh
git submodule update --init ext/ant
ant -DPIV_SUPPORT_RSA=false -DPIV_SUPPORT_EC=true -DPIV_SUPPORT_ECCP384=true \
    -DPIV_STRICT_CONTACTLESS=false -DYKPIV_ATTESTATION=false \
    -DAPPLET_EXTLEN=true -DAPPLET_LOW_TRANSIENT=true \
    -DPIV_SUPPORT_AES=true -DPIV_SUPPORT_3DES=true clean dist
```

To test the combined profile, change `-DPIV_SUPPORT_RSA=false` to
`-DPIV_SUPPORT_RSA=true` and add `-DPIV_CERT_METADATA_FALLBACK=true`.

After building with JDK 8, switch to JDK 17 for the simulator. Use a Python
environment with yubikey-manager 5.9.2 and cryptography, plus
[com.klinec jCardSim 3.0.6.0](https://repo.maven.apache.org/maven2/com/klinec/jcardsim/3.0.6.0/).
Set JCARDSIM_JAR to the absolute path of the jar and run `sh test/metadata.sh`.
Set PYTHON to a specific Python interpreter if needed.

The tests use in-memory cards and unmodified YubiKit. They check the applet
version against `build.rb`, default and changed management keys, and empty
slots. For P-256 and P-384 they check generated keys, repeated imports,
public key equality, origin, PIN policy and signature verification. With RSA
enabled they also check generated RSA-2048 metadata and the `6A81` response
after an RSA import without a public component.

A second run simulates a provider without XY in a temporary copy of the
preprocessed source and checks the status and continued EC signing.
For a `C` build that second run also checks wrong keys and curves, malformed
and compressed input, certificate renewal, deletion, key replacement and PIN
enforcement. No physical card is accessed. Simulator success alone cannot establish
device compatibility.
