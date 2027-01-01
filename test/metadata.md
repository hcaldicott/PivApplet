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
| Private key present but public component unavailable | `6A81` |

The XY API was standardised in Java Card 3.0.5. Compiling with the 3.0.4 SDK
does not establish hardware support. A card may support ECDSA signing without
supporting XY. In that case, clients must handle unavailable imported-key metadata.
The applet does not substitute an old public key or use certificate contents as proof.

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
No physical card is accessed. Simulator success alone cannot establish
device compatibility.
