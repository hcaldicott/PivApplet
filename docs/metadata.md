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
