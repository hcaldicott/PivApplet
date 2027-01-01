# FEITIAN A40CR with the R502 contactless reader

Both v0.9.1 profiles `REexLaD` and `REexLaDC` were tested over NFC on one
A40CR. The optional `C` flag enables the [certificate fallback](../test/metadata.md#optional-certificate-fallback)
for imported EC keys.

## Configurations compared

The test used a FEITIAN R502 contactless reader on macOS via PC/SC.
The [A40CR](https://ftsafe.us/products/feitian-java-card-without-epass2003-applet-a40cr)
is a dual-interface Java Card 3.0.4 model. The tested card reported GlobalPlatform
2.1.1 and SCP02 option `55` (hex). GlobalPlatformPro v25.10.20 handled deployment.

| Profile | Where tested | Result |
| --- | --- | --- |
| `RAxaD` | Physical card, previous installation | Selectable. Advertised RSA-2048 and no EC algorithms. |
| `REePAxaD` | Physical card, [upstream release](https://github.com/arekinath/PivApplet/releases/tag/v0.9.0) | Package loaded. Creating the applet instance returned `6985` twice. No selectable instance appeared. |
| `EePxLaD` | Physical card, custom v0.9.0 build | Selectable. Advertised P-256 and P-384. Tested signing with P-384. |
| `EexLaD` | Physical card, v0.9.1 | Generated and imported P-384 keys signed successfully. Imported key metadata returned `6A81`. |
| `REexLaD` | Physical card, v0.9.1 | RSA-2048 signing in 9A worked alongside P-256 and P-384 signing in 9C. |
| `REexLaDC` | Physical card, v0.9.1 | P-256 and P-384 imports in 9C passed certificate matching, metadata, signing and PIN policy checks. |
| `EexLaDC` | Physical card, v0.9.1 | P-256 and P-384 imports in 9C passed certificate matching, repeated certificate writes, deletion, metadata, signing and PIN policy checks. Full PIV reset worked with 3DES and AES-256 management keys. |

The two v0.9.0 builds attempted during deployment differed in three settings.
The working profile enabled low transient memory mode and omitted RSA and
attestation. The full profile had 24,362 bytes of load components versus
20,004 for the working profile, excluding debug and descriptor components.
The results do not isolate which setting mattered. Status `6985` alone
does not establish a memory shortage.

## Reproduce the v0.9.0 test build

Use a fresh checkout of the exact upstream revision. The historical `P` flag
selects precomputed-hash ECDSA. Upstream subsequently removed the separate
flag in [141037c](https://github.com/arekinath/PivApplet/commit/141037c).
The corresponding v0.9.1 profile is `EexLaD`.

The build used JDK 8, Apache Ant 1.10.15, the Java Card 3.0.4 SDK and the
pinned ant-javacard submodule. Set `JC_HOME` to the SDK directory first.

```sh
git clone --branch v0.9.0 https://github.com/arekinath/PivApplet.git piv-a40cr
cd piv-a40cr
test "$(git rev-parse HEAD)" = 671faa927784002fa978e9660b1777d3e9a31acc || exit 1
git submodule update --init ext/ant
export JC_CLASSIC_HOME="${JC_HOME:?Set JC_HOME to your Java Card 3.0.4 SDK}"
ant -DPIV_SUPPORT_RSA=false -DPIV_SUPPORT_EC=true -DPIV_SUPPORT_ECCP384=true \
    -DPIV_USE_EC_PRECOMPHASH=true -DPIV_STRICT_CONTACTLESS=false \
    -DYKPIV_ATTESTATION=false -DAPPLET_EXTLEN=true -DAPPLET_LOW_TRANSIENT=true \
    -DPIV_SUPPORT_AES=true -DPIV_SUPPORT_3DES=true clean dist
```

The output is `bin/PivApplet.cap`. The Java Card verifier reported zero errors
and zero warnings. The SHA-256 of the tested archive was
`654e5b74e433073309c7a9d1b5c3afa5a30be6830949b132b67e23bd9893204e`.
A clean rebuild reproduced all nine load components byte for byte.
Archive timestamps can change the file hash on rebuild.

## v0.9.0 disposable card checks

**Use a spare card and disposable keys.** Replacing an applet erases its data.
Importing a key into slot 9C replaces the previous key there. This profile permits
contactless use without a PIV Virtual Contact Interface (VCI). The test did not
establish a protected channel for importing production keys.

1. Confirm that the applet is selectable and its label is `PivApplet v0.9.0/EePxLaD`.
   Check the algorithm list for `11` (P-256) and `14` (P-384), both hexadecimal.
2. Generate a P-384 key in 9C. Sign a fresh message using ECDSA with SHA-384
   and verify it against the generated public key. Repeat in a new PC/SC session.
3. Import a different disposable P-384 key into 9C. Verify the resulting signature
   against the public key retained by the host. Check that the key still works
   after opening a new session.
4. Use the imported key to sign a short-lived self-signed CA certificate and
   an empty certificate revocation list (CRL). Independently verify both signatures.
5. After a successful PIN-authorised signature, request a second signature
   without another PIN verification. Expect status `6982` (security status
   not satisfied).

All five checks passed on the physical card. OpenSSL verified the certificate
self-signature and the CRL. The certificate stayed on the host. Physical
removal, certificate storage on the card, second-card recovery and VCI were
outside this test.

## Client compatibility

The v0.9.0 applet omitted the factory-default indicator (tag `05`) in management
slot 9B. YubiKit 5.9.2 required a test adapter to handle the missing field.
After EC import, reading metadata for 9C returned `6F00` even though signatures
verified. These observations apply to the physical v0.9.0 test.

The v0.9.1 applet reports the management key indicator. On the tested A40CR,
native full-point key agreement was unavailable. With `REexLaDC`, both
`ykman` 5.9.2 and `yubico-piv-tool` 2.7.3 imported P-256 and P-384 keys
and matching certificates in slot 9C. YubiKit returned the expected public
key and imported origin after reconnecting.

Import the key first, then use ordinary certificate import with an uncompressed
certificate. The applet checks the match on-card and rejects a mismatched
certificate without an additional PIN step.

The optional `ykman piv certificates import --verify` checks metadata before
writing. This check returns `6A81` for an imported key that has never been
matched to a certificate, so use ordinary import for the first write. Deleting
a matched certificate keeps the verified public key and its metadata. With a
matching certificate already stored, `--verify` passed for both curves.
