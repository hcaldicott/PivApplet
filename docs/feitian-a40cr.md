# FEITIAN A40CR

The [A40CR](https://ftsafe.us/products/feitian-java-card-without-epass2003-applet-a40cr)
is a dual-interface Java Card 3.0.4 smart card.

## Choosing a build

| Build | RSA | P-256 and P-384 | Attestation | Metadata for imported EC keys |
| --- | --- | --- | --- | --- |
| `EexLaDC` | No | Yes | No | Yes |
| `EeAxLaDC` | No | Yes | Yes | Yes |
| `REexLaDC` | Yes | Yes | No | Yes |
| `REeAxLaDC` | Yes | Yes | Yes | Yes |

- Leave out what you don't need. `REeAxLaDC` has little memory to spare, so attesting,
  importing RSA keys and storing larger certificates write to persistent memory, which
  wears out.
- Don't use builds with both RSA and EC but without `L`, such as `REeAxaD`. They leave no
  room for a buffer in RAM, so even signing writes to persistent memory. The v0.9.0
  build `REePAxaD` can't be installed at all, and fails with `6985`.
- None of these builds has the `S` flag, so they allow contactless use without a PIV
  Virtual Contact Interface (VCI).

## Importing keys and certificates

This card can't work out the public key of an imported EC key. Builds with the `C` flag
take it from the first matching certificate which you store. Without that flag, reading
the key's metadata always fails with `6A81`, though signing works. See
[PIV metadata](metadata.md#optional-certificate-fallback).

Import the key first, then its certificate, uncompressed. For an EC key, leave out
`--verify` the first time you run `ykman piv certificates import`, as it needs the public
key. In a `C` build the applet makes the same check itself.

## Transient memory

The card gives an applet 1,493 bytes, in one pool shared by `CLEAR_ON_RESET` and
`CLEAR_ON_DESELECT`. Ciphers and signers keep their share for as long as they exist.
These were measured on the card with `JCSystem.getAvailableMemory()`:

| Object | Bytes |
| --- | --- |
| ECDSA with SHA-384 | 260 |
| RSA without padding | 259 |
| EC key agreement | 167 |
| ECDSA with SHA-256 | 140 |
| ECDSA with SHA-1 | 116 |
| RSA PKCS#1 with SHA-256 | 110 |
| SHA-256 hash | 107 |
| AES | 34 |
| 3DES | 18 |

The card can generate and use keys with no transient memory free. Other versions of the
A40CR may differ.

### How much each build needs

These are the bytes which each release build needs on this card, counted in the simulator
with the sizes above:

| Builds | To install | With one buffer in RAM |
| --- | --- | --- |
| `RSLD`, `RSxLD` | 526 | 590 |
| `RSLaD`, `RSxLaD` | 560 | 624 |
| `ESxLaD` | 724 | 788 |
| `EexLaD`, `EexLaDC` | 728 | 792 |
| `EeAxLaDC` | 851 | 915 |
| `REexLaD`, `REexLaDC` | 987 | 1,051 |
| `REeAxLaDC` | 1,110 | 1,174 |
| `RSaD` | 690 | 946 |
| `RSAaD`, `RSAxaD`, `RAxaD` | 813 | 1,069 |
| `REeSAa`, `REeSAxa` | 1,222 | 1,478 |
| `REeSAaD`, `REeSAxaD`, `REeAxaD` | 1,240 | 1,496 |

Choose one where the last column is well below 1,493. See
[Transient memory](card-memory.md#how-much-a-build-needs) for what each flag adds.

## What has been tested

v0.9.1 was tested on one card over NFC, with a FEITIAN R502 reader on macOS. `REeAxLaDC`
passed tests of:

- generating, importing and using RSA-2048, P-256 and P-384 keys, with certificates
- attestation
- PIN, PUK and management key changes, PIN policies and resets
- objects of up to 3,046 bytes

These haven't been tested on the card:

- the contact interface
- extended length commands over 269 bytes, which failed with a transmission error that
  seems to come from the reader or its driver

The applet doesn't check that the other side's public key in a key agreement is a valid
point on the curve. The A40CR refused every invalid one it was sent, with `6F00`. Test
this on any other card before you rely on it.
