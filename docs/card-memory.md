# Transient memory

Transient memory (RAM) decides which builds of the applet fit on a card. Cards have
little of it, and differ a lot in how much each feature takes. This page shows how to
estimate whether a build will fit on yours.

## How much cards have

| Card | Bytes for an applet | Source |
| --- | --- | --- |
| JC30M48CR | 997 | JCAlgTest 1.6.0, so it may have more |
| ACOSJ 40K | 1,154 to 1,170 | JCAlgTest. It has another 2,256 of `CLEAR_ON_DESELECT` memory |
| FEITIAN A40CR | 1,493 | [Measured on a card](feitian-a40cr.md#transient-memory) |
| NXP J3H145 | 1,993 to 2,884 | JCAlgTest, several versions |
| NXP J2A040 | 1,944 to 2,336 | JCAlgTest, for the larger J2A080 |
| NXP J3D081 | 3,272 to 3,279 | JCAlgTest, for the contact-only J2D081 |
| G&D StarSign Crypto USB Token S | 6,194 | JCAlgTest. Probably the StarSign CUT |

[JCAlgTest](https://github.com/crocs-muni/jcalgtest_results) publishes results from
real cards. These are its `CLEAR_ON_RESET` figures. Results from before version 1.7.6
can be a little too low.

## How much a build needs

Every build needs some memory for its own data, which is the same on any card:

- 377 bytes without the `L` flag, or 247 with it
- 16 more with the `A` flag

Each flag then adds ciphers and signers. Their size depends on the card:

| Flag | What it creates | FEITIAN A40CR, A22CR | NXP J3H145 | ACOSJ 40K |
| --- | --- | --- | --- | --- |
| `R` | RSA without padding | 259 | 1 | 2 |
| `E` without `e` | EC key agreement, ECDSA with SHA-1, ECDSA with SHA-256 | 423 | 2 | 2 |
| `Ee` | EC key agreement, ECDSA with SHA-384 | 427 | 1 | 1 |
| `A` | SHA-256 hash | 107 | 1 | 1 |
| `a` | AES in CBC mode | 34 | 51 | 50 |
| `D` | 3DES in CBC mode | 18 | 27 | 26 |
| `S`, `x`, `C` | Nothing | 0 | 0 | 0 |

Add the two parts together to get what the build needs to install. Then add at least
one buffer, which is 64 bytes with `L` and 256 without:

| Build, with one buffer | FEITIAN A40CR, A22CR | NXP J3H145 | ACOSJ 40K |
| --- | --- | --- | --- |
| `RSxLaD` | 622 | 390 | 389 |
| `EexLaDC` | 790 | 390 | 388 |
| `REexLaDC` | 1,049 | 391 | 390 |
| `REeAxLaDC` | 1,172 | 408 | 407 |
| `REeSAxaD` | 1,494 | 730 | 729 |

**Leave more than this free if you can.** Without room for a buffer, the applet still
installs, but it puts the data of ordinary commands in persistent memory, which wears
out. The more that's left, the less often that happens.

These are estimates, from the simulator and from JCAlgTest results for an
[A22CR][a22cr], a [J3H145][j3h145] and an [ACOSJ 40K][acosj]. Try a build on a spare card
first.

v0.9.1 uses whatever is left for buffers in `L` builds. The JC30M48CR may need some free
to generate keys, and v0.9.1 hasn't been tested on one. If that fails, please report it.

[a22cr]: https://github.com/crocs-muni/jcalgtest_results/blob/main/javacard/Profiles/results/Feitian_JavaCOS_A22CR_ICFabDate_2023_368_ALGSUPPORT__3b_9f_95_81_31_fe_9f_00_66_46_53_05_10_00_ff_71_df_00_00_00_00_00_ec_%28provided_by_sophie-s1%29.csv
[j3h145]: https://github.com/crocs-muni/jcalgtest_results/blob/main/javacard/Profiles/results/NXP_JCOP3_J3H145g_P60/NXP_J3H145_Dual_Interface_Java_card_-_144k_ALGSUPPORT__3b_dc_18_ff_81_91_fe_1f_c3_80_73_c8_21_13_66_05_03_63_51_00_02_50.csv
[acosj]: https://github.com/crocs-muni/jcalgtest_results/blob/main/javacard/Profiles/results/ACS_ACOSJ-G_40K_v1.0.1_Contact_ALGSUPPORT__3b_69_00_02_41_43_4f_53_4a_76_31_30_31_%28provided_by_Ed_Everett%29.csv

## Finding the figures for your card

Find your card in the [JCAlgTest results](https://github.com/crocs-muni/jcalgtest_results/tree/main/javacard/Profiles/results).
`JCSystem.MEMORY_TYPE_TRANSIENT_RESET` is how much it has. For what your flags create,
look up `ALG_RSA_NOPAD`, `ALG_EC_SVDP_DH_PLAIN`, `ALG_ECDSA_SHA`, `ALG_ECDSA_SHA_256`,
`ALG_ECDSA_SHA_384`, `ALG_SHA_256`, `ALG_AES_BLOCK_128_CBC_NOPAD` and
`ALG_DES_CBC_NOPAD`. Newer results end each line with the persistent memory it took, and
then the two kinds of transient memory.

If your card isn't there, call `JCSystem.getAvailableMemory()` in a small applet before
and after creating each object.
