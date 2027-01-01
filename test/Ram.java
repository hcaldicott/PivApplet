/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

package net.cooperi.pivapplet;

import javacard.framework.APDU;
import javacard.framework.JCSystem;
import javacard.framework.SystemException;
import javacard.security.CryptoException;
import javacard.security.KeyAgreement;
import javacard.security.MessageDigest;
import javacard.security.Signature;
import javacardx.crypto.Cipher;

/*
 * Stands in for the calls which use transient memory, so that the simulator
 * runs out of it where a FEITIAN A40CR would: see docs/feitian-a40cr.md for
 * where the figures come from. conftest.py points a copy of the applet here.
 */
public class Ram {
    /* The A40CR uses 2 of its 1,493 bytes for something we can't name. */
    public static int free;

    /* Call this before installing the applet on each new card. */
    public static void reset(int size) {
        free = size - 2;
    }

    static void take(int bytes) {
        if (bytes > free)
            SystemException.throwIt(SystemException.NO_TRANSIENT_SPACE);
        free -= bytes;
    }

    /* Don't guess: measure anything new on a card, then add it here. */
    static RuntimeException unknown(String what, byte alg) {
        String problem = "No measured RAM use for " + what + " " + alg;
        /* The simulator hides what went wrong during installation. */
        System.out.println(problem);
        return new UnsupportedOperationException(problem);
    }

    public static short getAvailableMemory(byte type) {
        return (short) free;
    }

    public static byte[] makeTransientByteArray(short len, byte event) {
        take(len);
        return JCSystem.makeTransientByteArray(len, event);
    }

    public static boolean[] makeTransientBooleanArray(short len, byte event) {
        take(len);
        return JCSystem.makeTransientBooleanArray(len, event);
    }

    public static short[] makeTransientShortArray(short len, byte event) {
        take(2 * len);
        return JCSystem.makeTransientShortArray(len, event);
    }

    public static Object[] makeTransientObjectArray(short len, byte event) {
        take(2 * len);
        return JCSystem.makeTransientObjectArray(len, event);
    }

    public static Cipher cipher(byte alg, boolean external) {
        switch (alg) {
        case Cipher.ALG_DES_CBC_NOPAD:
            take(18);
            break;
        case Cipher.ALG_AES_BLOCK_128_CBC_NOPAD:
            take(34);
            break;
        case Cipher.ALG_RSA_NOPAD:
            take(259);
            break;
        default:
            throw unknown("cipher", alg);
        }
        return Cipher.getInstance(alg, external);
    }

    public static Signature signature(byte alg, boolean external) {
        switch (alg) {
        case Signature.ALG_ECDSA_SHA:
            take(116);
            break;
        case Signature.ALG_ECDSA_SHA_256:
            take(140);
            break;
        case Signature.ALG_ECDSA_SHA_384:
            take(260);
            break;
        default:
            throw unknown("signature", alg);
        }
        return Signature.getInstance(alg, external);
    }

    public static KeyAgreement keyAgreement(byte alg, boolean external) {
        if (alg == KeyAgreement.ALG_EC_SVDP_DH_PLAIN_XY)
            CryptoException.throwIt(CryptoException.NO_SUCH_ALGORITHM);
        if (alg != KeyAgreement.ALG_EC_SVDP_DH_PLAIN)
            throw unknown("key agreement", alg);
        take(167);
        return KeyAgreement.getInstance(alg, external);
    }

    public static MessageDigest messageDigest(byte alg, boolean external) {
        if (alg != MessageDigest.ALG_SHA_256)
            throw unknown("hash", alg);
        take(107);
        return new Digest(MessageDigest.getInstance(alg, external));
    }

    static boolean isApduBuffer(byte[] array) {
        try {
            return array == APDU.getCurrentAPDUBuffer();
        } catch (SecurityException e) {
            /* There isn't one to ask about during installation. */
            return false;
        }
    }

    /* On the A40CR, a hash finished and padded in flash came out as zeros. */
    static class Digest extends MessageDigest {
        final MessageDigest real;

        Digest(MessageDigest real) {
            this.real = real;
        }

        public byte getAlgorithm() {
            return real.getAlgorithm();
        }

        public byte getLength() {
            return real.getLength();
        }

        public void reset() {
            real.reset();
        }

        public void update(byte[] in, short off, short len) {
            real.update(in, off, len);
        }

        public short doFinal(byte[] in, short off, short len, byte[] out,
                short outOff) {
            len = real.doFinal(in, off, len, out, outOff);
            if (JCSystem.isTransient(out) == JCSystem.NOT_A_TRANSIENT_OBJECT &&
                    !isApduBuffer(out))
                java.util.Arrays.fill(out, outOff, outOff + len, (byte) 0);
            return len;
        }
    }
}
