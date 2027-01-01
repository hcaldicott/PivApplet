/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

package net.cooperi.pivapplet;

//#if PIV_CERT_METADATA_FALLBACK
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.Util;

/*
 * Locate an uncompressed EC point in the SubjectPublicKeyInfo field of
 * a PIV certificate object. This is not a certificate trust validator.
 * Walk the enclosing lengths, never search for an OID in arbitrary data.
 */
final class CertMetadata {
	/* AlgorithmIdentifier: id-ecPublicKey, followed by the named curve. */
	private static final byte[] P256 = {
	    0x30, 0x13, 0x06, 0x07, 0x2a, (byte)0x86, 0x48, (byte)0xce,
	    0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, (byte)0x86, 0x48,
	    (byte)0xce, 0x3d, 0x03, 0x01, 0x07
	};
	private static final byte[] P384 = {
	    0x30, 0x10, 0x06, 0x07, 0x2a, (byte)0x86, 0x48, (byte)0xce,
	    0x3d, 0x02, 0x01, 0x06, 0x05, 0x2b, (byte)0x81, 0x04,
	    0x00, 0x22
	};

	private static void
	require(boolean ok)
	{
		if (!ok)
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
	}

	/* Return either the content offset or the end of a bounded TLV. */
	private static short
	field(byte[] b, short p, short limit, byte tag, boolean skip)
	{
		require((short)(limit - p) >= 2 && b[p++] == tag);
		short len = (short)(b[p++] & 0xff);
		if (len == 0x81) {
			require(p < limit);
			len = (short)(b[p++] & 0xff);
			require(len >= 0x80);
		} else if (len == 0x82) {
			require((short)(limit - p) >= 2);
			len = Util.getShort(b, p);
			p += 2;
			require(len >= 0x100);
		} else {
			require(len < 0x80);
		}
		require(len <= (short)(limit - p));
		return (skip ? (short)(p + len) : p);
	}

	static short
	point(byte[] b, short len, boolean large)
	{
		final byte seq = (byte)0x30;
		short p = field(b, (short)0, len, (byte)0x70, false);
		short end = field(b, (short)0, len, (byte)0x70, true);
		/* CertificateInfo must specify uncompressed DER. Empty LRC. */
		require((short)(len - end) == 5 && b[end] == 0x71 &&
		    b[(short)(end + 1)] == 1 && b[(short)(end + 2)] == 0 &&
		    b[(short)(end + 3)] == (byte)0xfe &&
		    b[(short)(end + 4)] == 0);
		require(field(b, p, end, seq, true) == end);
		p = field(b, p, end, seq, false);
		final short tbsEnd = field(b, p, end, seq, true);
		short next = field(b, tbsEnd, end, seq, true);
		require(field(b, next, end, (byte)3, true) == end);
		p = field(b, p, tbsEnd, seq, false);
		require(p < tbsEnd);
		if (b[p] == (byte)0xa0)
			p = field(b, p, tbsEnd, (byte)0xa0, true);
		p = field(b, p, tbsEnd, (byte)2, true); /* serial */
		/* signature algorithm, issuer, validity and subject */
		for (byte i = 0; i < 4; ++i)
			p = field(b, p, tbsEnd, seq, true);
		end = field(b, p, tbsEnd, seq, true);
		p = field(b, p, end, seq, false);
		final byte[] alg = large ? P384 : P256;
		require((short)(end - p) >= (short)alg.length &&
		    Util.arrayCompare(b, p, alg, (short)0,
		    (short)alg.length) == 0);
		p += (short)alg.length;
		require(field(b, p, end, (byte)3, true) == end);
		p = field(b, p, end, (byte)3, false);
		require((short)(end - p) == (large ? (short)98 : (short)66) &&
		    b[p] == 0 && b[(short)(p + 1)] == 4);
		return ((short)(p + 1));
	}
}
//#endif
