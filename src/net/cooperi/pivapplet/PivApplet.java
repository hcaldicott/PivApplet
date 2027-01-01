/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Copyright (c) 2017, Alex Wilson <alex@cooperi.net>
 */

package net.cooperi.pivapplet;

import javacard.framework.APDU;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;
import javacard.framework.OwnerPIN;
import javacard.framework.SystemException;
import javacard.framework.Util;
import javacard.security.CryptoException;
import javacard.security.DESKey;
import javacard.security.AESKey;
import javacard.security.ECPrivateKey;
import javacard.security.ECPublicKey;
import javacard.security.KeyAgreement;
import javacard.security.KeyBuilder;
import javacard.security.KeyPair;
import javacard.security.MessageDigest;
import javacard.security.PrivateKey;
import javacard.security.PublicKey;
import javacard.security.RSAPrivateCrtKey;
import javacard.security.RSAPublicKey;
import javacard.security.RandomData;
import javacard.security.Signature;
import javacardx.crypto.Cipher;
//#if APPLET_EXTLEN
import javacardx.apdu.ExtendedLength;
//#endif

//#if APPLET_EXTLEN
public class PivApplet extends Applet implements ExtendedLength {
/*#else
public class PivApplet extends Applet {
#endif*/
	private static final byte[] PIV_AID = {
	    (byte)0xa0, (byte)0x00, (byte)0x00, (byte)0x03, (byte)0x08,
	    (byte)0x00, (byte)0x00, (byte)0x10, (byte)0x00, (byte)0x01,
	    (byte)0x00
	};

	private static final byte[] APP_NAME = {
	    'P', 'i', 'v', 'A', 'p', 'p', 'l', 'e', 't', ' ',
	    'v', '0', '.', '9', '.', '1', '/',
//#if PIV_SUPPORT_RSA
	    'R',
//#endif
//#if PIV_SUPPORT_EC
	    'E',
//#endif
//#if PIV_SUPPORT_ECCP384
	    'e',
//#endif
//#if PIV_STRICT_CONTACTLESS
	    'S',
//#endif
//#if YKPIV_ATTESTATION
	    'A',
//#endif
//#if APPLET_EXTLEN
	    'x',
//#endif
//#if APPLET_LOW_TRANSIENT
	    'L',
//#endif
//#if APPLET_USE_RESET_MEM
	    'r',
//#endif
//#if PIV_SUPPORT_AES
	    'a',
//#endif
//#if PIV_SUPPORT_3DES
	    'D',
//#endif
//#if PIV_CERT_METADATA_FALLBACK
	    'C',
//#endif
	};

	private static final byte[] APP_URI = {
	    'g', 'i', 't', 'h', 'u', 'b', '.', 'c', 'o', 'm', '/',
	    'a', 'r', 'e', 'k', 'i', 'n', 'a', 't', 'h', '/',
	    'P', 'i', 'v', 'A', 'p', 'p', 'l', 'e', 't'
	};

	private static final byte[] DEFAULT_ADMIN_KEY = {
	    (byte)0x01, (byte)0x02, (byte)0x03, (byte)0x04,
	    (byte)0x05, (byte)0x06, (byte)0x07, (byte)0x08,
	    (byte)0x01, (byte)0x02, (byte)0x03, (byte)0x04,
	    (byte)0x05, (byte)0x06, (byte)0x07, (byte)0x08,
	    (byte)0x01, (byte)0x02, (byte)0x03, (byte)0x04,
	    (byte)0x05, (byte)0x06, (byte)0x07, (byte)0x08
	};

	private static final byte[] DEFAULT_PIN = {
	    '1', '2', '3', '4', '5', '6', (byte)0xFF, (byte)0xFF
	};
	private static final byte[] DEFAULT_PUK = {
	    '1', '2', '3', '4', '5', '6', '7', '8'
	};

	private static final byte[] CARD_ID_FIXED = {
	    /* GSC-RID: GSC-IS data model */
	    (byte)0xa0, (byte)0x00, (byte)0x00, (byte)0x01, (byte)0x16,
	    /* Manufacturer: ff (unknown) */
	    (byte)0xff,
	    /* Card type: JavaCard */
	    (byte)0x02
	};

	private static final byte[] YKPIV_VERSION = {
	    (byte)5, (byte)4, (byte)0
	};

	/* Standard PIV commands we support. */
	private static final byte INS_VERIFY = (byte)0x20;
	private static final byte INS_CHANGE_PIN = (byte)0x24;
	private static final byte INS_RESET_PIN = (byte)0x2C;
	private static final byte INS_GEN_AUTH = (byte)0x87;
	private static final byte INS_GET_DATA = (byte)0xCB;
	private static final byte INS_PUT_DATA = (byte)0xDB;
	private static final byte INS_GEN_ASYM = (byte)0x47;
	private static final byte INS_GET_RESPONSE = (byte)0xC0;

	/* YubicoPIV extensions we support. */
	private static final byte INS_SET_MGMT = (byte)0xff;
	private static final byte INS_IMPORT_ASYM = (byte)0xfe;
	private static final byte INS_GET_VER = (byte)0xfd;
	private static final byte INS_RESET = (byte)0xfb;
	private static final byte INS_SET_PIN_RETRIES = (byte)0xfa;
	private static final byte INS_ATTEST = (byte)0xf9;
	private static final byte INS_GET_SERIAL = (byte)0xf8;
	private static final byte INS_GET_MDATA = (byte)0xf7;

	/* Our own private extensions. */
	private static final byte INS_SG_DEBUG = (byte)0xe0;

	/* ASSERT: tag.end() was called but tag has bytes left. */
	protected static final short SW_TAG_END_ASSERT = (short)0x6F60;
	protected static final short SW_DATA_END_ASSERT = (short)0x6F63;
	/* ASSERT: SGList#startReserve() ran out of Buffers. */
	protected static final short SW_RESERVE_FAILURE = (short)0x6F61;
	/* ASSERT: SGList#skip */
	protected static final short SW_SKIPPED_OVER_WPTR = (short)0x6F62;
	/* ASSERT: TransientBuffer#write, SGList#writes */
	protected static final short SW_WRITE_OVER_END = (short)0x6F65;
	protected static final short SW_BAD_REWRITE = (short)0x6F64;

	private static final boolean USE_EXT_LEN = false;

	private BufferManager bufmgr = null;
	private SGList incoming = null;
	private SGList outgoing = null;
	private APDUStream apduStream = null;
	private TransientBuffer tempBuf = null;
	private TransientBuffer outBuf = null;
	private short[] outgoingLe = null;

	private byte[] challenge = null;
	private boolean[] chalValid = null;

	/*
	 * Security status. This is the same for every slot with a given PIN
	 * policy, so it's kept once here rather than in each slot.
	 */
	private static final byte F_ADMIN = (byte)0;
	private static final byte F_PIN = (byte)1;
	private static final byte F_PIN_ALWAYS = (byte)2;
	private static final byte F_AFTER_VERIFY = (byte)3;
	private static final byte MAX_FLAGS = (byte)(F_AFTER_VERIFY + 1);
	private boolean[] flags = null;

	private byte[] guid = null;
	private byte[] cardId = null;
	private byte[] serial = null;
	private byte[] fascn = null;
	private byte[] expiry = null;

	private TlvReader tlv = null;
	private TlvWriter wtlv = null;

	private OwnerPIN pivPin = null;
	private OwnerPIN pukPin = null;
	private boolean pivPinIsDefault = true;
	private boolean pukPinIsDefault = true;
	private boolean mgmtKeyIsDefault = true;
	/*
	 * Delete a replaced key after the response with the new one. A FEITIAN
	 * A40CR stops answering if it's asked to while making an RSA-2048 key.
	 */
	private boolean collectLater = false;
	private byte pinRetries;
	private byte pukRetries;

	private RandomData randData = null;
	private Cipher tripleDes = null;
	private Cipher aes = null;
	private Cipher rsaPkcs1 = null;
	private Signature ecdsaSha = null;
	private Signature ecdsaSha256 = null;
	private Signature ecdsaSha384 = null;
//#if YKPIV_ATTESTATION
	private MessageDigest attHash = null;
//#endif
	private KeyAgreement ecdh = null;
	private KeyAgreement ecdhSha = null;
//#if PIV_SUPPORT_EC
	private KeyAgreement importXY = null;
//#if PIV_CERT_METADATA_FALLBACK
	private byte[] certScratch;
//#endif
//#endif

	private static final byte MAX_SLOTS = (byte)17;

	private static final byte SLOT_9A = (byte)0;
	private static final byte SLOT_9B = (byte)1;
	private static final byte SLOT_9C = (byte)2;
	private static final byte SLOT_9D = (byte)3;
	private static final byte SLOT_9E = (byte)4;
	private static final byte SLOT_82 = (byte)5;
	private static final byte SLOT_8C = (byte)15;
	private static final byte SLOT_F9 = (byte)16;
	private PivSlot[] slots = null;
	private byte retiredKeys = 0;

	private static final byte SLOT_MIN_HIST = SLOT_82;
	private static final byte MIN_HIST_SLOT = (byte)0x82;
	private static final byte MAX_HIST_SLOT = (byte)0x8C;

	private static final byte PIV_ALG_DEFAULT = (byte)0x00;
	private static final byte PIV_ALG_3DES = (byte)0x03;
	private static final byte PIV_ALG_RSA1024 = (byte)0x06;
	private static final byte PIV_ALG_RSA2048 = (byte)0x07;
	private static final byte PIV_ALG_AES128 = (byte)0x08;
	private static final byte PIV_ALG_AES192 = (byte)0x0A;
	private static final byte PIV_ALG_AES256 = (byte)0x0C;
	private static final byte PIV_ALG_ECCP256 = (byte)0x11;
	private static final byte PIV_ALG_ECCP384 = (byte)0x14;

	private static final byte GA_TAG_WITNESS = (byte)0x80;
	private static final byte GA_TAG_CHALLENGE = (byte)0x81;
	private static final byte GA_TAG_RESPONSE = (byte)0x82;
	private static final byte GA_TAG_EXP = (byte)0x85;

	private static final byte TAG_CERT_9E = (byte)0x01;
	private static final byte TAG_CHUID = (byte)0x02;
	private static final byte TAG_FINGERPRINTS = (byte)0x03;
	private static final byte TAG_CERT_9A = (byte)0x05;
	private static final byte TAG_SECOBJ = (byte)0x06;
	private static final byte TAG_CARDCAP = (byte)0x07;
	private static final byte TAG_FACE = (byte)0x08;
	private static final byte TAG_PRINTED_INFO = (byte)0x09;
	private static final byte TAG_CERT_9C = (byte)0x0A;
	private static final byte TAG_CERT_9D = (byte)0x0B;
	private static final byte TAG_KEYHIST = (byte)0x0C;
	private static final byte TAG_CERT_82 = (byte)0x0D;
	private static final byte TAG_CERT_8C = (byte)0x17;

	private static final byte TAG_MAX = TAG_CERT_8C;
	private File[] files = null;

	private static final byte TAG_YK_PIVMAN = (byte)0x00;
	private static final byte TAG_YK_ATTEST = (byte)0x01;
	private static final byte YK_TAG_MAX = TAG_YK_ATTEST;
	private File[] ykFiles = null;

	private static final byte ALG_EC_SVDP_DH_PLAIN = (byte)3;
	private static final byte ALG_EC_SVDP_DHC_PLAIN = (byte)4;
	private static final byte ALG_EC_SVDP_DH_PLAIN_XY = (byte)6;
	private static final byte ALG_SHA_256 = (byte)4;

	public static void
	install(byte[] info, short off, byte len)
	{
		final PivApplet applet = new PivApplet();
		applet.register();
	}

/*#if APPLET_USE_RESET_MEM
	private static final boolean useResetMem = true;
#else*/
	private static final boolean useResetMem = false;
//#endif

	protected
	PivApplet()
	{
		randData = RandomData.getInstance(RandomData.ALG_SECURE_RANDOM);
//#if PIV_SUPPORT_3DES
		tripleDes = Cipher.getInstance(Cipher.ALG_DES_CBC_NOPAD, false);
//#endif
//#if PIV_SUPPORT_AES
		aes = Cipher.getInstance(Cipher.ALG_AES_BLOCK_128_CBC_NOPAD,
		    false);
//#endif

//#if PIV_SUPPORT_RSA
		rsaPkcs1 = Cipher.getInstance(Cipher.ALG_RSA_NOPAD, useResetMem);
//#endif

//#if PIV_SUPPORT_EC
		try {
			ecdh = KeyAgreement.getInstance(ALG_EC_SVDP_DH_PLAIN,
			    useResetMem);
		} catch (CryptoException ex) {
			if (ex.getReason() != CryptoException.NO_SUCH_ALGORITHM)
				throw (ex);
		}

		if (ecdh == null) {
			try {
				ecdh = KeyAgreement.getInstance(
				    ALG_EC_SVDP_DHC_PLAIN, useResetMem);
			} catch (CryptoException ex) {
				if (ex.getReason() !=
				    CryptoException.NO_SUCH_ALGORITHM)
					throw (ex);
			}
		}

		if (ecdh == null) {
			try {
				ecdh = KeyAgreement.getInstance(
				    ALG_EC_SVDP_DH_PLAIN_XY, useResetMem);
			} catch (CryptoException ex) {
				if (ex.getReason() !=
				    CryptoException.NO_SUCH_ALGORITHM)
					throw (ex);
			}
		}

		if (ecdh == null) {
			try {
				ecdhSha = KeyAgreement.getInstance(
				    KeyAgreement.ALG_EC_SVDP_DH, useResetMem);
			} catch (CryptoException ex) {
				if (ex.getReason() !=
				    CryptoException.NO_SUCH_ALGORITHM)
					throw (ex);
			}
		}

//#if PIV_SUPPORT_ECCP384
		try {
			ecdsaSha384 = Signature.getInstance(
			    ECParams.ALG_ECDSA_SHA_384, useResetMem);
		} catch (CryptoException ex) {
			if (ex.getReason() != CryptoException.NO_SUCH_ALGORITHM)
				throw (ex);
		}
//#endif
		/*
		 * ECDSA only uses as much of the hash as fits the curve, so the
		 * SHA-384 signer can also do the work of the smaller ones: see
		 * signHash. They each use a lot of transient memory, so only
		 * create them if there's no SHA-384 signer to use instead.
		 */
		if (ecdsaSha384 == null) {
			try {
				ecdsaSha = Signature.getInstance(
				    Signature.ALG_ECDSA_SHA, useResetMem);
			} catch (CryptoException ex) {
				if (ex.getReason() != CryptoException.NO_SUCH_ALGORITHM)
					throw (ex);
			}
			try {
				ecdsaSha256 = Signature.getInstance(
				    ECParams.ALG_ECDSA_SHA_256, useResetMem);
			} catch (CryptoException ex) {
				if (ex.getReason() != CryptoException.NO_SUCH_ALGORITHM)
					throw (ex);
			}
		}
//#endif

//#if YKPIV_ATTESTATION
		/*
		 * Attestation hashes on the card. Everything else gets its hash
		 * from the host, so keep this apart from the signers: it uses
		 * less transient memory than another one of them would.
		 */
		try {
			attHash = MessageDigest.getInstance(ALG_SHA_256, false);
		} catch (CryptoException ex) {
			if (ex.getReason() != CryptoException.NO_SUCH_ALGORITHM)
				throw (ex);
		}
//#endif

		challenge = JCSystem.makeTransientByteArray((short)16,
		    JCSystem.CLEAR_ON_DESELECT);
		chalValid = JCSystem.makeTransientBooleanArray((short)1,
		    JCSystem.CLEAR_ON_DESELECT);
		outgoingLe = JCSystem.makeTransientShortArray((short)1,
		    JCSystem.CLEAR_ON_DESELECT);
		flags = JCSystem.makeTransientBooleanArray((short)MAX_FLAGS,
		    JCSystem.CLEAR_ON_DESELECT);

		guid = new byte[16];
		randData.generateData(guid, (short)0, (short)16);
		cardId = new byte[21];
		Util.arrayCopy(CARD_ID_FIXED, (short)0, cardId, (short)0,
		    (short)CARD_ID_FIXED.length);
		randData.generateData(cardId, (short)CARD_ID_FIXED.length,
		    (short)(21 - (short)CARD_ID_FIXED.length));

		serial = new byte[4];
		randData.generateData(serial, (short)0, (short)4);
		serial[0] |= (byte)0x80;

		fascn = new byte[25];
		expiry = new byte[] { '2', '0', '5', '0', '0', '1', '0', '1' };

		slots = new PivSlot[MAX_SLOTS];
		for (byte i = SLOT_9A; i <= SLOT_9E; ++i)
			slots[i] = new PivSlot((byte)((byte)0x9A + i));
		for (byte i = SLOT_82; i <= SLOT_8C; ++i)
			slots[i] = new PivSlot((byte)((byte)0x82 + i));
//#if YKPIV_ATTESTATION
		slots[SLOT_F9] = new PivSlot((byte)0xF9);
//#endif

		files = new File[TAG_MAX + 1];
		ykFiles = new File[YK_TAG_MAX + 1];

		bufmgr = new BufferManager();
		incoming = new SGList(bufmgr);
		outgoing = new SGList(bufmgr);
		apduStream = new APDUStream();

		tempBuf = new TransientBuffer();
		outBuf = new TransientBuffer();

		tlv = new TlvReader();
		wtlv = new TlvWriter(bufmgr);

		/* Initialize the admin key */
//#if PIV_SUPPORT_3DES
		final DESKey dk = (DESKey)KeyBuilder.buildKey(
		    KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_3KEY, false);
		slots[SLOT_9B].sym = dk;
		dk.setKey(DEFAULT_ADMIN_KEY, (short)0);
		slots[SLOT_9B].symAlg = PIV_ALG_3DES;
/*#else
		final AESKey ak = (AESKey)KeyBuilder.buildKey(
		    KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_192, false);
		slots[SLOT_9B].sym = ak;
		ak.setKey(DEFAULT_ADMIN_KEY, (short)0);
		slots[SLOT_9B].symAlg = PIV_ALG_AES192;
#endif*/
		/*
		 * Allow the admin key to be "used" (for auth) without a
		 * PIN VERIFY command first.
		 */
		slots[SLOT_9B].pinPolicy = PivSlot.P_NEVER;

		pinRetries = (byte)5;
		pivPin = new OwnerPIN(pinRetries, (byte)8);
		pivPin.update(DEFAULT_PIN, (short)0, (byte)8);
		pukRetries = (byte)3;
		pukPin = new OwnerPIN(pukRetries, (byte)8);
		pukPin.update(DEFAULT_PUK, (short)0, (byte)8);

		files[TAG_CERT_9A] = new File();
		slots[SLOT_9A].cert = files[TAG_CERT_9A];

		files[TAG_CERT_9C] = new File();
		slots[SLOT_9C].cert = files[TAG_CERT_9C];
		slots[SLOT_9C].pinPolicy = PivSlot.P_ALWAYS;

		files[TAG_CERT_9D] = new File();
		slots[SLOT_9D].cert = files[TAG_CERT_9D];

		files[TAG_CERT_9E] = new File();
		slots[SLOT_9E].cert = files[TAG_CERT_9E];
		slots[SLOT_9E].pinPolicy = PivSlot.P_NEVER;

		files[TAG_FINGERPRINTS] = new File();
		files[TAG_FINGERPRINTS].contact = File.P_PIN;

		files[TAG_FACE] = new File();
		files[TAG_FACE].contact = File.P_PIN;

		files[TAG_PRINTED_INFO] = new File();
		files[TAG_PRINTED_INFO].contact = File.P_PIN;

//#if YKPIV_ATTESTATION
		ykFiles[TAG_YK_ATTEST] = new File();
		slots[SLOT_F9].cert = ykFiles[TAG_YK_ATTEST];
//#endif

//#if PIV_STRICT_CONTACTLESS
		files[TAG_CERT_9A].contactless = File.P_NEVER;
		files[TAG_CERT_9C].contactless = File.P_NEVER;
		files[TAG_CERT_9D].contactless = File.P_NEVER;
		files[TAG_FINGERPRINTS].contactless = File.P_NEVER;
		files[TAG_PRINTED_INFO].contactless = File.P_PIN;
		files[TAG_FACE].contactless = File.P_PIN;
//#endif

		initCARDCAP();
		initCHUID();
		initKEYHIST();
//#if YKPIV_ATTESTATION
		initAttestation(null);
//#endif
	}

	/*
	 * If the card lost power or was deselected during a key import, this is
	 * the first chance to wipe what had arrived so far.
	 */
	public boolean
	select()
	{
		bufmgr.wipeLeftovers();
		return (true);
	}

	public void
	process(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		final byte ins = buffer[ISO7816.OFFSET_INS];
		final byte chainBit =
		    (byte)(buffer[ISO7816.OFFSET_CLA] & (byte)0x10);

//#if APPLET_EXTLEN
		if (!apdu.isISOInterindustryCLA()) {
			ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
			return;
		}
/*#else
		final byte isoInterBit =
		    (byte)(buffer[ISO7816.OFFSET_CLA] & (byte)0x80);
		if (isoInterBit != 0) {
			ISOException.throwIt(ISO7816.SW_CLA_NOT_SUPPORTED);
			return;
		}
#endif*/

		if (selectingApplet()) {
			sendSelectResponse(apdu);
			return;
		}

		/*
		 * Slots that are marked as "PIN always" only work when the
		 * APDU directly before them was VERIFY.
		 *
		 * If we process any other type of APDU, we set the flag
		 * AFTER_VERIFY and then before the next APDU we lock them
		 * here. The VERIFY command unsets the flag.
		 */
		if (chainBit == 0)
			lockPINAlwaysSlots();

		try {
			dispatch(apdu, ins, chainBit);
		} catch (ISOException ex) {
			final short sw = ex.getReason();
			if (sw != ISO7816.SW_NO_ERROR && (short)(sw & (short)0xFF00) !=
			    ISO7816.SW_BYTES_REMAINING_00)
				dropIncoming();
			throw (ex);
		} catch (RuntimeException ex) {
			dropIncoming();
			throw (ex);
		}
	}

	/*
	 * Ask the card to delete an object which we've just replaced, such as
	 * a key of another type. Nothing else would, so its persistent memory
	 * would be lost until something else asked.
	 */
	private void
	collectReplaced()
	{
		if (bufmgr.canDelete())
			bufmgr.requestDeletion();
	}

	/*
	 * Forget whatever is left of a command which we've refused. Otherwise
	 * the rest of its data would be taken as the start of the next command,
	 * which would then fail too.
	 */
	private void
	dropIncoming()
	{
		if (!incoming.atEnd())
			incoming.reset();
	}

	private void
	dispatch(final APDU apdu, final byte ins, final byte chainBit)
	{
		switch (ins) {
		case INS_GET_DATA:
			processGetData(apdu);
			break;
		case INS_GEN_AUTH:
			processGeneralAuth(apdu);
			break;
		case INS_PUT_DATA:
			processPutData(apdu);
			break;
		case INS_CHANGE_PIN:
			processChangePin(apdu);
			break;
		case INS_VERIFY:
			processVerify(apdu);
			break;
		case INS_GEN_ASYM:
			processGenAsym(apdu);
			break;
		case INS_RESET_PIN:
			processResetPin(apdu);
			break;
		case INS_SET_PIN_RETRIES:
			processSetPinRetries(apdu);
			break;
		case INS_RESET:
			processReset(apdu);
			break;
		case INS_GET_VER:
			processGetVersion(apdu);
			break;
		case INS_IMPORT_ASYM:
			/* Not for a host we're about to refuse: it writes flash. */
			if (chainBit != 0 && flags[F_ADMIN])
				bufmgr.expectKey();
			try {
				processImportAsym(apdu);
			} finally {
				if (chainBit == 0 && incoming.wPtr() != 0) {
					bufmgr.wipeNonTransient();
					incoming.resetAndFree();
				}
			}
			break;
		case INS_SET_MGMT:
			processSetMgmtKey(apdu);
			break;
		case INS_SG_DEBUG:
			processSGDebug(apdu);
			break;
		case INS_GET_RESPONSE:
			continueResponse(apdu);
			break;
//#if YKPIV_ATTESTATION
		case INS_ATTEST:
			processAttest(apdu);
			break;
//#endif
		case INS_GET_SERIAL:
			processGetSerial(apdu);
			break;
		case INS_GET_MDATA:
			processGetMetadata(apdu);
			break;
		default:
			ISOException.throwIt(ISO7816.SW_INS_NOT_SUPPORTED);
		}
	}

	private boolean
	isContact()
	{
		final byte media = (byte)(
		    APDU.getProtocol() & APDU.PROTOCOL_MEDIA_MASK);
		if (media == APDU.PROTOCOL_MEDIA_DEFAULT)
			return (true);
		if (media == APDU.PROTOCOL_MEDIA_USB)
			return (true);
		return (false);
	}

/*#if !APPLET_EXTLEN
	private short
	getIncomingLengthCompat(final APDU apdu)
	{
		final byte[] buf = apdu.getBuffer();
		return ((short)((short)buf[ISO7816.OFFSET_LC] & 0x00FF));
	}
#endif*/

	private void
	lockPINAlwaysSlots()
	{
		if (!flags[F_PIN_ALWAYS])
			return;
		if (flags[F_AFTER_VERIFY])
			flags[F_PIN_ALWAYS] = false;
		else
			flags[F_AFTER_VERIFY] = true;
	}

	private boolean
	isUnlocked(final PivSlot slot)
	{
		switch (slot.pinPolicy) {
		case PivSlot.P_NEVER:
			return (true);
		case PivSlot.P_ALWAYS:
			return (flags[F_PIN_ALWAYS]);
		default:
			return (flags[F_PIN]);
		}
	}

	private void
	processGetVersion(APDU apdu)
	{
		short len = 0;
		final short le;
		final byte[] buffer = apdu.getBuffer();

		le = apdu.setOutgoing();
		buffer[len++] = YKPIV_VERSION[0];
		buffer[len++] = YKPIV_VERSION[1];
		buffer[len++] = YKPIV_VERSION[2];

		len = le > 0 ? (le > len ? len : le) : len;
		apdu.setOutgoingLength(len);
		apdu.sendBytes((short)0, len);
	}

	private void
	processGetSerial(APDU apdu)
	{
		short len = 0;
		final short le;
		final byte[] buffer = apdu.getBuffer();

		le = apdu.setOutgoing();
		buffer[len++] = serial[0];
		buffer[len++] = serial[1];
		buffer[len++] = serial[2];
		buffer[len++] = serial[3];

		len = le > 0 ? (le > len ? len : le) : len;
		apdu.setOutgoingLength(len);
		apdu.sendBytes((short)0, len);
	}

	private void
	processGetMetadata(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		final byte key = buffer[ISO7816.OFFSET_P2];
		final PivSlot slot;

		/*
		 * YubiKit probes biometric and retired references during
		 * enumeration.
		 */
		if (key >= (byte)0x8D && key <= (byte)0x96) {
			ISOException.throwIt((short)0x6A88);
			return;
		}

		/* PIN_P2 || PUK_P2 */
		if (key == (byte)0x80 || key == (byte)0x81) {
			outgoing.reset();
			wtlv.start(outgoing);
			outgoingLe[0] = apdu.setOutgoing();
			wtlv.useApdu((short)0, outgoingLe[0]);

			/* Tag 0x05, one byte, whether the PIN or PUK is default */
			wtlv.writeTagRealLen((byte)0x05, (short)1);
			if (key == (byte)0x80 && pivPinIsDefault)
				wtlv.writeByte((byte)1);
			else if (key == (byte)0x81 && pukPinIsDefault)
				wtlv.writeByte((byte)1);
			else
				wtlv.writeByte((byte)0);

			/* Tag 0x06, two bytes, [total number of retries] [remaining retries] */
			wtlv.writeTagRealLen((byte)0x06, (short)2);
			if (key == (byte)0x80) {
				wtlv.writeByte(pinRetries);
				wtlv.writeByte(pivPin.getTriesRemaining());
			} else if (key == (byte)0x81) {
				wtlv.writeByte(pukRetries);
				wtlv.writeByte(pukPin.getTriesRemaining());
			}

			wtlv.end();
			sendOutgoing(apdu);
			return;
		}

		if (key >= (byte)0x9A && key <= (byte)0x9E) {
			final byte idx = (byte)(key - (byte)0x9A);
			slot = slots[idx];
		} else if (key >= MIN_HIST_SLOT && key <= MAX_HIST_SLOT) {
			final byte idx = (byte)(SLOT_MIN_HIST +
			    (byte)(key - MIN_HIST_SLOT));
			slot = slots[idx];
		} else {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (slot == null) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x00) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		/*
		 * Avoid returning partial records or calling getters on empty
		 * keys.
		 */
		if (key != (byte)0x9B) {
			if (slot.asym == null ||
			    !slot.asym.getPrivate().isInitialized()) {
				ISOException.throwIt((short)0x6A88);
				return;
			}
//#if PIV_CERT_METADATA_FALLBACK
			if (slot.certState == PivSlot.CERT_PENDING) {
				ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
				return;
			}
//#endif
			if (!slot.asym.getPublic().isInitialized()) {
				ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
				return;
			}
		}

		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		/* Tag 0x01, one byte, [algo] */
		if (slot.asym != null) {
			wtlv.writeTagRealLen((byte)0x01, (short)1);
			wtlv.writeByte(slot.asymAlg);
		} else if (slot.sym != null) {
			wtlv.writeTagRealLen((byte)0x01, (short)1);
			wtlv.writeByte(slot.symAlg);
		}

		if (key == (byte)0x9B) {
			/* Tag 0x05, one byte, whether the management key is default */
			wtlv.writeTagRealLen((byte)0x05, (short)1);
			if (mgmtKeyIsDefault)
				wtlv.writeByte((byte)1);
			else
				wtlv.writeByte((byte)0);
		}

		/* Tag 0x02, two bytes, PIN and touch policy (never) */
		wtlv.writeTagRealLen((byte)0x02, (short)2);
		wtlv.writeByte(slot.pinPolicy);
		wtlv.writeByte((byte)0x01);

		if (slot.asym != null) {
			/* Yubico origin: 1 = generated, 2 = imported. */
			wtlv.writeTagRealLen((byte)0x03, (short)1);
			wtlv.writeByte(slot.imported ? (byte)2 : (byte)1);
			short len;
			switch (slot.asymAlg) {
//#if PIV_SUPPORT_RSA
			case PIV_ALG_RSA1024:
			case PIV_ALG_RSA2048:
				RSAPublicKey rpubk =
				    (RSAPublicKey)slot.asym.getPublic();
				final short rsalen = (short)(rpubk.getSize() / 8);

				wtlv.push((byte)0x04, (short)(rsalen + 12));
				wtlv.push((byte)0x81, (short)(rsalen + 1));
				wtlv.startReserve((short)(rsalen + 1), tempBuf);
				len = rpubk.getModulus(tempBuf.data(), tempBuf.wpos());
				wtlv.endReserve(len);
				wtlv.pop();

				wtlv.push((byte)0x82);
				wtlv.startReserve((short)9, tempBuf);
				len = rpubk.getExponent(tempBuf.data(), tempBuf.wpos());
				wtlv.endReserve(len);
				wtlv.pop();
				break;
//#endif
//#if PIV_SUPPORT_EC
			case PIV_ALG_ECCP256:
			case PIV_ALG_ECCP384:
				ECPublicKey epubk =
				    (ECPublicKey)slot.asym.getPublic();
				final short eclen = (short)(epubk.getSize() / 4);

				wtlv.push((byte)0x04, (short)(eclen + 4));
				wtlv.push((byte)0x86, (short)(eclen + 1));
				wtlv.startReserve((short)(eclen + 1), tempBuf);
				len = epubk.getW(tempBuf.data(), tempBuf.wpos());
				wtlv.endReserve(len);
				wtlv.pop();
				break;
//#endif
			default:
				return;
			}
			wtlv.pop();
		}

		wtlv.end();
		sendOutgoing(apdu);
		return;
	}

//#if YKPIV_ATTESTATION
	private void
	processAttest(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		final byte key = buffer[ISO7816.OFFSET_P1];
		final PivSlot slot;

		if (key >= (byte)0x9A && key <= (byte)0x9E) {
			final byte idx = (byte)(key - (byte)0x9A);
			slot = slots[idx];
		} else if (key >= MIN_HIST_SLOT && key <= MAX_HIST_SLOT) {
			final byte idx = (byte)(SLOT_MIN_HIST +
			    (byte)(key - MIN_HIST_SLOT));
			slot = slots[idx];
		} else {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (slot == null) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (buffer[ISO7816.OFFSET_P2] != (byte)0x00) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (slot.asym == null ||
		    !slot.asym.getPrivate().isInitialized()) {
			ISOException.throwIt((short)0x6A88);
			return;
		}

		/*
		 * An attestation says that the key was generated on this card,
		 * so like a YubiKey, never make one for an imported key.
		 */
		if (slot.imported) {
			ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
			return;
		}

		/* We only needed the header, so the rest is free to use. */
		writeAttestationCert(slot, buffer);

		sendOutgoing(apdu);
	}
//#endif

	private void
	processSGDebug(APDU apdu)
	{
		short len = (short)0;
		final short le;
		final byte[] buffer = apdu.getBuffer();

		le = apdu.setOutgoing();
		len = incoming.writeDebugInfo(buffer, len);

		len = le > 0 ? (le > len ? len : le) : len;
		apdu.setOutgoingLength(len);
		apdu.sendBytes((short)0, len);
	}

	private void
	pushAlgorithm(byte algid)
	{
		wtlv.push((byte)0xAC);
		wtlv.writeTagRealLen((byte)0x80, (short)1);
		wtlv.writeByte(algid);
		/*
		 * SP 800-83-4 part 2, 3.1 says: "Its value is set to 0x00"
		 * regarding this 0x06 tag. Previous PivApplet releases
		 * interpreted this as an empty 0x06 tag with no contents
		 * (length = 0), but it seems more logical that it should
		 * contain a single zero byte.
		 */
		wtlv.writeTagRealLen((byte)0x06, (short)1);
		wtlv.writeByte((byte)0x00);
		wtlv.pop();
	}

	private void
	sendSelectResponse(APDU apdu)
	{
		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		wtlv.push256((byte)0x61);

		wtlv.writeTagRealLen((byte)0x4F, (short)PIV_AID.length);
		wtlv.write(PIV_AID, (short)0, (short)PIV_AID.length);

		/*
		 * The NIST demo cards only return the first 5 bytes of the AID
		 * here (the NIST RID). The spec is not especially explicit
		 * about it, but we'll go with that.
		 */
		wtlv.push((byte)0x79);
		wtlv.writeTagRealLen((byte)0x4F, (short)5);
		wtlv.write(PIV_AID, (short)0, (short)5);
		wtlv.pop();

		wtlv.writeTagRealLen((byte)0x50, (short)APP_NAME.length);
		wtlv.write(APP_NAME, (short)0, (short)APP_NAME.length);

		wtlv.writeTagRealLen((short)0x5F50, (short)APP_URI.length);
		wtlv.write(APP_URI, (short)0, (short)APP_URI.length);

		/*
		 * Small spec divergence: PIV doesn't require us to list all
		 * of the algorithms we support here in 'AC' '80' tags. We
		 * do, though, so that client impls specifically aware of
		 * PivApplet can work out which ones this build/card supports.
		 *
		 * Normally, this 'AC' tags would be expected to only contain
		 * any supported PIV SM algorihtms. The specs allow multiple
		 * 'AC' tags, however, and don't seem to explicitly outlaw
		 * what we're doing.
		 *
		 * If we eventually support PIV SM, we should put the SM algos
		 * first here so that client/middlware impls which stop at the
		 * first 'AC' tag correctly find our SM algo.
		 */

//#if PIV_SUPPORT_3DES
		pushAlgorithm(PIV_ALG_3DES);
//#endif
//#if PIV_SUPPORT_AES
		/*
		 * Just write AES256 to indicate AES support. No need to be
		 * too verbose.
		 */
		pushAlgorithm(PIV_ALG_AES256);
//#endif
//#if PIV_SUPPORT_RSA
		/*
		 * Similar to AES, just write RSA2048 if we support RSA. Let
		 * RSA1024 support be implied.
		 */
		pushAlgorithm(PIV_ALG_RSA2048);
//#endif
//#if PIV_SUPPORT_EC
		if (hasEcdsa()) {
			pushAlgorithm(PIV_ALG_ECCP256);
		}
		if (ecdsaSha384 != null) {
			pushAlgorithm(PIV_ALG_ECCP384);
		}
//#endif

		wtlv.pop();
		wtlv.end();

		sendOutgoing(apdu);
	}

	private void
	sendOutgoing(APDU apdu)
	{
		final short len = outgoing.available();
		if (len < 1) {
			ISOException.throwIt(
			    ISO7816.SW_CONDITIONS_NOT_SATISFIED);
			return;
		}

		final short le;
		if (apdu.getCurrentState() == APDU.STATE_OUTGOING)
			le = outgoingLe[0];
		else
			le = apdu.setOutgoing();

		short toSend = len;
		if (le > 0 && toSend > le)
			toSend = le;
		if (toSend > (short)0xFF)
			toSend = (short)0xFF;

		final short rem = (short)(len - toSend);
		final byte wantNext =
		    rem > (short)0xFF ? (byte)0xFF : (byte)rem;

		apdu.setOutgoingLength(toSend);
		outgoing.readToApdu((short)0, toSend);
		apdu.sendBytes((short)0, toSend);

		if (rem > 0) {
			ISOException.throwIt(
			    (short)(ISO7816.SW_BYTES_REMAINING_00 |
			    ((short)wantNext & (short)0x00ff)));
		} else {
			/*
			 * Long responses can take up all of the RAM we have for
			 * buffers, so don't make the next command work around
			 * this one.
			 */
			freeBuffers();
			if (collectLater) {
				collectLater = false;
				collectReplaced();
			}
			ISOException.throwIt(ISO7816.SW_NO_ERROR);
		}
	}

	private void
	continueResponse(APDU apdu)
	{
		sendOutgoing(apdu);
	}

	private void
	freeBuffers()
	{
		incoming.resetAndFree();
		outgoing.resetAndFree();
		wtlv.free();
		tempBuf.free();
		outBuf.free();
	}

	/* For commands whose data is only limited by the memory we have. */
	private static final short ANY_LENGTH = (short)0x7FFF;

	/*
	 * Receives the data of a command, which may be the last of a chain.
	 * A chain longer than maxLen is dropped, so that a host which hasn't
	 * logged in can't fill our buffers until they spill into flash.
	 */
	private Readable
	receiveChain(APDU apdu, final short maxLen)
	{
		final byte[] buf = apdu.getBuffer();
		final byte chainBit =
		    (byte)(buf[ISO7816.OFFSET_CLA] & (byte)0x10);

		short recvLen = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short cdata = apdu.getOffsetCdata();
/*#else
		final short cdata = ISO7816.OFFSET_CDATA;
#endif*/
//#if APPLET_EXTLEN
		final short lc = apdu.getIncomingLength();
/*#else
		final short lc = getIncomingLengthCompat(apdu);
#endif*/
		final short pending =
		    incoming.atEnd() ? (short)0 : incoming.available();
		if (lc < 0 || lc > (short)(maxLen - pending)) {
			incoming.reset();
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return (null);
		}

		/*
		 * If the last command spilled into persistent memory, start
		 * again from empty so that this one can use RAM. Otherwise
		 * leave the buffers as they are, since freeing them costs
		 * writes to persistent memory on low-transient builds.
		 */
		if (incoming.atEnd() && bufmgr.isNonTransientInUse())
			freeBuffers();

		if (chainBit == 0 && incoming.atEnd()) {
			if (recvLen != lc) {
				ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
				return (null);
			}
			apduStream.reset(cdata, recvLen);
			return (apduStream);
		}

		if (incoming.atEnd())
			freeBuffers();

		while (recvLen > 0) {
			incoming.write(buf, cdata, recvLen);
			recvLen = apdu.receiveBytes(cdata);
		}

		if (chainBit != 0) {
			ISOException.throwIt(ISO7816.SW_NO_ERROR);
			return (null);
		}

		return (incoming);
	}

	/*
	 * The PIN policy for a new key when the host asks for the default, or
	 * doesn't give a policy at all.
	 *
	 * The defaults for 9C and 9E come from the PIV standard (SP 800-73).
	 * PivApplet has always used them for an explicit "default", but up to
	 * v0.9.0 a command without a policy kept the one from the slot's
	 * previous key. Yubico's tools leave the policy out when asked for the
	 * default, so a slot once set to "never" stayed that way.
	 *
	 * We now use the slot's default in both cases, to match the YubiKey
	 * firmware we report ourselves as (5.4.0, see YKPIV_VERSION). Yubico
	 * documents this for firmware 4 and later:
	 * https://docs.yubico.com/yesdk/users-manual/application-piv/pin-touch-policies.html
	 *
	 * 9B isn't covered by that. It has to stay "never", or the management
	 * key would need the PIN.
	 */
	private byte
	defaultPinPolicy(final byte key)
	{
		switch (key) {
		case (byte)0x9c:
			return (PivSlot.P_ALWAYS);
		case (byte)0x9b:
		case (byte)0x9e:
			return (PivSlot.P_NEVER);
		default:
			return (PivSlot.P_ONCE);
		}
	}

	private void
	processGenAsym(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc, len, cLen;
		byte tag, alg = (byte)0xFF;
		final byte key;
		final PivSlot slot;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x00) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		key = buffer[ISO7816.OFFSET_P2];

		if (key >= (byte)0x9A && key <= (byte)0x9E) {
			final byte idx = (byte)(key - (byte)0x9A);
			slot = slots[idx];
		} else if (key >= MIN_HIST_SLOT && key <= MAX_HIST_SLOT) {
			final byte idx = (byte)(SLOT_MIN_HIST +
			    (byte)(key - MIN_HIST_SLOT));
			slot = slots[idx];
		} else if (key == (byte)0xF9) {
			slot = slots[SLOT_F9];
		} else {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (slot == null) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (!flags[F_ADMIN]) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		lc = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short inLc = apdu.getIncomingLength();
/*#else
		final short inLc = getIncomingLengthCompat(apdu);
#endif*/
		if (lc != inLc) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return;
		}

//#if APPLET_EXTLEN
		apduStream.reset(apdu.getOffsetCdata(), lc);
/*#else
		apduStream.reset(ISO7816.OFFSET_CDATA, lc);
#endif*/
		tlv.start(apduStream);

		if (tlv.readTag() != (byte)0xAC) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		/*
		 * Don't touch the slot's own policy until there's a new key for
		 * it to apply to. Otherwise a command that fails part way could
		 * turn off the PIN for the existing key.
		 */
		byte pinPolicy = defaultPinPolicy(key);

		while (!tlv.atEnd()) {
			tag = tlv.readTag();
			switch (tag) {
			case (byte)0x80:
				if (tlv.tagLength() != 1) {
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				alg = tlv.readByte();
				tlv.end();
				break;
			case (byte)0x81:
				tlv.skip();
				break;
			case (byte)0xab:
				if (tlv.tagLength() != 1) {
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				tag = tlv.readByte();
				if (tag != (byte)0x00 && tag != (byte)0x01) {
					ISOException.throwIt(
					    ISO7816.SW_FUNC_NOT_SUPPORTED);
					return;
				}
				tlv.end();
				break;
			case (byte)0xaa:
				if (tlv.tagLength() != 1) {
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				tag = tlv.readByte();
				switch (tag) {
				case PivSlot.P_DEFAULT:
					pinPolicy =
					    defaultPinPolicy(key);
					break;
				case PivSlot.P_NEVER:
				case PivSlot.P_ONCE:
				case PivSlot.P_ALWAYS:
					pinPolicy = tag;
					break;
				default:
					ISOException.throwIt(
					    ISO7816.SW_FUNC_NOT_SUPPORTED);
					return;
				}
				tlv.end();
				break;
			default:
				break;
			}
		}

		tlv.end();

		if (alg == (byte)0xFF) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

//#if YKPIV_ATTESTATION
		/* Don't replace the attestation key with one we can't use. */
		if (key == (byte)0xF9 && !canAttestWith(alg)) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}
//#endif

//#if PIV_SUPPORT_EC
		final ECPrivateKey ecPriv;
		final ECPublicKey ecPub;
//#endif

		final KeyPair old;
		if (slot.asym != null && slot.asymAlg != alg)
			old = slot.asym;
		else
			old = null;

		switch (alg) {
//#if PIV_SUPPORT_RSA
		case PIV_ALG_RSA1024:
			if (slot.asym == null || slot.asymAlg != alg) {
				slot.asym = new KeyPair(KeyPair.ALG_RSA_CRT,
				    (short)1024);
			}
			slot.asymAlg = alg;
			break;
		case PIV_ALG_RSA2048:
			if (slot.asym == null || slot.asymAlg != alg) {
				slot.asym = new KeyPair(KeyPair.ALG_RSA_CRT,
				    (short)2048);
			}
			slot.asymAlg = alg;
			break;
//#endif
//#if PIV_SUPPORT_EC
		case PIV_ALG_ECCP256:
			if (!hasEcdsa()) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}

			if (slot.asym == null || slot.asymAlg != alg) {
				ecPriv = (ECPrivateKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PRIVATE,
				    (short)256, false);
				ecPub = (ECPublicKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PUBLIC,
				    (short)256, false);
				slot.asym = new KeyPair(
				    (PublicKey)ecPub, (PrivateKey)ecPriv);
			} else {
				ecPriv = (ECPrivateKey)slot.asym.getPrivate();
				ecPub = (ECPublicKey)slot.asym.getPublic();
				ecPriv.clearKey();
				ecPub.clearKey();
			}
			ECParams.setCurveParametersP256(ecPriv);
			ECParams.setCurveParametersP256(ecPub);
			slot.asymAlg = alg;
			break;
		case PIV_ALG_ECCP384:
			if (!hasEcdsa()) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
			if (slot.asym == null || slot.asymAlg != alg) {
				ecPriv = (ECPrivateKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PRIVATE,
				    (short)384, false);
				ecPub = (ECPublicKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PUBLIC,
				    (short)384, false);
				slot.asym = new KeyPair(
				    (PublicKey)ecPub, (PrivateKey)ecPriv);
			} else {
				ecPriv = (ECPrivateKey)slot.asym.getPrivate();
				ecPub = (ECPublicKey)slot.asym.getPublic();
				ecPriv.clearKey();
				ecPub.clearKey();
			}
			ECParams.setCurveParametersP384(ecPriv);
			ECParams.setCurveParametersP384(ecPub);
			slot.asymAlg = alg;
			break;
//#endif
		default:
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}
		if (old != null) {
			/* Don't leave the key which we've replaced on the card. */
			old.getPrivate().clearKey();
			collectLater = true;
		}

		try {
			slot.asym.genKeyPair();
		} catch (CryptoException ex) {
			ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
			return;
		} catch (SystemException ex) {
			switch (ex.getReason()) {
			case SystemException.NO_TRANSIENT_SPACE:
			case SystemException.NO_RESOURCE:
				ISOException.throwIt(ISO7816.SW_FILE_FULL);
				return;
			default:
				ISOException.throwIt((short)(
				    (short)0x6f90 + ex.getReason()));
				return;
			}
		}

		slot.pinPolicy = pinPolicy;
		slot.imported = false;
//#if PIV_CERT_METADATA_FALLBACK
		slot.clearCertProof();
//#endif

		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		switch (alg) {
//#if PIV_SUPPORT_RSA
		case PIV_ALG_RSA1024:
		case PIV_ALG_RSA2048:
			RSAPublicKey rpubk =
			    (RSAPublicKey)slot.asym.getPublic();
			final short rsalen = (short)(rpubk.getSize() / 8);

			wtlv.push((short)0x7F49, (short)(rsalen + 14));

			wtlv.push((byte)0x81, (short)(rsalen + 1));
			wtlv.startReserve((short)(rsalen + 1), tempBuf);
			cLen = rpubk.getModulus(tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(cLen);
			wtlv.pop();

			wtlv.push((byte)0x82);
			wtlv.startReserve((short)9, tempBuf);
			cLen = rpubk.getExponent(tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(cLen);
			wtlv.pop();
			break;
//#endif
//#if PIV_SUPPORT_EC
		case PIV_ALG_ECCP256:
		case PIV_ALG_ECCP384:
			ECPublicKey epubk =
			    (ECPublicKey)slot.asym.getPublic();
			final short eclen = (short)(epubk.getSize() / 4);

			wtlv.push((short)0x7F49, (short)(eclen + 3));

			wtlv.push((byte)0x86, (short)(eclen + 1));
			wtlv.startReserve((short)(eclen + 1), tempBuf);
			cLen = epubk.getW(tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(cLen);
			wtlv.pop();
			break;
//#endif
		default:
			return;
		}

		wtlv.pop();
		wtlv.end();

		sendOutgoing(apdu);
	}

	private void
	processImportAsym(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		final byte key, alg;
		short lc, len;
		byte tag;
		final PivSlot slot;
		final Readable input;

		alg = buffer[ISO7816.OFFSET_P1];
		key = buffer[ISO7816.OFFSET_P2];

		if (!flags[F_ADMIN]) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		if (key >= (byte)0x9A && key <= (byte)0x9E) {
			final byte idx = (byte)(key - (byte)0x9A);
			slot = slots[idx];
		} else if (key >= MIN_HIST_SLOT && key <= MAX_HIST_SLOT) {
			final byte idx = (byte)(SLOT_MIN_HIST +
			    (byte)(key - MIN_HIST_SLOT));
			slot = slots[idx];
		} else {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (slot == null) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		input = receiveChain(apdu, ANY_LENGTH);
		if (input == null)
			return;

		tlv.start(input);

		final KeyPair old;
		if (slot.asym != null && slot.asymAlg != alg)
			old = slot.asym;
		else
			old = null;

		switch (alg) {
//#if PIV_SUPPORT_RSA
		case PIV_ALG_RSA1024:
			if (slot.asym == null || slot.asymAlg != alg) {
				slot.asym = new KeyPair(KeyPair.ALG_RSA_CRT,
				    (short)1024);
			}
			slot.asymAlg = alg;
			break;
		case PIV_ALG_RSA2048:
			if (slot.asym == null || slot.asymAlg != alg) {
				slot.asym = new KeyPair(KeyPair.ALG_RSA_CRT,
				    (short)2048);
			}
			slot.asymAlg = alg;
			break;
//#endif
//#if PIV_SUPPORT_EC
		case PIV_ALG_ECCP256:
			if (!hasEcdsa()) {
				tlv.abort();
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
			if (slot.asym == null || slot.asymAlg != alg) {
				final ECPrivateKey ecPriv;
				final ECPublicKey ecPub;
				ecPriv = (ECPrivateKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PRIVATE,
				    (short)256, false);
				ecPub = (ECPublicKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PUBLIC,
				    (short)256, false);
				slot.asym = new KeyPair(
				    (PublicKey)ecPub, (PrivateKey)ecPriv);
			}
			slot.asymAlg = alg;
			break;
		case PIV_ALG_ECCP384:
			if (!hasEcdsa()) {
				tlv.abort();
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
			if (slot.asym == null || slot.asymAlg != alg) {
				final ECPrivateKey ecPriv;
				final ECPublicKey ecPub;
				ecPriv = (ECPrivateKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PRIVATE,
				    (short)384, false);
				ecPub = (ECPublicKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_EC_FP_PUBLIC,
				    (short)384, false);
				slot.asym = new KeyPair(
				    (PublicKey)ecPub, (PrivateKey)ecPriv);
			}
			slot.asymAlg = alg;
			break;
//#endif
		default:
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}
		if (old != null) {
			/* Don't leave the key which we've replaced on the card. */
			old.getPrivate().clearKey();
			collectReplaced();
		}

		slot.imported = true;

		switch (alg) {
//#if PIV_SUPPORT_RSA
		case PIV_ALG_RSA1024:
		case PIV_ALG_RSA2048:
			final RSAPublicKey rpubk =
			    (RSAPublicKey)slot.asym.getPublic();
			final RSAPrivateCrtKey rprivk =
			    (RSAPrivateCrtKey)slot.asym.getPrivate();
			rpubk.clearKey();
			rprivk.clearKey();
			/* Only once the old key is gone: see processGenAsym. */
			slot.pinPolicy = defaultPinPolicy(key);
//#if PIV_CERT_METADATA_FALLBACK
			slot.clearCertProof();
//#endif

			while (!tlv.atEnd()) {
				tag = tlv.readTag();
				final short tlen = tlv.tagLength();
				switch (tag) {
				case (byte)0x01:
					tlv.read(tempBuf, tlen);
					rprivk.setP(tempBuf.data(),
					    tempBuf.rpos(), tlen);
					tlv.end();
					break;
				case (byte)0x02:
					tlv.read(tempBuf, tlen);
					rprivk.setQ(tempBuf.data(),
					    tempBuf.rpos(), tlen);
					tlv.end();
					break;
				case (byte)0x03:
					tlv.read(tempBuf, tlen);
					rprivk.setDP1(tempBuf.data(),
					    tempBuf.rpos(), tlen);
					tlv.end();
					break;
				case (byte)0x04:
					tlv.read(tempBuf, tlen);
					rprivk.setDQ1(tempBuf.data(),
					    tempBuf.rpos(), tlen);
					tlv.end();
					break;
				case (byte)0x05:
					tlv.read(tempBuf, tlen);
					rprivk.setPQ(tempBuf.data(),
					    tempBuf.rpos(), tlen);
					tlv.end();
					break;
				case (byte)0xaa:
					if (tlv.tagLength() != 1) {
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.SW_WRONG_DATA);
						return;
					}
					tag = tlv.readByte();
					tlv.end();
					switch (tag) {
					case PivSlot.P_DEFAULT:
						slot.pinPolicy =
						    defaultPinPolicy(key);
						break;
					case PivSlot.P_NEVER:
					case PivSlot.P_ONCE:
					case PivSlot.P_ALWAYS:
						slot.pinPolicy = tag;
						break;
					default:
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.
						    SW_FUNC_NOT_SUPPORTED);
						return;
					}
					break;
				case (byte)0xab:
					if (tlv.tagLength() != 1) {
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.SW_WRONG_DATA);
						return;
					}
					final byte touchPolicy = tlv.readByte();
					tlv.end();
					if (touchPolicy != (byte)0x00 &&
					    touchPolicy != (byte)0x01) {
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.
						    SW_FUNC_NOT_SUPPORTED);
						return;
					}
					break;
				default:
					tlv.abort();
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
			}
			break;
//#endif
//#if PIV_SUPPORT_EC
		case PIV_ALG_ECCP256:
		case PIV_ALG_ECCP384:
			final ECPublicKey epubk =
			    (ECPublicKey)slot.asym.getPublic();
			final ECPrivateKey eprivk =
			    (ECPrivateKey)slot.asym.getPrivate();
			epubk.clearKey();
			eprivk.clearKey();
			/* Only once the old key is gone: see processGenAsym. */
			slot.pinPolicy = defaultPinPolicy(key);
//#if PIV_CERT_METADATA_FALLBACK
			slot.clearCertProof();
//#endif

			if (alg == PIV_ALG_ECCP256) {
				ECParams.setCurveParametersP256(eprivk);
				ECParams.setCurveParametersP256(epubk);
			} else if (alg == PIV_ALG_ECCP384) {
				ECParams.setCurveParametersP384(eprivk);
				ECParams.setCurveParametersP384(epubk);
			}

			while (!tlv.atEnd()) {
				tag = tlv.readTag();
				final short tlen = tlv.tagLength();
				switch (tag) {
				case (byte)0x06:
					tlv.read(tempBuf, tlen);
					eprivk.setS(tempBuf.data(),
					    tempBuf.rpos(), tlen);
					tlv.end();
					break;
				case (byte)0xaa:
					if (tlen != 1) {
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.SW_WRONG_DATA);
						return;
					}
					tag = tlv.readByte();
					tlv.end();
					switch (tag) {
					case PivSlot.P_DEFAULT:
						slot.pinPolicy =
						    defaultPinPolicy(key);
						break;
					case PivSlot.P_NEVER:
					case PivSlot.P_ONCE:
					case PivSlot.P_ALWAYS:
						slot.pinPolicy = tag;
						break;
					default:
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.
						    SW_FUNC_NOT_SUPPORTED);
						return;
					}
					break;
				case (byte)0xab:
					if (tlen != 1) {
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.SW_WRONG_DATA);
						return;
					}
					final byte touchPolicy = tlv.readByte();
					tlv.end();
					if (touchPolicy != (byte)0x00 &&
					    touchPolicy != (byte)0x01) {
						tlv.abort();
						ISOException.throwIt(
						    ISO7816.
						    SW_FUNC_NOT_SUPPORTED);
						return;
					}
					break;
				default:
					tlv.abort();
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
			}
			break;
//#endif
		default:
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		tlv.finish();

		if (!slot.asym.getPrivate().isInitialized()) {
			slot.asym.getPrivate().clearKey();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}
//#if PIV_SUPPORT_EC
		if (alg == PIV_ALG_ECCP256 || alg == PIV_ALG_ECCP384)
			initImportedPublicKey(slot, buffer);
//#endif
	}

//#if PIV_SUPPORT_EC
	/*
	 * A standard EC import supplies only the private component. Ask the
	 * card for the corresponding public point, using the fixed curve base.
	 * Do this once, during authenticated import, never during GET METADATA.
	 */
	private void
	initImportedPublicKey(final PivSlot slot, final byte[] scratch)
	{
		final byte[] base = slot.asymAlg == PIV_ALG_ECCP256 ?
		    ECParams.nistp256_G : ECParams.nistp384_G;
		final ECPublicKey pub = (ECPublicKey)slot.asym.getPublic();
		try {
			if (importXY == null && ecdh != null &&
			    ecdh.getAlgorithm() == ALG_EC_SVDP_DH_PLAIN_XY)
				importXY = ecdh;
			if (importXY == null)
				importXY = KeyAgreement.getInstance(
				    ALG_EC_SVDP_DH_PLAIN_XY, useResetMem);
			importXY.init(slot.asym.getPrivate());
			final short len = importXY.generateSecret(base,
			    (short)0, (short)base.length, scratch, (short)0);
			if (len == (short)base.length && scratch[0] == (byte)0x04) {
				pub.setW(scratch, (short)0, len);
				return;
			}
		} catch (CryptoException ex) {
			/*
			 * Older cards may only implement X-only key agreement.
			 */
			if (ex.getReason() != CryptoException.NO_SUCH_ALGORITHM &&
			    ex.getReason() != CryptoException.ILLEGAL_VALUE)
				throw (ex);
		} catch (SystemException ex) {
			if (ex.getReason() != SystemException.NO_TRANSIENT_SPACE &&
			    ex.getReason() != SystemException.NO_RESOURCE)
				throw (ex);
		}
		/*
		 * Preserve private-key import and report unavailable metadata.
		 */
		pub.clearKey();
//#if PIV_CERT_METADATA_FALLBACK
		if (slot.cert != null)
			prepareCertProof(slot, scratch);
//#endif
	}
//#endif

//#if PIV_CERT_METADATA_FALLBACK
	/*
	 * Import-time pairwise check for cards without full-point ECDH.
	 * Only a card-generated nonce is signed, once per authenticated
	 * import. Neither nonce nor signature is exposed by any command.
	 * A later PUT DATA operation only verifies a public key.
	 */
	private void
	prepareCertProof(PivSlot slot, byte[] scratch)
	{
		final Signature sig = ecdsaSigner(
		    slot.asymAlg == PIV_ALG_ECCP384 ? (short)48 : (short)32);
		if (sig == null)
			return;
		try {
			randData.generateData(scratch, (short)0, (short)32);
			sig.init(slot.asym.getPrivate(), Signature.MODE_SIGN);
			final short n = sig.sign(scratch, (short)0, (short)32,
			    scratch, (short)33);
			if (n <= 0 || n > 104)
				return;
			scratch[32] = (byte)n;
			if (slot.certProof == null)
				slot.certProof = new byte[137];
			Util.arrayCopyNonAtomic(scratch, (short)0,
			    slot.certProof, (short)0, (short)(33 + n));
			slot.certState = PivSlot.CERT_PENDING;
		} catch (CryptoException ex) {
			/*
			 * Preserve signing on providers without this signature
			 * mode.
			 */
		} finally {
			Util.arrayFillNonAtomic(scratch, (short)0, (short)137,
			    (byte)0);
		}
	}

	private void
	checkCertPoint(PivSlot slot, short len, byte[] scratch)
	{
		final boolean large = slot.asymAlg == PIV_ALG_ECCP384;
		final short size = large ? (short)97 : (short)65;
		final short off = CertMetadata.point(certScratch, len, large);
		final ECPublicKey pub = (ECPublicKey)slot.asym.getPublic();
		if (slot.certState == PivSlot.CERT_VERIFIED) {
			/*
			 * Renewal must not overwrite a previously verified key.
			 */
			if (pub.getW(scratch, (short)0) != size ||
			    Util.arrayCompare(certScratch, off, scratch,
			    (short)0, size) != 0)
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		/*
		 * CERT_PENDING gates metadata even if power is lost after setW.
		 */
		final Signature sig = ecdsaSigner(
		    large ? (short)48 : (short)32);
		final byte[] proof = slot.certProof;
		boolean ok = false;
		try {
			pub.clearKey();
			if (large)
				ECParams.setCurveParametersP384(pub);
			else
				ECParams.setCurveParametersP256(pub);
			pub.setW(certScratch, off, size);
			sig.init(pub, Signature.MODE_VERIFY);
			ok = sig.verify(proof, (short)0, (short)32,
			    proof, (short)33, (short)proof[32]);
		} catch (CryptoException ex) {
			/* Invalid point or unavailable verification. */
		}
		if (!ok) {
			pub.clearKey();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
		}
	}

	private void
	putVerifiedCert(PivSlot slot, short len, byte[] scratch)
	{
		final File file = slot.cert;
		/*
		 * Stage outside the transaction. An invalid replacement must
		 * leave the previous certificate and metadata unchanged.
		 */
		if (len < 0)
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
		boolean needGC = false;
		if (len > 0) {
			if (certScratch == null || certScratch.length < len) {
				needGC = (certScratch != null);
				certScratch = new byte[len];
			}
			tlv.read(certScratch, (short)0, len);
		}
		tlv.end();
		tlv.finish();
		if (len > 0)
			checkCertPoint(slot, len, scratch);

		final short stale = file.len;
		JCSystem.beginTransaction();
		if (len > 0) {
			final byte[] old = file.data;
			file.data = certScratch;
			certScratch = old;
			slot.certState = PivSlot.CERT_VERIFIED;
		}
		file.len = len;
		JCSystem.commitTransaction();
		/* Don't leave the certificate which this one replaced. */
		final byte[] left = (len > 0) ? certScratch : file.data;
		if (left != null && stale > 0) {
			Util.arrayFillNonAtomic(left, (short)0, stale,
			    (byte)0);
		}
		if (bufmgr.canDelete()) {
			if (certScratch != null) {
				certScratch = null;
				needGC = true;
			}
			if (slot.certState == PivSlot.CERT_VERIFIED &&
			    slot.certProof != null) {
				slot.certProof = null;
				needGC = true;
			}
			if (needGC)
				bufmgr.requestDeletion();
		}
		incoming.resetAndFree();
		bufmgr.cullNonTransient();
	}
//#endif

	private void
	processSetMgmtKey(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc, len, off;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0xFF ||
		    buffer[ISO7816.OFFSET_P2] != (byte)0xFF) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (!flags[F_ADMIN]) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		lc = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short inLc = apdu.getIncomingLength();
/*#else
		final short inLc = getIncomingLengthCompat(apdu);
#endif*/
		if (lc != inLc) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return;
		}
		if (lc < 4) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

//#if APPLET_EXTLEN
		off = apdu.getOffsetCdata();
/*#else
		off = ISO7816.OFFSET_CDATA;
#endif*/
		final byte alg = buffer[off++];
		final byte key = buffer[off++];
		final byte keyLen = buffer[off++];
		final short bitLen = (short)(keyLen << 3);

		final byte wantLen = (byte)(keyLen + 3);
		if (lc < wantLen) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		if (key != (byte)0x9b) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		switch (alg) {
//#if PIV_SUPPORT_3DES
		case PIV_ALG_3DES:
			if (bitLen != KeyBuilder.LENGTH_DES3_3KEY) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
			final DESKey dk;
			if (slots[SLOT_9B].symAlg != alg) {
				dk = (DESKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_DES, bitLen, false);
				slots[SLOT_9B].sym.clearKey();
				slots[SLOT_9B].sym = dk;
				collectReplaced();
			} else {
				dk = (DESKey)slots[SLOT_9B].sym;
			}
			slots[SLOT_9B].symAlg = alg;
			dk.setKey(buffer, off);
			mgmtKeyIsDefault = false;
			break;
//#endif
//#if PIV_SUPPORT_AES
		case PIV_ALG_AES128:
		case PIV_ALG_AES192:
		case PIV_ALG_AES256:
			switch (alg) {
			case PIV_ALG_AES128:
				if (bitLen != KeyBuilder.LENGTH_AES_128) {
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				break;
			case PIV_ALG_AES192:
				if (bitLen != KeyBuilder.LENGTH_AES_192) {
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				break;
			case PIV_ALG_AES256:
				if (bitLen != KeyBuilder.LENGTH_AES_256) {
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				break;
			default:
				break;
			}

			final AESKey ak;
			if (slots[SLOT_9B].symAlg != alg) {
				ak = (AESKey)KeyBuilder.buildKey(
				    KeyBuilder.TYPE_AES, bitLen, false);
				slots[SLOT_9B].sym.clearKey();
				slots[SLOT_9B].sym = ak;
				collectReplaced();
			} else {
				ak = (AESKey)slots[SLOT_9B].sym;
			}
			slots[SLOT_9B].symAlg = alg;
			ak.setKey(buffer, off);
			mgmtKeyIsDefault = false;
			break;
//#endif
		default:
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}
	}

	private void
	processGenAuthSym(final APDU apdu, final PivSlot slot,
	    byte alg, final byte key, final Readable input,
	    byte wanted, byte tag, boolean hasChal, boolean hasWitness,
	    boolean hasResp)
	{
		final Cipher ci;
		final short len;
		short cLen;

		if (alg == PIV_ALG_DEFAULT)
			alg = PIV_ALG_3DES;
		if (slot.symAlg != alg || slot.sym == null) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}
		switch (alg) {
//#if PIV_SUPPORT_3DES
		case PIV_ALG_3DES:
			ci = tripleDes;
			len = (short)8;
			break;
//#endif
//#if PIV_SUPPORT_AES
		case PIV_ALG_AES128:
		case PIV_ALG_AES192:
		case PIV_ALG_AES256:
			ci = aes;
			len = (short)16;
			break;
//#endif
		default:
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		/*
		* yubico-piv-tool likes to send general auth sometimes
		* without any empty tag, while expecting a response.
		* SP 800-73-4 doesn't seem 100% clear on whether this should
		* work or not, but we'll special-case it.
		*/
		if (wanted == (byte)0 && hasChal) {
			wanted = GA_TAG_RESPONSE;
		}

		if (hasWitness || hasResp) {
			byte comp = -1;
			if (hasWitness) {
				tlv.rewind();
				tlv.readTag(); /* The 0x7C outer tag */

				while (!tlv.atEnd()) {
					tag = tlv.readTag();
					if (tag == GA_TAG_WITNESS)
						break;
					tlv.skip();
				}

				if (tlv.tagLength() == len && chalValid[0]) {
					tlv.read(tempBuf, len);
					comp = Util.arrayCompare(tempBuf.data(),
					    tempBuf.rpos(), challenge,
					    (short)0, len);
					chalValid[0] = false;
					tlv.end();
				} else {
					tlv.abort();
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
			}
			if (hasResp && chalValid[0]) {
				tlv.rewind();
				tlv.readTag(); /* The 0x7C outer tag */

				while (!tlv.atEnd()) {
					tag = tlv.readTag();
					if (tag == GA_TAG_RESPONSE)
						break;
					tlv.skip();
				}

				ci.init(slot.sym, Cipher.MODE_DECRYPT);
				tlv.read(tempBuf, len);
				if (!bufmgr.alloc(len, outBuf)) {
					ISOException.throwIt(
						ISO7816.SW_FILE_FULL);
					return;
				}
				cLen = ci.doFinal(tempBuf.data(), tempBuf.rpos(),
				    len, outBuf.data(), outBuf.wpos());
				outBuf.write(cLen);

				if (tlv.tagLength() != 0) {
					tlv.abort();
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				comp = Util.arrayCompare(outBuf.data(),
				    outBuf.rpos(), challenge,
				    (short)0, cLen);
				tlv.end();
				chalValid[0] = false;
			}

			if (comp == 0) {
				flags[F_ADMIN] = true;
			} else {
				tlv.abort();
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}

			if (wanted == (byte)0) {
				tlv.abort();
				ISOException.throwIt(ISO7816.SW_NO_ERROR);
				return;
			}
		}

		switch (wanted) {
		case GA_TAG_CHALLENGE:
			/*
			 * The host is asking us for a challenge value
			 * for them to encrypt and return in a RESPONSE
			 */
			outgoing.reset();
			wtlv.start(outgoing);
			outgoingLe[0] = apdu.setOutgoing();
			wtlv.useApdu((short)0, outgoingLe[0]);

			randData.generateData(challenge, (short)0, len);
			chalValid[0] = true;
			/*for (byte i = 0; i < (byte)len; ++i)
				challenge[i] = (byte)(i + 1);*/

			wtlv.push((byte)0x7C);

			wtlv.push(GA_TAG_CHALLENGE);
			wtlv.write(challenge, (short)0, len);
			wtlv.pop();

			wtlv.pop();

			wtlv.end();
			sendOutgoing(apdu);
			break;

		case GA_TAG_WITNESS:
			outgoing.reset();
			wtlv.start(outgoing);
			outgoingLe[0] = apdu.setOutgoing();
			wtlv.useApdu((short)0, outgoingLe[0]);

			randData.generateData(challenge, (short)0, len);
			chalValid[0] = true;
			/*for (byte i = 0; i < (byte)len; ++i)
				challenge[i] = (byte)(i + 1);*/

			wtlv.push((byte)0x7C);

			wtlv.push(GA_TAG_WITNESS);
			ci.init(slot.sym, Cipher.MODE_ENCRYPT);
			wtlv.startReserve(len, tempBuf);
			cLen = ci.doFinal(challenge, (short)0, len,
			    tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(cLen);
			wtlv.pop();

			wtlv.pop();
			wtlv.end();
			sendOutgoing(apdu);
			break;

		case GA_TAG_RESPONSE:
			if (!hasChal) {
				tlv.abort();
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}

			if (!flags[F_ADMIN]) {
				tlv.abort();
				ISOException.throwIt(
				    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
				return;
			}

			tlv.rewind();
			tlv.readTag(); /* The 0x7C outer tag */

			while (!tlv.atEnd()) {
				tag = tlv.readTag();
				if (tag == GA_TAG_CHALLENGE)
					break;
				tlv.skip();
			}

			final short sLen = tlv.tagLength();
			tlv.read(tempBuf, sLen);
			tlv.end();

			if (!bufmgr.alloc(sLen, outBuf)) {
				ISOException.throwIt(ISO7816.SW_FILE_FULL);
				return;
			}
			ci.init(slot.sym, Cipher.MODE_ENCRYPT);
			cLen = ci.doFinal(tempBuf.data(),
			    tempBuf.rpos(), sLen,
			    outBuf.data(), outBuf.wpos());
			outBuf.write(cLen);

			outgoing.reset();
			wtlv.start(outgoing);
			outgoingLe[0] = apdu.setOutgoing();
			wtlv.useApdu((short)0, outgoingLe[0]);

			wtlv.writeTagRealLen((byte)0x7c,
			    TlvWriter.sizeWithByteTag(cLen));
			wtlv.writeTagRealLen(GA_TAG_RESPONSE, cLen);
			wtlv.write(outBuf);

			wtlv.end();
			sendOutgoing(apdu);
			break;

		default:
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}
	}

//#if PIV_SUPPORT_RSA
	private void
	processGenAuthRsa(final APDU apdu, final PivSlot slot,
	    byte alg, final byte key, final Readable input,
	    final byte wanted, final byte tag)
	{
		final Cipher ci = rsaPkcs1;
		short cLen;
		if (slot.asymAlg != alg || slot.asym == null) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}
		if (ci == null) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
			return;
		}
		final short sLen = tlv.tagLength();
		cLen = sLen;
		switch (alg) {
		case PIV_ALG_RSA1024:
			cLen = (short)128;
			break;
		case PIV_ALG_RSA2048:
			cLen = (short)256;
			break;
		default:
			break;
		}
		tlv.read(tempBuf, sLen);
		tlv.end();

		/*
		 * The result is as long as the input, so write it over the top
		 * if we can, rather than finding room in RAM for both.
		 */
		final TransientBuffer out;
		if (sLen == cLen && !tempBuf.isApdu()) {
			out = tempBuf;
		} else {
			out = outBuf;
			if (!bufmgr.alloc(cLen, outBuf)) {
				ISOException.throwIt(ISO7816.SW_FILE_FULL);
				return;
			}
		}
		ci.init(slot.asym.getPrivate(), Cipher.MODE_ENCRYPT);
		cLen = ci.doFinal(tempBuf.data(), tempBuf.rpos(), sLen,
		    out.data(), out.rpos());
		out.reset();
		out.write(cLen);

		/* Unless out is only a slice of it, we're done with the input. */
		if (out.isFromBase())
			incoming.resetAndFree();

		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		wtlv.writeTagRealLen((byte)0x7c,
		    TlvWriter.sizeWithByteTag(cLen));
		wtlv.writeTagRealLen(GA_TAG_RESPONSE, cLen);
		wtlv.write(out);

		wtlv.end();
		sendOutgoing(apdu);
	}
//#endif

//#if PIV_SUPPORT_EC
	private boolean
	hasEcdsa()
	{
		return (ecdsaSha != null || ecdsaSha256 != null ||
		    ecdsaSha384 != null);
	}

	/* Returns the signer to use for a hash of this length, or null. */
	private Signature
	ecdsaSigner(final short hashLen)
	{
		if (hashLen == (short)20 && ecdsaSha != null)
			return (ecdsaSha);
		if (hashLen == (short)32 && ecdsaSha256 != null)
			return (ecdsaSha256);
		return (ecdsaSha384);
	}

	/*
	 * Pads a hash to 48 bytes, for the SHA-384 signer.
	 *
	 * The card insists on a hash of exactly the signer's own length. If we
	 * have a shorter one, pad it so that the value signed is the same. ECDSA
	 * takes the leftmost bits of the hash, up to the size of the curve, as
	 * an integer (FIPS 186-5 6.4.1, SEC 1 4.1.3). So zeros to the left, up
	 * to the size of the curve, don't change the integer, and any bytes
	 * after that are ignored.
	 */
	private void
	padHash(final byte alg, final byte[] src, final short srcOff,
	    final short hashLen, final byte[] dst, final short dstOff)
	{
		final short curveLen = (alg == PIV_ALG_ECCP384) ?
		    (short)48 : (short)32;
		final short left = (short)(curveLen - hashLen);

		/* They may overlap, so move the hash first. */
		Util.arrayCopyNonAtomic(src, srcOff,
		    dst, (short)(dstOff + left), hashLen);
		Util.arrayFillNonAtomic(dst, dstOff, left, (byte)0);
		Util.arrayFillNonAtomic(dst, (short)(dstOff + curveLen),
		    (short)(48 - curveLen), (byte)0);
	}

	/* Signs the hash in tempBuf, writing the signature to outBuf. */
	private short
	signHash(final Signature si, final APDU apdu, final byte alg,
	    final short hashLen)
	{
		if (si != ecdsaSha384 || hashLen == (short)48) {
			return (si.signPreComputedHash(tempBuf.data(),
			    tempBuf.rpos(), hashLen,
			    outBuf.data(), outBuf.wpos()));
		}

		/* We're done with the command, so its buffer is free to use. */
		final byte[] buf = apdu.getBuffer();
		padHash(alg, tempBuf.data(), tempBuf.rpos(), hashLen,
		    buf, (short)0);
		return (si.signPreComputedHash(buf, (short)0, (short)48,
		    outBuf.data(), outBuf.wpos()));
	}

	private void
	processGenAuthEcPlain(final APDU apdu, final PivSlot slot,
	    byte alg, final byte key, final Readable input,
	    final byte wanted, final byte tag)
	{
		short cLen;

		if (slot.asymAlg != alg || slot.asym == null) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		/* Are they asking for ECDH? */
		if (tag == GA_TAG_EXP) {
			final KeyAgreement ag = ecdh;
			if (ag == null) {
				tlv.abort();
				ISOException.throwIt(
				    ISO7816.SW_FUNC_NOT_SUPPORTED);
				return;
			}
			processGenAuthEcdh(apdu, slot, ag);
			return;
		}

		/* Otherwise they must be asking for a signature. */
		if (tag != GA_TAG_CHALLENGE) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		final short sLen = tlv.tagLength();
		cLen = sLen;
		switch (alg) {
		case PIV_ALG_ECCP256:
			cLen = (short)75;
			break;
		case PIV_ALG_ECCP384:
			cLen = (short)107;
			break;
		default:
			break;
		}

		if (sLen != 20 && sLen != 32 && sLen != 48) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}
		final Signature si = ecdsaSigner(sLen);
		if (si == null) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
			return;
		}

		tlv.read(tempBuf, sLen);
		tlv.end();

		if (!bufmgr.alloc(cLen, outBuf)) {
			ISOException.throwIt(ISO7816.SW_FILE_FULL);
			return;
		}

		si.init(slot.asym.getPrivate(), Signature.MODE_SIGN);
		cLen = signHash(si, apdu, alg, sLen);
		outBuf.write(cLen);

		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		wtlv.writeTagRealLen((byte)0x7c,
		    TlvWriter.sizeWithByteTag(cLen));
		wtlv.writeTagRealLen(GA_TAG_RESPONSE, cLen);
		wtlv.write(outBuf);

		wtlv.end();
		sendOutgoing(apdu);
	}

	private void
	processGenAuthEcdh(final APDU apdu, final PivSlot slot,
	    final KeyAgreement ag)
	{
		final ECPublicKey pubK =
		    (ECPublicKey)slot.asym.getPublic();
		final short eclen = (short)(pubK.getSize() / 4);
		short cLen;

		if (!bufmgr.alloc((short)(eclen + 1), outBuf)) {
			ISOException.throwIt(ISO7816.SW_FILE_FULL);
			return;
		}

		cLen = tlv.read(tempBuf, tlv.tagLength());
		tlv.end();

		ag.init(slot.asym.getPrivate());
		cLen = ag.generateSecret(tempBuf.data(), tempBuf.rpos(), cLen,
		    outBuf.data(), outBuf.wpos());
		outBuf.write(cLen);

		incoming.reset();
		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		wtlv.writeTagRealLen((byte)0x7c,
		    TlvWriter.sizeWithByteTag(cLen));
		wtlv.writeTagRealLen(GA_TAG_RESPONSE, cLen);
		wtlv.write(outBuf);

		wtlv.end();
		sendOutgoing(apdu);
	}
//#endif

	/*
	 * The most data which GENERAL AUTHENTICATE can need for this slot and
	 * algorithm, or -1 if the slot has no such key. These are the longest
	 * requests in SP 800-73-4 part 2, 3.2.4 and appendix A, rounded up.
	 */
	private short
	maxAuthLength(final PivSlot slot, final byte alg)
	{
		switch (alg) {
		case PIV_ALG_DEFAULT:
		case PIV_ALG_3DES:
		case PIV_ALG_AES128:
		case PIV_ALG_AES192:
		case PIV_ALG_AES256:
			/* A witness and a challenge of one block each: 40 */
			if (slot.sym == null || slot.symAlg !=
			    (alg == PIV_ALG_DEFAULT ? PIV_ALG_3DES : alg))
				return ((short)-1);
			return ((short)64);
		case PIV_ALG_RSA1024:
		case PIV_ALG_RSA2048:
			/* A block the size of the key: 136 or 266 */
			if (slot.asym == null || slot.asymAlg != alg)
				return ((short)-1);
			return ((short)(alg == PIV_ALG_RSA1024 ? 160 : 288));
		case PIV_ALG_ECCP256:
		case PIV_ALG_ECCP384:
			/* A point for key agreement: 71 or 103 */
			if (slot.asym == null || slot.asymAlg != alg)
				return ((short)-1);
			return ((short)128);
		default:
			return ((short)-1);
		}
	}

	private void
	processGeneralAuth(final APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		final byte key;
		byte alg, tag = 0, wanted = 0;
		final PivSlot slot;
		final Readable input;
		boolean hasWitness = false, hasResp = false, hasChal = false;

		alg = buffer[ISO7816.OFFSET_P1];
		key = buffer[ISO7816.OFFSET_P2];

		if (key >= (byte)0x9A && key <= (byte)0x9E) {
			final byte idx = (byte)(key - (byte)0x9A);
			slot = slots[idx];
		} else if (key >= MIN_HIST_SLOT && key <= MAX_HIST_SLOT) {
			final byte idx = (byte)(SLOT_MIN_HIST +
			    (byte)(key - MIN_HIST_SLOT));
			slot = slots[idx];
		} else {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (slot == null) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		if (!isUnlocked(slot)) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		if (!isContact() && slot.cert != null &&
		    slot.cert.contactless == File.P_NEVER) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		/*
		 * Some slots need no PIN, so check that the slot has a key of
		 * this type, and how much data that takes, before we accept
		 * any.
		 */
		final short maxLen = maxAuthLength(slot, alg);
		if (maxLen < 0) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		input = receiveChain(apdu, maxLen);
		if (input == null)
			return;

		tlv.start(input);

		if (tlv.readTag() != (byte)0x7C) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		/*
		 * First, scan through the TLVs to figure out what the host
		 * actually wants from us, and mark which fields they gave us
		 * data for.
		 */
		while (!tlv.atEnd()) {
			tag = tlv.readTag();
			if (tlv.tagLength() == 0) {
				/* There can only be one empty tag. */
				if (wanted != 0) {
					tlv.abort();
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
				switch (tag) {
				case GA_TAG_WITNESS:
				case GA_TAG_RESPONSE:
				case GA_TAG_CHALLENGE:
					break;
				default:
					tlv.abort();
					ISOException.throwIt(
						ISO7816.SW_WRONG_DATA);
					return;
				}
				wanted = tag;
			} else {
				switch (tag) {
				case GA_TAG_WITNESS:
					hasWitness = true;
					break;
				case GA_TAG_RESPONSE:
					hasResp = true;
					break;
				case GA_TAG_CHALLENGE:
				case GA_TAG_EXP:
					hasChal = true;
					break;
				default:
					tlv.abort();
					ISOException.throwIt(
					    ISO7816.SW_WRONG_DATA);
					return;
				}
			}
			tlv.skip();
		}

		switch (alg) {
		case PIV_ALG_DEFAULT:
		case PIV_ALG_3DES:
		case PIV_ALG_AES128:
		case PIV_ALG_AES192:
		case PIV_ALG_AES256:
			processGenAuthSym(apdu, slot, alg, key, input,
			    wanted, tag, hasChal, hasWitness, hasResp);
			return;
		default:
			break;
		}

		/*
		 * All asymmetric algos are only allowed a challenge
		 * and response.
		 */
		if (!(hasChal && !hasResp && !hasWitness) ||
		    wanted != GA_TAG_RESPONSE) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		/* Read through to the first non-wanted tag. */
		tlv.rewind();
		tlv.readTag();		/* Outer 0x7C tag */
		while (!tlv.atEnd()) {
			tag = tlv.readTag();
			if (tag == wanted) {
				tlv.skip();
				continue;
			}
			break;
		}

		switch (alg) {
//#if PIV_SUPPORT_RSA
		case PIV_ALG_RSA1024:
		case PIV_ALG_RSA2048:
			processGenAuthRsa(apdu, slot, alg, key, input,
			    wanted, tag);
			break;
//#endif
//#if PIV_SUPPORT_EC
		case PIV_ALG_ECCP256:
		case PIV_ALG_ECCP384:
			processGenAuthEcPlain(apdu, slot, alg, key, input,
			    wanted, tag);
			break;
//#endif
		default:
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}
	}

	private void
	processVerify(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc, pinOff, idx;
		final OwnerPIN pin;
		short sw = (short)0;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x00 &&
		    buffer[ISO7816.OFFSET_P1] != (byte)0xFF) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		switch (buffer[ISO7816.OFFSET_P2]) {
		case (byte)0x80:
			pin = pivPin;
			break;
		default:
			ISOException.throwIt((short)0x6A88);
			return;
		}

		lc = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short inLc = apdu.getIncomingLength();
/*#else
		final short inLc = getIncomingLengthCompat(apdu);
#endif*/
		if (lc != inLc) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return;
		}
//#if APPLET_EXTLEN
		pinOff = apdu.getOffsetCdata();
/*#else
		pinOff = ISO7816.OFFSET_CDATA;
#endif*/

		/*
		 * According to the PIV spec, if the PIN is blocked we should
		 * return 0x6983 here (SW_FILE_INVALID).
		 */
		if (pin.getTriesRemaining() == 0) {
			ISOException.throwIt(ISO7816.SW_FILE_INVALID);
			return;
		}

		/* P1 = FF means "set security status to false" */
		if (buffer[ISO7816.OFFSET_P1] == (byte)0xFF) {
			if (pin.isValidated())
				pin.reset();
			syncSecurityStatus();
			ISOException.throwIt(ISO7816.SW_NO_ERROR);
			return;
		}

		if (lc == 0) {
			/* P1 = 00 with Lc = 00 and no data: is PIN cached? */
			if (pin.isValidated()) {
				ISOException.throwIt(ISO7816.SW_NO_ERROR);
				return;

			} else {
				ISOException.throwIt((short)(
				    (short)0x63C0 | pin.getTriesRemaining()));
				return;
			}
		}

		if (lc != 8) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		if (!pin.check(buffer, pinOff, (byte)8)) {
			eraseKeysIfPukPinBlocked();
			syncSecurityStatus();
			ISOException.throwIt((short)(
			    (short)0x63C0 | pin.getTriesRemaining()));
			return;
		}

		syncSecurityStatus();
	}

	private void
	processChangePin(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc, oldPinOff, newPinOff, idx;
		final OwnerPIN pin;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x00) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		switch (buffer[ISO7816.OFFSET_P2]) {
		case (byte)0x80:
			pin = pivPin;
			break;
		case (byte)0x81:
			pin = pukPin;
			break;
		default:
			ISOException.throwIt((short)0x6A88);
			return;
		}

		lc = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short inLc = apdu.getIncomingLength();
/*#else
		final short inLc = getIncomingLengthCompat(apdu);
#endif*/
		if (lc != inLc) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return;
		}

//#if APPLET_EXTLEN
		oldPinOff = apdu.getOffsetCdata();
/*#else
		oldPinOff = ISO7816.OFFSET_CDATA;
#endif*/
		if (lc != 16) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		/*
		 * According to the PIV spec, if the PIN is blocked we should
		 * return 0x6983 here (SW_FILE_INVALID).
		 */
		if (pin.getTriesRemaining() == 0) {
			ISOException.throwIt(ISO7816.SW_FILE_INVALID);
			return;
		}

		if (!pin.check(buffer, oldPinOff, (byte)8)) {
			eraseKeysIfPukPinBlocked();
			/*
			 * A wrong PIN ends the PIN's security status, as it
			 * does in VERIFY (SP 800-73-4 part 2, 3.2.2). A wrong
			 * PUK leaves the PIN's status alone.
			 */
			if (pin == pivPin)
				syncSecurityStatus();
			ISOException.throwIt((short)(
			    (short)0x63C0 | pin.getTriesRemaining()));
			return;
		}

		newPinOff = (short)(oldPinOff + 8);
		for (idx = newPinOff; idx < (short)(newPinOff + 6); ++idx) {
			if (buffer[idx] < (byte)0x30 ||
			    buffer[idx] > (byte)0x39) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
		}
		for (; idx < (short)(newPinOff + 8); ++idx) {
			if (buffer[idx] != (byte)0xFF && (
			    buffer[idx] < (byte)0x30 ||
			    buffer[idx] > (byte)0x39)) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
		}
		pin.update(buffer, newPinOff, (byte)8);
		if (pin == pivPin) {
			pivPinIsDefault = false;
			/*
			 * update() forgets that the PIN was verified. The
			 * host has just proven that it knows the PIN, and the
			 * spec sets the security status after a change, so
			 * verify the new PIN to keep the PIN object and our
			 * flags in step.
			 */
			pin.check(buffer, newPinOff, (byte)8);
			syncSecurityStatus();
		}
		if (pin == pukPin)
			pukPinIsDefault = false;
	}

	private void
	processResetPin(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc, pukOff, newPinOff, idx;
		final OwnerPIN pin;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x00) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		switch (buffer[ISO7816.OFFSET_P2]) {
		case (byte)0x80:
			pin = pivPin;
			break;
		default:
			/*
			 * 800-73-4 part 2 3.2.3
			 */
			ISOException.throwIt((short)0x6A88);
			return;
		}

		lc = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short inLc = apdu.getIncomingLength();
/*#else
		final short inLc = getIncomingLengthCompat(apdu);
#endif*/
		if (lc != inLc) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return;
		}

//#if APPLET_EXTLEN
		pukOff = apdu.getOffsetCdata();
/*#else
		pukOff = ISO7816.OFFSET_CDATA;
#endif*/
		if (lc != 16) {
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		/*
		 * According to the PIV spec, if the PUK is blocked we should
		 * return 0x6983 here (SW_FILE_INVALID).
		 */
		if (pukPin.getTriesRemaining() == 0) {
			ISOException.throwIt(ISO7816.SW_FILE_INVALID);
			return;
		}

		if (!pukPin.check(buffer, pukOff, (byte)8)) {
			eraseKeysIfPukPinBlocked();
			/*
			 * A wrong PUK ends the PIN's security status
			 * (SP 800-73-4 part 2, 3.2.3).
			 */
			pivPin.reset();
			syncSecurityStatus();
			ISOException.throwIt((short)(
			    (short)0x63C0 | pukPin.getTriesRemaining()));
			return;
		}

		newPinOff = (short)(pukOff + 8);
		for (idx = newPinOff; idx < (short)(newPinOff + 6); ++idx) {
			if (buffer[idx] < (byte)0x30 ||
			    buffer[idx] > (byte)0x39) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
		}
		for (; idx < (short)(newPinOff + 8); ++idx) {
			if (buffer[idx] != (byte)0xFF && (
			    buffer[idx] < (byte)0x30 ||
			    buffer[idx] > (byte)0x39)) {
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}
		}
		pin.update(buffer, newPinOff, (byte)8);
		pin.resetAndUnblock();
	}

	private void
	processSetPinRetries(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		final byte pinTries = buffer[ISO7816.OFFSET_P1];
		final byte pukTries = buffer[ISO7816.OFFSET_P2];

		if (!flags[F_ADMIN]) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		if (!pivPin.isValidated()) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		/*
		 * Check both counts before changing anything: a PIN can't
		 * have a try limit below one, and a byte above 127 is
		 * negative here.
		 */
		if (pinTries < (byte)1 || pukTries < (byte)1) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		/*
		 * Set up both new PINs first, then swap them in together, so
		 * that a failure or a power loss part way can't leave a new
		 * PIN with the old PUK.
		 */
		final OwnerPIN newPin = new OwnerPIN(pinTries, (byte)8);
		newPin.update(DEFAULT_PIN, (short)0, (byte)8);
		final OwnerPIN newPuk = new OwnerPIN(pukTries, (byte)8);
		newPuk.update(DEFAULT_PUK, (short)0, (byte)8);

		JCSystem.beginTransaction();
		pivPin = newPin;
		pivPinIsDefault = true;
		pinRetries = pinTries;
		pukPin = newPuk;
		pukPinIsDefault = true;
		pukRetries = pukTries;
		JCSystem.commitTransaction();

		/* The new PIN hasn't been verified by anyone. */
		syncSecurityStatus();
		collectReplaced();
	}

	/*
	 * Empty an object, and write zeroes over what it held. Setting the
	 * length alone would leave the old contents in persistent memory.
	 */
	private static void
	wipe(final File file)
	{
		file.len = (short)0;
		if (file.data != null) {
			Util.arrayFillNonAtomic(file.data, (short)0,
			    (short)file.data.length, (byte)0);
		}
	}

	private void
	processReset(APDU apdu)
	{
		byte idx;

		if (pivPin.getTriesRemaining() > (byte)0 ||
		    pukPin.getTriesRemaining() > (byte)0) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		for (idx = (byte)0; idx < MAX_SLOTS; ++idx) {
			final PivSlot slot = slots[idx];
			if (slot == null)
				continue;
			if (slot.asym != null)
				slot.asym.getPrivate().clearKey();
			slot.asymAlg = (byte)-1;
			slot.imported = false;
//#if PIV_CERT_METADATA_FALLBACK
			slot.clearCertProof();
//#endif
			if (slot.cert != null)
				wipe(slot.cert);
		}

		for (idx = (byte)0; idx <= TAG_MAX; ++idx) {
			final File file = files[idx];
			if (file == null)
				continue;
			wipe(file);
		}

//#if PIV_SUPPORT_3DES
		if (slots[SLOT_9B].symAlg != PIV_ALG_3DES) {
			slots[SLOT_9B].sym.clearKey();
			slots[SLOT_9B].sym = (DESKey)KeyBuilder.buildKey(
			    KeyBuilder.TYPE_DES, KeyBuilder.LENGTH_DES3_3KEY,
			    false);
			slots[SLOT_9B].symAlg = PIV_ALG_3DES;
		}
		final DESKey dk = (DESKey)slots[SLOT_9B].sym;
		dk.setKey(DEFAULT_ADMIN_KEY, (short)0);
/*#else
		if (slots[SLOT_9B].symAlg != PIV_ALG_AES192) {
			slots[SLOT_9B].sym.clearKey();
			slots[SLOT_9B].sym = (AESKey)KeyBuilder.buildKey(
			    KeyBuilder.TYPE_AES, KeyBuilder.LENGTH_AES_192,
			    false);
			slots[SLOT_9B].symAlg = PIV_ALG_AES192;
		}
		final AESKey ak = (AESKey)slots[SLOT_9B].sym;
		ak.setKey(DEFAULT_ADMIN_KEY, (short)0);
#endif*/
		mgmtKeyIsDefault = true;

		pinRetries = (byte)5;
		pivPin = new OwnerPIN(pinRetries, (byte)8);
		pivPin.update(DEFAULT_PIN, (short)0, (byte)8);
		pivPinIsDefault = true;
		pukRetries = (byte)3;
		pukPin = new OwnerPIN(pukRetries, (byte)8);
		pukPin.update(DEFAULT_PUK, (short)0, (byte)8);
		pukPinIsDefault = true;

		randData.generateData(guid, (short)0, (short)16);

		randData.generateData(cardId, (short)CARD_ID_FIXED.length,
		    (short)(21 - (short)CARD_ID_FIXED.length));

		/*
		 * These can be changed during generate or import, so reset
		 * them to defaults.
		 */
		for (idx = 0; idx < MAX_SLOTS; ++idx) {
			if (slots[idx] != null)
				slots[idx].pinPolicy = PivSlot.P_ONCE;
		}
		slots[SLOT_9C].pinPolicy = PivSlot.P_ALWAYS;
		slots[SLOT_9E].pinPolicy = PivSlot.P_NEVER;
		slots[SLOT_9B].pinPolicy = PivSlot.P_NEVER;

		initCARDCAP();
		initCHUID();
		initKEYHIST();
//#if YKPIV_ATTESTATION
		initAttestation(apdu.getBuffer());
//#endif

		try {
			JCSystem.requestObjectDeletion();
		} catch (Exception e) {
			bufmgr.gcBlewUp = true;
		}
	}

	private void
	processPutData(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc;
		byte tag;
		PivSlot slot;
		final Readable input;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x3F ||
		    buffer[ISO7816.OFFSET_P2] != (byte)0xFF) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		/* Before taking any data: a chain of it can spill into flash. */
		if (!flags[F_ADMIN]) {
			ISOException.throwIt(
			    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
			return;
		}

		input = receiveChain(apdu, ANY_LENGTH);
		if (input == null)
			return;
		tlv.start(input);

		if (tlv.readTag() != (byte)0x5C) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		final short taglen = tlv.tagLength();

		if (taglen == (short)3) {
			final byte tag0 = tlv.readByte();
			final byte tag1 = tlv.readByte();
			final byte tag2 = tlv.readByte();
			final File file;

			if (tag0 != (short)0x5F) {
				ISOException.throwIt(
				    ISO7816.SW_FUNC_NOT_SUPPORTED);
				return;
			}

			if (tag1 == (byte)0xFF) {
				if (tag2 < 0 || tag2 > YK_TAG_MAX) {
					file = null;
				} else {
					if (ykFiles[tag2] == null)
						ykFiles[tag2] = new File();
					file = ykFiles[tag2];
				}
			} else if (tag1 == (byte)0xC1) {
				if (tag2 < 0 || tag2 > TAG_MAX) {
					file = null;
				} else {
					if (files[tag2] == null)
						files[tag2] = new File();
					file = files[tag2];
				}
			} else {
				file = null;
			}
			tlv.end();

			if (file == null) {
				ISOException.throwIt(
				    ISO7816.SW_FUNC_NOT_SUPPORTED);
				return;
			}

			if (tlv.readTag() != (byte)0x53) {
				tlv.abort();
				ISOException.throwIt(ISO7816.SW_WRONG_DATA);
				return;
			}

			boolean needGC = false;
			final short len = tlv.tagLength();
//#if PIV_CERT_METADATA_FALLBACK
			for (byte i = SLOT_9A; i <= SLOT_9E; ++i) {
				slot = slots[i];
				if (slot.cert == file &&
				    slot.certState != PivSlot.CERT_NONE) {
					putVerifiedCert(slot, len, buffer);
					return;
				}
			}
//#endif
			/*
			 * Don't leave any of what the object held before: not
			 * in an array which we replace, nor after the end of
			 * new contents which are shorter.
			 */
			short stale = file.len;
			if (file.data == null)
				file.data = new byte[len];
			if (file.data.length < len) {
				Util.arrayFillNonAtomic(file.data, (short)0,
				    stale, (byte)0);
				stale = (short)0;
				file.data = new byte[len];
				needGC = true;
			}
			file.len = tlv.read(file.data, (short)0, len);
			if (file.len < stale) {
				Util.arrayFillNonAtomic(file.data, file.len,
				    (short)(stale - file.len), (byte)0);
			}
			tlv.end();
			tlv.finish();

			if (needGC && !bufmgr.gcBlewUp) {
				try {
					JCSystem.requestObjectDeletion();
				} catch (Exception e) {
					bufmgr.gcBlewUp = true;
				}
			}
			incoming.resetAndFree();
			bufmgr.cullNonTransient();

		} else {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_FUNC_NOT_SUPPORTED);
		}
	}

	private void
	processGetData(APDU apdu)
	{
		final byte[] buffer = apdu.getBuffer();
		short lc;
		byte tag;

		if (buffer[ISO7816.OFFSET_P1] != (byte)0x3F ||
		    buffer[ISO7816.OFFSET_P2] != (byte)0xFF) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		lc = apdu.setIncomingAndReceive();
//#if APPLET_EXTLEN
		final short inLc = apdu.getIncomingLength();
/*#else
		final short inLc = getIncomingLengthCompat(apdu);
#endif*/
		if (lc != inLc) {
			ISOException.throwIt(ISO7816.SW_WRONG_LENGTH);
			return;
		}

//#if APPLET_EXTLEN
		apduStream.reset(apdu.getOffsetCdata(), lc);
/*#else
		apduStream.reset(ISO7816.OFFSET_CDATA, lc);
#endif*/
		tlv.start(apduStream);

		tag = tlv.readTag();
		if (tag != (byte)0x5C) {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_WRONG_DATA);
			return;
		}

		final short taglen = tlv.tagLength();

		if (taglen == (short)3) {
			final byte tag0 = tlv.readByte();
			final byte tag1 = tlv.readByte();
			final byte tag2 = tlv.readByte();
			final File file;

			if (tag0 != (short)0x5F) {
				ISOException.throwIt(
				    ISO7816.SW_FILE_NOT_FOUND);
				return;
			}

			if (tag1 == (byte)0xFF) {
				if (tag2 < 0 || tag2 > YK_TAG_MAX) {
					file = null;
				} else {
					file = ykFiles[tag2];
				}
			} else if (tag1 == (byte)0xC1) {
				if (tag2 < 0 || tag2 > TAG_MAX) {
					file = null;
				} else {
					file = files[tag2];
				}
			} else {
				file = null;
			}
			tlv.end();
			tlv.finish();

			if (file == null) {
				ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
				return;
			}

//#if PIV_CERT_METADATA_FALLBACK
			/*
			 * A certificate left by an earlier key is not a valid
			 * fallback for a newly imported key awaiting a match.
			 */
			for (byte i = SLOT_9A; i <= SLOT_9E; ++i) {
				if (slots[i].cert == file &&
				    slots[i].certState == PivSlot.CERT_PENDING)
					ISOException.throwIt(
					    ISO7816.SW_FILE_NOT_FOUND);
			}
//#endif
			final byte policy;
			if (isContact())
				policy = file.contact;
			else
				policy = file.contactless;

			if (policy == File.P_NEVER) {
				ISOException.throwIt(
				    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
				return;
			}

			if (policy == File.P_PIN && !pivPin.isValidated()) {
				ISOException.throwIt(
				    ISO7816.SW_SECURITY_STATUS_NOT_SATISFIED);
				return;
			}

			if (file.data == null || file.len == 0) {
				ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
				return;
			}

			outgoing.reset();
			wtlv.start(outgoing);
			outgoingLe[0] = apdu.setOutgoing();
			wtlv.useApdu((short)0, outgoingLe[0]);
			wtlv.writeTagRealLen((byte)0x53, file.len);
			wtlv.write(file.data, (short)0, file.len);
			wtlv.end();
			sendOutgoing(apdu);

		} else if (taglen == (short)1 &&
		    tlv.readByte() == (byte)0x7E) {
			tlv.end();
			tlv.finish();
			/* The special discovery object */
			sendDiscoveryObject(apdu);

		} else {
			tlv.abort();
			ISOException.throwIt(ISO7816.SW_FILE_NOT_FOUND);
		}
	}

	private void
	sendDiscoveryObject(APDU apdu)
	{
		outgoing.reset();
		wtlv.start(outgoing);
		outgoingLe[0] = apdu.setOutgoing();
		wtlv.useApdu((short)0, outgoingLe[0]);

		wtlv.push((byte)0x7E);

		/* AID */
		wtlv.writeTagRealLen((byte)0x4F, (short)PIV_AID.length);
		wtlv.write(PIV_AID, (short)0, (short)PIV_AID.length);

		/* PIN policy */
		wtlv.writeTagRealLen((short)0x5F2F, (short)2);
		wtlv.writeByte((byte)0x40);	/* PIV pin only, no others */
		wtlv.writeByte((byte)0x00);	/* RFU, since no global PIN */

		wtlv.pop();
		wtlv.end();
		sendOutgoing(apdu);
	}

	private void
	syncSecurityStatus()
	{
		final boolean valid = pivPin.isValidated();

		flags[F_PIN] = valid;
		flags[F_PIN_ALWAYS] = valid;
		flags[F_AFTER_VERIFY] = false;
	}

	private void
	eraseKeysIfPukPinBlocked()
	{
		short idx;

		if (pivPin.isValidated() || pukPin.isValidated())
			return;
		if (pivPin.getTriesRemaining() > (byte)0)
			return;
		if (pukPin.getTriesRemaining() > (byte)0)
			return;

		for (idx = (short)0; idx < MAX_SLOTS; ++idx) {
			final PivSlot slot = slots[idx];
			if (slot == null)
				continue;
			if (slot.asym == null)
				continue;
			slot.asym.getPrivate().clearKey();
//#if PIV_CERT_METADATA_FALLBACK
			slot.clearCertProof();
//#endif
		}
	}

	private void
	initCARDCAP()
	{
		outgoing.reset();
		wtlv.start(outgoing);

		/* Card Identifier */
		wtlv.push((byte)0xF0);
		wtlv.write(cardId, (short)0, (short)cardId.length);
		wtlv.pop();

		/* Container version number */
		wtlv.push((byte)0xF1);
		wtlv.writeByte((byte)0x21);
		wtlv.pop();
		wtlv.push((byte)0xF2);
		wtlv.writeByte((byte)0x21);
		wtlv.pop();

		wtlv.push((byte)0xF3);
		wtlv.pop();

		wtlv.push((byte)0xF4);
		wtlv.pop();

		/* Data Model Number */
		wtlv.push((byte)0xF5);
		wtlv.writeByte((byte)0x10);
		wtlv.pop();

		wtlv.push((byte)0xF6);
		wtlv.pop();

		wtlv.push((byte)0xF7);
		wtlv.pop();

		wtlv.push((byte)0xFA);
		wtlv.pop();

		wtlv.push((byte)0xFB);
		wtlv.pop();

		wtlv.push((byte)0xFC);
		wtlv.pop();

		wtlv.push((byte)0xFD);
		wtlv.pop();

		wtlv.push((byte)0xFE);
		wtlv.pop();

		wtlv.end();

		final short len = outgoing.available();

		if (files[TAG_CARDCAP] == null)
			files[TAG_CARDCAP] = new File();
		final File f = files[TAG_CARDCAP];
		f.len = len;
		if (f.data == null || f.data.length < len)
			f.data = new byte[len];
		outgoing.read(f.data, (short)0, len);
	}

	private void
	initCHUID()
	{
		outgoing.reset();
		wtlv.start(outgoing);

		/* FASC-N identifier */
		wtlv.push((byte)0x30);
		wtlv.write(fascn, (short)0, (short)fascn.length);
		wtlv.pop();

		/* Card GUID */
		wtlv.push((byte)0x34);
		wtlv.write(guid, (short)0, (short)guid.length);
		wtlv.pop();

		/* Expiry date */
		wtlv.push((byte)0x35);
		wtlv.write(expiry, (short)0, (short)expiry.length);
		wtlv.pop();

		/* Issuer signature */
		wtlv.push((byte)0x3E);
		wtlv.pop();

		wtlv.push((byte)0xFE);
		wtlv.pop();

		wtlv.end();

		final short len = outgoing.available();

		if (files[TAG_CHUID] == null)
			files[TAG_CHUID] = new File();
		final File f = files[TAG_CHUID];
		f.len = len;
		if (f.data == null || f.data.length < len)
			f.data = new byte[len];
		outgoing.read(f.data, (short)0, len);
	}

	private void
	initKEYHIST()
	{
		outgoing.reset();
		wtlv.start(outgoing);

		wtlv.push((byte)0xC1);
		wtlv.writeByte(retiredKeys);
		wtlv.pop();

		wtlv.push((byte)0xC2);
		wtlv.writeByte((byte)0);
		wtlv.pop();

		wtlv.push((byte)0xFE);
		wtlv.pop();

		wtlv.end();

		final short len = outgoing.available();

		if (files[TAG_KEYHIST] == null)
			files[TAG_KEYHIST] = new File();
		final File f = files[TAG_KEYHIST];
		f.len = len;
		if (f.data == null || f.data.length < len)
			f.data = new byte[len];
		outgoing.read(f.data, (short)0, len);
	}

//#if YKPIV_ATTESTATION
	private void
	initAttestation(final byte[] scratch)
	{
		final PivSlot atslot = slots[SLOT_F9];

//#if PIV_SUPPORT_EC
		if (canAttestWith(PIV_ALG_ECCP256)) {
			atslot.asymAlg = PIV_ALG_ECCP256;
			final ECPrivateKey ecPriv;
			final ECPublicKey ecPub;
			ecPriv = (ECPrivateKey)KeyBuilder.buildKey(
			    KeyBuilder.TYPE_EC_FP_PRIVATE,
			    (short)256, false);
			ecPub = (ECPublicKey)KeyBuilder.buildKey(
			    KeyBuilder.TYPE_EC_FP_PUBLIC,
			    (short)256, false);
			atslot.asym = new KeyPair(
			    (PublicKey)ecPub, (PrivateKey)ecPriv);
			ECParams.setCurveParametersP256(ecPriv);
			ECParams.setCurveParametersP256(ecPub);
		} else {
			return;
		}
		atslot.asym.genKeyPair();
		atslot.imported = false;

		try {
			writeAttestationCert(atslot, scratch);
		} catch (Exception ex) {
			/* Ignore it, we just won't make a self-signed one */
			freeBuffers();
			bufmgr.cullNonTransient();
			return;
		}

		final short len = outgoing.available();
		final File file = atslot.cert;

		if (file.data == null || file.data.length < len)
			file.data = new byte[len];
		file.len = outgoing.read(file.data, (short)0, len);

		freeBuffers();
		bufmgr.cullNonTransient();
//#endif
	}

	private static final byte ASN1_SEQ = (byte)0x30;
	private static final byte ASN1_SET = (byte)0x31;
	private static final byte ASN1_INTEGER = (byte)0x02;
	private static final byte ASN1_NULL = (byte)0x05;
	private static final byte ASN1_OID = (byte)0x06;
	private static final byte ASN1_UTF8STRING = (byte)0x0c;
	private static final byte ASN1_UTCTIME = (byte)0x17;
	private static final byte ASN1_GENTIME = (byte)0x18;
	private static final byte ASN1_BITSTRING = (byte)0x03;
	private static final byte ASN1_OCTETSTRING = (byte)0x04;

	private static final byte ASN1_APP_0 = (byte)0xA0;
	private static final byte ASN1_APP_3 = (byte)0xA3;

//#if PIV_SUPPORT_RSA
	private static final byte[] OID_RSA = {
	    (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0x86, (byte)0xF7,
	    (byte)0x0D, (byte)0x01, (byte)0x01, (byte)0x01
	};
	/* DigestInfo for SHA-256, up to the hash itself (RFC 8017 9.2) */
	private static final byte[] RSA_SHA256_INFO = {
	    (byte)0x30, (byte)0x31, (byte)0x30, (byte)0x0D, (byte)0x06,
	    (byte)0x09, (byte)0x60, (byte)0x86, (byte)0x48, (byte)0x01,
	    (byte)0x65, (byte)0x03, (byte)0x04, (byte)0x02, (byte)0x01,
	    (byte)0x05, (byte)0x00, (byte)0x04, (byte)0x20
	};
	private static final byte[] OID_RSA_SHA256 = {
	    (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0x86, (byte)0xF7,
	    (byte)0x0D, (byte)0x01, (byte)0x01, (byte)0x0B
	};
//#endif
//#if PIV_SUPPORT_EC
	private static final byte[] OID_ECDSA_SHA256 = {
	    (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0xCE, (byte)0x3D,
	    (byte)0x04, (byte)0x03, (byte)0x02
	};
//#endif

	private static final byte[] OID_CN = {
	    (byte)0x55, (byte)0x04, (byte)0x03
	};
//#if PIV_SUPPORT_EC
	private static final byte[] OID_ECPUBKEY = {
	    (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0xCE, (byte)0x3D,
	    (byte)0x02, (byte)0x01
	};
	private static final byte[] OID_SECP256 = {
	    (byte)0x2A, (byte)0x86, (byte)0x48, (byte)0xCE, (byte)0x3D,
	    (byte)0x03, (byte)0x01, (byte)0x07
	};
	private static final byte[] OID_SECP384 = {
	    (byte)0x2B, (byte)0x81, (byte)0x04, (byte)0x00, (byte)0x22
	};
//#endif
	private static final byte[] OID_YUBICOX = {
	    (byte)0x2B, (byte)0x06, (byte)0x01, (byte)0x04, (byte)0x01,
	    (byte)0x82, (byte)0xC4, (byte)0x0A, (byte)0x03
	};

	private static final byte[] X509_NOTBEFORE = {
	    '1', '8', '0', '1', '0', '1',
	    '0', '0', '0', '0', '0', '0', 'Z'
	};
	private static final byte[] X509_NOTAFTER = {
	    '2', '0', '5', '0', '0', '1', '0', '1',
	    '0', '0', '0', '0', '0', '0', 'Z'
	};

	private static final byte[] CN_STRING = {
	    'P', 'I', 'V', 'A', 'p', 'p', 'l', 'e', 't', ' ',
	    'A', 't', 't', 'e', 's', 't', 'a', 't', 'i', 'o', 'n'
	};

	private void
	writeHex(byte val)
	{
		final byte lowNybble = (byte)(val & (byte)0x0F);
		final byte highNybble = (byte)((byte)(val >> 4) & (byte)0xF);
		final byte hexLow;
		if (lowNybble <= (byte)9)
			hexLow = (byte)('0' + lowNybble);
		else
			hexLow = (byte)('A' + (byte)(lowNybble - (byte)0xA));
		final byte hexHigh;
		if (highNybble <= (byte)9)
			hexHigh = (byte)('0' + highNybble);
		else
			hexHigh = (byte)('A' + (byte)(highNybble - (byte)0xA));
		wtlv.writeByte(hexHigh);
		wtlv.writeByte(hexLow);
	}

	/* Can an attestation key of this type sign a SHA-256 hash? */
	private boolean
	canAttestWith(final byte alg)
	{
		if (attHash == null)
			return (false);
		switch (alg) {
//#if PIV_SUPPORT_RSA
		case PIV_ALG_RSA1024:
		case PIV_ALG_RSA2048:
			return (true);
//#endif
//#if PIV_SUPPORT_EC
		case PIV_ALG_ECCP256:
		case PIV_ALG_ECCP384:
			return (ecdsaSigner((short)32) != null);
//#endif
		default:
			return (false);
		}
	}

	private static boolean
	isRsa(final byte alg)
	{
		return (alg == PIV_ALG_RSA1024 || alg == PIV_ALG_RSA2048);
	}

	private void
	writeX509SigAlg(final PivSlot atslot)
	{
		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_OID);
//#if PIV_SUPPORT_RSA
		if (isRsa(atslot.asymAlg)) {
			wtlv.write(OID_RSA_SHA256, (short)0,
			    (short)OID_RSA_SHA256.length);
			wtlv.pop();
			wtlv.push(ASN1_NULL);
		}
//#endif
//#if PIV_SUPPORT_EC
		if (!isRsa(atslot.asymAlg)) {
			wtlv.write(OID_ECDSA_SHA256, (short)0,
			    (short)OID_ECDSA_SHA256.length);
		}
//#endif
		wtlv.pop();
		wtlv.pop();
	}

	/*
	 * Finishes attHash and signs the result, using the same signers as
	 * any other signature. Needs siglen bytes at off, and 48 in tmp.
	 *
	 * The signature can go to persistent memory, but tmp must be in RAM. A
	 * FEITIAN A40CR signed a hash of all zeros when we finished and padded
	 * it in persistent memory, without any error.
	 */
	private short
	signAttestation(final PivSlot atslot, final byte[] tmp,
	    final short tmpOff, final byte[] buf, final short off,
	    final short siglen)
	{
//#if PIV_SUPPORT_RSA
		if (isRsa(atslot.asymAlg)) {
			/* Use RAM for the whole block too, if there's room. */
			final boolean fits =
			    (short)(tmp.length - tmpOff) >= siglen;
			final byte[] in = fits ? tmp : buf;
			final short inOff = fits ? tmpOff : off;
			/* PKCS#1 v1.5: 00 01 FF ... FF 00 DigestInfo hash */
			final short hash = (short)(inOff + siglen - 32);
			final short info = (short)(hash -
			    (short)RSA_SHA256_INFO.length);
			attHash.doFinal(challenge, (short)0, (short)0,
			    tmp, tmpOff);
			Util.arrayCopyNonAtomic(tmp, tmpOff, in, hash,
			    (short)32);
			Util.arrayCopyNonAtomic(RSA_SHA256_INFO, (short)0,
			    in, info, (short)RSA_SHA256_INFO.length);
			Util.arrayFillNonAtomic(in, inOff,
			    (short)(info - inOff), (byte)0xFF);
			in[inOff] = (byte)0x00;
			in[(short)(inOff + 1)] = (byte)0x01;
			in[(short)(info - 1)] = (byte)0x00;
			rsaPkcs1.init(atslot.asym.getPrivate(),
			    Cipher.MODE_ENCRYPT);
			return (rsaPkcs1.doFinal(in, inOff, siglen, buf, off));
		}
//#endif
//#if PIV_SUPPORT_EC
		final Signature si = ecdsaSigner((short)32);
		short len = (short)32;
		attHash.doFinal(challenge, (short)0, (short)0, tmp, tmpOff);
		if (si == ecdsaSha384) {
			padHash(atslot.asymAlg, tmp, tmpOff, len, tmp, tmpOff);
			len = (short)48;
		}
		si.init(atslot.asym.getPrivate(), Signature.MODE_SIGN);
		return (si.signPreComputedHash(tmp, tmpOff, len, buf, off));
/*#else
		return ((short)0);
#endif*/
	}

	/* Offset of the contents of the DER element at off, or -1. */
	private short
	derContents(final byte[] data, final short off, final short end)
	{
		if (off < 0 || (short)(end - off) < (short)2)
			return ((short)-1);
		final short start;
		switch (data[(short)(off + 1)]) {
		case (byte)0x81:
			start = (short)(off + 3);
			break;
		case (byte)0x82:
			start = (short)(off + 4);
			break;
		default:
			if (data[(short)(off + 1)] < 0)
				return ((short)-1);
			start = (short)(off + 2);
		}
		return (start > end ? (short)-1 : start);
	}

	/* Offset just past the DER element at off, or -1 if it doesn't fit. */
	private short
	derNext(final byte[] data, final short off, final short end)
	{
		final short start = derContents(data, off, end);
		if (start < 0)
			return ((short)-1);
		final short len;
		switch ((short)(start - off)) {
		case 2:
			len = data[(short)(off + 1)];
			break;
		case 3:
			len = (short)(data[(short)(off + 2)] & (short)0xFF);
			break;
		default:
			len = Util.getShort(data, (short)(off + 2));
		}
		if (len < 0 || len > (short)(end - start))
			return ((short)-1);
		return ((short)(start + len));
	}

	/* How many fields come before these, after any version number. */
	private static final byte ATT_CERT_VALIDITY = (byte)3;
	private static final byte ATT_CERT_SUBJECT = (byte)4;

	/*
	 * Find a field of the certificate stored for slot F9. Returns -1 if
	 * there isn't one, or if we can't read it (e.g. it's compressed).
	 */
	private short
	findAttCertField(final byte field)
	{
		final File file = slots[SLOT_F9].cert;
		if (file == null || file.data == null)
			return ((short)-1);
		final byte[] data = file.data;
		short off = 0, end = file.len;

		/* Look inside the 0x70, the Certificate and the TBSCertificate */
		for (byte i = 0; i < (byte)3; ++i) {
			final short next = derNext(data, off, end);
			if (next < 0 ||
			    data[off] != (i == 0 ? (byte)0x70 : ASN1_SEQ))
				return ((short)-1);
			off = derContents(data, off, end);
			end = next;
		}
		if (off < end && data[off] == ASN1_APP_0)
			off = derNext(data, off, end);
		for (byte i = 0; i < field; ++i)
			off = derNext(data, off, end);
		if (derNext(data, off, end) < 0 || data[off] != ASN1_SEQ)
			return ((short)-1);
		return (off);
	}

	private short
	attCertFieldLen(final byte field)
	{
		final File file = slots[SLOT_F9].cert;
		final short off = findAttCertField(field);
		if (off < 0)
			return ((short)0);
		return ((short)(derNext(file.data, off, file.len) - off));
	}

	private void
	writeAttCertField(short off)
	{
		final File file = slots[SLOT_F9].cert;
		short len = (short)(derNext(file.data, off, file.len) - off);
		/*
		 * In pieces, since TlvWriter would take a whole SGList entry for
		 * anything over 128 bytes.
		 */
		while (len > 0) {
			final short take = len > (short)128 ? (short)128 : len;
			wtlv.write(file.data, off, take);
			off += take;
			len -= take;
		}
	}

	private void
	writeX509DefaultIssuer()
	{
		/* Issuer */
		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_SET);
		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_OID);
		wtlv.write(OID_CN, (short)0, (short)OID_CN.length);
		wtlv.pop();
		wtlv.push(ASN1_UTF8STRING);
		wtlv.write(CN_STRING, (short)0, (short)CN_STRING.length);
		wtlv.pop();
		wtlv.pop();
		wtlv.pop();
		wtlv.pop();

		/* Validity */
		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_UTCTIME);
		wtlv.write(X509_NOTBEFORE, (short)0,
		    (short)X509_NOTBEFORE.length);
		wtlv.pop();
		wtlv.push(ASN1_GENTIME);
		wtlv.write(X509_NOTAFTER, (short)0,
		    (short)X509_NOTAFTER.length);
		wtlv.pop();
		wtlv.pop();
	}

	private void
	writeX509CertInfo(PivSlot slot)
	{
		short len;
		final PivSlot atslot = slots[SLOT_F9];

		wtlv.push64k(ASN1_SEQ);

		/* Version */
		wtlv.push(ASN1_APP_0);
		wtlv.push(ASN1_INTEGER);
		wtlv.writeByte((byte)0x02);
		wtlv.pop();
		wtlv.pop();

		/* Serial */
		wtlv.push(ASN1_INTEGER);
		wtlv.write(challenge, (short)0, (short)challenge.length);
		wtlv.pop();

		writeX509SigAlg(atslot);

		/*
		 * Issuer and validity: like a YubiKey, take these from our own
		 * attestation certificate if we can, so that the chain is valid
		 * when somebody else has signed it.
		 */
		final short subject = (slot.id == (byte)0xF9) ? (short)-1 :
		    findAttCertField(ATT_CERT_SUBJECT);
		final short validity = (slot.id == (byte)0xF9) ? (short)-1 :
		    findAttCertField(ATT_CERT_VALIDITY);
		if (subject >= 0 && validity >= 0) {
			writeAttCertField(subject);
			writeAttCertField(validity);
		} else {
			writeX509DefaultIssuer();
		}

		/* Subject */
		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_SET);
		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_OID);
		wtlv.write(OID_CN, (short)0, (short)OID_CN.length);
		wtlv.pop();
		wtlv.push(ASN1_UTF8STRING);
		wtlv.write(CN_STRING, (short)0, (short)CN_STRING.length);
		if (slot.id != (byte)0xF9) {
			wtlv.writeByte((byte)' ');
			writeHex(slot.id);
		}
		wtlv.pop();
		wtlv.pop();
		wtlv.pop();
		wtlv.pop();

		/* Public key */
//#if PIV_SUPPORT_EC
		if (slot.asymAlg == PIV_ALG_ECCP256) {
			final ECPublicKey ecpub =
			    (ECPublicKey)slot.asym.getPublic();
			wtlv.push(ASN1_SEQ);
			/* Alg info */
			wtlv.push(ASN1_SEQ);
			wtlv.push(ASN1_OID);
			wtlv.write(OID_ECPUBKEY, (short)0,
			    (short)OID_ECPUBKEY.length);
			wtlv.pop();
			wtlv.push(ASN1_OID);
			wtlv.write(OID_SECP256, (short)0,
			    (short)OID_SECP256.length);
			wtlv.pop();
			wtlv.pop();
			/* Key material */
			wtlv.push(ASN1_BITSTRING);
			wtlv.writeByte((byte)0x00);	/* no borrowed bits */
			wtlv.startReserve((short)65, tempBuf);
			len = ecpub.getW(tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(len);
			wtlv.pop();
		}
		if (slot.asymAlg == PIV_ALG_ECCP384) {
			final ECPublicKey ecpub =
			    (ECPublicKey)slot.asym.getPublic();
			wtlv.push(ASN1_SEQ);
			/* Alg info */
			wtlv.push(ASN1_SEQ);
			wtlv.push(ASN1_OID);
			wtlv.write(OID_ECPUBKEY, (short)0,
			    (short)OID_ECPUBKEY.length);
			wtlv.pop();
			wtlv.push(ASN1_OID);
			wtlv.write(OID_SECP384, (short)0,
			    (short)OID_SECP384.length);
			wtlv.pop();
			wtlv.pop();
			/* Key material */
			wtlv.push(ASN1_BITSTRING);
			wtlv.writeByte((byte)0x00);	/* no borrowed bits */
			wtlv.startReserve((short)97, tempBuf);
			len = ecpub.getW(tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(len);
			wtlv.pop();
		}
//#endif
//#if PIV_SUPPORT_RSA
		if (slot.asymAlg == PIV_ALG_RSA1024 ||
		    slot.asymAlg == PIV_ALG_RSA2048) {
			final RSAPublicKey rpubk =
			    (RSAPublicKey)slot.asym.getPublic();
			/* DER wants the shortest possible length for each tag. */
			final short rsalen = (short)(rpubk.getSize() / 8);
			wtlv.push(ASN1_SEQ, (short)(rsalen + 34));

			/* Alg info */
			wtlv.push(ASN1_SEQ);
			wtlv.push(ASN1_OID);
			wtlv.write(OID_RSA, (short)0, (short)OID_RSA.length);
			wtlv.pop();
			wtlv.push(ASN1_NULL);
			wtlv.pop();
			wtlv.pop();

			/* Key material */
			wtlv.push(ASN1_BITSTRING, (short)(rsalen + 13));
			wtlv.writeByte((byte)0x00);	/* no borrowed bits */
			wtlv.push(ASN1_SEQ, (short)(rsalen + 9));

			/* Modulus */
			wtlv.push(ASN1_INTEGER, (short)(rsalen + 1));
			/* It's unsigned, so needs a zero byte in front. */
			wtlv.startReserve((short)(rsalen + 2), tempBuf);
			final byte[] buf = tempBuf.data();
			final short wpos = tempBuf.wpos();
			len = rpubk.getModulus(buf, (short)(wpos + 1));
			if (buf[(short)(wpos + 1)] < 0) {
				buf[wpos] = (byte)0;
				++len;
			} else {
				Util.arrayCopyNonAtomic(buf, (short)(wpos + 1),
				    buf, wpos, len);
			}
			wtlv.endReserve(len);
			wtlv.pop();

			/* Exponent */
			wtlv.push(ASN1_INTEGER);
			wtlv.startReserve((short)9, tempBuf);
			len = rpubk.getExponent(tempBuf.data(), tempBuf.wpos());
			wtlv.endReserve(len);
			wtlv.pop();

			wtlv.pop();
			wtlv.pop();
		}
//#endif
		wtlv.pop();

		/* Extensions */
		wtlv.push(ASN1_APP_3);
		wtlv.push(ASN1_SEQ);

		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_OID);
		wtlv.write(OID_YUBICOX, (short)0, (short)OID_YUBICOX.length);
		wtlv.writeByte((byte)0x03);
		wtlv.pop();
		wtlv.push(ASN1_OCTETSTRING);
		wtlv.writeByte(YKPIV_VERSION[0]);
		wtlv.writeByte(YKPIV_VERSION[1]);
		wtlv.writeByte(YKPIV_VERSION[2]);
		wtlv.pop();
		wtlv.pop();

		wtlv.push(ASN1_SEQ);
		wtlv.push(ASN1_OID);
		wtlv.write(OID_YUBICOX, (short)0, (short)OID_YUBICOX.length);
		wtlv.writeByte((byte)0x08);
		wtlv.pop();
		wtlv.push(ASN1_OCTETSTRING);
		wtlv.writeByte(slot.pinPolicy);
		wtlv.writeByte((byte)0x01);
		wtlv.pop();
		wtlv.pop();

		wtlv.pop();
		wtlv.pop();

		wtlv.pop();
	}

	private void
	writeAttestationCert(PivSlot slot, final byte[] scratch)
	{
		final PivSlot atslot = slots[SLOT_F9];
		short avail, len;

		if (!canAttestWith(atslot.asymAlg)) {
			ISOException.throwIt(ISO7816.SW_INCORRECT_P1P2);
			return;
		}

		/*
		 * The serial number only has to last until the certificate is
		 * written, so it goes where login challenges do, rather than
		 * in persistent memory: anyone can ask for an attestation, and
		 * each one would wear it out a little. A login which was
		 * waiting on that challenge has to start again.
		 */
		chalValid[0] = false;
		randData.generateData(challenge, (short)0,
		    (short)challenge.length);
		/* Positive, and never with a zero byte in front. */
		challenge[0] = (byte)((byte)(challenge[0] & (byte)0x7F) |
		    (byte)0x40);

		/*
		 * Longest signature and public key. In bytes, RSA uses the
		 * size of the key for each. EC uses two integers of that size.
		 */
		short siglen = (short)(atslot.asym.getPrivate().getSize() / 8);
		if (!isRsa(atslot.asymAlg))
			siglen = (short)(2 * siglen + 8);
		short publen = (short)(slot.asym.getPublic().getSize() / 8);
		if (!isRsa(slot.asymAlg))
			publen = (short)(2 * publen + 1);

		/*
		 * The last command may have left the writer using the APDU
		 * buffer, which we can't do here: the certificate is too long.
		 * Everything else comes to less than 192 bytes, or 256 with our
		 * own issuer and validity.
		 */
		len = (short)((short)192 + siglen + publen);
		if (slot.id == (byte)0xF9) {
			len += (short)64;
		} else {
			len += attCertFieldLen(ATT_CERT_SUBJECT);
			len += attCertFieldLen(ATT_CERT_VALIDITY);
		}
		freeBuffers();
		/* Do this first, as it has to be in RAM: see signAttestation. */
		byte[] tmp = scratch;
		short tmpOff = ISO7816.OFFSET_CDATA;
		if (scratch == null) {
			bufmgr.alloc((short)48, outBuf);
			tmp = outBuf.data();
			tmpOff = outBuf.wpos();
			if (JCSystem.isTransient(tmp) ==
			    JCSystem.NOT_A_TRANSIENT_OBJECT) {
				/*
				 * Too little is free for a whole buffer, but
				 * this is smaller. Without it, we can't sign.
				 */
				tmp = JCSystem.makeTransientByteArray(
				    (short)48, JCSystem.CLEAR_ON_DESELECT);
				tmpOff = (short)0;
				bufmgr.requestDeletion();
			}
		}
		wtlv.useChunk(len);
		wtlv.start(outgoing);
		writeX509CertInfo(slot);
		wtlv.end();

		attHash.reset();

		avail = outgoing.available();
		while (avail > 0) {
			final short read = outgoing.readPartial(tempBuf, avail);
			attHash.update(tempBuf.data(), tempBuf.rpos(), read);
			avail -= read;
		}

		outgoing.reset();
		wtlv.start(outgoing);

		if (slot.id == (byte)0xF9)
			wtlv.push64k((byte)0x70);

		wtlv.push64k(ASN1_SEQ);
		writeX509CertInfo(slot);

		writeX509SigAlg(atslot);

		wtlv.push(ASN1_BITSTRING, (short)(siglen + 1));
		wtlv.writeByte((byte)0x00);	/* no borrowed bits */
		wtlv.startReserve(siglen, tempBuf);
		len = signAttestation(atslot, tmp, tmpOff, tempBuf.data(),
		    tempBuf.wpos(), siglen);
		wtlv.endReserve(len);
		wtlv.pop();

		wtlv.pop();
		if (slot.id == (byte)0xF9)
			wtlv.pop();
		wtlv.end();
	}
//#endif
}
