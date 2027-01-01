/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Copyright (c) 2017, Alex Wilson <alex@cooperi.net>
 */

package net.cooperi.pivapplet;

import javacard.framework.JCSystem;

public class TlvWriter {
//#if YKPIV_ATTESTATION
	private static final boolean attestation = true;
/*#else
	private static final boolean attestation = false;
#endif*/

	/*
	 * Tags are 7 deep in an attestation certificate. Nothing else goes
	 * deeper than 2, and we leave room for one more.
	 */
	private static final short STACK_SIZE = (short)(attestation ? 7 : 3);

	/*
	 * A place in scratch is kept in one short to save transient memory:
	 * which buffer in the top bits, and the position in it below. No
	 * buffer is bigger than 2048 bytes, and scratch has 4 of them.
	 */
	private static final byte POS_SHIFT = (byte)12;
	private static final short POS_MASK = (short)0x0FFF;

	private static final byte PTR = 0;

	private Object[] target = null;
	private short[] s = null;
	private short[] stackPos = null;
	private short[] stackWPtr = null;

	private SGList scratch = null;

	public
	TlvWriter(BufferManager bufmgr)
	{
		stackPos = JCSystem.makeTransientShortArray(STACK_SIZE,
		    JCSystem.CLEAR_ON_DESELECT);
		stackWPtr = JCSystem.makeTransientShortArray(STACK_SIZE,
		    JCSystem.CLEAR_ON_DESELECT);
		target = JCSystem.makeTransientObjectArray((short)1,
		    JCSystem.CLEAR_ON_DESELECT);
		s = JCSystem.makeTransientShortArray((short)(PTR + 1),
		    JCSystem.CLEAR_ON_DESELECT);
		this.scratch = new SGList(bufmgr, (short)4);
	}

	public void
	start(SGList newTarget)
	{
		target[0] = (Object)newTarget;
		s[PTR] = (short)0;
		scratch.reset();
	}

	/*
	 * Set our scratch SGList to use the APDU buffer space first -- so
	 * if everything we write fits into the APDU buffer, we don't have to
	 * double-copy it.
	 */
	public void
	useApdu(final short offset, final short len)
	{
		scratch.useApdu(offset, len);
	}

	/*
	 * Ask for a single chunk to hold this much. Without this, long output
	 * may end up in more pieces than our scratch SGList can keep track of.
	 */
	public void
	useChunk(final short len)
	{
		scratch.useChunk(len);
	}

	public void
	free()
	{
		scratch.resetAndFree();
	}

	private void
	saveStackFrame()
	{
		stackPos[s[PTR]] = (short)(
		    (short)(scratch.wPtrBuf() << POS_SHIFT) |
		    scratch.wPtrOff());
		final SGList dest = (SGList)target[0];
		stackWPtr[s[PTR]] = (short)(dest.wPtr() + scratch.available());
		s[PTR]++;
	}

	public void
	startReserve(short len, TransientBuffer into)
	{
		scratch.startReserve(len, into);
	}

	public void
	endReserve(short used)
	{
		scratch.endReserve(used);
	}

	public void
	push(byte tag)
	{
		scratch.writeByte(tag);
		saveStackFrame();
		scratch.writeByte((byte)0);
	}

	public void
	push(short tag)
	{
		scratch.writeShort(tag);
		saveStackFrame();
		scratch.writeByte((byte)0);
	}

	public void
	push(byte tag, short expLen)
	{
		if (expLen > (short)250) {
			push64k(tag);
		} else if (expLen > (short)124) {
			push256(tag);
		} else {
			push(tag);
		}
	}

	public void
	push(short tag, short expLen)
	{
		if (expLen > (short)250) {
			push64k(tag);
		} else if (expLen > (short)124) {
			push256(tag);
		} else {
			push(tag);
		}
	}

	public static short
	sizeWithByteTag(final short len)
	{
		if (len > (short)250) {
			return ((short)(len + 4));
		} else if (len > (short)124) {
			return ((short)(len + 3));
		} else {
			return ((short)(len + 2));
		}
	}

	/*
	 * Optimised tag writing for when we have a known length in advance
	 * for the tag.
	 */
	public void
	writeTagRealLen(final byte tag, final short len)
	{
		scratch.writeByte(tag);
		writeRealLen(len);
	}

	public void
	writeTagRealLen(short tag, short len)
	{
		scratch.writeShort(tag);
		writeRealLen(len);
	}

	private void
	writeRealLen(final short len)
	{
		if (len > (short)250) {
			scratch.writeByte((byte)0x82);
			scratch.writeShort(len);
		} else if (len > (short)124) {
			scratch.writeByte((byte)0x81);
			scratch.writeByte((byte)len);
		} else {
			scratch.writeByte((byte)len);
		}
	}

	public void
	push256(byte tag)
	{
		scratch.writeByte(tag);
		saveStackFrame();
		scratch.writeByte((byte)0x81);
		scratch.writeByte((byte)0);
	}

	public void
	push256(short tag)
	{
		scratch.writeShort(tag);
		saveStackFrame();
		scratch.writeByte((byte)0x81);
		scratch.writeByte((byte)0);
	}

	public void
	push64k(byte tag)
	{
		scratch.writeByte(tag);
		saveStackFrame();
		scratch.writeByte((byte)0x82);
		scratch.writeByte((byte)0);
		scratch.writeByte((byte)0);
	}

	public void
	push64k(short tag)
	{
		scratch.writeShort(tag);
		saveStackFrame();
		scratch.writeByte((byte)0x82);
		scratch.writeByte((byte)0);
		scratch.writeByte((byte)0);
	}

	public void
	write(byte[] data, short off, short len)
	{
		/* For short strings, just write directly into scratch. */
		if (len <= 128) {
			scratch.write(data, off, len);
			return;
		}
		final SGList dest = (SGList)target[0];
		scratch.readInto(dest, scratch.available());
		dest.append(data, off, len);
	}

	public void
	write(Buffer buf)
	{
		write(buf.data(), buf.rpos(), buf.remaining());
	}

	public void
	writeByte(byte data)
	{
		scratch.writeByte(data);
	}

	public void
	writeShort(short data)
	{
		scratch.writeShort(data);
	}

	public void
	pop()
	{
		final SGList dest = (SGList)target[0];

		s[PTR]--;
		final short curOff = (short)(dest.wPtr() + scratch.available());
		final short off = stackWPtr[s[PTR]];

		final short pos = stackPos[s[PTR]];
		scratch.rewriteAt((short)(pos >> POS_SHIFT),
		    (short)(pos & POS_MASK));

		final short len;
		switch (scratch.peekRewrite()) {
		case (byte)0x00:
			len = (short)(curOff - (short)(off + 1));
			scratch.rewriteByte((byte)len);
			break;
		case (byte)0x81:
			len = (short)(curOff - (short)(off + 2));
			scratch.rewriteByte((byte)0x81);
			scratch.rewriteByte((byte)len);
			break;
		case (byte)0x82:
			len = (short)(curOff - (short)(off + 3));
			scratch.rewriteByte((byte)0x82);
			scratch.rewriteByte((byte)(len >> 8));
			scratch.rewriteByte((byte)len);
			break;
		default:
			break;
		}
	}

	public void
	end()
	{
		final SGList dest = (SGList)target[0];
		scratch.readInto(dest, scratch.available());
	}
}
