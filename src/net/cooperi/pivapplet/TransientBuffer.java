/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 *
 * Copyright (c) 2018, Alex Wilson <alex@cooperi.net>
 */

package net.cooperi.pivapplet;

import javacard.framework.APDU;
import javacard.framework.ISOException;
import javacard.framework.JCSystem;

public class TransientBuffer implements Buffer {
	/*
	 * What we point at: null if nothing, ourselves for the APDU buffer, a
	 * BaseBuffer if we own a chunk of it, or else a byte array which we
	 * have a slice of.
	 */
	private static final short PTR_TARGET = 0;

	private static final short ST_BEGIN = 0;
	private static final short ST_END = 1;
	private static final short ST_RPOS = 2;
	private static final short ST_WPOS = 3;

	private Object[] ptrs;
	private short[] state;

	public
	TransientBuffer()
	{
		/*
		 * Keep this in transient memory on every card. It changes with
		 * almost every command, which would wear out persistent memory.
		 */
		ptrs = JCSystem.makeTransientObjectArray((short)(PTR_TARGET + 1),
		    JCSystem.CLEAR_ON_DESELECT);
		state = JCSystem.makeTransientShortArray((short)(ST_WPOS + 1),
		    JCSystem.CLEAR_ON_DESELECT);
	}

	public boolean
	isAllocated()
	{
		return (ptrs[PTR_TARGET] != null);
	}

	/* Do we own a chunk from a BaseBuffer (not just a slice of something)? */
	public boolean
	isFromBase()
	{
		return (ptrs[PTR_TARGET] instanceof BaseBuffer);
	}

	public BaseBuffer
	parent()
	{
		if (!isFromBase())
			return (null);
		return ((BaseBuffer)ptrs[PTR_TARGET]);
	}

	/*
	 * Which sixteenths of our BaseBuffer we own: see BufferManager. This is
	 * worked out from where we begin and end, rather than kept, as there
	 * are a lot of us and transient memory is short.
	 */
	public short
	mask()
	{
		final BaseBuffer parent = parent();
		if (parent == null)
			return ((short)0);
		final short step = parent.offsetStep;
		short bits = (short)1;
		short size = step;
		while (size < (short)(state[ST_END] - state[ST_BEGIN])) {
			++bits;
			size += step;
		}
		final short base = (short)((short)((short)1 << bits) - 1);
		return ((short)(base << (short)(state[ST_BEGIN] / step)));
	}

	/* Give back any chunk we own, before pointing at something else. */
	private void
	release()
	{
		if (isFromBase())
			((BaseBuffer)ptrs[PTR_TARGET]).clearMask(mask());
	}

	public void
	setApdu(final short offset, final short len)
	{
		release();
		ptrs[PTR_TARGET] = this;
		state[ST_BEGIN] = offset;
		state[ST_END] = (short)(offset + len);
		reset();
	}

	public void
	setWriteSlice(final TransientBuffer other, final short len)
	{
		if (other.isApdu())
			setApdu(other.wpos(), len);
		else
			setBuffer(other.data(), other.wpos(), len);
	}

	public void
	setReadSlice(final TransientBuffer other, final short len)
	{
		if (other.isApdu())
			setApdu(other.rpos(), len);
		else
			setBuffer(other.data(), other.rpos(), len);
	}

	public void
	setBuffer(final byte[] buffer, final short offset, final short len)
	{
		release();
		ptrs[PTR_TARGET] = buffer;
		state[ST_BEGIN] = offset;
		state[ST_END] = (short)(offset + len);
		reset();
	}

	public void
	allocFromBase(final BaseBuffer parent, final short offset,
	    final short size)
	{
		ptrs[PTR_TARGET] = parent;
		state[ST_BEGIN] = offset;
		state[ST_END] = (short)(offset + size);
		reset();
	}

	public void
	expandFromBase(final short newSize)
	{
		state[ST_END] = (short)(state[ST_BEGIN] + newSize);
	}

	public void
	expand(final short sizeIncr)
	{
		final BaseBuffer parent = parent();
		if (parent != null) {
			final short size = (short)(
			    state[ST_END] - state[ST_BEGIN]);
			final short newSize = (short)(size + sizeIncr);
			parent.manager.realloc(newSize, this);
		}
	}

	public void
	free()
	{
		release();
		ptrs[PTR_TARGET] = null;
		state[ST_BEGIN] = 0;
		state[ST_END] = 0;
		state[ST_RPOS] = 0;
		state[ST_WPOS] = 0;
	}

	public short
	offset()
	{
		return (state[ST_BEGIN]);
	}

	public short
	len()
	{
		return ((short)(state[ST_END] - state[ST_BEGIN]));
	}

	public byte[]
	data()
	{
		final Object target = ptrs[PTR_TARGET];
		if (target == this)
			return (APDU.getCurrentAPDUBuffer());
		if (target instanceof BaseBuffer)
			return (((BaseBuffer)target).data());
		return ((byte[])target);
	}

	public boolean
	isApdu()
	{
		return (ptrs[PTR_TARGET] == this);
	}

	public short
	rpos()
	{
		return (state[ST_RPOS]);
	}

	public short
	wpos()
	{
		return (state[ST_WPOS]);
	}

	public void
	jumpWpos(final short newpos)
	{
		if (newpos < state[ST_BEGIN] || newpos > state[ST_END]) {
			ISOException.throwIt(PivApplet.SW_BAD_REWRITE);
			return;
		}
		state[ST_WPOS] = newpos;
	}

	public void
	read(short bytes)
	{
		state[ST_RPOS] += bytes;
	}

	public void
	write(short bytes)
	{
		state[ST_WPOS] += bytes;
		if (state[ST_WPOS] < state[ST_BEGIN] ||
		    state[ST_WPOS] > state[ST_END]) {
			ISOException.throwIt(PivApplet.SW_WRITE_OVER_END);
			return;
		}
	}

	public short
	remaining()
	{
		return ((short)(state[ST_WPOS] - state[ST_RPOS]));
	}

	public short
	available()
	{
		return ((short)(state[ST_END] - state[ST_WPOS]));
	}

	public void
	reset()
	{
		state[ST_RPOS] = state[ST_BEGIN];
		state[ST_WPOS] = state[ST_BEGIN];
	}

	public void
	rewind()
	{
		state[ST_RPOS] = state[ST_BEGIN];
	}
}
