/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

import javacard.framework.ISOException;
import net.cooperi.pivapplet.BaseBuffer;
import net.cooperi.pivapplet.BufferManager;
import net.cooperi.pivapplet.SGList;
import net.cooperi.pivapplet.TransientBuffer;

/* Exercise the buffer classes directly in the simulator. No PC/SC access. */
public class Buffers {
    static int failed = 0;

    static void check(String name, boolean ok) {
        System.out.println((ok ? "PASS " : "FAIL ") + name);
        if (!ok)
            ++failed;
    }

    /* Pointing a buffer elsewhere must give back the chunk it owned. */
    static void repoint() {
        BufferManager mgr = new BufferManager();
        TransientBuffer a = new TransientBuffer(), b = new TransientBuffer();
        mgr.alloc((short) 64, a);
        a.setBuffer(new byte[64], (short) 0, (short) 64);
        mgr.alloc((short) 64, b);
        check("chunk released by setBuffer", b.offset() == 0);
        b.setApdu((short) 0, (short) 64);
        a.free();
        mgr.alloc((short) 64, a);
        check("chunk released by setApdu", a.offset() == 0);
    }

    /* Allocating into a slice must not hand back the slice's memory. */
    static void reuse() {
        BufferManager mgr = new BufferManager();
        TransientBuffer a = new TransientBuffer();
        byte[] other = new byte[64];
        a.setBuffer(other, (short) 0, (short) 64);
        mgr.alloc((short) 32, a);
        check("slice not reused by alloc",
            a.data() != other && a.parent() != null);
    }

    /* A reserve which fits in the current chunk must stay there. */
    static void reserve() {
        SGList list = new SGList(new BufferManager());
        TransientBuffer into = new TransientBuffer();
        short half = (short) (BaseBuffer.RAM_ALLOC_SIZE / 2);
        list.write(new byte[half], (short) 0, half);
        list.startReserve((short) 40, into);
        check("reserve stays in current chunk", list.wPtrBuf() == 0);
    }

    /* A full list must fail cleanly and be usable again after a reset. */
    static void full(boolean reserve) {
        SGList list = new SGList(new BufferManager());
        TransientBuffer into = new TransientBuffer();
        byte[] data = new byte[16];
        String name = "full list, " + (reserve ? "reserve" : "write");
        try {
            for (int i = 0; i < 4096; ++i) {
                if (reserve) {
                    list.startReserve((short) 16, into);
                    list.endReserve((short) 16);
                } else {
                    list.write(data, (short) 0, (short) 16);
                }
            }
            check(name, false);
        } catch (ISOException ex) {
            try {
                list.reset();
                list.write(data, (short) 0, (short) 16);
                check(name, list.available() == 16);
            } catch (ArrayIndexOutOfBoundsException ex2) {
                check(name + " then reset", false);
            }
        } catch (ArrayIndexOutOfBoundsException ex) {
            check(name, false);
        }
    }

    public static void main(String[] args) {
        repoint();
        reuse();
        reserve();
        full(false);
        full(true);
        if (failed > 0)
            System.exit(1);
    }
}
