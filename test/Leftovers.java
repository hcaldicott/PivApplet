/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

import com.licel.jcardsim.base.Simulator;
import com.licel.jcardsim.base.SimulatorRuntime;
import java.lang.reflect.Field;
import java.lang.reflect.Method;
import java.util.Arrays;
import javacard.framework.AID;
import net.cooperi.pivapplet.BaseBuffer;
import net.cooperi.pivapplet.BufferManager;
import net.cooperi.pivapplet.PivApplet;
import net.cooperi.pivapplet.SGList;

/*
 * Interrupt a key import, then look for the key in persistent memory. Runs in
 * the simulator only. No PC/SC access.
 */
public class Leftovers {
    static final byte[] AID_BYTES = {
        (byte) 0xA0, 0, 0, 3, 8, 0, 0, 0x10, 0, 1, 0};
    static final byte[] KEY = new byte[200];

    static Simulator sim;
    static AID aid;
    static PivApplet applet;
    static byte[][] chunks;
    static int failed = 0;

    static Field field(Class<?> cls, String name) throws Exception {
        Field f = cls.getDeclaredField(name);
        f.setAccessible(true);
        return f;
    }

    static Object get(Object obj, String name) throws Exception {
        return field(obj.getClass(), name).get(obj);
    }

    static boolean keyInFlash() {
        byte[] part = Arrays.copyOf(KEY, 16);
        for (byte[] data : chunks)
            for (int i = 0; i + 16 <= data.length; ++i)
                if (Arrays.equals(part, Arrays.copyOfRange(data, i, i + 16)))
                    return true;
        return false;
    }

    static void check(String name, boolean ok) {
        System.out.println((ok ? "PASS " : "FAIL ") + name);
        if (!ok)
            ++failed;
    }

    static int send(int cla) {
        byte[] apdu = new byte[5 + KEY.length];
        apdu[0] = (byte) cla;
        apdu[1] = (byte) 0xFE;  // IMPORT ASYMMETRIC
        apdu[2] = 0x11;
        apdu[3] = (byte) 0x9A;
        apdu[4] = (byte) KEY.length;
        System.arraycopy(KEY, 0, apdu, 5, KEY.length);
        byte[] resp = sim.transmitCommand(apdu);
        return (resp[resp.length - 2] & 0xff) << 8
            | resp[resp.length - 1] & 0xff;
    }

    /* Send the first part of a key, with no RAM available for buffers. */
    static void startImport() throws Exception {
        if (!sim.selectApplet(aid))
            throw new Exception("select failed");
        BaseBuffer[] bufs = (BaseBuffer[]) get(get(applet, "bufmgr"), "buffers");
        chunks = new byte[bufs.length][];
        for (int i = 0; i < bufs.length; ++i) {
            chunks[i] = new byte[1024];
            field(BaseBuffer.class, "data").set(bufs[i], chunks[i]);
            bufs[i].isTransient = false;
            bufs[i].offsetStep = 64;
        }
        boolean[] flags = (boolean[]) get(applet, "flags");
        flags[field(PivApplet.class, "F_ADMIN").getByte(null)] = true;
        if (send(0x10) != 0x9000 || !keyInFlash())
            throw new Exception("key isn't in persistent memory to begin with");
    }

    public static void main(String[] args) throws Exception {
        for (int i = 0; i < KEY.length; ++i)
            KEY[i] = (byte) (i * 7 + 3);
        SimulatorRuntime runtime = new SimulatorRuntime();
        sim = new Simulator(runtime);
        aid = new AID(AID_BYTES, (short) 0, (byte) AID_BYTES.length);
        sim.installApplet(aid, PivApplet.class);
        Method m = SimulatorRuntime.class.getDeclaredMethod("getApplet", AID.class);
        m.setAccessible(true);
        applet = (PivApplet) m.invoke(runtime, aid);

        startImport();
        sim.reset();
        sim.selectApplet(aid);
        check("key wiped after power loss", !keyInFlash());

        startImport();
        sim.selectApplet(aid);
        check("key wiped after selecting again", !keyInFlash());

        /* Dropping a chunk must wipe it, as we can't find it again later. */
        startImport();
        ((SGList) get(applet, "incoming")).resetAndFree();
        ((BufferManager) get(applet, "bufmgr")).cullNonTransient();
        sim.selectApplet(aid);
        check("key wiped when its buffer is dropped", !keyInFlash());

        startImport();
        send(0);
        check("key wiped after a failed import", !keyInFlash());

        if (failed > 0)
            System.exit(1);
    }
}
