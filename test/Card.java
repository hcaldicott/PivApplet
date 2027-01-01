/*
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/.
 */

import com.licel.jcardsim.base.Simulator;
import javacard.framework.AID;
import net.cooperi.pivapplet.PivApplet;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.util.HexFormat;

/* Line-oriented bridge to a new in-memory card. No PC/SC access. */
public class Card {
    public static void main(String[] args) throws Exception {
        Simulator sim = new Simulator();
        byte[] aidBytes = HexFormat.of().parseHex("A000000308000010000100");
        AID aid = new AID(aidBytes, (short) 0, (byte) aidBytes.length);
        sim.installApplet(aid, PivApplet.class);
        BufferedReader in = new BufferedReader(new InputStreamReader(System.in));
        String line;
        while ((line = in.readLine()) != null) {
            byte[] response = sim.transmitCommand(HexFormat.of().parseHex(line));
            System.out.println("REPLY " + HexFormat.of().formatHex(response));
        }
    }
}
