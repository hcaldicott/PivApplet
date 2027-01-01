# SPDX-License-Identifier: MPL-2.0
"""
New in-memory cards, which run the applet in Java inside this process. Nothing
here can access a card reader.
"""
from contextlib import contextmanager
from functools import cache
import os
from pathlib import Path
import threading

import jpype
from yubikit.core import TRANSPORT

AID = bytes.fromhex("A000000308000010000100")


def start_java():
    if not jpype.isJVMStarted():
        # JAVA_HOME is for building the applet, and is too old for this
        home = Path(os.environ["SIMULATOR_JAVA_HOME"])
        lib = next(p for p in home.glob("lib/**/libjvm.*")
                   if p.suffix in (".so", ".dylib"))
        # Each test makes a little garbage, and there's one of these for
        # each CPU, so a simple garbage collector is much faster.
        jpype.startJVM(str(lib), "-XX:+UseSerialGC", convertStrings=False)


def field(obj, name):
    """Find a private field, and let us use it."""
    found = obj.getClass().getDeclaredField(name)
    found.setAccessible(True)
    return found


def get(obj, name):
    return field(obj, name).get(obj)


class Applet:
    """One build of the applet, with its own copy of every Java class."""

    def __init__(self, *classpath):
        start_java()
        url = jpype.JClass("java.net.URL")
        urls = [url(f"file:{path}{'/' if Path(path).is_dir() else ''}")
                for path in (*classpath, os.environ["JCARDSIM_JAR"])]
        platform = jpype.JClass("java.lang.ClassLoader").getPlatformClassLoader()
        self.loader = jpype.JClass("java.net.URLClassLoader")(
            jpype.JArray(url)(urls), platform)
        self.java = cache(
            lambda name: jpype.JClass(name, loader=self.loader))

    def __getattr__(self, name):
        """One of the applet's own classes, such as applet.SGList."""
        if name.startswith("_"):
            raise AttributeError(name)
        return self.java(f"net.cooperi.pivapplet.{name}")


class Card:
    """
    A new card with the applet installed. It's also a connection for YubiKit,
    which chains short commands over NFC, and uses long ones over USB.
    """

    transport = TRANSPORT.NFC
    # Seconds, which is enough to make any key
    time_limit = 60

    def __init__(self, applet, ram=None):
        if ram is not None:
            applet.Ram.reset(ram)
        self.applet = applet
        java = applet.java
        self.runtime = java("com.licel.jcardsim.base.SimulatorRuntime")()
        self.sim = java("com.licel.jcardsim.base.Simulator")(self.runtime)
        self.aid = java("javacard.framework.AID")(AID, 0, len(AID))
        self.sim.installApplet(self.aid, applet.PivApplet.class_)
        self.before = None
        self.written = 0

    def send_and_receive(self, apdu):
        with self._watchdog():
            resp = bytes(self.sim.transmitCommand(bytes(apdu)))
        if self.before is not None:
            self._count_written()
        return resp[:-2], int.from_bytes(resp[-2:], "big")

    @contextmanager
    def _watchdog(self):
        """Stop a command which never ends, so that only its test fails."""
        thread = jpype.JClass("java.lang.Thread").currentThread()
        timed_out = threading.Event()

        def stop():
            timed_out.set()
            thread.stop()

        timer = threading.Timer(self.time_limit, stop)
        timer.daemon = True
        timer.start()
        try:
            yield
        except jpype.JException:
            if not timed_out.is_set():
                raise
        finally:
            timer.cancel()
        # The simulator may have turned being stopped into a status.
        assert not timed_out.is_set(), "the card stopped answering"

    def send(self, ins, p1, p2, data=b"", cla=0):
        """Send one short command, and return the reply and status."""
        return self.send_and_receive(
            bytes([cla, ins, p1, p2, len(data)]) + data)

    def select(self):
        assert self.sim.selectApplet(self.aid)

    def power_cycle(self):
        self.sim.reset()
        self.select()

    @property
    def instance(self):
        """The applet's own object, to look inside it."""
        runtime = self.applet.java("com.licel.jcardsim.base.SimulatorRuntime")
        method = runtime.class_.getDeclaredMethod(
            "getApplet", self.aid.getClass())
        method.setAccessible(True)
        return method.invoke(self.runtime, self.aid)

    def buffers(self):
        return get(get(self.instance, "bufmgr"), "buffers")

    def _flash(self):
        """What's in each buffer in flash, or None for those in RAM."""
        return [None if buf.isTransient else
                bytes(data.get(buf) or b"") for buf, data in self.watched]

    def _count_written(self):
        now = self._flash()
        for old, new in zip(self.before, now):
            if new and new != old:
                old = old or bytes(len(new))
                self.written += sum(a != b for a, b in zip(old, new))
        self.before = now

    @contextmanager
    def no_flash_writes(self, action):
        """
        Fail if any command changes a buffer in flash, which wears out. Count
        the bytes which change, as reused buffers hide new writes otherwise.
        """
        base = self.applet.BaseBuffer.class_.getDeclaredField("data")
        base.setAccessible(True)
        self.watched = [(buf, base) for buf in self.buffers()]
        self.before = self._flash()
        self.written = 0
        try:
            yield
        finally:
            self.before = None
        assert self.written == 0, f"{action} wrote to buffers in flash"
