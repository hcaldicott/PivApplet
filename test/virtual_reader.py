# SPDX-License-Identifier: MPL-2.0
"""
Put an in-memory card in a virtual card reader, so that other programs can use
it. That's vsmartcard's "Virtual PCD", run by a pcscd which this starts itself,
and only in the container which run.sh uses.
"""
from contextlib import contextmanager
import socket
import subprocess
import threading
import time

from smartcard import scard

PORT = 0x8C7B
POWER_OFF, POWER_ON, RESET, GET_ATR = 0, 1, 2, 4
# T=1, with no historical bytes
ATR = bytes.fromhex("3B80800101")



class Reader:
    """
    The first of pcscd's virtual readers. It uses a fixed port and socket, so
    there can only be one at a time.
    """

    name = "Virtual PCD 00 00"

    def __enter__(self):
        """Run our own pcscd, which has nothing but virtual readers."""
        self.pcscd = subprocess.Popen(
            ["pcscd", "--foreground", "--disable-polkit"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return self

    def __exit__(self, *args):
        self.pcscd.terminate()
        self.pcscd.wait()

    def connect(self, timeout=10):
        """pcscd listens for a virtual card once it's ready."""
        end = time.monotonic() + timeout
        while True:
            try:
                return socket.create_connection(("127.0.0.1", PORT))
            except ConnectionRefusedError:
                if time.monotonic() > end or self.pcscd.poll() is not None:
                    raise
                time.sleep(0.05)

    @contextmanager
    def inserted(self, card):
        """Put a card in the reader, and take it out again at the end."""
        with self.connect() as sock:
            thread = threading.Thread(
                target=serve, args=(sock, card), daemon=True)
            thread.start()
            try:
                self.wait_for_card(True)
                yield
            finally:
                sock.shutdown(socket.SHUT_RDWR)
                thread.join()
                self.wait_for_card(False)

    def wait_for_card(self, present, timeout=10):
        """pcscd only looks for changes a few times a second."""
        end = time.monotonic() + timeout
        result, context = scard.SCardEstablishContext(scard.SCARD_SCOPE_SYSTEM)
        assert result == scard.SCARD_S_SUCCESS
        try:
            while True:
                result, states = scard.SCardGetStatusChange(
                    context, 0, [(self.name, scard.SCARD_STATE_UNAWARE)])
                if result == scard.SCARD_S_SUCCESS and present == bool(
                        states[0][1] & scard.SCARD_STATE_PRESENT):
                    return
                assert time.monotonic() < end, "pcscd didn't notice the card"
                time.sleep(0.02)
        finally:
            scard.SCardReleaseContext(context)


def receive(sock, size):
    data = b""
    while len(data) < size:
        # vpcd sends each length on its own, and then waits for this.
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_QUICKACK, 1)
        part = sock.recv(size - len(data))
        if not part:
            raise EOFError
        data += part
    return data


def simplify(apdu):
    """Avoid what real cards can do, but jCardSim can't."""
    if len(apdu) == 5 + 255 + 1 and apdu[4] == 255:
        # It has no room for the last byte, which only says to expect a reply.
        return apdu[:-1]
    if apdu[1] == 0xA4 and apdu[4:6] == b"\0\0":
        # It doesn't see which applet an extended length SELECT is for.
        return apdu[:4] + apdu[6:7 + apdu[6]] + b"\0"
    return apdu


def serve(sock, card):
    """Answer the reader until it goes away."""
    try:
        while True:
            body = receive(sock, int.from_bytes(receive(sock, 2), "big"))
            if body in (bytes([POWER_ON]), bytes([RESET])):
                card.sim.reset()
                continue
            if body == bytes([POWER_OFF]):
                continue
            if body == bytes([GET_ATR]):
                reply = ATR
            else:
                data, status = card.send_and_receive(simplify(body))
                reply = data + status.to_bytes(2, "big")
            sock.sendall(len(reply).to_bytes(2, "big") + reply)
    except (EOFError, OSError):
        pass
