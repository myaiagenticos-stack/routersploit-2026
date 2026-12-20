"""Minimal stdlib socket-based Telnet client (RFC 854 subset).

Replacement for the stdlib ``telnetlib`` module, which was deprecated in
Python 3.11 and removed in Python 3.13 (PEP 594), and for the third-party
``telnetlib3`` fallback this project previously relied on.  Only the
standard library is used, so this works unchanged on Python 3.11-3.13+.

Scope is deliberately small -- exactly the surface RouterSploit uses,
mirroring the corresponding ``telnetlib.Telnet`` semantics:

* ``Telnet(host, port, timeout=...)`` / ``open()`` / ``close()``
* ``read_until(match, timeout)``, ``expect(patterns, timeout)``
* ``write(buffer)`` (an extra optional ``timeout`` argument is accepted,
  because ``core/telnet/telnet_client.py`` historically passed one)
* ``read_some()``, ``read_eager()``, ``read_very_eager()``,
  ``read_lazy()``, ``read_very_lazy()``, ``read_all()``
* ``get_socket()``, assignable ``.sock`` attribute (``core/exploit/shell.py``
  attaches an already-accepted socket for bind/reverse shells)
* ``interact()`` / ``mt_interact()``

Protocol handling: IAC command sequences are stripped from the data
stream wherever they occur (including split across ``recv()`` calls).
Negotiation is refused, which is valid for every option and avoids
negotiation loops: ``IAC WILL <opt>`` is answered ``IAC DONT <opt>`` and
``IAC DO <opt>`` is answered ``IAC WONT <opt>``; ``WONT``/``DONT`` get no
reply.  Subnegotiations (``IAC SB ... IAC SE``) are skipped.  A literal
0xFF byte in the data stream is ``IAC IAC`` on the wire in both
directions, as in RFC 854.

One deliberate divergence from stdlib ``telnetlib``: when a read method
is called without a timeout, the timeout given to the constructor /
``open()`` (if any) bounds the wait instead of blocking forever.  Every
RouterSploit caller passes an explicit timeout anyway; this only turns
a potential infinite hang into a bounded one.

Copyright: part of RouterSploit Framework by Threat9, BSD-3-Clause.
See the LICENSE file in the project root.
"""

import re
import select
import socket
import sys
import time

__all__ = [
    "Telnet",
    "IAC", "DONT", "DO", "WONT", "WILL", "SE", "NOP", "GA", "SB",
]

# Telnet command bytes (RFC 854), exposed as bytes like stdlib telnetlib.
IAC = b"\xff"   # Interpret As Command
DONT = b"\xfe"
DO = b"\xfd"
WONT = b"\xfc"
WILL = b"\xfb"
SE = b"\xf0"    # end of subnegotiation
NOP = b"\xf1"
GA = b"\xf9"    # go ahead
SB = b"\xfa"    # subnegotiation begin

_IAC = 0xFF
_SE = 0xF0
_SB = 0xFA
_WILL = 0xFB
_WONT = 0xFC
_DO = 0xFD
_DONT = 0xFE

# Parser states.
_DATA, _IN_IAC, _IN_NEG, _IN_SB, _IN_SB_IAC = range(5)

_RECV_SIZE = 4096


class Telnet:
    """Telnet client connection; see module docstring for the API subset."""

    def __init__(self, host=None, port=0, timeout=None):
        self._sock = None
        self._timeout = timeout
        self._buffer = bytearray()   # cleaned data not yet consumed
        self._state = _DATA
        self._neg_cmd = None         # WILL/WONT/DO/DONT awaiting its option
        self._eof = False
        self.debuglevel = 0
        if host is not None:
            self.open(host, port, timeout)

    # -- socket plumbing -------------------------------------------------

    @property
    def sock(self):
        return self._sock

    @sock.setter
    def sock(self, value):
        # shell.py attaches an accepted/connected socket directly.
        self._sock = value
        self._buffer = bytearray()
        self._state = _DATA
        self._neg_cmd = None
        self._eof = False

    def get_socket(self):
        """Return the underlying socket (or None if not connected)."""
        return self._sock

    def fileno(self):
        return self._sock.fileno() if self._sock is not None else -1

    def set_debuglevel(self, debuglevel):
        self.debuglevel = debuglevel

    def open(self, host, port=0, timeout=None):
        """Connect to ``host``:``port`` (default Telnet port 23)."""
        if timeout is not None:
            self._timeout = timeout
        self.sock = socket.create_connection(
            (host, port or 23), timeout=self._timeout
        )

    def close(self):
        """Close the connection; safe to call repeatedly / when unopened."""
        sock, self._sock = self._sock, None
        self._eof = True
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass

    def __enter__(self):
        return self

    def __exit__(self, *exc_info):
        self.close()
        return False

    # -- IAC parsing ------------------------------------------------------

    def _feed(self, chunk):
        """Strip IAC sequences from ``chunk``; return (clean, replies)."""
        clean = bytearray()
        replies = bytearray()
        for byte in chunk:
            if self._state == _DATA:
                if byte == _IAC:
                    self._state = _IN_IAC
                else:
                    clean.append(byte)
            elif self._state == _IN_IAC:
                if byte == _IAC:
                    clean.append(_IAC)          # escaped literal 0xFF
                    self._state = _DATA
                elif byte in (_WILL, _WONT, _DO, _DONT):
                    self._neg_cmd = byte
                    self._state = _IN_NEG
                elif byte == _SB:
                    self._state = _IN_SB
                else:
                    self._state = _DATA         # 2-byte command: NOP, GA, ...
            elif self._state == _IN_NEG:
                # Refuse everything: WILL -> DONT, DO -> WONT.  WONT/DONT
                # are acknowledgements and must not be answered (loops).
                if self._neg_cmd == _WILL:
                    replies += bytes((_IAC, _DONT, byte))
                elif self._neg_cmd == _DO:
                    replies += bytes((_IAC, _WONT, byte))
                self._neg_cmd = None
                self._state = _DATA
            elif self._state == _IN_SB:
                if byte == _IAC:
                    self._state = _IN_SB_IAC
                # else: subnegotiation payload, skipped
            elif self._state == _IN_SB_IAC:
                # IAC SE ends it; IAC IAC is an escaped byte inside it;
                # anything else is malformed -- resync as if it ended.
                self._state = _IN_SB if byte == _IAC else _DATA
        return bytes(clean), bytes(replies)

    def _recv_more(self, deadline):
        """Recv once, append cleaned data to the buffer.

        Returns True if data (or an IAC-only chunk) arrived, False on
        timeout.  Sets ``self._eof`` when the peer closes.
        """
        if self._eof or self._sock is None:
            self._eof = True
            return False
        wait = None
        if deadline is not None:
            wait = deadline - time.monotonic()
            if wait <= 0:
                return False
        ready, _, _ = select.select([self._sock], [], [], wait)
        if not ready:
            return False
        try:
            chunk = self._sock.recv(_RECV_SIZE)
        except (BlockingIOError, InterruptedError):
            return False
        except OSError:
            self._eof = True
            return False
        if not chunk:
            self._eof = True
            return False
        clean, replies = self._feed(chunk)
        if replies:
            try:
                self._sock.sendall(replies)
            except OSError:
                self._eof = True
        self._buffer += clean
        return True

    def _deadline(self, timeout):
        if timeout is None:
            timeout = self._timeout
        if timeout is None:
            return None
        return time.monotonic() + timeout

    def _take(self, count=None):
        if count is None:
            count = len(self._buffer)
        data = bytes(self._buffer[:count])
        del self._buffer[:count]
        return data

    # -- reading ----------------------------------------------------------

    def read_until(self, match, timeout=None):
        """Read until ``match`` (bytes) is seen, timeout, or EOF.

        Returns everything read, including ``match`` when found; on
        timeout/EOF returns whatever was accumulated (possibly b"").
        """
        if isinstance(match, str):
            match = match.encode()
        deadline = self._deadline(timeout)
        while True:
            index = self._buffer.find(match)
            if index >= 0:
                return self._take(index + len(match))
            if self._eof:
                return self._take()
            if not self._recv_more(deadline):
                # Timed out -- unless the deadline is unbounded and the
                # peer simply has not sent yet, in which case recv_more
                # only returns False on EOF (handled above).
                if deadline is not None and time.monotonic() >= deadline:
                    return self._take()
                if self._eof:
                    return self._take()

    def expect(self, patterns, timeout=None):
        """Wait for one of ``patterns`` (bytes regexes, as in telnetlib).

        Returns ``(index, match_object, data)``; on timeout/EOF returns
        ``(-1, None, data_read_so_far)``.
        """
        compiled = []
        for pattern in patterns:
            if hasattr(pattern, "search"):
                compiled.append(pattern)
            else:
                if isinstance(pattern, str):
                    pattern = pattern.encode()
                compiled.append(re.compile(pattern))
        deadline = self._deadline(timeout)
        while True:
            for index, pattern in enumerate(compiled):
                match = pattern.search(bytes(self._buffer))
                if match:
                    return index, match, self._take(match.end())
            if self._eof:
                return -1, None, self._take()
            if not self._recv_more(deadline):
                if deadline is not None and time.monotonic() >= deadline:
                    return -1, None, self._take()
                if self._eof:
                    return -1, None, self._take()

    def read_some(self):
        """Read at least some data, blocking; EOFError if closed empty."""
        deadline = self._deadline(None)
        while not self._buffer:
            if self._eof:
                raise EOFError("telnet connection closed")
            if not self._recv_more(deadline):
                if self._eof:
                    raise EOFError("telnet connection closed")
                if deadline is not None and time.monotonic() >= deadline:
                    raise socket.timeout("telnet read timed out")
        return self._take()

    def read_very_eager(self):
        """Return all data available without blocking (may be b"")."""
        while not self._eof and self._sock is not None:
            ready, _, _ = select.select([self._sock], [], [], 0)
            if not ready:
                break
            # select() says data is ready, so this recv will not block.
            if not self._recv_more(None):
                break
        if not self._buffer and self._eof:
            raise EOFError("telnet connection closed")
        return self._take()

    # telnetlib parity aliases with the same non-blocking/best-effort spirit.
    def read_eager(self):
        try:
            return self.read_very_eager()
        except EOFError:
            return b""

    def read_very_lazy(self):
        if self._buffer:
            return self._take()
        return self.read_eager()

    def read_lazy(self):
        return self.read_very_lazy()

    def read_all(self):
        """Read until EOF (bounded by the connection timeout if set)."""
        deadline = self._deadline(None)
        while not self._eof:
            if not self._recv_more(deadline):
                break
        return self._take()

    # -- writing ----------------------------------------------------------

    def write(self, buffer, timeout=None):
        """Send ``buffer`` (bytes; str is encoded), escaping literal 0xFF.

        The optional ``timeout`` is accepted for compatibility with
        existing RouterSploit call sites; stdlib telnetlib took none.
        """
        if self._sock is None:
            raise OSError("telnet connection is not open")
        if isinstance(buffer, str):
            buffer = buffer.encode()
        data = bytes(buffer).replace(IAC, IAC + IAC)
        if timeout is None:
            self._sock.sendall(data)
        else:
            previous = self._sock.gettimeout()
            try:
                self._sock.settimeout(timeout)
                self._sock.sendall(data)
            finally:
                self._sock.settimeout(previous)

    # -- interactive --------------------------------------------------------

    def interact(self):
        """Bridge stdin/stdout to the connection until either side closes."""
        stdin = getattr(sys.stdin, "buffer", sys.stdin)
        stdout = getattr(sys.stdout, "buffer", sys.stdout)
        self._interact(stdin, stdout)

    def mt_interact(self):
        # Single-threaded select loop; no thread needed for our use.
        self.interact()

    def _interact(self, stdin, stdout):
        if self._sock is None:
            raise OSError("telnet connection is not open")
        # Flush anything already buffered from earlier reads first.
        if self._buffer:
            stdout.write(self._take())
            stdout.flush()
        in_fd = stdin.fileno() if hasattr(stdin, "fileno") else None
        watch = [self._sock] + ([in_fd] if in_fd is not None else [])
        while not self._eof:
            ready, _, _ = select.select(watch, [], [])
            if self._sock in ready:
                if not self._recv_more(None):
                    break
                if self._buffer:
                    stdout.write(self._take())
                    stdout.flush()
            if in_fd is not None and in_fd in ready:
                try:
                    data = stdin.read1(4096) if hasattr(stdin, "read1") \
                        else stdin.read(4096)
                except (OSError, ValueError):
                    break
                if not data:
                    break
                if isinstance(data, str):
                    data = data.encode()
                try:
                    self.write(data)
                except OSError:
                    break
