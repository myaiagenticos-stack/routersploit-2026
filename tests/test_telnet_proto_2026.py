"""Unit tests for the stdlib socket-based Telnet client (2026 upgrade).

Covers routersploit/core/telnet/telnet_proto.py, the replacement for
stdlib telnetlib (removed in Python 3.13) / telnetlib3, against a local
socket server: IAC negotiation stripping/replies, subnegotiation skip,
escaped 0xFF, split IAC sequences, read_until/expect/write/read_some/
read_very_eager/close, attaching a pre-connected socket (shell.py), and
the TelnetCli login flow on top of it.  No network beyond 127.0.0.1.
"""

import io
import socket
import threading

try:
    import pytest
except ImportError:  # allow running with plain python3, no pytest
    import contextlib

    class _PytestStub:
        @staticmethod
        @contextlib.contextmanager
        def raises(exc):
            try:
                yield
            except exc:
                return
            raise AssertionError("did not raise {!r}".format(exc))

    pytest = _PytestStub()

import os as _os
import sys as _sys
_sys.path.insert(0, _os.path.dirname(_os.path.dirname(_os.path.abspath(__file__))))

from routersploit.core.telnet.telnet_proto import Telnet
from routersploit.core.telnet.telnet_client import TelnetCli

IAC = b"\xff"
WILL, WONT, DO, DONT = b"\xfb", b"\xfc", b"\xfd", b"\xfe"
SB, SE = b"\xfa", b"\xf0"
ECHO, SGA, TTYPE = b"\x01", b"\x03", b"\x18"


class ScriptedServer:
    """One-connection TCP server running a handler(conn) in a thread."""

    def __init__(self, handler):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.handler = handler
        self.received = b""
        self.error = None
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self):
        try:
            conn, _ = self.sock.accept()
            with conn:
                conn.settimeout(5)
                self.handler(self, conn)
        except Exception as err:  # surfaced via join()
            self.error = err
        finally:
            self.sock.close()

    def recv_exactly(self, conn, count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                break
            data += chunk
        self.received += data
        return data

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.thread.join(timeout=6)
        assert not self.thread.is_alive(), "server thread hung"
        assert self.error is None, "server error: {!r}".format(self.error)
        return False


def test_iac_negotiation_stripped_and_refused():
    def handler(server, conn):
        # WILL ECHO, DO SGA, WONT TTYPE (no reply expected), then prompt.
        conn.sendall(IAC + WILL + ECHO + IAC + DO + SGA
                     + IAC + WONT + TTYPE + b"login: ")
        # Expect exactly DONT ECHO + WONT SGA back, nothing for WONT.
        server.recv_exactly(conn, 6)
        conn.sendall(b"done\r\n")

    with ScriptedServer(handler) as server:
        tn = Telnet("127.0.0.1", server.port, timeout=5)
        assert tn.read_until(b"login: ", 5) == b"login: "
        assert tn.read_until(b"done\r\n", 5) == b"done\r\n"
        tn.close()
    assert server.received == IAC + DONT + ECHO + IAC + WONT + SGA


def test_subnegotiation_skipped_and_escaped_ff():
    def handler(server, conn):
        conn.sendall(b"a" + IAC + SB + TTYPE + b"\x00XTERM" + IAC + SE
                     + b"b" + IAC + IAC + b"c\r\n")

    with ScriptedServer(handler) as server:
        tn = Telnet("127.0.0.1", server.port, timeout=5)
        assert tn.read_until(b"\r\n", 5) == b"ab\xffc\r\n"
        tn.close()


def test_iac_split_across_packets():
    def handler(server, conn):
        conn.sendall(b"hel" + IAC)          # IAC alone at packet end
        conn.sendall(WILL)                    # command alone
        conn.sendall(ECHO + b"lo: ")         # option + data
        server.recv_exactly(conn, 3)          # DONT ECHO reply

    with ScriptedServer(handler) as server:
        tn = Telnet("127.0.0.1", server.port, timeout=5)
        assert tn.read_until(b"lo: ", 5) == b"hello: "
        tn.close()
    assert server.received == IAC + DONT + ECHO


def test_expect_write_and_read_some():
    def handler(server, conn):
        conn.sendall(IAC + WILL + ECHO + b"Username: ")
        server.recv_exactly(conn, 3)                      # DONT ECHO
        assert server.recv_exactly(conn, 7) == b"admin\r\n"
        conn.sendall(b"Password: ")
        assert server.recv_exactly(conn, 6) == b"a\xff\xffb\r\n"  # escaped
        conn.sendall(b"# ")

    with ScriptedServer(handler) as server:
        tn = Telnet("127.0.0.1", server.port, timeout=5)
        index, match, data = tn.expect([b"Login: ", b"Username: "], 5)
        assert (index, data) == (1, b"Username: ")
        assert match is not None
        tn.write(b"admin\r\n")
        assert tn.read_until(b"Password: ", 5) == b"Password: "
        tn.write(b"a\xffb\r\n", 5)   # extra timeout arg: telnet_client style
        assert tn.read_some() == b"# "
        tn.close()


def test_expect_timeout_returns_minus_one():
    def handler(server, conn):
        conn.sendall(b"banner without prompt")
        server.recv_exactly(conn, 1)  # wait for client to give up/close

    with ScriptedServer(handler) as server:
        tn = Telnet("127.0.0.1", server.port, timeout=5)
        index, match, data = tn.expect([b"login: "], 0.5)
        assert (index, match) == (-1, None)
        assert data == b"banner without prompt"
        tn.write(b"x")
        tn.close()


def test_read_very_eager_and_eof():
    def handler(server, conn):
        conn.sendall(b"one")
        server.recv_exactly(conn, 1)
        conn.sendall(b"two")
        # then close (handler returns)

    with ScriptedServer(handler) as server:
        tn = Telnet("127.0.0.1", server.port, timeout=5)
        assert tn.read_until(b"one", 5) == b"one"
        assert tn.read_very_eager() == b""   # nothing sent yet
        tn.write(b"x")
        assert tn.read_all() == b"two"
        with pytest.raises(EOFError):
            tn.read_some()
        tn.close()
        tn.close()  # idempotent


def test_attach_preconnected_socket_like_shell():
    # core/exploit/shell.py: t = Telnet(); t.sock = accepted_socket
    client, peer = socket.socketpair()
    try:
        tn = Telnet()
        tn.sock = client
        assert tn.get_socket() is client
        peer.sendall(IAC + DO + ECHO + b"shell$ ")
        assert tn.read_until(b"$ ", 5) == b"shell$ "
        assert peer.recv(3) == IAC + WONT + ECHO
        tn.write(b"id\r\n")
        assert peer.recv(4) == b"id\r\n"
        tn.close()
    finally:
        peer.close()


def test_interact_bridges_streams():
    client, peer = socket.socketpair()
    try:
        tn = Telnet()
        tn.sock = client
        peer.sendall(b"hi\r\n")
        stdout = io.BytesIO()
        # BytesIO has no fileno(); give interact a real pipe instead.
        import os
        read_fd, write_fd = os.pipe()
        os.write(write_fd, b"echo ok\r\n")
        os.close(write_fd)
        with os.fdopen(read_fd, "rb") as pipe_in:
            tn._interact(pipe_in, stdout)
        assert stdout.getvalue() == b"hi\r\n"
        assert peer.recv(9) == b"echo ok\r\n"
        tn.close()
    finally:
        peer.close()


def test_telnetcli_login_flow():
    def handler(server, conn):
        conn.sendall(IAC + WILL + ECHO + b"login: ")
        server.recv_exactly(conn, 3)                       # DONT ECHO
        assert server.recv_exactly(conn, 7) == b"admin\r\n"
        conn.sendall(b"Password: ")
        assert server.recv_exactly(conn, 8) == b"secret\r\n"
        assert server.recv_exactly(conn, 2) == b"\r\n"
        conn.sendall(b"Welcome\r\n# ")

    with ScriptedServer(handler) as server:
        cli = TelnetCli("127.0.0.1", server.port, verbosity=False)
        assert cli.login("admin", "secret") is True
        # str coercion used by some modules despite bytes annotations
        cli.write("id\r\n")
        assert cli.close() is True


def test_telnetcli_test_connect_and_refused():
    def handler(server, conn):
        conn.sendall(b"login: ")
        server.recv_exactly(conn, 1)  # client closes after prompt

    with ScriptedServer(handler) as server:
        assert TelnetCli("127.0.0.1", server.port).test_connect() is True

    # Nothing listening: connect() reports False instead of raising.
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    dead_port = sock.getsockname()[1]
    sock.close()
    assert TelnetCli("127.0.0.1", dead_port).connect() is False


if __name__ == "__main__":
    # Plain-python runner for environments without pytest.
    import sys
    import traceback

    failures = 0
    for name, func in sorted(globals().items()):
        if name.startswith("test_") and callable(func):
            try:
                func()
                print("PASS", name)
            except Exception:
                failures += 1
                print("FAIL", name)
                traceback.print_exc()
    sys.exit(1 if failures else 0)
