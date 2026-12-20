import socket
import ssl
import struct
import threading
import time
import unittest
from unittest import mock

import rustsql


class TestPythonFailover(unittest.TestCase):
    def test_keyboard_interrupt_is_not_swallowed_by_failover(self):
        attempts = []

        def fake_create_connection(addr, timeout=None):
            attempts.append(addr)
            if len(attempts) == 1:
                raise KeyboardInterrupt("user cancelled")
            raise OSError("should never reach endpoint 2")

        with mock.patch.object(socket, "create_connection", side_effect=fake_create_connection):
            with self.assertRaises(KeyboardInterrupt):
                rustsql.connect("rustsql://root:root@10.0.0.1:6330,10.0.0.2:6330/default")
        self.assertEqual(len(attempts), 1, "KeyboardInterrupt must abort failover immediately")

    def test_missing_ca_pem_fails_fast_before_dialing_endpoints(self):
        attempts = []

        def fake_create_connection(addr, timeout=None):
            attempts.append(addr)
            raise OSError("should not dial before validating ca_pem")

        with mock.patch.object(socket, "create_connection", side_effect=fake_create_connection):
            with self.assertRaises((FileNotFoundError, OSError, rustsql.DatabaseError)):
                rustsql.connect(
                    "rustsql://root:root@10.0.0.1:6330,10.0.0.2:6330/default"
                    "?tls=require&ca_pem=/nonexistent/rustsql_missing_ca.pem"
                )
        self.assertEqual(len(attempts), 0, "invalid ca_pem must fail before dialing any endpoint")

    def test_tls_prefer_timeout_does_not_downgrade_to_plaintext_and_fails_over(self):
        dialed = []

        class FakeSock:
            def setsockopt(self, *args, **kwargs):
                pass

            def close(self):
                pass

        class FakeCtx:
            minimum_version = None
            check_hostname = True
            verify_mode = None

            def wrap_socket(self, sock, server_hostname=None):
                raise socket.timeout("TLS handshake timed out")

        def fake_create_connection(addr, timeout=None):
            dialed.append(addr)
            return FakeSock()

        with (
            mock.patch.object(socket, "create_connection", side_effect=fake_create_connection),
            mock.patch.object(ssl, "create_default_context", return_value=FakeCtx()),
        ):
            with self.assertRaises(TimeoutError):
                rustsql.connect(
                    "rustsql://root:root@10.0.0.1:6330,10.0.0.2:6330/default?tls=prefer"
                )

        # Must dial each endpoint AT MOST ONCE (never downgrade to a 2nd plaintext socket on the same host),
        # and still fail over from endpoint 1 to endpoint 2.
        self.assertEqual(
            dialed,
            [("10.0.0.1", 6330), ("10.0.0.2", 6330)],
            f"tls=prefer timeout must neither downgrade to plaintext nor abort failover: {dialed}",
        )

    def test_cursor_execute_and_executemany_do_not_begin_tx_on_invalid_params_or_empty(self):
        import threading
        from rustsql.client import Connection
        from rustsql.cursor import Cursor
        from rustsql.wire import MSG_CLOSE_STMT, MSG_ERROR, MSG_PREPARE, MSG_PREPARE_OK, _pack_str

        conn = Connection.__new__(Connection)
        conn.is_remote = True
        conn._closed = False
        conn._broken = False
        conn._trace_callback = None
        conn._lock = threading.RLock()
        conn._engine_hint = 0
        conn._sock = object()
        conn.row_factory = None
        begin_calls = []
        sent_frames = []
        replies = []
        conn._maybe_implicit_begin = lambda sql: begin_calls.append(sql)
        conn._check_open = lambda: None
        conn._write_frame = lambda mt, flags, payload: sent_frames.append((mt, payload))
        conn._read_frame = lambda: replies.pop(0)
        conn._raise_error = lambda payload: (_ for _ in ()).throw(rustsql.OperationalError("prepare failed"))
        conn._mark_broken = lambda: setattr(conn, "_broken", True)

        cur = Cursor(conn)
        with self.assertRaises((rustsql.InterfaceError, rustsql.ProgrammingError, TypeError)):
            cur.execute("INSERT INTO t VALUES (?)", (object(),))
        self.assertEqual(begin_calls, [], "execute() must validate/pack params before implicit BEGIN")

        # 1. executemany() with invalid SQL: MSG_PREPARE fails -> no dangling implicit BEGIN!
        replies.append((MSG_ERROR, 0, struct.pack(">Ii", 1001, 1) + _pack_str("no such table: missing")))
        with self.assertRaises(rustsql.OperationalError):
            cur.executemany("INSERT INTO missing VALUES (?)", [(1,)])
        self.assertEqual(begin_calls, [], "executemany() must prepare before implicit BEGIN")

        # 2. executemany() with empty sequence still prepares & closes stmt, without opening BEGIN.
        sent_frames.clear()
        replies.append((MSG_PREPARE_OK, 0, struct.pack(">II", 7, 1)))
        cur.executemany("INSERT INTO t VALUES (?)", [])
        self.assertEqual(begin_calls, [], "empty executemany() must not open an implicit BEGIN transaction")
        self.assertEqual([mt for mt, _ in sent_frames], [MSG_PREPARE, MSG_CLOSE_STMT])

        # 3. executemany() with invalid first param closes stmt cleanly and does not open BEGIN.
        sent_frames.clear()
        replies.append((MSG_PREPARE_OK, 0, struct.pack(">II", 8, 1)))
        with self.assertRaises((rustsql.InterfaceError, rustsql.ProgrammingError, TypeError)):
            cur.executemany("INSERT INTO t VALUES (?)", [(object(),)])
        self.assertEqual(begin_calls, [], "executemany() must pack first param before implicit BEGIN")
        self.assertEqual([mt for mt, _ in sent_frames], [MSG_PREPARE, MSG_CLOSE_STMT])

    def test_tls_prefer_does_not_downgrade_on_tls_fatal_alert(self):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("127.0.0.1", 0))
        port = srv.getsockname()[1]
        srv.listen(4)
        srv.settimeout(0.5)
        accepts = []

        def run():
            deadline = time.monotonic() + 1.0
            while time.monotonic() < deadline and len(accepts) < 2:
                try:
                    c, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                accepts.append(1)
                try:
                    c.recv(5)
                    # TLS 1.2 fatal handshake_failure alert
                    c.sendall(b"\x15\x03\x03\x00\x02\x02\x28")
                except OSError:
                    pass
                finally:
                    c.close()

        t = threading.Thread(target=run, daemon=True)
        t.start()
        try:
            with self.assertRaises(Exception):
                rustsql.connect(f"rustsql://root:root@127.0.0.1:{port}/default?tls=prefer&timeout_ms=1000")
            time.sleep(0.1)
            self.assertEqual(len(accepts), 1, f"tls=prefer downgraded on TLS fatal alert (accepts={len(accepts)})")
        finally:
            srv.close()
            t.join(timeout=2.0)


if __name__ == "__main__":
    unittest.main()
