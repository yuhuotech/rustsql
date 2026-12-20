import socket
import ssl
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

        conn = Connection.__new__(Connection)
        conn.is_remote = True
        conn._closed = False
        conn._broken = False
        conn._trace_callback = None
        conn._lock = threading.RLock()
        conn._engine_hint = 0
        conn._sock = None
        conn.row_factory = None
        begin_calls = []
        conn._maybe_implicit_begin = lambda sql: begin_calls.append(sql)
        conn._check_open = lambda: None

        cur = Cursor(conn)
        with self.assertRaises((rustsql.InterfaceError, rustsql.ProgrammingError, TypeError)):
            cur.execute("INSERT INTO t VALUES (?)", (object(),))
        self.assertEqual(begin_calls, [], "execute() must validate/pack params before implicit BEGIN")

        with self.assertRaises((rustsql.InterfaceError, rustsql.ProgrammingError, TypeError)):
            cur.executemany("INSERT INTO t VALUES (?)", [(object(),)])
        self.assertEqual(begin_calls, [], "executemany() must pack first param before implicit BEGIN")

        cur.executemany("INSERT INTO t VALUES (?)", [])
        self.assertEqual(begin_calls, [], "empty executemany() must not open an implicit BEGIN transaction")


if __name__ == "__main__":
    unittest.main()
