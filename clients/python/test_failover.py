import socket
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


if __name__ == "__main__":
    unittest.main()
