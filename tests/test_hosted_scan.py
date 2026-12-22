"""Offline tests for the hosted scanner's outbound connection policy."""

import os
import socket
import subprocess
import sys
import unittest
from unittest.mock import patch

from hosted_scan import install_network_policy


class HostedNetworkTests(unittest.TestCase):
    def setUp(self):
        self.original_getaddrinfo = socket.getaddrinfo
        self.environment = patch.dict(os.environ, {"HTTPS_PROXY": "http://proxy.example:8080"})
        self.environment.start()

    def tearDown(self):
        socket.getaddrinfo = self.original_getaddrinfo
        self.environment.stop()

    def install_with_addresses(self, addresses):
        socket.getaddrinfo = lambda *args, **kwargs: addresses
        install_network_policy()

    def test_public_web_address_is_allowed_and_proxy_is_disabled(self):
        addresses = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        self.install_with_addresses(addresses)
        self.assertEqual(socket.getaddrinfo("example.com", 443), addresses)
        self.assertEqual(socket.getaddrinfo("example.com", None), addresses)
        self.assertNotIn("HTTPS_PROXY", os.environ)
        self.assertEqual(os.environ["NO_PROXY"], "*")

    def test_private_and_mixed_resolutions_are_blocked(self):
        for addresses in (
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))],
            [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443)),
             (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.0.0.1", 443))],
        ):
            with self.subTest(addresses=addresses):
                self.install_with_addresses(addresses)
                with self.assertRaises(OSError):
                    socket.getaddrinfo("example.com", 443)

    def test_non_web_ports_are_blocked(self):
        self.install_with_addresses([])
        with self.assertRaises(OSError):
            socket.getaddrinfo("example.com", 22)

    def test_worker_rejects_loopback_target(self):
        worker = subprocess.run(
            [sys.executable, "hosted_scan.py"], input='{"target":"http://127.0.0.1"}',
            text=True, capture_output=True, timeout=10,
        )
        self.assertNotEqual(worker.returncode, 0)
        self.assertIn('"error"', worker.stdout)


if __name__ == "__main__":
    unittest.main()
