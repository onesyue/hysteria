import io
import json
import unittest
from contextlib import redirect_stdout
from unittest.mock import Mock, patch

import socks5_test as probes


class Socks5Test(unittest.TestCase):
    def setUp(self):
        self.tcp, self.udp = Mock(), Mock()
        self.tcp.recv.return_value = b"HTTP/1.1 200 OK\r\n"
        self.udp.recvfrom.return_value = (
            b"\x12\x34\x81\x80" + probes.DNS_REQUEST[4:],
            (probes.TARGET, 53),
        )
        self.socks = Mock()
        self.socks.socksocket.side_effect = [self.tcp, self.udp]
        loader = patch.object(probes, "import_module", return_value=self.socks)
        self.load = loader.start()
        self.addCleanup(loader.stop)

    def run_script(self, *args):
        output = io.StringIO()
        with (
            redirect_stdout(output),
            patch.object(probes.time, "monotonic", return_value=1),
        ):
            code = probes.main(args)
        return code, output.getvalue()

    def test_offline(self):
        code, output = self.run_script("--offline", "--json")
        self.load.assert_not_called()
        self.assertEqual(code, 0)
        self.assertEqual(
            json.loads(output),
            {
                "offline": True,
                "proxy": {"host": "127.0.0.1", "port": 1080},
                "target": "1.1.1.1",
                "tcp": {"port": 80, "status": "not_run"},
                "udp": {"port": 53, "status": "not_run"},
            },
        )

    def test_default_text(self):
        code, output = self.run_script()
        self.assertEqual(code, 0)
        self.assertEqual(
            output.splitlines(),
            [
                "TCP - Sending HTTP request to 1.1.1.1",
                "TCP test passed",
                "Time: 0 ms",
                "UDP - Sending DNS request to 1.1.1.1",
                "UDP test passed",
                "Time: 0 ms",
            ],
        )
        self.tcp.sendall.assert_called_once_with(
            b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\n\r\n"
        )
        self.udp.sendto.assert_called_once_with(probes.DNS_REQUEST, ("1.1.1.1", 53))

    def test_json_success(self):
        code, output = self.run_script("--json")
        self.assertEqual(code, 0)
        summary = json.loads(output)
        self.assertFalse(summary["offline"])
        for name in ("tcp", "udp"):
            self.assertEqual(summary[name]["status"], "passed")
            self.assertEqual(summary[name]["duration_ms"], 0)
            self.assertIsNone(summary[name]["error"])

    def test_json_continues_after_error(self):
        self.tcp.connect.side_effect = OSError("connection refused")
        code, output = self.run_script("--json")
        self.assertEqual(code, 1)
        summary = json.loads(output)
        self.assertEqual(summary["tcp"]["status"], "failed")
        self.assertEqual(summary["tcp"]["error"], "connection refused")
        self.assertEqual(summary["udp"]["status"], "passed")
        self.tcp.close.assert_called_once()
        self.udp.close.assert_called_once()

    def test_invalid_responses(self):
        for data in (b"", b"invalid"):
            self.tcp.recv.return_value = data
            self.assertTrue(probes.check_tcp(self.tcp, 80))
        valid, peer = self.udp.recvfrom.return_value
        for data, source in (
            (b"", peer),
            (valid[:1], peer),
            (valid[:2], peer),
            (probes.DNS_REQUEST, peer),
            (b"xx" + valid[2:], peer),
            (valid, ("127.0.0.1", 53)),
            (valid, (probes.TARGET, 54)),
        ):
            with self.subTest(data=data, source=source):
                self.udp.recvfrom.return_value = data, source
                self.assertEqual(
                    probes.check_udp(self.udp, 53), "Invalid response received"
                )

    def test_missing_dependency(self):
        self.load.side_effect = ImportError("missing PySocks")
        code, output = self.run_script("--json")
        self.assertEqual(code, 1)
        summary = json.loads(output)
        for name in ("tcp", "udp"):
            self.assertEqual(summary[name]["error"], "missing PySocks")
