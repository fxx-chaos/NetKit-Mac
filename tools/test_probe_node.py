"""Offline, synthetic cases only. No VPN or external executable required."""

from argparse import Namespace
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
import io
import json
from pathlib import Path
import signal
import socket
import subprocess
import unittest
from unittest.mock import Mock, patch
import uuid

spec = importlib.util.spec_from_file_location("probe_node", Path(__file__).with_name("probe_node.py"))
probe = importlib.util.module_from_spec(spec)
spec.loader.exec_module(probe)


def example():
    return {
        "name": "mock", "server": "node.example.invalid", "type": "vless",
        "port": 443, "uuid": str(uuid.uuid4()), "tls": True, "udp": True,
        "servername": "server.example.invalid", "reality-opts": {"public-key": "A" * 43},
    }


class OfflineTests(unittest.TestCase):
    def setUp(self):
        # A missed mock must fail instead of opening a socket or launching a process.
        for obj, key in ((socket, "socket"), (subprocess, "Popen")):
            guard = patch.object(obj, key, side_effect=AssertionError("unexpected I/O"))
            guard.start()
            self.addCleanup(guard.stop)

    def test_no_implicit_execution(self):
        with patch.object(probe, "run") as runner, redirect_stdout(io.StringIO()):
            self.assertEqual(probe.main(["--primary", "live", "--node", "test"]), 0)
            runner.assert_not_called()

    def test_invalid_options_do_not_echo(self):
        text = io.StringIO()
        with redirect_stderr(text), self.assertRaises(SystemExit):
            probe.main(["--ru", "--sensitive-value"])
        self.assertNotIn("sensitive-value", text.getvalue())

    def test_reject_unknown_and_unsafe(self):
        for bad in [
            {"network": "ws"}, {"type": "direct"}, {"skip-cert-verify": True},
            {"skip-cert-verify": 0}, {"tls": 1}, {"tls": False}, {"port": True},
            {"port": 70000}, {"server": "bad/path"}, {"servername": "one\ntwo.invalid"},
            {"dns": {}}, {"dialer-proxy": "DIRECT"}, {"interface-name": "en0"},
            {"proxy-providers": {}}, {"reality-opts": {"public-key": "B" * 43, "proxy": "x"}},
            {"client-fingerprint": "unexpected"}, {"udp": 1}, {"uuid": "invalid"},
        ]:
            with self.subTest(field=next(iter(bad))):
                with self.assertRaises((probe.Refused, KeyError, TypeError)):
                    probe.candidate(dict(example(), **bad))

    def test_reconstructed_settings(self):
        source = example()
        _, node = probe.candidate(source)
        with patch.object(probe, "public_v4", side_effect=lambda x: x):
            conf = probe.config_for(node, "192.0.2.1", 38080, "dummy")
        self.assertFalse(conf["allow-lan"])
        self.assertFalse(conf["tun"]["enable"] or conf["dns"]["enable"])
        self.assertNotIn("external-controller", conf)
        self.assertNotIn(source["server"], json.dumps(conf))
        self.assertEqual(conf["proxies"][0]["server"], probe.LOOPBACK)
        self.assertEqual(conf["proxies"][0]["port"], probe.PROXY)
        self.assertEqual(conf["proxies"][1]["dialer-proxy"], "existing")
        self.assertFalse(conf["proxies"][1]["udp"])
        self.assertEqual(conf["rules"], [f"DOMAIN,{h},candidate" for h in probe.TRACE] + ["MATCH,REJECT"])

    def test_nonpublic_targets(self):
        for value in ("127.0.0.1", "0.0.0.0", "198.18.1.1", "10.0.0.1", "192.0.2.2", "::1"):
            with self.subTest(value=value), self.assertRaises((probe.Refused, ValueError)):
                probe.public_v4(value)

    def test_sandbox_scope(self):
        rules = probe.sandbox(38080)
        self.assertIn("(deny network*)", rules)
        self.assertIn("(deny file-write*)", rules)
        self.assertEqual(rules.count("allow network-outbound"), 1)
        self.assertIn(f'(remote tcp "localhost:{probe.PROXY}")', rules)
        with self.assertRaises(probe.Refused):
            probe.sandbox(probe.CONTROL)
        with patch.object(probe.os, "access", return_value=False), self.assertRaises(probe.Refused):
            probe.check_sandbox()

    def test_doh_requires_unique_intersection(self):
        def reply(*values):
            return json.dumps({"Status": 0, "Answer": [{"type": 1, "data": x} for x in values]}).encode()
        with patch.object(probe, "public_v4", side_effect=lambda x: x), patch.object(probe, "get_https") as get:
            get.side_effect = [reply("a", "b"), reply("b", "c")]
            self.assertEqual(probe.resolve("node.example.invalid", "live"), "b")
            self.assertEqual(len({c.args[0] for c in get.call_args_list}), 2)
            for answers in ([reply("a"), reply("c")], [reply("a", "b")] * 2):
                get.side_effect = answers
                with self.assertRaises(probe.Refused):
                    probe.resolve("node.example.invalid", "live")

    def test_two_traces_must_agree(self):
        with patch.object(probe, "public_v4", side_effect=lambda x: x), patch.object(probe, "get_https") as get:
            get.side_effect = [b"ip=a\nloc=ZZ", b"ip=b\nloc=ZZ"]
            with self.assertRaises(probe.Refused):
                probe.trace_pair("live")
            self.assertEqual(len({c.args[0] for c in get.call_args_list}), 2)

    def test_proxy_tunnel_and_no_redirect(self):
        with patch.object(probe.http.client, "HTTPSConnection") as client, patch.object(probe, "verify_flow"):
            conn = client.return_value
            conn.getresponse.return_value.status = 302
            with self.assertRaises(probe.Refused):
                probe.get_https(probe.TRACE[0], "/", "live")
            self.assertEqual(client.call_args.args, (probe.LOOPBACK, probe.PROXY))
            conn.set_tunnel.assert_called_once_with(probe.TRACE[0], port=443, headers={})
            conn.close.assert_called_once()
            self.assertEqual(conn.request.call_count, 1)

    def test_wrong_flow_is_not_accepted(self):
        data = {"network": "tcp", "destinationIP": "192.0.2.2", "destinationPort": "443",
                "sourceIP": probe.LOOPBACK, "sourcePort": "1234"}
        flow = {"chains": ["live"], "metadata": data}
        with patch.object(probe, "control", return_value={"connections": [flow]}):
            probe.verify_flow("live", "192.0.2.2", 443, {"1234"})
            for chain, source in [(["DIRECT"], "1234"), (["live", "DIRECT"], "1234"),
                                  (["other"], "1234"), (["live"], "4567")]:
                flow["chains"] = chain
                with self.assertRaises(probe.Refused):
                    probe.verify_flow("live", "192.0.2.2", 443, {source})

    def test_cleanup_escalates_for_stuck_child(self):
        proc = Mock(pid=1000)
        proc.wait.side_effect = [subprocess.TimeoutExpired("mock", 2), 0, 0]
        with patch.object(probe.os, "killpg") as group:
            probe.stop_process(proc)
            self.assertEqual([c.args for c in group.call_args_list],
                             [(1000, signal.SIGTERM), (1000, signal.SIGKILL)])

    def test_comparison_requires_stable_primary(self):
        args = Namespace(primary="live", node="mock", mihomo=Path("/mock"), profile=Path("/sample"))
        file = Mock(st_uid=501, st_mode=0o100700)
        a, b = ("a", "ZZ"), ("b", "ZZ")
        with patch.object(probe.sys, "platform", "darwin"), patch.object(probe.os, "geteuid", return_value=501), \
             patch.object(probe.os, "getuid", return_value=501), patch.object(probe, "check_sandbox"), \
             patch.object(Path, "stat", return_value=file), patch.object(Path, "is_symlink", return_value=False), \
             patch.object(probe.os, "access", return_value=True), patch.object(probe, "active", return_value=123), \
             patch.object(probe, "read_candidate", return_value=("x", {})), patch.object(probe, "resolve"), \
             patch.object(probe, "isolated") as child, patch.object(probe, "trace_pair") as trace, \
             redirect_stdout(io.StringIO()) as out:
            trace.side_effect = [a, a, a]
            self.assertEqual(probe.run(args), 0)
            trace.side_effect = [a, b, a]
            self.assertEqual(probe.run(args), 2)
            trace.side_effect = [a, b, b]
            with self.assertRaises(probe.Refused):
                probe.run(args)
            self.assertEqual(child.return_value.__exit__.call_count, 3)
            self.assertNotIn("ZZ", out.getvalue())


if __name__ == "__main__":
    unittest.main()
