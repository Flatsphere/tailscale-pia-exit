import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "image"))
import manager as m
import network
import pia
import runtime


class Regression(unittest.TestCase):
    def setUp(self):
        env = patch.dict(os.environ, {"LOC": "nl_amsterdam", "TS_AUTHKEY": "secret",
                                      "PATH": os.environ["PATH"]}, clear=True)
        env.start()
        self.addCleanup(env.stop)

    def test_lan_and_rotation(self):
        os.environ.update(ROTATE_HOURS="24", TS_EXTRA_ARGS="--advertise-routes=192.168.0.0/24")
        self.assertEqual(m.options(network.networks("192.168.0.0/24"))[0], 86400)
        with self.assertRaises(m.Failure):
            m.options([])
        for bad in ["0.0.0.0/0", "1.1.1.1", "::/0", "192.168.0.0/8", "10.0.0.0/7"]:
            with self.assertRaises(ValueError):
                network.networks(bad)

    def test_unsafe_options(self):
        for key, value in [("TS_ACCEPT_DNS", "true"), ("FIREWALL", "0"),
                           ("TS_USERSPACE", "true"), ("TS_EXTRA_ARGS", "--netfilter-mode=off")]:
            with patch.dict(os.environ, {key: value}), self.assertRaises(m.Failure):
                m.options([])

    @patch.object(m, "spawn")
    def test_identity_and_up_failure(self, spawn):
        spawn.return_value.returncode = 0
        m.configure_ts({"HaveNodeKey": True, "BackendState": "Running"}, [])
        self.assertNotIn("secret", str(spawn.call_args))
        spawn.return_value.returncode = 1
        with self.assertRaises(m.Failure):
            m.configure_ts({"BackendState": "NeedsLogin"}, [])
        self.assertIn("--auth-key=secret", spawn.call_args.args)

    @patch.object(m, "run")
    def test_readiness(self, run):
        for value in ("", "{}", '{"BackendState":"NeedsLogin"}',
                      '{"BackendState":"Running","Self":{"Online":false},"TUN":true}'):
            run.return_value = value
            with self.assertRaises(m.Failure):
                m.check_ts()
        run.return_value = '{"BackendState":"Running","Self":{"Online":true},"TUN":true}'
        m.check_ts()

    @patch.object(m, "run")
    def test_dns_route_and_handshake(self, run):
        route = '[{"dev":"wg0"}]'
        for results in [['[{"dev":"eth0"}]'], [route, m.Failure("DNS timeout")],
                        [route, "answer", "peer 0"]]:
            run.side_effect = results
            with self.assertRaises(m.Failure):
                m.check_vpn()
        run.side_effect = [route, "answer", f"peer {int(m.time.time())}"]
        m.check_vpn()

    @patch.object(m, "pause")
    @patch.object(m, "start_daemon")
    @patch.object(m, "check_vpn", side_effect=m.Failure("DNS timeout"))
    def test_sustained_failure(self, check, start, pause):
        with self.assertRaises(m.Failure):
            m.supervise(float("inf"), [])
        self.assertEqual(check.call_count, m.RETRIES)
        start.assert_not_called()

    @patch.object(m, "firewall")
    @patch.object(pia, "register", side_effect=m.Failure("registration failed"))
    @patch.object(m, "supervise")
    def test_no_hook_reentry(self, supervise, register, firewall):
        with tempfile.TemporaryDirectory() as tmp, patch.object(m, "READY", Path(tmp)/"ready"), \
                patch.object(pia, "CONFIG", Path(tmp)/"wg0.conf"):
            for _ in range(3):
                with self.assertRaises(m.Failure):
                    m.session("eth0", [], 0, [])
        self.assertEqual([c.args[0] for c in firewall.call_args_list], ["register", "closed"]*3)
        supervise.assert_not_called()

    @patch.object(pia, "configure")
    @patch.object(pia, "run")
    def test_expired_pia_token(self, run, configure):
        with tempfile.TemporaryDirectory() as tmp, patch.object(pia, "TOKEN", Path(tmp)/".token"), \
                patch.object(pia, "CONFIG", Path(tmp)/"wg0.conf"):
            pia.TOKEN.write_text("expired")
            run.side_effect = [runtime.CommandError(2, "expired"), "renewed", "ok"]
            pia.register()
            self.assertEqual(pia.TOKEN.read_text(), "renewed")
            self.assertEqual(pia.TOKEN.stat().st_mode & 0o777, 0o600)
            configure.assert_called_once()

    def test_private_errors_and_timeout(self):
        with self.assertRaises(m.Failure) as failure:
            runtime.run("sh", "-c", "echo secret; exit 1", private=True)
        self.assertNotIn("secret", str(failure.exception))
        with self.assertRaisesRegex(m.Failure, "timed out"):
            runtime.run("sleep", "3", timeout=0.1)


if __name__ == "__main__":
    unittest.main()
