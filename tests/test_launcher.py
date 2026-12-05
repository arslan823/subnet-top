import importlib.util
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("launcher", "launcher.py")
launcher = importlib.util.module_from_spec(spec)
spec.loader.exec_module(launcher)

class LauncherTests(unittest.TestCase):
    def test_versions(self):
        self.assertGreater(launcher.version("2.0.0"), launcher.version("1.4.0"))
        with self.assertRaises(ValueError):
            launcher.version("2.0.0;command")

    def test_remember_interface(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(launcher.os.environ, {"XDG_CONFIG_HOME": tmp}), patch.object(launcher.socket, "if_nameindex", return_value=[(1, "eth0")]):
            self.assertEqual(launcher.interface_args(["-i", "eth0"]), ["-i", "eth0"])
            self.assertEqual(launcher.interface_args([]), ["-i", "eth0"])
            self.assertEqual(launcher.interface_args(["--version"]), ["--version"])

    def test_bad_checksum_rejected(self):
        release = b'{"tag_name":"v2.0.0","assets":[{"name":"subnet-top_2.0.0_amd64.deb"},{"name":"SHA256SUMS"}]}'
        with patch.object(launcher.subprocess, "check_output", side_effect=["1.4.0", "amd64"]), patch.object(launcher, "request", side_effect=[release, ("0" * 64 + "  subnet-top_2.0.0_amd64.deb").encode(), b"bad"]), patch.object(launcher.subprocess, "run") as install:
            with self.assertRaisesRegex(RuntimeError, "Checksum mismatch"):
                launcher.update()
            install.assert_not_called()
