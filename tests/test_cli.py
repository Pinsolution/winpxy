"""CLI integration tests for `pxy` / `winpxy`."""

from __future__ import annotations

import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from winpxy.cli import main, sync_dev_tools
from winpxy.detector import ProxyResolution

SRC_DIR = str(Path(__file__).resolve().parents[1] / "src")


class CliIntegrationTests(unittest.TestCase):
    def _run_main_captured(self, argv: list[str]) -> tuple[int, str, str]:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        with contextlib.redirect_stdout(out_buf), contextlib.redirect_stderr(err_buf):
            rc = main(argv)
        return rc, out_buf.getvalue(), err_buf.getvalue()

    def test_cli_version_and_help(self) -> None:
        rc, out, _ = self._run_main_captured(["--version"])
        self.assertEqual(rc, 0)
        self.assertIn("winpxy", out)

        rc_h, out_h, _ = self._run_main_captured(["--help"])
        self.assertEqual(rc_h, 0)
        self.assertIn("pxy doctor", out_h)

    def test_cli_doctor_offline_json(self) -> None:
        rc, out, _ = self._run_main_captured(["doctor", "--offline", "--json"])
        self.assertIn(rc, (0, 1))
        data = json.loads(out)
        self.assertTrue(data["offline"])
        self.assertIn("resolution", data)
        self.assertIn("issues", data)

    def test_cli_status_json(self) -> None:
        rc, out, _ = self._run_main_captured(["status", "--json"])
        self.assertEqual(rc, 0)
        data = json.loads(out)
        self.assertIn("active", data)
        self.assertIn("no_proxy", data)

    def test_cli_env_all_shells(self) -> None:
        for shell in ("pwsh", "cmd", "bash", "dotenv", "json"):
            rc, out, _ = self._run_main_captured(
                ["env", "--shell", shell, "--proxy", "http://127.0.0.1:7890"]
            )
            self.assertEqual(rc, 0)
            self.assertIn("127.0.0.1:7890", out)

        rc_u, out_u, _ = self._run_main_captured(["env", "--shell", "pwsh", "--unset"])
        self.assertEqual(rc_u, 0)
        self.assertIn("Remove-Item Env:HTTP_PROXY", out_u)

    def test_cli_init_pwsh_and_bash(self) -> None:
        rc_p, out_p, _ = self._run_main_captured(["init", "pwsh"])
        self.assertEqual(rc_p, 0)
        self.assertIn("function pxy-on", out_p)

        rc_b, out_b, _ = self._run_main_captured(["init", "bash"])
        self.assertEqual(rc_b, 0)
        self.assertIn("pxy-on()", out_b)

    def test_cli_run_injects_proxy_env_and_propagates_exit_code(self) -> None:
        base_env = dict(os.environ)
        existing_pp = base_env.get("PYTHONPATH", "")
        base_env["PYTHONPATH"] = f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else SRC_DIR

        child_code = (
            "import json, os, sys; "
            "print(json.dumps({"
            "'https': os.environ.get('HTTPS_PROXY'), "
            "'no_proxy': os.environ.get('NO_PROXY'), "
            "'node': os.environ.get('NODE_USE_ENV_PROXY')"
            "})); "
            "sys.exit(7)"
        )
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "winpxy",
                "run",
                "--proxy",
                "http://127.0.0.1:7890",
                "--",
                sys.executable,
                "-c",
                child_code,
            ],
            env=base_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc.returncode, 7)
        payload = json.loads(proc.stdout.strip())
        self.assertEqual(payload["https"], "http://127.0.0.1:7890")
        self.assertIn("127.0.0.1", payload["no_proxy"])
        self.assertEqual(payload["node"], "1")

    def test_cli_shorthand_and_off_strips_all_proxy_vars(self) -> None:
        polluted_env = dict(os.environ)
        existing_pp = polluted_env.get("PYTHONPATH", "")
        polluted_env["PYTHONPATH"] = (
            f"{SRC_DIR}{os.pathsep}{existing_pp}" if existing_pp else SRC_DIR
        )
        polluted_env["HTTP_PROXY"] = "http://127.0.0.1:9999"
        polluted_env["HTTPS_PROXY"] = "http://127.0.0.1:9999"
        polluted_env["ALL_PROXY"] = "socks5://127.0.0.1:9999"
        polluted_env["NODE_USE_ENV_PROXY"] = "1"

        check_code = (
            "import json, os; "
            "print(json.dumps([k for k in os.environ if 'PROXY' in k.upper()]))"
        )
        proc_off = subprocess.run(
            [sys.executable, "-m", "winpxy", "off", sys.executable, "-c", check_code],
            env=polluted_env,
            capture_output=True,
            text=True,
            check=False,
        )
        self.assertEqual(proc_off.returncode, 0)
        remaining = json.loads(proc_off.stdout.strip())
        self.assertEqual(remaining, [])

        # Also test shorthand `pxy <cmd>` dispatch via mocked resolve_proxy
        mock_res = ProxyResolution(
            active=True,
            source="port_probe",
            http_proxy="http://127.0.0.1:7890",
            https_proxy="http://127.0.0.1:7890",
            all_proxy="http://127.0.0.1:7890",
            no_proxy="localhost,127.0.0.1,::1",
        )
        with patch("winpxy.cli.resolve_proxy", return_value=mock_res):
            rc = main([sys.executable, "-c", "import os, sys; sys.exit(0 if os.environ.get('HTTPS_PROXY') == 'http://127.0.0.1:7890' else 3)"])
        self.assertEqual(rc, 0)

    def test_sync_dev_tools_updates_and_unsets_npmrc_preserving_tokens(self) -> None:
        res = ProxyResolution(
            active=True,
            source="registry",
            http_proxy="http://127.0.0.1:7890",
            https_proxy="http://127.0.0.1:7890",
        )
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            npmrc = home / ".npmrc"
            npmrc.write_text(
                "//registry.npmjs.org/:_authToken=secret_token_example\n"
                "proxy=http://127.0.0.1:10809\n",
                encoding="utf-8",
            )

            sync_dev_tools(
                resolution=res,
                sync_git=False,
                sync_npm=True,
                unset=False,
                home_dir=home,
                run_git_cmd=False,
            )
            updated = npmrc.read_text(encoding="utf-8")
            self.assertIn("_authToken=secret_token_example", updated)
            self.assertIn("proxy=http://127.0.0.1:7890", updated)
            self.assertIn("https-proxy=http://127.0.0.1:7890", updated)
            self.assertNotIn("10809", updated)

            sync_dev_tools(
                resolution=res,
                sync_git=False,
                sync_npm=True,
                unset=True,
                home_dir=home,
                run_git_cmd=False,
            )
            cleared = npmrc.read_text(encoding="utf-8")
            self.assertIn("_authToken=secret_token_example", cleared)
            self.assertNotIn("proxy=", cleared)


if __name__ == "__main__":
    unittest.main()
