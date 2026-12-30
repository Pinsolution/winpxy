"""Unit tests for `winpxy.doctor`."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from winpxy.detector import ProxyResolution, RegistryProxyConfig
from winpxy.doctor import render_doctor_report, run_doctor


class DoctorTests(unittest.TestCase):
    def _alive_resolution(self) -> ProxyResolution:
        return ProxyResolution(
            active=True,
            source="registry",
            http_proxy="http://127.0.0.1:7890",
            https_proxy="http://127.0.0.1:7890",
            all_proxy="http://127.0.0.1:7890",
            no_proxy="localhost,127.0.0.1,::1,.local",
            client_hint="Clash / Mihomo (Mixed)",
            registry=RegistryProxyConfig(
                proxy_enable=True,
                proxy_server="127.0.0.1:7890",
                proxy_override="localhost;127.*;<local>",
                available=True,
            ),
            registry_alive=True,
            registry_latency_ms=0.7,
        )

    def test_detects_dead_registry_port(self) -> None:
        dead_res = ProxyResolution(
            active=False,
            source="none",
            registry=RegistryProxyConfig(
                proxy_enable=True,
                proxy_server="127.0.0.1:7890",
                available=True,
            ),
            registry_alive=False,
        )
        report = run_doctor(
            offline=True,
            env={},
            resolution=dead_res,
            run_git=False,
            port_checker=lambda h, p, t: (False, 10.0),
        )
        self.assertFalse(report.healthy)
        codes = {i.code for i in report.issues}
        self.assertIn("registry_dead_port", codes)

    def test_detects_stale_dead_env_port_and_unsafe_no_proxy(self) -> None:
        res = self._alive_resolution()
        stale_env = {
            "HTTP_PROXY": "http://127.0.0.1:10809",
            "HTTPS_PROXY": "http://127.0.0.1:10809",
            "NO_PROXY": "127.*;<local>",
            "PSModulePath": "C:\\Program Files\\PowerShell\\Modules",
        }
        report = run_doctor(
            offline=True,
            env=stale_env,
            resolution=res,
            run_git=False,
            port_checker=lambda h, p, t: (p == 7890, 0.9),
        )
        self.assertFalse(report.healthy)
        codes = {i.code for i in report.issues}
        self.assertIn("env_dead_port", codes)
        self.assertIn("unsafe_no_proxy", codes)
        self.assertTrue(any("Invoke-Expression" in f for f in report.fixes))

    def test_detects_env_port_drift_and_case_mismatch(self) -> None:
        res = self._alive_resolution()
        drifted_env = {
            "HTTP_PROXY": "http://127.0.0.1:7897",
            "http_proxy": "http://127.0.0.1:7890",
            "HTTPS_PROXY": "http://127.0.0.1:7897",
            "NO_PROXY": "localhost,127.0.0.1,::1",
            "NODE_USE_ENV_PROXY": "1",
        }
        report = run_doctor(
            offline=True,
            env=drifted_env,
            resolution=res,
            run_git=False,
            port_checker=lambda h, p, t: (p in (7890, 7897), 0.5),
        )
        codes = {i.code for i in report.issues}
        self.assertIn("env_case_mismatch", codes)
        self.assertIn("env_port_drift", codes)

    def test_detects_stale_hardcoded_npmrc_and_pip_ini(self) -> None:
        res = self._alive_resolution()
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            (home / ".npmrc").write_text(
                "proxy=http://127.0.0.1:10809\nhttps-proxy=http://127.0.0.1:10809\n",
                encoding="utf-8",
            )
            pip_dir = home / "pip"
            pip_dir.mkdir()
            (pip_dir / "pip.ini").write_text(
                "[global]\nproxy = http://127.0.0.1:10809\n",
                encoding="utf-8",
            )
            report = run_doctor(
                offline=True,
                env={
                    "HTTP_PROXY": "http://127.0.0.1:7890",
                    "HTTPS_PROXY": "http://127.0.0.1:7890",
                    "NO_PROXY": "localhost,127.0.0.1,::1",
                    "NODE_USE_ENV_PROXY": "1",
                },
                resolution=res,
                home_dir=home,
                run_git=False,
                port_checker=lambda h, p, t: (p == 7890, 0.7),
            )
            codes = {i.code for i in report.issues}
            self.assertIn("npm_dead_proxy", codes)

    def test_render_report_with_mock_prober_and_json_serialization(self) -> None:
        res = self._alive_resolution()
        report = run_doctor(
            offline=False,
            env={
                "HTTP_PROXY": "http://127.0.0.1:7890",
                "HTTPS_PROXY": "http://127.0.0.1:7890",
                "NO_PROXY": "localhost,127.0.0.1,::1",
                "NODE_USE_ENV_PROXY": "1",
            },
            resolution=res,
            run_git=False,
            port_checker=lambda h, p, t: (p == 7890, 0.5),
            prober=lambda host, proxy, timeout: (
                (False, None, "timeout") if proxy is None else (True, 145.0, "HTTP 200")
            ),
        )
        self.assertTrue(report.healthy)
        self.assertEqual(len(report.endpoints), 6)

        text_ascii = render_doctor_report(report, use_color=False, unicode_ok=False)
        self.assertIn("OVERALL STATUS: HEALTHY", text_ascii)
        self.assertIn("github.com", text_ascii)
        self.assertNotIn("\033[", text_ascii)

        payload = report.to_dict()
        self.assertTrue(payload["healthy"])
        self.assertEqual(len(payload["endpoints"]), 6)


if __name__ == "__main__":
    unittest.main()
