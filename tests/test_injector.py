"""Unit tests for `winpxy.injector`."""

from __future__ import annotations

import json
import unittest

from winpxy.detector import ProxyResolution
from winpxy.injector import (
    build_proxy_env,
    emit_shell_init,
    emit_shell_script,
    merge_injected_env,
    strip_proxy_env,
)


class InjectorTests(unittest.TestCase):
    def _sample_resolution(self) -> ProxyResolution:
        return ProxyResolution(
            active=True,
            source="registry",
            http_proxy="http://127.0.0.1:7890",
            https_proxy="http://127.0.0.1:7890",
            all_proxy="socks5://127.0.0.1:7891",
            socks_proxy="socks5://127.0.0.1:7891",
            no_proxy="localhost,127.0.0.1,::1,.local",
            client_hint="Clash / Mihomo (Mixed)",
        )

    def test_build_proxy_env_includes_upper_lower_and_node_helpers(self) -> None:
        env = build_proxy_env(self._sample_resolution(), with_node=True)
        self.assertEqual(env["HTTP_PROXY"], "http://127.0.0.1:7890")
        self.assertEqual(env["http_proxy"], "http://127.0.0.1:7890")
        self.assertEqual(env["HTTPS_PROXY"], "http://127.0.0.1:7890")
        self.assertEqual(env["https_proxy"], "http://127.0.0.1:7890")
        self.assertEqual(env["ALL_PROXY"], "socks5://127.0.0.1:7891")
        self.assertEqual(env["all_proxy"], "socks5://127.0.0.1:7891")
        self.assertEqual(env["NO_PROXY"], "localhost,127.0.0.1,::1,.local")
        self.assertEqual(env["no_proxy"], "localhost,127.0.0.1,::1,.local")
        self.assertEqual(env["NODE_USE_ENV_PROXY"], "1")
        self.assertEqual(env["GLOBAL_AGENT_HTTP_PROXY"], "http://127.0.0.1:7890")

    def test_build_proxy_env_without_node_helpers(self) -> None:
        env = build_proxy_env(self._sample_resolution(), with_node=False)
        self.assertNotIn("NODE_USE_ENV_PROXY", env)
        self.assertNotIn("GLOBAL_AGENT_HTTP_PROXY", env)

    def test_emit_pwsh_activation_and_escaping(self) -> None:
        env = {"HTTP_PROXY": "http://u:p'ass@127.0.0.1:7890"}
        script = emit_shell_script(env, shell="pwsh")
        self.assertEqual(script, "$env:HTTP_PROXY = 'http://u:p''ass@127.0.0.1:7890'")

        unset_script = emit_shell_script({}, shell="pwsh", unset=True)
        self.assertIn("Remove-Item Env:HTTP_PROXY -ErrorAction SilentlyContinue", unset_script)
        self.assertIn("Remove-Item Env:NODE_USE_ENV_PROXY -ErrorAction SilentlyContinue", unset_script)

    def test_emit_cmd_activation_and_unset(self) -> None:
        env = {"HTTP_PROXY": "http://127.0.0.1:7890", "NO_PROXY": "localhost,127.0.0.1"}
        script = emit_shell_script(env, shell="cmd")
        self.assertIn('set "HTTP_PROXY=http://127.0.0.1:7890"', script)
        self.assertIn('set "NO_PROXY=localhost,127.0.0.1"', script)

        unset_script = emit_shell_script({}, shell="cmd", unset=True)
        self.assertIn('set "HTTP_PROXY="', unset_script)

    def test_emit_bash_activation_escaping_and_unset(self) -> None:
        env = {"HTTP_PROXY": "http://u:p'w@127.0.0.1:7890"}
        script = emit_shell_script(env, shell="bash")
        self.assertEqual(script, "export HTTP_PROXY='http://u:p'\"'\"'w@127.0.0.1:7890'")

        unset_script = emit_shell_script({}, shell="bash", unset=True)
        self.assertTrue(unset_script.startswith("unset HTTP_PROXY HTTPS_PROXY"))

    def test_emit_dotenv_and_json(self) -> None:
        env = build_proxy_env(self._sample_resolution())
        dotenv_out = emit_shell_script(env, shell="dotenv")
        self.assertIn('HTTP_PROXY="http://127.0.0.1:7890"', dotenv_out)

        json_out = emit_shell_script(env, shell="json")
        parsed = json.loads(json_out)
        self.assertEqual(parsed["HTTPS_PROXY"], "http://127.0.0.1:7890")

    def test_emit_shell_init_pwsh_and_bash(self) -> None:
        pwsh_init = emit_shell_init("pwsh")
        self.assertIn("function pxy-on", pwsh_init)
        self.assertIn("function pxy-off", pwsh_init)

        bash_init = emit_shell_init("bash")
        self.assertIn("pxy-on()", bash_init)
        self.assertIn("pxy-off()", bash_init)

    def test_strip_and_merge_clean_mixed_case_stale_keys(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "Http_Proxy": "http://127.0.0.1:9999",
            "No_Proxy": "stale",
            "GLOBAL_AGENT_HTTP_PROXY": "http://127.0.0.1:9999",
        }
        stripped = strip_proxy_env(base)
        self.assertEqual(stripped, {"PATH": "/usr/bin"})

        merged = merge_injected_env(base, {"HTTP_PROXY": "http://127.0.0.1:7890"})
        self.assertEqual(merged, {"PATH": "/usr/bin", "HTTP_PROXY": "http://127.0.0.1:7890"})


if __name__ == "__main__":
    unittest.main()
