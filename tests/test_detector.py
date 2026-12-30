"""Unit tests for `winpxy.detector`."""

from __future__ import annotations

import socket
import unittest

from winpxy.detector import (
    ParsedProxyEndpoints,
    RegistryProxyConfig,
    check_tcp_port,
    extract_host_port,
    normalize_no_proxy,
    parse_pac_content,
    parse_proxy_server,
    read_internet_settings,
    resolve_proxy,
)


class _FakeWinRegKey:
    def __init__(self, values: dict[str, object]) -> None:
        self._values = values

    def __enter__(self) -> "_FakeWinRegKey":
        return self

    def __exit__(self, *args: object) -> None:
        return None


class _FakeWinRegModule:
    HKEY_CURRENT_USER = 0x80000001

    def __init__(self, values: dict[str, object]) -> None:
        self._values = values

    def OpenKey(self, root: int, subkey: str) -> _FakeWinRegKey:
        assert root == self.HKEY_CURRENT_USER
        assert "Internet Settings" in subkey
        return _FakeWinRegKey(self._values)

    def QueryValueEx(self, key: _FakeWinRegKey, name: str) -> tuple[object, int]:
        if name not in key._values:
            raise FileNotFoundError(name)
        return (key._values[name], 1)


class DetectorTests(unittest.TestCase):
    def test_parse_bare_host_port(self) -> None:
        ep = parse_proxy_server("127.0.0.1:7890")
        self.assertEqual(ep.http, "http://127.0.0.1:7890")
        self.assertEqual(ep.https, "http://127.0.0.1:7890")
        self.assertEqual(ep.all_proxy, "http://127.0.0.1:7890")
        self.assertIsNone(ep.socks)

    def test_parse_schemed_urls(self) -> None:
        ep_http = parse_proxy_server("http://127.0.0.1:7897/")
        self.assertEqual(ep_http.http, "http://127.0.0.1:7897")
        self.assertEqual(ep_http.https, "http://127.0.0.1:7897")

        ep_socks = parse_proxy_server("socks://127.0.0.1:10808")
        self.assertEqual(ep_socks.socks, "socks5://127.0.0.1:10808")
        self.assertEqual(ep_socks.all_proxy, "socks5://127.0.0.1:10808")
        self.assertEqual(ep_socks.http, "socks5://127.0.0.1:10808")

    def test_parse_protocol_mapped_proxy_server(self) -> None:
        raw = "http=127.0.0.1:7890;https=127.0.0.1:7890;socks=127.0.0.1:7891"
        ep = parse_proxy_server(raw)
        self.assertEqual(ep.http, "http://127.0.0.1:7890")
        self.assertEqual(ep.https, "http://127.0.0.1:7890")
        self.assertEqual(ep.socks, "socks5://127.0.0.1:7891")
        self.assertEqual(ep.all_proxy, "socks5://127.0.0.1:7891")

    def test_parse_partial_protocol_mapped_falls_back_https_to_http(self) -> None:
        ep = parse_proxy_server("http=127.0.0.1:10809")
        self.assertEqual(ep.http, "http://127.0.0.1:10809")
        self.assertEqual(ep.https, "http://127.0.0.1:10809")
        self.assertEqual(ep.all_proxy, "http://127.0.0.1:10809")

    def test_extract_host_port_ipv4_and_ipv6(self) -> None:
        self.assertEqual(extract_host_port("127.0.0.1:7890"), ("127.0.0.1", 7890))
        self.assertEqual(extract_host_port("http://[::1]:7890"), ("::1", 7890))
        self.assertIsNone(extract_host_port("not-a-valid-port"))

    def test_normalize_no_proxy_windows_proxy_override(self) -> None:
        raw_override = "localhost;127.*;10.*;192.168.*;*.corp.internal;<local>"
        normalized = normalize_no_proxy(raw_override)
        parts = normalized.split(",")
        self.assertEqual(parts[:3], ["localhost", "127.0.0.1", "::1"])
        self.assertIn("10.0.0.0/8", parts)
        self.assertIn("192.168.0.0/16", parts)
        self.assertIn(".corp.internal", parts)
        self.assertIn(".local", parts)
        self.assertNotIn("127.*", parts)
        self.assertNotIn("<local>", parts)

    def test_normalize_no_proxy_empty_always_protects_loopback(self) -> None:
        self.assertEqual(normalize_no_proxy(""), "localhost,127.0.0.1,::1")

    def test_parse_pac_content(self) -> None:
        pac_js = """
        function FindProxyForURL(url, host) {
            if (isPlainHostName(host)) return "DIRECT";
            return "PROXY 127.0.0.1:7890; SOCKS5 127.0.0.1:7891; DIRECT";
        }
        """
        ep = parse_pac_content(pac_js)
        self.assertEqual(ep.http, "http://127.0.0.1:7890")
        self.assertEqual(ep.https, "http://127.0.0.1:7890")
        self.assertEqual(ep.socks, "socks5://127.0.0.1:7891")
        self.assertEqual(ep.all_proxy, "socks5://127.0.0.1:7891")

    def test_read_internet_settings_with_mock_winreg(self) -> None:
        fake_reg = _FakeWinRegModule(
            {
                "ProxyEnable": 1,
                "ProxyServer": "127.0.0.1:7890",
                "ProxyOverride": "localhost;127.*;<local>",
                "AutoConfigURL": "",
            }
        )
        cfg = read_internet_settings(winreg_module=fake_reg)
        self.assertTrue(cfg.available)
        self.assertTrue(cfg.proxy_enable)
        self.assertEqual(cfg.proxy_server, "127.0.0.1:7890")
        self.assertEqual(cfg.proxy_override, "localhost;127.*;<local>")

    def test_resolve_proxy_active_registry(self) -> None:
        reg = RegistryProxyConfig(
            proxy_enable=True,
            proxy_server="127.0.0.1:7890",
            proxy_override="localhost;<local>",
            available=True,
        )
        res = resolve_proxy(
            registry=reg,
            port_checker=lambda host, port, timeout: (port == 7890, 0.8),
        )
        self.assertTrue(res.active)
        self.assertEqual(res.source, "registry")
        self.assertEqual(res.http_proxy, "http://127.0.0.1:7890")
        self.assertTrue(res.registry_alive)
        self.assertIn("Clash", res.client_hint or "")

    def test_resolve_proxy_dead_registry_without_listeners(self) -> None:
        reg = RegistryProxyConfig(
            proxy_enable=True,
            proxy_server="127.0.0.1:7890",
            available=True,
        )
        res = resolve_proxy(
            registry=reg,
            port_checker=lambda host, port, timeout: (False, 10.0),
        )
        self.assertFalse(res.active)
        self.assertEqual(res.source, "none")
        self.assertFalse(res.registry_alive)
        self.assertTrue(any("NOT listening" in w for w in res.warnings))

    def test_resolve_proxy_port_probe_fallback_when_registry_disabled(self) -> None:
        reg = RegistryProxyConfig(proxy_enable=False, proxy_server="", available=True)
        res = resolve_proxy(
            registry=reg,
            port_checker=lambda host, port, timeout: (port == 7897, 0.6),
        )
        self.assertTrue(res.active)
        self.assertEqual(res.source, "port_probe")
        self.assertEqual(res.https_proxy, "http://127.0.0.1:7897")
        self.assertIn("Clash Verge", res.client_hint or "")

    def test_resolve_proxy_pac_autoconfig(self) -> None:
        reg = RegistryProxyConfig(
            proxy_enable=False,
            auto_config_url="http://127.0.0.1:7890/pac",
            available=True,
        )
        res = resolve_proxy(
            registry=reg,
            probe_fallback=False,
            port_checker=lambda host, port, timeout: (port == 2080, 1.1),
            pac_fetcher=lambda url, timeout: ParsedProxyEndpoints(
                http="http://127.0.0.1:2080",
                https="http://127.0.0.1:2080",
                all_proxy="http://127.0.0.1:2080",
            ),
        )
        self.assertTrue(res.active)
        self.assertEqual(res.source, "pac")
        self.assertEqual(res.primary_proxy, "http://127.0.0.1:2080")

    def test_check_tcp_port_ephemeral_socket(self) -> None:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as srv:
            srv.bind(("127.0.0.1", 0))
            srv.listen(1)
            port = srv.getsockname()[1]
            alive, latency = check_tcp_port("127.0.0.1", port, timeout=0.2)
            self.assertTrue(alive)
            self.assertGreaterEqual(latency, 0.0)

        dead, _ = check_tcp_port("127.0.0.1", port, timeout=0.05)
        self.assertFalse(dead)


if __name__ == "__main__":
    unittest.main()
