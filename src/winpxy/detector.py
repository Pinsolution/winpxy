"""Smart Windows Proxy Resolver (Registry, PAC, Port Probe & Safe NO_PROXY)."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
import ipaddress
import re
import socket
import time
from typing import Callable, Iterable, Sequence
import urllib.parse
import urllib.request

try:
    import winreg as _winreg
except ImportError:  # pragma: no cover - non-Windows platforms (e.g. Linux CI)
    _winreg = None  # type: ignore[assignment]

INTERNET_SETTINGS_KEY = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"

# (port, default_scheme, client_hint) ordered by detection priority
KNOWN_LOCAL_PROXIES: tuple[tuple[int, str, str], ...] = (
    (7890, "http", "Clash / Mihomo (Mixed)"),
    (7897, "http", "Clash Verge Rev (Mixed)"),
    (10809, "http", "v2rayN (HTTP)"),
    (2080, "http", "Nekoray / Throne (Mixed)"),
    (7892, "http", "Clash / Mihomo (HTTP)"),
    (10808, "socks5", "v2rayN (SOCKS)"),
    (7891, "socks5", "Clash / Mihomo (SOCKS)"),
    (1080, "socks5", "Shadowsocks / Local SOCKS"),
    (8080, "http", "Local HTTP Proxy"),
)

CORE_LOOPBACK_HOSTS: tuple[str, ...] = ("localhost", "127.0.0.1", "::1")

_SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.-]*)://")
_PAC_DIRECTIVE_RE = re.compile(
    r"\b(PROXY|HTTP|HTTPS|SOCKS5|SOCKS4|SOCKS)\s+([A-Za-z0-9.\-\[\]:]+)",
    re.IGNORECASE,
)

PortChecker = Callable[[str, int, float], tuple[bool, float]]


@dataclass(frozen=True)
class RegistryProxyConfig:
    """Snapshot of HKCU Internet Settings proxy values."""

    proxy_enable: bool = False
    proxy_server: str = ""
    proxy_override: str = ""
    auto_config_url: str = ""
    available: bool = False


@dataclass(frozen=True)
class ParsedProxyEndpoints:
    """Normalized proxy URLs per protocol."""

    http: str | None = None
    https: str | None = None
    socks: str | None = None
    all_proxy: str | None = None

    @property
    def primary(self) -> str | None:
        return self.https or self.http or self.socks or self.all_proxy

    @property
    def is_empty(self) -> bool:
        return not any((self.http, self.https, self.socks, self.all_proxy))


@dataclass(frozen=True)
class DetectedProxyPort:
    """An active local TCP listener matching a known proxy port."""

    host: str
    port: int
    scheme: str
    client_name: str
    latency_ms: float

    @property
    def url(self) -> str:
        return f"{self.scheme}://{self.host}:{self.port}"


@dataclass
class ProxyResolution:
    """Complete proxy resolution outcome used by injector, doctor, and CLI."""

    active: bool
    source: str  # "override" | "registry" | "pac" | "port_probe" | "none"
    http_proxy: str | None = None
    https_proxy: str | None = None
    all_proxy: str | None = None
    socks_proxy: str | None = None
    no_proxy: str = "localhost,127.0.0.1,::1"
    client_hint: str | None = None
    registry: RegistryProxyConfig = field(default_factory=RegistryProxyConfig)
    registry_endpoints: ParsedProxyEndpoints = field(default_factory=ParsedProxyEndpoints)
    registry_alive: bool | None = None
    registry_latency_ms: float | None = None
    pac_endpoints: ParsedProxyEndpoints | None = None
    pac_alive: bool | None = None
    detected_listeners: list[DetectedProxyPort] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    @property
    def primary_proxy(self) -> str | None:
        return self.https_proxy or self.http_proxy or self.all_proxy or self.socks_proxy


def read_internet_settings(winreg_module: object | None = None) -> RegistryProxyConfig:
    """Read current user's Windows Internet Settings registry keys safely."""
    reg = winreg_module if winreg_module is not None else _winreg
    if reg is None:
        return RegistryProxyConfig(available=False)

    def _query(key_handle: object, value_name: str, default: object) -> object:
        try:
            val, _ = reg.QueryValueEx(key_handle, value_name)  # type: ignore[attr-defined]
            return val
        except OSError:
            return default

    try:
        with reg.OpenKey(reg.HKEY_CURRENT_USER, INTERNET_SETTINGS_KEY) as key:  # type: ignore[attr-defined]
            raw_enable = _query(key, "ProxyEnable", 0)
            raw_server = _query(key, "ProxyServer", "")
            raw_override = _query(key, "ProxyOverride", "")
            raw_pac = _query(key, "AutoConfigURL", "")
            return RegistryProxyConfig(
                proxy_enable=bool(int(raw_enable)) if isinstance(raw_enable, (int, bool)) else False,
                proxy_server=str(raw_server or "").strip(),
                proxy_override=str(raw_override or "").strip(),
                auto_config_url=str(raw_pac or "").strip(),
                available=True,
            )
    except OSError:
        return RegistryProxyConfig(available=False)


def normalize_proxy_url(raw: str, default_scheme: str = "http") -> str | None:
    """Normalize a bare host:port or schemed URL into a clean proxy URL."""
    token = raw.strip().rstrip("/")
    if not token:
        return None

    match = _SCHEME_RE.match(token)
    if match:
        scheme = match.group(1).lower()
        rest = token[match.end() :]
        if scheme == "socks":
            scheme = "socks5"
        if not rest:
            return None
        return f"{scheme}://{rest}"

    return f"{default_scheme.lower()}://{token}"


def parse_proxy_server(raw: str) -> ParsedProxyEndpoints:
    """Parse Windows ProxyServer formats (bare, schemed URL, or protocol=host:port;...)."""
    text = (raw or "").strip()
    if not text:
        return ParsedProxyEndpoints()

    # Check if this is a protocol-mapped string such as "http=127.0.0.1:7890;https=..."
    # Note: Do not confuse URL query params if a single URL was given.
    is_mapped = ("=" in text) and not _SCHEME_RE.match(text)
    if not is_mapped and ";" in text:
        is_mapped = True

    if not is_mapped:
        url = normalize_proxy_url(text, default_scheme="http")
        if not url:
            return ParsedProxyEndpoints()
        scheme = urllib.parse.urlsplit(url).scheme.lower()
        if scheme.startswith("socks"):
            return ParsedProxyEndpoints(http=url, https=url, socks=url, all_proxy=url)
        return ParsedProxyEndpoints(http=url, https=url, socks=None, all_proxy=url)

    mapping: dict[str, str] = {}
    for part in re.split(r"[;\s,]+", text):
        chunk = part.strip()
        if not chunk:
            continue
        if "=" in chunk:
            proto, val = chunk.split("=", 1)
            proto_key = proto.strip().lower()
            val_clean = val.strip()
            if proto_key and val_clean:
                mapping[proto_key] = val_clean
        elif "default" not in mapping:
            mapping["default"] = chunk

    http_raw = mapping.get("http") or mapping.get("default")
    https_raw = mapping.get("https") or mapping.get("default")
    socks_raw = mapping.get("socks") or mapping.get("socks5") or mapping.get("socks4")

    # Note: In Windows ProxyServer, `https=127.0.0.1:7890` denotes an HTTP CONNECT
    # proxy listening on plain TCP (not TLS-wrapped proxy), so default_scheme="http".
    http_url = normalize_proxy_url(http_raw, default_scheme="http") if http_raw else None
    https_url = normalize_proxy_url(https_raw, default_scheme="http") if https_raw else None
    socks_url = normalize_proxy_url(socks_raw, default_scheme="socks5") if socks_raw else None

    if http_url and not https_url:
        https_url = http_url
    elif https_url and not http_url:
        http_url = https_url

    if not http_url and not https_url and socks_url:
        http_url = socks_url
        https_url = socks_url

    all_url = socks_url or http_url or https_url
    return ParsedProxyEndpoints(
        http=http_url,
        https=https_url,
        socks=socks_url,
        all_proxy=all_url,
    )


def extract_host_port(proxy_url: str) -> tuple[str, int] | None:
    """Extract (host, port) from a schemed or bare proxy string."""
    normalized = normalize_proxy_url(proxy_url, default_scheme="http")
    if not normalized:
        return None
    try:
        parsed = urllib.parse.urlsplit(normalized)
        host = parsed.hostname
        port = parsed.port
        if not host or port is None or not (1 <= port <= 65535):
            return None
        return (host, port)
    except ValueError:
        return None


def check_tcp_port(host: str, port: int, timeout: float = 0.075) -> tuple[bool, float]:
    """Perform a fast (<80ms default) TCP connect check and return (alive, latency_ms)."""
    start = time.perf_counter()
    try:
        with socket.create_connection((host, port), timeout=timeout):
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            return (True, round(elapsed_ms, 2))
    except OSError:
        elapsed_ms = (time.perf_counter() - start) * 1000.0
        return (False, round(elapsed_ms, 2))


def identify_client_by_port(port: int) -> str | None:
    """Return likely Windows proxy client name for a well-known local port."""
    for known_port, _scheme, label in KNOWN_LOCAL_PROXIES:
        if known_port == port:
            return label
    return None


def parse_pac_content(pac_text: str) -> ParsedProxyEndpoints:
    """Extract proxy endpoints from a PAC JavaScript file via directive regex."""
    if not pac_text:
        return ParsedProxyEndpoints()

    http_url: str | None = None
    https_url: str | None = None
    socks_url: str | None = None

    for match in _PAC_DIRECTIVE_RE.finditer(pac_text):
        kind = match.group(1).upper()
        target = match.group(2).strip()
        if not extract_host_port(target):
            continue
        if kind in ("PROXY", "HTTP") and http_url is None:
            http_url = normalize_proxy_url(target, default_scheme="http")
        elif kind == "HTTPS" and https_url is None:
            https_url = normalize_proxy_url(target, default_scheme="https")
        elif kind in ("SOCKS5", "SOCKS") and socks_url is None:
            socks_url = normalize_proxy_url(target, default_scheme="socks5")
        elif kind == "SOCKS4" and socks_url is None:
            socks_url = normalize_proxy_url(target, default_scheme="socks4")

    if http_url and not https_url:
        https_url = http_url
    elif https_url and not http_url:
        http_url = https_url

    if not http_url and not https_url and socks_url:
        http_url = socks_url
        https_url = socks_url

    all_url = socks_url or http_url or https_url
    return ParsedProxyEndpoints(http=http_url, https=https_url, socks=socks_url, all_proxy=all_url)


def fetch_pac_endpoints(auto_config_url: str, timeout: float = 0.8) -> ParsedProxyEndpoints:
    """Fetch AutoConfigURL bypassing env proxies and extract proxy endpoints."""
    url = (auto_config_url or "").strip()
    if not url:
        return ParsedProxyEndpoints()

    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request(url, headers={"User-Agent": "winpxy-pac-resolver/0.2"})
        with opener.open(req, timeout=timeout) as resp:
            raw_bytes = resp.read(262_144)  # Cap PAC read at 256 KB
        text = raw_bytes.decode("utf-8", errors="replace")
        return parse_pac_content(text)
    except Exception:
        return ParsedProxyEndpoints()


def _translate_override_token(token: str) -> list[str]:
    """Translate a single Windows ProxyOverride pattern into NO_PROXY items."""
    item = token.strip()
    if not item:
        return []

    lowered = item.lower()
    if lowered == "<local>":
        return [".local"]

    # IPv4 prefix wildcards such as "127.*", "10.*", "192.168.*", "172.16.*"
    ip_wildcard_match = re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){0,2})\.\*", item)
    if ip_wildcard_match:
        octets = [int(part) for part in ip_wildcard_match.group(1).split(".")]
        if all(0 <= o <= 255 for o in octets):
            if octets[0] == 127:
                return ["127.0.0.1"]
            prefix_bits = len(octets) * 8
            padded = octets + [0] * (4 - len(octets))
            cidr = f"{'.'.join(str(o) for o in padded)}/{prefix_bits}"
            try:
                ipaddress.ip_network(cidr, strict=False)
                return [cidr]
            except ValueError:
                pass

    # Wildcard domain suffix such as "*.local" or "*.corp.internal"
    if item.startswith("*.") and len(item) > 2:
        return [item[1:]]
    if item == "*":
        return ["*"]

    # Drop unsupported inline glob fragments unless it's a clean host/domain/CIDR
    if "*" in item:
        cleaned = item.lstrip("*")
        if cleaned.startswith(".") and len(cleaned) > 1:
            return [cleaned]
        return []

    return [item]


def normalize_no_proxy(proxy_override: str = "", extra: Iterable[str] = ()) -> str:
    """Convert Windows semicolon ProxyOverride into safe comma-separated NO_PROXY.

    Always guarantees `localhost,127.0.0.1,::1` at the front so local AI & dev
    servers (Ollama, ComfyUI, local MCP servers, Vite, etc.) never break.
    """
    result: list[str] = []
    seen_lower: set[str] = set()

    def _add(entry: str) -> None:
        val = entry.strip()
        if not val:
            return
        key = val.lower()
        if key not in seen_lower:
            seen_lower.add(key)
            result.append(val)

    for core in CORE_LOOPBACK_HOSTS:
        _add(core)

    if proxy_override:
        for raw_token in re.split(r"[;,\s]+", proxy_override):
            for translated in _translate_override_token(raw_token):
                _add(translated)

    for extra_token in extra:
        for sub in re.split(r"[;,\s]+", extra_token):
            for translated in _translate_override_token(sub):
                _add(translated)

    return ",".join(result)


def scan_local_proxy_ports(
    host: str = "127.0.0.1",
    timeout: float = 0.075,
    ports: Sequence[tuple[int, str, str]] | None = None,
    port_checker: PortChecker | None = None,
) -> list[DetectedProxyPort]:
    """Concurrently probe well-known local proxy ports in <80ms wall time."""
    candidates = tuple(ports) if ports is not None else KNOWN_LOCAL_PROXIES
    checker = port_checker or check_tcp_port
    if not candidates:
        return []

    def _probe_one(entry: tuple[int, str, str]) -> DetectedProxyPort | None:
        port, scheme, client_name = entry
        alive, latency_ms = checker(host, port, timeout)
        if alive:
            return DetectedProxyPort(
                host=host,
                port=port,
                scheme=scheme,
                client_name=client_name,
                latency_ms=latency_ms,
            )
        return None

    max_workers = min(len(candidates), 10)
    with ThreadPoolExecutor(max_workers=max_workers) as pool:
        probed = list(pool.map(_probe_one, candidates))

    return [item for item in probed if item is not None]


def _endpoints_from_detected(listener: DetectedProxyPort) -> ParsedProxyEndpoints:
    url = listener.url
    if listener.scheme.startswith("socks"):
        return ParsedProxyEndpoints(http=url, https=url, socks=url, all_proxy=url)
    return ParsedProxyEndpoints(http=url, https=url, socks=None, all_proxy=url)


def resolve_proxy(
    explicit_proxy: str | None = None,
    *,
    registry: RegistryProxyConfig | None = None,
    probe_fallback: bool = True,
    fallback_on_dead_registry: bool = True,
    verify_port: bool = True,
    timeout: float = 0.075,
    port_checker: PortChecker | None = None,
    pac_fetcher: Callable[[str, float], ParsedProxyEndpoints] | None = None,
) -> ProxyResolution:
    """Resolve the active Windows proxy with liveness verification and port fallback."""
    checker = port_checker or check_tcp_port
    fetcher = pac_fetcher or fetch_pac_endpoints
    reg = registry if registry is not None else read_internet_settings()
    no_proxy = normalize_no_proxy(reg.proxy_override)
    reg_endpoints = parse_proxy_server(reg.proxy_server)
    warnings: list[str] = []

    detected = (
        scan_local_proxy_ports(timeout=timeout, port_checker=checker)
        if probe_fallback
        else []
    )

    # 1. Explicit CLI --proxy override
    if explicit_proxy:
        override_ep = parse_proxy_server(explicit_proxy)
        primary = override_ep.primary
        client_hint = None
        if primary:
            hp = extract_host_port(primary)
            if hp:
                client_hint = identify_client_by_port(hp[1])
                if verify_port:
                    alive, _lat = checker(hp[0], hp[1], timeout)
                    if not alive:
                        warnings.append(
                            f"Explicit proxy {hp[0]}:{hp[1]} did not accept a TCP connection."
                        )
        return ProxyResolution(
            active=not override_ep.is_empty,
            source="override" if not override_ep.is_empty else "none",
            http_proxy=override_ep.http,
            https_proxy=override_ep.https,
            all_proxy=override_ep.all_proxy,
            socks_proxy=override_ep.socks,
            no_proxy=no_proxy,
            client_hint=client_hint,
            registry=reg,
            registry_endpoints=reg_endpoints,
            detected_listeners=detected,
            warnings=warnings,
        )

    # 2. Windows Registry System Proxy (ProxyEnable == 1 and ProxyServer present)
    registry_alive: bool | None = None
    registry_latency_ms: float | None = None

    if reg.proxy_enable and not reg_endpoints.is_empty:
        primary = reg_endpoints.primary
        hp = extract_host_port(primary) if primary else None
        if hp and verify_port:
            registry_alive, registry_latency_ms = checker(hp[0], hp[1], timeout)
        elif hp:
            registry_alive = True

        if registry_alive:
            client_hint = identify_client_by_port(hp[1]) if hp else None
            return ProxyResolution(
                active=True,
                source="registry",
                http_proxy=reg_endpoints.http,
                https_proxy=reg_endpoints.https,
                all_proxy=reg_endpoints.all_proxy,
                socks_proxy=reg_endpoints.socks,
                no_proxy=no_proxy,
                client_hint=client_hint,
                registry=reg,
                registry_endpoints=reg_endpoints,
                registry_alive=True,
                registry_latency_ms=registry_latency_ms,
                detected_listeners=detected,
                warnings=warnings,
            )

        target_desc = f"{hp[0]}:{hp[1]}" if hp else reg.proxy_server
        warnings.append(
            f"Windows System Proxy is ON ({target_desc}), but port is NOT listening!"
        )
        if not fallback_on_dead_registry:
            return ProxyResolution(
                active=False,
                source="none",
                no_proxy=no_proxy,
                registry=reg,
                registry_endpoints=reg_endpoints,
                registry_alive=False,
                registry_latency_ms=registry_latency_ms,
                detected_listeners=detected,
                warnings=warnings,
            )

    # 3. PAC AutoConfigURL
    pac_endpoints: ParsedProxyEndpoints | None = None
    pac_alive: bool | None = None
    if reg.auto_config_url:
        pac_endpoints = fetcher(reg.auto_config_url, max(timeout * 8, 0.5))
        if not pac_endpoints.is_empty and pac_endpoints.primary:
            hp = extract_host_port(pac_endpoints.primary)
            if hp and verify_port:
                pac_alive, _ = checker(hp[0], hp[1], timeout)
            else:
                pac_alive = True
            if pac_alive:
                client_hint = identify_client_by_port(hp[1]) if hp else "PAC Proxy"
                return ProxyResolution(
                    active=True,
                    source="pac",
                    http_proxy=pac_endpoints.http,
                    https_proxy=pac_endpoints.https,
                    all_proxy=pac_endpoints.all_proxy,
                    socks_proxy=pac_endpoints.socks,
                    no_proxy=no_proxy,
                    client_hint=client_hint,
                    registry=reg,
                    registry_endpoints=reg_endpoints,
                    registry_alive=registry_alive,
                    registry_latency_ms=registry_latency_ms,
                    pac_endpoints=pac_endpoints,
                    pac_alive=True,
                    detected_listeners=detected,
                    warnings=warnings,
                )
            warnings.append(
                f"PAC AutoConfigURL ({reg.auto_config_url}) resolved to a dead proxy port."
            )

    # 4. Smart Local Port Fallback Probe (e.g. TUN mode or System Proxy toggled off)
    if probe_fallback and detected:
        # Prefer dedicated proxy ports first; if both HTTP and SOCKS of same suite exist,
        # pair them cleanly (e.g. Clash 7890 + 7891, or v2rayN 10809 + 10808).
        best = detected[0]
        ep = _endpoints_from_detected(best)
        by_port = {d.port: d for d in detected}
        if best.port == 7890 and 7891 in by_port:
            socks_u = by_port[7891].url
            ep = ParsedProxyEndpoints(http=best.url, https=best.url, socks=socks_u, all_proxy=socks_u)
        elif best.port == 10809 and 10808 in by_port:
            socks_u = by_port[10808].url
            ep = ParsedProxyEndpoints(http=best.url, https=best.url, socks=socks_u, all_proxy=socks_u)

        return ProxyResolution(
            active=True,
            source="port_probe",
            http_proxy=ep.http,
            https_proxy=ep.https,
            all_proxy=ep.all_proxy,
            socks_proxy=ep.socks,
            no_proxy=no_proxy,
            client_hint=best.client_name,
            registry=reg,
            registry_endpoints=reg_endpoints,
            registry_alive=registry_alive,
            registry_latency_ms=registry_latency_ms,
            pac_endpoints=pac_endpoints,
            pac_alive=pac_alive,
            detected_listeners=detected,
            warnings=warnings,
        )

    return ProxyResolution(
        active=False,
        source="none",
        no_proxy=no_proxy,
        registry=reg,
        registry_endpoints=reg_endpoints,
        registry_alive=registry_alive,
        registry_latency_ms=registry_latency_ms,
        pac_endpoints=pac_endpoints,
        pac_alive=pac_alive,
        detected_listeners=detected,
        warnings=warnings,
    )
