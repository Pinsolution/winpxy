"""Connectivity & Conflict Doctor (`pxy doctor`)."""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor
import configparser
from dataclasses import dataclass, field
import os
from pathlib import Path
import re
import shutil
import socket
import ssl
import subprocess
import sys
import time
from typing import Any, Callable, Mapping, Sequence
import urllib.parse

from . import __version__
from .detector import (
    PortChecker,
    ProxyResolution,
    check_tcp_port,
    extract_host_port,
    normalize_proxy_url,
    resolve_proxy,
)
from .injector import CORE_PROXY_KEYS, NODE_HELPER_KEYS, detect_current_shell

DEFAULT_PROBE_TARGETS: tuple[tuple[str, str], ...] = (
    ("GitHub", "github.com"),
    ("PyPI", "pypi.org"),
    ("npm Registry", "registry.npmjs.org"),
    ("HuggingFace", "huggingface.co"),
    ("OpenAI API", "api.openai.com"),
    ("Gemini API", "generativelanguage.googleapis.com"),
)

EndpointProber = Callable[[str, str | None, float], tuple[bool, float | None, str]]


@dataclass
class DoctorIssue:
    """Single diagnostic finding with optional actionable 1-line fix command."""

    severity: str  # "error" | "warning" | "info"
    code: str
    title: str
    detail: str
    fix_command: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "severity": self.severity,
            "code": self.code,
            "title": self.title,
            "detail": self.detail,
            "fix_command": self.fix_command,
        }


@dataclass
class ToolProxyAudit:
    """Audit result for a hardcoded dev-tool proxy setting (git, npm, pip, node)."""

    tool: str
    key: str
    value: str | None
    alive: bool | None = None
    drifted: bool = False
    location: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool": self.tool,
            "key": self.key,
            "value": self.value,
            "alive": self.alive,
            "drifted": self.drifted,
            "location": self.location,
        }


@dataclass
class EndpointProbeResult:
    """Direct vs Proxied HTTPS reachability & latency measurement for one host."""

    name: str
    host: str
    direct_ok: bool
    direct_ms: float | None
    direct_detail: str
    proxied_ok: bool | None
    proxied_ms: float | None
    proxied_detail: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "host": self.host,
            "direct_ok": self.direct_ok,
            "direct_ms": self.direct_ms,
            "direct_detail": self.direct_detail,
            "proxied_ok": self.proxied_ok,
            "proxied_ms": self.proxied_ms,
            "proxied_detail": self.proxied_detail,
        }


@dataclass
class DoctorReport:
    """Structured diagnostic report produced by `run_doctor`."""

    resolution: ProxyResolution
    env_snapshot: dict[str, str]
    tool_audits: list[ToolProxyAudit] = field(default_factory=list)
    endpoints: list[EndpointProbeResult] = field(default_factory=list)
    issues: list[DoctorIssue] = field(default_factory=list)
    fixes: list[str] = field(default_factory=list)
    offline: bool = False
    shell_hint: str = "pwsh"

    @property
    def healthy(self) -> bool:
        return not any(issue.severity == "error" for issue in self.issues)

    def to_dict(self) -> dict[str, Any]:
        res = self.resolution
        return {
            "version": __version__,
            "healthy": self.healthy,
            "offline": self.offline,
            "shell_hint": self.shell_hint,
            "resolution": {
                "active": res.active,
                "source": res.source,
                "primary_proxy": res.primary_proxy,
                "http_proxy": res.http_proxy,
                "https_proxy": res.https_proxy,
                "all_proxy": res.all_proxy,
                "socks_proxy": res.socks_proxy,
                "no_proxy": res.no_proxy,
                "client_hint": res.client_hint,
                "registry": {
                    "available": res.registry.available,
                    "proxy_enable": res.registry.proxy_enable,
                    "proxy_server": res.registry.proxy_server,
                    "proxy_override": res.registry.proxy_override,
                    "auto_config_url": res.registry.auto_config_url,
                    "alive": res.registry_alive,
                    "latency_ms": res.registry_latency_ms,
                },
                "detected_listeners": [
                    {
                        "host": item.host,
                        "port": item.port,
                        "scheme": item.scheme,
                        "url": item.url,
                        "client_name": item.client_name,
                        "latency_ms": item.latency_ms,
                    }
                    for item in res.detected_listeners
                ],
                "warnings": list(res.warnings),
            },
            "environment": dict(self.env_snapshot),
            "tool_audits": [item.to_dict() for item in self.tool_audits],
            "endpoints": [item.to_dict() for item in self.endpoints],
            "issues": [item.to_dict() for item in self.issues],
            "fixes": list(self.fixes),
        }


def _sanitize_display_path(path: Path, home_dir: Path | None = None) -> str:
    """Mask local username directories (`C:\\Users\\Alice\\...` -> `~\\...`) for safe sharing."""
    raw = str(path)
    appdata = os.environ.get("APPDATA")
    if appdata and raw.lower().startswith(appdata.lower()):
        suffix = raw[len(appdata) :].lstrip("\\/")
        return f"%APPDATA%\\{suffix}" if suffix else "%APPDATA%"
    home = str(home_dir or Path.home())
    if home and raw.lower().startswith(home.lower()):
        suffix = raw[len(home) :].lstrip("\\/")
        sep = "\\" if os.name == "nt" else "/"
        return f"~{sep}{suffix}" if suffix else "~"
    return raw


def _activation_one_liner(shell_hint: str, *, unset: bool = False) -> str:
    flag = " --unset" if unset else ""
    if shell_hint == "bash":
        return f'eval "$(pxy env --shell bash{flag})"'
    if shell_hint == "cmd":
        return f'for /f "delims=" %i in (\'pxy env --shell cmd{flag}\') do @%i'
    return f"pxy env --shell pwsh{flag} | Invoke-Expression"


def _same_endpoint(url_a: str | None, url_b: str | None) -> bool:
    if not url_a or not url_b:
        return False
    hp_a = extract_host_port(url_a)
    hp_b = extract_host_port(url_b)
    if hp_a and hp_b:
        host_a = "127.0.0.1" if hp_a[0].lower() == "localhost" else hp_a[0].lower()
        host_b = "127.0.0.1" if hp_b[0].lower() == "localhost" else hp_b[0].lower()
        return host_a == host_b and hp_a[1] == hp_b[1]
    return normalize_proxy_url(url_a) == normalize_proxy_url(url_b)


def audit_environment(
    resolution: ProxyResolution,
    env: Mapping[str, str],
    *,
    port_checker: PortChecker | None = None,
    shell_hint: str = "pwsh",
) -> tuple[dict[str, str], list[DoctorIssue]]:
    """Audit current shell environment variables for dead ports, drift, and NO_PROXY gaps."""
    checker = port_checker or check_tcp_port
    issues: list[DoctorIssue] = []

    # Preserve exact case keys present in `env` so POSIX/Git Bash case mismatches are caught,
    # while falling back to case-insensitive lookup on Windows os.environ when needed.
    tracked_names = CORE_PROXY_KEYS + NODE_HELPER_KEYS
    snapshot: dict[str, str] = {}
    exact_keys = set(env.keys())
    is_case_insensitive_os_env = env is os.environ and os.name == "nt"

    for key in tracked_names:
        if key in exact_keys:
            val = env[key]
            if val:
                snapshot[key] = val
        elif is_case_insensitive_os_env and key.isupper() and key in env:
            val = env[key]
            if val:
                snapshot[key] = val

    # Lookup helpers
    def _get_ci(name_upper: str) -> str | None:
        if name_upper in snapshot:
            return snapshot[name_upper]
        lower = name_upper.lower()
        if lower in snapshot:
            return snapshot[lower]
        for k, v in env.items():
            if k.upper() == name_upper and v:
                return v
        return None

    env_http = _get_ci("HTTP_PROXY")
    env_https = _get_ci("HTTPS_PROXY")
    env_all = _get_ci("ALL_PROXY")
    env_no_proxy = _get_ci("NO_PROXY")
    any_env_proxy = env_https or env_http or env_all

    # 1. Check case mismatches when both upper and lower exist with distinct values
    for upper_key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        lower_key = upper_key.lower()
        if upper_key in exact_keys and lower_key in exact_keys:
            u_val = env[upper_key]
            l_val = env[lower_key]
            if u_val and l_val and u_val != l_val:
                issues.append(
                    DoctorIssue(
                        severity="warning",
                        code="env_case_mismatch",
                        title=f"Case mismatch between {upper_key} and {lower_key}",
                        detail=f"{upper_key}='{u_val}' vs {lower_key}='{l_val}'. Picky CLI tools may route inconsistently.",
                        fix_command=_activation_one_liner(shell_hint),
                    )
                )

    # 2. Check dead ports and drift across HTTP_PROXY / HTTPS_PROXY / ALL_PROXY
    checked_ports: dict[tuple[str, int], bool] = {}
    for var_label, val in (
        ("HTTP_PROXY", env_http),
        ("HTTPS_PROXY", env_https),
        ("ALL_PROXY", env_all),
    ):
        if not val:
            continue
        hp = extract_host_port(val)
        if not hp:
            issues.append(
                DoctorIssue(
                    severity="error",
                    code="env_malformed_url",
                    title=f"{var_label} contains an invalid proxy URL",
                    detail=f"Current value '{val}' could not be parsed as host:port.",
                    fix_command=_activation_one_liner(
                        shell_hint, unset=not resolution.active
                    ),
                )
            )
            continue

        if hp not in checked_ports:
            alive, _ = checker(hp[0], hp[1], 0.08)
            checked_ports[hp] = alive
        else:
            alive = checked_ports[hp]

        if not alive:
            issues.append(
                DoctorIssue(
                    severity="error",
                    code="env_dead_port",
                    title=f"Stale {var_label} points to a DEAD port ({hp[0]}:{hp[1]})",
                    detail=(
                        f"{var_label}='{val}', which refused TCP connection. "
                        "Commands like curl, pip, git, and AI CLIs will hang or fail!"
                    ),
                    fix_command=_activation_one_liner(
                        shell_hint, unset=not resolution.active
                    ),
                )
            )
        elif resolution.active:
            expected = (
                resolution.all_proxy
                if var_label == "ALL_PROXY"
                else (resolution.https_proxy if var_label == "HTTPS_PROXY" else resolution.http_proxy)
            )
            if expected and not _same_endpoint(val, expected):
                issues.append(
                    DoctorIssue(
                        severity="warning",
                        code="env_port_drift",
                        title=f"{var_label} differs from active Windows proxy",
                        detail=f"Shell has {var_label}='{val}', while Windows active proxy is '{expected}'.",
                        fix_command=_activation_one_liner(shell_hint),
                    )
                )

    # 3. Partial HTTP/HTTPS configuration
    if env_http and not env_https:
        issues.append(
            DoctorIssue(
                severity="warning",
                code="env_missing_https_proxy",
                title="HTTP_PROXY is set without HTTPS_PROXY",
                detail="HTTPS traffic (GitHub, OpenAI, Gemini, PyPI, npm) ignores HTTP_PROXY in most SDKs.",
                fix_command=_activation_one_liner(shell_hint),
            )
        )

    # 4. Active Windows proxy not injected into current shell
    if resolution.active and not any_env_proxy:
        issues.append(
            DoctorIssue(
                severity="info",
                code="env_not_injected",
                title="Current terminal session has no proxy env vars set",
                detail=(
                    f"Active proxy {resolution.primary_proxy} ({resolution.client_hint or resolution.source}) "
                    "is ready, but terminal tools won't use it automatically."
                ),
                fix_command=_activation_one_liner(shell_hint),
            )
        )

    # 5. Safe NO_PROXY loopback audit
    if any_env_proxy:
        raw_tokens = {
            tok.strip().lower()
            for tok in re.split(r"[,;\s]+", env_no_proxy or "")
            if tok.strip()
        }
        missing_loopback = [
            host for host in ("localhost", "127.0.0.1") if host not in raw_tokens
        ]
        has_win_wildcards = any("*" in tok or tok == "<local>" for tok in raw_tokens)
        if missing_loopback or has_win_wildcards:
            reasons: list[str] = []
            if missing_loopback:
                reasons.append(f"missing {', '.join(missing_loopback)}")
            if has_win_wildcards:
                reasons.append("contains unexpanded Windows wildcards (e.g. 127.* or <local>)")
            issues.append(
                DoctorIssue(
                    severity="warning",
                    code="unsafe_no_proxy",
                    title="NO_PROXY does not safely protect localhost / loopback services",
                    detail=(
                        f"NO_PROXY is {'; '.join(reasons)}. Local AI/dev servers "
                        "(Ollama :11434, ComfyUI :8188, local MCP) may break through proxy!"
                    ),
                    fix_command=_activation_one_liner(shell_hint),
                )
            )

        # 6. Node 22+ NODE_USE_ENV_PROXY tip
        if _get_ci("NODE_USE_ENV_PROXY") != "1":
            issues.append(
                DoctorIssue(
                    severity="info",
                    code="missing_node_use_env_proxy",
                    title="NODE_USE_ENV_PROXY=1 is not set for Node.js 22+ native fetch",
                    detail="Node-based coding agents (claude, gemini, codex) need NODE_USE_ENV_PROXY=1 to respect HTTPS_PROXY.",
                    fix_command=_activation_one_liner(shell_hint),
                )
            )

    return snapshot, issues


def _read_git_global_proxy(key: str) -> str | None:
    if not shutil.which("git"):
        return None
    try:
        proc = subprocess.run(
            ["git", "config", "--global", "--get", key],
            capture_output=True,
            text=True,
            timeout=1.5,
            check=False,
        )
        if proc.returncode == 0:
            val = proc.stdout.strip()
            return val or None
        return None
    except (OSError, subprocess.SubprocessError):
        return None


def _read_npmrc_proxies(npmrc_path: Path) -> dict[str, str]:
    result: dict[str, str] = {}
    if not npmrc_path.is_file():
        return result
    try:
        content = npmrc_path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return result

    for raw_line in content.splitlines():
        line = raw_line.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if "=" in line:
            k, v = line.split("=", 1)
            k_clean = k.strip().lower()
            v_clean = v.strip().strip('"').strip("'")
            if k_clean in ("proxy", "https-proxy") and v_clean and v_clean.lower() != "null":
                result[k_clean] = v_clean
    return result


def _read_pip_proxy(home_dir: Path) -> tuple[str | None, Path | None]:
    candidates: list[Path] = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "pip" / "pip.ini")
    candidates.extend(
        [
            home_dir / "pip" / "pip.ini",
            home_dir / ".config" / "pip" / "pip.conf",
            home_dir / ".pip" / "pip.conf",
        ]
    )

    seen: set[Path] = set()
    for path in candidates:
        if path in seen or not path.is_file():
            continue
        seen.add(path)
        parser = configparser.ConfigParser()
        try:
            parser.read(path, encoding="utf-8")
            if parser.has_option("global", "proxy"):
                val = parser.get("global", "proxy").strip()
                if val:
                    return val, path
        except (OSError, configparser.Error):
            continue
    return None, None


def audit_dev_tools(
    resolution: ProxyResolution,
    env: Mapping[str, str],
    *,
    home_dir: Path | None = None,
    run_git: bool = True,
    port_checker: PortChecker | None = None,
) -> tuple[list[ToolProxyAudit], list[DoctorIssue]]:
    """Inspect hardcoded git, npm (.npmrc), pip (pip.ini), and Node proxy settings."""
    checker = port_checker or check_tcp_port
    home = home_dir or Path.home()
    audits: list[ToolProxyAudit] = []
    issues: list[DoctorIssue] = []

    def _inspect_setting(
        tool: str,
        key: str,
        val: str | None,
        location: str | None,
        sync_flag: str | None,
    ) -> None:
        if not val:
            audits.append(ToolProxyAudit(tool=tool, key=key, value=None, location=location))
            return

        hp = extract_host_port(val)
        alive: bool | None = None
        if hp:
            alive, _ = checker(hp[0], hp[1], 0.08)

        expected = resolution.https_proxy or resolution.http_proxy
        drifted = bool(resolution.active and expected and not _same_endpoint(val, expected))
        audits.append(
            ToolProxyAudit(
                tool=tool,
                key=key,
                value=val,
                alive=alive,
                drifted=drifted,
                location=location,
            )
        )

        if alive is False:
            fix = (
                f"pxy sync {sync_flag}" + ("" if resolution.active else " --unset")
                if sync_flag
                else None
            )
            issues.append(
                DoctorIssue(
                    severity="error",
                    code=f"{tool}_dead_proxy",
                    title=f"Hardcoded {tool} proxy ({key}) points to a DEAD port",
                    detail=(
                        f"{tool} ({key}='{val}') overrides terminal env vars and will fail!"
                    ),
                    fix_command=fix,
                )
            )
        elif drifted:
            fix = f"pxy sync {sync_flag}" if sync_flag else None
            issues.append(
                DoctorIssue(
                    severity="warning",
                    code=f"{tool}_proxy_drift",
                    title=f"Hardcoded {tool} proxy ({key}) differs from active Windows proxy",
                    detail=f"{tool} uses '{val}', while active Windows proxy is '{expected}'.",
                    fix_command=fix,
                )
            )

    # 1. Git global proxy
    if run_git:
        git_http = _read_git_global_proxy("http.proxy")
        git_https = _read_git_global_proxy("https.proxy")
        _inspect_setting("git", "http.proxy", git_http, "~/.gitconfig", "--git")
        _inspect_setting("git", "https.proxy", git_https, "~/.gitconfig", "--git")

    # 2. npm ~/.npmrc
    npmrc_path = home / ".npmrc"
    npm_proxies = _read_npmrc_proxies(npmrc_path)
    display_npmrc = _sanitize_display_path(npmrc_path, home)
    _inspect_setting("npm", "proxy", npm_proxies.get("proxy"), display_npmrc, "--npm")
    _inspect_setting(
        "npm", "https-proxy", npm_proxies.get("https-proxy"), display_npmrc, "--npm"
    )

    # 3. pip (pip.ini / pip.conf)
    pip_proxy, pip_path = _read_pip_proxy(home)
    display_pip = _sanitize_display_path(pip_path, home) if pip_path else "pip.ini"
    _inspect_setting("pip", "global.proxy", pip_proxy, display_pip, None)

    # 4. Node.js NODE_USE_ENV_PROXY status
    node_flag = None
    for k, v in env.items():
        if k.upper() == "NODE_USE_ENV_PROXY":
            node_flag = v
            break
    audits.append(
        ToolProxyAudit(
            tool="node",
            key="NODE_USE_ENV_PROXY",
            value=node_flag,
            alive=None,
            drifted=False,
            location="env",
        )
    )

    return audits, issues


def _recv_until(sock: socket.socket, marker: bytes, max_bytes: int = 16384) -> bytes:
    buf = bytearray()
    while marker not in buf and len(buf) < max_bytes:
        chunk = sock.recv(1024)
        if not chunk:
            break
        buf.extend(chunk)
    return bytes(buf)


def _recv_exact(sock: socket.socket, count: int) -> bytes:
    buf = bytearray()
    while len(buf) < count:
        chunk = sock.recv(count - len(buf))
        if not chunk:
            raise ConnectionError("Unexpected EOF during proxy handshake")
        buf.extend(chunk)
    return bytes(buf)


def _open_http_connect_tunnel(
    sock: socket.socket,
    target_host: str,
    target_port: int,
    proxy_parsed: urllib.parse.SplitResult,
) -> None:
    headers = [
        f"CONNECT {target_host}:{target_port} HTTP/1.1",
        f"Host: {target_host}:{target_port}",
        f"User-Agent: winpxy/{__version__}",
        "Proxy-Connection: Keep-Alive",
    ]
    if proxy_parsed.username:
        user = urllib.parse.unquote(proxy_parsed.username)
        pwd = urllib.parse.unquote(proxy_parsed.password or "")
        token = base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii")
        headers.append(f"Proxy-Authorization: Basic {token}")
    payload = ("\r\n".join(headers) + "\r\n\r\n").encode("ascii")
    sock.sendall(payload)

    resp = _recv_until(sock, b"\r\n\r\n")
    first_line = resp.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
    parts = first_line.split()
    if len(parts) < 2 or parts[1] != "200":
        raise ConnectionError(f"Proxy CONNECT failed: {first_line or 'empty response'}")


def _open_socks5_tunnel(
    sock: socket.socket,
    target_host: str,
    target_port: int,
    proxy_parsed: urllib.parse.SplitResult,
) -> None:
    has_auth = bool(proxy_parsed.username)
    if has_auth:
        sock.sendall(b"\x05\x02\x00\x02")
    else:
        sock.sendall(b"\x05\x01\x00")

    ver, method = _recv_exact(sock, 2)
    if ver != 5 or method == 0xFF:
        raise ConnectionError("SOCKS5 proxy rejected authentication methods")

    if method == 0x02:
        user_b = urllib.parse.unquote(proxy_parsed.username or "").encode("utf-8")
        pwd_b = urllib.parse.unquote(proxy_parsed.password or "").encode("utf-8")
        sock.sendall(
            b"\x01" + bytes([len(user_b)]) + user_b + bytes([len(pwd_b)]) + pwd_b
        )
        _aver, status = _recv_exact(sock, 2)
        if status != 0x00:
            raise ConnectionError("SOCKS5 username/password authentication failed")
    elif method != 0x00:
        raise ConnectionError(f"Unsupported SOCKS5 auth method: {method}")

    host_bytes = target_host.encode("idna")
    req = (
        b"\x05\x01\x00\x03"
        + bytes([len(host_bytes)])
        + host_bytes
        + target_port.to_bytes(2, "big")
    )
    sock.sendall(req)

    ver, rep, _rsv, atyp = _recv_exact(sock, 4)
    if ver != 5 or rep != 0x00:
        raise ConnectionError(f"SOCKS5 CONNECT failed (reply code {rep})")

    if atyp == 0x01:  # IPv4
        _recv_exact(sock, 4 + 2)
    elif atyp == 0x03:  # Domain
        dlen = _recv_exact(sock, 1)[0]
        _recv_exact(sock, dlen + 2)
    elif atyp == 0x04:  # IPv6
        _recv_exact(sock, 16 + 2)


def probe_https_endpoint(
    host: str,
    proxy_url: str | None = None,
    timeout: float = 2.5,
) -> tuple[bool, float | None, str]:
    """Measure HTTPS TCP + TLS + HTTP HEAD round-trip latency directly or via HTTP/SOCKS5 proxy."""
    ssl_ctx = ssl.create_default_context()
    start = time.perf_counter()
    raw_sock: socket.socket | None = None
    try:
        if proxy_url:
            norm = normalize_proxy_url(proxy_url, default_scheme="http")
            if not norm:
                return (False, None, "invalid proxy")
            parsed = urllib.parse.urlsplit(norm)
            p_host = parsed.hostname
            p_port = parsed.port
            if not p_host or p_port is None:
                return (False, None, "invalid proxy")

            raw_sock = socket.create_connection((p_host, p_port), timeout=timeout)
            raw_sock.settimeout(timeout)
            scheme = parsed.scheme.lower()
            if scheme in ("socks5", "socks5h", "socks"):
                _open_socks5_tunnel(raw_sock, host, 443, parsed)
            elif scheme in ("http", "https"):
                if scheme == "https":
                    raw_sock = ssl_ctx.wrap_socket(raw_sock, server_hostname=p_host)
                _open_http_connect_tunnel(raw_sock, host, 443, parsed)
            else:
                return (False, None, f"unsupported scheme {scheme}")
        else:
            raw_sock = socket.create_connection((host, 443), timeout=timeout)
            raw_sock.settimeout(timeout)

        with ssl_ctx.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
            raw_sock = None  # ownership transferred to tls_sock
            tls_sock.settimeout(timeout)
            head_req = (
                f"HEAD / HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"User-Agent: winpxy/{__version__}\r\n"
                f"Accept: */*\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            tls_sock.sendall(head_req)
            line_bytes = _recv_until(tls_sock, b"\r\n", max_bytes=2048)
            elapsed_ms = round((time.perf_counter() - start) * 1000.0, 1)
            status_line = line_bytes.split(b"\r\n", 1)[0].decode("latin-1", errors="replace")
            parts = status_line.split()
            code = parts[1] if len(parts) >= 2 and parts[1].isdigit() else "TLS-OK"
            return (True, elapsed_ms, f"HTTP {code}" if code.isdigit() else code)
    except socket.timeout:
        return (False, None, "timeout")
    except ssl.SSLError as exc:
        reason = getattr(exc, "reason", None) or "TLS error"
        return (False, None, str(reason)[:28])
    except OSError as exc:
        msg = exc.strerror or str(exc) or "unreachable"
        return (False, None, msg[:28])
    finally:
        if raw_sock is not None:
            try:
                raw_sock.close()
            except OSError:
                pass


def probe_endpoints_matrix(
    proxy_url: str | None,
    *,
    targets: Sequence[tuple[str, str]] | None = None,
    timeout: float = 2.5,
    prober: EndpointProber | None = None,
) -> list[EndpointProbeResult]:
    """Concurrently probe Direct vs Proxied HTTPS reachability across key dev targets."""
    endpoints = tuple(targets) if targets is not None else DEFAULT_PROBE_TARGETS
    probe_fn = prober or probe_https_endpoint
    if not endpoints:
        return []

    def _run_target(entry: tuple[str, str]) -> EndpointProbeResult:
        name, host = entry
        d_ok, d_ms, d_detail = probe_fn(host, None, timeout)
        if proxy_url:
            p_ok, p_ms, p_detail = probe_fn(host, proxy_url, timeout)
        else:
            p_ok, p_ms, p_detail = (None, None, "no active proxy")
        return EndpointProbeResult(
            name=name,
            host=host,
            direct_ok=d_ok,
            direct_ms=d_ms,
            direct_detail=d_detail,
            proxied_ok=p_ok,
            proxied_ms=p_ms,
            proxied_detail=p_detail,
        )

    with ThreadPoolExecutor(max_workers=min(len(endpoints), 6)) as pool:
        return list(pool.map(_run_target, endpoints))


def run_doctor(
    *,
    offline: bool = False,
    explicit_proxy: str | None = None,
    env: Mapping[str, str] | None = None,
    resolution: ProxyResolution | None = None,
    timeout: float = 2.5,
    home_dir: Path | None = None,
    run_git: bool = True,
    port_checker: PortChecker | None = None,
    prober: EndpointProber | None = None,
) -> DoctorReport:
    """Execute the full 5-stage Windows proxy connectivity & conflict audit."""
    environ = env if env is not None else os.environ
    checker = port_checker or check_tcp_port
    shell_hint = detect_current_shell(environ)

    res = (
        resolution
        if resolution is not None
        else resolve_proxy(explicit_proxy=explicit_proxy, port_checker=checker)
    )

    issues: list[DoctorIssue] = []

    # Stage 1: Registry & active listener findings
    if res.registry.proxy_enable and res.registry_alive is False:
        hp = extract_host_port(res.registry.proxy_server)
        dead_desc = f"{hp[0]}:{hp[1]}" if hp else res.registry.proxy_server
        fallback_note = (
            f" Falling back to live listener {res.primary_proxy} ({res.client_hint})."
            if res.active and res.source == "port_probe"
            else ""
        )
        issues.append(
            DoctorIssue(
                severity="error",
                code="registry_dead_port",
                title=f"Windows System Proxy is ON ({dead_desc}), but port is DEAD",
                detail=(
                    "Your proxy client (Clash / v2rayN) was likely closed without disabling "
                    f"System Proxy.{fallback_note}"
                ),
                fix_command=(
                    "Restart your proxy client, or turn off Windows Settings > Network & Internet > Proxy"
                ),
            )
        )

    # Stage 2: Environment drift & NO_PROXY audit
    env_snapshot, env_issues = audit_environment(
        res, environ, port_checker=checker, shell_hint=shell_hint
    )
    issues.extend(env_issues)

    # Stage 3: Dev tool hardcoded proxy audit
    tool_audits, tool_issues = audit_dev_tools(
        res,
        environ,
        home_dir=home_dir,
        run_git=run_git,
        port_checker=checker,
    )
    issues.extend(tool_issues)

    # Stage 4: Live endpoint reachability matrix
    endpoints: list[EndpointProbeResult] = []
    if not offline:
        endpoints = probe_endpoints_matrix(
            res.primary_proxy if res.active else None,
            timeout=timeout,
            prober=prober,
        )
        if res.active and endpoints:
            proxied_failures = [e for e in endpoints if e.proxied_ok is False]
            if len(proxied_failures) == len(endpoints):
                issues.append(
                    DoctorIssue(
                        severity="error",
                        code="proxy_upstream_unreachable",
                        title="Local proxy port is open, but ALL upstream HTTPS probes failed",
                        detail=(
                            f"Proxy {res.primary_proxy} accepted local TCP, yet failed to reach "
                            "GitHub/PyPI/OpenAI/Gemini. Check your Clash/v2rayN upstream node or subscription."
                        ),
                        fix_command="Switch upstream node in Clash / Mihomo / v2rayN and re-run: pxy doctor",
                    )
                )

    # Stage 5: Deduplicated actionable fix prescriptions
    fixes: list[str] = []
    seen_fixes: set[str] = set()
    for issue in issues:
        if issue.fix_command and issue.fix_command not in seen_fixes:
            seen_fixes.add(issue.fix_command)
            fixes.append(issue.fix_command)

    return DoctorReport(
        resolution=res,
        env_snapshot=env_snapshot,
        tool_audits=tool_audits,
        endpoints=endpoints,
        issues=issues,
        fixes=fixes,
        offline=offline,
        shell_hint=shell_hint,
    )


def stream_supports_unicode(stream: Any = None) -> bool:
    target = stream if stream is not None else sys.stdout
    enc = (getattr(target, "encoding", None) or "").lower().replace("-", "")
    return enc in ("utf8", "utf16", "utf32")


def stream_supports_color(stream: Any = None, *, no_color: bool = False) -> bool:
    if no_color or os.environ.get("NO_COLOR"):
        return False
    target = stream if stream is not None else sys.stdout
    if not hasattr(target, "isatty") or not target.isatty():
        return False
    if os.name == "nt":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32  # type: ignore[attr-defined]
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
        except Exception:
            pass
    return True


class _Palette:
    def __init__(self, enabled: bool) -> None:
        self.enabled = enabled

    def _wrap(self, code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if self.enabled else text

    def bold(self, text: str) -> str:
        return self._wrap("1", text)

    def dim(self, text: str) -> str:
        return self._wrap("2", text)

    def green(self, text: str) -> str:
        return self._wrap("32", text)

    def red(self, text: str) -> str:
        return self._wrap("31", text)

    def yellow(self, text: str) -> str:
        return self._wrap("33", text)

    def cyan(self, text: str) -> str:
        return self._wrap("36", text)


def _latency_bar(ms: float | None, ok: bool | None, pal: _Palette, uni: bool) -> str:
    if ok is None:
        return pal.dim("n/a (no proxy)")
    if not ok or ms is None:
        sym = "✖" if uni else "X"
        return pal.red(f"{sym} FAIL")

    fill_char = "█" if uni else "#"
    empty_char = "░" if uni else "."
    # Scale 0..800ms across 6 cells (fewer filled bars = faster or more responsive? Let's make fuller bar = faster signal quality!)
    if ms <= 120:
        filled = 6
    elif ms <= 250:
        filled = 5
    elif ms <= 450:
        filled = 4
    elif ms <= 750:
        filled = 3
    elif ms <= 1200:
        filled = 2
    else:
        filled = 1
    bar = fill_char * filled + empty_char * (6 - filled)
    label = f"{bar} {ms:>5.0f} ms"
    if ms <= 400:
        return pal.green(label)
    if ms <= 900:
        return pal.yellow(label)
    return pal.red(label)


def render_doctor_report(
    report: DoctorReport,
    *,
    use_color: bool = True,
    unicode_ok: bool = True,
) -> str:
    """Format a `DoctorReport` into a crisp, modern terminal diagnostic view."""
    pal = _Palette(use_color)
    ok_sym = "✔" if unicode_ok else "[OK]"
    err_sym = "✖" if unicode_ok else "[ERR]"
    warn_sym = "⚠" if unicode_ok else "[WARN]"
    info_sym = "•" if unicode_ok else "[i]"
    rule_ch = "─" if unicode_ok else "-"
    arrow = "→" if unicode_ok else "->"

    lines: list[str] = []
    header = f"winpxy v{__version__} {rule_ch * 2} Windows Proxy & Connectivity Doctor"
    lines.append(pal.bold(pal.cyan(header)))
    lines.append(pal.dim(rule_ch * 68))

    # 1. Windows Registry & Active Listener Check
    lines.append(pal.bold("[1/5] Windows Registry & Local Proxy Listeners"))
    reg = report.resolution.registry
    if not reg.available:
        lines.append(f"  {pal.dim(info_sym)} Registry        : Unavailable (non-Windows environment)")
    else:
        state_str = pal.green("ON (1)") if reg.proxy_enable else pal.dim("OFF (0)")
        server_str = reg.proxy_server or "(not set)"
        lines.append(f"  {pal.cyan(info_sym)} System Proxy    : {state_str}  Server: {server_str}")
        if reg.auto_config_url:
            lines.append(f"  {pal.cyan(info_sym)} AutoConfig PAC  : {reg.auto_config_url}")
        if reg.proxy_enable and reg.proxy_server:
            if report.resolution.registry_alive:
                lat = report.resolution.registry_latency_ms or 0.0
                lines.append(
                    f"  {pal.green(ok_sym)} Registry Port   : {pal.green('ALIVE')} ({lat:.1f} ms TCP)"
                )
            elif report.resolution.registry_alive is False:
                lines.append(
                    f"  {pal.red(err_sym)} Registry Port   : {pal.red('DEAD (Connection Refused!)')}"
                )

    if report.resolution.detected_listeners:
        items = [
            f"{d.host}:{d.port} ({d.client_name}, {d.latency_ms:.1f} ms)"
            for d in report.resolution.detected_listeners
        ]
        lines.append(f"  {pal.green(ok_sym)} Local Listeners : " + "; ".join(items))
    else:
        lines.append(f"  {pal.dim(info_sym)} Local Listeners : None detected on standard ports")

    res = report.resolution
    if res.active:
        lines.append(
            f"  {pal.green(ok_sym)} Resolved Target : {pal.bold(res.primary_proxy or '')} "
            f"[source: {res.source}"
            + (f", {res.client_hint}" if res.client_hint else "")
            + "]"
        )
    else:
        lines.append(f"  {pal.yellow(warn_sym)} Resolved Target : Direct connection (no active proxy)")
    lines.append("")

    # 2. Environment Drift & Conflict Audit
    lines.append(pal.bold("[2/5] Terminal Environment Audit"))
    if not report.env_snapshot:
        lines.append(f"  {pal.dim(info_sym)} Active Env Vars : (none set in current shell)")
    else:
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY", "NODE_USE_ENV_PROXY"):
            val = report.env_snapshot.get(key) or report.env_snapshot.get(key.lower())
            if val:
                lines.append(f"  {pal.cyan(info_sym)} {key:<18}: {val}")
    lines.append(f"  {pal.green(ok_sym)} Safe NO_PROXY   : {res.no_proxy}")
    lines.append("")

    # 3. Dev Tool Hardcoded Proxy Audit
    lines.append(pal.bold("[3/5] Dev Tool Hardcoded Config Audit"))
    configured_tools = [t for t in report.tool_audits if t.value]
    if not configured_tools:
        lines.append(
            f"  {pal.green(ok_sym)} git / npm / pip : Clean (no stale hardcoded proxy overrides)"
        )
    else:
        for audit in configured_tools:
            if audit.alive is False:
                badge = pal.red(f"{err_sym} DEAD PORT")
            elif audit.drifted:
                badge = pal.yellow(f"{warn_sym} DRIFTED")
            else:
                badge = pal.green(f"{ok_sym} OK")
            loc = f" ({audit.location})" if audit.location else ""
            lines.append(
                f"  {badge} {audit.tool:<4} {audit.key:<19}: {audit.value}{pal.dim(loc)}"
            )
    lines.append("")

    # 4. Live Endpoint Reachability & Latency Matrix
    lines.append(pal.bold("[4/5] Live Endpoint Reachability & Latency Matrix"))
    if report.offline:
        lines.append(f"  {pal.dim(info_sym)} Skipped (--offline mode enabled)")
    else:
        lines.append(
            f"  {'Target':<16} {'Host':<33} {'Direct':<15} {'Via Proxy'}"
        )
        lines.append(f"  {pal.dim(rule_ch * 76)}")
        for ep in report.endpoints:
            d_cell = _latency_bar(ep.direct_ms, ep.direct_ok, pal, unicode_ok)
            p_cell = _latency_bar(ep.proxied_ms, ep.proxied_ok, pal, unicode_ok)
            # Pad plain column widths accurately by measuring uncolored cells via helper
            d_pad = _pad_ansi(d_cell, 15)
            lines.append(f"  {ep.name:<16} {ep.host:<33} {d_pad} {p_cell}")
    lines.append("")

    # 5. Findings & Actionable Fix Prescription
    lines.append(pal.bold("[5/5] Findings & Actionable Fix Prescription"))
    if not report.issues:
        lines.append(
            f"  {pal.green(ok_sym)} {pal.green('Zero proxy conflicts detected! Terminal & dev tools are ready.')}"
        )
    else:
        for issue in report.issues:
            if issue.severity == "error":
                prefix = pal.red(f"{err_sym} ERROR")
            elif issue.severity == "warning":
                prefix = pal.yellow(f"{warn_sym} WARN ")
            else:
                prefix = pal.cyan(f"{info_sym} INFO ")
            lines.append(f"  {prefix}  {pal.bold(issue.title)}")
            lines.append(f"          {pal.dim(issue.detail)}")
            if issue.fix_command:
                lines.append(f"          {pal.cyan(arrow)} Fix: {pal.bold(issue.fix_command)}")

    lines.append(pal.dim(rule_ch * 68))
    if report.healthy:
        status_banner = pal.green(f"{ok_sym} OVERALL STATUS: HEALTHY")
    else:
        err_count = sum(1 for i in report.issues if i.severity == "error")
        status_banner = pal.red(
            f"{err_sym} OVERALL STATUS: {err_count} CRITICAL PROXY CONFLICT(S) FOUND"
        )
    lines.append(status_banner)
    return "\n".join(lines)


_ANSI_ESCAPE_RE = re.compile(r"\033\[[0-9;]*m")


def _pad_ansi(text: str, width: int) -> str:
    visible_len = len(_ANSI_ESCAPE_RE.sub("", text))
    if visible_len >= width:
        return text
    return text + (" " * (width - visible_len))
