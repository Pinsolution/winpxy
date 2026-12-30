"""winpxy: Zero-config Windows proxy auto-injector & connectivity doctor."""

from __future__ import annotations

__version__ = "0.2.0"

from .detector import (
    DetectedProxyPort,
    ParsedProxyEndpoints,
    ProxyResolution,
    RegistryProxyConfig,
    normalize_no_proxy,
    parse_proxy_server,
    read_internet_settings,
    resolve_proxy,
    scan_local_proxy_ports,
)
from .injector import (
    PROXY_ENV_KEYS,
    build_proxy_env,
    emit_shell_script,
    emit_shell_init,
    inject_os_environ,
    merge_injected_env,
    strip_proxy_env,
)

__all__ = [
    "__version__",
    "DetectedProxyPort",
    "PROXY_ENV_KEYS",
    "ParsedProxyEndpoints",
    "ProxyResolution",
    "RegistryProxyConfig",
    "build_proxy_env",
    "emit_shell_init",
    "emit_shell_script",
    "inject_os_environ",
    "merge_injected_env",
    "normalize_no_proxy",
    "parse_proxy_server",
    "read_internet_settings",
    "resolve_proxy",
    "scan_local_proxy_ports",
    "strip_proxy_env",
]
