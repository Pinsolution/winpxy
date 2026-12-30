"""Environment Builder & Multi-Shell Emitter for Windows Proxy Injection."""

from __future__ import annotations

import json
import os
from typing import Mapping

from .detector import ProxyResolution, resolve_proxy

CORE_PROXY_KEYS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

NODE_HELPER_KEYS: tuple[str, ...] = (
    "NODE_USE_ENV_PROXY",
    "GLOBAL_AGENT_HTTP_PROXY",
)

PROXY_ENV_KEYS: tuple[str, ...] = CORE_PROXY_KEYS + NODE_HELPER_KEYS

STRIP_PROXY_KEYS_UPPER: frozenset[str] = frozenset(
    {
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "FTP_PROXY",
        "CGI_HTTP_PROXY",
        "NODE_USE_ENV_PROXY",
        "GLOBAL_AGENT_HTTP_PROXY",
        "GLOBAL_AGENT_HTTPS_PROXY",
        "GLOBAL_AGENT_NO_PROXY",
    }
)

SUPPORTED_SHELLS: tuple[str, ...] = ("pwsh", "cmd", "bash", "dotenv", "json")


def detect_current_shell(env: Mapping[str, str] | None = None) -> str:
    """Best-effort detection of the caller's interactive shell."""
    environ = env if env is not None else os.environ
    if environ.get("MSYSTEM") or environ.get("BASH_VERSION") or environ.get("ZSH_VERSION"):
        return "bash"
    shell_var = (environ.get("SHELL") or "").lower()
    if any(sh in shell_var for sh in ("bash", "zsh", "sh", "fish")):
        return "bash"
    if environ.get("PSModulePath"):
        return "pwsh"
    if os.name == "nt":
        if environ.get("PROMPT") and not environ.get("PSModulePath"):
            return "cmd"
        return "pwsh"
    return "bash"


def build_proxy_env(
    resolution: ProxyResolution,
    *,
    with_node: bool = True,
) -> dict[str, str]:
    """Build complete upper+lower proxy environment dictionary from a ProxyResolution."""
    if not resolution.active:
        return {}

    http_val = resolution.http_proxy or resolution.https_proxy or resolution.all_proxy or ""
    https_val = resolution.https_proxy or resolution.http_proxy or resolution.all_proxy or ""
    all_val = resolution.all_proxy or https_val or http_val
    no_proxy_val = resolution.no_proxy

    env: dict[str, str] = {}
    if http_val:
        env["HTTP_PROXY"] = http_val
    if https_val:
        env["HTTPS_PROXY"] = https_val
    if all_val:
        env["ALL_PROXY"] = all_val
    if no_proxy_val:
        env["NO_PROXY"] = no_proxy_val

    if http_val:
        env["http_proxy"] = http_val
    if https_val:
        env["https_proxy"] = https_val
    if all_val:
        env["all_proxy"] = all_val
    if no_proxy_val:
        env["no_proxy"] = no_proxy_val

    if with_node and (http_val or https_val):
        env["NODE_USE_ENV_PROXY"] = "1"
        primary_http = http_val or https_val
        if primary_http.lower().startswith(("http://", "https://")):
            env["GLOBAL_AGENT_HTTP_PROXY"] = primary_http

    return env


def strip_proxy_env(base_env: Mapping[str, str]) -> dict[str, str]:
    """Return a copy of `base_env` with all proxy environment variables removed."""
    return {
        key: val
        for key, val in base_env.items()
        if key.upper() not in STRIP_PROXY_KEYS_UPPER
    }


def merge_injected_env(
    base_env: Mapping[str, str],
    proxy_env: Mapping[str, str],
) -> dict[str, str]:
    """Cleanly replace any pre-existing proxy vars in `base_env` with `proxy_env`."""
    cleaned = strip_proxy_env(base_env)
    cleaned.update(proxy_env)
    return cleaned


def inject_os_environ(
    explicit_proxy: str | None = None,
    *,
    with_node: bool = True,
) -> dict[str, str]:
    """Resolve Windows proxy and inject directly into the current Python process `os.environ`."""
    resolution = resolve_proxy(explicit_proxy=explicit_proxy)
    injected = build_proxy_env(resolution, with_node=with_node)
    if injected:
        for key in list(os.environ.keys()):
            if key.upper() in STRIP_PROXY_KEYS_UPPER:
                os.environ.pop(key, None)
        os.environ.update(injected)
    return injected


def _escape_pwsh_single_quoted(value: str) -> str:
    return value.replace("'", "''")


def _escape_bash_single_quoted(value: str) -> str:
    return value.replace("'", "'\"'\"'")


def _escape_cmd_value(value: str) -> str:
    # Inside `set "KEY=VALUE"`, strip CR/LF and embedded double quotes so cmd cannot break out
    return value.replace("\r", "").replace("\n", "").replace('"', "")


def _escape_dotenv_value(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def emit_shell_script(
    proxy_env: Mapping[str, str],
    *,
    shell: str = "pwsh",
    unset: bool = False,
    with_node: bool = True,
) -> str:
    """Emit eval/copy-paste-ready shell commands for setting or unsetting proxy env."""
    target = shell.strip().lower()
    if target == "powershell":
        target = "pwsh"
    elif target in ("sh", "zsh"):
        target = "bash"

    if target not in SUPPORTED_SHELLS:
        raise ValueError(
            f"Unsupported shell '{shell}'. Choose from: {', '.join(SUPPORTED_SHELLS)}"
        )

    unset_keys = PROXY_ENV_KEYS if with_node else CORE_PROXY_KEYS

    if target == "json":
        if unset:
            return json.dumps({k: None for k in unset_keys}, indent=2)
        return json.dumps(dict(proxy_env), indent=2)

    if unset:
        if target == "pwsh":
            return "\n".join(
                f"Remove-Item Env:{key} -ErrorAction SilentlyContinue"
                for key in unset_keys
            )
        if target == "cmd":
            return "\n".join(f'set "{key}="' for key in unset_keys)
        if target == "bash":
            return f"unset {' '.join(unset_keys)}"
        if target == "dotenv":
            return "\n".join(f"{key}=" for key in unset_keys)

    if not proxy_env:
        if target == "cmd":
            return "REM winpxy: no active Windows proxy detected"
        return "# winpxy: no active Windows proxy detected"

    if target == "pwsh":
        return "\n".join(
            f"$env:{key} = '{_escape_pwsh_single_quoted(val)}'"
            for key, val in proxy_env.items()
        )
    if target == "cmd":
        return "\n".join(
            f'set "{key}={_escape_cmd_value(val)}"'
            for key, val in proxy_env.items()
        )
    if target == "bash":
        return "\n".join(
            f"export {key}='{_escape_bash_single_quoted(val)}'"
            for key, val in proxy_env.items()
        )
    if target == "dotenv":
        return "\n".join(
            f'{key}="{_escape_dotenv_value(val)}"'
            for key, val in proxy_env.items()
        )

    raise AssertionError(f"Unhandled shell target: {target}")


def emit_shell_init(shell: str = "pwsh") -> str:
    """Generate PowerShell or Bash profile integration defining `pxy-on` and `pxy-off`."""
    target = shell.strip().lower()
    if target in ("pwsh", "powershell"):
        return (
            "# >>> winpxy shell integration (PowerShell) >>>\n"
            "# Add to your profile with: pxy init pwsh >> $PROFILE\n"
            "function pxy-on {\n"
            "    param([string]$Proxy)\n"
            "    $argsList = @('env', '--shell', 'pwsh')\n"
            "    if ($Proxy) { $argsList += @('--proxy', $Proxy) }\n"
            "    $script = (& pxy @argsList) -join \"`n\"\n"
            "    if ($LASTEXITCODE -eq 0 -and $script) {\n"
            "        Invoke-Expression $script\n"
            "        pxy status\n"
            "    }\n"
            "}\n"
            "\n"
            "function pxy-off {\n"
            "    $script = (& pxy env --shell pwsh --unset) -join \"`n\"\n"
            "    if ($script) { Invoke-Expression $script }\n"
            "    Write-Host '[winpxy] Cleared proxy environment in current PowerShell session.' -ForegroundColor Cyan\n"
            "}\n"
            "\n"
            "function pxy-prompt {\n"
            "    if ($env:HTTPS_PROXY -or $env:HTTP_PROXY) { '[pxy] ' } else { '' }\n"
            "}\n"
            "# <<< winpxy shell integration <<<\n"
        ).rstrip("\n")

    if target in ("bash", "sh", "zsh"):
        return (
            "# >>> winpxy shell integration (Bash / Zsh) >>>\n"
            "# Add to ~/.bashrc or ~/.zshrc: eval \"$(pxy init bash)\"\n"
            "pxy-on() {\n"
            "    local _pxy_script\n"
            "    _pxy_script=\"$(pxy env --shell bash \"$@\")\" || return $?\n"
            "    eval \"$_pxy_script\"\n"
            "    pxy status\n"
            "}\n"
            "\n"
            "pxy-off() {\n"
            "    eval \"$(pxy env --shell bash --unset)\"\n"
            "    printf '[winpxy] Cleared proxy environment in current shell session.\\n'\n"
            "}\n"
            "\n"
            "pxy_prompt_info() {\n"
            "    if [ -n \"${HTTPS_PROXY:-${HTTP_PROXY:-}}\" ]; then\n"
            "        printf '[pxy] '\n"
            "    fi\n"
            "}\n"
            "# <<< winpxy shell integration <<<\n"
        ).rstrip("\n")

    raise ValueError(f"Unsupported init shell '{shell}'. Choose from: pwsh, bash")
