"""Intuitive CLI entry point for `pxy` and `winpxy`."""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Sequence

from . import __version__
from .detector import ProxyResolution, resolve_proxy
from .doctor import (
    render_doctor_report,
    run_doctor,
    stream_supports_color,
    stream_supports_unicode,
)
from .injector import (
    SUPPORTED_SHELLS,
    build_proxy_env,
    detect_current_shell,
    emit_shell_init,
    emit_shell_script,
    merge_injected_env,
    strip_proxy_env,
)

KNOWN_SUBCOMMANDS: frozenset[str] = frozenset(
    {"doctor", "run", "off", "status", "env", "init", "sync"}
)


def _configure_utf8_stdio() -> None:
    """Safely configure UTF-8 output on Windows consoles when supported."""
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if callable(reconf) and hasattr(stream, "buffer"):
            try:
                enc = (getattr(stream, "encoding", None) or "").lower().replace("-", "")
                if enc != "utf8":
                    reconf(encoding="utf-8", errors="replace")
            except Exception:
                pass


def _resolve_executable_command(
    cmd_args: Sequence[str],
    child_env: dict[str, str],
) -> list[str]:
    """Resolve Windows `.cmd` / `.bat` / `.ps1` shims (e.g. npm, claude, gemini) via PATH."""
    prog = cmd_args[0]
    rest = list(cmd_args[1:])
    path_val = child_env.get("PATH") or child_env.get("Path")
    resolved = shutil.which(prog, path=path_val)
    if not resolved:
        return [prog, *rest]

    if os.name == "nt" and resolved.lower().endswith(".ps1"):
        pwsh = shutil.which("pwsh", path=path_val) or shutil.which(
            "powershell", path=path_val
        )
        if pwsh:
            return [pwsh, "-NoProfile", "-ExecutionPolicy", "Bypass", "-File", resolved, *rest]

    return [resolved, *rest]


def _execute_child(cmd_args: Sequence[str], child_env: dict[str, str]) -> int:
    """Spawn child command with modified env, propagating exit code and Ctrl+C cleanly."""
    if not cmd_args:
        print("pxy: error: missing command to execute.", file=sys.stderr)
        return 2

    argv = _resolve_executable_command(cmd_args, child_env)
    try:
        completed = subprocess.run(argv, env=child_env, check=False)
        return int(completed.returncode)
    except FileNotFoundError:
        print(f"pxy: command not found: {cmd_args[0]}", file=sys.stderr)
        return 127
    except KeyboardInterrupt:
        return 130
    except OSError as exc:
        print(f"pxy: failed to execute '{cmd_args[0]}': {exc}", file=sys.stderr)
        return 126


def _cmd_doctor(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pxy doctor",
        description="Run Windows proxy, environment conflict, and live connectivity diagnostics.",
    )
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Skip live HTTPS reachability & latency checks.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emit structured diagnostic report as JSON.",
    )
    parser.add_argument(
        "--no-color",
        action="store_true",
        help="Disable ANSI terminal colors.",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        metavar="URL",
        help="Test against an explicit proxy URL override.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=2.5,
        metavar="SEC",
        help="Per-endpoint HTTPS probe timeout in seconds (default: 2.5).",
    )
    ns = parser.parse_args(list(argv))

    report = run_doctor(
        offline=ns.offline,
        explicit_proxy=ns.proxy,
        timeout=ns.timeout,
    )
    if ns.as_json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        rendered = render_doctor_report(
            report,
            use_color=stream_supports_color(sys.stdout, no_color=ns.no_color),
            unicode_ok=stream_supports_unicode(sys.stdout),
        )
        print(rendered)

    return 0 if report.healthy else 1


def _cmd_run(argv: Sequence[str]) -> int:
    proxy_override: str | None = None
    with_node = True
    idx = 0
    tokens = list(argv)

    while idx < len(tokens):
        tok = tokens[idx]
        if tok == "--":
            idx += 1
            break
        if tok in ("-h", "--help"):
            print(
                "usage: pxy [run] [--proxy URL] [--no-node] [--] <command> [args...]\n\n"
                "Run <command> with Windows proxy and safe NO_PROXY environment auto-injected.\n\n"
                "options:\n"
                "  --proxy URL   Explicitly override resolved proxy URL\n"
                "  --no-node     Do not set NODE_USE_ENV_PROXY=1 / GLOBAL_AGENT_HTTP_PROXY\n"
                "  -h, --help    Show this help message and exit"
            )
            return 0
        if tok == "--proxy":
            if idx + 1 >= len(tokens):
                print("pxy run: error: --proxy requires a URL argument.", file=sys.stderr)
                return 2
            proxy_override = tokens[idx + 1]
            idx += 2
            continue
        if tok.startswith("--proxy="):
            proxy_override = tok.split("=", 1)[1]
            idx += 1
            continue
        if tok == "--no-node":
            with_node = False
            idx += 1
            continue
        if tok == "--with-node":
            with_node = True
            idx += 1
            continue
        if tok.startswith("-"):
            print(
                f"pxy run: error: unknown option '{tok}' (use '--' before command if needed).",
                file=sys.stderr,
            )
            return 2
        break

    command_args = tokens[idx:]
    if not command_args:
        print("pxy run: error: missing <command> to run.", file=sys.stderr)
        return 2

    resolution = resolve_proxy(explicit_proxy=proxy_override)
    for warn in resolution.warnings:
        print(f"[winpxy] warning: {warn}", file=sys.stderr)

    if resolution.active:
        injected = build_proxy_env(resolution, with_node=with_node)
        child_env = merge_injected_env(os.environ, injected)
    else:
        # If no live proxy exists (e.g. registry dead), strip stale dead vars rather than poisoning child!
        child_env = strip_proxy_env(os.environ)

    return _execute_child(command_args, child_env)


def _cmd_off(argv: Sequence[str]) -> int:
    tokens = list(argv)
    if tokens and tokens[0] in ("-h", "--help"):
        print(
            "usage: pxy off [--] <command> [args...]\n\n"
            "Run <command> with ALL proxy environment variables stripped (direct connection)."
        )
        return 0
    if tokens and tokens[0] == "--":
        tokens = tokens[1:]
    if not tokens:
        print("pxy off: error: missing <command> to run.", file=sys.stderr)
        return 2

    child_env = strip_proxy_env(os.environ)
    return _execute_child(tokens, child_env)


def _cmd_status(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pxy status",
        description="Show compact 1-3 line summary of active Windows proxy & port health.",
    )
    parser.add_argument("--json", action="store_true", dest="as_json", help="Emit JSON status.")
    parser.add_argument("--no-color", action="store_true", help="Disable ANSI colors.")
    ns = parser.parse_args(list(argv))

    res = resolve_proxy()
    env_proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("HTTP_PROXY") or os.environ.get("https_proxy") or os.environ.get("http_proxy")

    if ns.as_json:
        payload = {
            "active": res.active,
            "source": res.source,
            "primary_proxy": res.primary_proxy,
            "client_hint": res.client_hint,
            "no_proxy": res.no_proxy,
            "shell_env_proxy": env_proxy,
            "registry_enable": res.registry.proxy_enable,
            "registry_server": res.registry.proxy_server,
            "registry_alive": res.registry_alive,
            "detected_listeners": [d.url for d in res.detected_listeners],
            "warnings": res.warnings,
        }
        print(json.dumps(payload, indent=2))
        return 0

    uni = stream_supports_unicode(sys.stdout)
    ok = "✔" if uni else "[OK]"
    warn = "⚠" if uni else "[WARN]"

    if res.active:
        hint = f" ({res.client_hint})" if res.client_hint else ""
        print(f"{ok} Active Proxy : {res.primary_proxy}{hint} [source: {res.source}]")
    else:
        print(f"{warn} Active Proxy : Direct (no active Windows proxy or local listener)")

    shell_state = env_proxy if env_proxy else "(not set in current shell)"
    print(f"  Shell Env    : {shell_state} | NO_PROXY: {res.no_proxy}")
    for w in res.warnings:
        print(f"  {warn} Warning   : {w}")
    return 0


def _cmd_env(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pxy env",
        description="Emit shell activation/deactivation commands for proxy environment variables.",
    )
    parser.add_argument(
        "--shell",
        choices=SUPPORTED_SHELLS,
        default=None,
        help="Target shell format (auto-detected if omitted).",
    )
    parser.add_argument(
        "--unset",
        action="store_true",
        help="Emit commands to unset/clear all proxy environment variables.",
    )
    parser.add_argument(
        "--proxy",
        default=None,
        metavar="URL",
        help="Explicitly override proxy URL.",
    )
    parser.add_argument(
        "--with-node",
        action="store_true",
        default=True,
        help="Include NODE_USE_ENV_PROXY=1 and GLOBAL_AGENT_HTTP_PROXY (default: enabled).",
    )
    parser.add_argument(
        "--no-node",
        action="store_false",
        dest="with_node",
        help="Omit Node.js helper environment variables.",
    )
    ns = parser.parse_args(list(argv))

    target_shell = ns.shell or detect_current_shell()
    if ns.unset:
        print(
            emit_shell_script(
                {},
                shell=target_shell,
                unset=True,
                with_node=ns.with_node,
            )
        )
        return 0

    res = resolve_proxy(explicit_proxy=ns.proxy)
    proxy_env = build_proxy_env(res, with_node=ns.with_node)
    print(
        emit_shell_script(
            proxy_env,
            shell=target_shell,
            unset=False,
            with_node=ns.with_node,
        )
    )
    return 0


def _cmd_init(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pxy init",
        description="Print shell profile hook defining `pxy-on` and `pxy-off`.",
    )
    parser.add_argument(
        "shell",
        nargs="?",
        choices=("pwsh", "powershell", "bash", "zsh", "sh"),
        default=None,
        help="Shell type (pwsh or bash; auto-detected if omitted).",
    )
    ns = parser.parse_args(list(argv))
    shell = ns.shell or ("bash" if detect_current_shell() == "bash" else "pwsh")
    print(emit_shell_init(shell))
    return 0


def sync_dev_tools(
    *,
    resolution: ProxyResolution,
    sync_git: bool,
    sync_npm: bool,
    unset: bool = False,
    dry_run: bool = False,
    home_dir: Path | None = None,
    run_git_cmd: bool = True,
) -> list[str]:
    """Sync or clear hardcoded `git` and `.npmrc` proxy settings. Returns action log lines."""
    actions: list[str] = []
    target_http = None if unset else (resolution.http_proxy or resolution.https_proxy)
    target_https = None if unset else (resolution.https_proxy or resolution.http_proxy)

    if not unset and not target_http:
        actions.append("No active Windows proxy found to sync (pass --unset to clear stale settings).")
        return actions

    # 1. Sync Git global config
    if sync_git:
        for key, target in (("http.proxy", target_http), ("https.proxy", target_https)):
            if target:
                cmd = ["git", "config", "--global", key, target]
                desc = f"git config --global {key} {target}"
            else:
                cmd = ["git", "config", "--global", "--unset-all", key]
                desc = f"git config --global --unset-all {key}"

            if dry_run:
                actions.append(f"[dry-run] {desc}")
            elif run_git_cmd and shutil.which("git"):
                subprocess.run(cmd, capture_output=True, text=True, check=False)
                actions.append(f"Applied: {desc}")
            else:
                actions.append(f"Skipped (git not found): {desc}")

    # 2. Sync ~/.npmrc while preserving unrelated lines & auth tokens
    if sync_npm:
        home = home_dir or Path.home()
        npmrc = home / ".npmrc"
        existing_lines: list[str] = []
        if npmrc.is_file():
            existing_lines = npmrc.read_text(encoding="utf-8", errors="replace").splitlines()

        kept_lines: list[str] = []
        for raw in existing_lines:
            stripped = raw.strip()
            if stripped and not stripped.startswith(("#", ";")) and "=" in stripped:
                k = stripped.split("=", 1)[0].strip().lower()
                if k in ("proxy", "https-proxy"):
                    continue
            kept_lines.append(raw)

        if not unset and target_http and target_https:
            kept_lines.append(f"proxy={target_http}")
            kept_lines.append(f"https-proxy={target_https}")
            summary = f"Set ~/.npmrc proxy={target_http}, https-proxy={target_https}"
        else:
            summary = "Removed proxy and https-proxy from ~/.npmrc"

        if dry_run:
            actions.append(f"[dry-run] {summary}")
        else:
            new_text = "\n".join(kept_lines).rstrip("\n")
            if new_text:
                npmrc.write_text(new_text + "\n", encoding="utf-8")
            elif npmrc.is_file():
                npmrc.write_text("", encoding="utf-8")
            actions.append(f"Applied: {summary}")

    return actions


def _cmd_sync(argv: Sequence[str]) -> int:
    parser = argparse.ArgumentParser(
        prog="pxy sync",
        description="Sync (or clear with --unset) hardcoded git and ~/.npmrc proxy configs.",
    )
    parser.add_argument("--git", action="store_true", help="Sync git global http.proxy / https.proxy.")
    parser.add_argument("--npm", action="store_true", help="Sync ~/.npmrc proxy / https-proxy.")
    parser.add_argument("--unset", action="store_true", help="Remove hardcoded proxy keys instead of setting.")
    parser.add_argument("--dry-run", action="store_true", help="Preview changes without modifying config files.")
    parser.add_argument("--proxy", default=None, metavar="URL", help="Explicit proxy URL to sync.")
    ns = parser.parse_args(list(argv))

    # Default to syncing both git and npm if neither flag was passed explicitly
    do_git = ns.git or (not ns.git and not ns.npm)
    do_npm = ns.npm or (not ns.git and not ns.npm)

    res = resolve_proxy(explicit_proxy=ns.proxy)
    logs = sync_dev_tools(
        resolution=res,
        sync_git=do_git,
        sync_npm=do_npm,
        unset=ns.unset,
        dry_run=ns.dry_run,
    )
    for line in logs:
        print(line)
    return 0


def _print_root_help() -> None:
    print(
        f"winpxy (pxy) v{__version__} — Zero-config Windows proxy auto-injector & connectivity doctor\n\n"
        "Usage:\n"
        "  pxy <command> [args...]                 Run any command with live Windows proxy injected\n"
        "  pxy run [--proxy URL] [--] <cmd> ...    Explicitly run <cmd> with proxy options\n"
        "  pxy off [--] <command> [args...]        Run <command> directly with ALL proxy vars stripped\n"
        "  pxy doctor [--offline] [--json]         Audit registry, dead ports, env drift & HTTPS latency\n"
        "  pxy status [--json]                     Show compact active proxy & port health summary\n"
        "  pxy env [--shell pwsh|cmd|bash|dotenv|json] [--unset]\n"
        "                                          Emit eval-ready shell proxy environment variables\n"
        "  pxy init [pwsh|bash]                    Print shell profile hook (`pxy-on` / `pxy-off`)\n"
        "  pxy sync [--git] [--npm] [--unset] [--dry-run]\n"
        "                                          Sync or clear hardcoded git / .npmrc proxy configs\n\n"
        "Examples:\n"
        "  pxy doctor\n"
        "  pxy curl -I https://github.com\n"
        "  pxy claude\n"
        "  pxy off curl http://127.0.0.1:11434/api/tags\n"
        "  pxy env --shell pwsh | Invoke-Expression"
    )


def main(argv: Sequence[str] | None = None) -> int:
    """Main entry point for `pxy` and `winpxy` CLI commands."""
    _configure_utf8_stdio()
    args = list(sys.argv[1:] if argv is None else argv)

    if not args or args[0] in ("-h", "--help"):
        _print_root_help()
        return 0

    if args[0] in ("-V", "--version"):
        print(f"winpxy {__version__}")
        return 0

    sub = args[0]
    rest = args[1:]

    if sub == "doctor":
        return _cmd_doctor(rest)
    if sub == "run":
        return _cmd_run(rest)
    if sub == "off":
        return _cmd_off(rest)
    if sub == "status":
        return _cmd_status(rest)
    if sub == "env":
        return _cmd_env(rest)
    if sub == "init":
        return _cmd_init(rest)
    if sub == "sync":
        return _cmd_sync(rest)

    # Unknown option starting with '-' at root level
    if sub.startswith("-"):
        print(f"pxy: error: unknown option '{sub}'. Run 'pxy --help' for usage.", file=sys.stderr)
        return 2

    # Shorthand execution: `pxy curl https://...` -> `pxy run -- curl https://...`
    return _cmd_run(["--", *args])
