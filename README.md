<div align="center">

# `winpxy` (`pxy`)

**Zero-config Windows proxy auto-injector & connectivity doctor for terminals, coding agents, and dev tools.**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-22c55e)](./pyproject.toml)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011-0078D6?logo=windows&logoColor=white)](https://github.com/Pinsolution/winpxy)
[![License: MIT](https://img.shields.io/badge/license-MIT-f59e0b)](./LICENSE)

**English** | [简体中文](./README_zh-CN.md)

<br/>

<img src="./assets/demo.svg" alt="winpxy terminal demo" width="880"/>

</div>

---

## The Windows Terminal Proxy Nightmare

On Windows, toggling **System Proxy** in **Clash / Mihomo / Clash Verge Rev / v2rayN / Nekoray** updates `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`—which browsers obey, **while your terminal tools silently ignore it**:

- **PowerShell, CMD, Git Bash, `curl`, Python (`requests`/`httpx`), and AI Coding Agents (`claude`, `gemini`, `codex`, `opencode`)** hang or time out because `HTTP_PROXY` / `HTTPS_PROXY` aren't set—or Node.js 22+ `fetch()` ignores them without `NODE_USE_ENV_PROXY=1`.
- **Closing Clash without turning off System Proxy** (or leaving a stale `HTTP_PROXY=http://127.0.0.1:10809` in your shell / `.npmrc` / `.gitconfig`) points your entire dev workflow at a **dead TCP port**.
- **Copying Windows `ProxyOverride` (`127.*;10.*;<local>`) into `NO_PROXY` breaks local AI & dev servers**: Python, Go, Rust, and `curl` do not understand `127.*` or `<local>`, causing local calls to **Ollama (`11434`)**, **ComfyUI (`8188`)**, **vLLM (`8000`)**, and **local MCP servers** to route into your proxy and fail with `502 Bad Gateway`.

`winpxy` fixes all three in **zero configuration** and **zero third-party dependencies**.

---

## Why `winpxy`?

| Scenario on Windows | Manual `$env:HTTP_PROXY` | Raw Windows System Proxy | **`winpxy` (`pxy`)** |
| :--- | :---: | :---: | :---: |
| Auto-reads live Windows Registry & PAC `AutoConfigURL` | ❌ | ✅ (Browsers only) | ✅ **Terminals, SDKs & Agents** |
| Works in **TUN mode** when System Proxy is OFF (`7890`/`7897`/`10809`/`2080` probe) | ❌ | ❌ | ✅ **<80ms TCP auto-probe** |
| Refuses to inject **DEAD ports** when Clash/v2rayN is closed | ❌ Breaks terminal | ❌ Breaks browser | ✅ **Live TCP health check** |
| Enables Node.js 22+ native `fetch` (`claude`, `gemini`, `codex`) | ❌ Missing `NODE_USE_ENV_PROXY=1` | ❌ | ✅ **Auto-injected** |
| Protects `localhost`, `127.0.0.1`, `::1` (Ollama / ComfyUI / local MCP) | ⚠️ Often forgotten | ⚠️ Uses `127.*;<local>` | ✅ **RFC-normalized `NO_PROXY`** |
| Audits stale `.gitconfig`, `.npmrc`, `pip.ini` & latency matrix | ❌ | ❌ | ✅ **`pxy doctor`** |
| Runtime dependency footprint | — | — | ✅ **0 packages (100% Python stdlib)** |

---

## 10-Second Quick Start

### 1. Run Instant Diagnostics (No Install Required)

```powershell
uvx --from git+https://github.com/Pinsolution/winpxy pxy doctor
```

Or install globally so `pxy` (and `winpxy`) are always ready in every terminal:

```powershell
uv tool install git+https://github.com/Pinsolution/winpxy
# or: pipx install git+https://github.com/Pinsolution/winpxy
# or: pip install git+https://github.com/Pinsolution/winpxy.git
```

### 2. Run Any Command or Coding Agent with Auto-Proxy (`pxy <cmd>`)

Prefix any command with `pxy`—it resolves your live Windows proxy (or active local Clash/v2rayN port), verifies the port is alive, protects `localhost,127.0.0.1,::1`, sets `NODE_USE_ENV_PROXY=1`, and runs your tool cleanly:

```powershell
pxy curl -I https://github.com
pxy claude
pxy gemini
pxy codex
pxy pip install huggingface_hub
```

Need to test a domestic endpoint or local service with **all proxy env vars stripped**? Use `pxy off`:

```powershell
pxy off curl http://127.0.0.1:11434/api/tags
```

### 3. Add `pxy-on` / `pxy-off` to PowerShell or Git Bash

```powershell
# PowerShell: add once to your $PROFILE
pxy init pwsh >> $PROFILE
. $PROFILE

pxy-on    # Activates live Windows proxy in your current shell session
pxy-off   # Strips all proxy env vars cleanly
```

```bash
# Git Bash / WSL (~/.bashrc):
eval "$(pxy init bash)"
```

---

## Command Reference

| Command | Description |
| :--- | :--- |
| `pxy doctor [--offline] [--json] [--no-color]` | Full 5-stage diagnostic: Windows Registry port health, env drift/case mismatch audit, hardcoded `git`/`npm`/`pip` audit, live Direct vs Proxied HTTPS latency matrix, and 1-line fix commands. |
| `pxy <command> [args...]` | Shorthand for `pxy run -- <command> [args...]`. Runs `<command>` with live Windows proxy + safe `NO_PROXY` injected. Resolves Windows `.cmd`/`.ps1` shims (`npm`, `claude`, `gemini`) automatically. |
| `pxy run [--proxy URL] [--no-node] [--] <cmd>...` | Run `<cmd>` with explicit proxy override or without Node helper vars. |
| `pxy off [--] <command> [args...]` | Run `<command>` directly with **every** proxy variable (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NODE_USE_ENV_PROXY`, `GLOBAL_AGENT_*`) stripped. |
| `pxy status [--json]` | Compact 2-line summary of active proxy endpoint, detection source, shell state, and `NO_PROXY`. |
| `pxy env [--shell pwsh\|cmd\|bash\|dotenv\|json] [--unset]` | Emit eval-ready activation or `--unset` deactivation snippets for any shell or `.env` file. |
| `pxy init [pwsh\|bash]` | Output profile integration defining `pxy-on`, `pxy-off`, and prompt indicator helper. |
| `pxy sync [--git] [--npm] [--unset] [--dry-run]` | Sync (or clear with `--unset`) hardcoded `~/.gitconfig` and `~/.npmrc` proxy settings while preserving auth tokens. |

### Python Library API

You can also use `winpxy` inside Python scripts or local automation notebooks:

```python
import winpxy

# Auto-detect live Windows proxy + safe NO_PROXY and populate os.environ:
injected = winpxy.inject_os_environ()
```

---

## How `winpxy` Protects Local AI Services (Ollama, ComfyUI, Local MCP)

Windows stores proxy bypass rules in `ProxyOverride` using WinINet-specific wildcards:

```text
localhost;127.*;10.*;192.168.*;<local>
```

When developers copy that string into `NO_PROXY`, tools built on Python (`httpx`, `requests`, `urllib`), Go, Rust (`reqwest`), and `curl` fail to match `127.*` or `<local>`:
1. Requests to `http://127.0.0.1:11434` (**Ollama**), `http://127.0.0.1:8188` (**ComfyUI**), or local **SSE/HTTP MCP servers** get forwarded to Clash/v2rayN instead of connecting directly.
2. `winpxy` automatically normalizes `ProxyOverride` into standards-compliant comma-separated `NO_PROXY`:
   - Prepends `localhost,127.0.0.1,::1` unconditionally.
   - Translates `<local>` → `.local` and `*.corp.internal` → `.corp.internal`.
   - Converts IPv4 octet wildcards (`10.*`, `192.168.*`, `172.16.*`) into valid CIDR blocks (`10.0.0.0/8`, `192.168.0.0/16`, `172.16.0.0/16`).

---

## Supported Windows Proxy Clients (Zero Config)

- **Registry & PAC Mode**: Any client setting `HKCU\...\Internet Settings` (`ProxyEnable` / `ProxyServer` / `AutoConfigURL`), including bare `host:port`, `http://...`, `socks5://...`, and protocol-mapped `http=...;https=...;socks=...`.
- **Smart Port Fallback Mode** (when System Proxy is toggled OFF / TUN mode):
  - `127.0.0.1:7890` / `7891` / `7892` — **Clash / Mihomo**
  - `127.0.0.1:7897` — **Clash Verge Rev**
  - `127.0.0.1:10809` / `10808` — **v2rayN**
  - `127.0.0.1:2080` — **Nekoray / Throne**
  - `127.0.0.1:1080` / `8080` — **Shadowsocks / Local SOCKS & HTTP Proxies**

---

## Development & Testing

`winpxy` uses pure Python 3.10+ standard library modules with zero external runtime dependencies.

```powershell
git clone https://github.com/Pinsolution/winpxy.git
cd winpxy
python -m pip install -e .
python -m unittest discover -s tests -v
```

## License

Released under the [MIT License](./LICENSE).
