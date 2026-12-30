<div align="center">

# `winpxy` (`pxy`)

**零配置 Windows 终端代理自动注入器与连通性诊断医生 —— 专为终端、AI 编程 Agent 与开发工具打造。**

[![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Zero Dependencies](https://img.shields.io/badge/dependencies-0%20(pure%20stdlib)-22c55e)](./pyproject.toml)
[![Platform](https://img.shields.io/badge/platform-Windows%2010%20%2F%2011-0078D6?logo=windows&logoColor=white)](https://github.com/Pinsolution/winpxy)
[![License: MIT](https://img.shields.io/badge/license-MIT-f59e0b)](./LICENSE)

[English](./README.md) | **简体中文**

<br/>

<img src="./assets/demo.svg" alt="winpxy 终端诊断演示" width="880"/>

</div>

---

## 为什么 Windows 开发者的终端代理总是“玄学报错”？

在 Windows 上，你在 **Clash / Mihomo / Clash Verge Rev / v2rayN / Nekoray** 中勾选“系统代理（System Proxy）”只会修改注册表 `HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings`。浏览器能立刻上网，但**终端与开发工具几乎全部无视它**：

- **PowerShell、CMD、Git Bash、`curl`、Python (`requests`/`httpx`) 以及 AI 编程 CLI (`claude`、`gemini`、`codex`、`opencode`)** 默认不读注册表；即便手动设了 `HTTPS_PROXY`，Node.js 22+ 原生 `fetch()` 也会因为缺少 `NODE_USE_ENV_PROXY=1` 直接超时！
- **关了 Clash 却忘了关系统代理**，或 `.npmrc` / `.gitconfig` / 环境变量里残留了旧端口（如 `127.0.0.1:10809`），会导致整个终端请求发往**死端口（Connection Refused）**无限卡死。
- **直接照搬 Windows 的 `ProxyOverride`（`127.*;10.*;<local>`）到 `NO_PROXY` 会搞崩本地 AI 服务**：Python、Go、Rust、`curl` 根本不认识 `127.*` 和 `<local>`，导致访问本地 **Ollama (`11434`)**、**ComfyUI (`8188`)**、**vLLM (`8000`)** 或 **本地 MCP Server** 的流量被强行塞进代理并报错 `502`！

`winpxy` 用 **100% Python 标准库（零第三方依赖）** 一键彻底解决上述所有痛点。

---

## 为什么选择 `winpxy`？

| Windows 真实开发场景 | 手动写 `$env:HTTP_PROXY` | 原生 Windows 系统代理 | **`winpxy` (`pxy`)** |
| :--- | :---: | :---: | :---: |
| 自动读取注册表代理与 PAC (`AutoConfigURL`) | ❌ | ✅（仅限浏览器） | ✅ **终端 / SDK / AI Agent 通吃** |
| **TUN 模式 / 未开系统代理**时自动发现本地代理端口 | ❌ | ❌ | ✅ **<80ms 并发探测常见端口** |
| 代理软件关闭后拒绝注入**死端口**并精准告警 | ❌ 终端全挂 | ❌ 浏览器断网 | ✅ **TCP 端口存活实测** |
| 自动激活 Node.js 22+ 原生 `fetch` (`claude` / `gemini` / `codex`) | ❌ 常漏配 `NODE_USE_ENV_PROXY=1` | ❌ | ✅ **自动注入** |
| 保护 `localhost` / `127.0.0.1` / `::1`（Ollama / ComfyUI / MCP） | ⚠️ 极易漏配 | ⚠️ `127.*;<local>` 不兼容 | ✅ **标准化安全 `NO_PROXY`** |
| 一键排查 `.gitconfig` / `.npmrc` / `pip.ini` 残留与测速矩阵 | ❌ | ❌ | ✅ **`pxy doctor`** |
| 运行时依赖体积 | — | — | ✅ **0 第三方依赖（纯标准库）** |

---

## 10 秒快速上手

### 1. 免安装一键体检

```powershell
uvx --from git+https://github.com/Pinsolution/winpxy pxy doctor
```

或全局安装，随时随地使用超短命令 `pxy`（与 `winpxy`）：

```powershell
uv tool install git+https://github.com/Pinsolution/winpxy
# 或者: pipx install git+https://github.com/Pinsolution/winpxy
# 或者: pip install git+https://github.com/Pinsolution/winpxy.git
```

### 2. 给任意命令或 AI Agent 自动注入代理 (`pxy <命令>`)

只需在命令前加上 `pxy` —— 自动解析当前存活的 Windows 代理、保护本地回环地址、注入 `NODE_USE_ENV_PROXY=1`，并自动兼容 Windows `.cmd` / `.ps1` 命令包装器：

```powershell
pxy curl -I https://github.com
pxy claude
pxy gemini
pxy codex
pxy pip install huggingface_hub
```

需要临时**剥离所有代理环境变量**直连国内接口或本地服务？用 `pxy off`：

```powershell
pxy off curl http://127.0.0.1:11434/api/tags
```

### 3. 在 PowerShell / Git Bash 中启用 `pxy-on` 与 `pxy-off`

```powershell
# PowerShell（一次性写入 $PROFILE）：
pxy init pwsh >> $PROFILE
. $PROFILE

pxy-on    # 在当前终端会话一键同步并激活 Windows 代理
pxy-off   # 一键清空当前终端所有代理环境变量
```

```bash
# Git Bash / WSL (~/.bashrc)：
eval "$(pxy init bash)"
```

---

## 完整命令速查

| 命令 | 功能说明 |
| :--- | :--- |
| `pxy doctor [--offline] [--json] [--no-color]` | 五步深度诊断：① 注册表与本地端口存活检测 ② 终端环境变量漂移/死端口/大小写冲突审计 ③ `git`/`npm`/`pip` 硬编码配置审计 ④ GitHub / PyPI / npm / HuggingFace / OpenAI / Gemini 直连 vs 代理 HTTPS 握手延迟矩阵 ⑤ 一行修复处方。 |
| `pxy <command> [args...]` | `pxy run -- <command> [args...]` 的极简写法，为子进程自动注入存活代理与安全 `NO_PROXY`，原样透传退出码与 `Ctrl+C`。 |
| `pxy run [--proxy URL] [--no-node] [--] <cmd>...` | 支持手动指定 `--proxy` 覆盖或 `--no-node` 禁用 Node 辅助变量。 |
| `pxy off [--] <command> [args...]` | 彻底剥离所有代理环境变量（直连模式运行 `<command>`）。 |
| `pxy status [--json]` | 2 行极简查看当前生效代理、探测来源、端口状态与 `NO_PROXY`。 |
| `pxy env [--shell pwsh\|cmd\|bash\|dotenv\|json] [--unset]` | 输出适配 PowerShell、CMD、Git Bash、`.env` 或 JSON 的环境变量启用 / `--unset` 清除脚本。 |
| `pxy init [pwsh\|bash]` | 输出 Shell Profile 集成脚本（提供 `pxy-on`、`pxy-off` 与提示符辅助函数）。 |
| `pxy sync [--git] [--npm] [--unset] [--dry-run]` | 将 `~/.gitconfig` 与 `~/.npmrc` 硬编码代理同步为当前存活代理（或 `--unset` 安全清除，自动保留 `.npmrc` 中的 `_authToken`）。 |

### Python 脚本内嵌调用

```python
import winpxy

# 一行代码在当前 Python 进程自动识别并注入 Windows 代理与安全 NO_PROXY：
winpxy.inject_os_environ()
```

---

## 如何保护本地 AI 与开发服务（Ollama / ComfyUI / 本地 MCP）

Windows 注册表 `ProxyOverride` 默认使用 WinINet 专属通配符：

```text
localhost;127.*;10.*;192.168.*;<local>
```

一旦直接塞进 `NO_PROXY`，Python (`httpx`/`requests`)、Go、Rust (`reqwest`) 与 `curl` 都无法识别 `127.*` 和 `<local>`，导致请求 `http://127.0.0.1:11434`（**Ollama**）或 `http://127.0.0.1:8188`（**ComfyUI**）时误走代理失败。

`winpxy` 内置 **Safe `NO_PROXY` Normalizer**：
1. 强制置顶 `localhost,127.0.0.1,::1`，确保本机 IPv4/IPv6 回环永不走代理；
2. 自动将 `<local>` 转换为 `.local`，将 `*.corp.internal` 转换为 `.corp.internal`；
3. 自动将 `10.*`、`192.168.*`、`172.16.*` 等网段通配符转换为标准 CIDR（`10.0.0.0/8`、`192.168.0.0/16`、`172.16.0.0/16`）。

---

## 零配置支持的常见 Windows 代理客户端

- **注册表与 PAC 模式**：支持裸 `host:port`、`http://...`、`socks5://...`、`http=...;https=...;socks=...` 多协议映射及 `AutoConfigURL` PAC 脚本解析。
- **智能本地端口回退探测**（当未开系统代理或处于 TUN 模式时并发扫描）：
  - `127.0.0.1:7890` / `7891` / `7892` — **Clash / Mihomo**
  - `127.0.0.1:7897` — **Clash Verge Rev**
  - `127.0.0.1:10809` / `10808` — **v2rayN**
  - `127.0.0.1:2080` — **Nekoray / Throne**
  - `127.0.0.1:1080` / `8080` — **Shadowsocks / 本地 SOCKS & HTTP 代理**

---

## 本地开发与测试

```powershell
git clone https://github.com/Pinsolution/winpxy.git
cd winpxy
python -m pip install -e .
python -m unittest discover -s tests -v
```

## 开源协议

基于 [MIT License](./LICENSE) 开源发布。
