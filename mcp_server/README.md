# MCP Server for Cybersec Toolkit

An [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) server that exposes the parent repo's 670+ cybersecurity registry to AI assistants. Query installed tools, get CTF recommendations, get profile/install advice, and execute tools — all from Claude Code, Claude Desktop, or any MCP-capable client.

## Tools Provided

| Tool | Description |
| ---- | ----------- |
| `list_tools` | List/filter tools by module, method, or install status (includes URLs) |
| `check_installed` | Check if a specific tool is installed (multi-strategy detection) |
| `get_tool_info` | Detailed info: method, module, URL, install status, install/update/remove commands |
| `get_module_info` | Full module details: all tools, install status, management commands, which profiles use it |
| `get_profile_tools` | List every tool a profile installs, grouped by module with install status |
| `suggest_for_ctf` | Tool suggestions for 14 CTF challenge categories with descriptions |
| `suggest_for_bounty` | Tool suggestions for 7 bug bounty target types with methodology and common vulns |
| `guided_assessment` | Companion-first solve assistant — classifies the target/finding, returns triage gates, recommends skills, auto-detects tools from all modules/profiles, then guides step-by-step; opt-in `autonomous` uses governed tool calls and the separately gated `run_script` capability; network steps need the caller to pass `authorization_confirmed=true`, which is only the caller's assertion and is never verified; `intensity` accepts `low` or `medium`; `execution.results` appears only when autonomous mode ran execution candidates, otherwise `execution.status` is `not_started` with a reason |
| `get_cve_info` | Map a CVE id or nickname (e.g. `log4shell`) to curated skills, registry tools, modules, and live NVD/KEV/EPSS lookup commands |
| `recommend_install` | Recommend a profile, modules, or individual tools based on what you need |
| `list_profiles` | List all 15 installation profiles with tool counts and details |
| `run_tool` | Execute an installed tool safely (argument sanitization + network policy). Supports remote execution via `host` parameter |
| `run_pipeline` | Pipe tools together safely without shell (e.g. `strings binary \| grep flag`). Max 10 steps; reports every step's exit status |
| `run_script` | Explicit Python/Bash execution opt-in outside the policy layer (isolated only by the sandbox VM in sandbox mode). Optional `venv` parameter for per-script interpreter selection |
| `manage_remote_hosts` | Add, remove, list, and test SSH remote hosts for remote tool execution |

### Result shapes

Every tool returns a JSON object, in one of two families:

- **Advisory tools** (`list_tools`, `check_installed`, `get_tool_info`, `get_module_info`, `get_profile_tools`, `suggest_for_*`, `guided_assessment`, `get_cve_info`, `recommend_install`, `list_profiles`, `manage_remote_hosts`) return their data, or `{"error": "<message>"}` when the request cannot be served (unknown tool, module or profile).
- **Executors** (`run_tool`, `run_pipeline`, `run_script`) always return `exit_code`, `stdout`, `stderr` and `truncated`. A request refused by policy, validation or the rate limiter has `exit_code: -1` and the reason in `stderr`; it never reaches a process.

In `check_installed`, `method` is the registry install method (`apt`, `pipx`, …) and `detection` is how the tool was found (`path`, `versions_tracked`, …). `execution.ready` separately reports whether a supported executable is on PATH; a clone or version record alone does not prove that. `list_tools` accepts `query`, `executable_only` and `limit`/`offset` with `next_offset`; use pages of 50 entries to keep large responses small. `get_profile_tools` accepts `counts_only`. The MCP handshake reports the toolkit version, not FastMCP's.

## Setup

### Prerequisites

Install [uv](https://docs.astral.sh/uv/getting-started/installation/), the release the repository's
`Dockerfile` pins:

```bash
# Linux/macOS, from the repository root: download the installer, review it, then run it
uv_version=$(sed -n 's#^FROM ghcr\.io/astral-sh/uv:\([0-9.]*\)@.*#\1#p' Dockerfile)
curl --proto '=https' --tlsv1.2 -LsSf "https://astral.sh/uv/$uv_version/install.sh" -o uv-install.sh
# review uv-install.sh, then:
sh uv-install.sh

# Any platform
pipx install uv

# Windows: download https://astral.sh/uv/<version>/install.ps1 for that release, review it, then run it
```

Clone the main repository first. The server reads `tools_config.json` from the repository checkout, so run it from the repo root or from `mcp_server/`.

The base environment contains FastMCP and the Python standard library. Optional
script helpers (`requests`, PyCryptodome, Beautiful Soup, Pillow, NumPy) are installed
with `cd mcp_server && uv sync --extra ctf-core`; heavier pwntools/Z3 support is
available through `--extra ctf-extra` or a named venv.

### Claude Code

The repository already includes a project `.mcp.json` for Claude Code. It starts
the server through the launcher, inside a disposable VM sandbox
([`../docs/SANDBOX.md`](../docs/SANDBOX.md)):

```json
{
  "mcpServers": {
    "cybersec-tools": {
      "command": "bash",
      "args": [
        "-lc",
        "cd \"$(git rev-parse --show-toplevel)\" && exec bash scripts/mcp-launch.sh"
      ],
      "env": {
        "CYBERSEC_MCP_ALLOW_EXTERNAL": "0",
        "CYBERSEC_MCP_ALLOW_SCRIPTS": "0"
      }
    }
  }
}
```

Then restart Claude Code. The tools will appear in the `/mcp` command. On a host
that cannot run the sandbox VM, append `--local` to the launcher command to run
the server as the host user instead.

### Claude Desktop

Add to your `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "cybersec-tools": {
      "command": "uv",
      "args": ["run", "--directory", "/path/to/cybersec-toolkit/mcp_server", "fastmcp", "run", "server.py", "--transport", "stdio", "--no-banner"],
      "env": {
        "CYBERSEC_MCP_ALLOW_EXTERNAL": "0",
        "CYBERSEC_MCP_ALLOW_SCRIPTS": "0"
      }
    }
  }
}
```

Replace `/path/to/cybersec-toolkit` with the actual path. This runs the server
directly on the host, without the sandbox VM: Claude Desktop runs on macOS and
Windows, where the sandbox is unavailable. On a Linux host with the sandbox set
up, use `bash` with `/path/to/cybersec-toolkit/scripts/mcp-launch.sh` as the
argument instead.

### Codex and other MCP clients

MCP is an open standard, so the same stdio server works with any MCP-capable client. The repository ships a project `.codex/config.toml` for [Codex](https://github.com/openai/codex) that resolves the Git root first:

```toml
[mcp_servers.cybersec-tools]
command = "bash"
args = [
    "-lc",
    "cd \"$(git rev-parse --show-toplevel)\" && exec bash scripts/mcp-launch.sh",
]

[mcp_servers.cybersec-tools.env]
CYBERSEC_MCP_ALLOW_EXTERNAL = "0"
CYBERSEC_MCP_ALLOW_SCRIPTS = "0"
```

Codex's primary config is `~/.codex/config.toml`; if the project-level file isn't picked up, copy the `[mcp_servers.cybersec-tools]` block into your home config. The wrapper moves to the Git root first, so it works when Codex starts inside a subdirectory. For **Cursor / Continue / Cline / Goose**, add the same launch command in the client's MCP settings. For a **local LLM**, run it behind an MCP-capable client (the wrapper speaks MCP, not the model itself) and point that client at the launch command above.

Vendor-neutral repo instructions live in [`AGENTS.md`](../AGENTS.md) (read natively by Codex and many agentic tools); Claude Code reads [`CLAUDE.md`](../CLAUDE.md).

### Docker

The Dockerfile pre-installs `uv` and resolves MCP dependencies at build time. To connect Claude Code/Desktop to the MCP server inside a container, run the container with stdio passthrough:

```bash
# Build the image
docker build -t cybersec-toolkit .

# Run MCP server inside container (stdio transport)
docker run -i --rm --entrypoint bash cybersec-toolkit \
  -c 'cd /opt/cybersec-toolkit/mcp_server && uv run fastmcp run server.py --transport stdio --no-banner'
```

Then point your `.mcp.json` or `claude_desktop_config.json` at the Docker command:

```json
{
  "mcpServers": {
    "cybersec-tools": {
      "command": "docker",
      "args": [
        "run", "-i", "--rm", "--entrypoint", "bash", "cybersec-toolkit",
        "-c",
        "cd /opt/cybersec-toolkit/mcp_server && uv run fastmcp run server.py --transport stdio --no-banner"
      ]
    }
  }
}
```

This gives the MCP server access to all tools installed in the container. The `check_installed` and `run_tool` endpoints will detect and execute tools from the container's PATH.

### WSL (Windows → Linux)

When running from Windows, the MCP server runs inside WSL. A WSL-local copy is needed because `uv` can't create `.venv` on NTFS.

**First-time setup:**

```bash
# 1. Install uv in WSL
wsl.exe bash -lc "pipx install uv"

# 2. Clone or sync the repo into WSL
./scripts/sync-wsl.sh              # from Git Bash

# 3. Build the venv
wsl.exe bash -lc "cd ~/cybersec-toolkit/mcp_server && ~/.local/bin/uv sync"

# 4. (Optional) Create pwntools venv for run_script
#    (the crypto venv comes from ./install.sh --module crypto)
wsl.exe bash -lc "mkdir -p ~/.ctf-venvs && python3 -m venv ~/.ctf-venvs/pwntools && ~/.ctf-venvs/pwntools/bin/pip install pwntools z3-solver"
```

**MCP config (`.mcp.json` / `claude_desktop_config.json`):**

```json
{
  "mcpServers": {
    "cybersec-tools": {
      "command": "wsl.exe",
      "args": [
        "bash", "-lc",
        "export CYBERSEC_MCP_ALLOW_SCRIPTS=0 CYBERSEC_MCP_ALLOW_EXTERNAL=0 && cd ~/cybersec-toolkit/mcp_server && ~/.local/bin/uv run fastmcp run server.py --transport stdio --no-banner"
      ],
      "env": {
        "CYBERSEC_MCP_ALLOW_SCRIPTS": "0",
        "CYBERSEC_MCP_ALLOW_EXTERNAL": "0",
        "WSLENV": "CYBERSEC_MCP_ALLOW_SCRIPTS/u:CYBERSEC_MCP_ALLOW_EXTERNAL/u"
      }
    }
  }
}
```

**Key details:**

- Env vars must be set in **both** the `bash -lc` command (`export`) AND the `env` block with `WSLENV` — Windows env vars don't propagate into WSL automatically
- Add `-d <distro>` before `bash` in `args` to target a specific WSL distro (default: user's default)
- Run `./scripts/sync-wsl.sh` after code changes to update the WSL copy
- Create package venvs directly in WSL instead of enabling unrestricted `run_script` only for environment setup

**Claude Code vs Claude Desktop:**

| Capability | Claude Code | Claude Desktop |
| --- | --- | --- |
| Read/write files on Windows | Yes (direct filesystem access) | Yes (via MCP: `run_tool`, `run_script`) |
| Run shell commands on Windows | Yes (`Bash` tool) | No (but can run tools via MCP in WSL) |
| Browse/discover files | Yes | Yes (via MCP: `run_tool("ls", "-la /path/")`) |
| Run tools in WSL via MCP | Yes (`run_tool`, `run_pipeline`, `run_script`) | Yes (same MCP tools) |
| Analyze files | Yes (MCP + direct read) | Yes (via MCP — user provides path or Claude uses `ls` to find files) |
| Edit project code | Yes | No |

**Claude Desktop reaches files through the MCP tools**, so files never need to be uploaded or attached: the server runs locally in WSL and reads both WSL paths and Windows paths under `/mnt/c/...`.

**Working with files in Claude Desktop (CTF/bug bounty workflow):**

```bash
# User tells Claude Desktop: "analyze /home/user/challenge.pcap"
# Or for Windows files: "analyze /mnt/c/Users/<username>/Downloads/challenge.pcap"

# Claude Desktop can then run:
run_tool("file", "/home/user/challenge.pcap")              # identify file type
run_tool("tshark", "-r /home/user/challenge.pcap -Y http")  # analyze pcap
run_tool("strings", "/home/user/binary")                    # extract strings
run_pipeline([                                               # chain tools
  {"tool": "strings", "args": "/home/user/binary"},
  {"tool": "grep", "args": "-i flag"}
])
run_script("with open('/home/user/data.bin','rb') as f: print(f.read().hex())")
run_tool("ls", "-la /mnt/c/Users/<username>/Downloads/")     # browse Windows files from WSL
```

**Tip:** Create a working directory for challenges (e.g. `~/ctf/`) and tell Claude Desktop the path. It can then use `ls` to discover files and MCP tools to analyze them.

## Testing

### MCP Inspector

```bash
cd mcp_server
uv run fastmcp dev inspector server.py
```

This opens a web-based inspector for interactively testing each tool.

### Quick Verification

```bash
# Start the server via the CLI entrypoint
cd mcp_server
uv sync
uv run cybersec-mcp

# Or via fastmcp directly
uv run fastmcp run server.py --transport stdio --no-banner
```

### Example Queries

Once connected via an MCP client:

- **List all tools**: `list_tools()` — returns 670+ tools with URLs
- **Search the catalog**: `list_tools(query="commix", limit=50)` — names, executable aliases, modules and URLs
- **Find CLI routes**: `list_tools(method="git", executable_only=true, limit=50)` — follow `next_offset` for the next page; inspect `execution.ready` with `get_tool_info` before running
- **Filter by module**: `list_tools(module="web")` — 60 web app testing tools
- **Filter by method**: `list_tools(method="pipx")` — Python tools installed via pipx
- **Check installed only**: `list_tools(installed_only=true)` — with version info
- **Check a tool**: `check_installed("nmap")` — detailed install status
- **Tool details**: `get_tool_info("sqlmap")` — method, module, URL, install/update/remove commands
- **Full module view**: `get_module_info("web")` — all 60 tools, install status, which profiles include it
- **Profile contents**: `get_profile_tools("ctf")` — the current profile tools grouped by module
- **CTF suggestions**: `suggest_for_ctf("web")` — curated tools with descriptions and install status
- **Bug bounty suggestions**: `suggest_for_bounty("web_app")` — tools, methodology, common vulns, scope warning
- **Guided assessment**: `guided_assessment("http://10.0.0.1", target_type="web_app")` — default `companion` classifies the target/finding, returns `classification`, `triage_gate`, `recommended_skills`, and `reporting_next_steps`, checks install status, selects tools from all modules/profiles, and recommends the next command; add `mode="autonomous", authorization_confirmed=true` only for the opt-in solver loop, whose helper scripts still require the separate, policy-free `run_script` capability
- **CVE lookup**: `get_cve_info("log4shell")` — curated skills/tools/modules + live NVD/KEV/EPSS lookup commands (also accepts ids like `CVE-2021-44228`)
- **What to install**: `recommend_install("I want to do CTF competitions")` — recommends ctf profile
- **Just a few tools**: `recommend_install("I need nmap and sqlmap")` — recommends individual modules
- **List profiles**: `list_profiles()` — all 15 profiles with tool counts
- **Run a tool**: `run_tool("nmap", "--version")` — execute with network policy enforcement
- **Run a pipeline**: `run_pipeline([{"tool": "strings", "args": "./binary"}, {"tool": "grep", "args": "flag"}])` — pipe tools together
- **Run a script**: `run_script("from pwn import *; print(cyclic(20))", venv="pwntools")` — write and execute scripts
- **Run remotely**: `run_tool("nmap", "-sV 10.0.0.1", host="kali-vm")` — execute on a remote host via SSH
- **Manage remotes**: `manage_remote_hosts("add", name="kali-vm", hostname="192.168.1.50")` — configure SSH hosts

## Architecture

```text
mcp_server/
  __init__.py          # Package marker; re-points __path__ for editable installs
  server.py            # FastMCP server — 15 tool registrations + entry point
  tools_db.py          # ToolsDatabase — loads tools_config.json, checks installs (TTL-cached)
  advisor_utils.py     # Shared alias/install-status helpers for advisor modules
  guided_assessment.py # Companion-first tool-selection + autonomous MCP toolchain solver
  ctf_advisor.py       # CTF challenge-type → tool mapping with suggestions
  bounty_advisor.py    # Bug bounty target-type → tool mapping with methodology and common vulns
  cve_advisor.py       # CVE → curated skills/tools/modules + live NVD/KEV/EPSS lookup commands
  profiles.py          # Profile recommendation engine — 15 profiles, keyword matching
  local_sandbox.py     # Bubblewrap confinement for host mode (CYBERSEC_LOCAL_SANDBOX=1)
  security.py          # Execution validation, argument sanitization, network policy, rate limiting,
                       #   script execution with venv support, pipeline execution
  sanitize.py          # Output sanitization — strips LLM markers, XML injection, Unicode evasion,
                       #   marks directives aimed at an AI reader
  audit.py             # Owner-only rotating audit log in the user's state directory
  remote.py            # Remote SSH execution — host config, connection testing, input validation
  pyproject.toml       # UV config, 5-day exclude-newer for MCP runtime deps, CLI entrypoint
  README.md            # This file
manual_scripts/        # Persistent scripts — exploits, solvers, reusable tools
```

`manual_scripts/` is for scripts the AI/client agent creates for the user when existing
tools and pipelines are not enough. Companion mode proposes them before writing/running;
autonomous mode may create, save, and run them as part of the explicit solver contract.
Simple recon/HTTP commands such as `curl` should remain `run_tool` calls.

## Security

`run_tool` and `run_pipeline` enforce the governed execution policy below.
The policy is not an OS sandbox: allowed tools retain the MCP process user's
permissions, and some can launch child processes or load plugins. Disabling
`run_script` only disables that endpoint.

That OS boundary is provided one layer down instead: `scripts/mcp-launch.sh`
starts this server inside a disposable VM by default, so the process user
whose permissions the policy cannot contain is a guest user in a disposable VM
rather than the operator. With `--local` there is no such boundary — run the
server as a least-privileged user. See [`../docs/SANDBOX.md`](../docs/SANDBOX.md).

- **Registry check**: Only tools listed in `tools_config.json` (plus 127 system utilities and registered package executables) can be executed. Git CLIs have explicit launcher metadata, network classification and argument checks, shared by local, pipeline and remote execution. Resource repositories, services, plugins and GUIs remain discoverable with a reason and access guidance. Container images require their own service/client setup. The Snap `zaproxy` route supports bounded command-line scans. Packages that install several binaries are covered through `PACKAGE_EXTRA_BINARIES`, including the Sleuth Kit commands and source-build companions. See the [tool inventory and execution contract](../docs/TOOL_EXECUTION.md)
- **Install check**: Tool must be installed and in PATH
- **Argument sanitization**: Shell injection patterns (`|`, `` ` ``, `$(`, `${`) are blocked. `;`, `&`, `$`, `>`, `<` are allowed — no shell is used (`create_subprocess_exec`, never `shell=True`), so they are literals and tools need them (`;`/`&` in URL query strings, `$` for regex/awk, `>`/`<` for XML/comparisons)
- **Destructive flag blocking**: `--delete`, `-rf`, `--exploit` and similar universal flags are rejected
- **Tool-specific flag blocking**: Dangerous per-tool options are blocked, for example sqlmap `--os-shell`/`--os-cmd`/`--os-pwn`/`--priv-esc`/`--file-read`/`--file-write`/`--file-dest`, nmap `-iL`/`-iR`, masscan `-iL` and the `--includefile`/`--conf`/`--resume` spellings, shuffledns `-l`/`-list`, wafw00f `-i`/`--input-file` (and abbreviations), feroxbuster `--stdin`, sed `-i` (in-place modification)
- **Host-file reads and uploads**: curl `-d @file`, `--data*`, `--json @file`, `-F name=@file`, `-T`, `-K` and `file://` URLs, wget `-i`/`--post-file`/`--body-file`, `sed -f` and similar options are refused because they turn a governed call into a host-file read primitive. Uploading a local report or sample (DefectDojo, Cuckoo, MobSF, Dependency-Track, any.run) needs the operator's own shell
- **Write guard and operator-shell workflows**: `tee`, `cp`, `mv`, `mkdir`, `unzip -d`, `tar -C`, `ssh-keygen -f` and tool output options that write under `/etc`, `/usr`, `/var/lib`, `/srv`, `/opt`, `/run`, `/proc`, `/sys`, `/dev` or a home dotfile directory such as `~/.ssh` are refused. Writes under the toolkit root or the working directory are allowed even when it sits inside `/opt`. Host setup (unpacking into `/opt`, writing service configs), `openssl -config`/`-conf`, `binwalk -D`, `gdb -ex 'source ...'` (pwndbg/gef loading) and `ffuf -request` are blocked by design: run them in the operator's own shell
- **Tool-aware parsing, not solver hardcoding**: The auto-solver chooses tools from the registry/advisors. The policy layer only knows enough CLI grammar to distinguish targets from headers, wordlists, output files, config files, and target-list flags, so legitimate commands stay usable without letting scope checks be bypassed
- **Network policy**: Network tools and SSH remote hosts reject targets that do not resolve to private/loopback IPs by default (including single-label hostnames like `google`). This preflight check is not a network sandbox: DNS can change between validation and connection, and tools other than `curl` and `wget` can follow redirects (those two are refused unless redirects are capped at 0). A URL whose authority contains a backslash, whitespace or a control character (for example `http://evil.example\@127.0.0.1/`) is treated as external, and `guided_assessment` reports it as `appears_external`. Set `CYBERSEC_MCP_ALLOW_EXTERNAL=1` to allow external targets
- **Script execution gate**: `run_script` is disabled by default. Enabling `CYBERSEC_MCP_ALLOW_SCRIPTS=1` grants scripts the MCP process user's filesystem and network permissions; `CYBERSEC_MCP_ALLOW_EXTERNAL` does not constrain arbitrary script code
- **Venv isolation**: `run_script` supports a `venv` parameter to select a specific Python interpreter from `~/.ctf-venvs/` (configurable via `CYBERSEC_MCP_VENVS_DIR`). Invalid venv names return a structured error without executing. `./install.sh --module crypto` populates the `crypto` venv (pycryptodome, sympy, gmpy2, numpy, z3, fpylll+cysignals, cypari2) — Python libraries ship no console scripts, so pipx cannot install them
- **Pipeline validation**: `run_pipeline` validates all steps (allowlist, args, policy) before executing any. Max 10 steps per pipeline; `step_results` and `had_failures` expose intermediate non-zero exits while preserving shell-like final exit semantics
- **Rate limiting**: Max 10 concurrent executions and 60 per minute (sliding window)
- **Output sanitization**: Strips LLM prompt markers (OpenAI, Llama), Anthropic tool protocol tags, XML injection tags, and known injection prefixes. Unicode NFKC normalization prevents full-width character evasion, and zero-width/bidi control characters are removed, so returned text is not byte-exact: inspect zero-width steganography or homoglyphs through `xxd` output instead. Lines that address an AI reader and issue it a directive — the shape a target uses to make a client self-identify or add a header — are prefixed `[SANITIZED]` rather than removed, so the operator sees what the target attempted
- **Audit logging**: All executions (tools, scripts, blocked attempts) are logged as JSON lines. Execution records (`execution`, `script_result`, `pipeline_result`) carry an `outcome` of `ok`, `timeout`, `cancelled` or `error`, and a tool, pipeline, script or remote run that is cancelled or whose client disconnects still leaves a record. Records are written under `~/.local/state/cybersec-tools-mcp/audit.log` by default (5 MB rotation, owner-only directory/file). Script bodies are not persisted — only an irreversible SHA256 + byte length are logged, with best-effort credential redaction. Set a custom path with `CYBERSEC_MCP_AUDIT_LOG`; unavailable file logging warns and falls back to stderr, or fails closed with `CYBERSEC_MCP_AUDIT_REQUIRED=1`. Under the Kata sandbox the in-VM log would die with the VM, so `CYBERSEC_MCP_AUDIT_STREAM=1` mirrors each record to stderr with an HMAC-SHA256 tag under a per-launch key the launcher hands the server alone (`CYBERSEC_MCP_AUDIT_KEY`, removed from the server's environment at startup), and the host launcher appends only records whose tag verifies to the host log ([`../docs/SANDBOX.md`](../docs/SANDBOX.md#authenticated-records))
- **Remote host input validation**: Hostname and username fields are validated against safe character patterns to prevent SSH option injection
- **No shell execution**: Uses `asyncio.create_subprocess_exec()` (no `shell=True`)
- **Filtered environment**: Tools and scripts start without the server's credential-shaped variables (tokens, keys, passwords, URLs with embedded credentials) and without `SSH_AUTH_SOCK`; only the SSH transport to a configured remote host receives the agent socket. Proxy settings and a Kerberos ticket cache (`KRB5CCNAME`) are passed on. A program that runs as the server's user can still open a socket it finds by path, so this limits what tools use by default, not what a script can reach
- **awk output redirection**: `print > "file"` is accepted only when the file name is one literal, which is then held to the same protected locations as other writes; a computed name (a variable, a concatenation, an escape) is refused, as are `-e`, `@include` and the other ways to load program text
- **Async DNS**: Network target validation runs in a worker thread to avoid blocking the event loop
- **Timeout**: Configurable 1-300s. Each tool starts in its own process group and the whole group is killed on timeout, cancellation or after the call completes; a descendant that starts its own session can survive, and killing a local `ssh` client does not stop a process on the remote host. When the process exits but a forked helper keeps stdout/stderr open, the call returns after about 2 s with the output read so far (Python 3.11 and later)
- **Output limits**: Truncated at 200KB to prevent memory issues

## Environment Variables

| Variable | Default | Description |
| -------- | ------- | ----------- |
| `CYBERSEC_MCP_ALLOW_SCRIPTS` | `""` (disabled) | Set to `1` to enable `run_script`; only the value `1` enables it |
| `CYBERSEC_MCP_ALLOW_EXTERNAL` | `""` (disabled) | Set to `1` to allow network tools to target external IPs; only the value `1` enables it |
| `CYBERSEC_MCP_ALLOW_USBKILL` | `""` (disabled) | Set to `1` for full usbkill functionality, including configured shutdown/wiping/commands; requires authorization and OS permissions |
| `CYBERSEC_MCP_ALLOW_NIPE` | `""` (disabled) | Set to `1` for Nipe host-network operations; network operations also need `ALLOW_EXTERNAL=1`, while `stop` is local cleanup |
| `CYBERSEC_MCP_VENVS_DIR` | `~/.ctf-venvs` | Directory containing named Python venvs for the `venv` parameter |
| `CYBERSEC_MCP_AUDIT_LOG` | `~/.local/state/cybersec-tools-mcp/audit.log` | Override the rotating JSON-lines audit log path |
| `CYBERSEC_MCP_AUDIT_REQUIRED` | `""` (disabled) | Set to `1` to fail startup when file audit logging cannot be initialized. Accepts `1`/`true`/`yes`/`on` and `0`/`false`/`no`/`off`, case-insensitively; any other non-empty value enables it and prints one warning on stderr |
| `CYBERSEC_MCP_AUDIT_FORWARD` | `""` (disabled) | Set to `syslog` to also send every audit record to the system log (tag `cybersec-mcp-audit`), which the account running the session cannot rewrite. Any other value stops startup |
| `CYBERSEC_MCP_REDACT_OUTPUT` | `""` (disabled) | Set to `1` to redact credential-shaped strings from tool output before it is returned to the client. Parsed like `CYBERSEC_MCP_AUDIT_REQUIRED` |
| `CYBERSEC_LOCAL_SANDBOX` | `""` (disabled) | Host mode only. Parsed like `CYBERSEC_MCP_AUDIT_REQUIRED`. Set to `1` to start every tool and script inside bubblewrap, without access to credential stores, the agent client's configuration, the audit log, the session bus, other programs' control sockets or other processes. Startup fails if bubblewrap cannot run. See `docs/SANDBOX.md` |
| `CYBERSEC_LOCAL_SANDBOX_EXPOSE` | unset | Colon-separated absolute paths that stay visible inside that sandbox |
