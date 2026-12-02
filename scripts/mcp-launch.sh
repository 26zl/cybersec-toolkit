#!/usr/bin/env bash
#
# mcp-launch.sh — root-aware MCP server launcher for the Cybersec Toolkit.
#
# Determines the repository root from its own location, then starts the MCP
# server inside a Kata Containers VM (sandbox/mcp.mjs). Tools therefore run
# behind a hardware-virtualized boundary rather than as the host user. Sandbox
# startup fails closed: --local is the explicit opt-out.
#
# Usage:
#   bash scripts/mcp-launch.sh                         # sandboxed (default)
#   bash scripts/mcp-launch.sh --local                 # host execution
#   bash /absolute/path/to/scripts/mcp-launch.sh       # any directory
#
# Clients that cannot resolve project-relative paths should use this launcher
# instead of a bare `uv run --directory mcp_server ...` command.
#
# Environment:
#   CYBERSEC_SANDBOX_MODE        (default: kata) — kata | local
#   CYBERSEC_MCP_ALLOW_EXTERNAL  (default: 0)    — allow external network targets
#   CYBERSEC_MCP_ALLOW_SCRIPTS   (default: 0)    — enable run_script (outside the policy layer)
#   CYBERSEC_MCP_ALLOW_USBKILL   (default: 0)    — enable usbkill host-control operations
#   CYBERSEC_MCP_ALLOW_NIPE      (default: 0)    — enable Nipe host-network operations
#   CYBERSEC_INSTALLER_ROOT      (optional)      — override repo root for tools_config.json (--local only)
#
# See docs/SANDBOX.md for host prerequisites and sandbox configuration.
#
set -uo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

export CYBERSEC_MCP_ALLOW_EXTERNAL="${CYBERSEC_MCP_ALLOW_EXTERNAL:-0}"
export CYBERSEC_MCP_ALLOW_SCRIPTS="${CYBERSEC_MCP_ALLOW_SCRIPTS:-0}"
export CYBERSEC_MCP_ALLOW_USBKILL="${CYBERSEC_MCP_ALLOW_USBKILL:-0}"
export CYBERSEC_MCP_ALLOW_NIPE="${CYBERSEC_MCP_ALLOW_NIPE:-0}"

usage_error() {
    echo "Usage: mcp-launch.sh [--kata|--local]" >&2
    exit 2
}

# Print the reason on stderr and, when node is available, also answer the client's
# initialize request with it, so the client shows the reason rather than a closed
# connection. Further arguments are printed on stderr only.
fail_closed() {
    local reason="$1"
    shift
    printf '%s\n' "$reason" "$@" >&2
    if command -v node >/dev/null 2>&1; then
        node "$REPO_ROOT/sandbox/startup-error.mjs" "$reason" 2>/dev/null
    fi
    exit 1
}

launch_local() {
    command -v uv >/dev/null 2>&1 ||
        fail_closed "MCP local mode requires uv; install it from https://docs.astral.sh/uv/ (see mcp_server/README.md)."
    echo "MCP local mode: tools execute with this host user's permissions." >&2
    # Recorded in the audit log's server_start record so the trail shows no VM boundary.
    export CYBERSEC_SANDBOX_MODE=local
    exec uv run --directory "$REPO_ROOT/mcp_server" fastmcp run server.py \
        --transport stdio --no-banner
}

launch_kata() {
    local node_major
    # Kata needs KVM, so a non-Linux host can never satisfy the default mode.
    if [[ "$(uname -s)" != "Linux" ]]; then
        fail_closed "Kata sandbox requires a Linux host with KVM (found: $(uname -s)). See docs/SANDBOX.md." \
            "Run 'bash scripts/mcp-launch.sh --local' to execute on this host, or set" \
            "CYBERSEC_SANDBOX_MODE=local in the client's MCP config."
    fi
    command -v node >/dev/null 2>&1 || {
        echo "Kata sandbox requires Node.js 22+; see docs/SANDBOX.md." >&2
        exit 1
    }
    node_major="$(node --version 2>/dev/null | sed 's/^v//; s/\..*$//')"
    if [[ ! "$node_major" =~ ^[0-9]+$ ]] || (( node_major < 22 )); then
        fail_closed "Kata sandbox requires Node.js 22+, found $(node --version 2>/dev/null)."
    fi
    [[ -f "$REPO_ROOT/sandbox/node_modules/@ai-hero/sandcastle/package.json" ]] ||
        fail_closed "Install sandbox dependencies: npm --prefix \"$REPO_ROOT/sandbox\" ci --ignore-scripts, then reconnect the MCP server."
    exec node "$REPO_ROOT/sandbox/mcp.mjs"
}

MODE="${CYBERSEC_SANDBOX_MODE:-kata}"
case "${1:-}" in
    --local) MODE="local"; shift ;;
    --kata)  MODE="kata";  shift ;;
    -h|--help)
        echo "Usage: mcp-launch.sh [--kata|--local]"
        echo "  --kata   run the server inside a Kata VM (default; Linux with KVM)"
        echo "  --local  run the server as the host user (needs uv)"
        echo "Default mode comes from CYBERSEC_SANDBOX_MODE (kata | local)."
        exit 0 ;;
    "")      ;;
    *)       usage_error ;;
esac
[[ $# -eq 0 ]] || usage_error

case "$MODE" in
    kata)  launch_kata ;;
    local) launch_local ;;
    *)     echo "Unknown CYBERSEC_SANDBOX_MODE '$MODE' (expected: kata or local)." >&2; exit 2 ;;
esac
