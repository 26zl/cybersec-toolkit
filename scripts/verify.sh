#!/usr/bin/env bash
# shellcheck disable=SC1090  # Dynamic source paths are intentional (modular architecture)
# CyberSec Tools — Verification Script (Modular)
# Sources all modules and checks installation status of all tools.
# Supports Debian/Ubuntu/Kali/Parrot, Fedora/RHEL, Arch, openSUSE, Termux/Android.
#
# Usage:
#   sudo ./scripts/verify.sh                      # Full verification (Linux)
#   ./scripts/verify.sh                           # Full verification (Termux)
#   sudo ./scripts/verify.sh --module web          # Verify web module only
#   sudo ./scripts/verify.sh --summary             # Summary only (no per-tool)

set -uo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$SCRIPT_DIR/lib/common.sh"
source "$SCRIPT_DIR/lib/installers.sh"
source "$SCRIPT_DIR/lib/shared.sh"
_source_all_modules "$SCRIPT_DIR"

if [[ "${1:-}" == "--help" || "${1:-}" == "-h" ]]; then
    cat << EOF
CyberSec Tools — Verification Script

Usage: sudo ./scripts/verify.sh [OPTIONS]    # Linux
       ./scripts/verify.sh [OPTIONS]          # Termux

Options:
  --module <name>    Verify specific module only (can be repeated)
  --installed-only   Only check tools tracked in .versions (skip tools you never installed)
  --skip-heavy       Skip heavy packages (gnuradio, gqrx) — matches install.sh --skip-heavy
  --summary          Show only summary counts (no per-tool output)
  -v, --verbose      Enable debug logging and system environment dump
  -h, --help         Show this help and exit
  --version          Show the toolkit version and exit

Modules: $(_m="${ALL_MODULES[*]}"; echo "${_m// /, }")
EOF
    exit 0
fi

VERIFY_MODULES=()
SUMMARY_ONLY=false
INSTALLED_ONLY=false
SKIP_HEAVY="${SKIP_HEAVY:-false}"
while [[ $# -gt 0 ]]; do
    case "$1" in
        --module)  [[ $# -lt 2 ]] && { log_error "--module requires an argument"; exit 1; }
                   VERIFY_MODULES+=("$2"); shift 2 ;;
        --installed-only) INSTALLED_ONLY=true; shift ;;
        --skip-heavy) SKIP_HEAVY=true; shift ;;
        --summary) SUMMARY_ONLY=true; shift ;;
        -v|--verbose) VERBOSE=true; shift ;;
        -h|--help) exec "$0" --help ;;
        --version) echo "cybersec-toolkit ${INSTALLER_VERSION:-unknown}"; exit 0 ;;
        *)         log_error "Unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
done

export VERBOSE

if [[ ${#VERIFY_MODULES[@]} -eq 0 ]]; then
    VERIFY_MODULES=("${ALL_MODULES[@]}")
else
    # Validate each --module argument is a known module (prevent path traversal / typos)
    _validate_module_names "use --help to see available modules" "${VERIFY_MODULES[@]}"
fi

# --installed-only: load tracked tools from .versions file
_INSTALLED_TOOLS=""
_versions_file="${VERSION_FILE:-$SCRIPT_DIR/.versions}"
# A present-but-unreadable record (root-owned after `sudo ./install.sh`) would
# otherwise read as empty: --installed-only would verify nothing and report success.
if [[ -f "$_versions_file" && ! -r "$_versions_file" ]]; then
    if [[ "$INSTALLED_ONLY" == "true" ]]; then
        log_error "Cannot read $_versions_file — re-run with sudo (or make it readable: chmod 644)"
        exit 1
    fi
    log_warn "Cannot read $_versions_file — opt-in Docker images will not be checked (re-run with sudo)"
fi
if [[ "$INSTALLED_ONLY" == "true" ]]; then
    if [[ -f "$_versions_file" ]]; then
        _INSTALLED_TOOLS=$(awk -F'|' '!/^#/{print $1}' "$_versions_file")
        log_info "Filtering by ${_versions_file} ($(( $(echo "$_INSTALLED_TOOLS" | wc -l) )) tracked tools)"
    else
        log_warn "No .versions file found — running full verification"
        INSTALLED_ONLY=false
    fi
fi

# _is_tracked — returns 0 if tool is in .versions (or if --installed-only is off)
_is_tracked() {
    [[ "$INSTALLED_ONLY" == "false" ]] && return 0
    grep -qxF -- "$1" <<<"$_INSTALLED_TOOLS" 2>/dev/null
}

# Per-tool log lines are suppressed under --summary; the wrappers keep that
# check in one place instead of guarding every call site.
vlog_success() { [[ "$SUMMARY_ONLY" == "false" ]] && log_success "$@"; return 0; }
vlog_error()   { [[ "$SUMMARY_ONLY" == "false" ]] && log_error "$@"; return 0; }

_init_log_file "$SCRIPT_DIR/tool_verification.log"

TOTAL_CHECKED=0
TOTAL_FOUND=0
TOTAL_MISSING=0
TOTAL_KNOWN_BROKEN=0

# Helpers
# _report_missing <name> <message> — counts a tool that is not installed. One the registry marks as
# known broken is not a failure: the installer skips it, so it is reported apart and not counted as checked.
_report_missing() {
    if _is_known_broken "$1"; then
        TOTAL_CHECKED=$((TOTAL_CHECKED - 1))
        TOTAL_KNOWN_BROKEN=$((TOTAL_KNOWN_BROKEN + 1))
        [[ "$SUMMARY_ONLY" == "false" ]] && log_warn "$1 — not installed: known broken upstream ($_BROKEN_REASON)"
        return 0
    fi
    TOTAL_MISSING=$((TOTAL_MISSING + 1))
    vlog_error "$2"
}

check_cmd() {
    local tool="$1"
    local version_cmd="${2:-}"
    _is_tracked "$tool" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))

    if command_exists "$tool"; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        if [[ "$SUMMARY_ONLY" == "false" ]]; then
            if [[ -n "$version_cmd" ]]; then
                local ver
                ver=$($version_cmd 2>&1 | head -n 1) || ver="(version unknown)"
                log_success "$tool — $ver"
            else
                log_success "$tool — installed"
            fi
        fi
        return 0
    else
        _report_missing "$tool" "$tool — NOT installed"
        return 1
    fi
}

check_npm() {
    local pkg="$1"
    _is_tracked "$pkg" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))

    # Global npm packages often expose a binary under a different name, so the
    # global package list is authoritative and PATH is only a fallback.
    if command_exists npm && npm ls -g --depth=0 "$pkg" >/dev/null 2>&1; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        vlog_success "$pkg — installed (npm -g)"
        return 0
    fi

    if command_exists "$pkg"; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        vlog_success "$pkg — installed (PATH)"
        return 0
    fi

    _report_missing "$pkg" "$pkg — NOT installed"
    return 1
}

check_dir() {
    local name="$1"
    local path="$2"
    _is_tracked "$name" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))

    if [[ -d "$path" ]]; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        vlog_success "$name — $path"
        return 0
    else
        _report_missing "$name" "$name — NOT found at $path"
        return 1
    fi
}

# Pipx package name → binary name mapping (only for tools where they differ).
# Most pipx packages install a binary with the same name — these are the exceptions.
declare -A _PIPX_BIN_NAMES=(
    [netexec]="nxc"
    [arsenal-cli]="arsenal"
    [sherlock-project]="sherlock"
    [osrframework]="usufy"
    [raccoon-scanner]="raccoon"
    [factordb-python]="factordb"
    [z3-solver]="z3"
    [pwntools]="pwn"
    [boofuzz]="boo"
    [frida-tools]="frida"
    [volatility3]="vol"
    [oletools]="olevba"
    [mvt]="mvt-android"
    [hachoir]="hachoir-metadata"
    [peepdf-3]="peepdf"
    [impacket]="impacket-secretsdump"
    [certipy-ad]="certipy"
    [bloodhound]="bloodhound-python"
    [ldapsearchad]="ldapsearch-ad.py"
    [sipvicious]="sipvicious_svmap"
    [scoutsuite]="scout"
    [sigma-cli]="sigma"
    [quark-engine]="quark"
    [slither-analyzer]="slither"
    [mythril]="myth"
    [eth-ape]="ape"
    [vcdvcd]="vcdcat"
    [lascar]="lascarctl"
    [plaso]="log2timeline"
    [pyrit]="pyrit_scan"
    [cisco-ai-mcp-scanner]="mcp-scanner"
    [cisco-ai-skill-scanner]="skill-scanner"
    [knock-subdomains]="knockpy"
    [principalmapper]="pmapper"
    [dissect.target]="target-query"
    [python-evtx]="evtx_dump"
    [man-spider]="manspider"
)

check_pipx() {
    local tool="$1"
    _is_tracked "$tool" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))

    # 1. Check if package name is a valid command
    if command_exists "$tool"; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        vlog_success "$tool — installed (pipx/PATH)"
        return 0
    fi

    # 2. Check mapped binary name (many pipx packages install under a different name)
    local _bin="${_PIPX_BIN_NAMES[$tool]:-}"
    if [[ -n "$_bin" ]] && command_exists "$_bin"; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        vlog_success "$tool — installed ($_bin)"
        return 0
    fi

    # 3. Fallback: check pipx package list (handles normalized names)
    if command_exists pipx; then
        # Listed once per run: pipx is slow and this runs for every missing pipx tool.
        [[ -n "${_PIPX_LIST+set}" ]] || _PIPX_LIST=$(pipx list --short 2>/dev/null | sed 's/-/_/g')
        # Normalize hyphens/underscores for PEP 503 compatibility
        local _norm="${tool//-/_}"
        if awk -v t="$_norm" 'tolower($1)==tolower(t){f=1} END{exit !f}' <<< "$_PIPX_LIST"; then
            TOTAL_FOUND=$((TOTAL_FOUND + 1))
            vlog_success "$tool — installed (pipx)"
            return 0
        fi
    fi

    _report_missing "$tool" "$tool — NOT installed"
    return 1
}

# Check any-of: passes if any of the given binary names exist (for distro-varying names)
check_cmd_any() {
    local label="$1"; shift
    _is_tracked "$label" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))
    for candidate in "$@"; do
        if command_exists "$candidate"; then
            TOTAL_FOUND=$((TOTAL_FOUND + 1))
            vlog_success "$label — installed ($candidate)"
            return 0
        fi
    done
    _report_missing "$label" "$label — NOT installed (tried: $*)"
    return 1
}

# Check build-from-source: verifies a binary was actually built (not just cloned)
check_build() {
    local name="$1"
    local dir="$GITHUB_TOOL_DIR/$name"
    if [[ "$PKG_MANAGER" == pkg && ! -d "$dir" ]] \
        && ! command_exists "$name"; then
        return 0
    fi
    _is_tracked "$name" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))

    local relative binary
    while IFS='|' read -r relative binary; do
        [[ -n "$relative" ]] || continue
        if ! command_exists "$binary" && [[ ! -x "$dir/$relative" ]]; then
            _report_missing "$name" "$name — required executable $binary NOT found"
            return 1
        fi
    done < <(_source_build_bins "$name")

    if command_exists "$name"; then
        # Binary is in PATH (e.g. symlinked or installed to /usr/local/bin)
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        vlog_success "$name — built & in PATH"
        return 0
    elif [[ -d "$dir" ]]; then
        # Directory exists — check for build artifacts (case-insensitive name, .so libs, or any executable in bin/)
        if grep -q . < <(find "$dir" -maxdepth 3 -type f \( -iname "$name" -o -name "*.so" -o -name "afl-fuzz" \) -executable 2>/dev/null) \
           || grep -q . < <(find "$dir/bin" -maxdepth 1 -type f -executable 2>/dev/null); then
            TOTAL_FOUND=$((TOTAL_FOUND + 1))
            vlog_success "$name — built at $dir"
            return 0
        else
            _report_missing "$name" "$name — cloned at $dir but build artifacts NOT found"
            return 1
        fi
    else
        _report_missing "$name" "$name — NOT found at $dir"
        return 1
    fi
}
check_builds() { for n in "$@"; do check_build "$n" || true; done; }

# _CARGO_BIN_NAMES (crate→binary exceptions) is defined in lib/installers.sh.

# check_cargo — verify a cargo crate by its installed binary name (handles the
# crate-name ≠ binary-name exceptions above). Counts toward the totals like
# check_cmd, but logs using the crate name so output stays recognizable.
check_cargo() {
    local crate="$1"
    local _bin="${_CARGO_BIN_NAMES[$crate]:-$crate}"
    _is_tracked "$crate" || return 0
    TOTAL_CHECKED=$((TOTAL_CHECKED + 1))
    if command_exists "$_bin"; then
        TOTAL_FOUND=$((TOTAL_FOUND + 1))
        if [[ "$SUMMARY_ONLY" == "false" ]]; then
            if [[ "$_bin" != "$crate" ]]; then
                log_success "$crate — installed ($_bin)"
            else
                log_success "$crate — installed"
            fi
        fi
        return 0
    else
        _report_missing "$crate" "$crate — NOT installed"
        return 1
    fi
}

# Verify a module's optional <PREFIX>_CARGO array.
check_module_cargo() {
    local _mod="$1"
    local _arr_name
    _arr_name="$(_module_prefix "$_mod")_CARGO"
    declare -p "$_arr_name" &>/dev/null || return 0
    local -n _cmc_arr="$_arr_name"
    [[ ${#_cmc_arr[@]} -gt 0 ]] || return 0
    log_info "$(_module_prefix "$_mod") (Cargo):"
    local _crate
    for _crate in "${_cmc_arr[@]}"; do
        check_cargo "$_crate" || true
    done
}

# Verify every binary a BINARY_RELEASES_* registry array (lib/installers.sh) installs.
check_binary_array() {
    local _arr_name="$1" _entry _bin
    declare -p "$_arr_name" &>/dev/null || return 0
    local -n _cba_arr="$_arr_name"
    for _entry in "${_cba_arr[@]}"; do
        IFS='|' read -r _ _bin _ <<< "$_entry"
        _binary_platform_supported "$_bin" || continue
        check_cmd "$_bin" || true
    done
}

# Batch check helpers
check_cmds()      { for t in "$@"; do check_cmd "$t" || true; done; }
check_package_binary() {
    local package="$1"; shift
    local -a package_candidates=("$package")
    fixup_package_names package_candidates
    [[ ${#package_candidates[@]} -gt 0 ]] || return 0
    local alias label="$package"
    local -a aliases=("$package") parts=()
    for alias in "${_COMPAT_DNF[$package]:-}" "${_COMPAT_PACMAN[$package]:-}" \
        "${_COMPAT_ZYPPER[$package]:-}" "${_COMPAT_PKG[$package]:-}"; do
        [[ -n "$alias" && "$alias" != - ]] || continue
        IFS='+' read -r -a parts <<< "$alias"
        aliases+=("${parts[@]}")
    done
    if [[ "$INSTALLED_ONLY" == true ]]; then
        label=""
        for alias in "${aliases[@]}"; do
            if _is_tracked "$alias"; then
                label="$alias"
                break
            fi
        done
        [[ -n "$label" ]] || return 0
    fi
    check_cmd_any "$label" "$@"
}
check_declared_package_binaries() {
    local module prefix map_name package
    local -a commands=()
    for module in "${VERIFY_MODULES[@]}"; do
        prefix=$(_module_prefix "$module")
        map_name="${prefix}_PACKAGE_BIN_NAMES"
        declare -p "$map_name" &>/dev/null || continue
        local -n binaries="$map_name"
        log_info "$module (declared package commands):"
        for package in "${!binaries[@]}"; do
            read -r -a commands <<< "${binaries[$package]}"
            check_package_binary "$package" "${commands[@]}" || true
        done
    done
}
check_pipx_arr()  { for t in "$@"; do check_pipx "$t" || true; done; }
check_git_repos() { for n in "$@"; do check_dir "$n" "$GITHUB_TOOL_DIR/$n" || true; done; }
check_npm_arr()   { for t in "$@"; do check_npm "$t" || true; done; }

# shellcheck disable=SC2076  # Intentional literal match, not regex
should_verify() { [[ " ${VERIFY_MODULES[*]} " =~ " $1 " ]]; }

# System info
[[ "$SUMMARY_ONLY" == "false" ]] && print_banner
START_TIME=$(date +%s)

if [[ "$PKG_MANAGER" == "unknown" ]]; then
    log_warn "Unknown distribution — package-level checks may be inaccurate"
fi

_setup_verbose
if [[ "$SUMMARY_ONLY" == "false" ]]; then
    # uname -srm, not -a: -a includes the hostname, and this output is often pasted into issues.
    log_info "System Information:"
    log_info "  OS: $(uname -srm)"
    log_info "  Kernel: $(uname -r)"
    log_info "  Arch: $(uname -m)"
    echo ""
fi

# Runtime environments
log_info "Environments:"
check_cmd "python3" "python3 --version" || true
check_cmd "pip3" "pip3 --version" || true
check_cmd "pipx" "pipx --version" || true
check_cmd "go" "go version" || true
check_cmd "ruby" "ruby --version" || true
check_cmd "java" "java -version" || true
check_cmd "git" "git --version" || true
check_cmd "cargo" "cargo --version" || true
check_cmd "node" "node --version" || true
check_cmd "npm" "npm --version" || true
check_cmd "docker" "docker --version" || true
echo ""

# Shared base dependencies (always checked regardless of module selection)
log_info "━━━━━ Shared Dependencies ━━━━━"
log_info "Base Dependencies:"
check_cmds git curl wget openssl python3 pip3 ruby go java cmake dos2unix rlwrap jq file
check_cmds autoconf automake pkg-config
check_cmd_any "libtool" libtool libtoolize || true
check_cmd_any "imagemagick" convert magick || true
echo ""

# Kali/Parrot flag — some packages are only available on these distros
_is_kali=false
[[ "$DISTRO_ID" == "kali" || "$DISTRO_ID" == "parrot" ]] && _is_kali=true

# Per-module verification
if should_verify "misc"; then
    echo ""
    log_info "━━━━━ Module: misc ━━━━━"
    log_info "Misc (pipx):"
    check_pipx_arr "${MISC_PIPX[@]}"
    log_info "Misc (Go):"
    check_cmds "${MISC_GO_BINS[@]}"
    log_info "Misc (Git repos):"
    check_git_repos "${MISC_GIT_NAMES[@]}"
    log_info "Misc (Binary):"
    check_binary_array BINARY_RELEASES_MISC
    # C2 + phishing frameworks install only with INCLUDE_C2 (redteam/full); --installed-only checks the tracked ones regardless.
    if [[ "${INCLUDE_C2:-false}" == "true" || "$INSTALLED_ONLY" == "true" ]]; then
        log_info "Misc (C2/Phishing — INCLUDE_C2):"
        check_git_repos "${MISC_C2_GIT_NAMES[@]}"
        check_binary_array BINARY_RELEASES_MISC_C2
    fi
fi

if should_verify "networking"; then
    echo ""
    log_info "━━━━━ Module: networking ━━━━━"
    log_info "Networking (packages):"
    check_cmds nmap masscan netdiscover tcpdump hping3 arp-scan \
        socat p0f ncrack sslscan nbtscan onesixtyone smbclient \
        iodine zmap tshark sslsplit \
        tor proxychains4 macchanger whois traceroute
    # Packages whose command differs from the package name, which is what .versions records.
    check_package_binary snmp snmpwalk || true
    check_package_binary netcat-openbsd nc || true
    log_info "Networking (pipx):"
    check_pipx_arr "${NET_PIPX[@]}"
    log_info "Networking (Go):"
    check_cmds "${NET_GO_BINS[@]}"
    log_info "Networking (Git):"
    check_git_repos "${NET_GIT_NAMES[@]}"
    check_module_cargo "networking"
    log_info "Networking (Binary):"
    check_binary_array BINARY_RELEASES_NETWORKING
fi

if should_verify "recon"; then
    echo ""
    log_info "━━━━━ Module: recon ━━━━━"
    log_info "Recon (packages):"
    check_cmds dnsenum
    log_info "Recon (pipx):"
    check_pipx_arr "${RECON_PIPX[@]}"
    log_info "Recon (Go):"
    check_cmds "${RECON_GO_BINS[@]}"
    log_info "Recon (Git):"
    check_git_repos "${RECON_GIT_NAMES[@]}"
    log_info "Recon (Build from source):"
    check_builds "${RECON_BUILD_NAMES[@]}"
    log_info "Recon (Binary):"
    check_binary_array BINARY_RELEASES_RECON
fi

if should_verify "web"; then
    echo ""
    log_info "━━━━━ Module: web ━━━━━"
    log_info "Web (packages):"
    check_cmds whatweb
    log_info "Web (pipx):"
    check_pipx_arr "${WEB_PIPX[@]}"
    log_info "Web (Go):"
    check_cmds "${WEB_GO_BINS[@]}"
    check_module_cargo "web"
    log_info "Web (Gems):"
    check_cmds "${WEB_GEMS[@]}"
    log_info "Web (Git):"
    check_git_repos "${WEB_GIT_NAMES[@]}"
    log_info "Web (Binary):"
    check_binary_array BINARY_RELEASES_WEB
    log_info "Web (Special):"
    check_cmd "zaproxy" || true
fi

if should_verify "crypto"; then
    echo ""
    log_info "━━━━━ Module: crypto ━━━━━"
    log_info "Crypto (pipx):"
    check_pipx_arr "${CRYPTO_PIPX[@]}"
    log_info "Crypto (Git):"
    check_git_repos "${CRYPTO_GIT_NAMES[@]}"
    log_info "Crypto (Build from source):"
    check_builds "${CRYPTO_BUILD_NAMES[@]}"
    # Libraries live in a venv outside CRYPTO_PIPX (modules/crypto.sh); the MCP
    # server reaches them as run_script(venv="crypto").
    log_info "Crypto (run_script venv):"
    _crypto_venv="${CYBERSEC_MCP_VENVS_DIR:-$(_builder_home)/.ctf-venvs}/crypto"
    check_dir "ctf-crypto-venv" "$_crypto_venv" || true
    # Guard on the interpreter, not on check_dir's status: it also returns 0 when
    # --installed-only skips an untracked tool, which would warn about a venv that
    # was never installed. fpylll declares no dependencies yet imports cysignals —
    # the one pair that half-installs without any install-time error.
    if [[ -x "$_crypto_venv/bin/python" ]]; then
        "$_crypto_venv/bin/python" -c "import fpylll" 2>/dev/null \
            || log_warn "ctf-crypto-venv: 'import fpylll' fails (cysignals missing or ABI mismatch)"
    fi
fi

if should_verify "pwn"; then
    echo ""
    log_info "━━━━━ Module: pwn ━━━━━"
    log_info "Pwn (packages):"
    check_cmds patchelf cmake searchsploit
    log_info "Pwn (pipx):"
    check_pipx_arr "${PWN_PIPX[@]}"
    log_info "Pwn (Go):"
    check_cmds "${PWN_GO_BINS[@]}"
    log_info "Pwn (Gems):"
    check_cmds "${PWN_GEMS[@]}"
    check_module_cargo "pwn"
    log_info "Pwn (Git):"
    check_git_repos "${PWN_GIT_NAMES[@]}"
    # C2 frameworks install only with INCLUDE_C2 (redteam/full); --installed-only checks the tracked ones regardless.
    if [[ "${INCLUDE_C2:-false}" == "true" || "$INSTALLED_ONLY" == "true" ]]; then
        log_info "Pwn (C2 — INCLUDE_C2):"
        check_git_repos "${PWN_C2_GIT_NAMES[@]}"
    fi
    log_info "Pwn (Build from source):"
    check_builds "${PWN_BUILD_NAMES[@]}"
    log_info "Pwn (Special):"
    check_cmd "msfconsole" || true
fi

if should_verify "reversing"; then
    echo ""
    log_info "━━━━━ Module: reversing ━━━━━"
    log_info "RE (packages):"
    check_cmds checksec gdb binwalk ltrace strace hexedit valgrind
    check_package_binary upx-ucl upx || true
    if [[ "$_is_kali" == "true" ]]; then
        check_cmd "r2" || true
        check_cmd "rizin" || true
        check_cmd_any "ghidra" ghidra ghidraRun || true
    fi
    check_cmd_any "qemu-user" qemu-x86_64-static qemu-x86_64 || true
    log_info "RE (pipx):"
    check_pipx_arr "${RE_PIPX[@]}"
    log_info "RE (Git):"
    check_git_repos "${RE_GIT_NAMES[@]}"
    log_info "RE (npm):"
    check_npm_arr "${RE_NPM[@]}"
    log_info "RE (Build from source):"
    check_builds "${RE_BUILD_NAMES[@]}"
    log_info "RE (Binary):"
    check_binary_array BINARY_RELEASES_REVERSING
fi

if should_verify "forensics"; then
    echo ""
    log_info "━━━━━ Module: forensics ━━━━━"
    log_info "Forensics (packages):"
    check_cmds autopsy foremost scalpel dc3dd dcfldd testdisk
    check_package_binary sleuthkit mmls || true
    check_package_binary libimage-exiftool-perl exiftool || true
    check_package_binary poppler-utils pdftotext || true
    check_package_binary zbar-tools zbarimg || true
    [[ "$_is_kali" == "true" ]] && { check_cmd "bulk_extractor" || true; }
    log_info "Forensics (pipx):"
    check_pipx_arr "${FORENSICS_PIPX[@]}"
    log_info "Forensics (Git):"
    check_git_repos "${FORENSICS_GIT_NAMES[@]}"
    log_info "Forensics (Binary):"
    check_binary_array BINARY_RELEASES_FORENSICS
fi

if should_verify "enterprise"; then
    echo ""
    log_info "━━━━━ Module: enterprise ━━━━━"
    log_info "Enterprise (pipx):"
    check_pipx_arr "${ENTERPRISE_PIPX[@]}"
    log_info "Enterprise (Go):"
    check_cmds "${ENTERPRISE_GO_BINS[@]}"
    log_info "Enterprise (Gems):"
    check_cmds "${ENTERPRISE_GEMS[@]}"
    log_info "Enterprise (Git):"
    check_git_repos "${ENTERPRISE_GIT_NAMES[@]}"
    log_info "Enterprise (Build):"
    check_builds "${ENTERPRISE_BUILD_NAMES[@]}"
    log_info "Enterprise (Binary):"
    check_binary_array BINARY_RELEASES_ENTERPRISE
    log_info "Enterprise (Special):"
    check_cmd "nxc" || true
fi

if should_verify "wireless"; then
    if [[ "$IS_WSL" == "true" ]]; then
        echo ""
        log_info "━━━━━ Module: wireless ━━━━━"
        log_warn "Skipped on WSL (no wireless hardware access)"
    else
        echo ""
        log_info "━━━━━ Module: wireless ━━━━━"
        log_info "Wireless (packages):"
        check_cmds aircrack-ng reaver pixiewps bully iw horst
        if [[ "$SKIP_HEAVY" != "true" ]]; then
            check_cmds gnuradio-companion gqrx
        fi
        [[ "$_is_kali" == "true" ]] && { check_cmd "kismet" || true; }
        check_cmd_any "bluetooth" hciconfig bluetoothctl || true
        log_info "Wireless (pipx):"
        check_pipx_arr "${WIRELESS_PIPX[@]}"
        log_info "Wireless (Git):"
        check_git_repos "${WIRELESS_GIT_NAMES[@]}"
        # Phishing frameworks install only with INCLUDE_C2 (redteam/full); --installed-only checks the tracked ones regardless.
        if [[ "${INCLUDE_C2:-false}" == "true" || "$INSTALLED_ONLY" == "true" ]]; then
            log_info "Wireless (Phishing — INCLUDE_C2):"
            check_git_repos "${WIRELESS_C2_GIT_NAMES[@]}"
        fi
        log_info "Wireless (Binary):"
        check_binary_array BINARY_RELEASES_WIRELESS
    fi
fi

if should_verify "cracking"; then
    echo ""
    log_info "━━━━━ Module: cracking ━━━━━"
    log_info "Cracking (packages):"
    check_cmds john hashcat hydra medusa crunch ophcrack fcrackzip pdfcrack chntpw
    [[ "$_is_kali" == "true" ]] && { check_cmds cewl hashid || true; }
    log_info "Cracking (pipx):"
    check_pipx_arr "${CRACKING_PIPX[@]}"
    log_info "Cracking (Go):"
    check_cmds "${CRACKING_GO_BINS[@]}"
    check_module_cargo "cracking"
    log_info "Cracking (Git):"
    check_git_repos "${CRACKING_GIT_NAMES[@]}"
    log_info "Cracking (Build from source):"
    check_builds "${CRACKING_BUILD_NAMES[@]}"
    # patator is installed into a dedicated venv outside CRACKING_PIPX (modules/cracking.sh)
    log_info "Cracking (Special):"
    check_cmd "patator" || true
fi

if should_verify "stego"; then
    echo ""
    log_info "━━━━━ Module: stego ━━━━━"
    log_info "Stego (packages):"
    check_cmds steghide pngcheck
    check_package_binary sonic-visualiser sonic-visualiser sonic_visualiser || true
    log_info "Stego (pipx):"
    check_pipx_arr "${STEGO_PIPX[@]}"
    log_info "Stego (Gems):"
    check_cmds "${STEGO_GEMS[@]}"
    log_info "Stego (Go):"
    check_cmds "${STEGO_GO_BINS[@]}"
    log_info "Stego (Git):"
    check_git_repos "${STEGO_GIT_NAMES[@]}"
    log_info "Stego (Binary):"
    check_binary_array BINARY_RELEASES_STEGO
fi

if should_verify "cloud"; then
    echo ""
    log_info "━━━━━ Module: cloud ━━━━━"
    log_info "Cloud (pipx):"
    check_pipx_arr "${CLOUD_PIPX[@]}"
    log_info "Cloud (Go):"
    check_cmds "${CLOUD_GO_BINS[@]}"
    log_info "Cloud (Git):"
    check_git_repos "${CLOUD_GIT_NAMES[@]}"
    log_info "Cloud (Special):"
    check_cmd "steampipe" || true
fi

if should_verify "containers"; then
    echo ""
    log_info "━━━━━ Module: containers ━━━━━"
    log_info "Containers (Git):"
    check_git_repos "${CONTAINER_GIT_NAMES[@]}"
    log_info "Containers (Binary):"
    check_binary_array BINARY_RELEASES_CONTAINERS
fi

if should_verify "mobile"; then
    echo ""
    log_info "━━━━━ Module: mobile ━━━━━"
    log_info "Mobile (packages):"
    check_cmds adb apksigner zipalign
    check_package_binary scrcpy scrcpy || true
    [[ "$_is_kali" == "true" ]] && { check_cmd "smali" || true; }
    log_info "Mobile (pipx):"
    check_pipx_arr "${MOBILE_PIPX[@]}"
    log_info "Mobile (Git):"
    check_git_repos "${MOBILE_GIT_NAMES[@]}"
    log_info "Mobile (npm):"
    check_npm_arr "${MOBILE_NPM[@]}"
    log_info "Mobile (Binary):"
    check_binary_array BINARY_RELEASES_MOBILE
fi

if should_verify "blueteam"; then
    echo ""
    log_info "━━━━━ Module: blueteam ━━━━━"
    log_info "Blue Team (packages):"
    check_cmds suricata aide ufw lynis rkhunter chkrootkit yara
    check_package_binary fail2ban fail2ban-client || true
    check_package_binary clamav clamscan || true
    if [[ "$IS_WSL" != "true" ]]; then
        check_package_binary auditd auditctl || true
        check_package_binary apparmor-utils apparmor_parser || true
    fi
    log_info "Blue Team (pipx):"
    check_pipx_arr "${BLUETEAM_PIPX[@]}"
    log_info "Blue Team (Go):"
    check_cmds "${BLUETEAM_GO_BINS[@]}"
    log_info "Blue Team (source builds):"
    check_builds "${BLUETEAM_BUILD_NAMES[@]}"
    # BLUETEAM_CARGO (yara-x-cli installs binary as 'yr') — see _CARGO_BIN_NAMES
    check_module_cargo "blueteam"
    log_info "Blue Team (Git):"
    check_git_repos "${BLUETEAM_GIT_NAMES[@]}"
    log_info "Blue Team (Binary):"
    check_binary_array BINARY_RELEASES_BLUETEAM
fi

if should_verify "blockchain"; then
    echo ""
    log_info "━━━━━ Module: blockchain ━━━━━"
    log_info "Blockchain (pipx):"
    check_pipx_arr "${BLOCKCHAIN_PIPX[@]}"
    log_info "Blockchain (Git):"
    check_git_repos "${BLOCKCHAIN_GIT_NAMES[@]}"
    check_module_cargo "blockchain"
    log_info "Blockchain (npm):"
    check_npm_arr "${BLOCKCHAIN_NPM[@]}"
    log_info "Blockchain (Special):"
    check_cmd "foundryup" || true
    check_cmd "forge" || true
    check_cmd "cast" || true
    check_cmd "anvil" || true
    # Foundry chisel is NOT symlinked (collides with jpillora/chisel TCP tunnel)
    # Check at its native path instead
    if _is_tracked "foundry"; then
        TOTAL_CHECKED=$((TOTAL_CHECKED + 1))
        # Foundry installs under the invoking user's home; $HOME is /root under sudo.
        _chisel="$(_builder_home)/.foundry/bin/chisel"
        if [[ -x "$_chisel" ]]; then
            TOTAL_FOUND=$((TOTAL_FOUND + 1))
            vlog_success "chisel (foundry) — $_chisel"
        else
            TOTAL_MISSING=$((TOTAL_MISSING + 1))
            vlog_error "chisel (foundry) — NOT found at $_chisel"
        fi
    fi
    log_info "Blockchain (Binary):"
    check_binary_array BINARY_RELEASES_BLOCKCHAIN
fi

if should_verify "llm"; then
    echo ""
    log_info "━━━━━ Module: llm ━━━━━"
    log_info "LLM (pipx):"
    check_pipx_arr "${LLM_PIPX[@]}"
    log_info "LLM (Git):"
    check_git_repos "${LLM_GIT_NAMES[@]}"
    log_info "LLM (npm):"
    check_cmd "promptfoo" "promptfoo --version" || true
fi

check_declared_package_binaries

# Docker images (all modules — uses centralized registry). They are opt-in
# (--enable-docker or a Docker profile), so only an image this toolkit recorded
# as installed is expected; an untracked one is not reported missing.
if command_exists docker; then
    _docker_tracked=""
    [[ -r "$_versions_file" ]] && _docker_tracked=$(awk -F'|' '!/^#/{print $1}' "$_versions_file")
    echo ""
    log_info "━━━━━ Docker Images ━━━━━"
    for _docker_entry in "${ALL_DOCKER_IMAGES[@]}"; do
        IFS='|' read -r _docker_img _docker_label <<< "$_docker_entry"
        grep -qxF "$_docker_label" <<< "$_docker_tracked" || continue
        TOTAL_CHECKED=$((TOTAL_CHECKED + 1))
        if [[ -n "$(docker images "${_docker_img%%:*}" -q 2>/dev/null)" ]]; then
            TOTAL_FOUND=$((TOTAL_FOUND + 1))
            vlog_success "$_docker_label ($_docker_img) — Docker image present"
        else
            TOTAL_MISSING=$((TOTAL_MISSING + 1))
            vlog_error "$_docker_label ($_docker_img) — Docker image NOT found"
        fi
    done
fi

# Summary
disable_debug_trace

_pct=0
[[ "$TOTAL_CHECKED" -gt 0 ]] && _pct=$((TOTAL_FOUND * 100 / TOTAL_CHECKED))

_print_completion_banner "$START_TIME" "$TOTAL_MISSING" \
    "$(if [[ "$TOTAL_MISSING" -gt 0 ]]; then echo "Verification complete"; else echo "Verification complete!"; fi)"
log_success "Found:   $TOTAL_FOUND"
if [[ "$TOTAL_MISSING" -gt 0 ]]; then
    log_error "Missing: $TOTAL_MISSING"
else
    log_success "Missing: 0"
fi
log_info    "Total checked: $TOTAL_CHECKED"
[[ "$TOTAL_KNOWN_BROKEN" -gt 0 ]] && log_warn "Known broken upstream, not installed: $TOTAL_KNOWN_BROKEN"
# Color-code coverage percentage
if [[ "$_pct" -ge 80 ]]; then
    log_success "Coverage: ${_pct}%"
elif [[ "$_pct" -ge 50 ]]; then
    log_warn "Coverage: ${_pct}%"
else
    log_error "Coverage: ${_pct}%"
fi
# Actionable tips based on results
if [[ "$TOTAL_MISSING" -gt 0 ]] && [[ "$INSTALLED_ONLY" == "false" ]]; then
    log_info "Tip: Use --installed-only to only check tools you actually installed"
    log_info "     Use --module <name> to verify a specific module"
fi
log_info "Log file: $LOG_FILE"

# Exit with non-zero if any tools are missing (useful for CI)
[[ "$TOTAL_MISSING" -gt 0 ]] && exit 1
exit 0
