#!/usr/bin/env bash
# shared.sh — Shared base dependencies required by all modules.
# Compilers, runtimes, dev libraries — needed regardless of which modules
# are selected.  Source AFTER common.sh and installers.sh.

# shellcheck disable=SC2034  # Arrays consumed by install.sh, remove.sh, verify.sh

SHARED_BASE_PACKAGES=(
    # Core utilities
    git curl wget openssl unzip jq file

    # Compilers & build tools
    build-essential cmake autoconf automake libtool pkg-config texinfo

    # Runtimes
    python3 python3-pip python3-venv python3-dev
    ruby ruby-dev golang-go default-jdk
    nodejs npm

    # Dev libraries — needed by build-from-source tools and Python native extensions
    libpcap-dev libssl-dev libffi-dev
    zlib1g-dev libjpeg-dev libxml2-dev libxslt1-dev
    libglib2.0-dev libreadline-dev libsqlite3-dev libcurl4-openssl-dev
    # libzstd-dev pairs with binutils-dev: Fedora's static libbfd.a pulls in zstd
    libseccomp-dev binutils-dev libedit-dev liblzma-dev libzstd-dev
    libkrb5-dev libsctp-dev libnfnetlink-dev
    # bettercap (libusb, netfilter queue), yersinia (libnet), hostapd-mana (libnl) and
    # proxmark3 (lz4, bzip2) build against these
    libusb-1.0-0-dev libnetfilter-queue-dev libnet1-dev libnl-3-dev libnl-genl-3-dev liblz4-dev libbz2-dev
    libcapstone-dev libgmp-dev libecm-dev
    libldap2-dev libsasl2-dev
    libpixman-1-dev libunwind-dev libini-config-dev
    # Cairo + GObject introspection — needed by pycairo/PyGObject when pulled in
    # transitively by pipx tools (e.g. maigret -> pycairo). Pip builds pycairo
    # from source against libcairo headers.
    libcairo2-dev libgirepository1.0-dev

    # Compiler toolchains — needed by fuzzing, build-from-source, and native extensions
    llvm llvm-dev clang lld flex bison
    # Protobuf compiler — needed by Rust crates (yara-x) and Go tools that use protobufs
    protobuf-compiler

    # Misc utilities
    dos2unix rlwrap imagemagick
)

# openSUSE: install devel_basis pattern (equivalent of build-essential)
# This is handled here instead of fixup_package_names() to avoid side effects
# in the name-translation function (which is also called during removal).
_install_devel_basis() {
    [[ "$PKG_MANAGER" == "zypper" ]] || return 0
    _ensure_pkg_index
    maybe_sudo zypper --non-interactive install -t pattern devel_basis >> "$LOG_FILE" 2>&1 && return 0
    # Minimal images, whose awk comes from busybox, cannot take the pattern; a compiler and make still install.
    maybe_sudo zypper --non-interactive install gcc gcc-c++ make >> "$LOG_FILE" 2>&1 || true
}

install_shared_deps() {
    log_info "Installing core utilities, compilers, runtimes (Python, Go, Ruby, Java), and dev libraries..."

    _install_devel_basis

    install_apt_batch "Shared base dependencies" "${SHARED_BASE_PACKAGES[@]}"

    # AFLplusplus gcc_plugin needs version-specific plugin-dev headers
    if [[ "$PKG_MANAGER" == "apt" ]] && command_exists gcc; then
        local _gcc_ver
        _gcc_ver=$(gcc -dumpversion | cut -d. -f1)
        if [[ -n "$_gcc_ver" ]]; then
            pkg_install "gcc-${_gcc_ver}-plugin-dev" >> "$LOG_FILE" 2>&1 || true
        fi
    fi

    # Report which key runtimes are now available
    local -a _runtimes=(python3 go ruby java cargo node npx)
    for _rt in "${_runtimes[@]}"; do
        if command_exists "$_rt"; then
            log_success "Runtime available: $_rt"
        fi
    done
}

# _ensure_build_toolchain — a C compiler and make for `install.sh --tool`, which skips
# install_shared_deps; cargo links through cc and source builds run make.
# _ensure_build_runtimes CMD — cargo and Go for a build command that calls them; `install.sh --tool`
# skips the up-front runtime setup a module install does.
_ensure_build_runtimes() {
    local cmd="$1"
    if [[ "$cmd" =~ (^|[^[:alnum:]_-])cargo[[:space:]] ]]; then
        ensure_cargo || return 1
    fi
    if [[ "$cmd" =~ (^|[^[:alnum:]_-])go[[:space:]] ]]; then
        ensure_go || return 1
    fi
    return 0
}

_ensure_build_toolchain() {
    command_exists cc && command_exists make && return 0
    log_info "Installing a C compiler and make..."
    _install_devel_basis
    install_apt_batch "Build toolchain" build-essential
    command_exists cc && command_exists make
}

# _version_ge — compare two major.minor version strings.
# Returns 0 (true) if $1 >= $2, 1 (false) otherwise.
# Usage: _version_ge "1.23" "1.21" && echo "ok"
_version_ge() {
    local cur="$1" min="$2"
    local cur_major cur_minor min_major min_minor
    cur_major=${cur%%.*}
    if [[ "$cur" == *"."* ]]; then cur_minor=${cur#*.}; cur_minor=${cur_minor%%.*}; else cur_minor=0; fi
    min_major=${min%%.*}
    if [[ "$min" == *"."* ]]; then min_minor=${min#*.}; min_minor=${min_minor%%.*}; else min_minor=0; fi
    # Only the leading numeric component contributes; suffix digits belong to the prerelease.
    cur_major=${cur_major%%[^0-9]*}; cur_minor=${cur_minor%%[^0-9]*}
    min_major=${min_major%%[^0-9]*}; min_minor=${min_minor%%[^0-9]*}
    cur_major=$((10#${cur_major:-0})); cur_minor=$((10#${cur_minor:-0}))
    min_major=$((10#${min_major:-0})); min_minor=$((10#${min_minor:-0}))
    [[ "$cur_major" -gt "$min_major" ]] && return 0
    [[ "$cur_major" -eq "$min_major" && "$cur_minor" -ge "$min_minor" ]]
}

# _version_at_least <have> <want> — dotted comparison that includes the patch level.
_version_at_least() {
    [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | tail -n 1)" == "$1" ]]
}

# _validate_curl_pipe — validate a downloaded script before execution.
# Checks: non-empty file, minimum size, and multiple required keywords.
# Usage: _validate_curl_pipe "$file" "keyword1" "keyword2" ...
# Returns 0 if all checks pass, 1 otherwise.
_validate_curl_pipe() {
    local file="$1"; shift
    local -a keywords=("$@")
    if [[ ! -s "$file" ]]; then
        log_warn "Downloaded script is empty or missing: $file"
        return 1
    fi
    # Minimum 512 bytes — a real install script is always larger
    local _size
    _size=$(wc -c < "$file")
    if [[ "$_size" -lt 512 ]]; then
        log_warn "Downloaded script is suspiciously small (${_size} bytes): $file"
        return 1
    fi
    # Must contain ALL required keywords (not just one)
    local kw
    for kw in "${keywords[@]}"; do
        if ! grep -q "$kw" "$file"; then
            log_warn "Downloaded script missing expected keyword '$kw': $file"
            return 1
        fi
    done
    return 0
}

# _download_pinned — download a file and keep it only when its SHA-256 matches the pinned value.
# Usage: _download_pinned "$url" "$sha256" "$file"
_download_pinned() {
    local url="$1" expected="$2" file="$3" actual
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
            --connect-timeout 30 --speed-limit 1024 --speed-time 30 \
            "$url" -o "$file" 2>>"$LOG_FILE"; then
        log_warn "Download failed: $url"
        rm -f "$file"
        return 1
    fi
    actual=$(sha256sum "$file" | awk '{print $1}')
    if [[ "$actual" != "$expected" ]]; then
        log_error "Checksum MISMATCH for $url (expected: ${expected:0:16}…, got: ${actual:0:16}…)"
        rm -f "$file"
        return 1
    fi
}

# ensure_go — install modern Go from go.dev when the system package is too old.
# Many security tools (projectdiscovery, etc.) require Go >= 1.21.
# Ubuntu 22.04 ships Go 1.18, Debian 12 ships Go 1.19 — both too old.
GO_MIN_VERSION="${GO_MIN_VERSION:-1.21}"
[[ "$GO_MIN_VERSION" =~ ^[0-9]+(\.[0-9]+)?$ ]] || GO_MIN_VERSION=1.21

ensure_go() {
    # Gated on SKIP_GO, not SKIP_SOURCE: the SDK is a checksum-verified tarball, not a curl-pipe install.
    if [[ "${SKIP_GO:-false}" == "true" ]]; then
        log_warn "Skipping Go SDK bootstrap (--skip-go)"
        return 1
    fi
    if command_exists go; then
        local current
        current=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
        if [[ -n "$current" ]]; then
            if _version_ge "$current" "$GO_MIN_VERSION"; then
                log_success "Go $current available (>= $GO_MIN_VERSION)"
                return 0
            fi
            log_warn "System Go $current is too old (need >= $GO_MIN_VERSION) — installing latest from go.dev..."
        fi
    else
        log_warn "Go not found after shared deps — installing latest from go.dev..."
    fi

    # Termux/Android: go.dev publishes only glibc/Linux tarballs (linux-amd64/arm64/
    # armv6l) which cannot run on Android's bionic libc. Rely on the Termux `golang`
    # package instead (installed via shared deps), mirroring the build-from-source /
    # binary-release Termux guards.
    if [[ "$PKG_MANAGER" == "pkg" ]]; then
        log_warn "Skipping go.dev download on Termux (glibc binaries are not bionic-compatible) — install Go via: pkg install golang"
        return 1
    fi

    # _GO_INSTALL_PARENT is a test seam; remove.sh looks for the SDK in /usr/local/go.
    local install_parent="${_GO_INSTALL_PARENT:-/usr/local}"
    local _go_root="$install_parent/go" _own_ver=""
    _use_go_root() {
        export GOROOT="$_go_root"
        export PATH="$GOROOT/bin:$PATH"
        # Go moved — drop the memoised resolution (_builder_cmd)
        _BUILDER_CMD_CACHE=()
    }
    if [[ -d "$_go_root" ]]; then
        _own_ver=$("$_go_root/bin/go" version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
        # Never replace a Go SDK this toolkit did not install (remove.sh honours the same marker).
        if [[ ! -f "$_go_root/.cybersec-toolkit-installed" ]]; then
            if [[ -n "$_own_ver" ]] && _version_ge "$_own_ver" "$GO_MIN_VERSION"; then
                _use_go_root
                log_success "Go $_own_ver available in $GOROOT (>= $GO_MIN_VERSION)"
                return 0
            fi
            log_error "$_go_root holds a Go SDK this toolkit did not install (${_own_ver:-unknown version}); upgrade or move it, then re-run"
            return 1
        fi
    fi

    # Fetch latest stable Go version from go.dev API
    local GO_INSTALL_VERSION=""
    local _go_json
    _go_json=$(mktemp); _register_cleanup "$_go_json"
    if curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 30 --max-time 120 "https://go.dev/dl/?mode=json" -o "$_go_json" 2>>"$LOG_FILE"; then
        GO_INSTALL_VERSION=$(python3 -c "
import json, sys
data = json.load(sys.stdin)
if data:
    print(data[0]['version'].lstrip('go'))
" < "$_go_json" 2>/dev/null)
    fi
    # The version is later written into a URL and a Python snippet.
    [[ "$GO_INSTALL_VERSION" =~ ^[0-9]+(\.[0-9]+){1,2}$ ]] || GO_INSTALL_VERSION=""
    # Fallback to a known-good version if API fails; older patch releases carry fixed CVEs.
    local _GO_FALLBACK_VERSION="1.27.4"
    GO_INSTALL_VERSION="${GO_INSTALL_VERSION:-$_GO_FALLBACK_VERSION}"
    # Embedded linux SHA256 checksums for the fallback version, so the offline
    # path (go.dev API unreachable) STILL verifies the tarball. Keyed by the
    # go.dev arch name (matches _go_arch below). MUST be bumped together with
    # _GO_FALLBACK_VERSION above — stale hashes would fail an otherwise-good DL.
    local -A _GO_FALLBACK_SHA256=(
        [amd64]=7226736c2339719cda28fbf3a54d71aa63bcefe376e98cef00034268dab24840
        [arm64]=3392582988a273a87ab5043ee1b2c9c17a2c3c00580bf9326c47a2e0aaaeac92
        [armv6l]=e50964c41c6e187375387939e2f380de7250eba44e2259dfeb75c540d9d585c3
        [386]=6ecb45737d2315acb0dbbc97ea8e13e7c19d4c796abe8d68907c40bce6f50bf7
    )

    # The toolkit's own SDK is off root's PATH on a later run, so the check above
    # misses it. Reuse it unless a newer release is available; when go.dev cannot be
    # reached, this also keeps the fallback from replacing a newer SDK.
    if [[ -n "$_own_ver" ]] && _version_ge "$_own_ver" "$GO_MIN_VERSION" \
        && _version_at_least "$_own_ver" "$GO_INSTALL_VERSION"; then
        rm -f "$_go_json"
        _use_go_root
        log_success "Go $_own_ver available in $GOROOT (>= $GO_MIN_VERSION)"
        return 0
    fi

    # go.dev publishes 32-bit ARM tarballs as "armv6l" (not "armv7"), so map
    # SYS_ARCH armv7/armv7l → armv6l before composing the tarball name. The same
    # mapped name must be used for the checksum lookup below.
    local _go_arch="$SYS_ARCH"
    case "$_go_arch" in
        armv7|armv7l) _go_arch="armv6l" ;;
    esac

    local tarball="go${GO_INSTALL_VERSION}.linux-${_go_arch}.tar.gz"
    local url="https://go.dev/dl/${tarball}"

    log_info "Downloading Go $GO_INSTALL_VERSION (latest stable) from go.dev..."
    local tmp_tar
    tmp_tar=$(mktemp); _register_cleanup "$tmp_tar"
    if ! curl -fsSL --proto '=https' --proto-redir '=https' --tlsv1.2 \
            --connect-timeout 30 --speed-limit 1024 --speed-time 30 \
            "$url" -o "$tmp_tar" 2>>"$LOG_FILE"; then
        log_error "Failed to download Go $GO_INSTALL_VERSION"
        rm -f "$tmp_tar"
        return 1
    fi

    # Verify SHA256 against go.dev published hash (reuse API JSON from version lookup)
    log_info "Verifying Go tarball checksum..."
    local expected_hash=""
    if [[ -f "$_go_json" ]] && [[ -s "$_go_json" ]]; then
        expected_hash=$(python3 -c "
import json, sys
for rel in json.load(sys.stdin):
    if rel['version'] == 'go${GO_INSTALL_VERSION}':
        for f in rel['files']:
            if f['filename'] == '${tarball}':
                print(f['sha256'])
                break
        break
" < "$_go_json" 2>>"$LOG_FILE")
    fi
    rm -f "$_go_json"

    # Offline fallback: the go.dev API (which carries the hash) was unreachable,
    # so we're installing the embedded fallback version — verify against the
    # embedded checksum map instead of skipping verification.
    if [[ -z "$expected_hash" ]] && [[ "$GO_INSTALL_VERSION" == "$_GO_FALLBACK_VERSION" ]]; then
        expected_hash="${_GO_FALLBACK_SHA256[$_go_arch]:-}"
        [[ -n "$expected_hash" ]] && log_info "Using embedded fallback checksum for Go $GO_INSTALL_VERSION ($_go_arch)"
    fi

    if [[ -n "$expected_hash" ]]; then
        local actual_hash
        actual_hash=$(sha256sum "$tmp_tar" | awk '{print $1}')
        if [[ "$actual_hash" == "$expected_hash" ]]; then
            log_success "Go tarball checksum verified"
        else
            log_error "Go tarball checksum MISMATCH (expected: ${expected_hash:0:16}…, got: ${actual_hash:0:16}…)"
            rm -f "$tmp_tar"
            return 1
        fi
    else
        if [[ "${REQUIRE_CHECKSUMS:-false}" == "true" ]]; then
            log_error "Could not fetch Go checksum from go.dev (--require-checksums)"
            rm -f "$tmp_tar"
            return 1
        fi
        log_warn "Could not fetch Go checksum from go.dev — skipping verification"
    fi

    # Extract beside the target and swap it in, so a failed extraction leaves the
    # current SDK in place. The stage shares a filesystem with the target.
    mkdir -p "$install_parent" 2>/dev/null || true
    local _stage
    if ! _stage=$(mktemp -d "$install_parent/.go-stage.XXXXXX"); then
        log_error "Failed to create a staging directory in $install_parent"
        rm -f "$tmp_tar"
        return 1
    fi
    _register_cleanup "$_stage"
    # As root, tar would otherwise restore archive owners and group/world-write bits.
    # The marker is the provenance record: remove.sh --remove-deps deletes only an SDK this installed.
    if ! tar --no-same-owner --no-same-permissions -C "$_stage" -xzf "$tmp_tar" 2>>"$LOG_FILE" \
        || [[ ! -x "$_stage/go/bin/go" ]] \
        || ! : > "$_stage/go/.cybersec-toolkit-installed"; then
        log_error "Failed to extract Go tarball"
        rm -rf "$_stage"
        rm -f "$tmp_tar"
        return 1
    fi
    rm -f "$tmp_tar"
    if [[ -e "$_go_root" || -L "$_go_root" ]] && ! mv "$_go_root" "$_stage/previous" 2>>"$LOG_FILE"; then
        log_error "Failed to move the current Go SDK out of $_go_root"
        rm -rf "$_stage"
        return 1
    fi
    if ! mv "$_stage/go" "$_go_root" 2>>"$LOG_FILE"; then
        [[ -e "$_stage/previous" || -L "$_stage/previous" ]] && mv "$_stage/previous" "$_go_root" 2>>"$LOG_FILE"
        log_error "Failed to move the new Go SDK into $_go_root"
        rm -rf "$_stage"
        return 1
    fi
    rm -rf "$_stage"

    # Prepend to PATH so new Go shadows the old system Go
    _use_go_root

    if command_exists go; then
        local new_ver
        new_ver=$(go version 2>/dev/null | awk '{print $3}' | sed 's/^go//')
        log_success "Go $new_ver installed to $install_parent/go"
        return 0
    fi

    log_error "Failed to install Go $GO_INSTALL_VERSION"
    return 1
}

RUSTUP_INIT_VERSION="1.29.4"
RUSTUP_INIT_SHA256_X86_64="dd881cd289f588cae10e098b675fe77e2dc66cba7246a2ef2381f33a0f363c13"
RUSTUP_INIT_SHA256_AARCH64="62688ed6e38d7331725d3d7d6029811188350be85d74f07f6edf22929a8a9125"

# ensure_cargo — install Rust toolchain via rustup if cargo is not present.
# Also handles the case where rustup is installed (via apt) but no default
# toolchain is configured — `cargo` shim exists but can't actually run.
ensure_cargo() {
    if command_exists cargo; then
        # Probe/configure as the builder: cargo/rustup may be builder-owned (rustup
        # shim in ~/.cargo/bin), and root must not execute a builder-writable binary.
        if _as_builder "cargo --version" >> "$LOG_FILE" 2>&1; then
            log_success "cargo already installed"
            return 0
        fi
        # rustup shim exists but no toolchain — install default
        log_warn "cargo shim found but no default toolchain — running rustup default stable..."
        if command_exists rustup && _as_builder "rustup default stable" >> "$LOG_FILE" 2>&1; then
            if _as_builder "cargo --version" >> "$LOG_FILE" 2>&1; then
                log_success "Rust stable toolchain configured"
                return 0
            fi
        fi
        log_warn "Failed to configure rustup default — reinstalling via rustup.rs"
    fi

    # rustup is a curl-pipe install — respect --skip-source and --skip-cargo.
    # The already-working-cargo fast path runs before this guard, so an existing
    # toolchain is left untouched; this only suppresses a fresh toolchain install.
    if [[ "${SKIP_SOURCE:-false}" == "true" || "${SKIP_CARGO:-false}" == "true" ]]; then
        local _why="--skip-source"
        [[ "${SKIP_CARGO:-false}" == "true" ]] && _why="--skip-cargo"
        log_warn "Skipping Rust toolchain install (${_why}) — Cargo tools will not be available"
        return 1
    fi
    if _strict_refuses_root_bootstrap "rustup"; then
        # The distribution's signed toolchain needs no installer script; it can trail upstream stable.
        log_info "Installing the distribution's Rust toolchain instead..."
        install_apt_batch "Rust toolchain" cargo
        _BUILDER_CMD_CACHE=()
        command_exists cargo && return 0
        log_error "No distribution Rust toolchain — Cargo tools will not be available"
        return 1
    fi

    log_info "Installing Rust toolchain via rustup..."

    # rustup-init picks its mode from its own file name, so the pinned build must be called
    # rustup-init; the directory is readable and searchable by the build user (_as_builder drops root).
    local _rustup_dir _rustup_tmp _ru_triple="" _ru_sha=""
    _rustup_dir=$(mktemp -d) || return 1
    _register_cleanup "$_rustup_dir"
    chmod 755 "$_rustup_dir"
    _rustup_tmp="$_rustup_dir/rustup-init"
    # A pinned rustup-init (hashes published next to each build on static.rust-lang.org) is
    # preferred; musl and other architectures fall back to the sh.rustup.rs script.
    if ! compgen -G '/lib/ld-musl-*' >/dev/null 2>&1; then
        case "${SYS_ARCH:-}" in
            amd64) _ru_triple="x86_64-unknown-linux-gnu";  _ru_sha="$RUSTUP_INIT_SHA256_X86_64" ;;
            arm64) _ru_triple="aarch64-unknown-linux-gnu"; _ru_sha="$RUSTUP_INIT_SHA256_AARCH64" ;;
        esac
    fi
    local _rustup_ok=false
    if [[ -n "$_ru_sha" ]]; then
        if _download_pinned "https://static.rust-lang.org/rustup/archive/${RUSTUP_INIT_VERSION}/${_ru_triple}/rustup-init" "$_ru_sha" "$_rustup_tmp" \
                && chmod 755 "$_rustup_tmp" \
                && _as_builder "'$(_escape_single_quoted "$_rustup_tmp")' -y" >> "$LOG_FILE" 2>&1; then
            _rustup_ok=true
        fi
    elif curl -L --proto '=https' --proto-redir '=https' --tlsv1.2 --connect-timeout 30 --max-time 120 -sSf https://sh.rustup.rs -o "$_rustup_tmp" 2>>"$LOG_FILE" \
            && _validate_curl_pipe "$_rustup_tmp" 'rustup' 'RUSTUP' 'sh' \
            && chmod +r "$_rustup_tmp" \
            && _as_builder "sh '$(_escape_single_quoted "$_rustup_tmp")' -y" >> "$LOG_FILE" 2>&1; then
        _rustup_ok=true
    fi
    if [[ "$_rustup_ok" == true ]]; then
        # _as_builder installs rustup to $SUDO_USER's home, not root's $HOME. Its
        # env file is builder-owned, so root must not source it.
        _path_append "$(_builder_home)/.cargo/bin"
        # cargo moved — drop the memoised resolution (_builder_cmd)
        _BUILDER_CMD_CACHE=()
    fi
    rm -rf "$_rustup_dir"

    if command_exists cargo; then
        log_success "Rust toolchain installed"
        return 0
    fi

    log_error "Failed to install Rust toolchain — Cargo tools will not be available"
    return 1
}

# ensure_cargo_binstall — install cargo-binstall for fast pre-compiled binary downloads.
# Downloads pre-compiled binaries instead of compiling from source (~3s vs ~20s per crate).
# Installs a pinned release archive after checking its SHA-256.
ensure_cargo_binstall() {
    if command_exists cargo-binstall; then
        log_debug "cargo-binstall already available"
        return 0
    fi

    if ! command_exists cargo; then
        log_debug "cargo not found — skipping cargo-binstall"
        return 1
    fi

    # Third-party bootstrap — respect --skip-source
    if [[ "${SKIP_SOURCE:-false}" == "true" ]]; then
        log_debug "Skipping cargo-binstall (--skip-source)"
        return 1
    fi

    _strict_refuses_root_bootstrap "cargo-binstall" && return 1

    # "<musl target>|<SHA-256>" per SYS_ARCH; the hashes are the release assets' GitHub digests.
    local _binstall_version="v1.29.0"
    local -A _binstall_assets=(
        [amd64]="x86_64-unknown-linux-musl|c8e8f2b51819b8b58603d38419898a610b9e571182a3344afe5e728004c62609"
        [arm64]="aarch64-unknown-linux-musl|0c68315ba8b896fdcade22d1b570466a5c0f042bf16f7ca7f45a1cec6b47157f"
        [armv7]="armv7-unknown-linux-musleabihf|83197d7c162f40b70324595c9bd557b71bbe000e0ac91804aaae80f989c0687d"
        [riscv64]="riscv64gc-unknown-linux-musl|9a5ca755a867b6d727587d5a6aab90dc0a20e0294ce19cc711d2ad0013b02bba"
    )
    local _binstall_arch="${SYS_ARCH:-unknown}"
    local _binstall_asset="${_binstall_assets[$_binstall_arch]:-}"
    if [[ -z "$_binstall_asset" ]]; then
        log_warn "No cargo-binstall release for $_binstall_arch — will compile from source instead"
        return 1
    fi
    log_info "Installing cargo-binstall ${_binstall_version} for faster Rust tool downloads..."

    local _binstall_dir
    _binstall_dir=$(mktemp -d); _register_cleanup "$_binstall_dir"
    # --self-install copies the binary into the builder's ~/.cargo/bin and records it with cargo.
    if _download_pinned "https://github.com/cargo-bins/cargo-binstall/releases/download/${_binstall_version}/cargo-binstall-${_binstall_asset%%|*}.tgz" \
                "${_binstall_asset#*|}" "$_binstall_dir/cargo-binstall.tgz" \
            && tar --no-same-owner --no-same-permissions -xzf "$_binstall_dir/cargo-binstall.tgz" \
                -C "$_binstall_dir" cargo-binstall 2>>"$LOG_FILE" \
            && chmod 755 "$_binstall_dir" "$_binstall_dir/cargo-binstall" \
            && _as_builder "'$(_escape_single_quoted "$_binstall_dir")/cargo-binstall' --self-install" >> "$LOG_FILE" 2>&1; then
        _path_append "$(_builder_home)/.cargo/bin"
    fi
    rm -rf "$_binstall_dir"

    if command_exists cargo-binstall; then
        log_success "cargo-binstall installed"
        return 0
    fi

    log_warn "Failed to install cargo-binstall — will compile from source instead"
    return 1
}

# ensure_uv — install uv for the invoking user via _as_builder (their ~/.local/bin, not root's).
ensure_uv() {
    if command_exists uv; then
        log_debug "uv already available"
        return 0
    fi

    # curl-pipe install — respect --skip-source
    if [[ "${SKIP_SOURCE:-false}" == "true" ]]; then
        log_warn "Skipping uv install (--skip-source) — uv-dependent tools will not be available"
        return 1
    fi
    _strict_refuses_root_bootstrap "uv" && return 1

    # Keep in step with the Dockerfiles' uv image; the hash is uv-installer.sh's GitHub release digest.
    local _uv_version="0.13.10"
    local _uv_installer_sha256="51781aafe6950cc659f79873e1bdca55fbb9da6e0ef650bf98093a0f0aaaf453"
    log_info "Installing uv ${_uv_version} (astral.sh) for $(_builder_home | xargs basename)..."

    local _uv_tmp
    _uv_tmp=$(mktemp); _register_cleanup "$_uv_tmp"
    # The versioned installer checks the uv archive it fetches against SHA-256 values built into it.
    if _download_pinned "https://github.com/astral-sh/uv/releases/download/${_uv_version}/uv-installer.sh" \
                "$_uv_installer_sha256" "$_uv_tmp" \
            && chmod +r "$_uv_tmp" \
            && _as_builder "sh '$(_escape_single_quoted "$_uv_tmp")'" >> "$LOG_FILE" 2>&1; then
        # Add the invoking user's bin dir to PATH so the rest of the install
        # finds uv regardless of which user owns it.
        _path_append "$HOME/.local/bin" "$(_builder_home)/.local/bin"
        # Provenance marker: remove.sh --remove-deps removes only a uv installed here.
        _as_builder "mkdir -p \"\$HOME/.local/state/cybersec-toolkit\" && : > \"\$HOME/.local/state/cybersec-toolkit/uv-installed\"" 2>/dev/null || true
    fi
    rm -f "$_uv_tmp"

    if command_exists uv; then
        log_success "uv installed"
        return 0
    fi

    log_error "Failed to install uv — uv-dependent tools (theHarvester, MCP server) unavailable"
    return 1
}

# ensure_python_modern — install Python >= PYTHON_MIN_VERSION beside the system one when needed
# (some pipx tools need 3.11+); exports PIPX_DEFAULT_PYTHON.
PYTHON_MIN_VERSION="${PYTHON_MIN_VERSION:-3.11}"
PYTHON_TRY_MAX="${PYTHON_TRY_MAX:-3.13}"
[[ "$PYTHON_MIN_VERSION" =~ ^3\.[0-9]+$ ]] || PYTHON_MIN_VERSION=3.11
[[ "$PYTHON_TRY_MAX" =~ ^3\.[0-9]+$ ]] || PYTHON_TRY_MAX=3.13

ensure_python_modern() {
    # Parse current python3 version (major.minor)
    local cur_version=""
    if command_exists python3; then
        cur_version=$(python3 --version 2>/dev/null | awk '{print $2}' | cut -d. -f1,2)
    fi

    if [[ -n "$cur_version" ]]; then
        if _version_ge "$cur_version" "$PYTHON_MIN_VERSION"; then
            log_success "Python $cur_version available (>= $PYTHON_MIN_VERSION)"
            export PIPX_DEFAULT_PYTHON="python3"
            return 0
        fi
        log_warn "System Python $cur_version is too old (need >= $PYTHON_MIN_VERSION) — installing newer Python..."
    else
        log_warn "Python not found — skipping modern Python check"
        return 1
    fi

    # Build dynamic version list: from PYTHON_TRY_MAX down to PYTHON_MIN_VERSION
    local _max_minor=${PYTHON_TRY_MAX#*.}
    local _min_minor=${PYTHON_MIN_VERSION#*.}
    local -a _try_versions=()
    local _m
    for ((_m = _max_minor; _m >= _min_minor; _m--)); do
        _try_versions+=("3.${_m}")
    done

    # Install a newer Python per distro — try each version (newest first)
    case "$PKG_MANAGER" in
        apt)
            # The deadsnakes PPA is a third-party signing key and repo added system-wide as
            # root: Ubuntu only, never in strict mode, and skipped with CYBERSEC_ALLOW_PPA=0.
            if [[ "${REQUIRE_CHECKSUMS:-false}" == "true" ]]; then
                log_warn "Strict mode: not adding the third-party deadsnakes PPA — pipx will use system Python"
            elif [[ "${DISTRO_ID:-}" != "ubuntu" && "${DISTRO_ID_LIKE:-}" != *ubuntu* ]]; then
                log_warn "The deadsnakes PPA is Ubuntu-only — pipx will use system Python"
            elif [[ "${CYBERSEC_ALLOW_PPA:-1}" == "0" ]]; then
                log_warn "CYBERSEC_ALLOW_PPA=0: not adding the deadsnakes PPA — pipx will use system Python $cur_version"
            elif command_exists add-apt-repository; then
                log_info "Adding the third-party deadsnakes PPA for newer Python (CYBERSEC_ALLOW_PPA=0 skips it)..."
                add-apt-repository -y ppa:deadsnakes/ppa >> "$LOG_FILE" 2>&1 || true
                pkg_update >> "$LOG_FILE" 2>&1 || true
            fi
            for _v in "${_try_versions[@]}"; do
                if pkg_install "python${_v}" "python${_v}-venv" >> "$LOG_FILE" 2>&1; then
                    break
                fi
            done
            ;;
        dnf)
            for _v in "${_try_versions[@]}"; do
                if pkg_install "python${_v}" >> "$LOG_FILE" 2>&1; then
                    break
                fi
            done
            ;;
        pacman)
            # Arch always has latest Python — should not reach here
            ;;
        zypper)
            # zypper uses no dot: python312, python311, etc.
            for _v in "${_try_versions[@]}"; do
                local _zyp_name="python${_v//./}"
                if pkg_install "$_zyp_name" >> "$LOG_FILE" 2>&1; then
                    break
                fi
            done
            ;;
        pkg)
            # Termux always has latest Python — should not reach here
            ;;
    esac

    # Find the best available python3.X binary (prefer newest)
    local _py_bin=""
    for _v in "${_try_versions[@]}"; do
        if command -v "python${_v}" &>/dev/null; then
            _py_bin="$(command -v "python${_v}")"
            break
        fi
    done

    if [[ -n "$_py_bin" ]]; then
        local _found_ver
        _found_ver=$("$_py_bin" --version 2>/dev/null | awk '{print $2}' | cut -d. -f1,2)
        export PIPX_DEFAULT_PYTHON="$_py_bin"
        log_success "pipx will use Python $_found_ver ($_py_bin)"
        return 0
    fi

    log_warn "Could not install Python >= $PYTHON_MIN_VERSION — pipx will use system Python $cur_version"
    export PIPX_DEFAULT_PYTHON="python3"
    return 0
}

# ensure_node — install Node.js + npm, preferring a current LTS.
# Required for npm-based tools (e.g., promptfoo needs native modules). Node.js 18
# reached end of life in April 2025, so default to 22 LTS.
NODE_MIN_VERSION="${NODE_MIN_VERSION:-22}"
[[ "$NODE_MIN_VERSION" =~ ^[0-9]+$ ]] || NODE_MIN_VERSION=22

ensure_node() {
    if command_exists node && command_exists npm; then
        local cur_major
        cur_major=$(node --version 2>/dev/null | sed 's/^v//' | cut -d. -f1)
        if [[ -n "$cur_major" ]] && [[ "$cur_major" -ge "$NODE_MIN_VERSION" ]]; then
            log_success "Node.js $(node --version 2>/dev/null) + npm already installed"
            return 0
        fi
        log_warn "System Node.js v${cur_major} is too old (need >= $NODE_MIN_VERSION) — upgrading..."
    else
        log_info "Node.js/npm not found — installing..."
    fi

    # On apt-based systems, use NodeSource for modern Node.js. Its setup script is
    # unsigned and runs as root, so strict mode (--production/--require-checksums)
    # uses the distro's signed package below instead.
    # setup_<major>.x as of a fixed nodesource/distributions commit; NodeSource publishes no
    # checksums, so the hashes are of the files at that commit.
    local _ns_commit="42da07fa46a3e9649f47416743a5563f9f19028f"
    local -A _ns_setup_sha256=(
        [22]=575583bbac2fccc0b5edd0dbc03e222d9f9dc8d724da996d22754d6411104fd1
        [24]=6e3d580f5bd7ccf2aa1e8df8d35c60d78e873c3ff8beb282c9bebd914904ad72
        [26]=4b735bb6ffba89e2965fa4219ec24c598b19d7ca63796ff6afaa324583333384
    )
    if [[ "$PKG_MANAGER" == "apt" && "${REQUIRE_CHECKSUMS:-false}" == "true" ]]; then
        log_warn "Strict mode: skipping NodeSource's unsigned setup script — installing the distro's nodejs/npm (may be older)"
    elif [[ "$PKG_MANAGER" == "apt" && -z "${_ns_setup_sha256[$NODE_MIN_VERSION]:-}" ]]; then
        log_warn "No pinned NodeSource setup script for Node.js ${NODE_MIN_VERSION}.x — installing the distro's nodejs/npm (may be older)"
    elif [[ "$PKG_MANAGER" == "apt" ]]; then
        log_info "Installing Node.js ${NODE_MIN_VERSION}.x LTS from NodeSource..."
        local _ns_tmp
        _ns_tmp=$(mktemp); _register_cleanup "$_ns_tmp"
        if _download_pinned "https://raw.githubusercontent.com/nodesource/distributions/${_ns_commit}/scripts/deb/setup_${NODE_MIN_VERSION}.x" \
                "${_ns_setup_sha256[$NODE_MIN_VERSION]}" "$_ns_tmp"; then
            if bash "$_ns_tmp" >> "$LOG_FILE" 2>&1; then
                pkg_install nodejs >> "$LOG_FILE" 2>&1 || true
            fi
        fi
        rm -f "$_ns_tmp"

        if command_exists node; then
            local _new_ver
            _new_ver=$(node --version 2>/dev/null | sed 's/^v//' | cut -d. -f1)
            if [[ -n "$_new_ver" ]] && [[ "$_new_ver" -ge "$NODE_MIN_VERSION" ]]; then
                log_success "Node.js $(node --version 2>/dev/null) + npm installed via NodeSource"
                return 0
            fi
        fi
        log_warn "NodeSource setup failed — falling back to system package"
    fi

    # Fallback: system package (may be too old for some tools)
    local -a _node_pkgs
    case "$PKG_MANAGER" in
        apt)    _node_pkgs=(nodejs npm) ;;
        dnf)    _node_pkgs=(nodejs npm) ;;
        pacman) _node_pkgs=(nodejs npm) ;;
        zypper) _node_pkgs=(nodejs npm) ;;
        pkg)    _node_pkgs=(nodejs) ;;        # Termux: nodejs includes npm
        *)      _node_pkgs=(nodejs npm) ;;
    esac

    for _pkg in "${_node_pkgs[@]}"; do
        pkg_install "$_pkg" >> "$LOG_FILE" 2>&1 || true
    done

    if command_exists node && command_exists npm; then
        log_success "Node.js $(node --version 2>/dev/null) + npm installed"
        return 0
    fi

    log_error "Failed to install Node.js/npm — npm-based tools will not be available"
    return 1
}
