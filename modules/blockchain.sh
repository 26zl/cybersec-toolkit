#!/usr/bin/env bash
# shellcheck disable=SC2034  # Arrays are consumed by scripts that source this module
# Module: Blockchain Security
# Smart contract auditing, fuzzing, and analysis

BLOCKCHAIN_PACKAGES=()

BLOCKCHAIN_PIPX=(
    slither-analyzer
    mythril
    solc-select
    halmos
    crytic-compile
    eth-ape
    manticore
)

BLOCKCHAIN_CARGO=()

BLOCKCHAIN_GIT=()

BLOCKCHAIN_GIT_NAMES=()

BLOCKCHAIN_NPM=(surya solgraph)

# foundryup release binary per SYS_ARCH; the hashes are the GitHub digests its build attestations cover.
BLOCKCHAIN_FOUNDRYUP_VERSION="v2.0.0"
declare -gA BLOCKCHAIN_FOUNDRYUP_SHA256=(
    [amd64]=aa4d2f00e7ab775f8de4e270618b53546a5a3e171716e6e4ffb01047e83104bd
    [arm64]=8871be309250e544883fdfc56f52cf3bfad91e056f22511a5dc4907f02e06784
)

install_module_blockchain() {
    [[ ${#BLOCKCHAIN_PACKAGES[@]} -gt 0 ]] && install_apt_batch "Blockchain - Packages" "${BLOCKCHAIN_PACKAGES[@]}"
    install_pipx_batch "Blockchain - Python" "${BLOCKCHAIN_PIPX[@]}"
    [[ ${#BLOCKCHAIN_CARGO[@]} -gt 0 ]] && { install_cargo_batch "Blockchain - Rust" "${BLOCKCHAIN_CARGO[@]}" || true; }
    install_npm_batch "Blockchain - npm" "${BLOCKCHAIN_NPM[@]}"

    [[ ${#BLOCKCHAIN_GIT[@]} -gt 0 ]] && install_git_batch "Blockchain - Git" "${BLOCKCHAIN_GIT[@]}"

    # Binary releases: medusa (fuzzer), heimdall (decompiler), ityfuzz (hybrid fuzzer)
    [[ ${#BINARY_RELEASES_BLOCKCHAIN[@]} -gt 0 ]] && install_binary_releases "${BINARY_RELEASES_BLOCKCHAIN[@]}"

    # Foundry (forge, cast, anvil, chisel) — installed via foundryup
    if [[ "${SKIP_SOURCE:-false}" == "true" ]]; then
        log_warn "Skipping Foundry (--skip-source)"
    elif ! command_exists foundryup && [[ ! -x "$(_builder_home)/.foundry/bin/foundryup" ]] \
            && _strict_refuses_root_bootstrap "Foundry"; then
        :
    elif command_exists foundryup || [[ -x "$(_builder_home)/.foundry/bin/foundryup" ]]; then
        # foundryup installs into the invoking user's home, which is not on root's PATH.
        log_success "Foundry already installed"
        _track_already_present "foundry" "special"
    else
        log_info "Installing Foundry with foundryup ${BLOCKCHAIN_FOUNDRYUP_VERSION} (run as the invoking user)..."
        local _foundry_tmp _foundry_home _foundry_bin_q _foundryup_sha
        _foundry_home="$(_builder_home)"
        _foundry_bin_q="$(_escape_single_quoted "$_foundry_home/.foundry/bin")"
        _foundryup_sha="${BLOCKCHAIN_FOUNDRYUP_SHA256[${SYS_ARCH:-unknown}]:-}"
        _foundry_tmp=$(mktemp); _register_cleanup "$_foundry_tmp"
        # The binary goes where foundryup's own installer puts it; foundryup then checks
        # Foundry's release attestations itself.
        if [[ -n "$_foundryup_sha" ]] \
                && _download_pinned "https://github.com/foundry-rs/foundryup/releases/download/${BLOCKCHAIN_FOUNDRYUP_VERSION}/foundryup_linux_${SYS_ARCH}" \
                    "$_foundryup_sha" "$_foundry_tmp" \
                && chmod +r "$_foundry_tmp" \
                && _as_builder "mkdir -p '$_foundry_bin_q' && install -m 0755 '$(_escape_single_quoted "$_foundry_tmp")' '$_foundry_bin_q/foundryup'" >> "$LOG_FILE" 2>&1; then
            : # foundryup placed in the builder's ~/.foundry/bin; run it below
        else
            log_error "foundryup ${BLOCKCHAIN_FOUNDRYUP_VERSION} for ${SYS_ARCH:-unknown} could not be downloaded, verified or installed — skipping Foundry"
            TOTAL_TOOL_FAILURES=$((TOTAL_TOOL_FAILURES + 1))
        fi
        rm -f "$_foundry_tmp"
        if [[ -f "$_foundry_home/.foundry/bin/foundryup" ]]; then
            _start_spinner "Running foundryup..."
            if _as_builder "'$_foundry_bin_q/foundryup'" >> "$LOG_FILE" 2>&1; then
                _stop_spinner
                log_success "Foundry installed"
                track_version "foundry" "special" "latest"
            else
                _stop_spinner
                log_error "Foundry installation failed"
                TOTAL_TOOL_FAILURES=$((TOTAL_TOOL_FAILURES + 1))
            fi
        fi
    fi

    # Foundry's chisel stays off PATH: it collides with jpillora/chisel (networking).
    local _foundry_dir; _foundry_dir="$(_builder_home)/.foundry/bin"
    if [[ -d "$_foundry_dir" ]]; then
        local _linked=0 _bin
        for _bin in foundryup forge cast anvil; do
            if [[ -f "$_foundry_dir/$_bin" ]] && [[ ! -f "$PIPX_BIN_DIR/$_bin" ]]; then
                ln -sf "$_foundry_dir/$_bin" "$PIPX_BIN_DIR/$_bin" 2>/dev/null || true
                _linked=$((_linked + 1))
            fi
        done
        [[ "$_linked" -gt 0 ]] && log_success "Symlinked $_linked Foundry binaries to $PIPX_BIN_DIR"
    fi

    # Docker: Echidna fuzzer (optional)
    if [[ "${ENABLE_DOCKER:-false}" == "true" ]]; then
        docker_pull "trailofbits/echidna" "Echidna" || true
    fi
}
