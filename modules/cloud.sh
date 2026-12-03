#!/usr/bin/env bash
# shellcheck disable=SC2034  # Arrays are consumed by scripts that source this module
# Module: Cloud Security
# AWS, Azure, GCP security testing and auditing

CLOUD_PACKAGES=()

CLOUD_PIPX=(
    kube-hunter pacu cloudsplaining prowler scoutsuite
    roadrecon checkov cloudgoat
    cartography principalmapper
)

CLOUD_GO=(
    "github.com/BishopFox/cloudfox@latest"
    "github.com/projectdiscovery/cloudlist/cmd/cloudlist@latest"
    "github.com/sa7mon/s3scanner@latest"
    "github.com/datadog/stratus-red-team/v2/cmd/stratus@latest"
)

CLOUD_GIT=(
    "CloudBrute=https://github.com/0xsha/CloudBrute.git"
    "enumerate-iam=https://github.com/andresriancho/enumerate-iam.git"
    "GCPBucketBrute=https://github.com/RhinoSecurityLabs/GCPBucketBrute.git"
    "cloud_enum=https://github.com/initstring/cloud_enum.git"
    "PurplePanda=https://github.com/carlospolop/PurplePanda.git"
    "cloudmapper=https://github.com/duo-labs/cloudmapper.git"
)

CLOUD_GO_BINS=(cloudfox cloudlist s3scanner stratus)
CLOUD_GIT_NAMES=(CloudBrute enumerate-iam GCPBucketBrute cloud_enum PurplePanda cloudmapper)

# Steampipe release archive per SYS_ARCH; the hashes are the GitHub digests, also in the release's checksums.txt.
CLOUD_STEAMPIPE_VERSION="v2.5.3"
declare -gA CLOUD_STEAMPIPE_SHA256=(
    [amd64]=7c990eab6dae6aec2b638bb8787fe0c5d1b8c7aa51a3363657137f62e1ed73a4
    [arm64]=02fd4789417e1ea1e7c36f39871d46812001ddb428a454659598b6260009ef54
)

# _install_steampipe — install the pinned Steampipe release into $PIPX_BIN_DIR, verified before extraction.
_install_steampipe() {
    local arch="${SYS_ARCH:-unknown}" sha dir rc=1
    sha="${CLOUD_STEAMPIPE_SHA256[$arch]:-}"
    if [[ -z "$sha" ]]; then
        log_warn "No Steampipe release for $arch"
        return 1
    fi
    dir=$(mktemp -d); _register_cleanup "$dir"
    if _download_pinned "https://github.com/turbot/steampipe/releases/download/${CLOUD_STEAMPIPE_VERSION}/steampipe_linux_${arch}.tar.gz" \
                "$sha" "$dir/steampipe.tar.gz" \
            && tar --no-same-owner --no-same-permissions -xzf "$dir/steampipe.tar.gz" -C "$dir" steampipe 2>>"$LOG_FILE" \
            && _install_staged_bin "$dir/steampipe" "$PIPX_BIN_DIR/steampipe"; then
        rc=0
    fi
    rm -rf "$dir"
    return "$rc"
}

install_module_cloud() {
    [[ ${#CLOUD_PACKAGES[@]} -gt 0 ]] && install_apt_batch "Cloud - Packages" "${CLOUD_PACKAGES[@]}"
    install_pipx_batch "Cloud - Python" "${CLOUD_PIPX[@]}"
    install_go_batch "Cloud - Go" "${CLOUD_GO[@]}"
    install_git_batch "Cloud - Git" "${CLOUD_GIT[@]}"

    if [[ "${REQUIRE_CHECKSUMS:-false}" == "true" ]] && [[ "$PKG_MANAGER" != "pkg" ]] && ! command_exists steampipe; then
        log_warn "Strict mode: skipping Steampipe — install it yourself or run without --production/--require-checksums"
    elif [[ "${SKIP_SOURCE:-false}" != "true" ]] && [[ "$PKG_MANAGER" != "pkg" ]] && ! command_exists steampipe; then
        log_info "Installing Steampipe ${CLOUD_STEAMPIPE_VERSION}..."
        if _install_steampipe; then
            log_success "Steampipe installed"
            track_version "steampipe" "special" "$CLOUD_STEAMPIPE_VERSION"
        else
            log_error "Steampipe download, checksum verification or install failed"
            TOTAL_TOOL_FAILURES=$((TOTAL_TOOL_FAILURES + 1))
        fi
    elif command_exists steampipe; then
        log_success "Steampipe already installed"
        _track_already_present "steampipe" "special"
    fi

    # Docker: KICS IaC scanner (optional)
    if [[ "${ENABLE_DOCKER:-false}" == "true" ]]; then
        docker_pull "checkmarx/kics:latest" "KICS" || true
    fi
}
