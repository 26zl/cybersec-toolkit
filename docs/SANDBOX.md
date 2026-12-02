# Sandboxed Execution

The MCP server runs inside a disposable VM by default, built on Kata
Containers. Security tools
therefore execute behind a hardware-virtualized boundary instead of as the host
user, which is what makes the toolkit usable on machines that also hold data
unrelated to the engagement.

```text
Sandcastle            agent orchestration (optional layer)
  └─ VM sandbox       strong execution isolation (own kernel, Kata Containers)
       └─ cybersec-toolkit MCP
            └─ nmap / nuclei / semgrep / binwalk / ...
```

`scripts/mcp-launch.sh` is the entry point for every client. It starts
`sandbox/mcp.mjs`, which creates the VM through the Kata sandbox provider in
`sandbox/kata.mjs` and wires the client's stdio to the MCP server inside it.
The VM is destroyed when the client disconnects.

## Threat model

What the boundary is for:

- A tool that parses a hostile sample (PCAP, firmware, APK, PDF) gets its own
  kernel. A parser bug or an exploit in the sample lands in a disposable VM.
- `run_script`, when enabled, executes inside the VM rather than against the
  operator's filesystem, SSH keys, cloud credentials, and browser profiles.
- Nothing from the host is visible unless it is mounted explicitly
  (`CYBERSEC_SANDBOX_WORKSPACE`). There is no Docker socket and no home
  directory inside the VM.

What it is not:

- Not a network boundary unless you give it a scope. `CYBERSEC_MCP_ALLOW_EXTERNAL=0`
  stays a preflight check on resolved addresses, not a firewall, and without a
  scope file the VM reaches whatever its Docker network reaches. A scope file
  ([Network scope](#network-scope)) is enforced by a firewall inside the VM;
  `CYBERSEC_SANDBOX_NETWORK=none` removes the network for offline analysis.
- Not an authorization control. Scope and permission to test a target remain
  the operator's responsibility.
- Not a guarantee against every hypervisor escape — it raises the cost of one,
  which namespace containers do not.

## Host prerequisites

| Requirement | Notes |
| ----------- | ----- |
| Linux host | Kata needs KVM. macOS and Windows hosts cannot run it directly; use a Linux host, a VM with nested virtualization, or `--local`. |
| Hardware virtualization | `/dev/kvm` present. In a cloud VM this requires nested virtualization. |
| Docker Engine 23+ | Kata 2.x and later ship only a containerd shim v2, which Docker registers through `runtimeType`. Podman cannot run it: Podman drives OCI CLI runtimes. The launcher's user needs access to the Docker daemon, which is root-equivalent on the host. |
| Kata Containers 4.x (runtime-rs) | Registered as a Docker runtime (see below). The deprecated Go runtime (`kata-go-static`) also works. |
| Node.js 22+ | Runs the launcher and the sandbox provider. |

On a Linux host with native KVM this is the intended path. Nested virtualization
works for Linux-on-Linux (a cloud VM with nesting enabled), but on **Apple silicon
under Virtualization.framework** a nested Linux VM boots the Kata guest kernel yet
does not complete a sandbox: the QEMU runtime's host→guest `AF_VSOCK` handshake to
the agent times out, and the dragonball runtime hits a `virtio-mmio` region conflict.
These are limitations of that nesting layer, not of Kata. On macOS, prefer `--local`
(no VM boundary) or a remote Linux host.

## Setup

1. Install Kata Containers from a `kata-static` release tarball, checking it
   against the SHA256 digest on the release page, and confirm the host
   supports KVM. Extracting in place gives the files their default SELinux
   labels; if you unpack elsewhere and move them, run `restorecon -R /opt/kata`:

   ```bash
   sudo tar --zstd -xf kata-static-<version>-amd64.tar.zst -C /   # → /opt/kata
   ls -l /dev/kvm
   kata-ctl check all   # if the kata-tools package is installed
   ```

2. Register Kata as a Docker runtime in `/etc/docker/daemon.json`. Since 4.0
   the default is `runtime-rs`, a containerd shim v2 — register it with
   `runtimeType` (the shim binary) and select a `runtime-rs` config with
   `ConfigPath`, not the `path` field the deprecated Go runtime used:

   ```json
   {
     "runtimes": {
       "kata": {
         "runtimeType": "/opt/kata/runtime-rs/bin/containerd-shim-kata-v2",
         "options": {
           "ConfigPath": "/opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-runtime-rs.toml"
         }
       }
     }
   }
   ```

   Then restart Docker, confirm the runtime is registered, and prove it boots a
   VM — the guest kernel must differ from the host's:

   ```bash
   sudo systemctl restart docker
   docker info --format '{{json .Runtimes}}'
   uname -r                                              # host kernel
   docker run --runtime kata --rm ubuntu:26.04 uname -r  # guest kernel
   ```

   The deprecated Go runtime from a `kata-go-static` tarball registers the
   same way, with `"runtimeType": "/opt/kata/bin/containerd-shim-kata-v2"` and
   no `options`.

3. Build the sandbox image from the repository root:

   ```bash
   make sandbox-image
   ```

   The image carries a copy of the MCP server, so rebuild it after pulling
   server changes — the VM otherwise keeps running the old code. It ships a
   minimal tool set; to bake in a full profile, pass it as a build argument:

   ```bash
   make sandbox-image TOOLKIT_PROFILE=ctf
   ```

   A profile build installs hundreds of tools and takes about an hour. Tools that
   fail to install (a release without checksums under `--production`, an upstream
   that no longer builds) are listed in the build output and left out; the image
   keeps the rest. A later server-only change reuses the installed-tools layer.

4. Install the launcher's Node dependencies:

   ```bash
   npm --prefix sandbox ci --ignore-scripts
   ```

## Running

The tracked client configurations (`.mcp.json`, `.codex/config.toml`,
`.gemini/settings.json`, `opencode.jsonc`) all invoke the launcher, so the
sandbox is the default everywhere:

```bash
bash scripts/mcp-launch.sh
```

Startup fails closed. A missing runtime, a missing image, or an unreachable
Docker daemon stops the server with the reason instead of silently running
tools on the host. Pinning a non-Kata runtime is refused for the same reason —
`runc` would be a namespace container sharing the host kernel, which is the
thing this layer exists to avoid. `CYBERSEC_SANDBOX_ALLOW_UNSAFE_RUNTIME=1`
accepts that deliberately, for a smoke test on a host without KVM, and every
such session prints a warning.

Host execution is an explicit opt-out — appropriate for developing the toolkit
itself, and for macOS where Kata cannot run:

```bash
bash scripts/mcp-launch.sh --local     # or CYBERSEC_SANDBOX_MODE=local
```

Because the launcher runs under a login shell, exporting
`CYBERSEC_SANDBOX_MODE=local` from a shell profile opts one developer's machine
out without editing any tracked client configuration.

## Configuration

All variables are read by `sandbox/kata.mjs` and may also be passed as options
to `kata()`.

| Variable | Default | Purpose |
| -------- | ------- | ------- |
| `CYBERSEC_SANDBOX_MODE` | `kata` | `kata` or `local`. Read by the launcher. |
| `CYBERSEC_SANDBOX_IMAGE` | `cybersec-toolkit-sandbox:latest` | Image to boot. |
| `CYBERSEC_SANDBOX_ALLOW_STALE_IMAGE` | `0` | `1` boots an image that was not built from this checkout's server sources. Startup refuses one otherwise, because it runs older server and policy code. |
| `CYBERSEC_SANDBOX_RUNTIME` | auto-detected | Pin a runtime name registered with Docker. |
| `CYBERSEC_SANDBOX_ALLOW_UNSAFE_RUNTIME` | `0` | `1` accepts a non-Kata runtime. Startup refuses one otherwise, and warns loudly when accepted: there is no VM boundary. |
| `CYBERSEC_SANDBOX_NETWORK` | Docker default bridge | `none` for an offline VM, or a named Docker network. |
| `CYBERSEC_SANDBOX_SCOPE` | unset | Absolute path of a scope file. Its destinations become the only ones the VM can connect to; startup stops if that cannot be put in force. See [Network scope](#network-scope). |
| `CYBERSEC_SANDBOX_WORKSPACE` | unset | Absolute host directory to mount at `/workspace`. The only host path the VM can see. The host root, system trees, your home directory itself and any directory inside this checkout are refused, as is one that is or contains the host audit log directory or the directory of `CYBERSEC_SANDBOX_SCOPE` (a sibling subdirectory is accepted), or that overlaps `~/.ssh`, `~/.gnupg`, `~/.aws`, `~/.azure`, `~/.kube`, `~/.docker`, `~/.config/gcloud`, `~/.claude`, `~/.codex` or `~/.local/state/cybersec-tools-mcp`. It is mounted by its resolved path with `--mount`. |
| `CYBERSEC_SANDBOX_WORKSPACE_RO` | `0` | `1`/`true`/`yes`/`on` mounts the workspace read-only; `0`/`false`/`no`/`off` disables it (case-insensitive). Unknown non-empty values enable it with a warning. |
| `CYBERSEC_SANDBOX_MEMORY` | `2g` | Guest memory: a number with an optional `k`/`m`/`g`/`t` unit and optional `i`/`b` suffix (decimals allowed). |
| `CYBERSEC_SANDBOX_CPUS` | `2` | Guest vCPUs. |
| `CYBERSEC_SANDBOX_PIDS_LIMIT` | `512` | Process limit inside the guest. |
| `CYBERSEC_SANDBOX_SCRATCH_SIZE` | `1g` | Size cap (same format as the memory setting) of each writable tmpfs (`/tmp`, `/var/tmp`, `$HOME`, the audit log dir, and `/workspace` when none is mounted). |
| `CYBERSEC_SANDBOX_USER` | `10001:10001` | Guest user name or uid, optionally `:group`; must exist in the image. `root` and uid 0 are refused. |
| `CYBERSEC_SANDBOX_CAP_ADD` | none | Comma-separated capabilities added to the container. The guest user is unprivileged and `no-new-privileges` is set, so they stay in the bounding set and do not enable raw sockets for it. |

`docker info` and image inspection time out after 30 seconds, which stops the launch with an error. `CYBERSEC_MCP_ALLOW_EXTERNAL`, `CYBERSEC_MCP_ALLOW_SCRIPTS`,
`CYBERSEC_MCP_ALLOW_USBKILL`, `CYBERSEC_MCP_ALLOW_NIPE` and
`CYBERSEC_MCP_REDACT_OUTPUT` are forwarded into the VM. Host-specific paths such as `CYBERSEC_MCP_AUDIT_LOG` and
`CYBERSEC_MCP_VENVS_DIR` are not: they are baked into the image and must keep
pointing at guest paths. `CYBERSEC_MCP_AUDIT_LOG` still applies on the host, where
it names the file the mirrored records are appended to.

The usbkill/Nipe switches enable their server policy routes and are disabled by default. They do not expose host USB devices, grant root/network privileges, select host mode or bypass the VM scope firewall. Host-control operations affect the execution environment: guest/remote operations act there, and host operations require an explicitly selected host session with the necessary OS permissions. See [host-control functionality](TOOL_EXECUTION.md#host-control-functionality).

## Working with files

Paths passed to `run_tool` are resolved inside the VM, not on the host. Point
the sandbox at the engagement directory and use guest paths:

```bash
export CYBERSEC_SANDBOX_WORKSPACE=/home/analyst/cases/acme
# a host file at /home/analyst/cases/acme/capture.pcap is /workspace/capture.pcap
```

The mounted directory keeps its host ownership, and the guest process is
uid 10001. Make the directory writable for it — group-write plus a matching
gid, or `CYBERSEC_SANDBOX_USER` set to the owner's uid:gid — or mount it
read-only with `CYBERSEC_SANDBOX_WORKSPACE_RO=1` when the tools only need to
read.

Without a workspace the VM starts with no host filesystem access at all, which
is the right default for reviewing an untrusted sample that the sandbox pulls
in itself. To hand a single file to a running sandbox without mounting
anything, copy it in by label:

```bash
docker cp ./sample.pcap \
    "$(docker ps -q --filter label=cybersec-toolkit.sandbox=kata)":/workspace/
```

The provider exposes the same thing programmatically as `copyIn()` and
`copyFileOut()` on the sandbox handle, which is what Sandcastle's orchestration
path uses.

## Network scope

The MCP policy preflights the addresses a tool is given. It does not see what a
script connects to, what a child process does, or where a redirect leads. A
scope file closes that gap: the launcher turns it into a firewall inside the VM,
and nothing the tools run can change it.

```json
{
  "name": "acme-internal-2026-11",
  "allow": [
    { "host": "10.20.0.0/24" },
    { "host": "10.20.5.17", "ports": [22, 443, "8000-8100"], "proto": "tcp" },
    { "host": "portal.acme.example", "ports": [443] }
  ],
  "dns": false
}
```

```bash
export CYBERSEC_SANDBOX_SCOPE=/home/analyst/cases/acme/scope.json
```

An entry is an address, a CIDR range or a host name. Without `ports` every
protocol to that destination is allowed; with `ports` the entry covers TCP and
UDP unless `proto` names one. Wildcards, a `/0` range and unknown keys are
errors, so a typo cannot widen or narrow a scope unnoticed.

How it is enforced:

- The rules are an nftables table with a default-deny output chain, loaded in
  the VM's own kernel by a root setup step that the launcher runs before the
  server starts. Loopback and replies to allowed connections pass; everything
  else is rejected at once, so a tool sees `No route to host` instead of
  waiting for a timeout.
- The tool user holds no capabilities, `no-new-privileges` is set and the image
  has no setuid binaries, so neither a tool nor a `run_script` body can alter
  the table. The capability the setup step needs (`NET_ADMIN`) is in the
  container's bounding set only when a scope is configured.
- Host names are resolved once, on the host, when the VM starts, and pinned in
  the guest's `/etc/hosts`. DNS is closed, the Docker resolver included, unless
  the scope says `"dns": true`; that opens port 53 to the resolvers the guest is
  configured with. A resolver is a channel to anywhere, so leave it closed when
  the pinned names are enough.
- A host name in the scope that resolves to a loopback, link-local, unspecified, multicast or IPv4-mapped address is refused unless that address is listed literally, and a name may resolve to at most 16 addresses.
- Startup fails closed. A scope file that does not parse, a name that does not
  resolve, rules that do not load, or a probe showing that an address outside
  the scope still answers stops the launch and removes the VM.
- The loaded scope is written to the `server_start` audit record and told to the
  client, so a refused connection is read as the boundary and not as a fault.

What it does not cover:

- Inbound connections. Something on the VM's Docker network can still reach a
  listener a tool opens.
- Sites that share an address. Allowing a name behind a CDN allows every site
  served from the same addresses.
- A name whose addresses change during the session. Restart to resolve again.
- `--local` mode, which has no VM to hold the rules.
- A break-out of the guest kernel. The rules live inside the VM; filter on the
  host as well (below) when that matters.

A public target in scope still needs `CYBERSEC_MCP_ALLOW_EXTERNAL=1`: the policy
check and the firewall answer different questions. `node sandbox/scope-smoke.mjs`
proves the enforcement against a throwaway target on this host.
`CYBERSEC_SMOKE_TIMEOUT_MS` (default `120000`) sets the time limit of the
sandbox smoke test, `sandbox/smoke.mjs`.

The Docker network is the outer layer, and works without a scope file too:

```bash
# Fully offline: no interface at all.
CYBERSEC_SANDBOX_NETWORK=none

# No route off the host, but containers on the same network stay reachable.
docker network create --internal cybersec-offline
CYBERSEC_SANDBOX_NETWORK=cybersec-offline

# Scoped egress: give the sandbox its own subnet and filter it on the host.
docker network create --subnet 10.77.0.0/24 cybersec-scope
sudo iptables -I DOCKER-USER -s 10.77.0.0/24 ! -d 203.0.113.0/24 -j DROP
CYBERSEC_SANDBOX_NETWORK=cybersec-scope
```

`DOCKER-USER` is the chain Docker leaves for operator rules, so entries there
survive daemon restarts and container churn. Keep `CYBERSEC_MCP_ALLOW_EXTERNAL=0`
as well: the two controls answer different questions, and only the firewall
actually stops a redirect.

## What the VM contains

The tracked image ships the MCP server plus a minimal tool set (`file`, `git`,
`binutils`, `nmap`, `curl`, Python). Everything else has to be baked in at build
time with `TOOLKIT_PROFILE`, because the guest has no package manager privileges
at runtime:

- `check_installed`, `list_tools`, and the advisors' `missing_tools` block report
  the guest's tool set, not the host's. A tool installed on the host is not
  available to the sandboxed server.
- `run_script` venvs are guest paths. `~/.ctf-venvs/crypto` exists only if the
  image was built with a profile that populates it, so
  `run_script(venv="crypto")` needs `--build-arg TOOLKIT_PROFILE=ctf` or a
  derived image.
- Remote execution (`manage_remote_hosts`) does not work from the VM: it has no
  SSH client, no keys, and no persistent host list. Use `--local` for it.
- Audit records leave the VM automatically; see [Audit trail](#audit-trail).

## Audit trail

The server's own log lives at `/var/log/cybersec/audit.log` inside the VM and is
destroyed with it, so the guest also mirrors every record to stderr behind the
`@cybersec-audit@` sentinel (`CYBERSEC_MCP_AUDIT_STREAM=1`, set in the image).
`sandbox/mcp.mjs` picks those lines out of the stderr stream and appends them to
the host log — `~/.local/state/cybersec-tools-mcp/audit.log` by default, or
`CYBERSEC_MCP_AUDIT_LOG` — with the same 0600/0700 permissions and 5 MB
rotation the in-VM handler uses. Nothing else crosses the boundary: stdin and
stdout stay on direct file descriptors, and no host path is mounted for this.

Two things depend on that host copy:

- The operator's durable trail. It is the compliance artifact, and it must
  outlive the VM.
- `scripts/agent-guard.sh`, which clears a session only after it sees a real
  `guided_assessment` / `suggest_for_ctf` / `suggest_for_bounty` record in that
  log. Without the mirror the guard either finds nothing and stops enforcing, or
  finds a stale log and blocks every governed tool for the rest of the session.

Set `CYBERSEC_MCP_AUDIT_REQUIRED=1` on the host to refuse to start when the host
log cannot be written, rather than continuing with a warning.

### Authenticated records

Guest stderr is not a trusted channel. Anything in the VM that can reach the
server's stderr — a tool, a `run_script` body, a process started by a sample —
could print a line shaped like a record, and a forged `guided_assessment` record
would clear the agent guard. The launcher therefore persists only records the
server process itself tagged:

- `sandbox/mcp.mjs` generates a random 32-byte key per launch and passes it to
  the server process alone, as the exec-scoped `CYBERSEC_MCP_AUDIT_KEY`.
  `docker exec` gets only the variable name and reads the value from its own
  environment, so the key never appears on a command line in the host process
  list, and never reaches the VM's PID 1 the way container-wide variables do.
- The server removes the key from its environment at startup, so the tools and
  scripts it spawns do not inherit it, and on Linux makes itself non-dumpable,
  so a same-user process cannot read the key back through `/proc/<pid>/environ`
  or its memory.
- Each mirrored line is `@cybersec-audit@ <tag> <record>`, where the tag is the
  HMAC-SHA256 of the record under the key. The launcher appends the record only
  when the tag verifies and its `seq` moves its chain forward, so a replayed line
  is refused as well. Any other line carrying the sentinel goes to stderr as a
  `Rejected ... audit record` message, never to the log.

A server started without the key — by an older launcher, or by an agent inside
the VM through `sandbox/guest-mcp.json` — warns and does not mirror; its records
stay in the in-VM log.

The reverse skew, an image built before records were tagged, mirrors untagged
lines: every record is rejected and the host log stays empty while the session
keeps running, even with `CYBERSEC_MCP_AUDIT_REQUIRED=1`. Rebuild the image with
`make sandbox-image` whenever the checkout moves.

### Tamper evidence

Every record carries `chain` (one id per server process), `seq`, and `prev` —
the SHA256 of the previous record in that chain. Editing or dropping a record
inside a chain breaks every link after it:

```bash
make audit-verify                                   # default host log
python3 scripts/verify_audit_chain.py path/to.log   # or a specific one
make audit-verify STRICT=1 LOG=path/to.log          # a log that should be complete
```

`--strict` is for a log written from an empty file, for example one engagement
with its own `CYBERSEC_MCP_AUDIT_LOG`: every chain has to begin at its first
record and every record has to carry chain fields, so a chain whose first
records were cut off, or a record placed ahead of the chains, is reported too.
The default mode accepts both, because a rotated log legitimately starts
mid-chain.

The chain survives the trip out of the VM because the host appends the guest's
lines verbatim; the tag is checked on the way in and not stored. Three limits are
inherent and worth stating: records written before this existed are reported as
unchained rather than flagged (one without chain fields after chained records is
flagged), dropping a chain's last records or a whole chain
leaves no link to break, and because the chain is unkeyed, someone who can
read and write the host log can still append a well-formed record. The session
key keeps forged records from arriving through the VM; the chain detects
modification and deletion, not forgery by someone with access to the file.

### A copy the account cannot rewrite

The log file belongs to the account that runs the session, so that account can
replace it. `CYBERSEC_MCP_AUDIT_FORWARD=syslog` sends every record to the system
log as well, under the tag `cybersec-mcp-audit`: the host launcher does it in
sandbox mode, the server itself in `--local` mode. On a systemd host that is the
journal, which an unprivileged account can add to but cannot edit or trim.

```bash
journalctl -t cybersec-mcp-audit -o cat | python3 scripts/verify_audit_chain.py -
```

The forwarded lines are byte for byte the lines in the file, so the same chain
verifies, and a record that is missing or different on one side shows up in a
diff of the two. What this does not give you: root on the host can still alter
the journal, the same account can still add a well-formed record of its own (the
journal stores the sender's uid and command with each entry), and the journal
rotates on its own schedule. Forward it off the host with the journal's or the
syslog daemon's own remote transport when the records must outlive the machine.

An unsupported value stops startup, so a typo cannot pass for a working copy.
With `CYBERSEC_MCP_AUDIT_REQUIRED=1`, a missing syslog socket or a `logger(1)`
older than util-linux 2.26 stops it too; without it, the session continues with
the file alone and says so.

## Host mode behind bubblewrap

`--local` runs tools as you, with no VM. `CYBERSEC_LOCAL_SANDBOX=1` starts every
tool and script inside [bubblewrap](https://github.com/containers/bubblewrap)
instead. It is off by default, needs no root, and is a narrower boundary than
the VM: it takes away what a hostile sample or a misled agent reaches for first.

A tool started this way cannot see:

- Credential stores in your home directory: SSH and GnuPG keys, password
  stores and keyrings, `.netrc` and Git credentials, registry tokens, cloud and
  cluster credentials, browser profiles and mail.
- The agent client's own configuration (`~/.claude`, `~/.codex`, `~/.gemini`
  and the like): the tokens in it, and the settings, hooks and memory a file
  from a target could otherwise plant there.
- The MCP state directory, so the audit log and the remote-host list.
- Your runtime directory, which holds the session bus (through which a program
  can ask the service manager to start another one outside the sandbox) and the
  agent and keyring sockets.
- The control sockets of other programs: any socket file under `/run` or `/tmp`
  that your account can connect to. That covers a container runtime (membership
  of the `docker` group is otherwise root), libvirt, the system bus, a VPN
  client, the display server, ssh-agents and terminal multiplexers in `/tmp`,
  and the sockets editors and agent clients listen on. Lookup and logging
  sockets (name resolution, user database, journal, smart cards) and local
  PostgreSQL and MySQL sockets stay. The display, session-bus and ssh-agent
  variables are removed from the environment, `~/.Xauthority` is hidden, and
  `/dev/shm` is private.
- Any other process of your account. It runs in its own process namespace, and
  everything it started dies with it when a call ends or times out.

It can read, but not change, your shell startup files, autostart and user
service directories, your Git configuration, `~/.local/bin` and `~/bin`, and
this checkout's code, client settings and `.git` directory. `writeups/` and
`manual_scripts/` stay writable. The directories above those paths, and the
checkout itself, cannot be renamed, so a protected directory cannot be moved
aside and replaced.

A protected name that is a symbolic link is protected where it leads: the data
behind a linked `~/.ssh` is hidden at its real location, and a linked `~/.zshrc`
cannot be written through the link. A link that loops, or one that leads to the
whole home directory, stops the server instead of being skipped.

Everything else is as before: the same uid, kernel and network, the same caches
and output locations. Tools of the `cloud` and `containers` modules keep the
cloud and cluster credentials, because using them on an authorized account is
their job; `containers` tools also keep the container runtime sockets, and
`wireless` tools the system bus. `CYBERSEC_LOCAL_SANDBOX_EXPOSE=/abs/path:/abs/other`
leaves the named paths visible for an engagement that needs them, a socket included.

What it does not do:

- It is not a VM. A kernel exploit, or a tool that needs none because the file
  it wants is not on the list above, is not stopped. Documents elsewhere in your
  home directory remain readable.
- It does not limit the network. A scope file applies to the VM only. Because
  the network is shared, anything that listens on localhost without asking who
  is calling stays reachable (a local model server, a browser's debugging port,
  a Docker daemon on TCP), and so does a service on an abstract socket, which
  has no file to hide.
- Sockets are hidden as they exist when the tool starts, to three levels under
  `/run` and two under `/tmp`. One created later, or deeper, is not covered.
- It protects what exists when the tool starts. Your home directory stays
  writable, so a tool can create a startup file you do not have yet, replace a
  protected name that is only a link with a file of its own, or add a file to
  a writable place in this checkout. Hiding is exact; write protection is not a
  guarantee against persistence. Use the VM when that matters.

If the variable is set and bubblewrap cannot start, for example because
unprivileged user namespaces are disabled, the server refuses to start. The
`server_start` audit record carries `local_sandbox: bwrap` or `off`.

## Hardening applied to each VM

`--cap-drop ALL`, `--security-opt no-new-privileges`, a non-root guest user
(`10001:10001`), `--pids-limit`, memory/CPU caps, and a read-only root filesystem
whose only writable paths are size-capped tmpfs mounts, so an unpacked sample
cannot fill the host's Docker storage. The image drops setuid
and setgid bits and ships no `sudo`. The container is created with `--rm` and
labelled `cybersec-toolkit.sandbox=kata`. With a scope file, `NET_ADMIN` is added
to the bounding set for the setup step that loads the firewall; the guest user's
effective and permitted sets stay empty.

Two consequences worth knowing:

- Raw-socket scans (`nmap -sS`, `-sU`, OS detection) do not work in the sandbox:
  the unprivileged guest user never gets an added `NET_RAW` as an effective
  capability. Connect scans (`-sT`) work; use `--local` for raw-socket scans.
- The guest filesystem is discarded on teardown. Anything worth keeping must be
  written to `/workspace` or copied out before the client disconnects.

If a launcher is killed with `SIGKILL`, its VM can survive. Sweep by label:

```bash
docker rm --force $(docker ps -aq --filter label=cybersec-toolkit.sandbox=kata)
```

## Sandcastle orchestration

`sandbox/kata.mjs` exports a standard Sandcastle isolated sandbox provider, so
the same VM boundary can back an agent loop instead of an MCP client:

```javascript
import { run } from '@ai-hero/sandcastle';
import { kata } from './sandbox/kata.mjs';

await run({ agent: /* agent provider */, sandbox: kata() });
```

This requires an image that also contains the agent CLI; the tracked
`sandbox/Dockerfile` builds the MCP/tool layer only. It does ship
`sandbox/guest-mcp.json`, the MCP client configuration such an agent would use
to reach the server from inside the VM.

## What the MCP registry publishes

The OCI package in [`server.json`](../server.json) points at
`ghcr.io/26zl/cybersec-toolkit`, the installer image. That image grants its
`toolkit` user passwordless sudo so `install.sh` can manage packages, and it
carries no Kata runtime — a client that launches it from the registry gets an
ordinary container, not the boundary described here. The registry launch adds
`--security-opt no-new-privileges`, so sudo cannot elevate there and tools cannot
be installed into that container: it serves the advisory tools and runs only what
the image already holds. Treat the registry package as the convenience path, and
this document as the isolated one.

## Troubleshooting

A launcher that cannot start the sandbox prints the reason on stderr and answers
the client's `initialize` request with it, so the client reports the reason rather
than a closed connection. That answer never names a `CYBERSEC_SANDBOX_ALLOW_*`
switch: a client may pass it on to the model, and those switches weaken the sandbox.

| Message | Cause |
| ------- | ----- |
| `No Kata runtime is registered with Docker` | Kata is not installed, or not in `/etc/docker/daemon.json`. Check `docker info --format '{{json .Runtimes}}'`. |
| `Sandbox image '...' not found` | Run `make sandbox-image`. |
| `docker CLI not found on PATH` | Docker Engine is not installed, or the launcher runs with a stripped `PATH`. |
| `failed to connect to the docker API` | The daemon is not running, or the user is not in the `docker` group. |
| `Kata sandbox requires Node.js 22+` | Install Node.js 22 or newer. |
| `Install sandbox dependencies` | Run `npm --prefix sandbox ci --ignore-scripts`. |
| `Rejected unauthenticated audit record` on every record | The sandbox image predates the launcher. Run `make sandbox-image`. |
| `was not built from this checkout's server sources` (in the client: `was built from older server sources`) | The image carries older server and policy code than the checkout. Run `make sandbox-image`, or set `CYBERSEC_SANDBOX_ALLOW_STALE_IMAGE=1` to boot it anyway. |
| `Network scope '...' could not be enforced` | The reason follows the colon: a name that does not resolve, an image built before nftables was added (`make sandbox-image`), or a probe that got through. Nothing was started. |
| `is inside the toolkit checkout` | Mount a case directory outside this repository: the client reads instruction files, skills and MCP settings from the project tree. |

Report host readiness at any time with:

```bash
./install.sh --doctor
```
