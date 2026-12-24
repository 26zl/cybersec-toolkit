"""Remote SSH execution — host config, connection testing, and remote command execution."""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import json
import os
import re
import shlex
import socket
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

try:
    import fcntl
except ImportError:  # pragma: no cover - not POSIX (native Windows)
    fcntl = None  # type: ignore[assignment]

_parent = str(Path(__file__).resolve().parent.parent)
if _parent not in sys.path:
    sys.path.insert(0, _parent)

from mcp_server import local_sandbox as _local_sandbox  # noqa: E402
from mcp_server import security as _security  # noqa: E402
from mcp_server.sanitize import sanitize_output  # noqa: E402


def _default_config_path() -> Path:
    """Resolve the remote host config outside the installed package tree.

    Next to the source it disappears on reinstall, breaks on a read-only install,
    and can be packaged by accident. Mirrors the XDG resolution in audit.py. An
    existing in-package file still wins, so upgrades keep their configured hosts.
    """
    configured = os.environ.get("CYBERSEC_MCP_REMOTE_HOSTS", "").strip()
    if configured:
        return Path(configured).expanduser()
    legacy = Path(__file__).resolve().parent / "remote_hosts.json"
    if legacy.exists():
        return legacy
    state_home = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(state_home).expanduser() if state_home else Path.home() / ".local" / "state"
    return base / "cybersec-tools-mcp" / "remote_hosts.json"


_DEFAULT_CONFIG_PATH = _default_config_path()

# Safe character patterns for SSH hostname and user — prevent option injection.
_SAFE_HOST_RE = re.compile(r"^[a-zA-Z0-9._:\-]+$")
# First char not '-' so a username can't be read as an ssh option in argv position 0.
_SAFE_USER_RE = re.compile(r"^[a-zA-Z0-9._][a-zA-Z0-9._\-]*$")
# Host names and descriptions are returned to the model on every list call, so they
# are held to a narrow shape instead of being stored as free text.
_SAFE_NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
_MAX_DESCRIPTION_CHARS = 200

# SSH options applied to every connection.
_SSH_BASE_OPTIONS = [
    "-o",
    "BatchMode=yes",
    "-o",
    "ConnectTimeout=10",
    "-o",
    "StrictHostKeyChecking=accept-new",
    # Nothing from the user's ssh config may forward an agent or port, or run a local command.
    "-o",
    "ForwardAgent=no",
    "-o",
    "ClearAllForwardings=yes",
    "-o",
    "PermitLocalCommand=no",
]


def _is_this_machine(hostname: str) -> bool:
    """Whether *hostname* is, or resolves to, an address of this machine (loopback, wildcard or an interface)."""
    try:
        infos = socket.getaddrinfo(hostname, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return False
    for family, _type, _proto, _canon, sockaddr in infos:
        try:
            address = ipaddress.ip_address(str(sockaddr[0]).partition("%")[0])
        except ValueError:
            continue
        if address.is_loopback or address.is_unspecified:
            return True
        # Binding only succeeds for an address that belongs to one of this machine's interfaces.
        try:
            with socket.socket(family, socket.SOCK_STREAM) as probe:
                probe.bind((str(address), 0))
            return True
        except OSError:
            continue
    return False


def _refuse_own_machine_under_sandbox(hostname: str) -> None:
    if _local_sandbox.enabled() and _is_this_machine(hostname):
        raise ValueError(
            "Blocked by policy: this address belongs to the machine the host sandbox protects; an ssh login "
            "to it would run commands outside the sandbox. Use a different machine, or run the server "
            "without CYBERSEC_LOCAL_SANDBOX."
        )


def _validate_host_entry(name: str, entry: Any) -> None:
    """Validate one persisted host entry before it can influence SSH argv."""
    if not name.strip():
        raise ValueError("Remote host config contains an empty host name")
    if not isinstance(entry, dict):
        raise ValueError(f"Remote host '{name}' must be an object, got {type(entry).__name__}.")

    hostname = entry.get("hostname")
    user = entry.get("user")
    port = entry.get("port")
    if not isinstance(hostname, str) or not hostname.strip():
        raise ValueError(f"Remote host '{name}' has an invalid hostname")
    if not _SAFE_HOST_RE.fullmatch(hostname.strip()):
        raise ValueError(f"Remote host '{name}' has a hostname with invalid characters")
    if not isinstance(user, str) or not _SAFE_USER_RE.fullmatch(user.strip()):
        raise ValueError(f"Remote host '{name}' has an invalid username")
    if type(port) is not int or not (1 <= port <= 65535):
        raise ValueError(f"Remote host '{name}' has an invalid port")

    ssh_key = entry.get("ssh_key")
    if ssh_key is not None and not isinstance(ssh_key, str):
        raise ValueError(f"Remote host '{name}' has a non-string ssh_key")
    allowlist = entry.get("tool_allowlist")
    if allowlist is not None and (
        not isinstance(allowlist, list) or any(not isinstance(tool, str) or not tool.strip() for tool in allowlist)
    ):
        raise ValueError(f"Remote host '{name}' has an invalid tool_allowlist")


def _clean_description(text: str) -> str:
    """Collapse a description to one bounded line with injection markers removed."""
    return " ".join(sanitize_output(text).split())[:_MAX_DESCRIPTION_CHARS]


class RemoteHostConfig:
    """Load, save, and query SSH remote host configurations."""

    def __init__(self, config_path: Path | str | None = None) -> None:
        self._path = Path(config_path) if config_path else _DEFAULT_CONFIG_PATH
        self._hosts: dict[str, dict[str, Any]] = {}
        self._load()

    def _load(self) -> None:
        """Load the host table and preserve corrupt input for recovery."""
        if not self._path.exists():
            self._hosts = {}
            return
        raw = self._path.read_text(encoding="utf-8")
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as e:
            backup = self._path.with_suffix(self._path.suffix + f".corrupt.{int(time.time())}")
            backup_note = ""
            try:
                os.replace(self._path, backup)
                backup_note = f" Corrupt file moved to {backup}."
            except OSError:
                pass
            raise ValueError(
                f"Remote host config at {self._path} is not valid JSON "
                f"({e.msg} at line {e.lineno}, column {e.colno})."
                f"{backup_note} Fix the JSON or delete the file to start fresh."
            ) from e
        if not isinstance(data, dict):
            raise ValueError(f"Remote host config at {self._path} must be a JSON object, got {type(data).__name__}.")
        hosts = data.get("hosts", {})
        if not isinstance(hosts, dict):
            raise ValueError(f"'hosts' key in {self._path} must be an object, got {type(hosts).__name__}.")
        for name, entry in hosts.items():
            _validate_host_entry(name, entry)
        self._hosts = hosts

    @contextlib.contextmanager
    def _update(self):
        """Serialize a read-modify-write so concurrent sessions do not drop each other's hosts."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        with open(self._path.with_name(self._path.name + ".lock"), "a", encoding="utf-8") as lock:
            if fcntl is not None:
                fcntl.flock(lock, fcntl.LOCK_EX)
            self._load()
            yield
            self._save()

    def _save(self) -> None:
        """Atomically persist the host table with owner-only permissions."""
        self._path.parent.mkdir(parents=True, exist_ok=True)
        data = json.dumps({"hosts": self._hosts}, indent=2) + "\n"

        fd, tmp_path = tempfile.mkstemp(
            dir=str(self._path.parent),
            prefix=f".{self._path.name}.",
            suffix=".tmp",
        )
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write(data)
                f.flush()
                try:
                    os.fsync(f.fileno())
                except OSError:
                    # fsync is best-effort on some filesystems (e.g. tmpfs)
                    pass
            try:
                os.chmod(tmp_path, 0o600)
            except OSError:
                # Windows/NTFS may not support POSIX modes; replace still works
                pass
            os.replace(tmp_path, self._path)
        except Exception:
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass
            raise

    def add_host(
        self,
        name: str,
        hostname: str,
        user: str = "kali",
        port: int = 22,
        ssh_key: str | None = None,
        description: str = "",
        tool_allowlist: list[str] | None = None,
    ) -> dict[str, Any]:
        """Add or update a remote host. Returns the host entry."""
        if not name or not name.strip():
            raise ValueError("Host name must not be empty")
        if not _SAFE_NAME_RE.fullmatch(name.strip()):
            raise ValueError("Host name may hold letters, digits, '.', '_' and '-', at most 64 characters")
        if not hostname or not hostname.strip():
            raise ValueError("Hostname must not be empty")
        if not isinstance(port, int) or not (1 <= port <= 65535):
            raise ValueError(f"Port must be an integer between 1 and 65535, got {port!r}")
        if not _SAFE_HOST_RE.match(hostname.strip()):
            raise ValueError(f"Hostname contains invalid characters: {hostname!r}")
        if not _SAFE_USER_RE.match(user.strip()):
            raise ValueError(f"Username contains invalid characters: {user!r}")
        _refuse_own_machine_under_sandbox(hostname.strip())

        entry: dict[str, Any] = {
            "hostname": hostname.strip(),
            "user": user.strip(),
            "port": port,
            "description": _clean_description(description),
        }
        if ssh_key:
            entry["ssh_key"] = ssh_key.strip()
        if tool_allowlist is not None:
            entry["tool_allowlist"] = list(tool_allowlist)
        _validate_host_entry(name.strip(), entry)

        with self._update():
            self._hosts[name.strip()] = entry
        return entry

    def check_tool_allowed(self, name: str, tool_name: str) -> bool:
        """Check if *tool_name* is permitted on host *name*.

        Returns True when the host has no allowlist (all tools allowed)
        or *tool_name* is in the allowlist.

        Raises ValueError if the host does not exist.
        """
        host = self._hosts.get(name)
        if host is None:
            raise ValueError(f"Remote host '{name}' not found. Use manage_remote_hosts to add it.")
        allowlist = host.get("tool_allowlist")
        if allowlist is None:
            return True
        return tool_name in allowlist

    def remove_host(self, name: str) -> bool:
        """Remove a host by name. Returns True if it existed."""
        with self._update():
            existed = self._hosts.pop(name, None) is not None
        return existed

    def list_hosts(self) -> dict[str, dict[str, Any]]:
        """Return all hosts, with free-text fields cleaned for display to a model."""
        return {
            name: {**entry, "description": _clean_description(str(entry.get("description", "")))}
            for name, entry in self._hosts.items()
        }

    def get_ssh_base_args(self, name: str) -> list[str]:
        """Build base SSH command arguments for a named host.

        Returns: list like ["-o", "BatchMode=yes", ..., "-p", "22", "-i", "key", "user@host"]
        Raises ValueError if host not found.
        """
        host = self._hosts.get(name)
        if not host:
            raise ValueError(f"Remote host '{name}' not found. Use manage_remote_hosts to add it.")

        hostname = str(host["hostname"])
        if not _security._allow_external() and not _security._is_safe_target(hostname):
            raise ValueError(
                f"Blocked by policy: remote host '{name}' is not in a private/local "
                "network range. Set CYBERSEC_MCP_ALLOW_EXTERNAL=1 to allow external hosts."
            )

        _refuse_own_machine_under_sandbox(hostname)

        args = list(_SSH_BASE_OPTIONS)
        args += ["-p", str(host["port"])]

        ssh_key = host.get("ssh_key")
        if ssh_key:
            key_path = os.path.expanduser(ssh_key)
            if not os.path.isfile(key_path):
                # Don't echo the configured key path back into the error: it
                # propagates into str(e) and the audit log, and a key path is
                # treated as sensitive. The host name already gives the caller
                # enough context to find the offending ssh_key entry.
                raise ValueError("SSH key file not found for this host; verify its configured ssh_key path")
            args += ["-i", key_path]

        args.append(f"{host['user']}@{hostname}")
        return args


async def check_ssh_connection(ssh_args: list[str], timeout: int = 15) -> dict[str, Any]:
    """Test SSH connectivity by running 'echo ok' on the remote host.

    Args:
        ssh_args: Base SSH args from RemoteHostConfig.get_ssh_base_args().
        timeout: Connection timeout in seconds.

    Returns:
        Dict with success, message, and optionally error details.
    """
    command = ["ssh"] + ssh_args + ["echo", "ok"]
    timeout = max(1, min(timeout, 300))

    try:
        process = await asyncio.create_subprocess_exec(
            *command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_security._child_env(ssh_agent=True),
        )

        try:
            # 64 KB cap — a healthy "echo ok" returns 3 bytes; anything larger is
            # noise (or malicious) and we don't need to read past the cap.
            stdout_bytes, _t1, stderr_bytes, _t2 = await asyncio.wait_for(
                _security._bounded_communicate(process, max_stream_bytes=65536),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            process.kill()
            try:
                await asyncio.wait_for(process.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                pass  # Process may be in D state; leave as zombie rather than hang
            return {
                "success": False,
                "message": f"SSH connection timed out after {timeout} seconds",
            }
        except asyncio.CancelledError:
            try:
                process.kill()
            except ProcessLookupError:
                pass
            raise

        stdout = stdout_bytes.decode("utf-8", errors="replace").strip()
        stderr = stderr_bytes.decode("utf-8", errors="replace").strip()

        if process.returncode == 0 and stdout == "ok":
            return {"success": True, "message": "SSH connection successful"}

        return {
            "success": False,
            "message": f"SSH connection failed (exit code {process.returncode})",
            "stderr": _security._sanitize_for_model(stderr),
        }

    except FileNotFoundError:
        return {
            "success": False,
            "message": "SSH client not found. Ensure 'ssh' is installed and in PATH.",
        }
    except OSError as e:
        return {
            "success": False,
            "message": f"SSH connection failed: {e}",
        }


async def execute_remote_command(
    ssh_args: list[str],
    command: list[str],
    timeout: int = 120,
    max_output: int = 200000,
) -> dict[str, Any]:
    """Execute a command on a remote host via SSH.

    Args:
        ssh_args: Base SSH args from RemoteHostConfig.get_ssh_base_args().
        command: Command as a list of strings (e.g. ["nmap", "-sV", "10.0.0.1"]).
        timeout: Execution timeout in seconds.
        max_output: Maximum output size in bytes before truncation.

    Returns:
        Dict with exit_code, stdout, stderr, truncated, command, remote.
    """
    # Build the remote command as a single shell-safe string
    remote_cmd_str = shlex.join(command)
    full_command = ["ssh"] + ssh_args + [remote_cmd_str]

    timeout = max(1, min(timeout, 300))

    try:
        process = await asyncio.create_subprocess_exec(
            *full_command,
            stdin=asyncio.subprocess.DEVNULL,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=_security._child_env(ssh_agent=True),
        )

        try:
            stdout_bytes, t_read_stdout, stderr_bytes, t_read_stderr = await asyncio.wait_for(
                _security._bounded_communicate(process, max_stream_bytes=max_output),
                timeout=timeout,
            )
        except asyncio.TimeoutError:
            process.kill()
            try:
                await asyncio.wait_for(process.wait(), timeout=5.0)
            except asyncio.TimeoutError:
                pass  # Process may be in D state; leave as zombie rather than hang
            return {
                "exit_code": -1,
                "stdout": "",
                "stderr": f"Remote process timed out after {timeout} seconds",
                "truncated": False,
                "command": remote_cmd_str,
                "remote": True,
            }
        except asyncio.CancelledError:
            # Client cancelled or disconnected: do not leave the local ssh client running.
            try:
                process.kill()
            except ProcessLookupError:
                pass
            raise

        # Sanitize at the source (ANSI + prompt-injection markers): check_installed
        # and manage_remote_hosts call this directly, not via execute_tool_remote, so
        # a remote motd/banner or crafted output would otherwise reach the model raw.
        # sanitize_output is idempotent, so the execute_tool_remote path re-sanitizing is safe.
        stdout, out_capped = _security._finalize_stream_with_status(
            stdout_bytes.decode("utf-8", errors="replace"), max_output, t_read_stdout
        )
        stderr, err_capped = _security._finalize_stream_with_status(
            stderr_bytes.decode("utf-8", errors="replace"), max_output, t_read_stderr
        )
        truncated = out_capped or err_capped

        return {
            "exit_code": process.returncode if process.returncode is not None else -1,
            "stdout": stdout,
            "stderr": stderr,
            "truncated": truncated,
            "command": remote_cmd_str,
            "remote": True,
        }

    except FileNotFoundError:
        return {
            "exit_code": -1,
            "stdout": "",
            "stderr": "SSH client not found. Ensure 'ssh' is installed and in PATH.",
            "truncated": False,
            "command": shlex.join(command),
            "remote": True,
        }
    except OSError as e:
        return {
            "exit_code": -1,
            "stdout": "",
            "stderr": f"Failed to execute remote command: {e}",
            "truncated": False,
            "command": shlex.join(command),
            "remote": True,
        }
