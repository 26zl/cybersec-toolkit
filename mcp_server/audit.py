"""JSON-line audit logging for MCP server activity.

Log file: ``$CYBERSEC_MCP_AUDIT_LOG`` or the user's state directory
(``~/.local/state/cybersec-tools-mcp/audit.log`` by default).
Format: one JSON object per line, always with ``ts`` and ``event`` fields.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import logging.handlers
import os
import re
import socket
import sys
import threading
import time
import uuid
import warnings
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from mcp_server.local_sandbox import enabled as _local_sandbox_enabled
from mcp_server.local_sandbox import protective_flag as _protective_flag

try:
    import fcntl
except ImportError:  # pragma: no cover - not POSIX (native Windows)
    fcntl = None  # type: ignore[assignment]

# Credential redaction

# Credential patterns must remain idempotent when applied repeatedly.
_REDACTED = "[REDACTED]"
_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # URL userinfo can contain credentials and is not covered by flag/header rules.
    (
        re.compile(
            r"((?<![a-z0-9+.-])[a-z][a-z0-9+.-]*://)(?!\[REDACTED\]@)[^/\s@]+@",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED + "@",
    ),
    # Authorization and API-key headers; preserve the auth scheme.
    (
        re.compile(
            r"((?:Authorization|Api-?Key)\s*[:=]\s*"
            r"(?:(?:Bearer|Basic|Token|Digest)\s+(?!\[REDACTED\])"  # scheme + credential
            r"|(?!(?:Bearer|Basic|Token|Digest)\b)(?!\[REDACTED\])))"  # or bare credential
            r"[^\s\"']+",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    # Unambiguous auth-scheme prefixes
    (
        re.compile(
            r"((?:Bearer|Basic|Digest)[\s:=]+)(?!\[REDACTED\])[^\s\"']+",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    (
        re.compile(
            r"(--?(?:password|passwd|token|secret|api[_-]?key|auth-cred|proxy-cred|auth)"
            r"[\s=]+)(?!\[REDACTED\])\S+",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    # Generic catch-all for credential-bearing long flags the specific rule above
    # misses (--api-token, --client-secret, --access-token). "auth" is excluded so
    # --author is not matched; the value must not start with '-' (not the next flag).
    (
        re.compile(
            r"(--[a-z0-9-]*(?:password|passwd|secret|token|api[_-]?key|apikey|credential)"
            r"[a-z0-9-]*[\s=]+)(?!\[REDACTED\])(?!-)\S+",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    # HTTP Basic auth and SMB logons: "-u user:pass", "--user user:pass", "-U user%pass".
    # A bare user name or a target URL after -u is not a credential and stays readable.
    (
        re.compile(
            r"((?:\B-u|--user)[\s=]+)(?!\[REDACTED\])(?![a-z][a-z0-9+.-]*://)[^\s:%]*[:%]\S+",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    # Scheme-less "user:password@host", as the impacket tools take it. A password may hold
    # "@", "/" and ":" itself, so it runs to the last "@" of the token; one that starts
    # with "/" is left alone, which keeps URLs and remote paths readable.
    (
        re.compile(r"(?<![\w.\-:/@$])((?:[\w.\-]+[/\\])?[\w.\-$]+):(?!\[REDACTED\])(?!/)\S+@(?=[\w\[][^\s@]*(?:\s|$))"),
        r"\1:" + _REDACTED + "@",
    ),
    # Pass-the-hash material and Kerberos keys.
    (
        re.compile(r"(--?(?:hashes|aesKey|aes-key|nthash|nt-hash)[\s=]+)(?!\[REDACTED\])\S+", re.IGNORECASE),
        r"\1" + _REDACTED,
    ),
    # Inline database password flags; preserve nmap port specifications.
    (
        re.compile(r"(?<!-)(\B-p)(?![\dUT,:\-]+(?:\s|$))(?=\S*[^\d\s,:\-])(?!\[REDACTED\])\S+"),
        r"\1" + _REDACTED,
    ),
    # Database and cache password environment variables
    (
        re.compile(
            r"\b(PGPASSWORD|MYSQL_PWD|MARIADB_PASSWORD|REDISCLI_AUTH|MONGODB_PASSWORD)="
            r"(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)",
            re.IGNORECASE,
        ),
        r"\1=" + _REDACTED,
    ),
    # Cookie flags and proxy credentials; "--cookie-jar" is a file path and stays readable.
    (
        re.compile(
            r"(--(?:cookie|proxy-user)[\s=]+)(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)",
            re.IGNORECASE,
        ),
        r"\1" + _REDACTED,
    ),
    # Any request header given with -H/--header except a short list of plainly harmless ones:
    # session and API headers come in names no list can anticipate (X-Session, X-Foo-Auth).
    (
        re.compile(
            r"((?:(?<![\w-])-[A-Za-z]{0,6}H|--header)[\s=]+['\"]?)(?!(?:Content-Type|Content-Length|Accept(?:-[A-Za-z]+)?"
            r"|User-Agent|Host|Connection|Cache-Control|Origin|Referer|X-Requested-With)\s*:)"
            r"([A-Za-z0-9_-]+\s*:)(?!\s*\[REDACTED\])(\s*)[^'\"\r\n]+",
            re.IGNORECASE,
        ),
        r"\1\2\3" + _REDACTED,
    ),
    # HTTP cookie headers
    (
        re.compile(r"((?:Set-)?Cookie\s*:\s*)(?!\[REDACTED\])[^\r\n\"']+", re.IGNORECASE),
        r"\1" + _REDACTED,
    ),
]

# Tools where a separated ``-p`` value is a password.
_CREDENTIAL_TOOLS = re.compile(
    r"\b(?:sshpass|hydra|medusa|ncrack|netexec|nxc|crackmapexec|cme|smbmap|evil-winrm"
    r"|bloodhound-python|certipy(?:-ad)?|ldapdomaindump|enum4linux(?:-ng)?)\b",
    re.IGNORECASE,
)
_SEPARATED_PASSWORD_FLAG = re.compile(r"(\B-p[\s=]+)(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)")

# Tools where a separated ``-H`` value is an NTLM hash, not an HTTP header or a host.
_HASH_TOOLS = re.compile(r"\b(?:netexec|nxc|crackmapexec|cme|evil-winrm)\b", re.IGNORECASE)
_SEPARATED_HASH_FLAG = re.compile(r"(\B-H[\s=]+)(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)")

# redis-cli uses ``-a`` for authentication.
_REDIS_TOOL = re.compile(r"\bredis-cli\b", re.IGNORECASE)
# curl takes cookies with ``-b``; for other tools ``-b`` is something else (sqlmap --banner, ldap base DN).
_CURL_TOOL = re.compile(r"\bcurl\b", re.IGNORECASE)
_CURL_COOKIE_FLAG = re.compile(r"(\B-b[\s=]+)(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)")

# ldap* tools take the bind password with ``-w``.
_LDAP_TOOL = re.compile(r"\bldap(?:search|modify|add|delete|modrdn|compare|passwd|whoami)\b", re.IGNORECASE)
_LDAP_PASSWORD_FLAG = re.compile(r"(\B-w[\s=]+)(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)")

_REDIS_AUTH_FLAG = re.compile(r"(\B-a[\s=]?)(?!\[REDACTED\])(?:\"[^\"]*\"|'[^']*'|\S+)")


def _redact_sensitive(value: str) -> str:
    """Replace likely credentials in a string with [REDACTED]."""
    for pattern, replacement in _SENSITIVE_PATTERNS:
        value = pattern.sub(replacement, value)
    if _CREDENTIAL_TOOLS.search(value):
        value = _SEPARATED_PASSWORD_FLAG.sub(r"\1" + _REDACTED, value)
    if _HASH_TOOLS.search(value):
        value = _SEPARATED_HASH_FLAG.sub(r"\1" + _REDACTED, value)
    if _REDIS_TOOL.search(value):
        value = _REDIS_AUTH_FLAG.sub(r"\1" + _REDACTED, value)
    if _CURL_TOOL.search(value):
        value = _CURL_COOKIE_FLAG.sub(r"\1" + _REDACTED, value)
    if _LDAP_TOOL.search(value):
        value = _LDAP_PASSWORD_FLAG.sub(r"\1" + _REDACTED, value)
    return value


# Script-content patterns — target inline assignments that rarely appear in CLI
# args but are common in Python/Bash/JSON script bodies. Run AFTER
# _SENSITIVE_PATTERNS so CLI-style cases stay covered.
_SCRIPT_SENSITIVE_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    # assignment or key:value form — e.g. API_KEY = "sk-xxx", token: "abc",
    # password='hunter2', os.environ["SECRET_KEY"] = "zzz"
    (
        re.compile(
            r"""
            (
                (?:(?<![a-z0-9])|['"])                      # key start, incl. DB_PASSWORD / ?access_token
                (?:api[_-]?key|apikey|access[_-]?key|secret[_-]?key|
                   auth[_-]?token|bearer[_-]?token|client[_-]?secret|
                   session[_-]?id|session[_-]?token|private[_-]?key|
                   aws[_-]?secret[_-]?access[_-]?key|aws[_-]?access[_-]?key[_-]?id|
                   github[_-]?token|openai[_-]?api[_-]?key|
                   token|passwd|passphrase|password|secret)
                ['"]?\]?                                    # optional close quote / subscript bracket
                \s*[:=]\s*                                  # assignment
            )
            (?!\[REDACTED\])                                # don't re-match a prior redaction
            (?:
                "[^"\r\n]*"                                 # double-quoted
                |'[^'\r\n]*'                                # single-quoted
                |`[^`\r\n]*`                                # backtick-quoted
                |[^\s,;)\}\]]*[^\s,;)\}\]"'`]                # bare token, minus a closing quote
            )
            """,
            re.IGNORECASE | re.VERBOSE,
        ),
        r"\1[REDACTED]",
    ),
    # Known high-entropy token formats (catches secrets outside assignments).
    (
        re.compile(
            r"""\b(
                sk-[A-Za-z0-9]{16,}                          # OpenAI
                |ghp_[A-Za-z0-9]{20,}                        # GitHub PAT
                |gho_[A-Za-z0-9]{20,}                        # GitHub OAuth
                |ghu_[A-Za-z0-9]{20,}                        # GitHub user
                |ghs_[A-Za-z0-9]{20,}                        # GitHub server
                |github_pat_[A-Za-z0-9_]{20,}                # GitHub fine-grained
                |AIza[0-9A-Za-z_\-]{20,}                     # Google API
                |xox[abprs]-[0-9A-Za-z\-]+                   # Slack
                |(?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA)[A-Z0-9]{16}  # AWS access key ID
                |eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+  # JWT
            )\b""",
            re.VERBOSE,
        ),
        "[REDACTED]",
    ),
]


def _redact_script_code(code: str) -> str:
    """Redact likely credentials from script source code.

    Runs both the CLI-style ``_SENSITIVE_PATTERNS`` and script-specific
    assignment/high-entropy-token patterns, so ``log_script_execution`` never
    persists credentials in the audit log. Callers still get a SHA256 hash and
    length of the original code for forensic correlation.
    """
    code = _redact_sensitive(code)
    for pattern, replacement in _SCRIPT_SENSITIVE_PATTERNS:
        code = pattern.sub(replacement, code)
    return code


# Logger setup


def _default_audit_log_path() -> Path:
    """Resolve the audit log outside the installed package tree."""
    configured = os.environ.get("CYBERSEC_MCP_AUDIT_LOG", "").strip()
    if configured:
        return Path(configured).expanduser()
    state_home = os.environ.get("XDG_STATE_HOME", "").strip()
    base = Path(state_home).expanduser() if state_home else Path.home() / ".local" / "state"
    return base / "cybersec-tools-mcp" / "audit.log"


_AUDIT_LOG_PATH = _default_audit_log_path()

# Sentinel that lets a host process pick audit records out of ordinary stderr.
AUDIT_STREAM_PREFIX = "@cybersec-audit@ "

# Per-session key (hex) the sandbox launcher hands this process alone. Guest
# stderr is not a trusted channel, so the host persists only mirrored records
# tagged with it (sandbox/audit-sink.mjs).
AUDIT_KEY_ENV = "CYBERSEC_MCP_AUDIT_KEY"
_AUDIT_KEY_MIN_BYTES = 32
_PR_SET_DUMPABLE = 4


def _make_undumpable() -> None:
    """Keep same-user processes out of this process's /proc environ, fd and memory.

    Popping the key from os.environ leaves the initial environment block intact,
    and a run_script child runs as the same user.
    """
    if not sys.platform.startswith("linux"):
        return
    try:
        import ctypes

        prctl = ctypes.CDLL(None, use_errno=True).prctl
        prctl.argtypes = [ctypes.c_int, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong, ctypes.c_ulong]
        prctl.restype = ctypes.c_int
        if prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            raise OSError(ctypes.get_errno(), "prctl(PR_SET_DUMPABLE) failed")
    except (ImportError, AttributeError, OSError) as exc:
        warnings.warn(f"Audit key stays readable to same-user processes: {exc}", RuntimeWarning, stacklevel=2)


def _take_stream_key() -> bytes | None:
    """Consume the mirror key so no tool or script this process spawns inherits it."""
    raw = os.environ.pop(AUDIT_KEY_ENV, "").strip()
    try:
        key = bytes.fromhex(raw)
    except ValueError:
        return None
    if len(key) < _AUDIT_KEY_MIN_BYTES:
        return None
    _make_undumpable()
    return key


# Taken at import, before anything this server runs can be spawned.
_STREAM_KEY = _take_stream_key()

_logger: logging.Logger | None = None


def _stream_audit_enabled() -> bool:
    """Whether audit records are mirrored to stderr in addition to the file sink."""
    return _protective_flag("CYBERSEC_MCP_AUDIT_STREAM")


def audit_record_tag(key: bytes, line: str) -> str:
    """HMAC-SHA256 tag the host launcher verifies before persisting a mirrored record."""
    return hmac.new(key, line.encode(), hashlib.sha256).hexdigest()


class _TaggedMirrorFormatter(logging.Formatter):
    """Format a mirrored record as ``<sentinel><tag> <record>``."""

    def __init__(self, key: bytes) -> None:
        super().__init__("%(message)s")
        self._key = key

    def format(self, record: logging.LogRecord) -> str:
        line = super().format(record)
        return f"{AUDIT_STREAM_PREFIX}{audit_record_tag(self._key, line)} {line}"


def _audit_required() -> bool:
    """Whether a missing or failing audit write must fail closed."""
    return _protective_flag("CYBERSEC_MCP_AUDIT_REQUIRED")


def _open_append_nofollow(path: str) -> int:
    """Open ``path`` for appending; a symlink planted at the path must not redirect audit records."""
    return os.open(path, os.O_WRONLY | os.O_APPEND | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)


_file_sink_warned = False


class _SecureRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler that keeps the audit log owner-only (0600).

    Permissions are applied through the open descriptor whenever the stream opens.
    fchmod remains best-effort for filesystems without POSIX mode support.
    """

    def _open(self):  # type: ignore[override]
        fd = _open_append_nofollow(self.baseFilename)
        try:
            os.fchmod(fd, 0o600)
        except (AttributeError, OSError):
            pass
        return self._builtin_open(fd, self.mode, encoding=self.encoding, errors=self.errors)

    def emit(self, record: logging.LogRecord) -> None:
        # Several server processes may append to one log. Without a shared lock each
        # rotates on its own: renames race and records are lost below the size cap.
        # Serialize the rollover check, rotation and write across processes, and
        # reopen when another process already rotated the file under this stream.
        if fcntl is None:
            super().emit(record)
            return
        try:
            lock = open(_open_append_nofollow(self.baseFilename + ".lock"), "a", encoding="utf-8")  # noqa: SIM115
        except OSError:
            super().emit(record)
            return
        with lock:
            try:
                fcntl.flock(lock, fcntl.LOCK_EX)
            except OSError:
                # Filesystems without flock (some network mounts): write unlocked, never drop.
                super().emit(record)
                return
            try:
                if self.stream is not None:
                    try:
                        rotated = os.stat(self.baseFilename).st_ino != os.fstat(self.stream.fileno()).st_ino
                    except OSError:
                        rotated = True
                    if rotated:
                        self.stream.close()
                        self.stream = None
                        try:
                            self.stream = self._open()
                        except OSError:
                            # Later handlers (mirror, syslog) must still see the record.
                            self.handleError(record)
                            return
                super().emit(record)
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def handleError(self, record: logging.LogRecord) -> None:
        # Default logging swallows a write failure (disk full, etc.). When audit
        # logging is required, re-raise so the call fails closed at runtime, not
        # only at startup; otherwise keep the best-effort default.
        if _audit_required():
            raise
        global _file_sink_warned
        if not _file_sink_warned:
            _file_sink_warned = True
            warnings.warn(f"Audit file write failed: {sys.exc_info()[1]}", RuntimeWarning, stacklevel=2)
        super().handleError(record)


# A second copy of every record, in the system log. The account that runs the tools
# can add entries there but cannot rewrite or remove them, so the copy survives a
# compromise of that account's own files. A sandboxed server leaves this to the host
# launcher: the variable is not passed into the VM.
AUDIT_FORWARD_ENV = "CYBERSEC_MCP_AUDIT_FORWARD"
AUDIT_FORWARD_TAG = "cybersec-mcp-audit"
_SYSLOG_SOCKETS = ("/dev/log", "/var/run/syslog")


def _audit_forward_target() -> str:
    value = os.environ.get(AUDIT_FORWARD_ENV, "").strip().lower()
    if value in {"", "0", "off", "none"}:
        return ""
    if value != "syslog":
        # A misspelt value must not leave the operator believing a copy is kept.
        raise RuntimeError(f"{AUDIT_FORWARD_ENV}={value!r} is not supported; use 'syslog' or leave it unset")
    return value


class _ForwardingSysLogHandler(logging.handlers.SysLogHandler):
    def handleError(self, record: logging.LogRecord) -> None:
        if _audit_required():
            raise
        super().handleError(record)


def _probe_syslog_socket(path: str) -> None:
    """Raise OSError unless something accepts syslog messages at *path*."""
    last: OSError | None = None
    for kind in (socket.SOCK_DGRAM, socket.SOCK_STREAM):
        probe = socket.socket(socket.AF_UNIX, kind)
        try:
            probe.connect(path)
            return
        except OSError as exc:
            last = exc
        finally:
            probe.close()
    raise last if last is not None else OSError("no syslog socket")


def _syslog_forwarder() -> logging.Handler | None:
    """A handler for the local syslog socket, or None when forwarding is off or unavailable."""
    if not _audit_forward_target():
        return None
    socket_path = next((path for path in _SYSLOG_SOCKETS if os.path.exists(path)), _SYSLOG_SOCKETS[0])
    try:
        # SysLogHandler ignores a socket it cannot reach, at creation and on every write.
        _probe_syslog_socket(socket_path)
        handler = _ForwardingSysLogHandler(address=socket_path, facility=logging.handlers.SysLogHandler.LOG_AUTH)
    except OSError as exc:
        message = f"Audit forwarding to the system log is unavailable at {socket_path}: {exc}"
        if _audit_required():
            raise RuntimeError(message) from exc
        warnings.warn(message, RuntimeWarning, stacklevel=3)
        return None
    handler.ident = f"{AUDIT_FORWARD_TAG}: "
    handler.setFormatter(logging.Formatter("%(message)s"))
    return handler


def get_audit_logger() -> logging.Logger:
    """Return (and lazily configure) the audit logger.

    Uses a RotatingFileHandler (max 5 MB per file, 3 backups). If file
    logging is unavailable, a warning is emitted and sanitized audit events go
    to stderr. Set ``CYBERSEC_MCP_AUDIT_REQUIRED=1`` to fail startup instead.
    """
    global _logger
    if _logger is not None:
        return _logger

    _logger = logging.getLogger("cybersec_mcp.audit")
    _logger.setLevel(logging.DEBUG)
    _logger.propagate = False

    try:
        parent = _AUDIT_LOG_PATH.parent
        created = not parent.exists()
        parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        # A configured log may live in a shared directory such as $HOME; tighten only
        # a directory this logger created or the default state directory.
        if created or not os.environ.get("CYBERSEC_MCP_AUDIT_LOG", "").strip():
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass
        handler: logging.Handler = _SecureRotatingFileHandler(
            _AUDIT_LOG_PATH,
            maxBytes=5 * 1024 * 1024,
            backupCount=3,
            encoding="utf-8",
        )
    except OSError as exc:
        message = f"Audit file logging unavailable at {_AUDIT_LOG_PATH}: {exc}"
        if _audit_required():
            _logger = None
            raise RuntimeError(message) from exc
        warnings.warn(message + "; audit events will be written to stderr", RuntimeWarning, stacklevel=2)
        handler = logging.StreamHandler(sys.stderr)

    handler.setFormatter(logging.Formatter("%(message)s"))
    _logger.addHandler(handler)

    try:
        forwarder = _syslog_forwarder()
    except RuntimeError:
        _logger.removeHandler(handler)
        handler.close()
        _logger = None
        raise
    if forwarder is not None:
        _logger.addHandler(forwarder)

    # A sandboxed server's file sink lives inside the VM and dies with it. The
    # prefixed stderr mirror is how the host launcher keeps the durable copy.
    # FileHandler, not StreamHandler: the rotating file handler subclasses
    # StreamHandler, while the stderr fallback must not be mirrored onto itself.
    if _stream_audit_enabled() and isinstance(handler, logging.FileHandler):
        if _STREAM_KEY is None:
            # The host refuses untagged records, so mirroring them would only add noise.
            warnings.warn(
                f"CYBERSEC_MCP_AUDIT_STREAM is set but {AUDIT_KEY_ENV} is missing or invalid; "
                "audit records are not mirrored to stderr",
                RuntimeWarning,
                stacklevel=2,
            )
        else:
            mirror = logging.StreamHandler(sys.stderr)
            mirror.setFormatter(_TaggedMirrorFormatter(_STREAM_KEY))
            _logger.addHandler(mirror)

    return _logger


# Hash chain. Each record carries the SHA256 of this process's previous record,
# so editing or dropping a record inside a chain is detectable
# (scripts/verify_audit_chain.py). Chains are per process because several
# sessions may append to one log; truncating a chain's tail is not detected.
CHAIN_GENESIS = "0" * 64

_chain_id = uuid.uuid4().hex
_chain_prev = CHAIN_GENESIS
_chain_seq = 0
_chain_lock = threading.Lock()


def chain_link(previous: str, line: str) -> str:
    """Return the chain value a record's serialized line hands to the next one."""
    return hashlib.sha256(f"{previous}{line}".encode()).hexdigest()


# Free-form values (tool args, error text) are capped so a record stays far below the
# sandbox sink's 1 MiB line limit; the SHA256 still correlates the full value.
_MAX_FIELD_CHARS = 8192


def _bound_strings(value: Any) -> Any:
    if isinstance(value, str):
        if len(value) <= _MAX_FIELD_CHARS:
            return value
        digest = hashlib.sha256(value.encode("utf-8", errors="replace")).hexdigest()
        return f"{value[:1024]} [TRUNCATED {len(value)} chars sha256={digest}]"
    if isinstance(value, dict):
        return {key: _bound_strings(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_bound_strings(item) for item in value]
    return value


def _log(level: int, entry: dict[str, Any]) -> None:
    """Write a JSON audit entry; fail only when required audit setup fails."""
    global _chain_prev, _chain_seq
    entry = _bound_strings(entry)
    try:
        # The lock keeps the emitted order and the chain order identical.
        with _chain_lock:
            _chain_seq += 1
            entry["chain"] = _chain_id
            entry["seq"] = _chain_seq
            entry["prev"] = _chain_prev
            # ASCII escapes: a lone surrogate from client input cannot be UTF-8 encoded.
            line = json.dumps(entry)
            _chain_prev = chain_link(entry["prev"], line)
            get_audit_logger().log(level, line)
    except OSError as exc:
        if _audit_required():
            raise RuntimeError(f"Audit write failed and CYBERSEC_MCP_AUDIT_REQUIRED=1: {exc}") from exc


def _ts() -> str:
    """ISO 8601 UTC timestamp."""
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def log_server_start() -> None:
    """Log server startup with environment/config state."""
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "server_start",
            "allow_scripts": os.environ.get("CYBERSEC_MCP_ALLOW_SCRIPTS", "0").strip(),
            "allow_external": os.environ.get("CYBERSEC_MCP_ALLOW_EXTERNAL", "0").strip(),
            "allow_usbkill": os.environ.get("CYBERSEC_MCP_ALLOW_USBKILL", "0").strip(),
            "allow_nipe": os.environ.get("CYBERSEC_MCP_ALLOW_NIPE", "0").strip(),
            # Which isolation the launcher reported: 'kata' (VM), 'local' (host),
            # or 'unknown' when started without scripts/mcp-launch.sh.
            "sandbox": os.environ.get("CYBERSEC_SANDBOX_MODE", "").strip() or "unknown",
            # The network scope the launcher loaded into the sandbox, as it described it.
            "scope": os.environ.get("CYBERSEC_SANDBOX_SCOPE", "").strip() or "none",
            # Host mode only: whether tools start inside bubblewrap (CYBERSEC_LOCAL_SANDBOX).
            "local_sandbox": "bwrap" if _local_sandbox_enabled() else "off",
            "venvs_dir": os.environ.get("CYBERSEC_MCP_VENVS_DIR", "~/.ctf-venvs"),
            "pid": os.getpid(),
        },
    )


# MCP tool call tracking


def redact_credentials(text: str) -> str:
    """Redact likely credentials from free text such as tool output."""
    return _redact_script_code(text)


def _redact_steps(steps: Any) -> Any:
    """Redact credentials from a pipeline ``steps`` value for logging.

    Pipeline arguments use the same redaction as standalone tool arguments.
    Unexpected input shapes are returned unchanged.
    """
    if not isinstance(steps, list):
        return steps
    redacted = []
    for s in steps:
        if isinstance(s, dict):
            s = dict(s)
            if "args" in s:
                s["args"] = _redact_script_code(str(s["args"]))
            redacted.append(s)
        else:
            redacted.append(s)
    return redacted


def log_tool_call(tool_name: str, params: dict[str, Any]) -> str:
    """Log an incoming MCP tool invocation. Returns a call_id for correlation."""
    call_id = f"{time.monotonic_ns()}"
    safe_params = {}
    for k, v in params.items():
        if k == "code":
            # The script body is not persisted (it can carry secrets that
            # best-effort redaction may miss, CWE-312); log_script_execution
            # records an irreversible SHA256 + length for correlation instead.
            safe_params[k] = "[OMITTED]"
        elif k in ("args", "command"):
            # Use the full script-code redactor (not the weaker CLI-only one) so
            # assignment-form secrets ("--data client_secret=...", "-e API_KEY=...")
            # are covered here exactly as they are in log_execution/log_blocked.
            safe_params[k] = _redact_script_code(str(v))
        elif k == "steps":
            # Pipeline step dicts can carry credentials in their nested args —
            # they aren't reachable via the code/args/command branches above.
            safe_params[k] = _redact_steps(v)
        elif isinstance(v, str):
            safe_params[k] = _redact_script_code(v)
        else:
            safe_params[k] = v
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "tool_call",
            "call_id": call_id,
            "tool": tool_name,
            "params": safe_params,
        },
    )
    return call_id


def log_tool_result(
    tool_name: str,
    call_id: str,
    success: bool,
    duration_ms: float,
    error: str = "",
    summary: str = "",
) -> None:
    """Log the result of an MCP tool invocation."""
    entry: dict[str, Any] = {
        "ts": _ts(),
        "event": "tool_result",
        "call_id": call_id,
        "tool": tool_name,
        "success": success,
        "duration_ms": round(duration_ms, 1),
    }
    # error/summary are free-text (often an exception string), so they can pick
    # up a credential or a sensitive path that a tool surfaced. Redact both
    # before they reach the audit log, same as args/command elsewhere.
    if error:
        entry["error"] = _redact_script_code(error)
    if summary:
        entry["summary"] = _redact_script_code(summary)
    _log(logging.INFO, entry)


def log_validation(
    tool_name: str,
    step: str,
    passed: bool,
    detail: str = "",
) -> None:
    """Log a validation step (resolved binary, args sanitized, policy checked)."""
    entry: dict[str, Any] = {
        "ts": _ts(),
        "event": "validation",
        "tool": tool_name,
        "step": step,
        "passed": passed,
    }
    if detail:
        entry["detail"] = _redact_script_code(detail)
    _log(logging.DEBUG, entry)


# Execution events (tool, script, pipeline)


def log_blocked(
    tool_name: str,
    args: str,
    reason: str,
    host: str = "localhost",
    remote: bool = False,
) -> None:
    """Write a single JSON audit line for a blocked tool execution."""
    _log(
        logging.WARNING,
        {
            "ts": _ts(),
            "event": "blocked",
            "tool": tool_name,
            "args": _redact_script_code(args),
            "host": host,
            "remote": remote,
            "reason": _redact_script_code(reason),
        },
    )


OUTCOMES = frozenset({"ok", "timeout", "cancelled", "error"})


def _outcome(value: str) -> str:
    return value if value in OUTCOMES else "error"


def log_execution(
    tool_name: str,
    args: str,
    host: str = "localhost",
    exit_code: int = 0,
    command: str = "",
    remote: bool = False,
    duration_ms: float = 0,
    stdout_len: int = 0,
    stderr_len: int = 0,
    truncated: bool = False,
    outcome: str = "ok",
) -> None:
    """Write a single JSON audit line for a tool execution.

    ``outcome`` is ok (the process ran to completion, whatever its exit code), timeout,
    cancelled (the client went away) or error (it could not be started or reached).
    """
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "execution",
            "tool": tool_name,
            "args": _redact_script_code(args),
            "host": host,
            "remote": remote,
            "command": _redact_script_code(command),
            "exit_code": exit_code,
            "outcome": _outcome(outcome),
            "duration_ms": round(duration_ms, 1),
            "stdout_bytes": stdout_len,
            "stderr_bytes": stderr_len,
            "truncated": truncated,
        },
    )


def log_script_execution(
    language: str,
    code: str,
    script_file: str = "",
    working_dir: str = "",
    venv: str = "",
) -> None:
    """Write a single JSON audit line for a script execution (BEFORE running).

    The script body is NOT persisted to the log. Free-form script content can
    carry secrets that best-effort redaction may miss (CWE-312), so instead of
    the body we record an irreversible SHA256 of the *original* code plus its
    byte length — enough to correlate an incident against an exact script body
    (e.g. one saved under ``manual_scripts/`` or the ``script_file``) without
    keeping any cleartext on disk.
    """
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "script",
            "language": language,
            "code": "[OMITTED]",
            "code_sha256": hashlib.sha256(code.encode("utf-8")).hexdigest(),
            "code_len": len(code),
            "script_file": script_file,
            "working_dir": working_dir,
            "venv": venv,
        },
    )


def log_script_result(
    language: str,
    exit_code: int,
    duration_ms: float,
    script_file: str = "",
    stdout_len: int = 0,
    stderr_len: int = 0,
    truncated: bool = False,
    outcome: str = "ok",
) -> None:
    """Log script execution result (AFTER running); ``outcome`` as for log_execution."""
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "script_result",
            "language": language,
            "exit_code": exit_code,
            "outcome": _outcome(outcome),
            "duration_ms": round(duration_ms, 1),
            "script_file": script_file,
            "stdout_bytes": stdout_len,
            "stderr_bytes": stderr_len,
            "truncated": truncated,
        },
    )


# Pipeline step tracking


def log_pipeline_start(steps: list[dict], timeout: int) -> str:
    """Log pipeline start. Returns pipeline_id for correlation."""
    pipeline_id = f"pipe_{time.monotonic_ns()}"
    # Redact each step's args — this runs BEFORE execution-time sanitization, so
    # without it bearer tokens / "-u user:pass" in pipeline steps would persist
    # in cleartext, bypassing the redaction layer for run_pipeline.
    step_summary = [f"{s.get('tool', '?')}({_redact_script_code(str(s.get('args', '')))})" for s in steps]
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "pipeline_start",
            "pipeline_id": pipeline_id,
            "steps": step_summary,
            "step_count": len(steps),
            "timeout": timeout,
        },
    )
    return pipeline_id


def log_pipeline_step(
    pipeline_id: str,
    step_num: int,
    tool: str,
    exit_code: int,
    duration_ms: float,
    output_bytes: int = 0,
) -> None:
    """Log individual pipeline step completion."""
    _log(
        logging.DEBUG,
        {
            "ts": _ts(),
            "event": "pipeline_step",
            "pipeline_id": pipeline_id,
            "step": step_num,
            "tool": tool,
            "exit_code": exit_code,
            "duration_ms": round(duration_ms, 1),
            "output_bytes": output_bytes,
        },
    )


def log_pipeline_result(
    pipeline_id: str,
    exit_code: int,
    duration_ms: float,
    step_count: int,
    truncated: bool = False,
    outcome: str = "ok",
) -> None:
    """Log pipeline final result; ``outcome`` as for log_execution."""
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "pipeline_result",
            "pipeline_id": pipeline_id,
            "exit_code": exit_code,
            "outcome": _outcome(outcome),
            "duration_ms": round(duration_ms, 1),
            "step_count": step_count,
            "truncated": truncated,
        },
    )


def log_rate_limit(action: str, current: int, max_val: int) -> None:
    """Log rate limiter events (acquire, exceeded)."""
    _log(
        logging.DEBUG,
        {
            "ts": _ts(),
            "event": "rate_limit",
            "action": action,
            "current": current,
            "max": max_val,
        },
    )


def log_dns(
    hostname: str,
    resolved: bool,
    ip: str = "",
    safe: bool = True,
    duration_ms: float = 0,
    error: str = "",
) -> None:
    """Log DNS resolution attempts during target validation."""
    entry: dict[str, Any] = {
        "ts": _ts(),
        "event": "dns",
        "hostname": hostname,
        "resolved": resolved,
        "duration_ms": round(duration_ms, 1),
    }
    if ip:
        entry["ip"] = ip
    if resolved:
        entry["safe"] = safe
    if error:
        entry["error"] = _redact_script_code(error)
    _log(logging.DEBUG, entry)


# Remote host management


def log_remote_op(action: str, host: str = "", detail: str = "") -> None:
    """Log remote host management operations (add, remove, test)."""
    _log(
        logging.INFO,
        {
            "ts": _ts(),
            "event": "remote_op",
            "action": action,
            "host": host,
            "detail": _redact_script_code(detail),
        },
    )
