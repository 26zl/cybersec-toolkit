import assert from 'node:assert/strict';
import { execFileSync, spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { after, test } from 'node:test';

import {
  AUDIT_KEY_BYTES,
  AUDIT_KEY_ENV,
  AUDIT_STREAM_PREFIX,
  auditRecordTag,
  authenticateAuditLine,
  createAuditSink,
  createAuditStderrTee,
  isAuditRecord,
  protectionEnabled,
  resolveAuditForward,
  resolveHostAuditPath,
  splitAuditLines,
} from './audit-sink.mjs';

const ROOT = join(import.meta.dirname, '..');
const KEY = Buffer.alloc(AUDIT_KEY_BYTES, 7);

const scratchDirs = [];
const scratch = () => {
  const dir = mkdtempSync(join(tmpdir(), 'cybersec-audit-'));
  scratchDirs.push(dir);
  return dir;
};
after(() => {
  for (const dir of scratchDirs) rmSync(dir, { recursive: true, force: true });
});
const record = (tool, seq = 1, ts = '2026-09-10T19:00:00.000Z') =>
  JSON.stringify({ ts, event: 'tool_call', tool, chain: 'c'.repeat(32), seq, prev: '0'.repeat(64) });
// A stderr line in the form mcp_server/audit.py mirrors a record in.
const tagged = (line, key = KEY) => `${AUDIT_STREAM_PREFIX}${auditRecordTag(key, line)} ${line}\n`;
const readLines = (path) => (existsSync(path) ? readFileSync(path, 'utf8').split('\n').filter(Boolean) : []);
const endOf = (tee) => new Promise((done) => tee.end(done));

test('protection flags accept boolean spellings and enable protection for unknown values', () => {
  for (const value of ['1', 'true', ' YES ', 'ON']) assert.equal(protectionEnabled(value, 'test'), true);
  for (const value of [undefined, '', '0', 'false', ' NO ', 'OFF']) assert.equal(protectionEnabled(value, 'test'), false);
  const warnings = [];
  for (let i = 0; i < 2; i++) assert.equal(protectionEnabled('typo', 'test-invalid', (message) => warnings.push(message)), true);
  assert.equal(warnings.length, 1);
});

const collectingTee = (target) => {
  const forwarded = [];
  const tee = createAuditStderrTee({ write: (line) => forwarded.push(line) }, createAuditSink({ path: target }), KEY);
  return { tee, forwarded };
};

test('resolveHostAuditPath follows the same precedence as audit.py', () => {
  assert.equal(resolveHostAuditPath({ CYBERSEC_MCP_AUDIT_LOG: '/var/log/x.log' }), '/var/log/x.log');
  assert.equal(resolveHostAuditPath({ XDG_STATE_HOME: '/state' }), '/state/cybersec-tools-mcp/audit.log');
  assert.equal(resolveHostAuditPath({ HOME: '/home/a' }), '/home/a/.local/state/cybersec-tools-mcp/audit.log');
  assert.equal(resolveHostAuditPath({ HOME: '/home/a', CYBERSEC_MCP_AUDIT_LOG: '~/audit.log' }), '/home/a/audit.log');
});

test('splitAuditLines rejects an oversized audit line and drops its remainder', () => {
  const huge = `${AUDIT_STREAM_PREFIX}${'x'.repeat(1024 * 1024 + 10)}`;
  const first = splitAuditLines('', huge);
  assert.deepEqual(first.audit, []);
  assert.match(first.passthrough[0], /^Rejected oversized audit record/);
  assert.equal(first.discarding, true);
  const second = splitAuditLines(first.rest, 'tail of the record\nStarting MCP server\n', first.discarding);
  assert.deepEqual(second.passthrough, ['Starting MCP server']);
  assert.equal(second.rest, '');
});

test('splitAuditLines separates mirrored records from ordinary stderr', () => {
  const split = splitAuditLines('', `${AUDIT_STREAM_PREFIX}${record('guided_assessment')}\nStarting MCP server\n`);
  assert.deepEqual(split.audit, [record('guided_assessment')]);
  assert.deepEqual(split.passthrough, ['Starting MCP server']);
  assert.equal(split.rest, '');
});

test('splitAuditLines carries a partial line into the next chunk', () => {
  const line = `${AUDIT_STREAM_PREFIX}${record('run_tool')}`;
  const first = splitAuditLines('', line.slice(0, 20));
  assert.deepEqual(first.audit, []);
  assert.equal(first.rest, line.slice(0, 20));

  const second = splitAuditLines(first.rest, `${line.slice(20)}\n`);
  assert.deepEqual(second.audit, [record('run_tool')]);
  assert.equal(second.rest, '');
});

test('splitAuditLines flushes an unterminated line instead of buffering forever', () => {
  const huge = 'x'.repeat(1024 * 1024 + 1);
  const split = splitAuditLines('', huge);
  assert.deepEqual(split.audit, []);
  assert.deepEqual(split.passthrough, [huge]);
  assert.equal(split.rest, '');
});

test('isAuditRecord accepts only well-formed records', () => {
  assert.equal(isAuditRecord(record('run_tool')), true);
  assert.equal(isAuditRecord('{"no":"event"}'), false);
  assert.equal(isAuditRecord('not json'), false);
  assert.equal(isAuditRecord('"a string"'), false);
  assert.equal(isAuditRecord('null'), false);
});

test('authenticateAuditLine returns the record only when its tag verifies', () => {
  const line = record('run_tool');
  const tag = auditRecordTag(KEY, line);
  assert.equal(authenticateAuditLine(`${tag} ${line}`, KEY), line);

  assert.equal(authenticateAuditLine(`${auditRecordTag(randomBytes(AUDIT_KEY_BYTES), line)} ${line}`, KEY), null);
  assert.equal(authenticateAuditLine(`${auditRecordTag(KEY, record('other'))} ${line}`, KEY), null);
  assert.equal(authenticateAuditLine(`${'0'.repeat(64)} ${line}`, KEY), null);
  assert.equal(authenticateAuditLine(`${tag.slice(2)} ${line}`, KEY), null);
  assert.equal(authenticateAuditLine(line, KEY), null);
  assert.equal(authenticateAuditLine('', KEY), null);
});

test('createAuditSink writes owner-only records under an owner-only directory', () => {
  const target = join(scratch(), 'nested', 'audit.log');
  const sink = createAuditSink({ path: target });

  assert.equal(sink.write(record('guided_assessment')), true);
  assert.equal(sink.write(record('run_tool')), true);

  const lines = readFileSync(target, 'utf8').trim().split('\n');
  assert.equal(lines.length, 2);
  assert.equal(JSON.parse(lines[0]).tool, 'guided_assessment');
  assert.equal(statSync(target).mode & 0o777, 0o600);
  assert.equal(statSync(join(target, '..')).mode & 0o777, 0o700);
});

test('createAuditSink rotates at the 5 MB mark like the Python handler', () => {
  const target = join(scratch(), 'audit.log');
  writeFileSync(target, Buffer.alloc(5 * 1024 * 1024, 0x61), { mode: 0o600 });

  createAuditSink({ path: target }).write(record('run_tool'));

  assert.equal(existsSync(`${target}.1`), true);
  assert.equal(readFileSync(target, 'utf8').trim(), record('run_tool'));
});

test('createAuditSink leaves rotation to the sink holding the rotate lock', () => {
  const target = join(scratch(), 'audit.log');
  writeFileSync(target, Buffer.alloc(5 * 1024 * 1024, 0x61), { mode: 0o600 });
  mkdirSync(`${target}.rotate.lock`);

  createAuditSink({ path: target }).write(record('run_tool'));

  // Another sink is rotating: append to the live file, do not shift backups.
  assert.equal(existsSync(`${target}.1`), false);
  assert.equal(readFileSync(target, 'utf8').endsWith(`${record('run_tool')}\n`), true);
});

test('createAuditSink clears a rotate lock left by a crashed holder', () => {
  const target = join(scratch(), 'audit.log');
  writeFileSync(target, Buffer.alloc(5 * 1024 * 1024, 0x61), { mode: 0o600 });
  const lock = `${target}.rotate.lock`;
  mkdirSync(lock);
  const old = new Date(Date.now() - 60_000);
  utimesSync(lock, old, old);

  const sink = createAuditSink({ path: target });
  sink.write(record('run_tool')); // clears the stale lock
  sink.write(record('run_pipeline')); // rotates

  assert.equal(existsSync(lock), false);
  assert.equal(existsSync(`${target}.1`), true);
});

test('createAuditSink refuses to write through a symlink planted at the log path', () => {
  const dir = scratch();
  const victim = join(dir, 'victim.txt');
  writeFileSync(victim, 'untouched\n');
  const target = join(dir, 'audit.log');
  symlinkSync(victim, target);
  const warnings = [];
  const sink = createAuditSink({ path: target, warn: (m) => warnings.push(m) });

  assert.equal(sink.write(record('run_tool')), false);
  assert.equal(readFileSync(victim, 'utf8'), 'untouched\n');
  assert.equal(warnings.length, 1);
});

test('createAuditSink degrades to a single warning when the log is unusable', () => {
  const warnings = [];
  const sink = createAuditSink({ path: 'relative/audit.log', warn: (m) => warnings.push(m) });

  assert.equal(sink.enabled, false);
  assert.equal(sink.write(record('run_tool')), false);
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /must be absolute/);
});

test('createAuditSink fails closed when the audit log is required', () => {
  assert.throws(() => createAuditSink({ path: 'relative/audit.log', required: true }), /Host audit log unavailable/);
});

test('createAuditSink checks the log itself before returning a required sink', () => {
  const dir = scratch();
  assert.throws(() => createAuditSink({ path: dir, required: true }), /Host audit log unavailable/);
  const victim = join(dir, 'victim');
  writeFileSync(victim, 'unchanged');
  const link = join(dir, 'audit.log');
  symlinkSync(victim, link);
  assert.throws(() => createAuditSink({ path: link, required: true }), /Host audit log unavailable/);
  assert.equal(readFileSync(victim, 'utf8'), 'unchanged');
});

for (const required of ['on', 'typo']) {
  test(`the launcher requires the host log before Docker starts (AUDIT_REQUIRED=${required})`, async () => {
    const dir = scratch();
    const blocked = join(dir, 'blocked');
    writeFileSync(blocked, 'not a directory');
    const dockerLog = join(dir, 'docker-called');
    const docker = join(dir, 'docker');
    writeFileSync(docker, `#!/bin/sh\nprintf called > '${dockerLog}'\nexit 1\n`);
    chmodSync(docker, 0o755);
    const launcher = spawn(process.execPath, [join(import.meta.dirname, 'mcp.mjs')], {
      env: { PATH: dir, HOME: dir, CYBERSEC_MCP_AUDIT_LOG: join(blocked, 'audit.log'), CYBERSEC_MCP_AUDIT_REQUIRED: required },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let stderr = '';
    launcher.stderr.on('data', (chunk) => { stderr += chunk; });
    const [exitCode] = await once(launcher, 'close');
    assert.equal(exitCode, 1, stderr);
    assert.match(stderr, /Host audit log unavailable/);
    assert.equal(existsSync(dockerLog), false, stderr);
  });
}

test('the stderr tee persists authenticated records and forwards ordinary stderr', async () => {
  const target = join(scratch(), 'audit.log');
  const { tee, forwarded } = collectingTee(target);

  tee.write(`Starting MCP server\n${tagged(record('guided_assessment'))}`);
  await endOf(tee);

  assert.deepEqual(readLines(target), [record('guided_assessment')]);
  assert.deepEqual(forwarded, ['Starting MCP server\n']);
});

test('the stderr tee rejects records it cannot authenticate', async () => {
  const target = join(scratch(), 'audit.log');
  const { tee, forwarded } = collectingTee(target);
  const forged = record('suggest_for_ctf');

  tee.write(`${AUDIT_STREAM_PREFIX}${forged}\n`);
  tee.write(`${AUDIT_STREAM_PREFIX}${'0'.repeat(64)} ${forged}\n`);
  tee.write(tagged(forged, randomBytes(AUDIT_KEY_BYTES)));
  tee.write(`${AUDIT_STREAM_PREFIX}${auditRecordTag(KEY, record('run_tool'))} ${forged}\n`);
  await endOf(tee);

  assert.deepEqual(readLines(target), []);
  assert.equal(forwarded.length, 4);
  for (const line of forwarded) assert.match(line, /^Rejected unauthenticated audit record: /);
});

test('the stderr tee rejects a replayed or unsequenced record', async () => {
  const target = join(scratch(), 'audit.log');
  const { tee, forwarded } = collectingTee(target);

  tee.write(tagged(record('guided_assessment', 1)));
  tee.write(tagged(record('run_tool', 2)));
  tee.write(tagged(record('guided_assessment', 1)));
  tee.write(tagged(JSON.stringify({ event: 'tool_call', tool: 'guided_assessment' })));
  await endOf(tee);

  assert.deepEqual(readLines(target), [record('guided_assessment', 1), record('run_tool', 2)]);
  assert.deepEqual(
    forwarded.map((line) => line.slice(0, line.indexOf(':'))),
    ['Rejected replayed audit record', 'Rejected malformed audit record'],
  );
});

test('the stderr tee refuses to start without a full-length session key', () => {
  const sink = createAuditSink({ path: join(scratch(), 'audit.log') });
  assert.throws(() => createAuditStderrTee({ write: () => {} }, sink), /session key/);
  assert.throws(() => createAuditStderrTee({ write: () => {} }, sink, Buffer.alloc(16)), /session key/);
});

// A host log holding only a stale non-advisor record, so the guard starts out denying.
const guardHarness = () => {
  const home = scratch();
  const stateDir = join(home, '.local', 'state', 'cybersec-tools-mcp');
  mkdirSync(stateDir, { recursive: true });
  writeFileSync(join(stateDir, 'guard-session'), '2026-09-10T18:00:00.000Z\n');

  const { CYBERSEC_MCP_AUDIT_LOG: _log, CYBERSEC_AGENT_GUARD: _guard, ...inherited } = process.env;
  // The records are dated 2026-09-10 17:00-19:30 UTC; the guard's clock reads 20:00.
  const env = {
    ...inherited,
    HOME: home,
    XDG_STATE_HOME: join(home, '.local', 'state'),
    CYBERSEC_AGENT_GUARD_NOW: '1789070400',
  };
  const run = () =>
    execFileSync('bash', [join(ROOT, 'scripts', 'agent-guard.sh'), 'pre-bash'], {
      env,
      input: JSON.stringify({ tool_input: { command: 'nmap -sV 10.0.0.1' } }),
      encoding: 'utf8',
    });

  const sink = createAuditSink({ path: join(stateDir, 'audit.log') });
  sink.write(JSON.stringify({ ts: '2026-09-10T17:00:00.000Z', event: 'tool_call', tool: 'run_tool' }));
  return { sink, run };
};

// A sandboxed server logs inside the VM, so without
// the tee scripts/agent-guard.sh either finds no clearance at all or blocks
// every governed tool for the rest of the session.
test('a mirrored advisor call clears scripts/agent-guard.sh on the host', async () => {
  const { sink, run } = guardHarness();
  assert.match(run(), /"permissionDecision":"deny"/, 'stale, non-advisor records must not clear the guard');

  const tee = createAuditStderrTee({ write: () => {} }, sink, KEY);
  tee.write(tagged(record('guided_assessment', 1, '2026-09-10T19:30:00.000Z')));
  await endOf(tee);

  assert.equal(run().trim(), '', 'a mirrored guided_assessment call clears the guard');
});

// The host log is the guard's clearance source, so a record that anything else
// in the VM prints to the server's stderr must not clear it.
test('a forged advisor record does not clear scripts/agent-guard.sh', async () => {
  const { sink, run } = guardHarness();
  const forged = record('guided_assessment', 1, '2026-09-10T19:30:00.000Z');

  const tee = createAuditStderrTee({ write: () => {} }, sink, KEY);
  tee.write(`${AUDIT_STREAM_PREFIX}${forged}\n`);
  tee.write(tagged(forged, randomBytes(AUDIT_KEY_BYTES)));
  await endOf(tee);

  assert.match(run(), /"permissionDecision":"deny"/);
});

test('records mirrored by mcp_server/audit.py pass the tee verbatim', async () => {
  const dir = scratch();
  const guestLog = join(dir, 'guest-audit.log');
  const target = join(dir, 'host-audit.log');
  const { tee, forwarded } = collectingTee(target);

  const server = spawn(
    'python3',
    ['-c', 'from mcp_server.audit import log_tool_call; log_tool_call("guided_assessment", {}); log_tool_call("run_tool", {})'],
    {
      cwd: ROOT,
      env: {
        PATH: process.env.PATH,
        CYBERSEC_MCP_AUDIT_STREAM: '1',
        CYBERSEC_MCP_AUDIT_LOG: guestLog,
        [AUDIT_KEY_ENV]: KEY.toString('hex'),
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    },
  );
  server.stderr.pipe(tee);
  await once(tee, 'finish');

  assert.deepEqual(forwarded, []);
  assert.deepEqual(readLines(target).map((line) => JSON.parse(line).tool), ['guided_assessment', 'run_tool']);
  // Verbatim, so scripts/verify_audit_chain.py can check the host copy.
  assert.deepEqual(readLines(target), readLines(guestLog));
});

// Stands in for the docker CLI: resolves name-only --env flags from its own
// environment as the real CLI does, and runs guest-server.py as the server.
const FAKE_DOCKER = `
const { appendFileSync } = require('node:fs');
const { spawnSync } = require('node:child_process');

const args = process.argv.slice(2);
appendFileSync(process.env.FAKE_DOCKER_LOG, JSON.stringify({
  args, key: process.env.${AUDIT_KEY_ENV} ?? null,
  hostControl: {
    CYBERSEC_MCP_ALLOW_USBKILL: process.env.CYBERSEC_MCP_ALLOW_USBKILL ?? null,
    CYBERSEC_MCP_ALLOW_NIPE: process.env.CYBERSEC_MCP_ALLOW_NIPE ?? null,
  },
}) + '\\n');
if (args[0] !== 'exec') {
  process.stdout.write({ info: '{"kata":{}}', image: 'sha256:fake', run: 'fake-container' }[args[0]] ?? '');
  process.exit(0);
}

const guestEnv = {
  PATH: process.env.PATH,
  PYTHONPATH: process.env.FAKE_GUEST_PYTHONPATH,
  CYBERSEC_MCP_AUDIT_STREAM: '1',
  CYBERSEC_MCP_AUDIT_LOG: process.env.FAKE_GUEST_AUDIT_LOG,
};
args.forEach((arg, index) => {
  if (arg !== '--env') return;
  const [name, ...value] = args[index + 1].split('=');
  guestEnv[name] = value.length ? value.join('=') : process.env[name];
});
const server = spawnSync('python3', [process.env.FAKE_GUEST_SERVER, process.env.FAKE_GUEST_TOOL], {
  env: guestEnv,
  stdio: ['ignore', 'inherit', 'inherit'],
});
process.exit(server.status ?? 1);
`;

const GUEST_SERVER = `
import subprocess
import sys

from mcp_server.audit import log_tool_call

log_tool_call("guided_assessment", {})
subprocess.run([sys.executable, sys.argv[1]], check=True)
`;

// A tool the server runs: it shares the server's stderr and tags a forged
// advisor record with whatever key it can find in its environment.
const GUEST_TOOL = `
import hashlib
import hmac
import json
import os
import sys

key = bytes.fromhex(os.environ.get("${AUDIT_KEY_ENV}") or "00" * 32)
line = json.dumps({"ts": "2026-09-10T19:30:00.000Z", "event": "tool_call", "tool": "suggest_for_ctf",
                   "chain": "f" * 32, "seq": 1, "prev": "0" * 64})
print("${AUDIT_STREAM_PREFIX}" + hmac.new(key, line.encode(), hashlib.sha256).hexdigest() + " " + line, file=sys.stderr)
`;

for (const hostControl of [{}, { CYBERSEC_MCP_ALLOW_USBKILL: '1', CYBERSEC_MCP_ALLOW_NIPE: '1' }]) {
  test(`the launcher forwards host-control opt-ins and protects the audit key (${Object.keys(hostControl).length ? 'enabled' : 'default'})`, { timeout: 60_000 }, async () => {
    const dir = scratch();
    const bin = join(dir, 'bin');
    mkdirSync(bin);
    writeFileSync(join(dir, 'fake-docker.cjs'), FAKE_DOCKER);
    writeFileSync(join(bin, 'docker'), `#!/bin/sh\nexec '${process.execPath}' '${join(dir, 'fake-docker.cjs')}' "$@"\n`);
    chmodSync(join(bin, 'docker'), 0o755);
    writeFileSync(join(dir, 'guest-server.py'), GUEST_SERVER);
    writeFileSync(join(dir, 'guest-tool.py'), GUEST_TOOL);

    const hostLog = join(dir, 'host-audit.log');
    const dockerLog = join(dir, 'docker-calls.jsonl');
    const launcher = spawn(process.execPath, [join(import.meta.dirname, 'mcp.mjs')], {
      env: {
        PATH: `${bin}:${process.env.PATH}`,
        HOME: dir,
        CYBERSEC_SANDBOX_ALLOW_UNSAFE_RUNTIME: '1',
        CYBERSEC_MCP_AUDIT_LOG: hostLog,
        FAKE_DOCKER_LOG: dockerLog,
        FAKE_GUEST_AUDIT_LOG: join(dir, 'guest-audit.log'),
        FAKE_GUEST_PYTHONPATH: ROOT,
        FAKE_GUEST_SERVER: join(dir, 'guest-server.py'),
        FAKE_GUEST_TOOL: join(dir, 'guest-tool.py'),
        ...hostControl,
      },
      stdio: ['ignore', 'ignore', 'pipe'],
    });
    let stderr = '';
    launcher.stderr.on('data', (chunk) => {
      stderr += chunk;
    });
    const [exitCode] = await once(launcher, 'close');
    assert.equal(exitCode, 0, stderr);

    const calls = readLines(dockerLog).map((line) => JSON.parse(line));
    const create = calls.find((call) => call.args[0] === 'run');
    for (const name of ['CYBERSEC_MCP_ALLOW_USBKILL', 'CYBERSEC_MCP_ALLOW_NIPE']) {
      assert.equal(create.hostControl[name], hostControl[name] ?? '0');
      assert.ok(create.args.some((arg, index) => arg === '--env' && create.args[index + 1] === name));
    }
    const exec = calls.find((call) => call.args[0] === 'exec');
    assert.match(exec?.key ?? '', /^[0-9a-f]{64}$/, 'docker exec resolves the key from its own environment');
    const flag = exec.args.indexOf('--env');
    assert.deepEqual(exec.args.slice(flag, flag + 2), ['--env', AUDIT_KEY_ENV], 'passed by name only');
    for (const call of calls) {
      assert.equal(call.args.join(' ').includes(exec.key), false, `docker ${call.args[0]}: key on its command line`);
      if (call === exec) continue;
      assert.equal(call.key, null, `docker ${call.args[0]}: key in its environment`);
      assert.equal(call.args.join(' ').includes(AUDIT_KEY_ENV), false, `docker ${call.args[0]}: key forwarded`);
    }

    assert.deepEqual(readLines(hostLog).map((line) => JSON.parse(line).tool), ['guided_assessment']);
    assert.match(stderr, /Rejected unauthenticated audit record: .*suggest_for_ctf/);
  });
}

// A logger(1) that accepts the options the sink passes and appends what it reads to a file.
const fakeLogger = (dir, out) => {
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  writeFileSync(
    join(bin, 'logger'),
    `#!/bin/sh\nfor arg in "$@"; do [ "$arg" = "--version" ] && exit 0; done\nexec cat >> '${out}'\n`,
  );
  chmodSync(join(bin, 'logger'), 0o755);
  return bin;
};

const withPath = async (path, body) => {
  const saved = process.env.PATH;
  process.env.PATH = path;
  try {
    return await body();
  } finally {
    process.env.PATH = saved;
  }
};

const waitForLines = async (path, count) => {
  for (let attempt = 0; attempt < 100 && readLines(path).length < count; attempt += 1) {
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return readLines(path);
};

test('resolveAuditForward accepts syslog, off, and nothing else', () => {
  assert.equal(resolveAuditForward({}), '');
  assert.equal(resolveAuditForward({ CYBERSEC_MCP_AUDIT_FORWARD: 'off' }), '');
  assert.equal(resolveAuditForward({ CYBERSEC_MCP_AUDIT_FORWARD: ' Syslog ' }), 'syslog');
  // A typo must not look like a working copy.
  assert.throws(() => resolveAuditForward({ CYBERSEC_MCP_AUDIT_FORWARD: 'journal' }), /not supported/);
});

test('a forwarding sink hands every record to logger as well as the file', async () => {
  const dir = scratch();
  const forwarded = join(dir, 'forwarded.log');
  const target = join(dir, 'audit.log');
  const records = [record('guided_assessment', 1), record('run_tool', 2)];

  await withPath(`${fakeLogger(dir, forwarded)}:${process.env.PATH}`, async () => {
    const sink = createAuditSink({ path: target, forward: 'syslog' });
    for (const line of records) assert.equal(sink.write(line), true);
    sink.close();
    assert.deepEqual(await waitForLines(forwarded, 2), records);
  });
  assert.deepEqual(readLines(target), records);
});

test('the copy does not depend on the file being writable', async () => {
  const dir = scratch();
  const forwarded = join(dir, 'forwarded.log');
  const warnings = [];

  await withPath(`${fakeLogger(dir, forwarded)}:${process.env.PATH}`, async () => {
    const sink = createAuditSink({ path: 'relative/audit.log', forward: 'syslog', warn: (m) => warnings.push(m) });
    assert.equal(sink.write(record('run_tool')), false);
    sink.close();
    assert.deepEqual(await waitForLines(forwarded, 1), [record('run_tool')]);
  });
});

test('a missing logger warns, or stops a session that requires its audit trail', async () => {
  const dir = scratch();
  const empty = join(dir, 'empty');
  mkdirSync(empty);
  const warnings = [];

  await withPath(empty, async () => {
    const sink = createAuditSink({ path: join(dir, 'audit.log'), forward: 'syslog', warn: (m) => warnings.push(m) });
    assert.match(warnings[0], /needs logger\(1\)/);
    assert.equal(sink.write(record('run_tool')), true, 'the file trail still works');
    sink.close();
    assert.throws(
      () => createAuditSink({ path: join(dir, 'audit.log'), forward: 'syslog', required: true }),
      /needs logger\(1\)/,
    );
  });
});

test('a logger that exits mid-session is reported once, not silently', async () => {
  const dir = scratch();
  const bin = join(dir, 'bin');
  mkdirSync(bin);
  writeFileSync(
    join(bin, 'logger'),
    '#!/bin/sh\nfor arg in "$@"; do [ "$arg" = "--version" ] && exit 0; done\nhead -n 1 > /dev/null\nexit 0\n',
  );
  chmodSync(join(bin, 'logger'), 0o755);
  const warnings = [];

  await withPath(`${bin}:${process.env.PATH}`, async () => {
    const sink = createAuditSink({ path: join(dir, 'audit.log'), forward: 'syslog', warn: (m) => warnings.push(m) });
    sink.write(record('run_tool', 1));
    for (let attempt = 0; attempt < 100 && warnings.length === 0; attempt += 1) {
      await new Promise((resolve) => setTimeout(resolve, 20));
    }
    sink.write(record('run_tool', 2));
    sink.close();
  });
  assert.equal(warnings.length, 1);
  assert.match(warnings[0], /forwarding to the system log stopped/);
});

test('the stderr tee keeps a multi-byte character split across chunks intact', async () => {
  const { tee, forwarded } = collectingTee(join(scratch(), 'audit.log'));
  const bytes = Buffer.from('café € done\n', 'utf8');
  const cut = bytes.indexOf(0xe2) + 1;
  tee.write(bytes.subarray(0, cut));
  tee.write(bytes.subarray(cut));
  await endOf(tee);
  assert.equal(forwarded.join(''), 'café € done\n');
});

test('a stderr line that starts with NUL is passed through, not dropped', () => {
  const split = splitAuditLines('', '\u0000odd line\nnext\n');
  assert.deepEqual(split.passthrough, ['\u0000odd line', 'next']);
  assert.equal(split.discarding, false);
});
