import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { join } from 'node:path';
import { PassThrough } from 'node:stream';
import { test } from 'node:test';

import { STARTUP_ERROR_CODE, answerInitialize } from './startup-error.mjs';

const collect = (stream) => {
  const chunks = [];
  stream.on('data', (chunk) => chunks.push(chunk));
  return () => Buffer.concat(chunks).toString('utf8');
};

const initialize = (id) =>
  `${JSON.stringify({ jsonrpc: '2.0', id, method: 'initialize', params: { protocolVersion: '2025-06-18' } })}\n`;

test('answerInitialize replies to the initialize request with the reason', async () => {
  const input = new PassThrough();
  const output = new PassThrough();
  const written = collect(output);
  const answered = answerInitialize(input, output, 'Rebuild it with make sandbox-image', 1000);
  input.write('not json\n');
  input.write(`${JSON.stringify({ jsonrpc: '2.0', method: 'notifications/initialized' })}\n`);
  input.write(initialize(7));
  assert.equal(await answered, true);
  const reply = JSON.parse(written().trim());
  assert.deepEqual(reply, {
    jsonrpc: '2.0',
    id: 7,
    error: { code: STARTUP_ERROR_CODE, message: 'Rebuild it with make sandbox-image' },
  });
});

test('answerInitialize writes nothing when no initialize request arrives', async () => {
  const ended = new PassThrough();
  const output = new PassThrough();
  const written = collect(output);
  const atEnd = answerInitialize(ended, output, 'reason', 1000);
  ended.end(`${JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' })}\n`);
  assert.equal(await atEnd, false);

  const silent = new PassThrough();
  assert.equal(await answerInitialize(silent, output, 'reason', 30), false);
  assert.equal(written(), '');
});

test('answerInitialize does not wait on a terminal', async () => {
  const terminal = Object.assign(new PassThrough(), { isTTY: true });
  assert.equal(await answerInitialize(terminal, new PassThrough(), 'reason', 60_000), false);
});

test('startup-error.mjs run directly answers the client and exits 1', async () => {
  const child = spawn(process.execPath, [join(import.meta.dirname, 'startup-error.mjs'), 'Install', 'sandbox', 'dependencies'], {
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  const written = collect(child.stdout);
  child.stdin.write(initialize('first'));
  const code = await new Promise((done) => child.on('close', done));
  assert.equal(code, 1);
  const reply = JSON.parse(written().trim());
  assert.equal(reply.id, 'first');
  assert.equal(reply.error.message, 'Install sandbox dependencies');
});
