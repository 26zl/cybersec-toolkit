/**
 * startup-error.mjs — tell the MCP client why the server did not start.
 *
 * A launcher that exits before the server runs leaves the client with nothing
 * but a closed connection. Answering the client's initialize request with the
 * reason lets it show that reason instead. mcp.mjs imports this; mcp-launch.sh
 * runs it directly (`node startup-error.mjs <message>`) for failures that occur
 * before the sandbox dependencies are loaded, so it uses Node built-ins only.
 */

import { realpathSync } from 'node:fs';
import { createInterface } from 'node:readline';
import { fileURLToPath } from 'node:url';

// JSON-RPC internal error. -32000 is avoided: MCP clients use it for a closed connection.
export const STARTUP_ERROR_CODE = -32603;
export const INITIALIZE_WAIT_MS = 10_000;

/**
 * Answer the first JSON-RPC initialize request read from `input` with an error
 * carrying `message`. Resolves true once answered, false on end of input, on
 * timeout, or at once when `input` is a terminal rather than a client.
 */
export const answerInitialize = (input, output, message, timeoutMs = INITIALIZE_WAIT_MS) =>
  new Promise((resolve) => {
    if (input.isTTY) {
      resolve(false);
      return;
    }
    const lines = createInterface({ input, crlfDelay: Infinity });
    let settled = false;
    const finish = (answered) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      lines.close();
      resolve(answered);
    };
    const timer = setTimeout(() => finish(false), timeoutMs);
    lines.on('line', (line) => {
      let request;
      try {
        request = JSON.parse(line);
      } catch {
        return;
      }
      if (request?.method !== 'initialize' || request.id === undefined || request.id === null) return;
      const reply = { jsonrpc: '2.0', id: request.id, error: { code: STARTUP_ERROR_CODE, message } };
      output.write(`${JSON.stringify(reply)}\n`);
      finish(true);
    });
    lines.on('close', () => finish(false));
  });

const invokedDirectly = () => {
  try {
    return realpathSync(process.argv[1] ?? '') === realpathSync(fileURLToPath(import.meta.url));
  } catch {
    return false;
  }
};

if (invokedDirectly()) {
  const message = process.argv.slice(2).join(' ').trim() || 'The MCP server launcher failed; see its stderr.';
  await answerInitialize(process.stdin, process.stdout, message);
  process.stdin.destroy();
  process.exitCode = 1;
}
