// SPDX-License-Identifier: MIT OR Apache-2.0
// Runs the folder bridge as role pip: `node run.mjs [--root <dir>] [--once] [--audit <file>]`, polling every 30 s.
// Environment: SYNAPSE_BIN (the synapse CLI), and SYNAPSE_HOME / SYNAPSE_ADDR as for any client.
import { appendFileSync } from 'node:fs';
import { SynapseCli } from '../dsh-bridge/synapse-client.mjs';
import { PipBridge } from './pip-bridge.mjs';

const args = process.argv.slice(2);
const opt = (n, d) => (args.includes(n) ? args[args.indexOf(n) + 1] : d);
const root = opt('--root', 'C:/Projects/pip');
const auditFile = opt('--audit', null);
const bridge = new PipBridge({
  root,
  client: new SynapseCli({ role: 'pip', bin: process.env.SYNAPSE_BIN ?? 'synapse' }),
  audit: auditFile ? (e) => appendFileSync(auditFile, JSON.stringify(e) + '\n') : null,
});
const once = args.includes('--once');
const pass = async () => {
  try {
    await bridge.tick();
  } catch (e) {
    console.error(`pip-bridge: ${String(e.message).slice(0, 200)}`);
    process.exitCode = 1;
  }
};
await pass();
while (!once) {
  await new Promise((r) => setTimeout(r, 30_000));
  await pass();
}
