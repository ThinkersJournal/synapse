// SPDX-License-Identifier: MIT OR Apache-2.0
// A DSH-free smoke run of the bridge against a LOOPBACK Synapse daemon, for the laptop test steps.
// It reads SYNAPSE_HOME (passed on to the `synapse` CLI) and nothing else, opens no port and touches no secret.
//
//   node smoke.mjs --role dsh-1 --allow tester@dshtest --spool <dir> [--audit <file>]
//        [--fail-inject]            inject throws once per message (simulates DSH being down)
//        [--send <to> <text...>]    use the synapse_send path once, then exit
import { mkdirSync } from 'node:fs';
import { Bridge } from './bridge.mjs';
import { Spool } from './spool.mjs';
import { SynapseCli } from './synapse-client.mjs';

const args = process.argv.slice(2);
const opt = (name) => {
  const i = args.indexOf(name);
  return i >= 0 ? args[i + 1] : undefined;
};
const role = opt('--role');
const spoolDir = opt('--spool');
if (!role || !spoolDir) {
  console.error('usage: node smoke.mjs --role <role> --spool <dir> [--allow <id>]... [--audit <file>] [--fail-inject] [--send <to> <text>]');
  process.exit(2);
}
const allowTo = args.flatMap((a, i) => (a === '--allow' ? [args[i + 1]] : []));
mkdirSync(spoolDir, { recursive: true });
const failInject = args.includes('--fail-inject');

const bridge = new Bridge({
  client: new SynapseCli({ role, bin: process.env.SYNAPSE_BIN ?? 'synapse' }),
  spool: new Spool(spoolDir),
  allowTo,
  auditFile: opt('--audit') ?? null,
  inject: async ({ text, id, from }) => {
    if (failInject) throw new Error('simulated: DSH is down');
    console.log(`--- injected (id ${id}, from ${from}) ---\n${text}\n--- end ---`);
  },
});

const sendAt = args.indexOf('--send');
if (sendAt >= 0) {
  try {
    console.log(await bridge.send({ to: args[sendAt + 1], content: args.slice(sendAt + 2).join(' ') }));
  } catch (e) {
    console.log(`REFUSED: ${e.message}`);
    process.exitCode = 1;
  }
} else {
  for (let i = 0; i < 3; i++) {
    await bridge.tick();
    await new Promise((r) => setTimeout(r, 500));
  }
  console.log(`spool still holds ${bridge.spool.pending().length} message(s)`);
}
