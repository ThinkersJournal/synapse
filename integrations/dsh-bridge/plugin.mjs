// SPDX-License-Identifier: MIT OR Apache-2.0
// The DSH/Strata (Cordis) glue. UNVERIFIED: written from the DSH design document and a second-hand
// description, not run against DSH. Everything that is not Cordis lives in bridge.mjs and is tested.
//
// What it must NOT do (rules of this integration): open a listening port; read, store or print the DSH
// token or any secret; give mail to the model as a turn from the human user. It reads one thing from the
// environment, SYNAPSE_HOME, and passes it to the `synapse` CLI.
import { join } from 'node:path';
import { Bridge } from './bridge.mjs';
import { Spool } from './spool.mjs';
import { SynapseCli } from './synapse-client.mjs';

export const name = 'synapse-bridge';

/**
 * config: { role, allowTo: ["lane@account", ...], spoolDir, auditFile?, pollSeconds?, synapseBin? }
 * `host` is the thin adapter to DSH: { inject({text,id,from}), registerTool({name,description,parameters,execute}) }.
 * Wiring `host` to the real DSH in-process commands is the part that still needs a DSH to run against.
 */
export function createBridge(config, host) {
  const client = new SynapseCli({ role: config.role, bin: config.synapseBin });
  const spool = new Spool(config.spoolDir ?? join(process.cwd(), 'synapse-bridge-spool'));
  const bridge = new Bridge({ client, spool, inject: (m) => host.inject(m), allowTo: config.allowTo ?? [], auditFile: config.auditFile });
  host.registerTool({
    name: 'synapse_send',
    description: 'Send a message to another Synapse agent. Only the lanes you were configured with are reachable.',
    parameters: {
      type: 'object',
      properties: { to: { type: 'string', description: 'Recipient, as role@account' }, content: { type: 'string' } },
      required: ['to', 'content'],
    },
    execute: (args) => bridge.send(args),
  });
  const every = Math.max(1, config.pollSeconds ?? 2) * 1000;
  const timer = setInterval(() => bridge.tick().catch(() => {}), every);
  return { bridge, stop: () => clearInterval(timer) };
}
