// SPDX-License-Identifier: MIT OR Apache-2.0
// Against a real daemon in a temporary home. Skipped unless SYNAPSE_BIN names a `synapse` binary
// (synapsed must sit beside it). It starts and stops only the daemon it started, by the pid it recorded.
import test from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { SynapseCli } from '../synapse-client.mjs';
import { Spool } from '../spool.mjs';
import { Bridge } from '../bridge.mjs';

const bin = process.env.SYNAPSE_BIN;
test('a round trip through the real CLI: spool, ack, inject; another role sees nothing', { skip: !bin }, async () => {
  const home = mkdtempSync(join(tmpdir(), 'dshhome-'));
  const env = { ...process.env, SYNAPSE_HOME: home, SYNAPSE_ADDR: '127.0.0.1:0', SYNAPSE_REDELIVERY_GAPS: '' };
  delete env.SYNAPSE_ROLE;
  const run = (args, input) => execFileSync(bin, args, { env, input, encoding: 'utf8' });
  try {
    run(['id', 'init', '--account', 'acct']);
    writeFileSync(join(home, 'access.json'), '{"grants":[{"principal":"*","actions":["see","send"],"objects":["agent:*"]}]}');
    for (const r of ['alpha', 'beta', 'gamma']) run(['claim', '--role', r]);
    run(['send', '--role', 'alpha', '--to', 'beta'], 'hello <b>beta</b>');

    const injected = [];
    const spoolDir = mkdtempSync(join(tmpdir(), 'dshspool-'));
    const beta = new Bridge({ client: new SynapseCli({ role: 'beta', bin, env }), spool: new Spool(spoolDir), inject: async (m) => injected.push(m), allowTo: ['alpha@acct'] });
    const gamma = new Bridge({ client: new SynapseCli({ role: 'gamma', bin, env }), spool: new Spool(mkdtempSync(join(tmpdir(), 'dshspool-'))), inject: async () => assert.fail('gamma must see nothing') });
    await gamma.tick(); // negative control: another role's bridge gets nothing
    await beta.tick();
    assert.equal(injected.length, 1);
    assert.equal(injected[0].from, 'alpha@acct');
    assert.ok(injected[0].text.includes('hello &lt;b&gt;beta&lt;/b&gt;'));
    await beta.tick();
    assert.equal(injected.length, 1, 'acked, so not delivered again');

    await beta.send({ to: 'alpha@acct', content: 'reply from beta' });
    const back = JSON.parse(run(['inbox', '--role', 'alpha']).trim().split('\n')[0]);
    assert.equal(back.from, 'beta@acct');
    assert.equal(back.body, 'reply from beta');
  } finally {
    try {
      const pid = JSON.parse(readFileSync(join(home, 'synapsed.json'), 'utf8')).pid;
      process.kill(pid);
    } catch {}
  }
});
