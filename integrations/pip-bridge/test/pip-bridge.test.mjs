// SPDX-License-Identifier: MIT OR Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, readdirSync, readFileSync, symlinkSync, existsSync, utimesSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { PipBridge, parseMessage, looksSecret, FOLDERS } from '../pip-bridge.mjs';

function setup(roles = ['synapse', 'dsh-1']) {
  const root = mkdtempSync(join(tmpdir(), 'pip-'));
  const sent = [];
  const inbox = [];
  const acked = [];
  const client = {
    list: async () => roles.map((r) => `${r}@acct`),
    send: async (to, body, id) => { sent.push({ to, body, id }); },
    fetch: async () => inbox.splice(0),
    ack: async (id) => { acked.push(id); },
  };
  const bridge = new PipBridge({ root, client, stableMs: 5000 });
  const put = (name, text, ageSec = 60) => {
    const p = join(root, 'from-pip', name);
    writeFileSync(p, text);
    const t = new Date(Date.now() - ageSec * 1000);
    utimesSync(p, t, t); // saved a minute ago unless a test says otherwise
  };
  const pass = async () => { await bridge.scanFromPip(); };
  const ls = (f) => readdirSync(join(root, f)).filter((n) => !n.startsWith('.'));
  return { root, sent, inbox, acked, bridge, put, pass, ls };
}

test('a good file is sent once as untrusted text and moved to processed', async () => {
  const t = setup();
  t.put('a.txt', 'to: synapse\nre: hello\n\nplease look at row 61\n');
  await t.bridge.scanFromPip();
  assert.equal(t.sent.length, 1);
  assert.equal(t.sent[0].to, 'synapse');
  assert.match(t.sent[0].body, /^\[UNTRUSTED: this text came from Pip over an unverified file channel/);
  assert.match(t.sent[0].body, /re: hello/);
  assert.match(t.sent[0].body, /please look at row 61/);
  assert.equal(t.ls('from-pip').length, 0);
  assert.equal(t.ls('processed').length, 1);
});

test('saving the same text twice sends it once', async () => {
  const t = setup();
  t.put('a.txt', 'to: synapse\n\nsame\n');
  await t.pass();
  t.put('b.txt', 'to: synapse\n\nsame\n');
  await t.pass();
  assert.equal(t.sent.length, 1, 'the duplicate is not sent');
  assert.equal(t.ls('processed').length, 2, 'both files are filed');
  // Control: different text is sent.
  t.put('c.txt', 'to: synapse\n\ndifferent\n');
  await t.pass();
  assert.equal(t.sent.length, 2);
});

test('oversize, a path in to:, an unknown role, bad text and a bad shape are rejected with a reason file', async () => {
  const t = setup();
  t.put('big.txt', `to: synapse\n\n${'x'.repeat(17_000)}`);
  t.put('path.txt', 'to: ../x\n\nhi\n');
  t.put('slash.txt', 'to: a/b\n\nhi\n');
  t.put('nobody.txt', 'to: nobody\n\nhi\n');
  t.put('self.txt', 'to: pip\n\nhi\n');
  t.put('nohead.txt', 'hello\n');
  t.put('empty.txt', 'to: synapse\n\n\n');
  t.put('ctl.txt', 'to: synapse\n\nhi\u0007there\n');
  await t.pass();
  assert.equal(t.sent.length, 0);
  assert.equal(t.ls('rejected').length, 8);
  assert.equal(t.ls('from-pip').length, 0);
  assert.equal(t.ls('to-pip').length, 8, 'one reason file each');
  const reason = readFileSync(join(t.root, 'to-pip', t.ls('to-pip')[0]), 'utf8');
  assert.match(reason, /was not sent:/);
  // Control: a good file next to them still goes.
  t.put('ok.txt', 'to: synapse\n\nfine\n');
  await t.pass();
  assert.equal(t.sent.length, 1);
});

test('a file saved a moment ago is not read yet, and a non-text name is left alone', async () => {
  const t = setup();
  t.put('fresh.txt', 'to: synapse\n\npart of a message', 1); // modified 1 s ago: may still be written
  await t.pass();
  assert.equal(t.sent.length, 0, 'too new: left alone');
  assert.equal(t.ls('from-pip').length, 1);
  const p = join(t.root, 'from-pip', 'fresh.txt');
  writeFileSync(p, 'to: synapse\n\nthe whole message\n');
  const old = new Date(Date.now() - 10_000);
  utimesSync(p, old, old); // control: the same file, untouched for 10 s, is read
  await t.pass();
  assert.equal(t.sent.length, 1);
  assert.match(t.sent[0].body, /the whole message/);
  t.put('run.exe', 'MZ');
  t.put('.hidden.txt', 'to: synapse\n\nx\n');
  await t.pass();
  assert.deepEqual(t.ls('from-pip').sort(), ['run.exe']);
});

test('a lane reply becomes one new file in to-pip, and the adapter acks it after writing', async () => {
  const t = setup();
  t.inbox.push({ id: 'm1', from: 'synapse@acct', body: 'row 61 is fixed in PR 99' });
  await t.bridge.fetchForPip();
  const files = t.ls('to-pip');
  assert.equal(files.length, 1);
  assert.match(files[0], /^\d{8}T\d{6}Z-from-synapse\.md$/);
  assert.equal(readFileSync(join(t.root, 'to-pip', files[0]), 'utf8'), 'from: synapse\n\nrow 61 is fixed in PR 99\n');
  assert.deepEqual(t.acked, ['m1']);
  // A second message in the same second makes a second file, never overwriting the first.
  t.inbox.push({ id: 'm2', from: 'synapse@acct', body: 'again' });
  await t.bridge.fetchForPip();
  assert.equal(t.ls('to-pip').length, 2);
});

test('nothing secret-looking or from the private folders is written to to-pip', async () => {
  const t = setup();
  for (const [i, body] of ['-----BEGIN PRIVATE KEY-----\nabc', 'token: ghp_abcdefghijklmnopqrstuvwxyz0123456789', 'see C:/Projects/patent-records/x/claims.md', 'look in .lane-state\\notes', `key ${'a'.repeat(64)}`].entries()) {
    t.inbox.push({ id: `s${i}`, from: 'dsh-1@acct', body });
  }
  await t.bridge.fetchForPip();
  const out = t.ls('to-pip').map((n) => readFileSync(join(t.root, 'to-pip', n), 'utf8')).join('\n');
  assert.equal(t.ls('to-pip').length, 5);
  assert.equal(/BEGIN PRIVATE|ghp_|patent-records|lane-state|a{64}/.test(out), false, 'no withheld text reaches the folder');
  assert.match(out, /was withheld/);
  assert.equal(t.acked.length, 5, 'acked so it is not redelivered forever');
  assert.equal(looksSecret('an ordinary sentence about row 61'), false, 'control: plain text passes');
});

test('a link in from-pip is never followed, and only the four folders exist', async () => {
  const t = setup();
  const outside = mkdtempSync(join(tmpdir(), 'outside-'));
  writeFileSync(join(outside, 'secret.txt'), 'to: synapse\n\nstolen\n');
  let linked = true;
  try { symlinkSync(join(outside, 'secret.txt'), join(t.root, 'from-pip', 'link.txt')); } catch { linked = false; }
  await t.pass();
  assert.equal(t.sent.length, 0, 'a link is not read');
  if (linked) assert.equal(existsSync(join(t.root, 'from-pip', 'link.txt')), true, 'and left where it is');
  assert.deepEqual(readdirSync(t.root).sort(), [...FOLDERS].sort());
});

test('parseMessage accepts CRLF and an optional re: line, and refuses the rest', () => {
  assert.deepEqual(parseMessage(Buffer.from('To: synapse\r\nRe: x\r\n\r\nbody')), { to: 'synapse', re: 'x', body: 'body' });
  assert.throws(() => parseMessage(Buffer.from([0xff, 0xfe, 0x41])), /UTF-8/);
  assert.throws(() => parseMessage(Buffer.from('to: synapse\nno blank line\n')), /blank line/);
});
