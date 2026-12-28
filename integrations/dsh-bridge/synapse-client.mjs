// SPDX-License-Identifier: MIT OR Apache-2.0
// A Synapse client that shells out to the `synapse` CLI as ONE role. It listens on nothing and holds
// no secret: the role's key stays in the role's own directory, and the CLI proves it to the loopback
// daemon. The role is fixed at construction; no call names another role to act as.
import { execFile } from 'node:child_process';

// What the CLI needs to run and find its home. Anything else in the host's environment (its tokens)
// stays in the host.
const PASSED = new Set(['PATH', 'PATHEXT', 'SYSTEMROOT', 'SYSTEMDRIVE', 'WINDIR', 'HOME', 'USERPROFILE', 'USERNAME', 'APPDATA', 'LOCALAPPDATA', 'TEMP', 'TMP', 'TMPDIR', 'XDG_RUNTIME_DIR']);
export const childEnv = (env) =>
  Object.fromEntries(Object.entries(env).filter(([k]) => PASSED.has(k.toUpperCase()) || k.startsWith('SYNAPSE_')));

export class SynapseCli {
  constructor({ role, bin = 'synapse', env = process.env, timeoutMs = 20_000 }) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(role ?? '')) throw new Error('role must be [A-Za-z0-9_-], 1 to 64');
    this.role = role;
    this.bin = bin;
    this.env = { ...childEnv(env), SYNAPSE_ROLE: role };
    this.timeoutMs = timeoutMs;
  }
  #run(args, input) {
    return new Promise((resolve, reject) => {
      const child = execFile(this.bin, args, { env: this.env, timeout: this.timeoutMs, maxBuffer: 8 << 20, windowsHide: true }, (err, stdout, stderr) => {
        if (err) reject(new Error(`synapse ${args[0]} failed: ${String(stderr || err.message).trim().slice(0, 300)}`));
        else resolve(stdout);
      });
      if (input !== undefined) child.stdin.end(input);
    });
  }
  /** Leases up to `max` messages: [{ id, from, body }]. They stay leased until acked. */
  async fetch(max = 10) {
    const out = await this.#run(['inbox', '--role', this.role, '--max', String(max)]);
    return out
      .split('\n')
      .filter((l) => l.trim().startsWith('{'))
      .map((l) => JSON.parse(l))
      .map((m) => ({
        id: m.message_id,
        from: m.from,
        body: m.body ?? (m.body_b64 ? Buffer.from(m.body_b64, 'base64').toString('utf8') : null),
      }));
  }
  async ack(id) {
    const out = await this.#run(['ack', '--role', this.role, id]);
    return /outcome:\s*(removed|already)/i.test(out) ? true : Promise.reject(new Error(`ack of ${id}: ${out.trim()}`));
  }
  /** The message text goes in on stdin, never on a command line. */
  async send(to, body, id) {
    const args = ['send', '--role', this.role, '--to', to];
    if (id) args.push('--id', id);
    const out = await this.#run(args, body);
    return out;
  }
}
