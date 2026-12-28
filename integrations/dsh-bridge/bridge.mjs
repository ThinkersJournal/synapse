// SPDX-License-Identifier: MIT OR Apache-2.0
// The bridge core: lease mail, spool it durably, THEN ack, then hand each spooled message to the host
// (the DSH side) and clear it. Nothing here opens a port, reads a token or touches a secret.
import { appendFileSync } from 'node:fs';
import { frameMessage } from './frame.mjs';

export class Bridge {
  /**
   * @param client   { fetch, ack, send }  (SynapseCli, or a fake in tests)
   * @param spool    Spool
   * @param inject   async ({ text, id, from }) => void: gives framed, untrusted text to the model
   * @param opts     { allowTo: string[], maxBody, sendPerMinute, auditFile, now }
   */
  constructor({ client, spool, inject, allowTo = [], maxBody = 16_384, sendPerMinute = 20, auditFile = null, now = () => Date.now() }) {
    Object.assign(this, { client, spool, inject, allowTo: new Set(allowTo), maxBody, sendPerMinute, auditFile, now });
    this.sent = [];
  }
  audit(entry) {
    if (!this.auditFile) return;
    // No body in the log: who, what direction, which id, what happened.
    appendFileSync(this.auditFile, JSON.stringify({ ts: new Date(this.now()).toISOString(), ...entry }) + '\n');
  }
  /** One pass: take new mail into the spool and ack it, then deliver what the spool holds. */
  async tick() {
    // The timer does not wait for a slow pass: a second one would deliver the same entry.
    if (this.ticking) return;
    this.ticking = true;
    try {
      await this.#pass();
    } finally {
      this.ticking = false;
    }
  }
  async #pass() {
    let leased = [];
    try {
      leased = await this.client.fetch(10);
    } catch (e) {
      this.audit({ dir: 'in', result: 'fetch-failed', error: String(e.message).slice(0, 200) });
    }
    for (const m of leased) {
      this.spool.add(m); // durable first
      try {
        await this.client.ack(m.id); // only then ack; a failed ack leaves it to be redelivered, and `add` dedupes
        this.spool.acked(m.id);
        this.audit({ dir: 'in', from: m.from, id: m.id, result: 'spooled-acked' });
      } catch (e) {
        this.audit({ dir: 'in', from: m.from, id: m.id, result: 'ack-failed', error: String(e.message).slice(0, 200) });
      }
    }
    for (const m of this.spool.pending()) {
      try {
        await this.inject({ text: frameMessage(m), id: m.id, from: m.from });
        this.spool.done(m.id);
        this.audit({ dir: 'in', from: m.from, id: m.id, result: 'delivered' });
      } catch (e) {
        this.audit({ dir: 'in', from: m.from, id: m.id, result: 'inject-failed', error: String(e.message).slice(0, 200) });
        break; // keep order; try again next tick
      }
    }
  }
  /** The synapse_send tool: only to a named lane, bounded in size and rate. */
  async send({ to, content }) {
    const refuse = (why) => {
      this.audit({ dir: 'out', to, result: `refused:${why}` });
      throw new Error(`synapse_send refused: ${why}`);
    };
    if (typeof to !== 'string' || !this.allowTo.has(to)) refuse('recipient is not on the allow-list');
    if (typeof content !== 'string' || content.length === 0) refuse('empty content');
    if (Buffer.byteLength(content) > this.maxBody) refuse('content too large');
    const t = this.now();
    this.sent = this.sent.filter((s) => t - s < 60_000);
    if (this.sent.length >= this.sendPerMinute) refuse('rate limit');
    this.sent.push(t);
    await this.client.send(to, content);
    this.audit({ dir: 'out', to, result: 'sent' });
    return { status: 'sent' };
  }
}
