// SPDX-License-Identifier: MIT OR Apache-2.0
// A durable spool of leased mail: one file per message, written to a temporary name, flushed, then
// renamed, so a crash leaves either the whole entry or none. An entry stays until `done`.
import { mkdirSync, writeFileSync, renameSync, readdirSync, readFileSync, unlinkSync, openSync, fsyncSync, closeSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { createHash } from 'node:crypto';

const name = (id) => createHash('sha256').update(String(id)).digest('hex').slice(0, 40);

export class Spool {
  constructor(dir) {
    this.dir = dir;
    mkdirSync(dir, { recursive: true });
  }
  has(id) {
    return existsSync(join(this.dir, `${name(id)}.json`)) || existsSync(join(this.dir, `${name(id)}.unacked`));
  }
  /** The daemon has the ack, so it will not redeliver: nothing left to remember. */
  acked(id) {
    this.#remove(`${name(id)}.unacked`);
  }
  /** Stores the message once; a second `add` of the same id changes nothing. Returns true when new. */
  add(msg) {
    if (this.has(msg.id)) return false;
    const final = join(this.dir, `${name(msg.id)}.json`);
    const tmp = `${final}.tmp`;
    writeFileSync(tmp, JSON.stringify({ ...msg, spooled_at: Date.now() }));
    const fd = openSync(tmp, 'r+');
    try {
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(tmp, final);
    // Outlives `done` until the ack lands, so a redelivery of an unacked message is not given twice.
    // Written after the entry: a crash in between costs a repeat, never a lost message.
    writeFileSync(join(this.dir, `${name(msg.id)}.unacked`), '');
    return true;
  }
  /** Entries still to hand to the model, oldest first. A half-written temporary file is ignored. */
  pending() {
    return readdirSync(this.dir)
      .filter((f) => f.endsWith('.json'))
      .map((f) => JSON.parse(readFileSync(join(this.dir, f), 'utf8')))
      .sort((a, b) => a.spooled_at - b.spooled_at);
  }
  done(id) {
    this.#remove(`${name(id)}.json`);
  }
  #remove(file) {
    try {
      unlinkSync(join(this.dir, file));
    } catch (e) {
      if (e.code !== 'ENOENT') throw e;
    }
  }
}
