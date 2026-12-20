import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import { HttpError } from './util.mjs';

const SCHEMA_PATH = fileURLToPath(new URL('../../schema.sql', import.meta.url));

export class Store {
  constructor(filePath) {
    this.filePath = path.resolve(String(filePath || 'data/nexora-node.sqlite3'));
    fs.mkdirSync(path.dirname(this.filePath), { recursive: true });
    this.db = new DatabaseSync(this.filePath);
    this.db.exec('PRAGMA busy_timeout = 5000;');
    this.db.exec('PRAGMA foreign_keys = ON;');
    this.db.exec(fs.readFileSync(SCHEMA_PATH, 'utf8'));
  }

  close() {
    try {
      this.db.close();
    } catch {
      // ignore close errors
    }
  }

  findUser(username) {
    const row = this.db.prepare(
      'SELECT username, salt, hash, plan, created_at FROM users WHERE username = ?',
    ).get(username);
    if (!row) return null;
    return {
      username: row.username,
      salt: row.salt,
      hash: row.hash,
      plan: row.plan,
      createdAt: Number(row.created_at),
    };
  }

  createUser(record) {
    try {
      this.db.prepare(
        'INSERT INTO users (username, salt, hash, plan, created_at) VALUES (?, ?, ?, ?, ?)',
      ).run(record.username, record.salt, record.hash, record.plan, record.createdAt);
    } catch (error) {
      const detail = String(error?.message || error);
      if (/UNIQUE|constraint/i.test(detail)) {
        throw new HttpError(409, '这个账号已经注册了');
      }
      throw error;
    }
  }

  getDevice(username, deviceId) {
    const row = this.db.prepare(
      'SELECT device_id, name, platform, version, created_at, last_seen FROM devices WHERE username = ? AND device_id = ?',
    ).get(username, deviceId);
    if (!row) return null;
    return {
      deviceId: row.device_id,
      name: row.name,
      platform: row.platform,
      version: row.version,
      createdAt: Number(row.created_at),
      lastSeen: Number(row.last_seen),
    };
  }

  upsertDevice(username, device) {
    this.db.prepare(
      `INSERT INTO devices (username, device_id, name, platform, version, created_at, last_seen)
       VALUES (?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(username, device_id) DO UPDATE SET
         name = excluded.name,
         platform = excluded.platform,
         version = excluded.version,
         last_seen = excluded.last_seen`,
    ).run(
      username,
      device.deviceId,
      device.name,
      device.platform,
      device.version,
      device.createdAt,
      device.lastSeen,
    );
  }

  listDevices(username) {
    const rows = this.db.prepare(
      'SELECT device_id, name, platform, version, created_at, last_seen FROM devices WHERE username = ? ORDER BY last_seen DESC LIMIT 50',
    ).all(username);
    return rows.map((row) => ({
      deviceId: row.device_id,
      name: row.name,
      platform: row.platform,
      version: row.version,
      createdAt: Number(row.created_at),
      lastSeen: Number(row.last_seen),
    }));
  }

  pushCommand(command) {
    this.db.prepare(
      'INSERT INTO commands (id, username, target_device, body, created_at) VALUES (?, ?, ?, ?, ?)',
    ).run(
      command.id,
      command.username,
      command.target,
      JSON.stringify(command.body),
      command.createdAt,
    );
  }

  takeCommands(username, deviceId) {
    this.db.exec('BEGIN IMMEDIATE');
    try {
      const rows = this.db.prepare(
        'SELECT id, body, created_at FROM commands WHERE username = ? AND target_device = ? ORDER BY created_at ASC LIMIT 20',
      ).all(username, deviceId);
      const commands = [];
      const ids = [];
      for (const row of rows) {
        ids.push(row.id);
        try {
          commands.push(JSON.parse(row.body));
        } catch {
          // skip corrupted body
        }
      }
      if (ids.length) {
        const stmt = this.db.prepare('DELETE FROM commands WHERE id = ?');
        for (const id of ids) stmt.run(id);
      }
      this.db.exec('COMMIT');
      commands.sort((a, b) => Number(a.createdAt || 0) - Number(b.createdAt || 0));
      return commands;
    } catch (error) {
      try {
        this.db.exec('ROLLBACK');
      } catch {
        // ignore rollback errors
      }
      throw error;
    }
  }
}

export function publicUser(user) {
  return {
    username: user.username,
    createdAt: Number(user.createdAt),
    plan: user.plan || 'free',
  };
}
