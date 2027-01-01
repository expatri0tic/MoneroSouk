const DB_NAME = "xmr_counter_v2_db";
const STORE = "active_trades";

function recoverEntry(entry) {
  const snap = entry.snapshot;
  if (!snap || snap.tradeId) return entry;
  // Older ceremony checkpoints lost the surrounding trade. Keep the original on disk.
  return { ...entry, snapshot: { tradeId: entry.tradeId, recoveryOnly: true, ceremony: snap } };
}

export class CrashSafeJournal {
  constructor() {
    this.mem = new Map();
  }

  async _openIdb() {
    if (typeof globalThis.indexedDB === "undefined") return null;
    return new Promise((resolve) => {
      try {
        const req = globalThis.indexedDB.open(DB_NAME, 1);
        req.onupgradeneeded = () => {
          const db = req.result;
          if (!db.objectStoreNames.contains(STORE)) {
            db.createObjectStore(STORE, { keyPath: "tradeId" });
          }
        };
        req.onsuccess = () => resolve(req.result);
        req.onerror = () => resolve(null);
      } catch (_) {
        resolve(null);
      }
    });
  }

  async saveCheckpoint(tradeId, step, snapshot, { createOnly = false, round = false } = {}) {
    const persisted = { ...snapshot };
    delete persisted._dkgRunning;
    delete persisted._unsubRuling;
    const patch = structuredClone(persisted);
    const build = (existing) => {
      if (existing && createOnly) return null;
      const prev = existing?.snapshot;
      if (prev && !prev.tradeId) throw new Error("INCOMPLETE_TRADE_JOURNAL");
      const saved = { ...prev, ...patch, tradeId };
      if (patch.ceremony) {
        const old = prev?.ceremony;
        if (old?.keysHex && old.keysHex !== patch.ceremony.keysHex) {
          throw new Error("TRADE_SHARE_CONFLICT");
        }
        saved.ceremony = { ...old, ...patch.ceremony };
      }
      if (round && !prev) saved.recoveryOnly = true;
      delete saved._dkgRunning;
      delete saved._unsubRuling;
      const now = Math.floor(Date.now() / 1000);
      return { tradeId, currentStep: step, updatedAtUnix: now, snapshot: saved,
        history: [...(existing?.history || []), { step, atUnix: now }] };
    };
    const db = await this._openIdb();
    if (!db) {
      if (typeof globalThis.indexedDB !== "undefined") throw new Error("JOURNAL_UNAVAILABLE");
      const record = build(this.mem.get(tradeId));
      if (record) this.mem.set(tradeId, record);
      return record;
    }
    // Serialize create and merge with competing tabs in the same transaction.
    try {
      return await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        const store = tx.objectStore(STORE);
        const req = store.get(tradeId);
        let record;
        req.onsuccess = () => {
          try {
            record = build(req.result);
            if (record) store.put(record);
          } catch (err) {
            tx.abort();
            reject(err);
          }
        };
        tx.oncomplete = () => resolve(record);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      db.close();
    }
  }

  async loadCheckpoint(tradeId) {
    const db = await this._openIdb();
    if (db) {
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).get(tradeId);
        req.onsuccess = () => { db.close(); resolve(req.result ? recoverEntry(req.result) : null); };
        req.onerror = () => { db.close(); reject(req.error); };
      });
    }
    const entry = this.mem.get(tradeId);
    return entry ? recoverEntry(entry) : null;
  }

  async listActiveTrades() {
    const db = await this._openIdb();
    if (db) {
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).getAll();
        req.onsuccess = () => {
          db.close();
          resolve((req.result || []).map(recoverEntry).filter((r) => r.currentStep !== "CLOSED"));
        };
        req.onerror = () => { db.close(); reject(req.error); };
      });
    }
    return [...this.mem.values()].map(recoverEntry).filter((r) => r.currentStep !== "CLOSED");
  }

  async clearTrade(tradeId) {
    this.mem.delete(tradeId);
    const db = await this._openIdb();
    if (db) {
      await new Promise((resolve) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).delete(tradeId);
        tx.oncomplete = () => { db.close(); resolve(); };
      });
    }
  }
}
