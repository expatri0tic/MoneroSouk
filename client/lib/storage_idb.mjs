// Crash-Proof Local Trade State Journal (IndexedDB in Browser + Map Fallback in Node Tests)
const DB_NAME = "xmr_counter_v2_db";
const STORE = "active_trades";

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

  async saveCheckpoint(tradeId, step, snapshot) {
    const existing = (await this.loadCheckpoint(tradeId)) || { tradeId, history: [] };
    const record = {
      tradeId,
      currentStep: step,
      updatedAtUnix: Math.floor(Date.now() / 1000),
      snapshot,
      history: [...existing.history, { step, atUnix: Math.floor(Date.now() / 1000) }]
    };
    this.mem.set(tradeId, record);

    const db = await this._openIdb();
    if (db) {
      await new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readwrite");
        tx.objectStore(STORE).put(record);
        tx.oncomplete = () => { db.close(); resolve(); };
        tx.onerror = () => { db.close(); reject(tx.error); };
      });
    }
    return record;
  }

  async loadCheckpoint(tradeId) {
    const db = await this._openIdb();
    if (db) {
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).get(tradeId);
        req.onsuccess = () => { db.close(); resolve(req.result || null); };
        req.onerror = () => { db.close(); reject(req.error); };
      });
    }
    return this.mem.get(tradeId) || null;
  }

  async listActiveTrades() {
    const db = await this._openIdb();
    if (db) {
      return new Promise((resolve, reject) => {
        const tx = db.transaction(STORE, "readonly");
        const req = tx.objectStore(STORE).getAll();
        req.onsuccess = () => {
          db.close();
          resolve((req.result || []).filter((r) => r.currentStep !== "CLOSED"));
        };
        req.onerror = () => { db.close(); reject(req.error); };
      });
    }
    return [...this.mem.values()].filter((r) => r.currentStep !== "CLOSED");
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
