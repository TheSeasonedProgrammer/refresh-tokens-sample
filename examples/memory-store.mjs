// memory-store.mjs: one process, nothing kept after it exits. The client's own queue is all the locking it needs.
export function memoryStore() {
  let tokens = null;
  return {
    read: () => tokens,
    write: (next) => { tokens = next; },
    clear: () => { tokens = null; },
    lock: (fn) => fn(),
  };
}
