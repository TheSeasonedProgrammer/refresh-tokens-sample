// web-lock.mjs: gives any store shared by several tabs a lock that all of them respect.
export const withWebLock = (store) => ({
  ...store,
  lock: (fn) => navigator.locks.request("token-refresh", fn), // released when fn finishes, or its tab closes
});
