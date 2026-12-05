import type { Requester } from "./types";

// Returns the requester's name, with its UID when the UID is known. A requester
// with no name shows as its UID and PID, as far as they are known.
export function requesterText(r: Requester): string {
  const user = r.uid !== undefined ? `UID ${r.uid}` : "";
  if (r.name) {
    return user ? `${r.name} (${user})` : r.name;
  }
  if (r.pid && user) {
    return `${user} (PID ${r.pid})`;
  }
  if (r.pid) {
    return `PID ${r.pid}`;
  }
  return user || "unknown process";
}
