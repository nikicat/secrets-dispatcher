import type { PID, Requester, SenderInfo } from "./types";

// Returns the PID to show for the sender: the invoker's, or else the
// connection's.
export function displayPID(s: SenderInfo): PID | undefined {
  return s.invoker?.pid ?? s.connection_pid;
}

// Returns the requester's name, with its UID when the UID is known. A requester
// with no name shows as its UID and PID, as far as they are known.
export function requesterText(r: Requester): string {
  const user = r.uid !== undefined ? `UID ${r.uid}` : "";
  if (r.name) {
    return user ? `${r.name} (${user})` : r.name;
  }
  const pid = displayPID(r);
  if (pid && user) {
    return `${user} (PID ${pid})`;
  }
  if (pid) {
    return `PID ${pid}`;
  }
  return user || "unknown process";
}
