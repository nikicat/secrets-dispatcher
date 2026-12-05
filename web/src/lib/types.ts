// The name of a Secret Service collection (dbustypes.CollectionName).
export type CollectionName = string;

// A shell pattern, as Go path.Match reads it (approval.Glob).
export type Glob = string;

// One Secret Service object that a request is about: an item, or a collection
// (Go approval.SecretObject).
export interface SecretObject {
  path: string;
  // Absent when the path names no collection.
  collection?: CollectionName;
  label: string;
  attributes?: Record<string, string>;
}

export interface ProcessInfo {
  name: string;
  pid: number;
  exe?: string;
  args?: string[];
  cwd?: string;
}

export interface SenderInfo {
  sender?: string; // absent when the request did not come over D-Bus
  pid: number;
  uid?: number; // absent when the bus could not report it
  invoker_name: string; // invoker process comm, empty without a /proc chain; spoofable
  systemd_unit?: string; // real systemd unit (authoritative)
  process_chain?: ProcessInfo[];
}

export interface GPGSignInfo {
  repo_name: string;
  // What kind of object is being signed. git routes commits, annotated tags,
  // and signed-push certificates through the same signer. author holds the
  // author/tagger/pusher and commit_msg holds the commit message / tag message
  // / pushed ref-updates; the kind-specific fields below carry the rest.
  kind: "commit" | "tag" | "push";
  commit_msg: string;
  author: string;
  committer: string;
  key_id: string;
  changed_files: string[];
  parent_hash?: string;
  tag_name?: string; // tag only
  target?: string; // tag only: the tagged object hash
  pushee?: string; // push only: destination URL
}

// The data of each type of request (Go approval.*Payload).
export interface GetSecretPayload {
  objects: SecretObject[];
}

export interface UnlockPayload {
  objects: SecretObject[];
}

export interface WritePayload {
  object: SecretObject;
}

export interface DeletePayload {
  object: SecretObject;
}

export interface SearchPayload {
  attributes?: Record<string, string>;
}

export interface SSHSignPayload {
  fingerprint: string;
  comment?: string;
  destination?: string; // absent when the client did not say
}

// Who asks for a request (Go approval.Requester): a process on the session
// bus, a process that asks the SSH agent, or a process on a remote host, which
// is named by its client. Every variant carries what its bus reported.
export type Requester = SenderInfo & {
  type: "process" | "ssh_agent" | "remote";
  name: string;
};

// One answer that the user can give to a request (Go approval.Choice).
export type Choice =
  | { id: "approve" }
  | { id: "auto_approve"; scope: AutoApproveScope }
  | { id: "deny" };

// What every kind of request carries (ADR 0016).
interface RequestEnvelope {
  id: string;
  created_at: string;
  requester: Requester;
  // One line of plain text that describes the request.
  summary: string;
  // Plain text that describes the request in full.
  description: string;
  choices: Choice[];
}

// A request as a History entry carries it: the envelope, and the data that its
// type says. PendingRequest adds what only a pending request has.
export type RequestRecord = RequestEnvelope &
  (
    | { type: "get_secret"; data: GetSecretPayload }
    | { type: "unlock"; data: UnlockPayload }
    | { type: "write"; data: WritePayload }
    | { type: "delete"; data: DeletePayload }
    | { type: "search"; data: SearchPayload }
    | { type: "ssh_sign"; data: SSHSignPayload }
    | { type: "gpg_sign"; data: GPGSignInfo }
  );

export type RequestType = RequestRecord["type"];

export type PendingRequest = RequestRecord & {
  expires_at: string;
};

export interface ClientInfo {
  name: string;
  socket_path: string;
}

export interface StatusResponse {
  running: boolean;
  clients: ClientInfo[];
  pending_count: number;
}

export interface PendingListResponse {
  requests: PendingRequest[];
}

export interface ActionResponse {
  status: string;
}

export interface ErrorResponse {
  error: string;
}

export type AuthState = "checking" | "authenticated" | "unauthenticated";

export type Resolution =
  "approved" | "denied" | "expired" | "cancelled" | "auto_approved" | "ignored";

// The resolutions that a request_resolved message reports.
export type ResolvedResult = Extract<
  Resolution,
  "approved" | "denied" | "auto_approved"
>;

export interface HistoryEntry {
  request: RequestRecord;
  resolution: Resolution;
  resolved_at: string;
}

// What of a request's data an auto-approve rule covers, by the kind of
// request (Go approval.*Scope).
export interface SecretScope {
  collection?: CollectionName;
  attributes?: Record<string, string>;
}

export interface SearchScope {
  attributes?: Record<string, string>;
}

export interface SSHSignScope {
  fingerprint: string;
  destination?: string;
}

// The requests that an auto-approve rule covers: those of its type from its
// invoker, whose data its data scope covers (Go approval.AutoApproveScope).
export type AutoApproveScope = { invoker_exe: string } & (
  | {
      request_type: "get_secret" | "unlock" | "write" | "delete";
      data: SecretScope;
    }
  | { request_type: "search"; data: SearchScope }
  | { request_type: "ssh_sign"; data: SSHSignScope }
  | { request_type: "gpg_sign"; data: Record<string, never> }
);

export type AutoApproveRule = AutoApproveScope & {
  id: string;
  invoker_name: string;
  expires_at: string;
};

export interface TrustedSigner {
  exe_path: string;
  repo_path?: string;
  file_prefix?: string;
}

export interface ProcessMatcher {
  exe?: Glob;
  name?: Glob;
  args?: Glob;
  cwd?: Glob;
  unit?: Glob;
}

export interface SecretMatcher {
  collection?: Glob;
  label?: Glob;
  attributes?: Record<string, Glob>;
}

// What a matching trust rule does with a request (approval.RuleAction).
export type RuleAction = "approve" | "ignore" | "deny";

export interface TrustRule {
  name?: string;
  action: RuleAction;
  request_types?: string[];
  process?: ProcessMatcher;
  client: Glob;
  secret?: SecretMatcher;
  search_attributes?: Record<string, Glob>;
}

// WebSocket message types
export type WSMessage =
  | WSSnapshotMessage
  | WSRequestCreatedMessage
  | WSRequestResolvedMessage
  | WSRequestExpiredMessage
  | WSRequestCancelledMessage
  | WSClientConnectedMessage
  | WSClientDisconnectedMessage
  | WSHistoryEntryMessage
  | WSAutoApproveRuleAddedMessage
  | WSAutoApproveRuleRemovedMessage;

export interface WSSnapshotMessage {
  type: "snapshot";
  version?: string;
  requests: PendingRequest[];
  clients: ClientInfo[];
  history: HistoryEntry[];
  auto_approve_rules: AutoApproveRule[];
  trusted_signers: TrustedSigner[];
  trust_rules: TrustRule[];
  auto_approve_duration_seconds?: number;
  notification_delay_ms?: number;
}

export interface WSRequestCreatedMessage {
  type: "request_created";
  request: PendingRequest;
}

export interface WSRequestResolvedMessage {
  type: "request_resolved";
  id: string;
  result: ResolvedResult;
}

export interface WSRequestExpiredMessage {
  type: "request_expired";
  id: string;
  result: "expired";
}

export interface WSRequestCancelledMessage {
  type: "request_cancelled";
  id: string;
  result: "cancelled";
}

export interface WSClientConnectedMessage {
  type: "client_connected";
  client: ClientInfo;
}

export interface WSClientDisconnectedMessage {
  type: "client_disconnected";
  client: ClientInfo;
}

export interface WSHistoryEntryMessage {
  type: "history_entry";
  history_entry: HistoryEntry;
}

export interface WSAutoApproveRuleAddedMessage {
  type: "auto_approve_rule_added";
  auto_approve_rule: AutoApproveRule;
}

export interface WSAutoApproveRuleRemovedMessage {
  type: "auto_approve_rule_removed";
  id: string;
}
