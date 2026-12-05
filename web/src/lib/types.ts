// Names for the strings and numbers of the API, after the Go types they carry.
// They document a field; TypeScript does not tell them apart.

// The name of a Secret Service collection (dbustypes.CollectionName).
export type CollectionName = string;

// A shell pattern, as Go path.Match reads it (approval.Glob).
export type Glob = string;

// The ID of a request (approval.RequestID).
export type RequestID = string;

// The ID of an auto-approve rule (approval.AutoApproveRuleID).
export type AutoApproveRuleID = string;

// The name of the client that a request came through (approval.ClientName).
export type ClientName = string;

// A process's name as /proc/<pid>/comm gives it, which the process can set for
// itself (procutil.ProcessName).
export type ProcessName = string;

// A process ID (procutil.PID).
export type PID = number;

// A user ID (procutil.UID).
export type UID = number;

// An absolute file path (procutil.Path).
export type Path = string;

// A D-Bus object path (dbus.ObjectPath).
export type ObjectPath = string;

// A connection's unique name on a D-Bus bus, such as ":1.42"
// (sender.UniqueName).
export type UniqueName = string;

// A systemd unit name (systemd.Unit).
export type SystemdUnit = string;

// A time in RFC 3339 form.
export type Timestamp = string;

// The name of a git repository (approval.RepoName).
export type RepoName = string;

// A GPG key ID (approval.GPGKeyID).
export type GPGKeyID = string;

// A git object hash (approval.ObjectHash).
export type ObjectHash = string;

// One Secret Service object that a request is about: an item, or a collection
// (Go approval.SecretObject).
export interface SecretObject {
  path: ObjectPath;
  // Absent when the path names no collection.
  collection?: CollectionName;
  label: string;
  attributes?: Record<string, string>;
}

export interface ProcessInfo {
  name: ProcessName;
  pid: PID;
  exe?: Path;
  args?: string[];
  cwd?: Path;
}

// The process that made a request. Its name is for display only, since the
// process can choose it.
export interface Invoker {
  name: ProcessName;
  pid: PID;
}

export interface SenderInfo {
  // Absent when the request did not come over D-Bus.
  sender?: UniqueName;
  // The PID the transport reports for the connection. Absent when it reports
  // none.
  connection_pid?: PID;
  // Absent when the bus could not report it.
  uid?: UID;
  // Absent without a /proc chain for the caller.
  invoker?: Invoker;
  // The systemd unit of the process, which the process cannot choose.
  systemd_unit?: SystemdUnit;
  process_chain?: ProcessInfo[];
}

// What a gpg_sign request signs: a commit, an annotated tag or a signed push.
// author holds the author, the tagger or the pusher, and commit_msg the commit
// message, the tag message or the pushed ref updates.
export type GPGSignInfo = {
  repo_name: RepoName;
  commit_msg: string;
  author: string;
  committer: string;
  key_id: GPGKeyID;
  // Absent for a tag, a push, or a commit that changes no file.
  changed_files?: string[];
  parent_hash?: ObjectHash;
  // The object the daemon signs, which the fields above describe.
  commit_object: string;
} & (
  | { kind: "commit" }
  // target is the hash of the tagged object.
  | { kind: "tag"; tag_name?: string; target?: ObjectHash }
  // pushee is the URL pushed to.
  | { kind: "push"; pushee?: string }
);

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

export interface HTTPRequestPayload {
  method: string;
  url: string;
  // A JSON body as sent, or form fields as an object; absent for any other.
  body?: unknown;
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
  id: RequestID;
  created_at: Timestamp;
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
    | { type: "http_request"; data: HTTPRequestPayload }
  );

export type RequestType = RequestRecord["type"];

export type PendingRequest = RequestRecord & {
  expires_at: Timestamp;
};

/** A client and how it reaches the dispatcher. */
export type ClientInfo = { name: ClientName } & (
  { transport: "session_bus" } | { transport: "socket"; socket_path: Path }
);

export interface StatusResponse {
  running: boolean;
  clients: ClientInfo[];
  pending_count: number;
}

export interface PendingListResponse {
  requests: PendingRequest[];
}

// What an action did (api.ActionStatus).
export interface ActionResponse {
  status:
    | "approved"
    | "denied"
    | "cancelled"
    | "created"
    | "deleted"
    | "authenticated";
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
  resolved_at: Timestamp;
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

export interface HTTPScope {
  method: string;
  host: string;
  path: string;
}

// A gpg_sign rule covers every gpg_sign request from its invoker, so its scope
// has no fields (Go approval.GPGSignScope).
export type GPGSignScope = Record<string, never>;

// The requests that an auto-approve rule covers: those of its type from its
// invoker, whose data its data scope covers (Go approval.AutoApproveScope).
export type AutoApproveScope = { invoker_exe: Path } & (
  | {
      request_type: "get_secret" | "unlock" | "write" | "delete";
      data: SecretScope;
    }
  | { request_type: "search"; data: SearchScope }
  | { request_type: "ssh_sign"; data: SSHSignScope }
  | { request_type: "gpg_sign"; data: GPGSignScope }
  | { request_type: "http_request"; data: HTTPScope }
);

export type AutoApproveRule = AutoApproveScope & {
  id: AutoApproveRuleID;
  invoker_name: ProcessName;
  expires_at: Timestamp;
};

export interface TrustedSigner {
  exe_path: Path;
  repo_path?: RepoName;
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

// A type alias, not an interface, so that PropsTable takes it as attributes.
export type HTTPMatcher = {
  method?: Glob;
  host?: Glob;
  path?: Glob;
};

// What a matching trust rule does with a request (approval.RuleAction).
export type RuleAction = "approve" | "ignore" | "deny";

export interface TrustRule {
  name?: string;
  action: RuleAction;
  request_types?: RequestType[];
  process?: ProcessMatcher;
  client: Glob;
  secret?: SecretMatcher;
  search_attributes?: Record<string, Glob>;
  http?: HTTPMatcher;
}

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
  auto_approve_duration_seconds: number;
  notification_delay_ms?: number;
}

export interface WSRequestCreatedMessage {
  type: "request_created";
  request: PendingRequest;
}

export interface WSRequestResolvedMessage {
  type: "request_resolved";
  id: RequestID;
  result: ResolvedResult;
}

export interface WSRequestExpiredMessage {
  type: "request_expired";
  id: RequestID;
  result: "expired";
}

export interface WSRequestCancelledMessage {
  type: "request_cancelled";
  id: RequestID;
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
  id: AutoApproveRuleID;
}
