// Names for the strings and numbers of the API, after the Go types they carry.
// They document a field; TypeScript does not tell them apart.

// The name of a Secret Service collection (dbus.CollectionName).
export type CollectionName = string;

// A shell pattern, as Go path.Match reads it (approval.Glob).
export type Glob = string;

// The ID of a request (approval.RequestID).
export type RequestID = string;

// A rule's ID (approval.RuleID).
export type RuleID = string;

// A rule's label (approval.RuleLabel).
export type RuleLabel = string;

// The name of the client that a request came through (approval.ClientName).
export type ClientName = string;

// The name that a frontend shows for a requester (approval.RequesterName, ADR 0016).
export type RequesterName = string;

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

// The name of a browser session, given at login (approval.SessionName, ADR 0025).
export type SessionName = string;

// The root URL of an HTTP server, with no trailing slash (apiclient.BaseURL).
export type BaseURL = string;

// The VAPID public key that a push subscription names as its
// applicationServerKey (push.VAPIDPublicKey).
export type VAPIDPublicKey = string;

// A time in RFC 3339 form.
export type Timestamp = string;

// The durations the web UI offers for a temporary rule, as Go duration strings.
export const ruleDurations = ["2m", "15m", "1h", "8h"] as const;
export type RuleDuration = (typeof ruleDurations)[number];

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
  // The object the daemon signs, which the fields above describe.
  commit_object: string;
} & (
  | {
      kind: "commit";
      // Absent when zero or empty.
      changed_files?: string[];
      insertions?: number;
      deletions?: number;
      parent_hash?: ObjectHash;
    }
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

// Names an operation, such as secret.read or github.issues.comment
// (approval.OperationName, ADR 0020).
export type OperationName = string;

// Names a parameter of an operation (approval.ParamName).
export type ParamName = string;

// Names a field that an approval shows (approval.FieldPath).
export type FieldPath = string;

// A parameter of an operation and its values (approval.Param).
export interface Param {
  name: ParamName;
  values: string[];
}

// The parameters of an operation (approval.Params).
export type Params = Param[];

// An HTTP method, such as GET (approval.HTTPMethod).
export type HTTPMethod = string;

// A URL, as its text (approval.HTTPURL).
export type HTTPURL = string;

// A field that an operation's approval shows, with its value
// (approval.ShownField).
export interface ShownField {
  path: FieldPath;
  value: unknown;
}

// The fields that an operation's approval shows (approval.ShownFields).
export type ShownFields = ShownField[];

// One operation that an HTTP request runs, as its approval shows it, or a
// refused HTTP request that runs none (approval.HTTPRequestPayload, ADR 0019).
export interface HTTPRequestPayload {
  operation: OperationName;
  params?: Params;
  shown?: ShownFields;
  method: HTTPMethod;
  url: HTTPURL;
  draft?: HTTPDraft;
  action: Action;
  target?: TargetName;
  description?: Description;
}

// What a request does (approval.Action, ADR 0021).
export type Action = string;

// The full name of what a request acts on (approval.TargetName, ADR 0021).
export type TargetName = string;

// The lines that decide a request's answer (approval.Description, ADR 0021).
export type Description = string;

// Names an API that the HTTP proxy serves, such as github
// (approval.HTTPAPIName).
export type HTTPAPIName = string;

// YAML text to paste into the config (approval.ConfigYAML).
export type ConfigYAML = string;

// The operation and the rule to declare for a refused HTTP request
// (approval.HTTPDraft, ADR 0019).
export interface HTTPDraft {
  api: HTTPAPIName;
  operation: ConfigYAML;
  rule: ConfigYAML;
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
  name: RequesterName;
};

// One answer that the user can give to a request (Go approval.Choice).
export type Choice =
  { id: "approve" } | { id: "add_rule"; rule: Rule } | { id: "deny" };

// What every kind of request carries (ADR 0016).
interface RequestEnvelope {
  id: RequestID;
  created_at: Timestamp;
  requester: Requester;
  choices: Choice[];
  action: Action;
  target: TargetName;
  description: Description;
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
  // Absent when the daemon serves no HTTPS listener (ADR 0025).
  https_url?: BaseURL;
  vapid_public_key: VAPIDPublicKey;
}

// What a Web Push carries, one variant per event (pushnotify.message, ADR 0025).
export type PushMessage =
  | {
      event: "created";
      id: RequestID;
      action?: Action;
      requester?: RequesterName;
    }
  | { event: "ended"; id: RequestID };

// An answer that a notification's action gives a request (ADR 0025).
export type Verdict = Exclude<Choice["id"], "add_rule">;

// An action that a request's notification offers (ADR 0025).
export type NotificationAction = { action: Verdict; title: string };

// A tap on a notification, sent by a test that cannot tap a real one. Every
// build accepts it, since it grants nothing that the cookie does not (ADR 0025).
export type ClickMessage = { click: { id: RequestID; action?: string } };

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
    | "authenticated"
    | "subscribed"
    | "unsubscribed";
}

export interface ErrorResponse {
  error: string;
}

export type AuthState = "checking" | "authenticated" | "unauthenticated";

// How a request ended (approval.Resolution).
export type Resolution =
  "approved" | "denied" | "expired" | "cancelled" | "ignored" | "refused";

// The resolutions that a request_resolved message reports.
export type ResolvedResult = Extract<Resolution, "approved" | "denied">;

// Who or what decided a request (approval.Decider), and the label that shows it.
// Settled and ended names are open: a newer daemon may send one this build
// does not know (ADR 0016).
export type Decider = { label: string } & (
  | { kind: "user"; surface: "notification" | "cli" }
  | { kind: "user"; surface: "web"; name?: SessionName }
  | { kind: "rule"; rule: RuleLabel }
  | { kind: "settled"; name: string }
  | { kind: "ended"; name: string }
);

export interface HistoryEntry {
  request: RequestRecord;
  resolution: Resolution;
  resolved_at: Timestamp;
  by: Decider;
}

export interface ProcessMatcher {
  // The executable of the process that the user sees as the requester.
  invoker?: Glob;
  exe?: Glob;
  name?: Glob;
  args?: Glob;
  cwd?: Glob;
  unit?: Glob;
}

// What a matching rule does with a request (approval.RuleAction).
export type RuleAction = "approve" | "ignore" | "deny";

// A decision made in advance about the requests whose requester, operation and
// parameter values it matches (approval.Rule, ADR 0020).
export interface Rule {
  action: RuleAction;
  // The clients that the rule matches.
  client: Glob[];
  process?: ProcessMatcher;
  // The operations that the rule decides; absent means every operation.
  operation?: Glob[];
  params?: Record<ParamName, Glob[]>;
}

// A rule from the config file (approval.ConfigRule).
export type ConfigRule = Rule & { name?: RuleLabel };

// A temporary rule (approval.MadeRule).
export type MadeRule = Rule & { id: RuleID; expires_at: Timestamp };

export type WSMessage =
  | WSSnapshotMessage
  | WSRequestCreatedMessage
  | WSRequestResolvedMessage
  | WSRequestExpiredMessage
  | WSRequestCancelledMessage
  | WSClientConnectedMessage
  | WSClientDisconnectedMessage
  | WSHistoryEntryMessage
  | WSRuleAddedMessage
  | WSRuleRemovedMessage;

export interface WSSnapshotMessage {
  type: "snapshot";
  version?: string;
  requests: PendingRequest[];
  clients: ClientInfo[];
  history: HistoryEntry[];
  config_rules: ConfigRule[];
  made_rules: MadeRule[];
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

export interface WSRuleAddedMessage {
  type: "rule_added";
  rule: MadeRule;
}

export interface WSRuleRemovedMessage {
  type: "rule_removed";
  id: RuleID;
}
