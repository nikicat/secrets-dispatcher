import { z } from "zod";

// The schemas of every JSON message the client receives. Each received type
// is the type of its schema (ADR 0029).

// Returns the schema of a Go slice field without omitempty, which Go encodes
// as null when the slice is nil. The schema reads null as an empty array
// (ADR 0029).
const goSlice = <T extends z.ZodType>(item: T) =>
  z
    .array(item)
    .nullable()
    .transform((items) => items ?? []);

// Checks whether the error says only that the value's own tag is unknown.
function namesNoVariant(error: z.ZodError): boolean {
  return error.issues.every(
    (issue) =>
      issue.code === "invalid_union" &&
      issue.path.length === 1 &&
      issue.path[0] === issue.discriminator,
  );
}

// The tag of a variant that this build does not know.
const OTHER = "other";

// A value of a variant that this build does not know. Its sent field holds the
// tag value that the daemon sent.
type OtherVariant<Tag extends string, Base> = Omit<Base, Tag> &
  Record<Tag, typeof OTHER> & { sent: string };

// Returns a schema that parses a known variant with the given union. A value
// whose tag this build does not know keeps only the fields of base (ADR 0016).
function openUnion<
  Options extends readonly z.core.SomeType[],
  Tag extends string,
  Base extends z.ZodObject,
>(known: z.ZodDiscriminatedUnion<Options, Tag>, base: Base) {
  type Other = OtherVariant<Tag, z.output<Base>>;
  const tag = known.def.discriminator;
  const other = base
    .extend({ [tag]: z.string() })
    // The computed key types the object by an index signature that drops the
    // fields of base, so a cast puts them back.
    .transform(
      ({ [tag]: sent, ...shared }) =>
        ({ ...shared, [tag]: OTHER, sent }) as Other,
    );
  // Its input type names the known variants, which a daemon of this build sends.
  return z
    .custom<z.input<typeof known>>()
    .transform((value, ctx): z.output<typeof known> | Other => {
      const parsed = known.safeParse(value);
      if (parsed.success) {
        return parsed.data;
      }
      const result = namesNoVariant(parsed.error)
        ? other.safeParse(value)
        : parsed;
      if (result.success) {
        return result.data;
      }
      // A raw issue must carry its input, which a parsed error leaves out.
      ctx.issues.push(
        ...result.error.issues.map((issue) => ({ input: undefined, ...issue })),
      );
      return z.NEVER;
    });
}

// The name of a Secret Service collection (dbus.CollectionName).
export const CollectionName = z.string();
export type CollectionName = z.infer<typeof CollectionName>;

// A shell pattern, as Go path.Match reads it (approval.Glob).
export const Glob = z.string();
export type Glob = z.infer<typeof Glob>;

// The ID of a request (approval.RequestID).
export const RequestID = z.string();
export type RequestID = z.infer<typeof RequestID>;

// A rule's ID (approval.RuleID).
export const RuleID = z.string();
export type RuleID = z.infer<typeof RuleID>;

// A rule's label (approval.RuleLabel).
export const RuleLabel = z.string();
export type RuleLabel = z.infer<typeof RuleLabel>;

// The name of the client that a request came through (approval.ClientName).
export const ClientName = z.string();
export type ClientName = z.infer<typeof ClientName>;

// The name that a frontend shows for a requester (approval.RequesterName, ADR 0016).
export const RequesterName = z.string();
export type RequesterName = z.infer<typeof RequesterName>;

// Who asks for a request, as approval.RequesterVariant.Subject writes it (ADR 0021).
export const Subject = z.string();
export type Subject = z.infer<typeof Subject>;

// A process's name as /proc/<pid>/comm gives it, which the process can set for
// itself (procutil.ProcessName).
export const ProcessName = z.string();
export type ProcessName = z.infer<typeof ProcessName>;

// A process ID (procutil.PID).
export const PID = z.int().positive();
export type PID = z.infer<typeof PID>;

// A user ID (procutil.UID).
export const UID = z.int().nonnegative();
export type UID = z.infer<typeof UID>;

// An absolute file path (procutil.Path).
export const Path = z.string();
export type Path = z.infer<typeof Path>;

// A D-Bus object path (dbus.ObjectPath).
export const ObjectPath = z.string();
export type ObjectPath = z.infer<typeof ObjectPath>;

// A connection's unique name on a D-Bus bus, such as ":1.42"
// (sender.UniqueName).
export const UniqueName = z.string();
export type UniqueName = z.infer<typeof UniqueName>;

// A systemd unit name (systemd.Unit).
export const SystemdUnit = z.string();
export type SystemdUnit = z.infer<typeof SystemdUnit>;

// The name of a browser session, given at login (approval.SessionName, ADR 0025).
export const SessionName = z.string();
export type SessionName = z.infer<typeof SessionName>;

// The root URL of an HTTP server, with no trailing slash (apiclient.BaseURL).
export const BaseURL = z.string();
export type BaseURL = z.infer<typeof BaseURL>;

// The VAPID public key that a push subscription names as its
// applicationServerKey (push.VAPIDPublicKey).
export const VAPIDPublicKey = z.string();
export type VAPIDPublicKey = z.infer<typeof VAPIDPublicKey>;

// A time, sent in RFC 3339 form.
export const Timestamp = z.iso
  .datetime({ offset: true })
  .transform((text) => new Date(text));
export type Timestamp = z.infer<typeof Timestamp>;

// The durations the web UI offers for a temporary rule, as Go duration strings.
export const ruleDurations = ["2m", "15m", "1h", "8h"] as const;
export type RuleDuration = (typeof ruleDurations)[number];

// The name of a git repository (approval.RepoName).
export const RepoName = z.string();
export type RepoName = z.infer<typeof RepoName>;

// A GPG key ID (approval.GPGKeyID).
export const GPGKeyID = z.string();
export type GPGKeyID = z.infer<typeof GPGKeyID>;

// A git object hash (approval.ObjectHash).
export const ObjectHash = z.string();
export type ObjectHash = z.infer<typeof ObjectHash>;

// Secret Service attributes (dbus.Attributes).
const Attributes = z.record(z.string(), z.string());

// One Secret Service object that a request is about: an item, or a collection
// (Go approval.SecretObject).
export const SecretObject = z.object({
  path: ObjectPath,
  // Absent when the path names no collection.
  collection: CollectionName.optional(),
  label: z.string(),
  attributes: Attributes.optional(),
});
export type SecretObject = z.infer<typeof SecretObject>;

export const ProcessInfo = z.object({
  name: ProcessName,
  pid: PID,
  exe: Path.optional(),
  args: z.array(z.string()).optional(),
  cwd: Path.optional(),
});
export type ProcessInfo = z.infer<typeof ProcessInfo>;

// The process that made a request. Its name is for display only, since the
// process can choose it.
export const Invoker = z.object({ name: ProcessName, pid: PID });
export type Invoker = z.infer<typeof Invoker>;

export const SenderInfo = z.object({
  // Absent when the request did not come over D-Bus.
  sender: UniqueName.optional(),
  // The PID the transport reports for the connection. Absent when it reports
  // none.
  connection_pid: PID.optional(),
  // Absent when the bus could not report it.
  uid: UID.optional(),
  // Absent without a /proc chain for the caller.
  invoker: Invoker.optional(),
  // The systemd unit of the process, which the process cannot choose.
  systemd_unit: SystemdUnit.optional(),
  process_chain: z.array(ProcessInfo).optional(),
});
export type SenderInfo = z.infer<typeof SenderInfo>;

// What every kind of gpg_sign request carries.
const GPGSignEnvelope = z.object({
  repo_name: RepoName,
  commit_msg: z.string(),
  author: z.string(),
  committer: z.string(),
  key_id: GPGKeyID,
  // The object the daemon signs, which the fields above describe.
  commit_object: z.string(),
});

// What a gpg_sign request signs: a commit, an annotated tag or a signed push.
// author holds the author, the tagger or the pusher, and commit_msg the commit
// message, the tag message or the pushed ref updates.
export const GPGSignInfo = z.discriminatedUnion("kind", [
  GPGSignEnvelope.extend({
    kind: z.literal("commit"),
    // Absent when zero or empty.
    changed_files: z.array(z.string()).optional(),
    insertions: z.int().nonnegative().optional(),
    deletions: z.int().nonnegative().optional(),
    parent_hash: ObjectHash.optional(),
  }),
  // target is the hash of the tagged object.
  GPGSignEnvelope.extend({
    kind: z.literal("tag"),
    tag_name: z.string().optional(),
    target: ObjectHash.optional(),
  }),
  // pushee is the URL pushed to.
  GPGSignEnvelope.extend({
    kind: z.literal("push"),
    pushee: z.string().optional(),
  }),
]);
export type GPGSignInfo = z.infer<typeof GPGSignInfo>;

// The data of each type of request (Go approval.*Payload).
export const GetSecretPayload = z.object({ objects: goSlice(SecretObject) });
export type GetSecretPayload = z.infer<typeof GetSecretPayload>;

export const UnlockPayload = z.object({ objects: goSlice(SecretObject) });
export type UnlockPayload = z.infer<typeof UnlockPayload>;

export const WritePayload = z.object({ object: SecretObject });
export type WritePayload = z.infer<typeof WritePayload>;

export const DeletePayload = z.object({ object: SecretObject });
export type DeletePayload = z.infer<typeof DeletePayload>;

export const SearchPayload = z.object({ attributes: Attributes.optional() });
export type SearchPayload = z.infer<typeof SearchPayload>;

// Names an operation, such as secret.read or github.issues.comment
// (approval.OperationName, ADR 0020).
export const OperationName = z.string();
export type OperationName = z.infer<typeof OperationName>;

// Names a parameter of an operation (approval.ParamName).
export const ParamName = z.string();
export type ParamName = z.infer<typeof ParamName>;

// Names a field that an approval shows (approval.FieldPath).
export const FieldPath = z.string();
export type FieldPath = z.infer<typeof FieldPath>;

// A parameter of an operation and its values (approval.Param).
export const Param = z.object({ name: ParamName, values: goSlice(z.string()) });
export type Param = z.infer<typeof Param>;

// The parameters of an operation (approval.Params).
export const Params = z.array(Param);
export type Params = z.infer<typeof Params>;

// An HTTP method, such as GET (approval.HTTPMethod).
export const HTTPMethod = z.string();
export type HTTPMethod = z.infer<typeof HTTPMethod>;

// A URL, as its text (approval.HTTPURL).
export const HTTPURL = z.string();
export type HTTPURL = z.infer<typeof HTTPURL>;

// A field that an operation's approval shows, with its value
// (approval.ShownField).
export const ShownField = z.object({ path: FieldPath, value: z.unknown() });
export type ShownField = z.infer<typeof ShownField>;

// The fields that an operation's approval shows (approval.ShownFields).
export const ShownFields = z.array(ShownField);
export type ShownFields = z.infer<typeof ShownFields>;

// What a request does (approval.Action, ADR 0021).
export const Action = z.string();
export type Action = z.infer<typeof Action>;

// The full name of what a request acts on (approval.TargetName, ADR 0021).
export const TargetName = z.string();
export type TargetName = z.infer<typeof TargetName>;

// The lines that decide a request's answer (approval.Description, ADR 0021).
export const Description = z.string();
export type Description = z.infer<typeof Description>;

// Names an API that the HTTP proxy serves, such as github
// (approval.HTTPAPIName).
export const HTTPAPIName = z.string();
export type HTTPAPIName = z.infer<typeof HTTPAPIName>;

// YAML text to paste into the config (approval.ConfigYAML).
export const ConfigYAML = z.string();
export type ConfigYAML = z.infer<typeof ConfigYAML>;

// The operation and the rule to declare for a refused HTTP request
// (approval.HTTPDraft, ADR 0019).
export const HTTPDraft = z.object({
  api: HTTPAPIName,
  operation: ConfigYAML,
  rule: ConfigYAML,
});
export type HTTPDraft = z.infer<typeof HTTPDraft>;

// One operation that an HTTP request runs, as its approval shows it, or a
// refused HTTP request that runs none (approval.HTTPRequestPayload, ADR 0019).
export const HTTPRequestPayload = z.object({
  operation: OperationName,
  params: Params.optional(),
  shown: ShownFields.optional(),
  method: HTTPMethod,
  url: HTTPURL,
  draft: HTTPDraft.optional(),
  action: Action,
  target: TargetName.optional(),
  description: Description.optional(),
});
export type HTTPRequestPayload = z.infer<typeof HTTPRequestPayload>;

export const SSHSignPayload = z.object({
  fingerprint: z.string(),
  comment: z.string().optional(),
  // Absent when the client did not say.
  destination: z.string().optional(),
});
export type SSHSignPayload = z.infer<typeof SSHSignPayload>;

// Who asks for a request (Go approval.Requester): a process on the session
// bus, a process that asks the SSH agent, or a process on a remote host, which
// is named by its client. Every variant carries what its bus reported.
export const Requester = SenderInfo.extend({
  // A newer daemon may send a type that this build does not know (ADR 0016).
  type: z.string(),
  name: RequesterName,
});
export type Requester = z.infer<typeof Requester>;

export const ProcessMatcher = z.object({
  // The executable of the process that the user sees as the requester.
  invoker: Glob.optional(),
  exe: Glob.optional(),
  name: Glob.optional(),
  args: Glob.optional(),
  cwd: Glob.optional(),
  unit: Glob.optional(),
});
export type ProcessMatcher = z.infer<typeof ProcessMatcher>;

// What a matching rule does with a request (approval.RuleAction).
export const RuleAction = z.enum(["approve", "ignore", "deny"]);
export type RuleAction = z.infer<typeof RuleAction>;

// A decision made in advance about the requests whose requester, operation and
// parameter values it matches (approval.Rule, ADR 0020).
export const Rule = z.object({
  action: RuleAction,
  // The clients that the rule matches.
  client: goSlice(Glob),
  process: ProcessMatcher.optional(),
  // The operations that the rule decides; absent means every operation.
  operation: z.array(Glob).optional(),
  params: z.record(ParamName, goSlice(Glob)).optional(),
});
export type Rule = z.infer<typeof Rule>;

// A rule from the config file (approval.ConfigRule).
export const ConfigRule = Rule.extend({ name: RuleLabel.optional() });
export type ConfigRule = z.infer<typeof ConfigRule>;

// A temporary rule (approval.MadeRule).
export const MadeRule = Rule.extend({ id: RuleID, expires_at: Timestamp });
export type MadeRule = z.infer<typeof MadeRule>;

// An answer that a notification's action gives a request (ADR 0025).
export const Verdict = z.enum(["approve", "deny"]);
export type Verdict = z.infer<typeof Verdict>;

const KnownChoice = z.discriminatedUnion("id", [
  z.object({ id: z.literal(Verdict.enum.approve) }),
  z.object({ id: z.literal("add_rule"), rule: Rule }),
  z.object({ id: z.literal(Verdict.enum.deny) }),
]);

// One answer that the user can give to a request (Go approval.Choice).
export const Choice = openUnion(KnownChoice, z.object({}));
export type Choice = z.infer<typeof Choice>;

// What every kind of request carries (ADR 0016).
const RequestEnvelope = z.object({
  id: RequestID,
  created_at: Timestamp,
  requester: Requester,
  choices: goSlice(Choice),
  action: Action,
  target: TargetName,
  description: Description,
});

const KnownRequestRecord = z.discriminatedUnion("type", [
  RequestEnvelope.extend({
    type: z.literal("get_secret"),
    data: GetSecretPayload,
  }),
  RequestEnvelope.extend({ type: z.literal("unlock"), data: UnlockPayload }),
  RequestEnvelope.extend({ type: z.literal("write"), data: WritePayload }),
  RequestEnvelope.extend({ type: z.literal("delete"), data: DeletePayload }),
  RequestEnvelope.extend({ type: z.literal("search"), data: SearchPayload }),
  RequestEnvelope.extend({ type: z.literal("ssh_sign"), data: SSHSignPayload }),
  RequestEnvelope.extend({ type: z.literal("gpg_sign"), data: GPGSignInfo }),
  RequestEnvelope.extend({
    type: z.literal("http_request"),
    data: HTTPRequestPayload,
  }),
]);

// The request types that this build knows.
export type RequestType = z.infer<typeof KnownRequestRecord>["type"];

// A request as a History entry carries it: the envelope, and the data that its
// type says. PendingRequest adds what only a pending request has.
export const RequestRecord = openUnion(
  KnownRequestRecord,
  RequestEnvelope.extend({ data: z.unknown() }),
);
export type RequestRecord = z.infer<typeof RequestRecord>;

export const PendingRequest = RequestRecord.and(
  z.object({ expires_at: Timestamp }),
);
export type PendingRequest = z.infer<typeof PendingRequest>;

const ClientEnvelope = z.object({ name: ClientName });

/** A client and how it reaches the dispatcher. */
export const ClientInfo = z.discriminatedUnion("transport", [
  ClientEnvelope.extend({ transport: z.literal("session_bus") }),
  ClientEnvelope.extend({ transport: z.literal("socket"), socket_path: Path }),
]);
export type ClientInfo = z.infer<typeof ClientInfo>;

// The daemon's status (api.StatusResponse).
export const StatusResponse = z.object({
  running: z.boolean(),
  clients: goSlice(ClientInfo),
  pending_count: z.int().nonnegative(),
  // Absent when the daemon serves no HTTPS listener (ADR 0025).
  https_url: BaseURL.optional(),
  vapid_public_key: VAPIDPublicKey,
});
export type StatusResponse = z.infer<typeof StatusResponse>;

// What a Web Push carries, one variant per event (pushnotify.message, ADR 0025).
export const PushMessage = z.discriminatedUnion("event", [
  z.object({
    event: z.literal("created"),
    id: RequestID,
    action: Action.optional(),
    target: TargetName.optional(),
    subject: Subject.optional(),
  }),
  z.object({ event: z.literal("ended"), id: RequestID }),
]);
export type PushMessage = z.infer<typeof PushMessage>;

// An action that a request's notification offers (ADR 0025).
export type NotificationAction = { action: Verdict; title: string };

// A tap on a notification, sent by a test that cannot tap a real one. Every
// build accepts it, since it grants nothing that the cookie does not (ADR 0025).
export const ClickMessage = z.object({
  click: z.object({ id: RequestID, action: Verdict.optional() }),
});
export type ClickMessage = z.infer<typeof ClickMessage>;

// The pending requests (api.PendingListResponse).
export const PendingListResponse = z.object({
  requests: goSlice(PendingRequest),
});
export type PendingListResponse = z.infer<typeof PendingListResponse>;

// What an action did (api.ActionStatus).
export const ActionResponse = z.object({
  status: z.enum([
    "approved",
    "denied",
    "cancelled",
    "created",
    "deleted",
    "authenticated",
    "revoked",
    "subscribed",
    "unsubscribed",
  ]),
});
export type ActionResponse = z.infer<typeof ActionResponse>;

// The body of an error answer from the API (apiclient.ErrorResponse).
export const ErrorResponse = z.object({ error: z.string() });
export type ErrorResponse = z.infer<typeof ErrorResponse>;

export type AuthState = "checking" | "authenticated" | "unauthenticated";

// How a request ended (approval.Resolution).
export const Resolution = z.enum([
  "approved",
  "denied",
  "expired",
  "cancelled",
  "ignored",
  "refused",
]);
export type Resolution = z.infer<typeof Resolution>;

// The resolutions that a request_resolved message reports.
export const ResolvedResult = Resolution.extract(["approved", "denied"]);
export type ResolvedResult = z.infer<typeof ResolvedResult>;

// What every decider carries: the label that a frontend shows (ADR 0016).
const DeciderEnvelope = z.object({ label: z.string() });

const UserDecider = DeciderEnvelope.extend({ kind: z.literal("user") });

// Settled and ended names are open: a newer daemon may send one this build
// does not know (ADR 0016).
const KnownDecider = z.discriminatedUnion("kind", [
  // A user on a surface this build does not know is a decider of kind other.
  z.discriminatedUnion("surface", [
    UserDecider.extend({ surface: z.enum(["notification", "cli"]) }),
    UserDecider.extend({
      surface: z.literal("web"),
      name: SessionName.optional(),
    }),
  ]),
  DeciderEnvelope.extend({ kind: z.literal("rule"), rule: RuleLabel }),
  DeciderEnvelope.extend({ kind: z.literal("settled"), name: z.string() }),
  DeciderEnvelope.extend({ kind: z.literal("ended"), name: z.string() }),
]);

// Who or what decided a request (approval.Decider).
export const Decider = openUnion(KnownDecider, DeciderEnvelope);
export type Decider = z.infer<typeof Decider>;

export const HistoryEntry = z.object({
  request: RequestRecord,
  resolution: Resolution,
  resolved_at: Timestamp,
  by: Decider,
});
export type HistoryEntry = z.infer<typeof HistoryEntry>;

// The state a WebSocket connection starts from.
export const WSSnapshotMessage = z.object({
  type: z.literal("snapshot"),
  version: z.string().default(""),
  requests: goSlice(PendingRequest),
  clients: goSlice(ClientInfo),
  history: goSlice(HistoryEntry),
  config_rules: goSlice(ConfigRule),
  made_rules: goSlice(MadeRule),
  notification_delay_ms: z.int().nonnegative().default(0),
});
export type WSSnapshotMessage = z.infer<typeof WSSnapshotMessage>;

export const WSMessage = z.discriminatedUnion("type", [
  WSSnapshotMessage,
  z.object({ type: z.literal("request_created"), request: PendingRequest }),
  z.object({
    type: z.literal("request_resolved"),
    id: RequestID,
    result: ResolvedResult,
  }),
  z.object({
    type: z.literal("request_expired"),
    id: RequestID,
    result: Resolution.extract(["expired"]),
  }),
  z.object({
    type: z.literal("request_cancelled"),
    id: RequestID,
    result: Resolution.extract(["cancelled"]),
  }),
  z.object({ type: z.literal("client_connected"), client: ClientInfo }),
  z.object({ type: z.literal("client_disconnected"), client: ClientInfo }),
  z.object({ type: z.literal("history_entry"), history_entry: HistoryEntry }),
  z.object({ type: z.literal("rule_added"), rule: MadeRule }),
  z.object({ type: z.literal("rule_removed"), id: RuleID }),
]);
export type WSMessage = z.infer<typeof WSMessage>;
