import { Buffer } from "node:buffer";
import {
  type ChildProcess,
  spawn,
  type StdioOptions,
} from "node:child_process";
import { once } from "node:events";
import { setTimeout as sleep } from "node:timers/promises";
import process from "node:process";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { existsSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { createInterface } from "node:readline";
import { createHmac, randomBytes } from "node:crypto";
import type { AddressInfo } from "node:net";
import { preview, type PreviewServer } from "vite";
import {
  expect,
  type Locator,
  type Page,
  type WebSocketRoute,
} from "@playwright/test";
import type {
  Choice,
  ClickMessage,
  Decider,
  HistoryEntry,
  SecretObject,
  MadeRule,
  PendingListResponse,
  PendingRequest,
  RequestID,
  Rule,
  RuleID,
  RuleLabel,
  Timestamp,
  Requester,
  Resolution,
  SessionName,
  Verdict,
  WSMessage,
} from "../../src/lib/types.ts";
import { WSSnapshotMessage } from "../../src/lib/types.ts";
import type { SecretItemsRequest } from "../../src/lib/payload.ts";
import { apiPath, PUSH_PATH } from "../../src/lib/api.ts";
import { serviceWorkerURL } from "../../src/lib/service-worker.ts";

// The suite runs with cwd web/. The root is not derived from `import.meta.url`
// or `__dirname`, because Playwright may load this file in either module format.
export const PROJECT_ROOT = resolve("..");
if (!existsSync(join(PROJECT_ROOT, "go.mod"))) {
  throw new Error(
    `expected the repo root at ${PROJECT_ROOT} (cwd must be web/); ` +
      "launch the E2E suite via `pnpm test:e2e`",
  );
}

/** Returns the path of a binary that `make` builds into .build/. */
export function buildOutput(name: string): string {
  return join(PROJECT_ROOT, ".build", name);
}

const BINARY_PATH = buildOutput("secrets-dispatcher");

export interface TestBackend {
  url: string;
  cleanup: () => Promise<void>;
  generateLoginURL: () => Promise<string>;
  getAuthToken: () => Promise<string>;
  restart: (options?: BackendOptions) => Promise<void>;
  /** Logs the page in and resolves once it shows the connected client. */
  authenticate: (page: Page) => Promise<void>;
  /**
   * Logs the page in, with its snapshot changed as the given edit says.
   * Resolves once the page has that snapshot, to a function that sends the
   * page more messages.
   */
  openWith: (page: Page, edit?: SnapshotEdit) => Promise<SendToPage>;
  /**
   * Opens the app logged in, with the given entries as its history. Resolves
   * once the app shows them, to a function that sends the page more messages.
   */
  openWithHistory: (page: Page, history: HistoryEntry[]) => Promise<SendToPage>;
  /**
   * Posts a GPG sign request from the given client for the commit that
   * testCommit builds from the given fields, and returns its request ID once it
   * is pending. The request stays pending until the test resolves it. Errors
   * when the post fails before the request is pending.
   */
  createGPGSignRequest: (
    fields?: Partial<CommitFields>,
    client?: string,
  ) => Promise<RequestID>;
  /**
   * Resolves once the request is no longer pending and the page's History
   * shows it answered with the given verdict.
   */
  expectAnswered: (
    page: Page,
    id: RequestID,
    verdict: Verdict,
  ) => Promise<void>;
  /** Fetches the given API path as fetch does, with the backend's token. */
  api: (path: string, init?: RequestInit) => Promise<Response>;
  /** Returns the pending requests. Errors when the API refuses. */
  pending: () => Promise<PendingRequest[]>;
  /**
   * Resolves the pending request with the given ID as the action says. Errors
   * when the API refuses.
   */
  resolve: (id: string, action: "approve" | "deny" | "cancel") => Promise<void>;
  /** Revokes the browser session of the given name. Errors when the API refuses. */
  revoke: (name?: SessionName) => Promise<void>;
}

/** Settings that may change on each start of the backend, restarts included. */
export interface BackendOptions {
  /** Overrides the build version the backend reports. */
  version?: string;
}

/** The browser session that every fixture login starts (ADR 0025). */
export const TEST_SESSION: SessionName = "test";

/** The claims of a login JWT. */
export interface LoginClaims {
  iat: number;
  exp: number;
  // Login JWTs are single-use, keyed by jti: without a fresh nonce the backend
  // rejects every login after the first as a replay.
  jti?: string;
  name: SessionName;
}

/**
 * Returns a login JWT signed with the given secret, with fresh claims that the
 * given ones override.
 */
export function generateJWT(
  secret: string,
  overrides: Partial<LoginClaims> = {},
): string {
  const header = Buffer.from(
    JSON.stringify({ alg: "HS256", typ: "JWT" }),
  ).toString("base64url");

  const now = Math.floor(Date.now() / 1000);
  const claims = Buffer.from(
    JSON.stringify({
      iat: now,
      exp: now + 300,
      jti: randomBytes(16).toString("hex"),
      name: TEST_SESSION,
      ...overrides,
    }),
  ).toString("base64url");

  const signingInput = `${header}.${claims}`;
  const signature = createHmac("sha256", secret)
    .update(signingInput)
    .digest("base64url");

  return `${signingInput}.${signature}`;
}

/** Returns the History row of the request with the given ID. */
export function historyRow(page: Page, id: string): Locator {
  return page
    .locator(".history-entry")
    .filter({ has: page.locator(`.history-request-id[title="${id}"]`) });
}

// What the History shows for a request answered with each verdict.
const outcomes: Record<Verdict, RegExp> = {
  approve: /approved/i,
  deny: /denied/i,
};

/** Every verdict that a notification's action can give. */
export const VERDICTS = Object.keys(outcomes) as Verdict[];

/** Registers the service worker in the logged-in page and sends it the click. */
export async function clickInWorker(
  page: Page,
  click: ClickMessage,
): Promise<void> {
  await page.evaluate(
    async ({ message, url }) => {
      await navigator.serviceWorker.register(url);
      const registration = await navigator.serviceWorker.ready;
      registration.active!.postMessage(message);
    },
    { message: click, url: serviceWorkerURL },
  );
}

/** Resolves once the page has given the backend its push subscription. */
export async function pushSubscribed(page: Page): Promise<void> {
  await page.waitForResponse(
    (r) =>
      new URL(r.url()).pathname === apiPath(PUSH_PATH) &&
      r.request().method() === "PUT" &&
      r.ok(),
  );
}

/** Returns the value the page stored for the given setting, or null. */
export function storedSetting(
  page: Page,
  setting: { key: string },
): Promise<string | null> {
  return page.evaluate((k) => localStorage.getItem(k), setting.key);
}

/** Resolves once the page shows its connected client. */
export async function expectConnected(
  page: Page,
  options?: { timeout?: number },
): Promise<void> {
  await expect(page.getByText("client connected")).toBeVisible(options);
}

/**
 * The daemon shows only what the commit object says (ADR 0008), so only the
 * repository, key and changed files travel beside it. The rest goes into the
 * object.
 */
export interface CommitFields {
  repo_name: string;
  key_id: string;
  changed_files: string[];
  parent_hash?: string;
  author: string;
  committer: string;
  commit_msg: string;
}

/**
 * Returns the raw git commit object for the given commit, as git hands it to
 * gpg.
 */
export function buildCommitObject(commit: CommitFields): string {
  const lines = ["tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904"];
  if (commit.parent_hash) {
    lines.push(`parent ${commit.parent_hash}`);
  }
  lines.push(`author ${commit.author}`);
  lines.push(`committer ${commit.committer}`);
  return `${lines.join("\n")}\n\n${commit.commit_msg}\n`;
}

/** Returns a commit with test defaults, overridden by the given fields. */
export function testCommit(fields: Partial<CommitFields> = {}): CommitFields {
  return {
    repo_name: "test-repo",
    commit_msg: "test: commit",
    author: "Dev <dev@example.com> 1700000000 +0000",
    committer: "Dev <dev@example.com> 1700000000 +0000",
    key_id: "TESTKEY1",
    changed_files: ["main.go"],
    ...fields,
  };
}

/**
 * Returns a secret item with the given label in the given collection, as the
 * backend sends it.
 */
export function secretItem(collection: string, label: string): SecretObject {
  return {
    path: `/org/freedesktop/secrets/collection/${collection}/1`,
    label,
    attributes: {},
    collection,
  };
}

/** A request's type with the data, the action and the target of that type. */
export type RequestKind<R = PendingRequest> = R extends PendingRequest
  ? Pick<R, "type" | "data" | "action" | "target">
  : never;

export type SecretRequestType = SecretItemsRequest["type"];

// The type and data of a secret request of type T.
type SecretKind<T extends SecretRequestType> = Pick<
  Extract<PendingRequest, { type: T }>,
  "type" | "data"
>;

const secretKinds: {
  [T in SecretRequestType]: {
    action: string;
    named: (objects: SecretObject[]) => SecretObject[];
    of: (named: SecretObject[]) => SecretKind<T>;
  };
} = {
  get_secret: {
    action: "Read secret",
    named: all,
    of: (objects) => ({ type: "get_secret", data: { objects } }),
  },
  unlock: {
    action: "Unlock",
    named: all,
    of: (objects) => ({ type: "unlock", data: { objects } }),
  },
  write: {
    action: "Write secret",
    named: first,
    of: ([object]) => ({ type: "write", data: { object } }),
  },
  delete: {
    action: "Delete secret",
    named: first,
    of: ([object]) => ({ type: "delete", data: { object } }),
  },
};

function all(objects: SecretObject[]): SecretObject[] {
  return objects;
}

function first(objects: SecretObject[]): SecretObject[] {
  return objects.slice(0, 1);
}

// Returns the label of the one object, or how many there are.
function targetName(objects: SecretObject[]): string {
  if (objects.length === 1) return objects[0].label || objects[0].path;
  return objects.length === 0 ? "" : `${objects.length} items`;
}

/**
 * Returns the type, data, action and target of a request of the given type
 * for the given objects, as internal/approval/text.go derives them. A write or
 * a delete names only the first object.
 */
export function secretKind(
  type: SecretRequestType,
  ...objects: SecretObject[]
): RequestKind {
  const kind = secretKinds[type];
  const named = kind.named(objects);
  return {
    ...kind.of(named),
    action: kind.action,
    target: targetName(named),
  };
}

/**
 * Fields of a pending request that override the test defaults. A type is
 * given together with its data, or the default get_secret is kept.
 */
export type RequestFields = Partial<
  Omit<PendingRequest, "type" | "data" | "requester">
> &
  (RequestKind | { type?: undefined; data?: undefined }) & {
    requester?: Partial<Requester>;
  };

/** Returns the time the given number of milliseconds from now, as the API writes it. */
export function expiresIn(ms: number): string {
  return new Date(Date.now() + ms).toISOString();
}

/** Returns the decider that is the given rule. */
export function ruleDecider(rule: RuleLabel): Decider {
  return { kind: "rule", rule, label: `rule ${rule}` };
}

/** Returns the decider that is a user on the given surface. */
export function userDecider(
  surface: Extract<Decider, { kind: "user" }>["surface"],
): Decider {
  return { kind: "user", surface, label: `via ${surface}` };
}

// An ended or settled decider without its label, which is its name.
type NamedDecider =
  | Omit<Extract<Decider, { kind: "ended" }>, "label">
  | Omit<Extract<Decider, { kind: "settled" }>, "label">;

/** Returns the given ended or settled decider, labelled by its name. */
function namedDecider(decider: NamedDecider): Decider {
  return { ...decider, label: decider.name };
}

// The usual decider of each resolution.
const deciderOf: Record<Resolution, Decider> = {
  approved: userDecider("web"),
  denied: userDecider("web"),
  expired: namedDecider({ kind: "ended", name: "expiry" }),
  cancelled: namedDecider({ kind: "ended", name: "cancelled" }),
  ignored: namedDecider({ kind: "settled", name: "chrome_dummy" }),
  refused: namedDecider({ kind: "settled", name: "no_operation" }),
};

/**
 * Returns a history entry that ended now with the given resolution. Its request
 * has the given fields over pendingRequest's defaults. The decider defaults to
 * the usual one for the resolution.
 */
export function historyEntry(
  resolution: Resolution,
  fields: RequestFields = {},
  by: Decider = deciderOf[resolution],
): HistoryEntry {
  return {
    request: pendingRequest(fields),
    resolution,
    resolved_at: new Date().toISOString(),
    by,
  };
}

/**
 * Returns the temporary rule made for a request of
 * /usr/bin/<invoker>: it approves secret.read in the default collection.
 */
export function addedRuleOf(invoker: string): Rule {
  return {
    action: "approve",
    client: ["local"],
    process: { invoker: `/usr/bin/${invoker}` },
    operation: ["secret.read"],
    params: { collection: ["default"] },
  };
}

/** Returns the given rule as an approval made it, by default for 90s. */
export function madeRule(
  id: RuleID,
  rule: Rule,
  expiresAt: Timestamp = expiresIn(90_000),
): MadeRule {
  return { ...rule, id, expires_at: expiresAt };
}

/** The choices of a request whose add_rule choice adds the given rule. */
export function choicesWithAddRule(rule: Rule): Choice[] {
  return [{ id: "approve" }, { id: "add_rule", rule }, { id: "deny" }];
}

/** The choices of a request that cannot earn a rule. */
export const choicesWithoutAddRule: Choice[] = [
  { id: "approve" },
  { id: "deny" },
];

/**
 * Returns a pending request with test defaults, overridden by the given fields.
 * A partial `requester` is merged over the default process. A process gets the
 * name that the daemon gives it, unless the fields name it.
 */
export function pendingRequest({
  requester,
  ...fields
}: RequestFields): PendingRequest {
  const sender: Omit<Requester, "name"> & { name?: string } = {
    type: "process",
    sender: ":1.100",
    connection_pid: 1000,
    uid: 1000,
    invoker: { name: "test.service", pid: 1000 },
    ...requester,
  };
  const name =
    sender.type === "remote" ? "" : sender.invoker?.name || sender.systemd_unit;
  return {
    id: "test-request",
    ...secretKind("get_secret", secretItem("default", "Test Secret")),
    description: "",
    requester: { name: name ?? "", ...sender },
    created_at: new Date().toISOString(),
    expires_at: new Date(Date.now() + 300_000).toISOString(),
    choices: choicesWithAddRule(addedRuleOf("test")),
    ...fields,
  };
}

/** How `routeSnapshot` changes what the backend sends the page. */
export interface SnapshotEdit {
  /** Replaces the backend's snapshot. */
  rewrite?: (snapshot: WSSnapshotMessage) => WSSnapshotMessage;
  /** Messages the page receives right after the snapshot. */
  after?: WSMessage[];
}

/**
 * Sends a message to the page on its latest WebSocket connection. drop()
 * closes that connection as a network failure would, so the page reconnects.
 */
export type SendToPage = ((message: WSMessage) => void) & { drop: () => void };

interface SnapshotRoute {
  send: SendToPage;
  /** Resolves once the page has its first snapshot and the messages after it. */
  snapshotSent: Promise<void>;
}

/**
 * Connects the page's WebSocket to the backend, with each snapshot rewritten
 * by `rewrite` and followed by `after`. Every other message passes unchanged.
 */
async function routeSnapshot(
  page: Page,
  { rewrite = (snapshot) => snapshot, after = [] }: SnapshotEdit = {},
): Promise<SnapshotRoute> {
  let latest: WebSocketRoute | undefined;
  const snapshotSent = Promise.withResolvers<void>();
  await page.routeWebSocket("**/api/v1/ws", (ws) => {
    latest = ws;
    const server = ws.connectToServer();
    server.onMessage((message) => {
      const snapshot = parseSnapshot(message);
      if (!snapshot) {
        ws.send(message);
        return;
      }
      ws.send(JSON.stringify(rewrite(snapshot)));
      for (const next of after) ws.send(JSON.stringify(next));
      snapshotSent.resolve();
    });
  });
  const opened = (): WebSocketRoute => {
    if (!latest) throw new Error("the page has not opened its WebSocket");
    return latest;
  };
  const send = Object.assign(
    (message: WSMessage) => opened().send(JSON.stringify(message)),
    { drop: () => opened().close({ code: 1006, reason: "test-induced drop" }) },
  );
  return { send, snapshotSent: snapshotSent.promise };
}

/** Returns `message` as a snapshot, or null for any other frame. */
function parseSnapshot(message: string | Buffer): WSSnapshotMessage | null {
  if (typeof message !== "string") return null;
  let value: unknown;
  try {
    value = JSON.parse(message);
  } catch {
    return null; // not JSON
  }
  const snapshot = WSSnapshotMessage.safeParse(value);
  return snapshot.success ? snapshot.data : null;
}

/**
 * Starts Vite's preview server on an OS-assigned port. It serves the frontend
 * from web/dist/ and proxies /api/ requests, WebSocket upgrades included, to
 * the backend at backendUrl.
 */
function startFrontend(backendUrl: URL): Promise<PreviewServer> {
  return preview({
    root: join(PROJECT_ROOT, "web"),
    configFile: false,
    logLevel: "silent",
    preview: {
      host: "127.0.0.1",
      port: 0,
      proxy: {
        "/api": { target: backendUrl.origin, ws: true },
      },
    },
  });
}

/**
 * Writes a config that isolates the backend from the user's own, with one
 * session-bus client, and returns its path.
 */
async function writeTestConfig(stateDir: string): Promise<string> {
  const configPath = join(stateDir, "config.yaml");
  await writeFile(
    configPath,
    [
      "serve:",
      "    upstream:",
      "        type: socket",
      "        path: /dev/null",
      "    downstream:",
      "        - type: session_bus",
      "",
    ].join("\n"),
  );
  return configPath;
}

/** The flags and paths that every launch of one test backend shares. */
interface BackendLaunch {
  configPath: string;
  stateDir: string;
  extraArgs: readonly string[];
}

/**
 * Where a started backend serves and where it keeps its auth cookie, as its
 * startup log reports them.
 */
interface BackendReady {
  url: URL;
  cookieFile: string;
}

const READY_MESSAGE = "API server started";
const READY_TIMEOUT_MS = 5000;
const STOP_GRACE_MS = 2000;

/** Builds the argv that serves the API alone on listenAddr. */
function backendArgs(listenAddr: string, launch: BackendLaunch): string[] {
  return [
    "serve",
    "--api-only",
    "--notifications=false",
    // JSON records parse without the colour codes of the text format.
    "--log-format",
    "json",
    "--config",
    launch.configPath,
    "--state-dir",
    launch.stateDir,
    "--listen",
    listenAddr,
    ...launch.extraArgs,
  ];
}

/** Parses a line that holds a JSON object. Returns undefined for any other line. */
export function parseJSONLine(
  line: string,
): Record<string, unknown> | undefined {
  let value: unknown;
  try {
    value = JSON.parse(line);
  } catch {
    return undefined;
  }
  return typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : undefined;
}

/**
 * Parses the backend's startup record from one stderr line. Returns undefined
 * for any other line.
 */
function parseReadyLine(line: string): BackendReady | undefined {
  const record = parseJSONLine(line);
  if (
    record === undefined ||
    record.msg !== READY_MESSAGE ||
    typeof record.url !== "string" ||
    typeof record.cookie_file !== "string"
  ) {
    return undefined;
  }
  return {
    url: new URL(record.url),
    cookieFile: record.cookie_file,
  };
}

/** How to start a helper binary and recognise the line that says it is ready. */
export interface HelperLaunch<Ready> {
  path: string;
  args?: readonly string[];
  env?: NodeJS.ProcessEnv;
  /** The stream that carries the ready line; the other goes to the test's output. */
  readyOn: "stdout" | "stderr";
  /** Parses the ready record from one line. Returns undefined for any other line. */
  parseReady: (line: string) => Ready | undefined;
}

/**
 * Resolves with the first ready record on the child's ready stream. Errors
 * when the process fails to spawn, exits first, or is not ready within
 * READY_TIMEOUT_MS.
 */
async function waitForReady<Ready>(
  child: ChildProcess,
  { path, readyOn, parseReady }: HelperLaunch<Ready>,
): Promise<Ready> {
  const stream = child[readyOn]!;
  const signal = AbortSignal.timeout(READY_TIMEOUT_MS);
  const lines = createInterface({ input: stream, signal });
  let spawnError: Error | undefined;
  child.on("error", (err) => {
    spawnError = err;
    lines.close();
  });
  const output: string[] = [];
  try {
    for await (const line of lines) {
      const ready = parseReady(line);
      if (ready) return ready;
      output.push(line);
    }
  } finally {
    lines.close();
    // Keep draining the stream so the process never blocks on a full pipe.
    stream.resume();
  }
  if (spawnError) throw spawnError;
  const reason = signal.aborted
    ? "was not ready in time"
    : "exited before it was ready";
  throw new Error(`${path} ${reason}: ${output.join("\n")}`);
}

// Pipes the stream that carries the ready line, and passes the other through.
const stdioFor = {
  stdout: ["ignore", "pipe", "inherit"],
  stderr: ["ignore", "inherit", "pipe"],
} as const satisfies Record<HelperLaunch<unknown>["readyOn"], StdioOptions>;

/** A running helper binary that has reported it is ready. */
export class HelperProcess<Ready> {
  private constructor(
    private readonly child: ChildProcess,
    readonly ready: Ready,
  ) {}

  /**
   * Starts the binary and resolves once it is ready. Errors as waitForReady
   * does, after killing the process.
   */
  static async start<Ready>(
    launch: HelperLaunch<Ready>,
  ): Promise<HelperProcess<Ready>> {
    const child = spawn(launch.path, launch.args ?? [], {
      stdio: stdioFor[launch.readyOn],
      env: launch.env,
    });
    try {
      return new HelperProcess(child, await waitForReady(child, launch));
    } catch (err) {
      child.kill("SIGKILL");
      throw err;
    }
  }

  /**
   * Sends SIGTERM, then SIGKILL after STOP_GRACE_MS, and resolves once the
   * process exits.
   */
  async stop(): Promise<void> {
    const child = this.child;
    if (!child.pid || child.exitCode !== null || child.signalCode !== null) {
      return;
    }
    const exited = once(child, "exit");
    child.kill("SIGTERM");
    const killTimer = setTimeout(() => child.kill("SIGKILL"), STOP_GRACE_MS);
    try {
      await exited;
    } finally {
      clearTimeout(killTimer);
    }
  }
}

/** Starts a backend on listenAddr and resolves once it is ready. */
function startBackendProcess(
  listenAddr: string,
  { version }: BackendOptions,
  launch: BackendLaunch,
): Promise<HelperProcess<BackendReady>> {
  return HelperProcess.start({
    path: BINARY_PATH,
    args: backendArgs(listenAddr, launch),
    env: version ? { ...process.env, TEST_BUILD_VERSION: version } : undefined,
    readyOn: "stderr",
    parseReady: parseReadyLine,
  });
}

/**
 * Starts an isolated backend in API-only mode behind a Vite preview server.
 * Returns a handle that mints login URLs, restarts the backend and cleans
 * everything up.
 */
export async function startTestBackend(
  options: BackendOptions & Partial<Pick<BackendLaunch, "extraArgs">> = {},
): Promise<TestBackend> {
  const stateDir = join(
    tmpdir(),
    `secrets-dispatcher-test-${randomBytes(8).toString("hex")}`,
  );
  await mkdir(stateDir, { recursive: true });
  const launch: BackendLaunch = {
    configPath: await writeTestConfig(stateDir),
    stateDir,
    extraArgs: options.extraArgs ?? [],
  };

  // Port 0 lets the OS pick; restarts reuse the port so the proxy reconnects.
  let backend = await startBackendProcess("127.0.0.1:0", options, launch);

  const frontend = await startFrontend(backend.ready.url);
  const url = `http://localhost:${(frontend.httpServer.address() as AddressInfo).port}`;

  const getAuthToken = async (): Promise<string> =>
    (await readFile(backend.ready.cookieFile, "utf-8")).trim();

  const api = async (path: string, init: RequestInit = {}) => {
    const headers = new Headers(init.headers);
    headers.set("Authorization", `Bearer ${await getAuthToken()}`);
    return fetch(`${url}${path}`, { ...init, headers });
  };

  const pending = async (): Promise<PendingRequest[]> => {
    const res = await api("/api/v1/pending");
    if (!res.ok) throw new Error(`GET pending failed: ${res.status}`);
    return ((await res.json()) as PendingListResponse).requests;
  };

  const generateLoginURL = async (): Promise<string> =>
    `${url}/?token=${generateJWT(await getAuthToken())}`;

  const authenticate = async (page: Page): Promise<void> => {
    await page.goto(await generateLoginURL());
    await expectConnected(page);
  };

  const openWith = async (
    page: Page,
    edit?: SnapshotEdit,
  ): Promise<SendToPage> => {
    const route = await routeSnapshot(page, edit);
    await authenticate(page);
    // The page shows itself connected before its first snapshot arrives.
    // That snapshot would replace any request sent to the page before it.
    await route.snapshotSent;
    return route.send;
  };

  return {
    url,
    getAuthToken,
    generateLoginURL,
    authenticate,
    openWith,
    openWithHistory: async (page, history) => {
      const sendToPage = await openWith(page, {
        rewrite: (snapshot) => ({ ...snapshot, history }),
      });
      await expect(page.getByText("Recent Activity")).toBeVisible();
      return sendToPage;
    },
    api,
    resolve: async (id, action) => {
      const res = await api(`/api/v1/pending/${id}/${action}`, {
        method: "POST",
      });
      if (!res.ok) {
        throw new Error(`POST ${action} of ${id} failed: ${res.status}`);
      }
    },
    pending,
    expectAnswered: async (page, id, verdict) => {
      await expect
        .poll(async () => (await pending()).map((r) => r.id))
        .not.toContain(id);
      await expect(historyRow(page, id)).toContainText(outcomes[verdict]);
    },
    revoke: async (name = TEST_SESSION) => {
      const path = `/api/v1/sessions/${name}`;
      const res = await api(path, { method: "DELETE" });
      if (!res.ok) throw new Error(`DELETE ${path} failed: ${res.status}`);
    },
    createGPGSignRequest: async (fields = {}, client = "test-repo") => {
      const before = new Set((await pending()).map((r) => r.id));
      const commit = testCommit(fields);
      const posted = api("/api/v1/gpg-sign/request", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          client,
          gpg_sign_info: {
            commit_object: buildCommitObject(commit),
            repo_name: commit.repo_name,
            key_id: commit.key_id,
            changed_files: commit.changed_files,
          },
        }),
      });
      const newPendingID = async (): Promise<RequestID> => {
        for (;;) {
          const fresh = (await pending()).find((r) => !before.has(r.id));
          if (fresh) return fresh.id;
          await sleep(100);
        }
      };
      const failed = posted.then((res): never => {
        throw new Error(
          res.ok
            ? "gpg-sign request ended before it was pending"
            : `POST gpg-sign/request failed: ${res.status}`,
        );
      });
      return Promise.race([newPendingID(), failed]);
    },
    restart: async (restartOptions = {}) => {
      await backend.stop();
      backend = await startBackendProcess(
        backend.ready.url.host,
        restartOptions,
        launch,
      );
    },
    cleanup: async () => {
      await frontend.close();
      await backend.stop();
      await rm(stateDir, { recursive: true, force: true });
    },
  };
}
