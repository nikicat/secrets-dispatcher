---
status: todo
tags: [unsmell, test]
---
# Leftovers of the 2026-11-23 01:19 unsmell run

## Goal
Done when each item below is fixed as its "Fix" says. Each sits on lines that
the run did not change, or needs a decision, so the run planned it instead of
fixing it.

### web tests

- `web/tests/auth.spec.ts:111-138` (duplication). The no-jti test hand-rolls
  the header, claims and HMAC that generateJWT builds; the changeset deleted
  the generateJWT doc sentence that said specs must not hand-roll one, and the
  jti single-use fact is stated both at test-utils.mts:70-71 and
  auth.spec.ts:114-116. Fix: generateJWT(secret, claims?) lets a caller
  override or omit claims; the test calls generateJWT(token, { jti: undefined
  }) and keeps only its own fact (why a missing jti is rejected). (b10-10)
- `web/tests/focus-request.spec.ts:32`, `web/tests/focus-request.spec.ts:39`,
  `web/tests/focus-request.spec.ts:48` (restated code). The helper docs restate
  their names in imperative form ("Deny a request via API.", "Check whether
  window.close() was called."). Fix: delete them; keep only spyWindowClose's
  (b) fact that the window stays open (b10-11)
- `web/tests/auto-approve.spec.ts:365-368`,
  `web/tests/auto-approve.spec.ts:411-414` (repeated derivation). The history
  entry for a request id is located by the same filter twice in one file (and
  request-id.spec.ts uses the same selector). Fix: a historyEntry(page, id)
  helper in test-utils.mts, used by both tests (b10-12)
- `web/tests/focus-request.spec.ts:272-290` (duplication). The expiration test
  inlines openFocused (273-275), spyWindowClose (279-284) and
  wasWindowCloseCalled (290) because those helpers close over the module
  `backend` and this test uses shortBackend. Fix: openFocused takes the backend
  (or becomes openFocused(page, id, on = backend)), and the test calls
  openFocused, spyWindowClose and wasWindowCloseCalled. (b10-6)
- `web/tests/focus-request.spec.ts:39-55`, `web/tests/approval.spec.ts:79-124`,
  `web/tests/auto-approve.spec.ts:28-31` (missing receiver). Every
  authenticated API call builds `Authorization: Bearer ${await
  backend.getAuthToken()}` by hand (about 30 sites across the specs), and
  denyRequest/cancelRequest never check res.ok, so a failed deny passes
  silently, while createGPGSignRequest on TestBackend does check it. Fix:
  TestBackend gets an authorized fetch (or Playwright request context with
  extraHTTPHeaders) plus resolve(id, "deny" | "cancel" | "approve") that throws
  on a non-ok status; specs use them. (b10-7)
- `web/tests/auto-approve.spec.ts:64-79`,
  `web/tests/auto-approve.spec.ts:161-198`,
  `web/tests/auto-approve.spec.ts:210-241` (duplication). The auto-approve rule
  literal (id, invoker_name, invoker_exe, request_type, collection, expires_at)
  is spelled ten times, each with `new Date(Date.now() + N).toISOString()`,
  while pending requests already have the pendingRequest fixture in
  test-utils.mts. Fix: test-utils.mts gets autoApproveRule(fields) with
  defaults beside pendingRequest, and an expiresIn(ms) helper shared with
  pendingRequest's expires_at. (b10-8)
- `web/tests/auto-approve.spec.ts:247-254`,
  `web/tests/auto-approve.spec.ts:281-290` (duplication). Two tests check "the
  timer ticks" the same way, a real 3s waitForTimeout and a textContent
  compare; the changeset moved Go tests off real-clock sleeps but these stay.
  Fix: Drive time with page.clock (install, then runFor) or assert with
  expect(timerEl).not.toHaveText(textBefore); share one expectTicks(timerEl)
  helper. (b10-9)
- `web/tests/notifications.spec.ts:31-36` (long comment). The
  installNotificationSpy doc runs four text lines, over the 3-line limit, and
  describes the spy's mechanism (records in window.__notificationCalls, reports
  permission). Fix: Keep the contract in up to two sentences, such as "Makes
  every document the page loads see a Notification spy with the given
  permission and visibility. notificationCalls reads what it recorded."
  (b11-12)
- `web/tests/history.spec.ts:216-234`, `web/tests/history.spec.ts:123-142`,
  `web/tests/history.spec.ts:168-190` (parameter bloat). makeHistoryEntry takes
  five positional parameters, three of them adjacent strings (id, invokerName,
  itemPath). itemPath is the same ".../collection/default/x" literal at all
  nine call sites, and type is never passed. The other history tests and
  request-id.spec.ts build the same { request: pendingRequest(...), resolution,
  resolved_at: now } literal inline. Fix: A historyEntry(resolution, fields:
  RequestFields) builder in test-utils.mts beside pendingRequest, stamping
  resolved_at; history and request-id specs use it, and makeHistoryEntry goes.
  (b11-5)
- `web/tests/history.spec.ts:51-89` (duplication). "history entry has correct
  structure in API response" runs against a backend whose log is always empty
  (the file's UI tests inject history through routeSnapshot), so the loop body
  never runs and the test passes vacuously. Its resolution list at 80-87 is a
  hand copy of Resolution in src/lib/types.ts:102-103, and the body is read
  untyped by key. Fix: Create a real request and resolve it first
  (createGPGSignRequest then deny), and type the body as { entries:
  HistoryEntry[] }; drop the resolution literal list. (b11-7)
- `web/tests/gpg-sign.spec.ts:576-598` (misleading name). The test title says
  "approve removes request from UI and adds to history" but the body checks
  only that the card disappears; the comment at 592-593 says gpg is expected to
  fail, so nothing about history is asserted. Fix: assert the history entry
  (approved or the gpg failure resolution) or retitle the test to what it
  checks (b11-8)
- `web/tests/gpg-sign.spec.ts:40-46` (primitive obsession). The GET
  /api/v1/pending body is cast to an inline shape with type: string, although
  PendingListResponse (src/lib/types.ts:88) names it. Fix: cast to
  PendingListResponse (b11-9)
- `web/tests/timestamp.spec.ts:49`, `web/tests/timestamp.spec.ts:56`,
  `web/tests/timestamp.spec.ts:62` (split protocol). The relative-time pattern
  /just now|minute|hour|day/ appears three times and the absolute-time pattern
  /\d{1,2}:\d{2}:\d{2}/ four times; each must agree with the app's formatter.
  Unchanged lines. Fix: two named constants (RELATIVE_TIME, ABSOLUTE_TIME) at
  the top of the file (b12-10)
- `web/tests/timestamp.spec.ts:8-10`, `web/tests/timestamp.spec.ts:42`,
  `web/tests/screenshots.spec.ts:268` (restated code). Comments that read the
  next line back ("Login and wait for history to appear", "Wait for both
  pending cards to appear", "Toggle to absolute", "Reload page", "Check
  localStorage", "Get status via REST API", "share one isolated backend
  instance"), and version-reload.spec.ts:38 restating authenticate's mechanism
  ("new JWT, same master token"). Some sit beside changed lines, all are
  unchanged. Fix: delete them (b12-11)
- `web/tests/screenshots.spec.ts:275-282` (concept mixing). The screenshot test
  clicks the commit-body toggle only if it is visible, though the gpg fixture
  always has a body, so a missing toggle passes silently; and it sleeps 500 ms
  for animations. Unchanged lines. Fix: Click the toggle unconditionally and
  pass animations "disabled" to page.screenshot instead of waitForTimeout.
  (b12-12)
- `web/tests/websocket.spec.ts:35-43`, `web/tests/websocket.spec.ts:95-103`,
  `web/tests/websocket.spec.ts:105-114` (misleading name). "reconnects after
  server restart" restarts nothing (it sleeps 500 ms and re-checks); "retry
  button appears on connection error" asserts the button is absent; "pending
  requests from REST API matches WebSocket snapshot" never looks at the
  WebSocket and mentions an "API-only mode"; "shows unauthenticated state
  without valid session" duplicates auth.spec.ts:29-33. Unchanged lines. Fix:
  Delete the restart and retry tests (version-reload.spec.ts covers a real
  restart), rename the pending test to what it checks, and delete the duplicate
  of auth.spec.ts. (b12-5)
- `web/tests/timestamp.spec.ts:29-35`, `web/tests/websocket.spec.ts:123-128`,
  `web/tests/websocket.spec.ts:150-155` (repeated derivation). Every
  authenticated REST call fetches getAuthToken() and spells `Authorization:
  Bearer ${token}` by hand, about 30 times across web/tests (three here, one in
  test-utils.mts:464). Unchanged lines in this batch. Fix: TestBackend.api, a
  Playwright APIRequestContext built with request.newContext({ baseURL: url,
  extraHTTPHeaders: { Authorization } }), disposed in cleanup; specs call
  backend.api.get("/api/v1/status"). (b12-6)
- `web/tests/version-reload.spec.ts:58-82`,
  `web/tests/version-reload.spec.ts:117-154` (duplication). The version test
  hand-rolls snapshot interception (routeWebSocket, JSON.parse, type ===
  "snapshot") that routeSnapshot/parseSnapshot in test-utils.mts own, and the
  snapshot-version test captures frames with addInitScript plus exposeFunction
  and casts to a hand-written { type; version? } where routeSnapshot's rewrite
  can capture the WSSnapshotMessage (as trust-rules.spec.ts:23-30 does). The
  close of the latest route ({ code 1006, "test-induced drop" }) is spelled
  twice. Unchanged lines. Fix: routeSnapshot also lets a test drop the latest
  connection (e.g. returns { send, drop }); the version test counts rewrites to
  pick the version and calls drop(); the snapshot-version test captures via
  rewrite. (b12-7)
- `web/tests/version-reload.spec.ts:4-11` (long comment). An eight-line file
  comment that narrates history ("Since sessions became server-side and
  in-memory (single-use login JWT fix)") and repeats the in-memory-session fact
  stated again at 28-30. Unchanged lines. Fix: Keep one sentence on why version
  reload is tested through WebSocket interception rather than a restart; the
  in-memory fact stays only at 28-30. (b12-8)
- `web/tests/timestamp.spec.ts:24-26` (speculative generality). beforeEach
  loads the app only to clear localStorage, but Playwright gives each test a
  fresh browser context, so storage is already empty. A dead page load per
  test. Unchanged lines. Fix: delete the goto and the localStorage.clear
  (b12-9)
- `web/tests/fixtures/test-utils.mts:464`,
  `web/tests/focus-request.spec.ts:39-55`, `web/tests/approval.spec.ts:79-124`
  (missing receiver). About 30 authenticated REST calls across all three web
  batches fetch backend.getAuthToken() and build `Authorization: Bearer
  ${token}` by hand (b10: approval, focus-request, auto-approve; b11: gpg-sign,
  history, request-id; b12: timestamp, websocket), and TestBackend's own
  createGPGSignRequest does it a fourth way. The token is TestBackend's, and
  every caller passes it back to fetch. Fix: TestBackend.api(path, init?) that
  adds the header and the base URL; the specs call it, and the few tests of the
  API's auth itself (400, 405, missing token) keep a raw fetch. (x-12)
