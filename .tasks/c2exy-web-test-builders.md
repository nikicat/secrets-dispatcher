---
status: todo
tags: [tests, web]
---
# gpg-sign e2e tests spell full commits and the deny cleanup inline

## Goal
- `web/tests/gpg-sign.spec.ts` spells a full commit literal at every
  createGPGSignRequest call, and repeats the deny cleanup fetch 13 times;
  focus-request.spec.ts and request-id.spec.ts have more copies.
- The expiration test in `focus-request.spec.ts` copies spyWindowClose and
  wasWindowCloseCalled inline.

Done when the tests build commits with a commit builder passing only the
fields each checks, the backend fixture's `resolve(id, "deny")` replaces the
inline cleanups, and the expiration test calls the two helpers.

Part of Tv45jy. Found by the 2026-11-22 20:25 unsmell run (`.git/unsmell/20261122-202523`) (b16-4, b16-7).
