---
status: todo
deps: [T5bh87]
tags: [web, notification]
---

# The browser notification is titled by its action

## Goal

Part of Tf02ak. `web/src/lib/notifications.ts` still titles a browser
notification `${typeLabel(request.type)} request`. ADR 0021 says a
notification is titled by its action, with the subject and the target as its
first line. Tpqx7w covers the desktop notification and Tkmcna the web card,
history and CLI, so neither names this one. Done when the browser notification
follows the desktop one's layout.

Found by unsmell run 20261210-125943 (finding b7-6).
