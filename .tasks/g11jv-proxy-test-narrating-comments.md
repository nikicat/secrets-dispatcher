---
status: todo
tags: [proxy, refactor, restated-code]
---
# proxy_test.go's comments say what the next line does

## Goal
Seventeen `//` comments in `proxy_test.go` restate the next line ("// Create item", "// Get secrets").

Done when they go, keeping only reasons a line cannot show (such as ~446's "the burst rule does not cover it").

Found by unsmell run 20261210-234123 (`.git/unsmell/20261210-234123/findings/`, finding b4-9).
