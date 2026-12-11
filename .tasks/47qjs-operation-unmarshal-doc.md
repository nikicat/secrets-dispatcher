---
status: todo
tags: [proxy, refactor]
---
# Operation.UnmarshalYAML credits checkText with a parse failure

## Goal
`internal/httpproxy/operation.go:105-107`: The UnmarshalYAML doc says "when a template does not parse, as checkText does". But checkText errors when a template reads a name that the operation does not declare. A template that does not parse fails earlier, in texttmpl.Template.UnmarshalText. The doc ties the parse failure to the wrong function and never states the undeclared-name failure. The lines are unchanged.

Found by unsmell run 20261211-025306 (b2-5).

## Next
"Errors when the request names no protocol key or several, when the protocol does not read its value, when a template does not parse, as checkText does for its reads, or when the operation has a key that operationWire lacks." Or, better, keep the two apart: "...when a template does not parse or reads a name that the operation does not declare..."
