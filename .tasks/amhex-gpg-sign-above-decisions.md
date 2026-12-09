---
status: todo
tags: [approval, gpg, refactor]
---
# gpg signing sits on top of the decision flow

## Goal
The Manager knows one request type by name: `ApproveGPGSign`,
`RecordAutoApprovedGPGSign`, `CheckTrustedSigner`/`ListTrustedSigners`, and
`HistoryEntry.gpgResult`, which holds the signature until the thin client
fetches it. The user decides whether to sign; signing is what the gpg layer
does with that decision. Done when the layers are clear:

- the Manager only records a request and its decision, and knows no request
  type;
- a gpg layer asks the Manager for a decision, signs when it approves, and
  keeps the signature for the thin client to fetch through its own API;
- trusted signers decide through the decision flow, as a decider like a rule,
  not through Manager methods.

## Related
- Tahr82: introduced `Decision`, the user's or a rule's verdict on a request.
