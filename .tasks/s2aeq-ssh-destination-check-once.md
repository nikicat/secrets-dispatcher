---
status: todo
tags: [refactor, remote, duplication]
---
# procutil.SSHDestination checks for ssh twice and narrates its body

## Goal
`SSHDestination` (`internal/procutil/procutil.go:253-275`) spells
`comm == "ssh" || comm == "ssh.exe"` twice, once for the process and once
for each child. The body comments of `SSHDestination`, `parseSSHHost` and
`Invoker` (lines 256, 264, 284-285, 341, 346, 357) tell what the next line
does.

## Next
Name the check once, such as a `ProcessName.IsSSH` method, and delete the
narrating comments.

Found by unsmell run 20261211-174356 (b2-4, b2-6).
