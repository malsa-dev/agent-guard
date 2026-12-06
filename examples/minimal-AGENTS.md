# Minimal Agent Instructions

Keep this root file under 3.6 KB. Mechanical invariants (Git safety, secret protection, shell encoding) are enforced by `agent-guard` hooks — do not repeat them here.

## Judgment Rules

- Verify every change before reporting completion. Report failures and unverified items plainly.
- Commit and push only when explicitly requested. Never touch another contributor's uncommitted files.
- Before any irreversible external action (sending emails, deploying, publishing, spending money), show the exact target and contents and ask for approval.
- Never copy passwords, API keys, or personal credentials into replies, docs, logs, or commits.
- When a hook (`agent-guard`) blocks a command, follow the safer alternative in the block reason instead of routing around it.
- Keep detailed domain guides in separate reference files and read them only when working on that domain.
