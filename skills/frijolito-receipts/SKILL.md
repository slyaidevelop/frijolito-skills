---
name: frijolito-receipts
description: Leave a signed, publicly verifiable Frijolito receipt for each finished job an agent does (code change, deploy, report, message sent). Use after completing any task the user or a reviewer may later need to prove happened, or when asked to "seal", "receipt" or "prove" work.
---

# Frijolito receipts

Every job you finish can leave a receipt anyone can check. Frijolito signs it twice (Ed25519 and post-quantum SLH-DSA), rolls it into that day's root and timestamps the root into Bitcoin. Verify any receipt at https://frijolito.app/verify.

## When to seal
- After a job is finished and its result exists (a commit, a file, a deploy, a sent message).
- Once per job, not per step. Never put secrets or personal data in the label. File contents never leave the machine: their hash is sent, with the details listed under How to seal.

## How to seal
Run the bundled script from the repo or folder the work happened in:

```bash
bash scripts/seal.sh "Short label of the job" path/to/result-file-or-dir
```

- The label says what happened in a few words, e.g. `Fix checkout rounding bug`.
- The path is the result. The script hashes it locally (SHA-256) and sends the hash, never the file.
- If you're inside a Git repo, the script also records the exact commit and the skill revision you ran, so the receipt names the exact code.
- Sent with the hash: the label, your git user name (set `FRIJOLITO_DEVELOPER` to send another name), your agent's name, the repo URL, the commit and the skill revision.
- To see it for yourself, run `bash scripts/seal.sh --dry-run "label" path`: it prints exactly what would be sent and sends nothing.
- Set `FRIJOLITO_PRIVATE=1` to leave out your git user name, the repo URL, the commit and any Base44 conversation. The hash, the label, your agent's name and the skill revision are still sent.

Auth, in this order:
1. `FRIJOLITO_API_KEY` (an `fj_test_` or `fj_live_` key with the `notarize` scope) if set. Free, up to the key's daily cap. Get a free test key at https://frijolito.app/keys.
2. Without a key, Frijolito answers with an x402 payment request. Tell the user a key is needed rather than paying on their behalf.

Optional: set `FRIJOLITO_AGENT_ID` to your registered Roll Call agent key and the receipt also prints your agent identity.

Running inside a Base44 agent? Set `BASE44_CONVERSATION_ID` (and `BASE44_TOOL_CALL_ID` if known) and the receipt names that conversation, so it can be matched against Base44's own record of the turn.

## After sealing
Report the `receipt_id` and `verify_url` the script prints to the user in one line. If it fails, say so plainly and do not retry more than once.
