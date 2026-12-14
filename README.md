# frijolito skills

Install into Claude Code, Codex, Antigravity and other agents:

```bash
npx skills add slyaidevelop/frijolito-skills
```

**frijolito-receipts**: every job your agent finishes leaves a receipt anyone can check, signed classic and post-quantum and sealed into Bitcoin daily. Only hashes leave your machine. Verify at https://frijolito.app/verify.

## frijolito-witness-app

Make a Base44 app independently witnessed: one backend function and a 30-minute schedule seal Base44's own server stamps on the app's records (never contents) as Frijolito receipts. See `skills/frijolito-witness-app/SKILL.md`.

## Check any receipt yourself

The open checker verifies a Frijolito receipt on your own machine, without trusting frijolito.app: the daily root's Ed25519 and post-quantum SLH-DSA signatures, the Merkle inclusion proof (RFC 9162), and the receipt's own Ed25519 and ML-DSA-65 signatures when you give it the receipt file.

```sh
npx -y github:slyaidevelop/frijolito-skills FJ-20261212-011-f6b2c4234315
npx -y github:slyaidevelop/frijolito-skills ./FJ-....frijolito.json --offline
```

`--offline` makes no network call and uses the public keys pinned in `verify/frijolito-keys.json`. Online, the checker also confirms the keys frijolito.app publishes still match that pinned copy.
