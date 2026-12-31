# Frijolito skills: signed receipts for AI agents

**Frijolito** ([frijolito.app](https://frijolito.app)) is agent trust you can check. These open skills give any AI agent signed action receipts: every job your agent finishes leaves a receipt anyone can verify, signed twice (classic Ed25519 and post-quantum ML-DSA / SLH-DSA) and sealed into Bitcoin daily. Your files stay on your machine: only their hash is sent, along with the job label, your git user name, your agent's name, the repo URL and the commit. Run `seal.sh --dry-run` to print exactly what would be sent, or set `FRIJOLITO_PRIVATE=1` to leave out the name, repo and commit.

Works with Claude Code, Codex, Antigravity and other agents that load skills. MIT License.

```bash
npx skills add slyaidevelop/frijolito-skills
```

**frijolito-receipts**: a signed, verifiable receipt for every job your agent finishes. Verify any receipt at https://frijolito.app/verify.

## frijolito-witness-app

App-reported receipts for a Base44 app: one backend function and a 30-minute schedule seal Base44's own server stamps on the app's records (never contents) as Frijolito receipts. See `skills/frijolito-witness-app/SKILL.md`.

## Check any receipt yourself

The open checker verifies a Frijolito receipt on your own machine, without trusting frijolito.app: the daily root's Ed25519 and post-quantum SLH-DSA signatures, the Merkle inclusion proof (RFC 9162), and the receipt's own Ed25519 and ML-DSA-65 signatures when you give it the receipt file.

```sh
npx -y github:slyaidevelop/frijolito-skills FJ-20261212-011-f6b2c4234315
npx -y github:slyaidevelop/frijolito-skills ./FJ-....frijolito.json --offline
```

`--offline` makes no network call and uses the public keys pinned in `verify/frijolito-keys.json`. Online, the checker also confirms the keys frijolito.app publishes still match that pinned copy.

## Check receipts from anyone

`open-checker/` reads signed receipts from any signer and ties several witnesses to one sale: who has spoken, who hasn't, and where they differ. It's an early version. See [`open-checker/README.md`](open-checker/README.md).

## Check an x402 delivery receipt

`x402/` verifies the signed receipt an x402 seller can return after a payment, from any issuer, with no network call. See [`x402/README.md`](x402/README.md).
