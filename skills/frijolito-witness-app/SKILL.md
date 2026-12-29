---
name: frijolito-witness-app
description: "Give a Base44 app a tamper-evident history: signed receipts for when its records were created or changed, which anyone can check. Adds one backend function and a 30-minute schedule that seal Base44's own server stamps on the app's records (id, time, creator) as Frijolito receipts, verifiable by anyone at frijolito.app/verify. Use when a builder asks to witness or audit-trail their Base44 app or its agents, or to show a record hasn't been changed since it was sealed."
---

# Frijolito: witness this Base44 app

Base44 stamps every record on its servers with an id, created and updated time, and the creator's id. Nobody in the app can change those. This skill seals them, every 30 minutes, into Frijolito's daily receipt root: double-signed (Ed25519 + ML-DSA-65) and timestamped into Bitcoin. Only the stamps leave the app, with the app's name, table names and a record count, never record contents.

Pair it with the `frijolito-receipts` skill: an agent's own receipt that names a record (`base44:record/<Entity>/<id>`) can be matched against Base44's stamp for it.

## Install (do these in the Base44 project)

1. Copy `template/functions/frijolitoWitness/` to `base44/functions/frijolitoWitness/` (both files).
2. Copy `template/workflows/frijolito-witness.jsonc` to `base44/workflows/`.
3. Ask the owner to add two secrets in the app's Settings > Secrets (never in chat):
   - `FRIJOLITO_API_KEY`: a free test key from https://frijolito.app/keys
   - `FRIJOLITO_WITNESS_ENTITIES`: the entities to witness, comma separated, e.g. `Order,Booking,AgentRun`
   - Optional `FRIJOLITO_WITNESS_APP`: the name shown on receipts.
4. Deploy, then run the function once. It returns `sealed` with a receipt id and a `verify_url` when records changed in the last 35 minutes, or `records: 0` when nothing did.

## What to tell the owner

- Receipts appear at the returned `verify_url`; anyone can open it with no account.
- Test keys seal test receipts. Live keys come from Frijolito.
- Running it twice over the same records returns the same receipt.
