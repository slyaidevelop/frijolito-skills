# Test files for Frijolito receipts

Eight signed test receipts, each with the answer a checker should give, plus one real receipt.

- `vectors/fj2-*.json` and `vectors/root-included-fj2.json`: made-up receipts. Each file has `bundle` (the receipt) and `expected` (`verdict` and `reason`). Three should be VALID and five INVALID.
- `vectors/test-keys.json`: the public keys to check them with. These are throwaway keys built from a public label. They are not Frijolito's keys, so frijolito.app answers UNKNOWN for these receipts, even where a test body says `production`.
- `vectors/canonical-json.json`: five inputs with their sorted-key JSON and SHA-256.
- `live-receipt.json`: a real receipt from December 22, 2026, as frijolito.app returned it. Check it with the published keys at https://frijolito.app/.well-known/frijolito-keys.json, not with the test keys.

## How to check one

1. Write `body` as JSON with sorted keys and no spaces (same output as RFC 8785 for these files). Its SHA-256 is `receipt_hash`, and `receipt_id` is `FJ2-` plus that hash.
2. `signature` is Ed25519 over the 32 hash bytes, by the key named in `body.issuer_key_id`.
3. Schema 2.1 also needs `pq_signature`, ML-DSA-65 over the same bytes, by the key in `body.issuer_pq_key_id`. Schema 2.0 must not carry one.
4. `root_proof`, when present: the leaf is SHA-256 of `0x00`, the receipt hash and the salt. The audit path (RFC 9162) leads to `merkle_root`. The root's own hash is signed with Ed25519 and SLH-DSA-SHA2-128s. The tree is not always full, so fold it with the recursive split from RFC 6962 and not by index parity: the tree behind the live receipt has 39 leaves.

VALID means the record is unchanged and Frijolito signed it. It does not prove that the event happened.

Not covered: corrections (a receipt that replaces another).
