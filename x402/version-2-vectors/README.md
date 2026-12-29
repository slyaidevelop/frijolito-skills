# Test cases for version 2 of the x402 delivery receipt

Proposed vectors for the [`delivery-receipt` draft](https://github.com/x402-foundation/x402/issues/3758). In version 2 the signed payload has one more member, `destination`. It is always present, and `null` when the payment was a single transfer. Version 2 is a proposal and is not in the draft yet.

Everything here is made up for testing: the payments, the transactions and the receipts. They are signed with the test keys published in the draft's own vectors file, so never trust those keys.

## Files

- `v2-destination.vectors.json`: 12 receipts and 24 expected results, in the format of the draft's Appendix A.7. It is an overlay. Add its `version2` member to `delivery-receipt.vectors.json` (commit `d9027a5`) and append its `expectedVerdicts`.
- `make-vectors.py`: builds that file from the draft's vectors file. ML-DSA signing is randomised, so a second run gives different `ml-dsa-65` bytes that check out the same way.

## What each one shows

Each runs on both paths, `session` and `archival`.

| Receipt | Expected | What it shows |
|---|---|---|
| `oneTransfer` | valid | an ordinary payment, `destination` is `null` |
| `twoTransfers` | valid | all six members of `destination` match what the buyer saw |
| `twoTransfersHashNotReported` | valid | no delivery transaction was reported, so `transaction` and `logIndex` are `null` |
| `recipientChanged` | fails `authentic` | the recipient was edited after signing |
| `recipientChangedResigned` | fails `settlement` | the issuer signed another recipient, and only the accepted terms catch it |
| `destinationAmountChangedResigned` | fails `settlement` | the amount isn't the accepted one |
| `destinationTransactionChangedResigned` | fails `settlement` | the transaction isn't the one in the `SettleResponse` |
| `destinationNullResigned` | fails `settlement` | the terms have a destination and the receipt says there was none |
| `destinationNotInTerms` | fails `settlement` | the receipt names a second transfer the terms don't have |
| `destinationMissing` | fails `integrity` | absent is not `null` |
| `destinationInVersion1` | fails `integrity` | version 1 keeps its nineteen members |
| `unknownVersion` | fails `integrity` | version 3 with version 2's members, to show that `version` is checked first |

They don't cover every member of `destination`.

## What the expected results assume

- The first line of the signed message stays `x402-delivery-receipt/1`. The payload version is inside the signed payload.
- `network`, `asset`, `amount` and `recipient` are compared with `extra.destination` in the accepted terms, and `transaction` with `SettleResponse.extra.destinationTxHash`.
- `reason.code` is a diagnostic here, as in the draft.

A receipt that passes still doesn't prove that the first transfer paid for the second. That link is the issuer's signed word.
