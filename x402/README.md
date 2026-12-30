# Check an x402 delivery receipt

`verify-delivery-receipt.ts` checks the signed receipt an x402 seller can send back after a payment. It works for any issuer that follows the [`delivery-receipt` draft](https://github.com/x402-foundation/x402/issues/3758), v0.2.1, on x402 v2. That draft is a proposal, not an official x402 extension yet.

It makes no network call, to Frijolito or anyone else. You give it the documents and it answers.

## Try it

You need Node 22.18 or newer.

```sh
git clone https://github.com/slyaidevelop/frijolito-skills
cd frijolito-skills/x402 && npm install && npm test
```

## Use it in a client

The receipt's address and hash arrive in the `extensions` of the `PAYMENT-RESPONSE` header:

```ts
import { verifyDeliveryReceipt } from './verify-delivery-receipt.ts';

const responseBody = await paid.text(); // `paid` is the response you paid for
const settle = JSON.parse(atob(paid.headers.get('PAYMENT-RESPONSE')!));
const reference = settle.extensions['delivery-receipt'].info;

const receiptDocument = await (await fetch(reference.receiptUrl)).text();
const { issuer, keyDirectoryEpoch } = JSON.parse(receiptDocument).payload;
const directory = await (await fetch(`${issuer}/.well-known/x402-receipt-keys/epoch/${keyDirectoryEpoch}`)).json();

const verdict = await verifyDeliveryReceipt(
  { reference, receiptDocument, directory, directoryFetchedFrom: issuer, settle, requirements, resourceUrl, method, responseBody },
  { path: 'session' },
);
```

`requirements` are the payment terms your client accepted, and `resourceUrl` and `method` are the address it called and how (`GET`, `POST`). Fetch only addresses you're willing to visit, because the seller writes them.

## What it checks

It goes in order and stops at the first one that doesn't pass:

1. **integrity:** the receipt is well formed and matches its own ID and hash
2. **authentic:** the signature is good for a key in the issuer's directory
3. **trusted:** the directory is signed, belongs to the issuer, and allowed that key at that time
4. **settlement:** the payment is the one your client saw. If the same response carries an `offer-receipt`, it has to name the same payment.
5. **delivery:** the response body is the one the receipt was signed over

`path: 'session'` checks the Ed25519 signature. `path: 'archival'` checks every signature, the post-quantum ML-DSA-65 one included. `verdict.valid` is the answer, and `verdict.reason` says what failed.

## What it can't do

- Read the blockchain. It compares the receipt with the settlement response you give it.
- Say whether the answer you paid for was any good. It shows only that these are the bytes the seller signed for.

## How it was tested

`npm test` runs altered receipts and key lists, all made up and signed with throwaway keys. It also gives the draft's published answer on all 25 of its cases. To run those, set `X402_VECTORS` to a copy of the draft's `delivery-receipt.vectors.json`.

## Credit

The delivery receipt spec was started by John Romo ([@johnInarti](https://github.com/johnInarti)) of FractalAI, in [x402 issue 3758](https://github.com/x402-foundation/x402/issues/3758). FractalAI also publishes a [conformance kit](https://github.com/johnInarti/fractalai-lab/tree/main/estandar/delivery-receipt) that tests a receipt checker written in any language.

MIT License.
