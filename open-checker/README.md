# Open checker for anyone's receipts

`open-check` reads signed receipts from any signer, not only Frijolito, and ties the receipts of several witnesses to one event. It shows who has spoken, who hasn't, where they differ, and what is known to be current.

It only reads. It never sends a receipt to anybody, Frijolito included. This is an early version, and an idea in testing rather than a standard.

## Try it

You need Node 20 or newer.

```sh
git clone https://github.com/slyaidevelop/frijolito-skills
cd frijolito-skills && npm install
npm test
node open-checker/bin/open-check.mjs open-checker/examples/one-disagrees.json \
  --keys open-checker/examples/keys.json --offline \
  --expect You=wallet.example --expect Agent=agent.example \
  --expect Shop=shop.example --expect Payment=pay.example \
  --as-of 2026-12-22T19:00:00Z
```

Every example is made up and signed with throwaway keys. To run it on your own file without cloning:

```sh
npx -y -p github:slyaidevelop/frijolito-skills open-check receipt.jws
```

`--help` lists every option.

## What it reads

1. **Receipts from the open draft:** the proposed `receipts` extension for the Personal Agent Protocol ([issue 134](https://github.com/personal-agent-protocol/personal-agent-protocol/issues/134)). A compact JWS with `alg` EdDSA or ES256, a `kid`, and `op_id`, `request_digest`, `scope`, `subject`, `dpop_kid` and `iat`.
2. **The same JWS with more signed fields.** These are our suggestion, not part of the draft: `iss`, `jti`, `type`, `facts` (`amount`, `max_amount`, `currency`, `item`, `status`, all text), `about`, `supersedes`, `follows`, `basis` (`saw` or `told`), `told_by` and `latest`. Fields it doesn't know are listed, never hidden.
3. **Frijolito receipts:** a receipt number or a receipt file.

Keys are found the draft's way: `https://<signer>/.well-known/poppy.json`, then the `jwks_uri` in its `receipts` entry. `organization.domain` must be the address that served the file. That look-up visits the signer's address, and an address can come from a receipt. So with `--expect` it visits only the signers you named, and it prints every address it visited. With `--keys` and `--offline` it looks nothing up.

## Two answers for each receipt

- **Signature:** `verified`, `refused` (something is wrong with the receipt) or `unchecked` (something kept us from checking). The last two are never mixed up.
- **Still current:** `unknown` from a signature alone. It becomes `confirmed` only when the same signer has signed a recent `status` that names its latest receipts, and nothing on that list is missing.

## One event, many witnesses

You say who should have spoken, with `--expect`. That list has to be yours, because whoever hands you the receipts could leave a witness out.

Only a link inside a signed receipt ties two receipts together:

| Link | How strong |
|---|---|
| Both signed the same request fingerprint | Both sides signed it |
| Each names the other | Both sides signed it |
| One names the other's fingerprint, or its order number at that address | One side signed it, and the result says so |
| Same amount within a day, or the same order text | A guess. Shown as "maybe", never counted |

Only a witness you expect can tie receipts together, so a stranger can't join two orders into one.

| Answer | Meaning |
|---|---|
| `agree` | Everyone you expected has spoken, and nothing differs |
| `disagree` | They differ, and both sides are shown |
| `incomplete` | Someone hasn't spoken |
| `refund_open` | The sale agrees, but only one side has signed that money went back |
| `withdrawn` | They agree it was called off |
| `outdated` | A signer says it has a newer receipt that isn't here |
| `not_compared` | Something couldn't be read as a yes or a no, or an amount is missing |
| `left_over` | Those tied in agree, but another receipt from an expected signer doesn't fit |
| `several`, `no_event`, `no_list` | More than one event, none at all, or you didn't say who to expect |

The command ends with 0 only when everything holds, 1 when something is wrong or disagrees, and 2 when it can't tell. It never votes and never picks a winner.

**Corrections and follow-ups.** `supersedes` replaces a receipt with a corrected one, and only the same signer can do that. `follows` records something that happened later, like a refund, and leaves the first receipt true. Two corrections of one receipt leave no latest word.

**Separate voices.** Signers that share a key, a key address, a parent address or a declared source count as one. The result says "at most", because nobody can prove that two companies didn't copy the same record without saying so.

## What it can't do

- Tell you the event happened. Signed means unchanged, and signed by that key.
- Tell you who a signer really is. A signer is whoever controls the key at that address.
- Know about a receipt nobody gave it.
- Know that agreeing receipts are about *your* purchase and not another real one. Give it `--event` or `--request`, or read the order number.
- Catch every lookalike address, or every pair of companies with one owner.
- Catch a signer that quietly backdates a receipt. Times come from each signer's own clock.
- Read item names cleverly. "Blue mug" and "Mug, blue" count as a difference.

## Where it follows the draft as written

The draft says that two payloads with one `op_id` are both unverified, so when you check an event, neither counts. That also leaves out a refund or a correction that keeps its order number. Issue 134 is discussing a change, and this checker should follow once the text does.

## How it was tested

`npm test` runs more than 100 cases, among them 20 ways that earlier versions were fooled and 20,000 random piles of receipts. Frijolito's receipts are checked against the files in [`test-vectors`](../test-vectors). It has not been tried on a live store or a live `poppy.json` yet. If it gets something wrong, please open an issue.
