#!/usr/bin/env python3
"""Builds the proposed version 2 vectors for the x402 delivery-receipt draft.

usage: python3 make-vectors.py delivery-receipt.vectors.json > v2-destination.vectors.json

Signs with the test seeds published in that file (endToEnd.seeds). Never trust those keys.
Needs the `cryptography` package with ML-DSA support. ML-DSA signing here is randomised, so a
second run gives different ml-dsa-65 bytes that verify the same way. Everything else is fixed.
"""
import base64, copy, hashlib, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

raw = open(sys.argv[1], 'rb').read()
base = json.loads(raw)
e2e = base['endToEnd']
seeds = e2e['seeds']['receiptKeys']
ed = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seeds['ed25519']))
ml = MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(seeds['ml-dsa-65']))
kid = {k['alg']: k['kid'] for k in e2e['directory']['keys']}
b64 = lambda b: base64.b64encode(b).decode()
jcs = lambda v: json.dumps(v, sort_keys=True, separators=(',', ':'), ensure_ascii=False).encode()

def sign(payload):
    rid = hashlib.sha256(jcs(payload)).hexdigest()
    msg = f'x402-delivery-receipt/1\n{rid}'.encode()
    assert len(msg) == 88
    return {'payload': payload, 'signatures': [
        {'alg': 'ed25519', 'kid': kid['ed25519'], 'signature': b64(ed.sign(msg))},
        {'alg': 'ml-dsa-65', 'kid': kid['ml-dsa-65'], 'signature': b64(ml.sign(msg))}]}

tx = lambda n: '0x5c6e' + '0' * 58 + n
OTHER = '0x' + '11' * 20

# One network, one transfer: the endToEnd payment, as version 2.
one = copy.deepcopy(e2e['receipt']['payload'])
one.update(version=2, destination=None)

# Two transfers. The example values of scheme_exact_nearintents.md, with made-up transactions.
terms = {'network': 'eip155:8453', 'asset': '0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913',
         'amount': '1000000', 'recipient': '0x209693Bc6afc0C5328bA36FaF03C514EF312287C'}
requirements = {
    'scheme': 'exact', 'network': 'eip155:42161', 'amount': '1005000',
    'asset': '0xaf88d065e77c8cC2239327C5EDb3A432268e5831',
    'payTo': '0x76b4c56085ED136a8744D52bE956396624a730E8', 'maxTimeoutSeconds': 300,
    'extra': {'assetTransferMethod': 'transaction-proof', 'assetDeliveryMethod': 'near-intents', 'destination': terms}}
settle = {
    'success': True, 'network': 'eip155:42161', 'transaction': tx('b1'), 'payer': one['payer'], 'amount': '1005000',
    'extra': {'destinationNetwork': terms['network'], 'destinationTxHash': tx('d1'), 'destinationAmount': terms['amount']}}
settle_no_hash = copy.deepcopy(settle); del settle_no_hash['extra']['destinationTxHash']
two = copy.deepcopy(one)
two.update({k: requirements[k] for k in ('network', 'asset', 'payTo', 'amount')},
           transaction=settle['transaction'], logIndex=41,
           destination={**terms, 'transaction': tx('d1'), 'logIndex': 7})

def edit(p, dest=None, **top):
    q = copy.deepcopy(p); q.update(top)
    if dest: q['destination'].update(dest)
    return q

changed = sign(two); changed['payload'] = edit(two, {'recipient': OTHER})   # signatures left as they were
missing = copy.deepcopy(one); del missing['destination']

fixtures = {
    'oneTransfer': sign(one),
    'twoTransfers': sign(two),
    'twoTransfersHashNotReported': sign(edit(two, {'transaction': None, 'logIndex': None})),
    'recipientChanged': changed,
    'recipientChangedResigned': sign(edit(two, {'recipient': OTHER})),
    'destinationAmountChangedResigned': sign(edit(two, {'amount': '100000'})),
    'destinationTransactionChangedResigned': sign(edit(two, {'transaction': tx('d2')})),
    'destinationNullResigned': sign(edit(two, destination=None)),
    'destinationNotInTerms': sign(edit(one, destination=two['destination'])),
    'destinationMissing': sign(missing),
    'destinationInVersion1': sign(edit(one, version=1)),
    'unknownVersion': sign(edit(two, version=3)),
}

ORDER = ['integrity', 'authentic', 'trusted', 'settlement', 'delivery']
ONE, TWO, NOHASH = ('/endToEnd/settle', '/endToEnd/requirements'), ('/version2/settle', '/version2/requirements'), ('/version2/settleHashNotReported', '/version2/requirements')
S = 'SETTLEMENT_MISMATCH'
plan = [  # fixture, observed payment, first level that does not pass, code, note
    ('oneTransfer', ONE, None, None, 'The endToEnd payment as a version 2 receipt: destination is present and null.'),
    ('twoTransfers', TWO, None, None, 'Every member of destination equals the accepted terms and the SettleResponse.'),
    ('twoTransfersHashNotReported', NOHASH, None, None, 'The SettleResponse has no destinationTxHash, so transaction and logIndex are null.'),
    ('recipientChanged', TWO, 'authentic', 'SIGNATURE_INVALID', 'destination.recipient edited after signing.'),
    ('recipientChangedResigned', TWO, 'settlement', S, 'The issuer itself signed another recipient. Only the accepted terms catch it.'),
    ('destinationAmountChangedResigned', TWO, 'settlement', S, 'destination.amount is not the accepted one.'),
    ('destinationTransactionChangedResigned', TWO, 'settlement', S, 'destination.transaction is not SettleResponse.extra.destinationTxHash.'),
    ('destinationNullResigned', TWO, 'settlement', S, 'The accepted terms have a destination and the receipt says there was none.'),
    ('destinationNotInTerms', ONE, 'settlement', S, 'The receipt names a second transfer that the accepted terms do not have.'),
    ('destinationMissing', ONE, 'integrity', 'PAYLOAD_FIELDS', 'Version 2 without the member. Absent is not null.'),
    ('destinationInVersion1', ONE, 'integrity', 'PAYLOAD_FIELDS', 'Version 1 keeps its nineteen members.'),
    ('unknownVersion', TWO, 'integrity', 'PAYLOAD_VERSION', 'A version the verifier does not know, with the member set of version 2. The code shows that version was checked first.'),
]
ref = lambda p: {'$ref': p}
runs = []
for name, (st, rq), level, code, note in plan:
    for path in ('session', 'archival'):
        levels = {}
        for l in ORDER:
            levels[l] = 'fail' if l == level else 'pass'
            if l == level: break
        runs.append({
            'id': f'version2/{name}/{path}', 'vector': f'/version2/fixtures/{name}', 'path': path, 'offline': False,
            'inputs': {'receipt': ref(f'/version2/fixtures/{name}/receipt'), 'directory': ref('/endToEnd/directory'),
                       'pinnedGovernanceKeys': ref('/endToEnd/governanceKeys'), 'now': ref('/endToEnd/now'),
                       'settle': ref(st), 'requirements': ref(rq), 'resourceUrl': ref('/endToEnd/resourceUrl'),
                       'method': 'GET', 'responseBody': ref('/endToEnd/body')},
            'levels': levels, 'valid': level is None,
            'longTermEvidence': path == 'archival' and level in (None, 'settlement', 'delivery'),
            'reason': None if level is None else {'level': level, 'code': code}, 'note': note})

json.dump({
    'about': 'Proposed vectors for payload version 2 of the x402 delivery-receipt draft. Overlay: add version2 as a top-level member of delivery-receipt.vectors.json and append expectedVerdicts. Every key, transaction and receipt here is made up for testing.',
    'overlayOn': {'file': 'specs/extensions/delivery-receipt.vectors.json', 'sha256': hashlib.sha256(raw).hexdigest()},
    'version2': {'requirements': requirements, 'settle': settle, 'settleHashNotReported': settle_no_hash, 'fixtures': {k: {'receipt': v} for k, v in fixtures.items()}},
    'expectedVerdicts': runs}, sys.stdout, indent=2, ensure_ascii=False)
print()
