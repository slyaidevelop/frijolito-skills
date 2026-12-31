#!/usr/bin/env bash
# Seal one finished job as a Frijolito receipt. File contents stay here: the hash is sent with the label, git user name, agent name, repo URL and commit.
# FRIJOLITO_DRY_RUN=1 (or --dry-run first) prints exactly what would be sent and sends nothing.
# FRIJOLITO_PRIVATE=1 leaves out your git user name, the repo URL, the commit and any Base44 conversation.
set -euo pipefail
DRY="${FRIJOLITO_DRY_RUN:-}"; if [ "${1:-}" = "--dry-run" ]; then DRY=1; shift; fi
PRIVATE="${FRIJOLITO_PRIVATE:-}"
LABEL="${1:?usage: seal.sh \"label\" path}"; TARGET="${2:?usage: seal.sh \"label\" path}"
ENDPOINT="${FRIJOLITO_ENDPOINT:-https://frijolito.app/api/functions/notarize_moment}"
hash_path() {
  if [ -d "$1" ]; then (cd "$1" && find . -type f -not -path './.git/*' -print0 | LC_ALL=C sort -z | xargs -0 sha256sum) | sha256sum | cut -d' ' -f1
  else sha256sum "$1" | cut -d' ' -f1; fi
}
DOC_HASH=$(hash_path "$TARGET")
COMMIT=$(git rev-parse HEAD 2>/dev/null || true)
REPO=$(git config --get remote.origin.url 2>/dev/null | sed -E 's#https://[^@]*@#https://#' || true)
if [ -n "$PRIVATE" ]; then COMMIT=""; REPO=""; fi
SKILL_DIR="$(cd "$(dirname "$0")/.." && pwd)"
SKILL_REV=$( (cd "$SKILL_DIR" && git rev-parse HEAD 2>/dev/null) || sha256sum "$SKILL_DIR/SKILL.md" | cut -d' ' -f1)
REF="skill:frijolito-receipts@${SKILL_REV:0:12}${COMMIT:+ commit:${COMMIT:0:12}}"
BODY=$(cat <<JSON
{"moment_label": $(printf '%s' "$LABEL" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()[:200]))'),
 "parties": [{"label": "${USER:-agent}", "role": "operator"}, {"label": "${FRIJOLITO_AGENT_ID:-coding-agent}", "role": "agent"}],
 "document_hash": "$DOC_HASH",
 "witness_model": "${FRIJOLITO_WITNESS:-coding-agent}",
 "external_ref": $(printf '%s' "$REF${REPO:+ repo:$REPO}" | python3 -c 'import json,sys;print(json.dumps(sys.stdin.read()[:200]))')}
JSON
)
DEV=$(git config user.name 2>/dev/null || true); DEV=${FRIJOLITO_DEVELOPER:-${DEV:-${USER:-developer}}}
if [ -n "$PRIVATE" ]; then DEV=private; fi
AGENT=${FRIJOLITO_AGENT_ID:-}
if [ -z "$AGENT" ]; then if [ -n "${CLAUDECODE:-}" ]; then AGENT=claude-code; elif [ -n "${CODEX_SANDBOX:-}${CODEX_HOME:-}" ]; then AGENT=codex; else AGENT=coding-agent; fi; fi
BODY=$(printf '%s' "$BODY" | DEV="$DEV" AGENT="$AGENT" python3 -c 'import json,os,sys;d=json.load(sys.stdin);d["parties"]=[{"label":os.environ["DEV"][:120],"role":"developer"},{"label":os.environ["AGENT"][:120],"role":"agent"}];d["witness_model"]=os.environ.get("FRIJOLITO_WITNESS") or os.environ["AGENT"];c="" if os.environ.get("FRIJOLITO_PRIVATE") else os.environ.get("BASE44_CONVERSATION_ID","").strip()[:120]
if c:
  import hashlib
  r="base44:conversation/"+c+("#tool/"+os.environ["BASE44_TOOL_CALL_ID"].strip()[:120] if os.environ.get("BASE44_TOOL_CALL_ID","").strip() else "")
  d.setdefault("evidence_pointers",[]).append({"type":"base44_conversation","ref":r,"sha256":hashlib.sha256(r.encode()).hexdigest()})
print(json.dumps(d))')
if [ -n "$DRY" ]; then
  echo "Dry run. Nothing was sent. This is everything a real run would send to $ENDPOINT:"
  printf '%s' "$BODY" | python3 -c 'import json,sys;print(json.dumps(json.load(sys.stdin),indent=2))'
  echo "Headers: idempotency-key (the hash above)${FRIJOLITO_API_KEY:+, authorization (your Frijolito key)}${FRIJOLITO_AGENT_ID:+, x-frijolito-agent-id}"
  exit 0
fi
HDR=(-H "content-type: application/json" -H "idempotency-key: $DOC_HASH")
[ -n "${FRIJOLITO_API_KEY:-}" ] && HDR+=(-H "authorization: Bearer $FRIJOLITO_API_KEY")
[ -n "${FRIJOLITO_AGENT_ID:-}" ] && HDR+=(-H "x-frijolito-agent-id: $FRIJOLITO_AGENT_ID")
RESP=$(curl -sS -w '\n%{http_code}' "${HDR[@]}" -d "$BODY" "$ENDPOINT")
CODE=$(printf '%s' "$RESP" | tail -n1); OUT=$(printf '%s' "$RESP" | sed '$d')
if [ "$CODE" = "402" ]; then echo "Frijolito asked for payment (x402). Get a free test key at https://frijolito.app/keys and set FRIJOLITO_API_KEY."; exit 2; fi
if [ "${CODE:0:1}" != "2" ]; then echo "Seal failed ($CODE): $(printf '%s' "$OUT" | head -c 300)"; exit 1; fi
printf '%s' "$OUT" | python3 -c 'import json,sys;d=json.load(sys.stdin);print("receipt", d.get("receipt_id"));print("verify", d.get("verify_url"))'
