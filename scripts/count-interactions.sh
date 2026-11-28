#!/usr/bin/env bash
# count-interactions.sh — count DISTINCT Agent ID addresses that have
# interacted with the deployed TransKuroGate contract (hackathon
# Innovation-track eligibility: >= 30 distinct addresses during the
# submission period, 18 Nov - 9 Dec 2026).
#
# Read-only: fetches event logs from the public BSC RPC and counts
# distinct actor addresses. Run AFTER the contract is deployed:
#
#   ./scripts/count-interactions.sh [CONTRACT_ADDRESS] [DEPLOY_BLOCK]
#
# Defaults: CONTRACT_ADDRESS = predicted Phase 2 address
#           (0x87628219c201871c82cb27c8a04d99561d1cf036),
#           DEPLOY_BLOCK = env NEXT_PUBLIC_TRANSKUROGATE_DEPLOY_BLOCK
#           or 0 (whole chain is slow; pass the real deploy block).
# Requires: cast (Foundry), python3. No keys, no signing, no gas.
set -euo pipefail

CONTRACT="${1:-${TRANSKUROGATE_ADDRESS:-0x87628219c201871c82cb27c8a04d99561d1cf036}}"
FROM_BLOCK="${2:-${TRANSKUROGATE_DEPLOY_BLOCK:-0}}"
RPC="${BSC_RPC:-https://bsc-dataseed.binance.org}"

if ! command -v cast >/dev/null 2>&1; then
  echo "cast not found — export PATH=\"\$HOME/.foundry/bin:\$PATH\"" >&2
  exit 1
fi

CODE="$(cast code "$CONTRACT" --rpc-url "$RPC" 2>/dev/null || true)"
if [ -z "$CODE" ] || [ "$CODE" = "0x" ]; then
  echo "No code at $CONTRACT — the contract is not deployed yet."
  echo "Deploy first (see DEPLOY-VIA-AGENT.md), then re-run this script."
  exit 2
fi

LATEST="$(cast block-number --rpc-url "$RPC")"
echo "contract:   $CONTRACT"
echo "blocks:     $FROM_BLOCK .. $LATEST"
echo "rpc:        $RPC"
echo

# Fetch all logs from the contract in 4,000-block chunks (public RPC
# range limit), one JSON array per chunk, then count in Python.
TMPDIR_WORK="$(mktemp -d)"
trap 'rm -rf "$TMPDIR_WORK"' EXIT
CHUNK=4000
FROM="$FROM_BLOCK"
i=0
while [ "$FROM" -le "$LATEST" ]; do
  TO=$((FROM + CHUNK))
  [ "$TO" -gt "$LATEST" ] && TO="$LATEST"
  cast logs --from-block "$FROM" --to-block "$TO" --address "$CONTRACT" \
    --rpc-url "$RPC" --json > "$TMPDIR_WORK/chunk-$i.json" 2>/dev/null || echo "[]" > "$TMPDIR_WORK/chunk-$i.json"
  FROM=$((TO + 1))
  i=$((i + 1))
done

python3 - "$TMPDIR_WORK" <<'PYEOF'
import glob, json, sys
from pathlib import Path

# topic0 (event signature hash) -> (event name, indices of topics that
# hold ACTOR addresses; topic indices count from 1). Non-address topics
# (mintId, keyHash, requestHash, evidenceId, taskId) are excluded so a
# contract/hash is never counted as an interacting agent.
from Crypto.Hash import keccak as _keccak


def _sig(s):
    return "0x" + _keccak.new(digest_bits=256, data=s.encode()).hexdigest()

SIGNATURES = {
    "Attested(address,address,int8,bytes32,string,uint256)": ("Attested", [1, 2]),
    "SkillRegistered(address,string)": ("SkillRegistered", [1]),
    "SkillAttested(address,address,string)": ("SkillAttested", [1, 2]),
    "Claimed(bytes32,address,uint256)": ("Claimed", [2]),
    "SpendPolicySet(address,uint256,uint256,uint256)": ("SpendPolicySet", [1]),
    "Deposited(address,uint256)": ("Deposited", [1]),
    "SpendExecuted(address,address,uint256)": ("SpendExecuted", [1, 2]),
    "Heartbeat(address,bytes32,uint256)": ("Heartbeat", [1]),
    "ValidationRequested(bytes32,address,address,string)": ("ValidationRequested", [2, 3]),
    "ValidationResponded(bytes32,address,address,uint8,bytes32,string)": ("ValidationResponded", [2, 3]),
    "MemoryAnchored(address,bytes32,uint8,uint256)": ("MemoryAnchored", [1]),
    "MemoryAnchoredByGateway(address,address,bytes32,uint8,uint256)": ("MemoryAnchoredByGateway", [1, 2]),
    "ScopedKeyRegistered(address,bytes32,uint256,uint256)": ("ScopedKeyRegistered", [1]),
    "VersionLogged(address,bytes32,uint8,string)": ("VersionLogged", [1]),
    "EvidenceAnchored(address,address,bytes32,bytes32,uint8,uint256)": ("EvidenceAnchored", [1, 2]),
    "EvidenceChallenged(bytes32,address,address)": ("EvidenceChallenged", [2, 3]),
    "EvidenceResolved(bytes32,address,bool)": ("EvidenceResolved", [2]),
    "ThreatFlagged(address,address,bytes32)": ("ThreatFlagged", [1, 2]),
    "ThreatChallenged(address,address)": ("ThreatChallenged", [1, 2]),
    "ThreatResolved(address,address,bool)": ("ThreatResolved", [1, 2]),
    "ThreatUnflagged(address,address)": ("ThreatUnflagged", [1, 2]),
    "MemoryGatewayRegistered(address)": ("MemoryGatewayRegistered", [1]),
    "MemoryGatewayUnregistered(address)": ("MemoryGatewayUnregistered", [1]),
    "MemoryGatewayQuarantined(address,address,bool)": ("MemoryGatewayQuarantined", [1, 2]),
    "PQKeyBound(address,bytes32)": ("PQKeyBound", [1]),
}
TABLE = {_sig(k): v for k, v in SIGNATURES.items()}

def addr_of(topic):
    # 32-byte topic; an address occupies the last 20 bytes.
    t = topic[2:] if topic.startswith("0x") else topic
    if len(t) != 64 or t[:24] != "0" * 24:
        return None
    return "0x" + t[24:].lower()

distinct = set()
per_event = {}
unknown = 0
total = 0
for f in sorted(glob.glob(str(Path(sys.argv[1]) / "chunk-*.json"))):
    try:
        logs = json.load(open(f))
    except Exception:
        continue
    if not isinstance(logs, list):
        continue
    for log in logs:
        topics = log.get("topics") or []
        if not topics:
            continue
        entry = TABLE.get(topics[0].lower())
        total += 1
        if entry is None:
            unknown += 1
            continue
        name, idxs = entry
        per_event[name] = per_event.get(name, 0) + 1
        for i in idxs:
            if i < len(topics):
                a = addr_of(topics[i])
                if a:
                    distinct.add(a)

print(f"total logs read:      {total}")
print(f"unrecognised events:  {unknown}")
print()
print("interactions by event:")
for name in sorted(per_event):
    print(f"  {name:<28} {per_event[name]}")
print()
print(f"DISTINCT interacting addresses: {len(distinct)} / 30 required")
if len(distinct) >= 30:
    print("ELIGIBLE (>= 30 distinct Agent ID addresses).")
else:
    print(f"Need {30 - len(distinct)} more distinct addresses before 9 Dec 15:00 WIB.")
PYEOF
