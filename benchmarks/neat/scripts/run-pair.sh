#!/usr/bin/env bash
# Fresh source/sequence backend and committee for a single directed pair.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
BENCH="$(cd "$SCRIPT_DIR/.." && pwd)"
REPO="$(cd "$BENCH/../.." && pwd)"
export PATH="${LYQUOR_BIN_DIR:-$REPO/target/neat-bin:$REPO/target/release}:$PATH"
export NO_DNA=1
export NO_PROXY="${NO_PROXY:+$NO_PROXY,}127.0.0.1,localhost"
export no_proxy="$NO_PROXY"
SOURCE="${1:?source chain required}"
DESTINATION="${2:?destination chain required}"
SOURCE="$(python3 -c 'import sys;sys.path.insert(0,sys.argv[1]);from benchmark import chain_name;print(chain_name(sys.argv[2]))' "$BENCH" "$SOURCE")"
DESTINATION="$(python3 -c 'import sys;sys.path.insert(0,sys.argv[1]);from benchmark import chain_name;print(chain_name(sys.argv[2]))' "$BENCH" "$DESTINATION")"
[[ "$SOURCE" != "$DESTINATION" ]] || { echo 'source must differ from destination' >&2; exit 2; }
export NEAT_COMMITTEE_SIZE="${NEAT_COMMITTEE_SIZE:-4}"
case "$NEAT_COMMITTEE_SIZE" in
    4|16) ;;
    *) echo 'NEAT_COMMITTEE_SIZE must be 4 or 16 for the local runner.' >&2; exit 2 ;;
esac
MESSAGES="${MESSAGES:-100}"
NEAT_WORKERS="${NEAT_WORKERS:-10}"
[[ "$MESSAGES" =~ ^[1-9][0-9]*$ && "$NEAT_WORKERS" =~ ^[1-9][0-9]*$ ]] ||
    { echo 'Require positive MESSAGES and NEAT_WORKERS.' >&2; exit 2; }
export LYQUOR_ETH_BROADCAST_CONCURRENCY="${LYQUOR_ETH_BROADCAST_CONCURRENCY:-100}"
[[ "$LYQUOR_ETH_BROADCAST_CONCURRENCY" =~ ^[1-9][0-9]*$ ]] &&
    ((LYQUOR_ETH_BROADCAST_CONCURRENCY <= 100)) ||
    { echo 'Broadcast concurrency must be between 1 and 100.' >&2; exit 2; }
chain_id() {
    case "$1" in
        ethereum) echo 31337 ;;
        arbitrum) echo 31338 ;;
        avalanche) echo 31339 ;;
        base) echo 31340 ;;
        bsc) echo 31341 ;;
        solana) echo 31342 ;; # Auxiliary EVM sequence backend only.
    esac
}
for tool in anvil cast forge shaker lyquor curl jq python3; do
    command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 2; }
done
python3 - "$NEAT_COMMITTEE_SIZE" <<'PY'
import socket
import sys
ports = [8545, 9545]
for index in range(int(sys.argv[1])):
    ports.extend((10080 + 1000 * index, 10087 + 1000 * index))
for port in ports:
    with socket.socket() as sock:
        sock.settimeout(.1)
        if sock.connect_ex(('127.0.0.1', port)) == 0:
            raise SystemExit(f'Port {port} is already in use; existing processes were not stopped.')
PY
python3 -c 'import aiohttp' >/dev/null 2>&1 || { echo 'Install benchmarks/neat/requirements.txt before deployment.' >&2; exit 2; }
. "$REPO/ldk/lyquid-examples/scripts/lib/demo.sh"
. "$REPO/ldk/scripts/lib/localnet.sh"
. "$SCRIPT_DIR/setup-committee.sh"
mkdir -p "$REPO/target"
WORK_DIR="${WORK_DIR:-$(mktemp -d "$REPO/target/neat-local.XXXXXX")}"
mkdir -p "$WORK_DIR"
WORK_DIR="$(cd "$WORK_DIR" && pwd)"
LOCALNET_WORK_DIR="$WORK_DIR/localnet"
EXTRA_PID=""
BUILD_DIR="$(mktemp -d "$WORK_DIR/build.XXXXXX")"
cleanup() {
    local status=$?
    if [[ -n "$EXTRA_PID" ]]; then
        kill "$EXTRA_PID" 2>/dev/null || true
        wait "$EXTRA_PID" 2>/dev/null || true
    fi
    rm -rf "$BUILD_DIR"
    localnet_down
    return "$status"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
export FOUNDRY_OUT="$BUILD_DIR/forge-out" FOUNDRY_CACHE_PATH="$BUILD_DIR/forge-cache"
SHAKER_EXECUTABLE="$(type -P shaker)"
shaker() { (cd "$BUILD_DIR" && "$SHAKER_EXECUTABLE" "$@"); }
DEST_HTTP=http://127.0.0.1:8545
DEST_WS=ws://127.0.0.1:8545
SEQUENCER_CHAIN_ID="$(chain_id "$DESTINATION")"
if [[ "$DESTINATION" == solana ]]; then
    # OracleDest is derived from the sequence namespace. A fresh EVM chain with
    # deterministic deploy addresses must not reuse a prior run's SVM account.
    SEQUENCER_CHAIN_ID="$(python3 -c 'import secrets; print(1000000 + secrets.randbits(48))')"
fi
export NEAT_SEQUENCE_ROLE=""
if [[ "$DESTINATION" == solana ]]; then
    export NEAT_SEQUENCE_ROLE=source_evm
fi
DEST_DEPLOYER_KEY="$DEMO_SIGNER_KEY"
SOURCE_HTTP=http://127.0.0.1:9545
SOURCE_WS=
SOURCE_CONTRACT=0x0000000000000000000000000000000000000000
SOURCE_AUTHORITY=""
SOLANA_RPC="${SOLANA_RPC:-http://127.0.0.1:8899}"
SOLANA_GENESIS=""
SVM_PROGRAM="${SVM_PROGRAM:-}"
if [[ "$SOURCE" == solana || "$DESTINATION" == solana ]]; then
    for tool in solana node; do
        command -v "$tool" >/dev/null || { echo "Missing tool: $tool" >&2; exit 2; }
    done
    python3 "$REPO/benchmarks/neat/scripts/solana.py" check-v1 --rpc "$SOLANA_RPC"
    SOLANA_GENESIS="$(cast rpc --rpc-url "$SOLANA_RPC" getGenesisHash | jq -er .)"
    # Only local RPCs are accepted by this experiment.
    python3 - "$SOLANA_RPC" <<'PY'
import sys
from urllib.parse import urlparse
url=urlparse(sys.argv[1])
if url.scheme != 'http' or url.hostname not in ('127.0.0.1','localhost','::1'):
    raise SystemExit('SOLANA_RPC must be a local HTTP endpoint')
PY
    SOURCE_AUTHORITY="$(solana address)"
fi
if [[ "$DESTINATION" == solana ]]; then
    [[ -n "$SVM_PROGRAM" ]] || { echo 'Set SVM_PROGRAM to the deployed local NEAT receiver program ID. See README.' >&2; exit 2; }
    MESSAGES="${MESSAGES:-10}"
    WARMUP=0
    ((MESSAGES + WARMUP <= 127)) || { echo 'Fixed-epoch SVM receiver supports at most 127 business messages including warmup (bootstrap consumes one nonce).' >&2; exit 2; }
fi
if [[ "$SOURCE" == solana ]]; then
    SOURCE_HTTP="$SOLANA_RPC"
    SOURCE_WS="${NEAT_SOLANA_WS:-}"
    SOURCE_IDENTITY="$SOLANA_GENESIS"
elif [[ "$NEAT_SEQUENCE_ROLE" == source_evm ]]; then
    SOURCE_HTTP="$DEST_HTTP"
    SOURCE_WS="$DEST_WS"
    SOURCE_IDENTITY="$SEQUENCER_CHAIN_ID"
else
    SOURCE_IDENTITY="$(chain_id "$SOURCE")"
    finality_args=(--slots-in-an-epoch 1)
    command anvil --host 127.0.0.1 --port 9545 --chain-id "$SOURCE_IDENTITY" --block-time "${BLOCK_TIME:-1}" \
        "${finality_args[@]+"${finality_args[@]}"}" \
        > "$WORK_DIR/source-anvil.log" 2>&1 &
    EXTRA_PID=$!
    _localnet_wait_anvil "$SOURCE_HTTP"
fi
# The shared localnet starts its sequencer itself. Keep its lifecycle and deterministic identities.
anvil() {
    local accounts=10
    local finality_args=()
    if [[ "$NEAT_COMMITTEE_SIZE" == 16 ]]; then accounts=16; fi
    if [[ "$NEAT_SEQUENCE_ROLE" == source_evm ]]; then finality_args=(--slots-in-an-epoch 1); fi
    # localnet_up starts this function in the background and tracks its PID.
    exec anvil "$@" --chain-id "$SEQUENCER_CHAIN_ID" --block-time "${BLOCK_TIME:-1}" --accounts "$accounts" \
        "${finality_args[@]+"${finality_args[@]}"}"
}
lyquor() {
    local cfg="$2"
    local json_cfg="${cfg%.toml}.json"
    python3 - "$cfg" "$SOURCE_HTTP" "$SOLANA_RPC" "$SOLANA_GENESIS" > "$json_cfg" <<'PY'
import json,sys,tomllib
from pathlib import Path
cfg,source,rpc,genesis=sys.argv[1:]
c=tomllib.loads(Path(cfg).read_text())
c['profile']['source_rpc']=source
c['profile']['sequencer_rpc']='http://127.0.0.1:8545'
if genesis:
    c['solana_destinations']=[dict(genesis_hash=genesis,rpc_url=rpc)]
print(json.dumps(c))
PY
    exec "$LYQUOR_EXECUTABLE" --config "$json_cfg"
}
# Resolve the binary before shadowing the command with the config adapter.
LYQUOR_EXECUTABLE="$(type -P lyquor)"
_localnet_deploy_bartender() {
    shaker deploy "$REPO/ldk/bartender/Cargo.toml" --is-bartender --endpoint "$1"
    _localnet_wait_bartender "$2"
}
if [[ "$NEAT_COMMITTEE_SIZE" == 16 ]]; then
    _LOCALNET_NODE_IDS=()
    _LOCALNET_SUBMITTER_KEYS=()
    mnemonic='test test test test test test test test test test test junk'
    for ((index = 0; index < NEAT_COMMITTEE_SIZE; index++)); do
        _LOCALNET_NODE_IDS+=("$(jq -er --argjson i "$index" '.[$i].node_id' "$NEAT_LOCAL_COMMITTEE")")
        _LOCALNET_SUBMITTER_KEYS+=("$(cast wallet private-key "$mnemonic" "$index")")
    done
fi
localnet_up multi "$NEAT_COMMITTEE_SIZE"
DEMO_TOPOLOGY=multi
read -r -a DEMO_NODE_WS <<< "$LOCALNET_NODE_WS_URLS"
DEMO_LOCALNET_PID="${_LOCALNET_PIDS[1]}"
DEMO_ANVIL_RPC="$DEST_HTTP"
DEPLOYER_ADDR="$(cast wallet address --private-key "$DEMO_SIGNER_KEY")"
BARTENDER_ADDR="$(cast compute-address "$DEPLOYER_ADDR" --nonce 2 | awk '/Computed Address:/ {print $3}')"
bind_nodes "$NEAT_COMMITTEE_SIZE"
forge build --root "$BENCH"
deploy_contract() {
    forge create --root "$BENCH" --rpc-url "$1" --private-key "$DEMO_SIGNER_KEY" --broadcast --json "$2" | jq -er .deployedTo
}
SINK=""
if [[ "$DESTINATION" != solana ]]; then
    SINK="$(deploy_contract "$DEST_HTTP" Sink)"
fi
demo_deploy neat-benchmark "$REPO/ldk/lyquid-examples/neat-benchmark/Cargo.toml"
demo_wait_for_lyquid "get_initializer() returns (address)"
IS_SVM=false
[[ "$SOURCE" == solana ]] && IS_SVM=true
demo_send 'configure_native_transfer_source(bool,string)' "$IS_SVM" "$SOURCE_IDENTITY"
SVM_ACCOUNT=""
SEQ_ID=""
if [[ "$DESTINATION" == solana ]]; then
    # Reuse the example's existing wallet adapter; no new wallet is created.
    for id in "${_LOCALNET_NODE_IDS[@]}"; do
        pubkey="$(python3 "$REPO/benchmarks/neat/scripts/solana.py" node-pubkey "$id")"
        solana --url "$SOLANA_RPC" airdrop 10 "$pubkey" >/dev/null
    done
    bootstrap_solana_target "$SOURCE_AUTHORITY" "$(IFS=,; echo "${_LOCALNET_NODE_IDS[*]}")"
else
    cast send --rpc-url "$DEST_HTTP" --private-key "$DEMO_SIGNER_KEY" "$SINK" 'setOracle(address)' "$LYQUID_CONTRACT" >/dev/null
    demo_send 'configure_evm(bytes32[],address)' "$(demo_node_ids_array)" "$SINK"
fi
# Configuration must have executed at every node before timing starts.
wait_for_configured_nodes 120 1
if [[ "$DESTINATION" != solana ]]; then
    demo_activate_oracle facts "$SINK" true
fi
export SOURCE DESTINATION SOURCE_HTTP SOURCE_WS SOURCE_IDENTITY SOURCE_CONTRACT SOURCE_AUTHORITY SOLANA_RPC SOLANA_GENESIS
export DEST_HTTP DEST_WS SINK SVM_PROGRAM SVM_ACCOUNT SEQ_ID LYQUID_CONTRACT LYQUID_TARGET DEMO_PRIMARY_WS WORK_DIR
export MESSAGES="${MESSAGES:-10}" WARMUP=0 CONFIRMATIONS="${CONFIRMATIONS:-2}"
export TIMEOUT="${TIMEOUT:-120}" BLOCK_TIME="${BLOCK_TIME:-1}"
export NETWORK=local
export NEAT_NODE_ENDPOINTS="$(IFS=,; echo "${DEMO_NODE_WS[*]}")"
python3 "$SCRIPT_DIR/prepare.py" config > "$WORK_DIR/run.json"
echo "Running $SOURCE → $DESTINATION; results: $WORK_DIR/results"
# Local fixture generation occurs before measurement; public runs never send source transfers.
python3 "$SCRIPT_DIR/prepare.py" wait "$WORK_DIR/run.json"
if [[ "$IS_SVM" == true ]]; then
    local_wallet_helper="$REPO/benchmarks/neat/scripts/solana.py"
    recipient="$(python3 "$local_wallet_helper" node-pubkey "${_LOCALNET_NODE_IDS[0]}")"
    for ((sample=0; sample<MESSAGES; sample++)); do
        solana --url "$SOLANA_RPC" --commitment finalized transfer --allow-unfunded-recipient "$recipient" 0.000000001 >/dev/null
    done
else
    for ((sample=0; sample<MESSAGES; sample++)); do
        receipt=$(cast send --json --rpc-url "$SOURCE_HTTP" --private-key "$DEMO_SIGNER_KEY" \
            --value 1wei 0x000000000000000000000000000000000000dEaD)
    done
    height=$(jq -r '.blockNumber' <<< "$receipt")
    deadline=$((SECONDS + 120))
    while (( $(cast block finalized --field number --rpc-url "$SOURCE_HTTP") < height )); do
        ((SECONDS < deadline)) || demo_die 'Local fixture did not finalize.'
        sleep 1
    done
fi
python3 "$BENCH/runner.py" --config "$WORK_DIR/run.json" --output "$WORK_DIR/results" \
    --messages "$MESSAGES" --workers "$NEAT_WORKERS" --timing finalized_snapshot
jq -e '.complete' "$WORK_DIR/results/summary.json" >/dev/null
