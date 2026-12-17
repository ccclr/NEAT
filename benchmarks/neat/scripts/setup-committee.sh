#!/usr/bin/env bash
# Shared committee setup for the local and public testnet runners.
# Public binding proofs for the deterministic localnet seeds used by localnet.sh.
NEAT_LOCAL_COMMITTEE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/local-committee.json"

bind_nodes() {
    local index
    local fee_args=()
    local binding argument
    if [[ -n "${NEAT_DEST_GAS_PRICE_WEI:-}" ]]; then fee_args=(--legacy --gas-price "$NEAT_DEST_GAS_PRICE_WEI"); fi
    echo "Binding localnet node identities on bartender."
    for ((index = 0; index < ${1:-4}; index++)); do
        binding="$(jq -er --argjson i "$index" '.[$i].binding[]' "$NEAT_LOCAL_COMMITTEE")"
        local args=()
        while IFS= read -r argument; do
            args+=("$argument")
        done <<< "$binding"
        cast send \
            "${fee_args[@]+"${fee_args[@]}"}" \
            --private-key "$DEST_DEPLOYER_KEY" \
            --json \
            --rpc-url "$DEST_HTTP" \
            "$BARTENDER_ADDR" \
            "setEd25519Address(address,bytes32,uint256,uint256,uint256,uint256,bytes)" \
            "${args[@]}" >/dev/null
    done
}

bootstrap_solana_target() {
    local authority="$1" committee="$2"
    shift 2
    local size="${NEAT_COMMITTEE_SIZE:-4}"
    local threshold=$((2 * size / 3 + 1))
    local wallet_helper="$REPO/benchmarks/neat/scripts/local-wallet-helper.mjs"
    local solana_helper="$REPO/benchmarks/neat/scripts/solana.py"
    shaker solana-oracle bootstrap --rpc "$SOLANA_RPC" --genesis-hash "$SOLANA_GENESIS" \
        --program-id "$SVM_PROGRAM" --authority "$authority" --topic facts \
        --endpoint "$DEMO_PRIMARY_WS" --source-contract "$LYQUID_CONTRACT" \
        --committee "$committee" --threshold "$threshold" "$@" \
        --signer-command "$wallet_helper" > "$WORK_DIR/svm-bootstrap.json"
    SVM_ACCOUNT="$(jq -er .oracle_account "$WORK_DIR/svm-bootstrap.json")"
    SEQ_ID="$(jq -er .sequence_backend_id "$WORK_DIR/svm-bootstrap.json")"
    demo_send 'configure_svm(bytes32,bytes32,bytes32)' \
        "$(python3 "$solana_helper" pubkey "$SOLANA_GENESIS")" \
        "$(python3 "$solana_helper" pubkey "$SVM_PROGRAM")" \
        "$(python3 "$solana_helper" pubkey "$SVM_ACCOUNT")"
}

wait_for_configured_nodes() {
    local timeout="$1" interval="$2" endpoint deadline
    for endpoint in "${DEMO_NODE_WS[@]}"; do
        deadline=$((SECONDS + timeout))
        until [[ "$(demo_call_at "$endpoint" 'get_configured() returns (bool)' 2>/dev/null || true)" == true ]]; do
            ((SECONDS < deadline)) || { echo "Configuration timeout: $endpoint" >&2; return 1; }
            sleep "$interval"
        done
    done
}
