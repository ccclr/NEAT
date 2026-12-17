#!/usr/bin/env bash
# Start the local Solana runtime or deploy its receiver.
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$SCRIPT_DIR/../../.." && pwd)"
export NO_DNA=1

start() {
    command -v surfpool >/dev/null
    solana address >/dev/null
    mkdir -p "$REPO/target"
    SOLANA_WORK="$(mktemp -d "$REPO/target/neat-solana.XXXXXX")"
    echo "Solana local state: $SOLANA_WORK"
    cd "$SOLANA_WORK"
    exec surfpool start --offline --no-deploy --no-tui --no-studio --host 127.0.0.1 \
        --db "$SOLANA_WORK/state.sqlite" --surfnet-id neat-benchmark
}

deploy() {
    export PATH="${LYQUOR_BIN_DIR:-$REPO/target/neat-bin:$REPO/target/release}:$PATH"
    SOLANA_RPC="${SOLANA_RPC:-http://127.0.0.1:8899}"
    python3 - "$SOLANA_RPC" <<'PY'
import sys
from urllib.parse import urlparse
url=urlparse(sys.argv[1])
if url.scheme != 'http' or url.hostname not in ('127.0.0.1','localhost','::1'):
    raise SystemExit('Only local HTTP Solana endpoints are supported')
PY
    python3 "$REPO/benchmarks/neat/scripts/solana.py" check-v1 --rpc "$SOLANA_RPC"
    cargo-build-sbf --manifest-path "$REPO/toolchain/solana/program/Cargo.toml" --tools-version v1.57 \
        --sbf-out-dir "$REPO/toolchain/solana/target/deploy" -- --locked
    mkdir -p "$REPO/target"
    DEPLOY_DIR="$(mktemp -d "$REPO/target/neat-receiver.XXXXXX")"
    shaker solana-oracle deploy --rpc "$SOLANA_RPC" \
        --program "$REPO/toolchain/solana/target/deploy/lyquor_solana_oracle.so" > "$DEPLOY_DIR/deploy.json"
    PROGRAM="$(jq -er .programId "$DEPLOY_DIR/deploy.json")"
    echo "Deployment: $DEPLOY_DIR/deploy.json"
    printf 'export SVM_PROGRAM=%s\n' "$PROGRAM"
}

case "${1:-}" in
    start) start ;;
    deploy) deploy ;;
    *)
        echo 'Usage: solana.sh start|deploy' >&2
        exit 2
        ;;
esac
