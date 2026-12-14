"""Ethereum initial-tip estimator matching Chainlink's BlockHistory defaults.

Pool four blocks with a one-block RPC query delay. Dynamic transactions contribute
maxPriorityFeePerGas; legacy transactions contribute gasPrice minus baseFeePerGas.
Each usable transaction has equal weight, including transactions with a zero tip.
Reference: chainlink-evm@d1ee27b0b587/pkg/gas/block_history_estimator.go.
"""

import asyncio
from collections import OrderedDict
import time


HISTORY_SIZE = 4
BLOCK_DELAY = 1
PERCENTILE = 50


def quantity(value):
    if not isinstance(value, str) or not value.startswith("0x"):
        raise ValueError("Expected an Ethereum hex quantity")
    parsed = int(value, 16)
    if parsed < 0:
        raise ValueError("Negative Ethereum quantity")
    return parsed


def usable_tip_caps(block):
    """Mirror IsUsable, EffectiveGasPrice, and EffectiveTipCap on Ethereum."""
    base_fee = quantity(block["baseFeePerGas"])
    transactions = block["transactions"]
    if not isinstance(transactions, list):
        raise ValueError("Full block transactions are unavailable")
    tips = []
    for tx in transactions:
        if not isinstance(tx, dict):
            raise ValueError("Expected full transactions, received transaction hashes")
        if quantity(tx["gas"]) == 0:
            continue
        kind = quantity(tx.get("type", "0x0"))
        if kind in (0, 1):
            if tx.get("gasPrice") is None:
                continue
            tip = quantity(tx["gasPrice"]) - base_fee
            if tip < 0:
                continue
        elif kind in (2, 3, 4):
            if tx.get("maxPriorityFeePerGas") is None:
                continue
            tip = quantity(tx["maxPriorityFeePerGas"])
            # Chainlink first requires an effective gas price to be available.
            if tx.get("gasPrice") is None:
                if tx.get("maxFeePerGas") is None:
                    continue
                cap = quantity(tx["maxFeePerGas"])
                if cap < base_fee or cap < tip:
                    continue
        else:
            continue
        tips.append(tip)
    return tuple(tips)


def percentile_tip(tips, floor_wei):
    if not tips:
        raise ValueError("No usable transactions in the four-block history")
    ordered = sorted(tips)
    market = ordered[(len(ordered) - 1) * PERCENTILE // 100]
    return market, max(floor_wei, market)


class BlockHistoryPriorityFee:
    """Cache by block hash and coalesce concurrent quote refreshes.

    Full blocks are fetched by hash and linked to the supplied head's parent,
    so a window never combines different forks. There is no floor-only fallback
    when a block or quote is unavailable: callers receive an error instead.
    """

    def __init__(self, fetch_block, floor_wei, emit=None):
        if floor_wei < 0:
            raise ValueError("Negative priority fee floor")
        self.fetch_block = fetch_block
        self.floor_wei = floor_wei
        self.emit = emit
        self.blocks = OrderedDict()
        self.quotes = OrderedDict()
        self.lock = asyncio.Lock()
        self.last_quote = None

    async def _block(self, block_hash, number):
        cached = self.blocks.get(block_hash)
        if cached is None:
            block = await self.fetch_block(block_hash)
            if not block or block.get("hash", "").lower() != block_hash:
                raise ValueError("Historical block hash does not match request")
            if quantity(block["number"]) != number:
                raise ValueError("Historical block height does not match ancestry")
            cached = {
                "number": number,
                "hash": block_hash,
                "parent": block["parentHash"].lower(),
                "tips": usable_tip_caps(block),
            }
            self.blocks[block_hash] = cached
            while len(self.blocks) > 16:
                self.blocks.popitem(last=False)
        if cached["number"] != number:
            raise ValueError("Cached block height does not match ancestry")
        return cached

    async def quote(self, head):
        head_hash = head["hash"].lower()
        head_number = quantity(head["number"])
        if head_number < HISTORY_SIZE:
            raise ValueError("Insufficient history for a four-block quote")
        async with self.lock:
            if head_hash in self.quotes:
                return self.quotes[head_hash]
            expected_hash = head["parentHash"].lower()
            tips = []
            sampled_hashes = []
            for number in range(head_number - BLOCK_DELAY, head_number - BLOCK_DELAY - HISTORY_SIZE, -1):
                block = await self._block(expected_hash, number)
                tips.extend(block["tips"])
                sampled_hashes.append(block["hash"])
                expected_hash = block["parent"]
            market, selected = percentile_tip(tips, self.floor_wei)
            quote = {
                "event": "priority_fee_quote",
                "algorithm": "chainlink_block_history",
                "head_number": head_number,
                "head_hash": head_hash,
                "window_first": head_number - BLOCK_DELAY - HISTORY_SIZE + 1,
                "window_last": head_number - BLOCK_DELAY,
                "sampled_hashes_newest_first": sampled_hashes,
                "block_delay": BLOCK_DELAY,
                "history_size": HISTORY_SIZE,
                "percentile": PERCENTILE,
                "usable_transactions": len(tips),
                "market_p50_wei": market,
                "floor_wei": self.floor_wei,
                "priority_fee_wei": selected,
                "quoted_at_unix": time.time(),
            }
            self.quotes[head_hash] = quote
            while len(self.quotes) > 16:
                self.quotes.popitem(last=False)
            if self.last_quote is None or head_number >= self.last_quote["head_number"]:
                self.last_quote = quote
            if self.emit:
                self.emit(quote)
            return quote
