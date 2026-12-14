# NEAT W1 主网实验结果（Clean）

正式结果共 30 个有向链对、2,976 条有效样本。Base → Solana 为 90 条，Ethereum → Avalanche 为 92 条，Base → Ethereum 为 94 条，其余 27 个方向各 100 条。

T2 = t_A_observed − t_P_calibrated_midpoint。正式汇总分位数使用 nearest-rank。下表单位秒，JSON/CSV 为毫秒。

| 方向 | 有效 / 原定 | T2 P50（秒） | T2 P95（秒） |
|---|---:|---:|---:|
| [arbitrum → avalanche](arbitrum-avalanche/summary.json) | 100 / 100 | 2.557 | 13.302 |
| [arbitrum → base](arbitrum-base/summary.json) | 100 / 100 | 1.403 | 10.301 |
| [arbitrum → bsc](arbitrum-bsc/summary.json) | 100 / 100 | 1.721 | 10.581 |
| [arbitrum → ethereum](arbitrum-ethereum/summary.json) | 100 / 100 | 12.554 | 25.882 |
| [arbitrum → solana](arbitrum-solana/summary.json) | 100 / 100 | 1.670 | 2.014 |
| [avalanche → arbitrum](avalanche-arbitrum/summary.json) | 100 / 100 | 1.796 | 2.131 |
| [avalanche → base](avalanche-base/summary.json) | 100 / 100 | 1.829 | 2.026 |
| [avalanche → bsc](avalanche-bsc/summary.json) | 100 / 100 | 2.066 | 2.312 |
| [avalanche → ethereum](avalanche-ethereum/summary.json) | 100 / 100 | 12.383 | 27.503 |
| [avalanche → solana](avalanche-solana/summary.json) | 100 / 100 | 3.049 | 3.512 |
| [base → arbitrum](base-arbitrum/summary.json) | 100 / 100 | 1.609 | 1.800 |
| [base → avalanche](base-avalanche/summary.json) | 100 / 100 | 2.764 | 10.414 |
| [base → bsc](base-bsc/summary.json) | 100 / 100 | 1.756 | 2.004 |
| [base → ethereum](base-ethereum/summary.json) | 94 / 100 | 11.068 | 14.432 |
| [base → solana](base-solana/summary.json) | 90 / 100 | 5.635 | 8.958 |
| [bsc → arbitrum](bsc-arbitrum/summary.json) | 100 / 100 | 6.849 | 8.028 |
| [bsc → avalanche](bsc-avalanche/summary.json) | 100 / 100 | 3.928 | 7.533 |
| [bsc → base](bsc-base/summary.json) | 100 / 100 | 1.387 | 1.577 |
| [bsc → ethereum](bsc-ethereum/summary.json) | 100 / 100 | 10.018 | 14.574 |
| [bsc → solana](bsc-solana/summary.json) | 100 / 100 | 2.307 | 2.752 |
| [ethereum → arbitrum](ethereum-arbitrum/summary.json) | 100 / 100 | 3.542 | 5.708 |
| [ethereum → avalanche](ethereum-avalanche/summary.json) | 92 / 100 | 4.895 | 7.319 |
| [ethereum → base](ethereum-base/summary.json) | 100 / 100 | 3.340 | 7.033 |
| [ethereum → bsc](ethereum-bsc/summary.json) | 100 / 100 | 3.618 | 6.085 |
| [ethereum → solana](ethereum-solana/summary.json) | 100 / 100 | 3.602 | 5.868 |
| [solana → arbitrum](solana-arbitrum/summary.json) | 100 / 100 | 2.194 | 2.836 |
| [solana → avalanche](solana-avalanche/summary.json) | 100 / 100 | 3.841 | 9.468 |
| [solana → base](solana-base/summary.json) | 100 / 100 | 9.296 | 9.618 |
| [solana → bsc](solana-bsc/summary.json) | 100 / 100 | 6.654 | 7.837 |
| [solana → ethereum](solana-ethereum/summary.json) | 100 / 100 | 15.379 | 16.517 |

[方向总表](directions.csv) · [方向索引](progress.json) · [文件校验和](SHA256SUMS.json)

## 文件组织

每个 source-destination 目录的 samples.jsonl、summary.json 是唯一正式结果；batches/ 保留相应原始批次、配置、委员会、时钟、运行日志和链上证据。样本的 evidence.path 相对于方向目录，batch_origin 可回查原始行。

新增五个 Ethereum 目标方向各带 config.json、fees.json。原始批次内部的路径字段作为原始记录保留，正式样本的引用已转换为本目录内可解析的相对路径。Solana 的两段原始数据在 batches/ 的 segments/ 中保留，正式样本只计一次。

[Ethereum 源链资料](imports/ethereum-source-20261122/README.md) · [Ethereum 目标链资料](imports/ethereum-destination-20261124/README.md) · [本次迁移核验](imports/ethereum-destination-20261124/migration.json)

## 统计边界与保留记录

Base → Ethereum：100 条实时样本中 94 条核验成功。6 条已签名但广播未确认，按用户要求排除并结束，未重播、未补测；详见 base-ethereum/excluded/。不得描述为 100/100 成功。

Solana → Ethereum：10+90 两段共 100 条，分别保留各段采样基线与时钟校准值，未将根目录和 segments/ 重复计数。Avalanche → Ethereum 使用误删后重测的 100 条批次。

既有 Base → Solana 保留 90 条；Ethereum → Avalanche 首轮 92/100，8 条排除记录和 3 笔不参与正式统计的恢复交易继续保留。

各方向测量时间、RPC、费用、排队与时钟条件不同，不能视为严格单变量对照。100 workers 为并发上限；Accepted 为目标链接收事件观测，不表示 Ethereum 最终确认。新增方向保留实时 finalized 采样边界，未使用历史重采样。

本次新增五方向采用复制迁入，独立结果目录 timing-v5-ethereum-destination-20261122 完整保留；原有 25 个方向文件保持字节不变。CLEANUP.json 是 2026-11-22 的历史清理记录，当前状态以 progress.json 和本次迁移核验为准。

## Public artifact

Historical RPC credentials in 16 archived batch configurations were replaced with `REDACTED_RPC_KEY`. The original endpoint hosts, measured samples, and on-chain evidence are included. `SHA256SUMS.json` describes the files in this public artifact.
