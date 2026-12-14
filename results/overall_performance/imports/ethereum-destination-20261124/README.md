# Ethereum 目标链导入（2026-11-24）

新增 Arbitrum、Avalanche、Base、BSC、Solana → Ethereum 五个方向，共 494 条有效样本。Base 为 94/100，另外四个方向各 100/100。Solana 的 100 条由原 10 条和补测 90 条组成，按各段原时钟校准值合并。

五个正式方向均有 samples.jsonl、summary.json、fees.json、config.json 和完整 batches/。原始独立目录保留，未覆盖、删除或重测。六条 Base 广播未确认记录保存在 base-ethereum/excluded/，不计入延迟统计，未重播。

各方向源 RPC、费用行情、广播 RPC、版本及运行时间不同，不能视为严格单变量对照。Base 本轮 finalized RPC 有停滞和 provider 高度差异；实时性定义为超过本轮初始 finalized 边界，不是按迁移时间重新选样，也不把等待采样的时间并入 T2。

原批次 summary.json 的分位数原样保留；正式目录统一以 nearest-rank 从原始逐条 T2 重算。T2 的 Accepted 为控制器观测目标链接收，不表示 Ethereum finalized。

[导入汇总](summary.json) · [迁移核验](migration.json) · [冻结测量代码](runtime/)
