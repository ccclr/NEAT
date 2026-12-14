# base → Ethereum

正式结果为 samples.jsonl、summary.json，共 94/100 条。

100 条实时样本中 94 条核验成功；6 条已签名但广播未确认，按用户要求排除并结束，未重播、未补测。延迟统计仅含 94 条成功样本。

T2 为已校准的 t_A − 首次 t_P，单位毫秒；分位数采用 nearest-rank。逐条 T2 和原始时间戳保持不变。

原始批次、运行日志、委员会、时钟和链上证据完整保存在 batches/base-live-drpc-blockhistory-100-20261124/。正式样本的 evidence.path 相对于本方向目录，batch_origin 指向未修改的原始行。raw 批次内保留原路径字段用于溯源；正式样本均可在本目录内独立解析。
