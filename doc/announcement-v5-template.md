# PQ CT v5 announcement template

Use this template only after the AI-assisted internal review record and the
chosen activation height are complete. Fill the bracketed fields. Do not call
the result a human independent review, an external audit or a formally proved
128-bit system.

## 中文模板

【RCPU PQ CT v5 公告】

RCPU Core v[版本] 已发布。PQ CT v5 将在主网区块 [高度] 激活，区块 [高度]
起 PQ CT 交易必须使用 `PQCTSTK5` 证明格式；v4 证明在该高度后不再接受。

v5 使用两份独立 STARK/FRI 证明（独立 mask seed、transcript domain、FRI
domain），在同一交易版本、地址和 commitment 格式下将并行重复目标提高到约
128-bit。v4 输出不需要新地址或迁移桥，但在 v5 激活后必须用 v5 证明花费。

安全说明：v5 已完成项目 **AI 辅助内部评审**；该记录列出了剩余风险和项目
风险接受。**没有人工密码学评审人独立评审，也未进行独立外部密码学审计**，
正式 FRI/ZK 形式化证明仍属后续工作；当前目标为约 128-bit 经典并行重复目标，
不是 128-bit 量子安全性声明。

请所有节点、矿工、矿池和钱包在 [高度] 前升级到 v[版本]。v5 激活高度仍为
[高度]；旧节点不升级可能在首次 v5 交易出现时分叉。

发布页：[链接]

## English template

[RCPU PQ CT v5 announcement]

RCPU Core v[version] is released. PQ CT v5 will activate on mainnet at block
[height]. From block [height], PQ CT transactions must use the `PQCTSTK5`
proof format; v4 proofs are no longer accepted after that height.

v5 uses two independent STARK/FRI proofs (independent mask seeds, transcript
domains and FRI domains) and raises the parallel-repetition target to
approximately 128-bit while keeping the same transaction version, addresses and
commitment format. v4 outputs do not require a new address or migration bridge,
but after v5 activation they must be spent with a v5 proof.

Security note: v5 has completed the project's **AI-assisted internal review**,
which records residual risks and the project risk acceptance. **No human
cryptography reviewer has independently reviewed it and no independent external
cryptography audit has been performed**; a formal FRI/ZK proof remains future
work. The target is approximately 128-bit classical parallel repetition, not a
128-bit quantum-security claim.

All nodes, miners, mining pools and wallet operators must upgrade to
v[version] before block [height]. A legacy node can split from the v5 chain
when the first v5 transaction appears.

Release: [link]
