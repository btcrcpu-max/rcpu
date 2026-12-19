# RCPU Core v2.2.0 公告 / Announcement

## 中文

【RCPU Core v2.2.0：主网 PQ CT v5 计划在区块 60000 激活】

RCPU Core v2.2.0 即将发布。主网 PQ CT v5（Scheme A）计划在**不早于区块 60000**激活，并将在 60000 - 2016 高度进行 go/no-go 复核；testnet v5 仍为 **40000**，regtest 为 600。主网 v4 继续禁用。若 testnet 需要 wire-format 变更或 go/no-go 未通过，主网高度将在后续版本重新排期。

v5 要点：

- 新交易版本 5；
- `PQCTSTK5` 双 STARK/FRI proof 放入 witness；
- 支持 PQCT 私密转账和透明退出；
- `withdrawpqct` RPC；透明退出金额公开；
- PQCT 地址、commitment 和 note 格式不变；
- v5 激活后拒绝 v4 交易，v4 输出可由 v5 交易花费。

评审口径：按项目决定，外部密码学审计改为 **AI 辅助内部审计**。内部 soundness/ZK 评审记录已更新：在相关假设下，它是构造性并行重复论证加内部对抗性评审，目标约为 128-bit **classical**，不是 128-bit quantum security。这不是正式形式化证明，也不是人工独立密码学评审。FRI 低度/Johnson 证明、标准模型 Fiat-Shamir 证明、形式化 ZK 模拟器和量子安全分析仍是正式数学层面的未完成项；项目所有者在排期主网 v5 时接受了这些残余风险。v5 应视为实验性隐私功能并持续观察。没有独立外部审计。

所有主网节点、矿工、矿池、交易所和钱包必须在主网高度 60000 前升级到 v2.2.0。v2.1.0 及更早版本不会在该高度执行 v5 规则，可能与升级节点分叉。主网本次不需要 reindex。

release 页：https://github.com/btcrcpu-max/rcpu/releases/tag/v2.2.0

请用 SHA256SUMS 和 GPG 校验；Windows 包带 -unsigned 表示未做 Authenticode 签名。

## English

[RCPU Core v2.2.0: mainnet PQ CT v5 planned for block 60000]

RCPU Core v2.2.0 is upcoming. Mainnet PQ CT v5 (Scheme A) is planned for **no earlier than height 60000**, with a go/no-go review at 60000 - 2016; testnet v5 remains at **40000** and regtest at 600. Mainnet v4 remains disabled. If testnet requires a wire-format change or the go/no-go review fails, the mainnet height will be re-scheduled in a later release.

v5 highlights:

- new transaction version 5;
- `PQCTSTK5` dual STARK/FRI proof in witness data;
- private PQCT transfers and transparent exit;
- `withdrawpqct` RPC; the transparent exit amount is public;
- PQCT address, commitment and note format remain unchanged;
- v4 transactions are rejected after v5 activation; v4 outputs can be spent by v5 transactions.

Review route: by project decision, the external cryptography audit requirement was replaced with an **AI-assisted internal audit**. The internal soundness/ZK review record has been updated: it is a constructive parallel-repetition argument plus an internal adversarial review, targeting approximately 128-bit **classical** security under those assumptions, not 128-bit quantum security. This is not a formal proof and not a human independent cryptography review. FRI low-degree/Johnson proof, standard-model Fiat-Shamir proof, a formal ZK simulator and quantum-security analysis remain formally open; the project owner accepted these residual risks when scheduling mainnet v5. Treat v5 as an experimental privacy feature under observation. No independent external audit was performed.

Every mainnet node, miner, mining pool, exchange and wallet operator must upgrade to v2.2.0 before mainnet height 60000. v2.1.0 and earlier do not enforce the v5 rules at that height and may split from upgraded nodes. No mainnet reindex is expected.

Release: https://github.com/btcrcpu-max/rcpu/releases/tag/v2.2.0

Verify with SHA256SUMS and the GPG signature. Windows assets with the -unsigned suffix are not Authenticode-signed.
