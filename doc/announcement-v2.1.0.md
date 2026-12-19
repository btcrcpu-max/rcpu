# RCPU Core v2.1.0 公告 / Announcement

## 中文

【RCPU Core v2.1.0：PQ CT v5 进入 testnet 40000 演练，主网继续不启用 v5】

RCPU Core v2.1.0 已发布，包含 Scheme A 的 PQ CT v5 实现。**testnet 的 v5 激活高度为 40000**；**主网 v5 仍未排期**，主网 v4 继续禁用。

v5 主要变化：

- 新交易版本 5；
- `PQCTSTK5` 双 STARK/FRI proof 放入 witness，不再放入非 witness 交易数据；
- 支持 PQCT 私密转账和透明退出；
- 新增 `withdrawpqct` RPC；透明退出金额公开；
- PQCT 地址、commitment、note 格式保持不变；
- v4 交易在 testnet 40000 之后被拒绝，v4 输出可以由 v5 交易花费。

主网兼容性：主网透明 ML-DSA-65 继续在 40000 激活，旧 CT 在 40000 日落，ECDSA 日落仍为 145120；主网 v4 仍为 `INT_MAX`，主网 v5 也为 `INT_MAX`。

所有 testnet 节点、矿工、矿池和钱包必须在 testnet 高度 40000 前升级到 v2.1.0。旧版本不识别 v5 规则，可能在该高度和升级后的 testnet 分叉。主网本次不需要 reindex。

v5 采用 AI 辅助内部评审；没有人工密码学评审人独立评审，也没有外部审计。当前安全目标是基于内部并行重复论证的约 128-bit classical，不是形式化证明，也不是 128-bit quantum security。

发布页：https://github.com/btcrcpu-max/rcpu/releases/tag/v2.1.0

请用 SHA256SUMS 和 GPG 校验；Windows 包带 -unsigned 表示未做 Authenticode 签名。

## English

[RCPU Core v2.1.0: PQ CT v5 enters testnet rehearsal at height 40000; mainnet v5 remains unscheduled]

RCPU Core v2.1.0 is released with the Scheme A PQ CT v5 implementation. **Testnet activates v5 at height 40000**; **mainnet v5 remains unscheduled**, and mainnet v4 remains disabled.

v5 changes:

- new transaction version 5;
- `PQCTSTK5` dual STARK/FRI proof is carried in witness data instead of the non-witness transaction body;
- private PQCT transfers and transparent exit/withdraw are supported;
- new `withdrawpqct` RPC; the transparent exit amount is public;
- PQCT addresses, commitments and note format remain unchanged;
- v4 transactions are rejected after testnet height 40000, while v4 outputs can be spent by v5 transactions.

Mainnet compatibility: transparent ML-DSA-65 remains scheduled at 40000, legacy CT sunset remains at 40000, and ECDSA sunset remains at 145120. Mainnet v4 and v5 both remain `INT_MAX`.

Every testnet node, miner, mining pool and wallet operator must upgrade to v2.1.0 before testnet height 40000. Older versions do not enforce the v5 rules and may split from the upgraded testnet at that height. No mainnet reindex is required for this release.

v5 is under AI-assisted internal review; no human cryptography reviewer has independently reviewed it and no external audit has been completed. The target is approximately 128-bit classical security under the internal parallel-repetition argument, not a formal proof and not 128-bit quantum security.

Release: https://github.com/btcrcpu-max/rcpu/releases/tag/v2.1.0

Verify with SHA256SUMS and the GPG signature. Windows assets with the -unsigned suffix are not Authenticode-signed.
