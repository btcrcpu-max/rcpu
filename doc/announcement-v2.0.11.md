# RCPU Core v2.0.11 公告 / Announcement

## 中文

【RCPU Core v2.0.11 发布公告：主网不启用 PQ CT v4，40000 只激活 ML-DSA-65】

RCPU Core v2.0.11 已发布。主网区块 40000 仍按计划激活透明 ML-DSA-65 抗量子签名，旧 CT 仍在 40000 日落，ECDSA 日落仍为 145120；但 **PQ CT v4（64-bit，Goldilocks/STARK）主网激活已取消，不会在 40000 或之后上线**。v4 仅保留在 testnet/regtest 和研究中。

原因：当前 v4 的 STARK/FRI 证明系统受 64-bit Goldilocks 域限制，代数 soundness 上限约 2^-64，并非 128-bit。项目决定不把这个 64-bit 隐私池部署到主网。

后续路线：128-bit PQ CT v5 将作为独立证明系统和独立共识升级开发，目前**尚未在主网激活、尚未排期**。v5 采用**AI 辅助内部评审**；没有人工密码学评审人独立评审，独立外部评审保留为后续改进项，不作为当前上线门槛。v4 到 v5 没有自动迁移路径。

所有节点、矿工、矿池和钱包必须在 40000 前升级到 v2.0.11。v2.0.10 及更早版本仍会在 40000 激活 v4；如果旧节点继续运行且出现 v4 交易，可能发生链分叉。主网目前没有 v4 UTXO，无需 reindex。

发布页：https://github.com/btcrcpu-max/rcpu/releases/tag/v2.0.11

请用 SHA256SUMS 和 GPG 校验；Windows 包带 -unsigned 表示未做 Authenticode 签名。

## English

[RCPU Core v2.0.11: PQ CT v4 is not scheduled on mainnet; block 40000 activates ML-DSA-65 only]

RCPU Core v2.0.11 is released. Mainnet block 40000 still activates transparent ML-DSA-65 post-quantum signatures, the legacy CT sunset remains at 40000, and the ECDSA sunset remains at 145120. However, **PQ CT v4 (64-bit Goldilocks/STARK) is no longer scheduled on mainnet and will not activate at 40000 or later**. v4 remains available on testnet/regtest and for research.

Reason: the current v4 STARK/FRI proof system is capped by the 64-bit Goldilocks field at approximately 2^-64 algebraic soundness, not 128-bit. The project is not deploying that 64-bit privacy pool on mainnet.

Next step: a 128-bit PQ CT v5 will be a separate proof system and a separate consensus upgrade. It is **not scheduled or active on mainnet**. v5 uses an **AI-assisted internal review gate**; no human cryptography reviewer has independently reviewed it. Independent external review remains a future improvement item, and there is no automatic v4-to-v5 migration path.

Every node, miner, mining pool, and wallet operator must upgrade to v2.0.11 before block 40000. v2.0.10 and earlier still activate v4 at 40000; if legacy nodes remain online and a v4 transaction appears, a chain split is possible. Mainnet has no v4 UTXOs, so no reindex is required.

Release: https://github.com/btcrcpu-max/rcpu/releases/tag/v2.0.11

Verify with SHA256SUMS and the GPG signature. Windows assets with the -unsigned suffix are not Authenticode-signed.
