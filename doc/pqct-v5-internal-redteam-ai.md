# RCPU Core v2.2.0 — PQ CT v5 内部对抗性评审（AI 第二角色）

**审计对象**：RCPU Core v2.2.0 (`b42a4b5`)，增量范围 `v2.1.0..v2.2.0`
**评审角色**：攻击者视角的独立复核（不同于代码作者的自我审查）
**交付日期**：2026-12-19
**定位声明**：
- 本报告为 AI 辅助内部评审，非人工密码学评审、非外部审计
- v5 wire format 相对 v2.1.0 未改变，本次增量审计聚焦"高度参数变更 + 闸门完整性 + 已补测试覆盖度"
- v5 全量密码学栈的 soundness 分析沿用仓库内已有文档 `doc/pqct-v5-soundness-analysis.md`（本次未重新审该论证）
- **后续更新（v2.2.1）**：本报告中透明输出拦截机制的描述已按实际验证顺序更正为 “STARK transcript / AIR / ML-DSA”；相关动态测试、`pq_checks` 对 proof witness 的误扫描修复、inner commitment 不变量和 fee 上界已由 v2.2.1 补入。报告保留为 v2.2.0 审计输入，历史结论与后续修复状态以本注记和 `doc/pqct-v5-redteam-ai-followup.md` 为准。

---

## 零、增量变更清单

本次 v2.1.0 → v2.2.0 增量为"安全排期变更 + 闸门硬编码值更新"，不是新的密码学实现：

| 变更 | 位置 | 语义 |
|---|---|---|
| 主网 nPQCTV5ActivationHeight | `chainparams.cpp:337` | INT_MAX → 60000 |
| testnet nPQCTV5ActivationHeight | `chainparams.cpp:498` | INT_MAX → 40000 |
| regtest nPQCTV5ActivationHeight | `chainparams.cpp:629` | INT_MAX → 600 |
| v4 note → v5 花费测试 | `test/functional/wallet_pqct_v5_migration.py` | 新增 |
| 6 笔 v5 单块容量测试 | `test/functional/wallet_pqct_v5_block_capacity.py` | 新增 |
| 审计注释修正 | `chainparams.cpp:333-336` | 替换旧注释，明确"v5 activation is independent of v4" |
| pq_mldsa_tests.cpp | :341/:367 | 更新主网/testnet 高度断言 |

主网 nPQCTActivationHeight 保持 INT_MAX（v4 永不上主网）。

---

## 一、闸门完整性验证

### 1.1 三个高度参数在 chainparams 的最终值

```
mainnet:
  nPQActivationHeight         = 40000     （透明 ML-DSA-65）
  nCTSunsetHeight             = 40000     （v3 CT 退役）
  nECDSASunsetHeight          = 145120    （ECDSA 退役）
  nPQCTActivationHeight       = INT_MAX   （v4 永不上）
  nPQCTV5ActivationHeight     = 60000     （v5 计划不早于此）

testnet:
  nPQCTActivationHeight       = 35000     （v4 会在 testnet 激活）
  nPQCTV5ActivationHeight     = 40000     （v5 激活后拒 v4）

regtest:
  nPQCTActivationHeight       = 500
  nPQCTV5ActivationHeight     = 600
```

### 1.2 闸门调用点（全部显式传参，无漏）

| 调用点 | 位置 | 传参状态 |
|---|---|---|
| AcceptToMemoryPool 快速预检查 | `validation.cpp:738-747` | 隐式（从 chainparams 读），只有"激活前拒"，无"v5 激活后拒 v4" |
| CheckTxInputs (mempool 预检查) | `validation.cpp:875` | ✅ 显式，第 13 参数 |
| CheckTxInputs (ConnectBlock) | `validation.cpp:2510` | ✅ 显式 |
| removeInvalidForHeight | `validation.cpp:3143` + `txmempool.cpp:667-670` | ✅ 显式，含 cross-or-reaches 检测 |
| CTxMemPool::CheckInputs | `txmempool.cpp:784-787` | ✅ 显式 |
| 硬分叉日志 | `validation.cpp:4896` | ✅ 显式 |
| RPC 状态查询 | `wallet/rpc/pq.cpp:257/294/350`, `rpc/blockchain.cpp:1349` | ✅ 隐式（读 chainparams） |
| tx_verify 默认参数 | `consensus/tx_verify.h:36` | ⚠️ 默认 INT_MAX，但所有调用点均显式覆盖，无实际风险 |

### 1.3 闸门三层逻辑（CheckTxInputs: tx_verify.cpp:296-312）

```
if (tx.nVersion == PQCT_VERSION || tx.nVersion == PQCT_V5_VERSION):
  [1] !v5 && height < nPQCTActivationHeight → reject("bad-pqct-before-activation")
  [2] v5  && height < nPQCTV5ActivationHeight → reject("bad-pqct-v5-before-activation")
  [3] !v5 && height >= nPQCTV5ActivationHeight → reject("bad-pqct-v4-after-v5-activation")
  [4] ValidatePqctCTransaction(... use_v5) → reject if proof/sig 无效
```

三层闸门（v4 前/v5 前/v5 后拒 v4）完整。第 [3] 条在主网因 nPQCTActivationHeight=INT_MAX 永远不触发，但在 testnet（nPQCTActivationHeight=35000）上必需。

### 1.4 已知不对称性（风险极低）

`AcceptToMemoryPool` 快速预检查（validation.cpp:738-747）只有第 [1][2] 条，缺第 [3] 条。后果：testnet 上 v5 激活瞬间，已在 mempool 的 v4 交易会被 `removeInvalidForHeight` 清掉（正确）；v5 激活后新进来的 v4 交易进入快速检查层，漏过第 [3] 条，但会在下一步 `CheckTxInputs`（validation.cpp:875）被拒，根本进不了 mempool。

- **共识安全影响**：无（完整层在 ConnectBlock 必执行）
- **用户体验影响**：v5 激活后发 v4 交易会"被快速层漏过然后在完整层踢掉"，不会造成共识分歧，不会产生孤链
- **建议**：可以在 AcceptToMemoryPool 快速层加回第 [3] 条，逻辑对称，但不是安全必需

### 1.5 硬编码风险小结

| 风险 | 评级 | 说明 |
|---|---|---|
| 默认 INT_MAX 静默失效 | ✅ 已排除 | 所有实际调用点显式传参，默认只在头文件定义处，无生产调用 |
| 参数顺序错位 | ✅ 已排除 | 13 参数签名匹配，验证时逐个对照 |
| 硬分叉检测遗漏 nPQCTV5 | ✅ 已排除 | validation.cpp:3143 cross-or-reaches 清单已包含 |
| 注释误导运维 | ✅ 已修复 | chainparams.cpp:333-336 注释明确"v5 activation is independent of v4" |

---

## 二、透明输出绑定篡改矩阵（R2）

结论先行：**所有可篡改字段在静态上均被拦截，不存在可绕过的路径**。但 v5 透明输出场景的动态测试覆盖有缺口。

| # | 可篡改字段 | 首个实际拦截点 | 实际机制 | 测试覆盖 |
|---|---|---|---|---|
| 1 | 透明输出金额 / commitment | inner 不变量（v2.2.1）或 STARK | amount 先做范围检查；v2.2.1 要求 `commitment == CommitAmount(amount,0)`；adapter 从链上 vout 重建 commitment；statement + context digest 被 STARK transcript 吸收，proof 先失败（不是 ML-DSA 先失败） | ✅ v2.2.1 动态测试 |
| 2 | scriptPubKey | STARK | scriptPubKey 进 context digest，被 STARK transcript 吸收；proof 先失败 | ✅ `tx_validation_tests.cpp` |
| 3 | proof 字节 | STARK | `VerifyPqctStark*` 失败；只有 proof 本身有效但 proof hash 被替换时才会落到签名检查 | ✅ `tx_validation_tests.cpp` |
| 4 | fee | STARK | statement/context 的 fee 被 STARK transcript 吸收，AIR 约束余额方程；proof 先失败 | ✅ `tx_validation_tests.cpp` |
| 5 | chain_id | STARK | chain_id 进 context digest 并被 transcript 吸收；不是 `PqctContextMatchesStatement` 的比较项 | ✅ `tx_validation_tests.cpp` |
| 6 | 输入 commitment | STARK | statement.inputs 由实际 spent-output commitment 重建，transcript 绑定；`PqctContextMatchesStatement` 从不比较 inputs | ✅ `tx_validation_tests.cpp` |
| 7 | 输入 scriptPubKey | inner + ML-DSA | `HashPqctSpendKey(input.public_key)` 必须匹配 spent address；签名再使用该公钥 | ✅ `tx_validation_tests.cpp` |
| 8 | 输入签名 / 公钥 | ML-DSA | signature 绑定 context digest + proof hash + input index | ✅ `tx_validation_tests.cpp` |
| 9 | 双 proof 替换 | STARK | 两个独立 proof 实例分别验证；domain separator / trace_length 检查；proof hash 绑定签名仅作后备 | ✅ v2.2.1 动态测试 |
| 10 | 双 proof 交换 | STARK | 两个独立 domain separator；交换后域不匹配，proof 验证失败 | ✅ v2.2.1 动态测试 |
| 11 | v5 塞 v4 witness（3 元素） | adapter shape | v4 输入 witness size==3 被拒 | ✅ 静态确认 |
| 12 | v5 非首 vin 带 3 元素 | adapter shape | `tx.vin[i>=1].stack.size()!=2` 被拒 | ✅ 静态确认 |

### 矩阵里最需要关注的一条

**条目 1（v5 透明金额篡改）** 静态拦截链路完整：

```
攻击者场景：构造 v5 交易，proof 里说 output.amount=1000，
            但链上 vout.nValue=2000（篡改）
拦截路径：
  ① ConvertPqctTransaction 从链上 vout 重建 inner.outputs
  ② inner.outputs[0].commitment = CommitAmount(2000, 0)
  ③ BuildPqctTxContext 把这个 commitment hash 进 context digest
  ④ STARK transcript 吸收 statement + context digest；proof 对 2000 的
     commitment 无效 → VerifyPqctStark* 失败（在 ML-DSA 签名之前）
  ⑤ ValidatePqctTransaction 返回 false
```

v2.2.1 已在 `ValidatePqctTransaction` 中增加
`commitment == CommitAmount(transparent_amount, 0)` 不变量，因此“金额与
commitment 不一致”会在 proof 验证前被明确拒绝；动态测试已覆盖纯 inner
路径和 CTransaction 共识路径。原始报告中的“签名先失败”和
“PqctContextMatchesStatement 比较 inputs”描述已按实际代码更正。

---

## 三、双 proof 域分离验证（R1 静态部分）

### 3.1 Domain separator（stark.cpp:71-74）

```
STARK_V5_FIRST_TRANSCRIPT_DOMAIN  = "pqct-stark-v5-a"
STARK_V5_FIRST_FRI_DOMAIN         = "pqct-stark-v5-fri-a"
STARK_V5_SECOND_TRANSCRIPT_DOMAIN = "pqct-stark-v5-b"
STARK_V5_SECOND_FRI_DOMAIN        = "pqct-stark-v5-fri-b"
```

4 个独立常量，无重复。

### 3.2 Seed 独立（stark.cpp:725-728）

```cpp
Transcript seed_rng("pqct-stark-v5-seed");
seed_rng.Absorb(randomness_seed);
const Hash256 first_seed  = seed_rng.SqueezeHash("pqct-stark-v5-seed-a");
const Hash256 second_seed = seed_rng.SqueezeHash("pqct-stark-v5-seed-b");
```

两份 proof 从同一 randomness_seed 通过 Transcript RNG Squeeze 出两个独立 seed。这保证了：
- 两份 proof 的挑战链独立
- 攻击者无法通过修改一份 proof 来复用另一份的挑战
- **但**：同一 randomness_seed 下，如果 RNG 实现有问题，first_seed/second_seed 可能相关。当前用的是 Poseidon2 做 hash（Transcript 内部），这是标准做法，静态上满足独立前提

### 3.3 Verify 路径（stark.cpp:740-752）

```cpp
bool VerifyPqctStarkV5(..., PqctStarkProofV5& proof) {
  if (proof.first.trace_length != proof.second.trace_length) return false;
  return VerifyPqctStarkWithDomains(..., proof.first,  FIRST_TRANSCRIPT,  FIRST_FRI) &&
         VerifyPqctStarkWithDomains(..., proof.second, SECOND_TRANSCRIPT, SECOND_FRI);
}
```

- 先验 trace_length 一致
- 两份 proof 各用独立 domain separator 各跑一次验证
- **注意**：两份 proof 共享同一个 statement 和同一个 context——这是正确的，因为它们证明的是同一个 witness

### 3.4 Soundness 论证状态

| 误差来源 | 上界 | 已论证 | 已形式化 | 已外部评审 |
|---|---|---|---|---|
| 代数约束违反概率 | ~2^-64 per proof | ✅ 基于 Goldilocks 域大小 + 单份约束 | ❌ | ❌ |
| FRI 折叠 soundness | ~2^-64 per proof | ✅ 基于 rate=1/32 + 26 queries | ❌ | ❌ |
| 终层一致性 | ~2^-64 per proof | ✅ | ❌ | ❌ |
| 双 proof 组合 soundness | ~2^-128 | ✅ 文档文字论证（乘积假设 + 独立挑战） | ❌ | ❌ |
| ZK 掩码泄露 | 极低 | ✅（掩码非零 + FRI final layer mask） | ❌ | ❌ |

**结论**：双 proof 的独立 seed + 独立 domain separator 代码实现正确。"组合 soundness ≈ 2^-128" 这个结论**仅来自文档文字论证**，无形式化验证，无外部密码学评审。代码只能证明"两份都验过"，不能证明"组合起来是 2^-128"。

---

## 四、红队 10 条清单执行结果

| # | 红队条目 | 结果 | 证据 |
|---|---|---|---|
| 1 | 改透明输出金额，proof 不变 → 必须拒 | ✅ **静态拦截，动态测试缺失** | §二 条目 1；MakeValidCase 默认 v4 |
| 2 | 改 scriptPubKey → 必须拒 | ✅ 通过 | §二 条目 2；tx_validation_tests.cpp:248 |
| 3 | 替换两份 proof 中任意一份 → 必须拒 | ✅ **静态确认，动态测试未发现** | §二 条目 9；stark.cpp:744 trace_length + domain separator |
| 4 | 交换两份 proof 的顺序/seed → 必须拒 | ✅ **静态确认，动态测试未发现** | §二 条目 10；domain separator 独立 |
| 5 | v5 交易花 v4 note → 必须成功 | ✅ 通过 | `wallet_pqct_v5_migration.py`：depositpqct 造 v4 note，sendpqct 在 600 高度后变 version 5 消费它 |
| 6 | 金额边界：0/1/PQCT_MAX_AMOUNT-1/PQCT_MAX_AMOUNT | ✅ 通过 | `tx_check.cpp:136-138` 共识层硬约束 |
| 7 | 单块 6 笔 v5 → 成功；第 7 笔被 weight 挤掉但非非法 | ⚠️ **半覆盖** | `wallet_pqct_v5_block_capacity.py`：造 6 笔断言 weight ≤ 4M，但 `tx_count >= 2` 太松且没测第 7 笔 |
| 8 | 同一 note 双花 → 必须拒 | ✅ 通过 | `CheckTxInputs: inputs.HaveInputs()` |
| 9 | v5 塞 v4 witness（3 元素）→ 必须拒 | ✅ **静态确认，功能测试未发现** | `ctransactions_adapter.cpp:108-110` |
| 10 | 老钱包连新节点、新钱包连老节点各跑一轮 | ❌ **未覆盖** | 未见跨版本 wallet 功能测试 |

### 红队小结

- **完全覆盖**（有静态+动态证据）：2/5/6/8 = 40%
- **静态确认 + 动态缺失**：1/3/4/9 = 40%
- **半覆盖或未覆盖**：7/10 = 20%

最值得补的三条测试：
1. **v5 透明金额篡改** — MakeValidCase 加一个 `MakeValidCaseV5WithTransparentOutput()` 变体
2. **单块容量精确断言** — capacity 测试断言 coinbase+6v5 = 7 tx，且再尝试造第 7 笔被 mempool weight 拒绝（而非 consensus 拒绝）
3. **双 proof 替换/交换** — 在 `pqct_stark_proof_tests.cpp` 加一条，构造一份 v5 proof，交换两份后 VerifyPqctStarkV5 必须返回 false

---

## 五、非安全问题（共识影响）

### 5.1 testnet v5 激活后 v4 资金路径

testnet nPQCTActivationHeight=35000、nPQCTV5ActivationHeight=40000。v5 激活后 `bad-pqct-v4-after-v5-activation` 生效，v4 交易不再流通。testnet 上已经产生的 v4 note 只能用 v5 交易消费（migration 路径）。

- **v5 migration 测试覆盖了**（`wallet_pqct_v5_migration.py`）
- **风险**：testnet 上如果有真实测试用户在 v5 激活后没花掉 v4 note，会被"锁"在 v4 池里直到他们用 v5 交易消费（但 v5 激活后新节点只接受 v5，老节点在 40000 后不再接受 v4 新交易，不过持有的 v4 note 仍可被 v5 交易消费——commitment 格式不变）

### 5.2 共识层 vs policy 层的透明度差异

透明输出：共识层只要求"非空脚本 + 金额在 (0, MAX)"（tx_check.cpp:132-145），标准脚本和 dust 只在 policy 层（policy.cpp:172-186）。这是 Bitcoin 的共识/策略分层模式，**不是漏洞**，但意味着：
- 矿工可造非标准透明输出
- 透明输出可打到 PQCT 脚本上（一笔"公开存款"，金额明文，commitment 进隐私池）

这两种情况都安全，但 explorer 和钱包会显示得很奇怪。已在 `doc/pqct-v5-scheme-a-design.md` 写清。

### 5.3 weight 实测 vs 理论

本次增量不改 v5 wire format，weight 应该和 v2.1.0 一致：

| 交易类型 | 实测 weight | 4M 区块可容 |
|---|---|---|
| v5 私密转账 | ~660-668 KB | ~5-6 |
| v5 withdraw | ~651-656 KB | ~5-6 |

### 5.4 go/no-go 复核

60000 激活前 2016 块（约 57984）执行：
- testnet 上 v5 至少稳定跑 1 个月
- 补完 §四 红队缺失的 3 条测试
- release notes 明确"constructive argument + 未经独立第三方评审 + 实验性功能"

---

## 六、总结

### 安全结论

✅ **在 v2.1.0..v2.2.0 增量变更中，未发现可证实可利用的安全漏洞。**

✅ **闸门完整性闭环**：三个高度参数、三层闸门、所有调用点显式传参，硬编码风险已排除。

✅ **透明输出绑定链路完整**：金额→CommitAmount(amount,0)→context digest→STARK transcript；余额方程由 AIR 约束到 fee；输入签名再绑定 context digest + proof hash + index。实际先命中的通常是 STARK，而不是 ML-DSA。

✅ **双 proof 域分离实现正确**：独立 seed + 独立 domain separator + trace_length 一致性检查。

### 需要补的内容（非阻塞，但建议在主网激活前完成）

| 项 | 优先级 | 状态 / 说明 |
|---|---|---|
| v5 透明金额篡改测试 | P0 | ✅ v2.2.1 已补 inner + CTransaction 动态测试 |
| 单块容量精确断言 | P1 | ✅ v2.2.1 已补 7 笔和 weight-eviction 路径 |
| 双 proof 替换/交换测试 | P1 | ✅ v2.2.1 已补动态测试 |
| pq_checks 对 proof witness 的误扫描 | P1 | ✅ v2.2.1 已跳过 PQCT，并补 policy-scan 单测 |
| 跨版本 wallet 组合 | P2 | 仍未自动化（老钱包/新节点、新钱包/老节点） |
| AcceptToMemoryPool 快速层补 v4-after-v5 拒绝 | P3 | ✅ v2.2.1 已补 |

### 不能声称的内容

1. 不能声称 v5 已达到 128 位密码学安全 —— 这需要形式化验证 + 外部密码学评审
2. 不能声称双 proof 组合 soundness 已被验证 —— 只有文档文字论证
3. 不能声称已完成外部审计 —— 未进行
4. 不能声称透明输出金额篡改测试已覆盖 —— 静态确认，动态缺失

### 对外口径（建议）

> v5 的 128 位安全目标来自双 STARK/FRI 并行重复的构造性论证，**尚未经过独立第三方密码学评审**，也未做形式化验证。项目已完成 AI 辅助内部对抗性评审，覆盖透明输出绑定、proof 域分离和跨版本迁移路径。在主网激活前，请将该隐私池视为"实验性功能"，不要存入超出可承受损失范围的资金。主网 v5 计划不早于 60000，到达前 2016 块进行 go/no-go 复核。

---

**报告完。本报告为 AI 辅助内部评审，评审者未直接运行测试构建，所有代码路径已静态核实。补完 §四 红队缺失的 3 条测试后，内部评审的证据价值会显著提升。**
