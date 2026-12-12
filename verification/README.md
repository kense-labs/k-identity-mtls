# 有限域契约验证

- 实现提交 `a84bb2c896925620400a9001ec8d0b623f568602`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按本地固定的签发者 DER 名和 P-256 公钥验证直接签发的客户端叶证书，严格匹配 K3s 节点名、system:nodes 组织、数字签名与客户端认证用途，检查 UTC 时间、撤销标志和 TLS 1.3 ECDSA 客户端 CertificateVerify。仅支持规定顺序的 O 和 CN、有限扩展、1950 至 2049 年 UTC 时间 YYYYMMDDhhmmss。调用方负责可信握手摘要、证书与会话绑定、Finished、CA 信任和实时撤销。无完整 TLS、PKIX 或独立密码审计。
- [独立判据及枚举](model.k) 生成 100 个观察值，期望为真的有 3 个，为假的有 97 个。
- 输入边界为cryptography 51.0.1 独立生成并复核固定证书及签名，五个时刻、五种节点与信任策略、四种客户端证明，检查失败保留。模拟身份服务另测所有截断前缀、服务器用途、错误组、CA 证书、缺少用途及策略隔离。不覆盖真实节点或所有 ASN.1 字节。
- 契约文件 SHA-256 为 `abda5089aca3d5a9f23ddd9de4706a4c7f0448011fc91234edfabaac5f7807e3`。

## 结果

```text
states: 199 generated, 100 distinct, 0 left on queue, depth 2
actions (times enabled): Done=99 Evaluate=99
VERDICT: PASS
states: 201 generated, 101 distinct, 0 left on queue, depth 2
actions (times enabled): Done=100 Evaluate=100
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `now > expires` 改为 `now >= expires` 后，第 60 号观察值出现反例。预期 1，实际 0，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
