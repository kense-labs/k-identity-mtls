# 有限域契约验证

- 实现提交 `fa8e8d745469c5ed87c9041b84c7ff76e3117f4e`，工具 `k v0.4.1-65-gaa152f5 (runtime ad0b647c1a57)`
- [端到端程序](../tests/e2e.k) 通过。验证范围为按本地固定的签发者 DER 名和 P-256 公钥验证直接签发的客户端叶证书，严格匹配 K3s 节点名、system:nodes 组织、数字签名与客户端认证用途，检查 UTC 时间、撤销标志和 TLS 1.3 ECDSA 客户端 CertificateVerify。仅支持规定顺序的 O 和 CN、有限扩展、1950 至 2049 年 UTC 时间 YYYYMMDDhhmmss。调用方负责可信握手摘要、证书与会话绑定、Finished、CA 信任和实时撤销。无完整 TLS、PKIX 或独立密码审计。 新增本地 P-256 密钥生成、空主体 PKCS#10 请求、请求验签、双证书 PEM 签发响应校验。本地固定 DER CA，校验叶证书身份和本地密钥匹配。未实现 K3s supervisor 身份认证、网络传输、密钥持久化或自动续期。限隔离测试。
- [独立判据及枚举](model.k) 生成 324 个观察值，期望为真的有 6 个，为假的有 318 个。
- 输入边界为cryptography 51.0.1 独立生成并复核固定证书及签名，五个时刻、五种节点与信任策略、四种客户端证明，检查失败保留。模拟身份服务另测所有截断前缀、服务器用途、错误组、CA 证书、缺少用途及策略隔离。不覆盖真实节点或所有 ASN.1 字节。 保留原 100 项。增加 32 项 SEC1 和输出条件、64 项请求签名与格式检查、128 项签发响应组合，共 324 项。独立签发证书使用公开测试公钥，覆盖不同有效密钥、错误名称、过期、截断信任关系、异常 PEM 和已有输出。随机性和集群行为不在 TLC 枚举内。
- 契约文件 SHA-256 为 `4aa06849dee2554c3d9619dd156c19f50719543a91cd5e02749e4df96b8b3109`。

## 结果

```text
states: 647 generated, 324 distinct, 0 left on queue, depth 2
actions (times enabled): Done=323 Evaluate=323
VERDICT: PASS
states: 649 generated, 325 distinct, 0 left on queue, depth 2
actions (times enabled): Done=324 Evaluate=324
VERDICT: PASS
```

TLC 穷举前 N−1 和全部 N 个观察值。每个编号由 K 测试程序的循环确定。每行包含编号、独立预期、实际判定与后置条件。模型校验判定相符且后置条件成立。检查对象是实际 K 代码在有限域内的结果表，不覆盖未枚举输入、真实并发交错、编译器正确性或外部服务行为。

## 反例

在临时副本把 `    if node_certificate(cert, policy, now, point, candidate) != 0 || point[..] != key[56..] { return false; }` 改为 `    if node_certificate(cert, policy, now, point, candidate) != 0 { return false; }` 后，第 260 号观察值出现反例。预期 0，实际 1，后置条件 0。模型中反转 Observed 判断也触发 ContractHolds 违规。原始源码未被更改。

## 复核

运行 `k run tests/e2e.k` 和 `k run verification/model.k`。正式复核使用 kense 主仓库的 [验证脚本](https://github.com/kense-labs/kense/blob/main/ecosystem/verify.py) 和 dmoka/skills 的 model-check-design 工具。
