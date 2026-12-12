# k-identity-mtls

K0487 · 客户端证书身份 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按本地固定的签发者 DER 名和 P-256 公钥验证直接签发的客户端叶证书，严格匹配 K3s 节点名、system:nodes 组织、数字签名与客户端认证用途，检查 UTC 时间、撤销标志和 TLS 1.3 ECDSA 客户端 CertificateVerify。仅支持规定顺序的 O 和 CN、有限扩展、1950 至 2049 年 UTC 时间 YYYYMMDDhhmmss。调用方负责可信握手摘要、证书与会话绑定、Finished、CA 信任和实时撤销。无完整 TLS、PKIX 或独立密码审计。 新增本地 P-256 密钥生成、空主体 PKCS#10 请求、请求验签、双证书 PEM 签发响应校验。本地固定 DER CA，校验叶证书身份和本地密钥匹配。新增调用方驱动的同密钥续签，剩余不超过 120 天或已过期时生成请求。验证本地固定 CA、身份、密钥、序列号与延长的有效期，等待调用方确认租约更新后才提交。失败退避并拒绝旧尝试的回调。未实现 K3s supervisor 身份认证、网络传输、后台调度或跨进程持久化。限隔离测试。

## 使用与验证

在消费项目运行 `k add kense-labs/k-identity-mtls` 和 `k lock`，然后在源码中使用 `import identity_mtls;`。

[实现](identity_mtls.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

cryptography 51.0.1 独立生成并复核固定证书及签名，五个时刻、五种节点与信任策略、四种客户端证明，检查失败保留。模拟身份服务另测所有截断前缀、服务器用途、错误组、CA 证书、缺少用途及策略隔离。不覆盖真实节点或所有 ASN.1 字节。 保留原 100 项。增加 32 项 SEC1 和输出条件、64 项请求签名与格式检查、128 项签发响应组合，共 324 项。独立签发证书使用公开测试公钥，覆盖不同有效密钥、错误名称、过期、截断信任关系、异常 PEM 和已有输出。随机性和集群行为不在 TLC 枚举内。 保留前 324 项，新增 24 个 UTC 日期边界、64 个响应及确认组合、16 个失败与超时重试边界，共 428 项。另测 8 次连续超时退避和过期证书。仅验证串行调用的有界结果，未证明时钟可靠性、网络活性或并发安全。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
