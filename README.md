# k-identity-mtls

K0487 · 客户端证书身份 · **实验性实现** · [MIT](LICENSE) · [生态目录](https://github.com/kense-labs/kense/tree/main/ecosystem)

按本地固定的签发者 DER 名和 P-256 公钥验证直接签发的客户端叶证书，严格匹配 K3s 节点名、system:nodes 组织、数字签名与客户端认证用途，检查 UTC 时间、撤销标志和 TLS 1.3 ECDSA 客户端 CertificateVerify。仅支持规定顺序的 O 和 CN、有限扩展、1950 至 2049 年 UTC 时间 YYYYMMDDhhmmss。调用方负责可信握手摘要、证书与会话绑定、Finished、CA 信任和实时撤销。无完整 TLS、PKIX 或独立密码审计。

## 使用与验证

在消费项目运行 `k add kense-labs/k-identity-mtls` 和 `k lock`，然后在源码中使用 `import identity_mtls;`。

[实现](identity_mtls.k) · [端到端示例](tests/e2e.k) · [验证记录与反例](verification/README.md)

~~~sh
k install --locked --offline
k test --locked --offline
k verify
k build --locked --offline
~~~

cryptography 51.0.1 独立生成并复核固定证书及签名，五个时刻、五种节点与信任策略、四种客户端证明，检查失败保留。模拟身份服务另测所有截断前缀、服务器用途、错误组、CA 证书、缺少用途及策略隔离。不覆盖真实节点或所有 ASN.1 字节。

[设计](DESIGN.md)、[接口草案](API.md)和[验收规划](ACCEPTANCE.md)保留立项时的约定。已验证边界以当前证据为准。
