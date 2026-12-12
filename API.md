# 客户端证书身份接口草案

建议导入名为 `identity_mtls`。以下为讨论用伪签名，未承诺 K ABI。

```text
peer_identity(input, options) -> Result
mtls_diagnostic(error) -> Diagnostic
```

| 契约 | 含义 |
| --- | --- |
| 输入 | 身份声明与本地策略，首个夹具使用「为客户端证书身份构造最小有效身份声明与本地策略，调用 peer_identity。对照组覆盖有效身份、缺失字段和过期记录」 |
| 成功 | 返回授权结果及原因，可按[验收用例](ACCEPTANCE.md)复核 |
| 失败 | 保留错误分类和出错上下文。未知主体默认不获授权 |
| 生命周期 | 调用方持有输入。跨调用保存的数据须显式复制或转移所有权 |

## 节点申请和签发响应

- `enroll_request(key, csr)` 用 K 标准库系统随机数生成本地 P-256 密钥。key 必须是 121 字节可写切片，csr 是空的可增长字节数组。成功后 key 保存 SEC1 DER，只有 csr 可交给签发端。失败保留两项输出。
- `node_request(key, csr)` 用已有密钥重建 [PKCS#10](https://www.rfc-editor.org/rfc/rfc2986) DER 请求。签名覆盖空主体、P-256 公钥和空属性，与 [K3s 请求构造](https://github.com/k3s-io/k3s/blob/e9ea7119a4f59ea0f01c66b2952abe376b10dd18/pkg/agent/config/config.go#L318-L328)对应。请求不声明节点身份。`request_point(csr, out)` 只接受这一格式，验签成功才写入 65 字节未压缩公钥。证明持有私钥不能替代节点授权。
- `accept_bundle(pem, anchor, node, now, key, leaf, peer)` 只接受一张节点证书加一张直接签发 CA 的 PEM 响应，总长度最多 49152 字节。要求 CA 与独立配置的 DER 信任锚完全一致。调用方提供小写节点名和 UTC 时间 YYYYMMDDhhmmss。校验 CA 条件、叶证书签名、有效期、组织 system:nodes、节点 CN、客户端用途和本地公钥。成功才写入空的 leaf 和 peer。拒绝额外私钥、其他尾部内容和多层证书链。
- 尚未实现向 K3s 发送带身份认证的 POST、证书吊销、后台续期服务或密钥安全擦除。使用可变时间算法，仅限实验。测试使用 RFC 6979 公开向量和独立签发的公有证书。

## 同密钥续签

按 [K3s 续签窗口](https://docs.k3s.io/cli/certificate)和[固定版本配置](https://github.com/k3s-io/k3s/blob/e9ea7119a4f59ea0f01c66b2952abe376b10dd18/pkg/daemons/config/types.go#L30)使用 120 天，包含恰好 120 天和已过期。调用方在启动或定时任务中串行驱动以下接口。now 为可信 UTC 整数 YYYYMMDDhhmmss，tick 为同一进程内单调递增的毫秒数。支持 1950 至 2049 年。

1. `init_renewal(state, current, generation, key, anchor)` 对空 Renewal 初始化一次。current 必须由调用方从已验证的 Peer 取得，generation 为当前正版本号。保存公钥和签发根摘要，私钥由调用方保管。
2. `poll_renewal(state, now, tick, key, request)` 要求空输出，返回正尝试编号时发送 DER 请求。0 表示继续等待，-1 表示参数或状态错误。单次只允许一个待处理请求。注意响应与编号的关联由调用方保证，编号不写入 CSR。
3. `stage_renewal(state, attempt, now, tick, pem, anchor, key, leaf)` 只处理当前编号，签发响应必须匹配节点和本地公钥，序列号须改变，到期日须延长且在 120 天窗口之外。成功后输出叶证书并等待激活，当前证书保持不变。
4. 使用候选叶证书与当前密钥调用节点库 rotate_mtls。向 `finish_renewal(state, attempt, tick, confirmed)` 传入租约更新确认结果。只有已暂存且确认成功才递增版本，失败时丢弃候选。返回值表示是否接受这次回调。传输失败也可传 false。等待激活时必须由调用方给出结果，不自动重发。

本库选用 30 秒请求超时和 1、2、4、8、16、32、60 秒封顶的指数退避。延迟由单调时间计算。无需向签发端传递私钥。进程重启、响应丢失后的状态协调、证书撤销及安全擦除由集成方处理。
