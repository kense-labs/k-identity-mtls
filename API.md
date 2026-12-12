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
