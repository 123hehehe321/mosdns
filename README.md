# mosdns 定制 hosts 插件与解锁规则

本仓库包含以下文件：
- `hosts.go`：定制版 mosdns v5 `hosts` 插件，支持远程规则定时热更新、本地缓存兜底，以及通过 `override_ip` 统一覆盖目标 IP。
- `rules/hijack_domains.txt`：通用流媒体 / AI 解锁域名规则（纯域名，配合 `override_ip` 使用）。
- `rules/hijack_domains_jp.txt`：日本节点专用规则（在通用版基础上增加 Abema TV 与 DMM）。

编译命令：
```bash
go build -ldflags="-s -w" -o mosdns ./main.go
```

---

## ⚠️ 重要注意点

**`mosdns` 只负责“报地址”（返回目标 IP），不负责转发 443/80 流量。**

使用此 DNS 的节点或客户端会**直接用自己的 IP** 连接 `override_ip`，因此目标机防火墙必须放行这些实际来源 IP。
