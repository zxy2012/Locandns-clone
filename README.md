# LocalDNS 克隆

复刻 LocalDNS 核心行为的 DNS 服务器，Rust 实现（`rust/`，serde_json + regex + ureq），编译为单个二进制。

![面板](docs/panel.svg)

*面板首页：状态总览仪表、功能开关与名单概览（9099 端口）*

## 功能

- UDP + TCP DNS 监听（默认 5353，配置可改 53）
- 名单客户端（client_ips）：命中代理真实IP名单走国外 DoH（可经 SOCKS5）返回真实 IP；未命中转发 proxy_upstream（核心 FakeIP）
- 非名单客户端：走 direct_upstreams（国内 DNS）
- 名单：直连/拦截/代理/代理真实IP/DDNS/PCDN/PCDN IPv4规则/PCDN IPv6规则/客户端/直连IP段/国外IP段/重定向，面板编辑保存立即生效（热重载）
- PCDN 语义：域名在 PCDN名单 且命中 PCDN IPv4规则 → A 回空；IPv6规则同理对 AAAA
- 广告订阅：添加/启停/更新远程规则（AdGuard `||域名^`、hosts、纯域名、regexp:），命中回空；与手动 PCDN名单分开，不误伤 realip 域名
- 功能开关：请求屏蔽、广告屏蔽、IPv6屏蔽、类型屏蔽（HTTPS/SVCB，默认关）、核心缓存、过期缓存、仅名单客户端走代理
- 查询日志页（内存环形缓冲 500 条）
- TTL 缓存；上游失败回 SERVFAIL（开过期缓存时回旧应答）
- 规则格式：`example.com`（域名+子域）、`full:`、`keyword:`、`regexp:`
- 面板登录：配置 `panel_password` 非空时面板需要登录（Cookie 会话，HttpOnly；侧边栏可退出登录）；留空则不验证（兼容旧版）
- 上游故障转移：`proxy_upstreams`、`direct_upstreams`、`foreign_doh_urls` 均为有序列表，超时/报错自动试下一个；连续失败 3 次的上游冷却 60 秒后半开重试。旧的单字符串 `proxy_upstream`/`foreign_doh_url` 仍兼容
- 负缓存 + 缓存落盘：NXDOMAIN/NODATA 按 SOA TTL（无 SOA 时 60 秒，上限 3600）缓存；`cache_file` 配置后缓存定期/退出时落盘、启动时加载（过期条目丢弃）
- IP 段过滤（直连IP段/国外IP段，配置键 `direct_ip_ranges`/`foreign_ip_ranges`，也认 `direct_cidrs`/`foreign_cidrs`）：
  - 直连应答的 IP 全部落在国外IP段 → 视为污染：名单客户端改走国外 DoH 重试（DoH 也失败则回原应答）；非名单客户端不改
  - 应答 IP 命中直连IP段 → 优先直连：代理/真实IP 应答命中时改走直连上游；直连应答命中时不再做污染重试。拦截名单仍最优先

## 优化建议

- **策略模式**（`upstream_mode`）：`"failover"`（默认，主备：按顺序试，失败换下一个）或 `"parallel"`（并发：同组健康上游同时查询，最快成功的应答胜出）。并发适合上游延迟差异大的场景；冷却中的上游仍只作半开兜底，不参与首轮并发。
- **googlevideo 优先 Google + ECS**：`realip_prefer_google`（默认 true）让 realip 域名在主备模式下优先走 Google DoH（`dns.google`），Cloudflare 等作备用。`ecs_subnet`（如 `"2409:8a30::/32"`，留空关闭）会给 DoH 查询附加 EDNS Client Subnet，让 Google 按该子网分配更贴合线路的节点。注意 ECS 应与实际出口线路一致（走移动出口就填移动子网）；若上游忽略 ECS、或 ECS 与出口不匹配，节点分配仍按 DoH 出口 IP 计算——Ji 原 LocalDNS 的 ECS 分组曾出现填了也不被使用的情况，改完建议实测分配到的节点地区再下结论。
- **乐观缓存**：`min_ttl`（默认 60，上限 300）给缓存 TTL 垫底，短 TTL 应答也至少缓存这么久（负缓存同样垫底、上限 3600）；`optimistic_cache`（默认 true）让过期条目在 `stale_ttl`（默认 3600 秒）窗口内先回旧应答、后台线程刷新，起播和拖动进度条不用等上游。
- **DoH 连接复用**：DoH 客户端按 SOCKS5 设置共享 ureq Agent 及其连接池，响应体读完后连接回池复用，避免每次查询都重新 TLS 握手；每主机最多保留 8 条空闲连接，连接保持到服务器关闭或池淘汰为止（远超 60 秒）。ureq 只支持 HTTP/1.1 keep-alive，没有 HTTP/2。
- 面板首页的「功能开关」里可直接改上游策略、乐观缓存、realip 优先 Google、最小 TTL、过期保留和 ECS 子网，保存即生效。

## 运行

```bash
cp config.example.json config.json   # 按需改端口/名单
cd rust
cargo build --release
./target/release/localdns -c ../config.json
```

面板默认 http://127.0.0.1:9099 。正式部署到 53 端口需要 root 或 CAP_NET_BIND_SERVICE，建议先在 5353 测试。

## systemd 部署

```bash
cd rust && cargo build --release
sudo mkdir -p /opt/localdns-clone
sudo cp target/release/localdns /opt/localdns-clone/
sudo cp ../config.json /opt/localdns-clone/
sudo cp ../localdns.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now localdns
```

## 测试

```bash
cd rust && cargo test
```

测试用本地桩上游，不访问外网。覆盖：AAAA-only/PCDN 交集、realip 走 DoH、名单分流、订阅解析与拦截、HTTPS 类型屏蔽开关、面板保存热重载、查询日志、上游故障转移、负缓存与落盘、IP 段过滤、面板登录、并发最快上游、Google 优先与 ECS、最小 TTL 与乐观缓存、DoH 连接复用。

## 已知限制

- DoH 只支持 POST；SOCKS5 只支持无认证；ureq 无 HTTP/2（HTTP/1.1 keep-alive 复用）
- 面板登录为单密码 Cookie 会话（无多用户/限速），仍建议只在内网使用并设置密码
- 每请求一线程，家用规模足够
