# LocalDNS 克隆

复刻 LocalDNS 核心行为的 DNS 服务器。Python 版（标准库，零依赖）与 Rust 版（`rust/`，单文件二进制）行为一致，配置通用。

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

## 运行

```bash
cp config.example.json config.json   # 按需改端口/名单
python3 localdns.py -c config.json
```

面板默认 http://127.0.0.1:9099 。正式部署到 53 端口需要 root 或 CAP_NET_BIND_SERVICE，建议先在 5353 测试。

## Rust 版

`rust/` 是同一程序的 Rust 重写（serde_json + regex + ureq），配置与 Python 版通用，编译成单个二进制：

```bash
cd rust
cargo build --release
./target/release/localdns -c ../config.json
```

测试：`cargo test`（集成测试移植自 `test_localdns.py` 的全部场景）。

## systemd 部署

```bash
sudo mkdir -p /opt/localdns-clone
sudo cp localdns.py config.json /opt/localdns-clone/
sudo cp localdns.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now localdns
```

## 测试

```bash
python3 test_localdns.py
```

测试用本地桩上游，不访问外网。覆盖：AAAA-only/PCDN 交集、realip 走 DoH、名单分流、订阅解析与拦截、HTTPS 类型屏蔽开关、面板保存热重载、查询日志、上游故障转移、负缓存与落盘、IP 段过滤、面板登录。

## 已知限制

- 无 ECS；DoH 只支持 POST；SOCKS5 只支持无认证
- 面板登录为单密码 Cookie 会话（无多用户/限速），仍建议只在内网使用并设置密码
- 每请求一线程，家用规模足够
