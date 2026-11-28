# LocalDNS 克隆

Python 标准库实现的 DNS 服务器，复刻 LocalDNS 的核心行为。无第三方依赖。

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

## 运行

```bash
cp config.example.json config.json   # 按需改端口/名单
python3 localdns.py -c config.json
```

面板默认 http://127.0.0.1:9099 。正式部署到 53 端口需要 root 或 CAP_NET_BIND_SERVICE，建议先在 5353 测试。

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

测试用本地桩上游，不访问外网。覆盖：AAAA-only/PCDN 交集、realip 走 DoH、名单分流、订阅解析与拦截、HTTPS 类型屏蔽开关、面板保存热重载、查询日志。

## 已知限制

- 无 ECS、无负缓存；DoH 只支持 POST；SOCKS5 只支持无认证
- 面板无登录认证，仅建议内网使用
- 直连/国外 IP 段目前仅存储解析，未参与应答过滤
- 每请求一线程，家用规模足够
