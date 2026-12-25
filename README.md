# ip-blocklist

每 6 小时通过 GitHub Actions 自动聚合 **7 个公开威胁情报源**，去重并合并相邻 CIDR，生成可直接导入 `nftables` / `ipset` / WAF 的黑名单文件。

## 聚合源

| 源 | 说明 |
|---|---|
| `LittleJake/ip-blacklist` | 每 6 小时聚合的多源黑名单 |
| `stamparm/ipsum` (`levels/3.txt`) | 至少出现在 3 个公开黑名单中的恶意 IP |
| `cinsscore.com` (`ci-badguys.txt`) | CINS Army 活跃恶意/扫描源 |
| `blackip.ustc.edu.cn` | 中科大真实校园网攻击/扫描源（IPv4/IPv6） |
| `blocklist.de` (`ssh.txt`) | 近 48 小时 SSH 暴力破解 IP |
| `Emerging Threats` (`compromised-ips.txt`) | Proofpoint 失陷主机列表 |
| `Feodo Tracker` (`recommended`) | Abuse.ch 僵尸网络 C2 列表 |

> 可选：在仓库 Secrets 中配置 `EXTRA_FEED_URL`（如长亭百川云订阅链接），即可自动并入聚合；请勿将含个人密钥的链接写入代码。

## 安全过滤策略

- 仅保留公网全球单播地址（自动剔除私网、回环、链路本地、CGNAT、组播、保留段）。
- 仅保留 IPv4 `/24` 及更细、IPv6 `/48` 及更细的条目，防止上游误收 `/16` 等宽网段造成大面积误封。
- 默认保护常见公共 DNS（`1.1.1.1`、`1.0.0.1`、`8.8.8.8`、`8.8.4.4`、`223.5.5.5`、`223.6.6.6`、`119.29.29.29`、`114.114.114.114`）。
- 至少 4 个源拉取成功且 IPv4 合并后不少于 `10,000` 条才会更新输出。
- **不包含**任何服务器自有 IP；各机器拉取时请在本地白名单中放行本机、私网、Tailscale 及管理出口 IP。

## 输出文件

- IPv4：`https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-ipv4.txt`
- IPv6：`https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-ipv6.txt`
- 合并：`https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-all.txt`
- 统计：`https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/stats.json`
