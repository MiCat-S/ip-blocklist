# ip-blocklist

GitHub Actions 每 6 小时尝试聚合 12 个公开来源。输出按 IP 地址排序，每行一个 CIDR，前三行是注释。需要同时更新 IPv4 和 IPv6 时，直接下载[合并名单](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-all.txt)，两个地址族使用同一次生成的数据。

## 数据源

| 来源 | 收录范围 |
|---|---|
| [LittleJake/ip-blacklist](https://github.com/LittleJake/ip-blacklist) | 每 6 小时更新的多源黑名单 |
| [stamparm/ipsum](https://github.com/stamparm/ipsum) | 第 3 级，至少被 3 份名单收录 |
| [CINS Army](https://cinsscore.com/list/ci-badguys.txt) | 活跃攻击和扫描来源 |
| [中科大](https://blackip.ustc.edu.cn/) | 校园网观测到的攻击及扫描来源，包括 IPv6 |
| [Blocklist.de](https://lists.blocklist.de/lists/ssh.txt) | 近 48 小时的 SSH 暴力破解来源 |
| [Emerging Threats](https://rules.emergingthreats.net/blockrules/compromised-ips.txt) | Proofpoint 失陷主机名单 |
| [Feodo Tracker](https://feodotracker.abuse.ch/) | 僵尸网络控制服务器 |
| [Romain Malicious-IP](https://github.com/romainmarcoux/malicious-ip) | 全量入站名单，合并每卷 30 万条的 aa 至 ae 分卷，尾卷可能为空 |
| [James Brine](https://jamesbrine.com.au/) | 只提取 CSV 中带有 `port scan` 标签的 IPv4，支持同一行多个标签 |
| [Borestad AbuseIPDB](https://github.com/borestad/blocklist-abuseipdb) | 社区维护的 7 天高置信度名单，使用 `abuseipdb-s100-7d.ipv4` |
| [OpenFilters](https://github.com/OpenFilters/internet-scanners) | 公开测量项目的 IPv4 和 IPv6 扫描地址及网段 |
| [IP-DB](https://ip-db.com/zh/datasets) | 公开的纯文本黑名单 |

不同来源可能共用上游。名单也包含公开测量项目、共享 IP 和可能已重新分配的地址。应用前请核对管理出口、业务对端和本机地址。James Brine 在[数据说明](https://jamesbrine.com.au/)中注明免费用于非商业用途，商业使用需要事先获得同意。

来源与过滤参数见 [sources.json](sources.json)。可在 GitHub Actions 的仓库 Secrets 中设置 `EXTRA_FEED_URL` 添加一个文本源。订阅链接会隐藏，合并后的地址会公开。

## 过滤和发布

- 过滤非公网地址及组播。上游单条记录最宽为 IPv4 `/24`、IPv6 `/48`。与配置中受保护的公共 DNS 重叠的 IPv4 记录也会被过滤。
- 只合并重叠或连续的地址。输出可能出现更宽的网段，合并前后覆盖范围相同。两个被列入的地址之间如果有空缺，空缺的 IP 仍然放行。
- 同一个源的分卷全部下载成功后才计为一个来源。至少 4 个来源可用且合并后至少有 500,000 条 IPv4 记录才会发布，否则保留上一次结果。每个来源的状态、条数和生成时间见[统计文件](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/stats.json)。
- 可单独下载 [IPv4](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-ipv4.txt) 或 [IPv6](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-ipv6.txt)。统计数字按 CIDR 条数计算，单条网段可覆盖多个地址。

## Linux 上的低内存加载方式

[scripts/update_threat_intel.py](scripts/update_threat_intel.py) 需要 root、Python 3.10 或更高版本、curl 和 nftables。它管理独立的 `inet threat_intel` 表，在 `prerouting` 阶段、连接跟踪之后按来源地址过滤，包括转发流量。已识别为回复方向的数据包跳过本表。这样即便某个下载站的 IP 上榜，服务器主动请求的回包仍可通过，来自该 IP 的新连接仍会被检查。

1. 先在服务器准备 `/etc/threat-intel-allow.txt`，每行一个 IPv4 或 IPv4 CIDR，可用 `#` 注释。该名单仅跳过本表的检查。请自行维护管理出口和业务对端，仓库不收集本地白名单。IPv6 没有本地豁免规则。
2. 执行 `sudo python3 scripts/update_threat_intel.py`。也可以用 `--revision` 指定仓库提交。首次加载将 IPv4 单地址和 `/31` 中的两个地址写入哈希集合，其余 IPv4 网段和 IPv6 单独放在区间集合中。
3. 后续执行同一命令刷新。每次下载合并文件，核对时间和条数。单地址变动在 8,000 条以内且容量足够时，仅增删变动项。变动较大时分块构建新集合，完成后一次切换规则，期间需要短暂容纳新旧两份单地址集合。下载或加载失败时旧规则继续生效。
4. 首次成功后，开机可执行 `sudo python3 scripts/update_threat_intel.py --restore`，直接从 `/etc/threat-intel.list` 恢复，无需访问网络。

用 `sudo nft -t list chains inet` 查看当前生效的集合名和 UTC 生成时间，用 `sudo nft -t list sets inet` 查看集合定义。小内存机器应避免打印整张表或完整规则集，部分旧版 nft 即使用 `-t list table` 也会读入全部元素。

## 本地生成与测试

使用 Python 3.12，无需额外 Python 依赖。以下命令分别运行测试和联网生成 `dist/` 文件。

```sh
python3 -m unittest discover -s tests -v
python3 scripts/aggregate.py
```
