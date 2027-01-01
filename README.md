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

来源与过滤参数见 [sources.json](sources.json)。可在 GitHub Actions 的仓库 Secrets 中设置 `EXTRA_FEED_URL` 添加一个文本源。订阅链接会隐藏，合并后的地址会公开。`sources.json` 的 `manual_cidrs` 用于固定加入指定的 IPv4/IPv6 网段（当前含 AS134972 的 9 个 IPv4 段与 2 个 IPv6 段），不受上游单条 `/24`、`/48` 最宽前缀限制且每次聚合保留；无效、非公网或与受保护公共 DNS 重叠的条目会报错中止发布。

## 过滤和发布

- 过滤非公网地址及组播。上游单条记录最宽为 IPv4 `/24`、IPv6 `/48`。与配置中受保护的公共 DNS 重叠的 IPv4 记录也会被过滤。
- 只合并重叠或连续的地址。输出可能出现更宽的网段，合并前后覆盖范围相同。两个被列入的地址之间如果有空缺，空缺的 IP 仍然放行。
- 同一个源的分卷全部下载成功后才计为一个来源。至少 4 个来源可用且合并后至少有 500,000 条 IPv4 记录才会发布，否则保留上一次结果。每个来源的状态、条数和生成时间见[统计文件](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/stats.json)。
- 可单独下载 [IPv4](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-ipv4.txt) 或 [IPv6](https://raw.githubusercontent.com/MiCat-S/ip-blocklist/main/dist/blocklist-ipv6.txt)。统计数字按 CIDR 条数计算，单条网段可覆盖多个地址。

## Linux 上使用 ipset

[scripts/update_threat_intel.py](scripts/update_threat_intel.py) 需要 root、Python 3.10 或更高版本、curl、ipset、iptables 和 ip6tables（含对应的 restore 命令）。内核需支持 ipset 的 `hash:ip`、`hash:net` 以及 iptables 的 set 匹配。

脚本在 IPv4 和 IPv6 的 `mangle` 表里各维护一条 `TI_BLOCKLIST` 链，从 `PREROUTING` 进入。它在连接跟踪之后、目标地址转换（DNAT）之前检查来源，覆盖本机接收和转发的流量。服务器主动连接的回包会跳过这条链。

### 首次加载

1. 在服务器上准备非空的 `/etc/threat-intel-allow.txt`，每行写一个需要保护的 IPv4 地址或网段，包括管理出口和必要的业务对端。支持 `#` 注释。请将白名单保留在本机。
2. 如果某些业务端口需要接受来自名单地址的连接，可在本机创建 `/etc/threat-intel-ports.txt`。每行先写地址族 `4` 或 `6`，再用空格分隔端口号。例如下面的配置对 IPv4 和 IPv6 的 443 端口生效，另对 IPv4 的 8443 端口生效。

   ```text
   4 443 8443
   6 443
   ```

   端口例外同时适用于 TCP 和 UDP，仅匹配发往本机地址的流量。转发服务填写转换前的入口端口。同一来源访问其他端口时仍会检查名单。例外只跳过本链，其他防火墙规则继续执行。
3. 运行 `sudo python3 scripts/update_threat_intel.py` 下载并加载合并名单。默认读取 `main`，可用 `--revision` 指定提交。脚本拒绝用较旧的名单覆盖本地缓存。

### 按来源 ASN 拦截（可选）

如需在本机额外拦截一个双栈网络，可从 [IPverse](https://github.com/ipverse/as-ip-blocks) 的 `as/<ASN 数字>/aggregated.json` 取得该网络的 IPv4 和 IPv6 前缀。先核对文件中的 `asn`、管理出口和业务入口，再将文件保存为仅 root 可写的 `/etc/threat-intel-asn.json`。首次加载过公开名单后，执行 `sudo python3 scripts/update_threat_intel.py --restore` 即可应用。没有该文件时，脚本只加载公开名单。

这项策略覆盖该 ASN 公告网段内的所有来源，可能影响正常用户。回包、指定的本机业务端口和 IPv4 白名单优先。ASN 拦截使用独立的 `ti_asn4_` 和 `ti_asn6_` 集合，规则上标有 ASN，可单独查看命中包数。本机选择不会写入仓库的公开名单。

联网刷新时，脚本通过与主名单相同的 GitHub 访问路径查询 IPverse，核对 ASN 和两个地址族，成功应用后才替换本机缓存。若网段下载或校验失败，保留已有 ASN 规则，继续应用校验通过的公开名单并报告错误。`--restore` 始终从本机恢复。取消该策略时，将 ASN 文件移出上述位置，再运行 `--restore`。

### 刷新、恢复和检查

- 通过 `gh-proxy.com` 刷新 `main` 时，已有缓存的机器先经同一镜像读取 `dist/stats.json`。发布时间、IPv4 和 IPv6 条数都相同且本地名单通过校验时，复用主名单并继续更新 ASN。版本或条数变化、无法核对版本时仍下载完整名单。其他 GitHub 路径和指定提交的下载方式不变。
- 再次运行同一命令即可刷新。IPv4 单地址和每个 `/31` 的两个地址写入 `hash:ip`，其余 IPv4 网段、IPv6 和本地白名单分别写入 `hash:net`。
- 版本、规则、集合条数、本地白名单和已配置的 ASN 网段都相符时保留现有集合和计数。需要更新的地址族先按每批 8,000 条建立新集合，再用对应的 restore 命令和 `--noflush` 切换专用链，最后释放旧集合。切换时需要短暂容纳两份集合。主名单下载或构建失败时旧规则继续生效。IPv6 切换失败时会回滚本次已切换的 IPv4 规则。
- 首次成功后，可在开机或修改本地例外后运行 `sudo python3 scripts/update_threat_intel.py --restore`，直接使用 `/etc/threat-intel.list`，无需联网。停用时用 `--remove` 移除专用链、入口跳转和本脚本保留的集合，保留缓存和本地配置。
- 用 `sudo ipset list -name` 查看集合名，`sudo ipset list 集合名 -terse` 查看摘要。脚本保留 `ti_addr4_`、`ti_net4_`、`ti_net6_`、`ti_allow4_`、`ti_asn4_`、`ti_asn6_` 后接 `a` 或 `b` 的集合名。用 `sudo iptables -t mangle -nvxL TI_BLOCKLIST` 查看 IPv4 命中计数，把 `iptables` 换成 `ip6tables` 可查看 IPv6。
- 从旧版迁移时，先验证两个地址族的规则和本地例外，再移除原有的 `inet threat_intel` 表，并将服务停止命令改为调用新脚本的 `--remove`。两套规则并存时旧表仍可拦截业务端口。

## 本地生成与测试

使用 Python 3.12，无需额外 Python 依赖。以下命令分别运行测试和联网生成 `dist/` 文件。

```sh
python3 -m unittest discover -s tests -v
python3 scripts/aggregate.py
```
