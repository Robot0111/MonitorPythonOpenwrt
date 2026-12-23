# R86S 监控清单与日志整理

> 历史设计记录。本文保留早期心跳等设计讨论。当前批次上传和告警架构见[架构与部署手册](../docs/architecture.md)。

首版围绕曾经发生的失联设计。用现有的 30 秒采样看资源变化，用日志识别故障事件，用独立探测判断局域网、拨号、DNS 和外网上报是否可达。

## 要监控的数据

| 范围 | 首版指标 | 现状与补充 |
| --- | --- | --- |
| 主机是否运行 | 启动标识、运行时长、最近成功采样 | 已采集。AWS 已接收心跳和上传确认，界面分别显示两者时间。 |
| CPU 与内存 | CPU 使用率、负载、I/O 等待、核心温度、可用内存、Swap | 已采集。历史曲线显示 CPU 和温度最高值、可用内存最低值。进程排行等资源归因留到第二阶段。 |
| 存储 | `/overlay`、`/docker`、`/fourT` 剩余空间，eMMC 和外接盘 I/O 延迟 | 已采集空间和磁盘 I/O。补充 `/fourT` 的挂载状态和系统日志中的 USB、文件系统与 I/O 错误。磁盘查询无有效样本时显示缺数据。 |
| LAN 与 WAN | `eth0`、`eth2` 链路状态，网口错误和丢包增量，`pppoe-wan` 拨号状态和在线时长 | 基础计数和拨号状态已采集。补充 `eth2.644` 的状态及计数。PPPoE 重连或计数回落时重新计算基线。 |
| 转发容量 | `conntrack` 当前值、上限及使用率 | 已采集前两项，使用率可直接计算。内核报出连接表满时记为关键事件。 |
| DNS 与外网 | 通过本机 DNS 解析已知域名，另测两个外网目标的连通性 | 待加。区分解析故障、外网不可达和拨号掉线。若需判断 LAN 是否也断，探测应来自另一台有线设备。 |
| 监控链路 | 最近一次采样、最近心跳、最后确认上传、待上传批次数与最老批次的等待时间 | 前三项已有数据。待上传情况可从 `batches/ready/` 获取，后端需整理成状态字段。 |

趋势按 5 分钟展示，保留实际采样数和错误数。计数器用同次启动内的增量，IP 接口或进程重建时也要重置基线。缺少采样显示「缺数据」，心跳中断显示「云端未收到心跳」。

首版可把超过 90 秒没有新采样标为「采样过期」，超过 3 分钟没有云端心跳标为「上报中断」。OOM、连接表满、存储 I/O 错误首次出现即在时间线上突出显示。CPU、温度、磁盘延迟先展示趋势，运行几天后按这台设备的实际基线设置告警阈值。

## 哪些日志值得保留

| 类别 | 保留和显示策略 |
| --- | --- |
| 内核与硬件 | 保留 OOM、内核告警、看门狗、网卡重置、USB 断连、磁盘和文件系统报错的原文。保留启动事件及快照供排查。 |
| 网络与拨号 | 保留链路变化、PPPoE 断开、认证失败和恢复，按接口显示。连接成功也是故障结束的证据。 |
| DNS 与 DHCP | 保留服务启停、上游失败、地址池耗尽、异常接口等事件。普通租约续期可保留在归档中，界面按需查看。 |
| 服务与监控 | 保留服务崩溃、重启、采样失败、批次上传失败和恢复、积压及磁盘空间异常。正常转发访问记录可按需展开。 |
| 认证 | 保留登录成功与失败供排查，默认放在独立筛选项。 |

现有 JSONL 和 AWS 归档保留原文。Java 后端先读取已有类别和字段，把关键事件展示在首页。对于重复的非关键日志，在历史查询视图按「服务、事件类型、接口或设备、5 分钟窗口」折叠，显示次数、首末时间和代表原文。按 `event_id` 去除重读产生的重复，保留真实重复事件的次数；故障发生与恢复分别展示。Oracle 和博客应用日志继续排除。

## 在 dnsmasq 源头解决 eth2.644 告警

此前抓包确认 `eth2.644` 收到多个设备发出的 DHCP 广播。它是 WAN PPPoE 的底层 VLAN，IPv4 地址在 `pppoe-wan`。dnsmasq 在查找 `eth2.644` 的 IPv4 地址时产生 `DHCP packet received on eth2.644 which has no address`。

建议从 dnsmasq 的监听范围排除确切设备 `eth2.644`。OpenWrt 25.12.4 启动脚本会把 `list notinterface` 转成 `except-interface`；直接填写设备名可以避免把逻辑接口 `wan` 展开为 `pppoe-wan`。这条设置排除的是 dnsmasq 在该底层 VLAN 上的 DNS 和 DHCP 处理，应用前确认这个 VLAN 专用于 PPPoE。dnsmasq 2.91 在记录告警后才检查 `no-dhcp-interface`，所以单独用后者可能仍会刷屏。 [OpenWrt 启动脚本](https://github.com/openwrt/openwrt/blob/v25.12.4/package/network/services/dnsmasq/files/dnsmasq.init#L172) · [dnsmasq 2.91 的 DHCP 处理](https://github.com/imp/dnsmasq/blob/v2.91/src/dhcp.c#L271)

以下命令供之后在 R86S 维护时手动执行。先检查当前配置和运行实例：

```sh
uci -q get network.wan.proto
uci -q get network.wan.device
uci show dhcp | grep '=dnsmasq$'
uci changes dhcp
uci -q get 'dhcp.@dnsmasq[0].notinterface'
```

此前是单 dnsmasq 实例。确认仍是单实例，WAN 类型为 `pppoe`、设备为 `eth2.644`，`uci changes dhcp` 为空，排除列表里尚无 `eth2.644`，再添加。若条件不满足，先核对哪个实例记录了告警及其他待提交改动。应用时 DNS/DHCP 服务会短暂重新加载。

```sh
uci add_list 'dhcp.@dnsmasq[0].notinterface=eth2.644' &&
uci commit dhcp &&
/etc/init.d/dnsmasq restart
```

验收时检查生成配置、DNS 和拨号状态，然后观察新日志：

```sh
/etc/init.d/dnsmasq status
grep -nFx 'except-interface=eth2.644' /var/etc/dnsmasq.conf.*
nslookup example.com 127.0.0.1
ifstatus wan | jsonfilter -e '@.up'
logread -f | grep -F 'DHCP packet received on eth2.644 which has no address'
```

在另一个终端或一台 LAN 客户端确认仍可获得 DHCP 租约、使用路由器解析 DNS 及上网。观察几分钟后按 `Ctrl+C`。可用 `tcpdump -pni eth2.644 -c 5 'udp dst port 67'` 确认 WAN 广播仍到达但告警停止。如果重启设备后复现，重新核对正在使用的配置，OpenWrt 启动脚本的早期启动路径可能暂时跳过 UCI 监听列表。

需要回退时，仅撤销本次添加的条目。先确认 DHCP 配置没有其他待提交修改：

```sh
uci del_list 'dhcp.@dnsmasq[0].notinterface=eth2.644' &&
uci commit dhcp &&
/etc/init.d/dnsmasq restart
```

本次按本地代码和此前采集结果制定清单，告警修正尚未在设备上应用或验收。
