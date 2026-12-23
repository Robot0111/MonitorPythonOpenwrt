# R86S 日志与系统监控使用说明

首版数据范围、日志整理和 `eth2.644` 告警的手动修复步骤见 [监控清单与日志整理](MONITORING-SPEC.md)。

本系统在 R86S 上采集 OpenWrt 系统、内核、网络、认证及部分网络服务日志，同时采样 CPU、内存、温度、磁盘和网络指标。日志保存到 4 TB 硬盘，通常每 5 分钟封存并上传一批到 AWS。邮件告警配置见 [Vigil 邮件告警](ALERTS.md)。

启用 Java 容器的 Oracle 批次归档后，可在采集器配置中设置 `"oracle_managed_retention": true`。采集器会将分类日志、指标和已发送的封存包交给容器按入库确认清理，并为仍有归档文件的批次保留 AWS 确认。启用前应先确认容器能够写入 Oracle。

本文记录 OpenWrt 宿主机和 AWS 的运维命令。整体部署顺序及与 Oracle、Java API 和 Vigil 的关系见[架构与部署手册](../docs/architecture.md)。文中的历史验证和设备名用于解释原部署。

## 一、多久采集、多久清理

| 项目 | 实际配置 |
|---|---|
| 系统指标 | 每 30 秒采样 |
| 归档封存 | 每 300 秒；未压缩内容达到 8 MiB 时提前封存 |
| 上传 | 每 10 秒在本地检查是否已有封存批次；有批次才连接 AWS，失败后约 60 秒重试 |
| R86S 分类日志、指标、快照、已确认归档及确认文件 | 保留 30 天，每小时检查过期文件 |
| AWS 归档、摘要、确认文件和接收临时文件 | 保留 30 天，每天清理 |
| AWS 旧版 syslog | 停止实时转发，历史目录按原周期清理 |
| R86S 原生日志暂存 | 当前文件约达到 64 MiB 时轮转，另保留一个旧文件，总量约 128 MiB |

这是滚动清理，不是每月一号全部清空，也不是覆盖同一个归档。清理以文件修改时间或目录日期为依据，并等待下一次清理任务执行，因此不保证每条日志恰好满 720 小时删除。

以下情况不受普通日志的 30 天清理规则约束：

- `batches/ready/` 中尚未得到 AWS 确认的批次不会自动删除，避免备份失败后丢失唯一副本。
- 配置备份单独保留，不自动按月删除。
- 最新状态等固定名称的文件会更新覆盖；读取进度持续更新，并清理长期不用的旧进度。

**目前没有设置整个监控目录的硬性总容量配额。** 日志暴增或长期上传失败仍可能积压。R86S 剩余空间低于 1 GiB 时，采集和批次上传会暂停并报告错误；AWS 批次接收器也会在剩余空间低于 1 GiB 时拒收新批次。这不是所有日志写入的全局限制，不能据此保证磁盘永远不会写满。

AWS 实时 syslog 另有 logrotate 配置：每日检查、`maxsize 50M`、保留两个轮转副本并压缩。50 MiB 是任务运行时检查的阈值，不是达到大小就立即切换，也不是整个日志目录的容量上限。

## 二、R86S 的目录和配置

登录：`root@192.168.51.1`。

| 路径 | 用途 |
|---|---|
| `/etc/r86s-monitor/config.json` | 硬盘 UUID、采样、封存与保存期限等配置 |
| `/etc/r86s-monitor/ssh_config` | AWS 连接、专用密钥和固定服务器公钥 |
| `/etc/init.d/r86s-monitor` | 管理采集和批次上传两个独立进程，已开机自启 |
| `/usr/libexec/r86s-monitor/monitor.py` | 采集与上传程序 |
| `/usr/libexec/r86s-monitor/repair-jailed-syslog.py` | 检查 dnsmasq 日志套接字，仅在过期时重启 dnsmasq |
| `/fourT/openwrt-monitor/capture/system/current.log` | 原生日志暂存，另有一个 `.old` 文件，不作为完整的月度历史 |
| `/fourT/openwrt-monitor/raw/YYYY-MM-DD/` | 分类原始记录，JSONL 格式 |
| `/fourT/openwrt-monitor/metrics/YYYY-MM-DD/samples.jsonl` | 30 秒级系统指标 |
| `/fourT/openwrt-monitor/snapshots/` | 启动与内核快照 |
| `/fourT/openwrt-monitor/batches/building/` | 尚未封存的批次 |
| `/fourT/openwrt-monitor/batches/ready/` | 等待上传确认的归档 |
| `/fourT/openwrt-monitor/batches/sent/` | AWS 已确认的归档 |
| `/fourT/openwrt-monitor/state/` | 读取进度、上传确认、最新采样 |
| `/fourT/openwrt-monitor/backups/` | 修改前的配置备份 |

日志类别包括：`kernel`（内核）、`network`（网络）、`dns-dhcp`（DNS 与 DHCP）、`authentication`（认证）、`proxy-tunnel`（代理与隧道）、`firewall`（防火墙）、`system`（其他系统日志）、`boot-snapshot`（启动快照）。有对应记录时才创建分类文件。没有 `kernel.jsonl` 不代表启动快照丢失，还应检查 `snapshots/` 和 `boot-snapshot.jsonl`。

JSONL 是一行一条 JSON。记录保留原文、来源、观察时间和稳定的事件编号。故障恢复重读时可能出现相同编号的记录，未来入库需要按编号去重，不能把重复行当成不同事件。

本地日期目录和采样时间使用 UTC。CPU 首次采样可能没有使用率，因为需要前后两次计数计算；缺失值不能视为零。

已安装或确认依赖：Python 3、原有 OpenSSH 客户端、dropbearconvert。路由器原有 ssh-keygen 指向 Dropbear，专用密钥已转换为 OpenSSH 格式。

修改配置时：`sample_seconds` 控制采样，`batch_seconds` 控制封存，`retention_days` 控制本地保留期限。`upload_seconds` 是兼容字段，当前上传器实际每 10 秒检查封存目录。修改后需重启监控服务。

## 三、AWS 的目录和传输

登录：`ubuntu@archive.example.com`，使用现有 SSH 端口 22。

```text
R86S 本地日志与指标
  → 采集器生成压缩批次
  → OpenWrt 主动通过 SSH 上传
  → AWS 校验归档并写入摘要
```

OpenWrt 已停用独立心跳和实时 syslog 隧道。AWS 告警进程在 AWS 本地读取最新摘要，无需连接回 OpenWrt。

| 路径 | 用途 |
|---|---|
| `/var/log/r86s/YYYY-MM-DD/` | 停止实时转发前保存的 syslog 副本 |
| `/srv/r86s-monitor/archive/` | 已确认的压缩归档 |
| `/srv/r86s-monitor/summaries/` | 不依赖 Oracle 的 JSON 摘要 |
| `/srv/r86s-monitor/latest-upload.json` | 最近一次归档确认 |
| `/srv/r86s-monitor/last-cleanup.json` | 最近一次归档清理结果 |
| `/usr/local/libexec/r86s-monitor-receive` | 限制命令与大小的 SSH 接收程序 |
| `/etc/rsyslog.d/25-r86s-monitor.conf` | 专用接收规则 |
| `/etc/systemd/system/r86s-monitor-cleanup.*` | 每日清理服务与定时器 |
| `/etc/logrotate.d/r86s-monitor` | 实时日志轮转配置 |

AWS 实时日志日期目录使用 AWS 主机时区，部署时为 UTC+9。每条新格式日志同时记录带时区的接收时间和来源时间。查找时注意与北京时间、UTC 的日期边界差别。

专用密钥被限制为接收程序命令及指定 syslog 地址的转发，没有开放普通交互终端。私钥不进入日志归档。

每个归档含 `events.jsonl`、`metrics.jsonl`、`summary.json`、`manifest.json`。接收器核对 SHA-256 后才确认，本地确认一致后才把文件从 `ready` 移到 `sent`。重复上传同一批次不会重复创建档案。

## 四、日常查看状态

R86S 上的只读检查：

```sh
cat /tmp/r86s-monitor-status.json
cat /tmp/r86s-monitor-upload-status.json
cat /fourT/openwrt-monitor/state/latest-upload.json
cat /fourT/openwrt-monitor/state/latest-sample.json
ls -lh /fourT/openwrt-monitor/batches/ready /fourT/openwrt-monitor/batches/sent
/etc/init.d/r86s-monitor status
df -h /fourT /overlay
```

- `status=running` 表示最近一次检查正常，还需确认 `updated_at` 持续更新。
- `upload_error=null` 表示最近一次上传检查无错误；某个批次是否完成，以确认文件为准。
- `ready` 持续增长表示上传积压，不要删除文件来清空队列。
- 指标中的 `errors` 非空时检查具体采集项；没有数据与数据正常是不同状态。

AWS 上的只读检查：

```sh
cat /srv/r86s-monitor/latest-upload.json
cat /srv/r86s-monitor/last-cleanup.json
ls -lh /srv/r86s-monitor/archive
find /var/log/r86s -type f
systemctl status rsyslog --no-pager
systemctl status r86s-monitor-cleanup.timer --no-pager
df -h /
```

查看单个归档摘要时，把“批次文件名”替换为实际文件名：

```sh
tar -xOzf /srv/r86s-monitor/archive/批次文件名.tar.gz summary.json
```

部署时，两台时钟相差约 143～145 秒，未调整时钟或时区。`cloud_clock_offset_seconds_approx` 为近似时差，正值表示 AWS 时间领先 R86S。重建时间线时需同时对照来源时间、接收时间、启动标识及采样顺序。

## 五、故障排查和常见告警

1. 先在 AWS 查看最后心跳、最后上传、对应实时日志和归档摘要。
2. 对照可用内存最低值、CPU 和温度峰值、磁盘延迟、网口错误等指标。
3. R86S 恢复后，检查硬盘上的原始记录、指标和启动快照，补充云端未收到的部分。
4. 区分日志报错、上报中断和采集中断。单凭心跳缺失不能断定整机卡死。
5. 突然断电或内核锁死时，尾部数据仍可能来不及落盘或上传。

### DHCP packet received on eth2.644 which has no address

含义：dnsmasq 在 eth2.644 上收到 DHCP 包，却没有找到可用于处理请求的接口 IPv4 地址。

此前检查确认，eth2.644 是 WAN PPPoE 的底层 VLAN，拨号 IP 在 pppoe-wan 上。因此底层接口本身没有 IPv4 地址可以是正常情况。抓包已看到该 WAN VLAN 上存在多个 MAC 发出的 DHCP 广播。

dnsmasq 仍处理到了这些不需要它服务的 WAN 侧 DHCP 包，因此持续告警。主要影响是刷屏和额外日志开销。目前没有证据证明它导致整机失联，也不能只凭这条日志认定拨号失败。

处理方向是限制 DHCP 服务范围，排除 WAN 底层接口的 DHCP 处理，同时保留 LAN DHCP 和所需 DNS 服务。应用前应核对本机版本和配置映射。本次仅更新文档，未修改 DHCP 或网络配置。

参考：[dnsmasq 官方手册](https://thekelleys.org.uk/dnsmasq/docs/dnsmasq-man.html)、[OpenWrt DHCP 配置](https://openwrt.org/docs/guide-user/base-system/dhcp)。

## 六、维护、备份和回退

重启监控服务：

```sh
/etc/init.d/r86s-monitor restart
```

提前封存测试批次，或立即检查上传队列：

```sh
touch /var/run/r86s-monitor-seal
touch /var/run/r86s-monitor-upload-now
```

服务运行时不要并发执行 `upload-once`，该命令受到上传锁保护。平时无需手工上传。

原生 logd 重启后，dnsmasq 的隔离环境可能仍持有旧日志套接字。以下工具会检查，并在确实过期时重启 dnsmasq，DNS 会短暂重新加载；它不是纯只读命令：

```sh
python3 /usr/libexec/r86s-monitor/repair-jailed-syslog.py
```

原生日志启动脚本已添加仅针对 `/fourT/openwrt-monitor/*` 的挂载和 UUID 保护，原脚本已备份。固件升级可能替换原生脚本，升级后需检查保护、自定义服务和 Python 等依赖。

初始备份位置：

- R86S：`/fourT/openwrt-monitor/backups/20261116T152032Z/`。
- AWS：`/var/backups/r86s-monitor/20261116T151848Z/`。

回退 R86S：停止并禁用 r86s-monitor，仅恢复修改过的日志字段及备份的 native-log.init，重启原生日志服务并检查 dnsmasq 日志套接字。保留硬盘记录，不要覆盖部署后新增的无关配置。

回退 AWS：仅恢复或移除本次新增的 25-r86s-monitor.conf，经 `rsyslogd -N1` 校验后重启 rsyslog，禁用清理定时器，再移除标记为 r86s-monitor-to-aws 的专用授权行。保留原有管理员密钥和归档。

## 七、验收与数据版本

程序测试在隔离的临时目录运行，已通过 14 项，覆盖轮转、半行写入、稳定事件编号、写入失败、封存中断、校验、重复上传、确认失败保护、危险归档、清理边界和 Docker 排除设置。

已现场验证实时 syslog 到达 AWS、完整五分钟有 10 次采样、归档校验成功和 DNS 解析正常。

```sh
python3 -m unittest -v test_monitor.py
```

初始验收批次曾把不足一秒的封存延迟误算为漏采。云端派生摘要已按第 2 版算法重算，原始归档及校验值不变。未来将第 1 版摘要入库时，应根据原始指标重算采样数量。


## 八、Vigil 网络流量

升级路由器上的 `/usr/libexec/r86s-monitor/monitor.py` 后重启监控服务，再部署支持网络接口的新 R86S API 容器。原有采样、封存、AWS 和 Oracle 配置继续使用。

- 历史采样每 30 秒读取 OpenWrt 接口累计计数，优先使用 `luci-rpc.getNetworkDevices`，系统计数作补充。五分钟数据随现有批次上传和入库，Vigil 可选择最近一小时到七天。
- 实时带宽通过本机 `ubus call luci getRealtimeStats` 读取，仅缓存最近三分钟。采集器默认查询逻辑 WAN 和 WireGuard，`luci_realtime: false` 可关闭这一路。接口层计数和重置会影响覆盖率，缺测保留为空。
- 默认上网统计使用 `pppoe-wan`。`pppoe-IPTV` 和共享物理网口仅用于查看状态。其他 IPTV 的 OpenWrt 接口名可加入 `iptv_interfaces`，例如 `["IPTV", "tv_vlan"]`。WAN、WireGuard 和 Xray 是不同层的口径，可以单独看，合并相加会重复计量。

### 可选流量来源

在已运行 Xray StatsService 的情况下，可以在现有监控配置中增加以下字段。使用实际的回环端口，并只列要统计的非 IPTV 出站标签。Xray 侧需要开启 `stats`、`StatsService` 和出站上行、下行计数。采集器每次读取累计值，按样本间差值统计。

```json
{
  "xray_stats": {
    "server": "127.0.0.1:10085",
    "outbounds": ["direct", "proxy"]
  }
}
```

如已在防火墙中配置命名转发计数器，可将它们映射到一个来源。下面是假定 `inet monitor_traffic` 已有两个按 WAN 方向匹配并排除 IPTV 的计数器的配置例子。

```json
{
  "forwarded_traffic": [
    {"name": "lan_client", "family": "inet", "table": "monitor_traffic",
     "rx": "client_rx", "tx": "client_tx", "iptv_excluded": true}
  ]
}
```

脚本通过 `nft -j -a list counters` 读取已有计数。按设备细分时，计数器规则应匹配对应设备与逻辑 WAN 的双向转发。启用流量卸载时，普通转发链计数可能只覆盖一部分数据包。


## 九、按设备和目标统计流量

OpenWrt 采集器由 `monitor.py`、`client_traffic.py` 和 `xray_capture.py` 一同部署。Linux 的 `nf_conntrack_acct` 负责为新连接提供字节计数。采集器订阅连接创建与销毁事件，并使用活动连接计数差值补充长连接。新启动时先建立基线，给缺少计数、消息溢出或卸载的采样标记部分覆盖。

默认统计 `br-lan`、`macvlan` 和 `wg0` 客户端访问公网的 TCP、UDP 连接。WireGuard 统计解封后的公网连接。本机运行的 `cloudflared` 通过进程套接字匹配 Cloudflare 公网边缘 7844 端口的流量，显示为「路由器 · Cloudflare Tunnel」，隧道回源的内网流量排除。可选 `client_traffic.lan_devices` 指定来源设备，`client_traffic.exclude_networks` 排除专用 CIDR。局域网互访、组播和 IPTV 不进入流量统计。GeoIP 默认读取 `/usr/share/xray/geoip.dat`，找不到明确地区时记作「未知」。

采集器读取局域网邻居表、IPv4 DHCP 租约和 `ubus call dhcp ipv6leases`。DHCPv6 的单个地址须通过邻居记录或同一接口的已知 MAC 确认，才能与其他地址共用 MAC。不能仅靠主机名或网段前缀归并。委派前缀不会被当成一台设备的地址。Oracle 别名优先显示，可信租约中的主机名作回退；新采样保存采集时的身份线索。

`capture/xray/access.log` 和 `error.log` 每天或达到 64 MiB 时尝试轮转，轮转文件在 4T 盘压缩为 `.gz` 并保留 60 天。旧轮转文件会逐个迁移压缩，空间不足时保留原件。关联后的目标、分流和字节汇总沿用现有 AWS 批次和 Oracle 历史。可用 `zcat` 查看压缩档案。使用复制截断方式时，文件最后一次检查到截断之间有很短的追加竞争窗口。

新 API 读取 `state/client-traffic.token` 验证来源，客户端对应保存 `%LOCALAPPDATA%\Vigil\client-traffic.token`。两端文件保存同一个独立随机令牌。接口使用 HTTPS 或受信局域网。

应用识别优先使用 Xray 记录的目标域名。若 Xray 只记了 IP，可用本机 DNS 转发器向该设备发出的 UDP 应答补充证据，再用所选的 GeoSite 服务列表归类。DNS 应答只暂存在内存，不调整 DNS 配置。使用加密 DNS、设备自身缓存或有多种域名候选时可能显示「未知」。可通过 `client_traffic.dns_evidence=false` 关闭应答关联。Vigil 的「规则管理」页使用 Oracle 表 `R86S_TRAFFIC_RULE` 维护服务规则和 MAC 别名。更新后重新查询即可对已有 Oracle 历史应用规则。双击设备与目标服务表中的一行可查看目标样本。

Vigil 从 UTC 月初累计 Xray `proxy` 出站。启用回环 StatsService 后采样其上传、下载计数差值，缺少出站计数的历史使用设备流量估算并标为部分覆盖。同一采样只取一种来源。使用十进制 2 TB 作为额度，AWS 实际账单为准。
