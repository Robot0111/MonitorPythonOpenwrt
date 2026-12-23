# R86S / Vigil 架构与部署手册

## 1. 组件和数据流

```text
OpenWrt 宿主机
  日志、ubus、conntrack → monitor.py collect → 4T 硬盘
                                              ├─ 实时状态 → R86S API → Vigil
                                              └─ 封存批次
                                                  ├─ monitor.py upload → AWS → 邮件告警
                                                  └─ AWS 确认后 → R86S API → Oracle → 历史查询

手机 ──DoT/DoH──→ AWS AdGuard Home（独立的 DNS 服务）
```

| 组件 | 运行位置 | 职责 |
| --- | --- | --- |
| `monitor.py collect` | OpenWrt 宿主机，由 `procd` 管理 | 读取原生日志、系统状态和客户端连接，更新当前状态并封存批次 |
| `monitor.py upload` | OpenWrt 宿主机，由 `procd` 管理 | 扫描待上传目录，通过受限 SSH 命令上传批次，保存 AWS 确认 |
| `receive.py` 和 `alerts.py` | AWS | 校验归档、保存摘要，检查最近上报时间、DDNS、指标与严重事件 |
| R86S Java 21 API | OpenWrt 的 Docker | 读取本地实时状态，按已确认批次写入 Oracle，向 Vigil 提供 API |
| Oracle | 独立数据库服务 | 保存事件、指标、入库批次和流量识别规则 |
| Vigil JavaFX / Java 17 | Windows、Android | 查询状态、趋势、日志原文和设备流量，维护规则及告警配置 |

Vigil 的监控请求走 R86S API。邮件告警设置通过 SSH 管理 AWS，日常检测和发信由 AWS 执行，即使 Vigil 已关闭也会继续工作。

## 2. 从一条日志到 Vigil

1. OpenWrt 的 `logd` 持久化原生日志。采集进程按类别写入 `raw/`，把系统指标写入 `metrics/`，同时更新 `state/`。系统指标默认每 30 秒采样。
2. 采集器通常每 5 分钟生成一个带 `batch_id` 的压缩批次。达到体积阈值时可提前封存。常规批次包含 `events.jsonl`、`metrics.jsonl`、`summary.json` 和 `manifest.json`。
3. 上传进程在本机查看 `batches/ready/`。有待传文件才发起 SSH。AWS 校验压缩包并返回确认。校验一致后，本地归档进入 `batches/sent/`。断网时待传批次留在硬盘，恢复后重试。
4. R86S 容器发现有 AWS 确认的批次后，校验归档与清单，在同一个 Oracle 事务里提交事件、指标和批次记录。导入失败会重试，已有记录按 ID 去重。
5. Vigil 的实时概览从 R86S 读取最近状态。趋势和历史事件从 Oracle 查询，所以刚发生的事件要等批次上传及入库后才会出现在历史里。

| 路径或接口 | 用途 |
| --- | --- |
| `/fourT/openwrt-monitor/batches/ready/` | 已封存、待确认的批次 |
| `/fourT/openwrt-monitor/state/latest-upload.json` | OpenWrt 保存的最近一次 AWS 确认 |
| `/srv/r86s-monitor/latest-upload.json` | AWS 保存的最近一次接收确认 |
| `GET /api/v1/status` | 最新采样、WAN 状态和上传确认 |
| `GET /api/v1/metrics`、`GET /api/v1/events` | 历史趋势及事件查询 |
| `GET /api/v1/client-traffic`、`GET /api/v1/traffic-rules` | 设备流量及分类规则，使用独立流量令牌 |

## 3. 部署顺序

### 1. 准备 AWS 接收端

在 Ubuntu 上把本仓库的 `r86s-monitor/` 文件复制到部署目录，用管理员会话执行 `sudo sh install-aws.sh`。安装接收程序、清理任务和用于兼容旧部署的回环 syslog 接收规则。脚本按 `ubuntu` 用户准备目录，使用其他用户时需统一调整 SSH 配置、接收目录所有权和服务用户。确认 SSH 可以由 OpenWrt 到达。

### 2. 准备 OpenWrt 配置

确认用于采集的磁盘确实挂载在 `/fourT`。该路径与安装脚本、启动脚本和容器挂载一致。可用 `block info` 查挂载源和 UUID。

在 OpenWrt 的部署目录准备下列文件：

- 从 `config.example.json` 复制出 `config.json`，填上实际挂载盘的 UUID。
- 从 `ssh_config.example` 复制出 `ssh_config`，填写实际 AWS SSH 域名、登录用户和端口。
- 通过已登录的 AWS 管理会话获取 SSH 主机公钥并核对指纹，生成 `known_hosts`。默认 22 端口的格式是 `主机名 ssh-ed25519 公钥`，其他端口用 `[主机名]:端口 ssh-ed25519 公钥`。主机名必须与 `ssh_config` 的 `HostName` 一致。

以 root 执行 `sh install-router.sh`。脚本备份现有配置、安装采集程序与启动文件，并输出专用上传公钥。将公钥以受限形式加入 AWS 用户的 `~/.ssh/authorized_keys`，示例中的整个公钥部分换成脚本输出的一行。

```text
restrict,command="/usr/local/libexec/r86s-monitor-receive" ssh-ed25519 <OpenWrt-上传公钥>
```

授权完成后，在 OpenWrt 以 root 执行 `sh activate-router.sh`。它会开机启用监控、设置持久日志并启动采集和上传。等第一批封存后，核对两端的最新确认是否指向同一个 `batch_id`。

### 3. 启动 Oracle 历史和 R86S API

在 R86S Java 工程中用应用账户执行 `sql/oracle-schema.sql`，创建 `R86S_EVENT`、`R86S_METRIC_SAMPLE`、`R86S_INGEST_BATCH`。如使用流量规则，按工程说明执行 `sql/oracle-traffic-rules.sql` 和 `sql/oracle-client-ip-rules.sql`。表空间及配额按自己的 Oracle 环境设置。

使用 Java 工程提供的镜像与 Compose，把 Oracle URL、用户和密码填入部署机的私有 `.env`。让容器挂载宿主上的监控目录，保持 `state`、原始记录和批次路径与 Compose 定义一致。先启动容器，验证 `/api/v1/status` 和第一批 Oracle 数据。

```sql
SELECT batch_id, event_count, sample_count
FROM r86s_ingest_batch
ORDER BY imported_ms DESC
FETCH FIRST 5 ROWS ONLY;
```

### 4. 接入 Vigil 与邮件告警

Windows 和 Android 都在顶部设置里填写同一个可达的 R86S API 地址。使用流量和规则页时，在客户端配置与服务端一致的流量令牌。Windows 构建使用 JDK 17 和 Maven。Android 可以用 Vigil 项目里的 Docker 构建配置，覆盖升级需要保留原签名卷。

在 AWS 上执行 `sudo sh install-alerts-aws.sh`。按[邮件告警说明](../r86s-monitor/ALERTS.md)配置 SMTP 信息，保存后先测试发信。Android 端按[受限 SSH 授权说明](../r86s-monitor/ANDROID-ALERTS.md)配置公钥和主机指纹。

## 4. 保留期限与清理

| 数据 | 位置与策略 |
| --- | --- |
| OpenWrt 本地文件 | 采集配置默认保留 30 天。开启 Oracle 接管后，本地已归档数据按两端确认清理。 |
| AWS 归档与摘要 | 随附脚本默认每日清理超过 30 天的归档。 |
| Oracle 历史 | 由 `R86S_DB_RETENTION_DAYS` 控制。正式工程 Compose 默认 180 天，计划保留约三个月可配置为 90 天。实际值以部署环境为准。 |
| 未完成批次 | 核对 AWS 确认和 Oracle 提交记录。失败时保留文件与确认信息供重试。 |

先确认 Oracle 导入成功，再同时启用采集端 `oracle_managed_retention` 和 API 端 `R86S_PRUNE_LOCAL`。已封存压缩包需要 AWS 和 Oracle 双确认。按天追加的 JSONL 还需要 UTC 日期已结束、至少 24 小时未写入，并且其中的记录都可在 Oracle 查到。

## 5. 故障时怎么查

| 现象 | 先看哪里 |
| --- | --- |
| Vigil 概览更新，历史没数据 | 查最近 AWS 确认、容器导入日志和 Oracle 批次表 |
| 4T 有数据，AWS 长时间没新批次 | 查 `batches/ready/` 和上传状态，再查 SSH 主机校验与受限命令 |
| OpenWrt 失联 | 先看 AWS 最后接收时间及 WAN 摘要。恢复后对照 4T 的内核、PPPoE、网卡和磁盘日志 |
| 怀疑重拨导致 DDNS 过期 | 对照采样里的 WAN IPv6、AWS 看到的 AAAA 记录、重拨时间以及告警宽限期 |
| 设备流量显示未知 | 先看目标样本有无域名。已有域名可补服务规则，只有 IP 时要结合 Xray 或同一客户端的 DNS 响应 |
| 没收到邮件 | 区分 AWS 未收到新批次、告警规则未触发、SMTP 发送失败，分别查摘要、计时器和告警日志 |

AWS 的每分钟检查发生在 AWS 本机。最新采样超过 15 分钟未到达时才按上报中断规则触发，同一故障会去重。主机日志、UTC 批次日期和 Vigil 显示的北京时间对照时，应先统一时区。

## 6. 流量识别与后续路线

OpenWrt 用连接统计获取目标地址和字节，优先关联 Xray 记录，其次匹配本地普通 DNS 应答。Vigil 使用已识别的域名或人工规则归类。公共 DNS 可单独命名。共享 CDN 和只有运营商归属的 IP 应保留不确定性。

AWS 的 AdGuard Home 是独立的手机 DNS 服务。如果后续要接入，以单台手机验证为起点，按设备、目标 IP 和 DNS 有效期匹配，再评估能降低多少未知流量。5G 上网独立于 OpenWrt 时，AWS 的 DNS 查询与 OpenWrt 的流量采样没有对应关系。现有架构以约 5 分钟的归档周期运行。

[历史 Xray 出站计数脚本](../tools/legacy/install-proxy-counting.sh)保留了当时的暂存和备份路径。它用于排查或恢复旧版本，应用时应按当前 Xray 配置对照修改。

## 7. 仓库与部署文件

GitHub 仓库适合保存代码、配置模板和说明。实际 `.env`、SSH 密钥、`known_hosts`、令牌、SMTP 授权码、Android 签名卷及服务器原始日志由部署侧另行备份。本仓库的安装示例使用示例域名和占位 UUID。服务器上的既有参数以实际配置为准。
