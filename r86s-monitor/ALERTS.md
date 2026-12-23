# Vigil 邮件告警

## 安装

1. 将 `monitor.py`、`router.init` 和 `install-alerts-router.sh` 放在 OpenWrt 的同一个目录，以 root 执行 `sh install-alerts-router.sh`。脚本备份原配置，关闭 AWS 实时 syslog 转发并重启采集服务。本地持久化日志继续采集，新的归档附带 WAN 状态、公网 IPv6 和资源指标。
2. 将 `alerts.py` 和 `install-alerts-aws.sh` 放在 AWS 的同一个目录，执行 `sudo sh install-alerts-aws.sh`。安装脚本使用现有的 `ubuntu` 用户和 `/srv/r86s-monitor` 归档目录。
3. 打开 Vigil 的「邮件告警」。桌面版填写 AWS SSH 地址和密钥路径，首次连接在终端验证服务器 SSH 主机密钥。Android 首次连接按 [手机 SSH 授权说明](ANDROID-ALERTS.md) 配置。点「读取配置」，确认 DDNS 域名，填写 QQ 发件邮箱、收件邮箱和 QQ SMTP 授权码。保存后可以先发一封测试邮件，再启用告警。

QQ 授权码通过 SSH 传到 AWS，并以仅文件所有者可读写的权限保存在 `/srv/r86s-monitor/alerts-config.json`。Vigil 只在本机保存 AWS SSH 地址和密钥路径。

## 告警条件

- AWS 每分钟查看一次归档。最新采样超过 15 分钟未到达时，发一封上报中断告警。
- 上传恢复后，若会话开始时间变化，记录 PPPoE 重连。路由器报告 WAN 断开时也会触发告警。
- 当最新样本含有公网 IPv6 时，AWS 检查 DDNS 的 AAAA 记录。IPv6 变更宽限期是 5 分钟。当前地址和 AAAA 无交集时发一封告警。
- 采集器默认使用 PPPoE WAN 接口的公网 IPv6。如果 DDNS 指向其他本机接口的地址，在现有采集配置里设置 `ddns_ipv6_device`。
- 「资源阈值」留空表示关闭单项。CPU、负载、Swap 用量、最高温度、I/O 等待、磁盘延迟、连接跟踪按批次峰值判断。可用内存和磁盘剩余空间按批次最低值判断。
- 同一批次新增的资源超限合并成一封邮件。持续超限期间只发一次，等有样本表明恢复后，下一次越线才再发。Swap 未启用时跳过这项。
- 启用邮件告警时同时检查新批次的严重日志。系统日志只对 `crit`、`alert`、`emerg`（含 `panic`）发信。相同问题持续出现只发一次，连续收到两个安静批次且至少 10 分钟无重复后可以重新触发。
- Cloudflare 代码为 0 的远端取消记为信息，连接超时和重试记为警告。四条连接均异常且 15 分钟没有重连，或同一源站反复拒绝连接达到 15 分钟时，合并成严重故障发信。隧道有一条连接重新注册后结束该次断连事件。
- OpenWrt 停止独立心跳。归档仍通常每 5 分钟上传一次，上传器对本地待传目录的检查不建立 AWS 连接。AWS 的每分钟检查在 AWS 本机执行。

已经入库的旧日志保留原级别。新归档按 `cloudflared` 内层级别和已知日志类型判断，保留每条原文。邮件在 AWS 上使用归档中的摘要判断。
