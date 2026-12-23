# R86S / Vigil 监控部署

这套系统把 OpenWrt 的故障证据保存在本地硬盘和 AWS，在 Oracle 保留可查询的历史，由 Vigil 的 Windows 和 Android 客户端展示。这个仓库包含 OpenWrt 采集器、AWS 归档与告警程序、部署配置模板和运维文档。Java API 和客户端继续在各自的 R86S、Vigil 工程中维护。

- [整体架构、部署顺序和故障排查](docs/architecture.md)
- [OpenWrt 和 AWS 的运维命令](r86s-monitor/README.md)
- [邮件告警](r86s-monitor/ALERTS.md)和 [Android SSH 授权](r86s-monitor/ANDROID-ALERTS.md)
- [早期指标设计记录](r86s-monitor/MONITORING-SPEC.md)

```text
r86s-monitor/     OpenWrt 采集、AWS 接收与告警、测试和配置模板
docs/             架构、部署顺序、数据留存与故障排查
tools/legacy/     历史 Xray 出站计数脚本
```

首次部署前，复制 `r86s-monitor/config.example.json` 和 `r86s-monitor/ssh_config.example`，在同目录分别保存为 `config.json` 和 `ssh_config`，填入实际硬盘 UUID 和 AWS 地址。把经独立途径验证的 AWS SSH 主机公钥保存为同目录的 `known_hosts`。这三个部署文件已在 `.gitignore` 中排除。完整部署顺序见[架构文档](docs/architecture.md#3-部署顺序)。
