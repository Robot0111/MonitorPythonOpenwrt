# Android 直连 AWS 管理告警

新版 Vigil 用 SSH 连接 AWS，读取和保存告警配置，也可发送测试邮件。
在 AWS 执行新版 `install-alerts-aws.sh` 会安装手机公钥使用的受限命令。

1. 在 Android 的「邮件告警」页选择「查看公钥授权行」，长按全选并复制。
   手机生成并保管自己的私钥。复制出来的整行包含公钥和命令限制。
2. 在已验证的 AWS SSH 会话中，把整行加入登录账号的
   `~/.ssh/authorized_keys`。保持每个公钥一行，文件权限为 `600`。
3. 在同一个 AWS 会话运行以下命令，复制输出中的 `SHA256:…`。

   ```sh
   ssh-keygen -lf /etc/ssh/ssh_host_ecdsa_key.pub -E sha256
   ```

4. 手机填写 SSH 登录地址，例如 `ubuntu@archive.example.com`，以及上一步的 AWS
   主机指纹。点「读取配置」验证连接。

手机公钥只允许 `status`、`configure` 和 `test` 三个操作。移除该公钥行即可
撤销手机访问。实际监控及正式告警邮件仍由 AWS 的定时任务执行。
