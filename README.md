# Sing-box Control

用于自用的多节点代理管理。Control 提供面板、订阅和用量汇总。节点上的 Agent 主动通过 HTTPS 上报，并通过本机 Unix Socket 管理独立的 `sbc-core`。Core 基于固定版本的 sing-box，按用户热更新授权和统计流量。

## 安装

从 [GitHub Release](https://github.com/niu-hb/sing-box-control/releases) 下载对应架构的 Linux 安装包。每个包包含三组件、安装器、systemd 服务文件和校验清单。以下以 amd64 为例，arm64 使用对应文件名。

```bash
tar -xzf sing-box-control-linux-amd64.tar.gz
cd sing-box-control-linux-amd64
sudo bash install.sh
```

终端菜单可以选管理端、代理节点、同机部署或仅安装 Core。同机部署会先安装 Control，再安装 Agent 和 Core，节点注册票据可从刚安装的管理面板获取，也可留空稍后注册。安装器使用同目录文件校验并安装。节点需要 systemd 和 polkit，首次安装节点请准备自己的 sing-box JSON 配置。安装使用带 `sudo` 的运维账户，服务账户由脚本创建。

下载新包后，可在菜单选择「升级已安装角色」，也可运行 `sudo bash install.sh upgrade` 自动识别角色。升级使用包内版本和现有服务配置。同机升级按 Control、Agent/Core 的顺序执行，Control 失败时仍会继续处理节点。替换程序前，安装器会停止服务并复制状态数据库，停止服务前会检查磁盘空间，状态目录所在磁盘通常需要两份数据库的空间，另加 64 MiB 余量。升级失败时自动还原程序和配置。新服务启动前失败，数据库一并还原。启动后失败，主次版本、表结构和业务数据版本都未变化时保留最新数据，避免流量漏计或重复。其他情况还原升级前的数据库，最新数据保留在安装器提示的目录，这段时间的流量和设置变更需要人工核对。服务无法停止时不替换它的文件。文件、数据库或服务定义恢复不完整的服务会被禁止启动，Agent 和主机重启也不能将其拉起，修复后按提示解除。升级途中断电时同样保持限制，重新执行升级成功后自动解除。重试升级沿用首次记录的运行状态，原先关机的 Core 保持停止。

同一主次版本内只更新 Agent 时，可选择「仅升级 Agent」，或执行 `sudo bash install.sh upgrade agent --agent-only`。安装器验收新 Agent 的本机状态和原有 Core 的连接状态，失败时回滚 Agent。管理端不可用导致未能上报时只给出提示。

`sudo bash install.sh upgrade core` 只更新 Core。已安装 Agent 的节点会先检查 Agent 程序是否支持离线清空授权，无需 Agent 服务在线。从 v0.5.11 等旧版升级时，建议直接执行 `sudo bash install.sh upgrade agent` 同时升级两者，或在同一主次版本内先单独升级 Agent，再升级 Core。未安装 Agent 的独立 Core 可以直接升级。

如果离线清理时缺少 `sbc-core-clear.service`，Agent 会核对本机 Core 版本。仅已确认不保存授权的旧版可以跳过清理。其余情况保留启动限制，请用完整发布包修复 Core 及清理服务，等待 Agent 重试。不要手动解除限制来跳过清理。

三个组件可以各自部署、升级和重启。Core 将最近一次授权保存在 `/var/lib/sing-box-control-core/authorization.json`，重启后直接恢复，不依赖 Agent。停机或移除节点时授权会清空，清空后才确认关机。Core 未运行或无法启动时，由一次性任务 `sbc-core-clear.service` 清空，不会启动代理。清空失败时，节点保持「关机待确认」并持续重试。只要节点磁盘可能仍保留已撤销的授权，`/var/lib/sing-box-control/agent/core.blocked` 就会禁止 Core 启动，清除后自动删除。磁盘只读时撤权同样立即生效，运行中的 Core 不受影响，但停止后要等磁盘恢复才能再次启动。弃用 Agent、改为独立使用 Core 时，如有该文件需手动删除。磁盘写满时授权变更立即生效，但已保存的授权会清空，此时 Core 重启后不接受任何用户，直到 Agent 重新下发。节点改回本机用户独立使用时，先停止 Core 并删除该文件。Agent 保存管理端最近一次的要求，管理端不可用时据此维持 Core。注册失败不影响节点安装，管理端恢复后再执行 `sudo sbc-agent enroll` 并重启 `sbc-agent.service`。

| 组件 | 服务账户 | systemd 服务 | 命令入口与程序名 |
| --- | --- | --- | --- |
| Control | `sbc-control` | `sbc-control.service` | `sbc-control` |
| Agent | `sbc-agent` | `sbc-agent.service` | `sbc-agent` |
| Core | `sbc-core` | `sbc-core.service` | `sbc-core` |

命令入口位于 `/usr/local/bin/`，指向 `/usr/local/lib/sing-box-control/` 中的同名程序。

### 三种部署组合

| 组合 | 安装方式 | 用户来源 | 流量统计 |
| --- | --- | --- | --- |
| 仅 Core | `install.sh core` | `core.json` 中各入站的 `users` | 无 |
| Core + Agent | `install.sh agent`，不填管理端地址 | `core.json` 中各入站的 `users` | 在本机统计，用 `sudo sbc-agent status` 查看本月用量 |
| Core + Agent + Control | `install.sh agent`，填写管理端地址 | 由 Control 下发 | 上报到 Control 汇总 |

```bash
sudo bash install.sh core --core-config /path/to/local-core.json
sudo bash install.sh agent --core-config /path/to/local-core.json --interface eth0
```

后续接入 Control 时，在 `/etc/sing-box-control/agent.json` 填写 `manager_url`，使用私有证书时再填写 `ca_file`，然后执行 `sudo sbc-agent enroll` 并重启 `sbc-agent.service`。只装了 Core 的机器先用 `agent` 角色安装一次。接入前的本机流量不会上报。

### 命令行安装

自动化可以显式传入角色和参数。同一个安装器支持直接从解压目录安装、使用 `--bundle` 配合 `--checksums` 安装，或者作为独立脚本从 GitHub 下载工件。

```bash
sudo bash install.sh server --repo niu-hb/sing-box-control \
  --mode self-signed --public-url https://192.0.2.10:2026

sudo bash install.sh agent --repo niu-hb/sing-box-control \
  --manager-url https://192.0.2.10:2026 --ca-file /path/to/control-ca.pem \
  --core-config /path/to/local-core.json --interface eth0 --ticket-stdin
```

以上地址为文档示例。面板创建节点后签发一次性票据，安装节点时通过标准输入提供。使用受系统信任的公开 CA 时，可省略 `--ca-file`。使用外部反向代理终止 TLS 时，Control 可在回环地址监听 HTTP，公开地址仍填 HTTPS，并在配置中将该代理地址加入 `trusted_proxies`。代理应覆盖 `X-Forwarded-Proto`，并将客户端地址写入 `X-Forwarded-For`，Control 据此按真实客户端限流并显示节点来源 IP。例如 nginx 使用 `proxy_set_header X-Forwarded-For $remote_addr;`。未写入时所有客户端共用代理地址的限流额度。

`--core-config` 提供本机维护的 sing-box JSON。可启用 VLESS 和 Hysteria2，一个节点可配置多个入站。为每个入站设置稳定 `tag`，使面板发布入口与运行入站对应。证书、私钥和其他文件使用绝对路径，由 `sbc-core` 账户授权读取。接入 Control 后，用户凭据统一由 Control 下发。VLESS 可用本机 `users` 的首项指定入站统一的 `flow`，收到首次授权前，这些本机用户可以直接使用代理，收到后失效，Core 重启后也不再生效，不需要时请勿配置。REALITY 入站在没有本机 `users` 时使用 `xtls-rprx-vision`。Core 随系统启动，Agent 同步成功后下发授权。

在 Control 的 `server.json` 中可将 `subscription_endpoints_file` 指向仅运维人员和 `sbc-control` 可读的 JSON 文件。以面板显示的节点 ID 为键，填写该节点的订阅入口列表。重启 Control 后应用。指定节点的列表会替换其原有入口，空列表清除该节点的入口，未列出的节点沿用现有发布配置。

```json
{
  "面板上的节点 ID": [
    {
      "Tag": "hysteria2",
      "Protocol": "hysteria2",
      "Server": "node.example",
      "Port": 443,
      "TLS": {"ServerName": "node.example"},
      "Published": true
    }
  ]
}
```

## 日常操作

- Control 按 UTC 管理配额。固定周期在每月 1 日 00:00 刷新，周期性配额从所选开始时间按月滚动，短月按月末刷新。一次性配额可设置开始和结束时间，永不过期没有结束时间。总量 `0` 表示不限量。首次安装创建的默认用户为永久、不限量，可在面板修改。达到限额、到期且未续期、手动停用或删除时，Control 经 Agent 下发撤权，Core 断开目标用户的连接。自动续期时，接入权限未变的用户继续使用现有连接。Core 按用户提供累计字节数，Agent 上报增量，Control 按采样结束时间归属周期。
- 关机只停止节点代理 Core，Agent 保持运行。节点下线或关机后自动从订阅剔除。重新上线且已发布的入口会重新出现在订阅中。用户没有可用节点时，包括未分配节点，订阅返回 503，避免客户端更新成只剩直连的配置。用户因配额或禁用停用时，原订阅仍可查看周期、用量与节点，是否能接入由实际授权决定。
- 管理端不可用时，节点代理不受影响。Agent 在本机累计流量并持续重试，恢复后按原采样时间补报。期间按最近一次收到的授权和启停要求运行，Core 或主机重启后也会重新应用，但无法收到新的停用、限额和用户变更。Agent 自身退出时，Core 继续按有效授权提供代理，重启后也会自行恢复授权。概览的「待处理」可查看待确认的节点移除和存档的异常流量批次。
- 服务器组用于多台服务器共享同一份服务商流量。在「服务器组」页面把节点加入组，设置流量上限、统计来源（网卡流量或 sing-box 代理流量）、计量方式（双向合计、仅出站、仅入站或取较大值）和重置周期。Control 每分钟汇总组内各节点本周期的小时流量，达到上限后停止组内所有节点的 Core，新周期开始、固定期限到期、调高上限或校准用量后自动恢复，手动关机的节点保持关机。节点移组在下一整点开始计入新组，原组保留相应历史用量；归档也保留已入账用量。网卡流量包含攻击和扫描流量，最接近服务商计费；sing-box 代理流量按中转估算，每个字节入站、出站各计一次。可按服务商面板的数值校准本周期已用量。
- 「流量统计」页面按 UTC 自然月展示网卡流量和 sing-box 代理流量，默认当月，可回看近 12 个月，并按服务器组、未分组或单个节点筛选。页面同时列出按组汇总、单机节点和所有机器总和。分组按节点当前所属的组归集。
- 面板顶部显示管理端版本，节点页显示各节点的 Agent 和 Core 版本，与管理端不一致时标红并在概览提示。
- `sbc-control status`、`sbc-agent status` 查询状态。服务日志使用 `journalctl -u sbc-control.service`、`journalctl -u sbc-agent.service`、`journalctl -u sbc-core.service`。

### 证书续签

自签证书有效期为 825 天，已签发的旧证书仍以原到期时间为准。概览会在到期前 30 天提示。证书过期后 Control 仍可启动，Agent 会因校验失败无法上报，也收不到新的授权，代理继续运行。续签按以下顺序执行，可避免上报中断：

1. 在管理服务器执行 `sudo sbc-control transport renew`，命令会输出新证书路径。此时服务仍使用旧证书。
2. 将新证书内容追加到每个节点的 `ca_file`，默认是 `/etc/sing-box-control/agent-ca.pem`，保留旧证书，然后重启 `sbc-agent.service`。
3. 重启 `sbc-control.service` 启用新证书，确认节点恢复上报后，可从 `ca_file` 移除旧证书。

`files` 模式的证书文件由外部服务续签，Control 每小时检查一次，新文件通过校验后自动启用，无需重启。

## 备份与恢复

`sbc-agent backup` 和 `sbc-control backup` 都生成不加密的 `tar.gz` 备份，内含凭据和私钥，请妥善保管。节点端使用默认 Agent 配置时包含 Core 配置，设置了私有 CA 时一并备份。Core 引用的证书、私钥、规则集等独立文件使用可重复的 `--include` 指定。使用自定义 Agent 配置路径时，也通过 `--include` 指定 Core JSON。管理端自动包含订阅入口定义文件、托管证书，以及 `files` 模式下当前生效的证书和私钥。反向代理或证书续签服务的文件按原运维方式备份。为控制体积，管理端备份不含原始流量批次，汇总统计、配额用量和待处理的异常批次均会保留。

```bash
sudo sbc-agent backup --output /root/node.tar.gz \
  --include /path/to/core-cert.pem --include /path/to/core-key.pem
sudo sbc-agent restore --input /root/node.tar.gz --destination /root/node-restore
```

管理端每天 00:00（UTC）自动生成一份备份，存放在 `/var/lib/sing-box-control/server/backups/`，文件名为 `control-年月日.tar.gz`，保留最近 7 份。服务启动时如果当天还没有备份，会立即补做。备份失败时概览会显示提示，并每小时重试。

备份不加密，其中包含节点凭据、用户密钥和证书私钥，文件只有 `sbc-control` 账户和 root 可读。请妥善保管，并定期复制到别的机器。

```bash
sudo sbc-control restore --input /var/lib/sing-box-control/server/backups/control-20260101.tar.gz \
  --destination /root/control-restore
```

恢复输出到全新目录。`configuration.json` 是原服务配置，`control.db` 是对应服务的状态库。附加文件在 `files/` 下，`included-files.json` 记录包内路径对应的原路径。迁机时按清单将文件部署到目标路径，给 Agent、Core 或 Control 分别设置原服务需要的属主与访问权限，再运行相应的 `check` 命令。接管原节点身份前先停止旧节点。默认安装的管理端备份由 `sbc-control` 账户执行，输出目录和附加文件需要对该账户分别可写和可读。

恢复较早的 Control 备份后，Control 会继续接收流量上报。如果运行中的 Core 授权版本高于管理端目标，或者版本相同但 Agent 上报的授权摘要不同，Control 会以更高的版本重新下发恢复出的授权，Core 不停机，授权未变的用户保持连接。重同步期间该节点会暂时从订阅中移除。

## 构建

本仓库的 `go test ./...` 和 `go vet ./...` 检查 Control、Agent 和 Core 公共逻辑。Control 的部分用例需要 `sqlite3`，本机未安装时会跳过，CI 中缺少则失败。测试代码不进入发布的组件包和构建源码包。Core 构建脚本 `scripts/package-sbc-core.sh` 使用仓库指定的 sing-box v1.14.10 提交及其锁定依赖，在临时上游副本内启用本仓库维护的 hooks，并构建 Linux amd64、arm64 二进制。Release 同时发布构建源码和组件包校验值。
