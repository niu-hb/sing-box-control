# Sing-box Control

面向个人部署的 sing-box 节点控制台。一个代码仓库发布两个独立程序。管理端提供网页、节点 API 和三种格式的订阅，节点端主动同步状态、流量和用户版本。两端分别使用 SQLite。sing-box 是独立服务，由节点部署者单独安装。管理端和节点端各自运行，不参与代理连接。默认节点端只监控，无需 sing-box 配置写权限或重载权限。停止、卸载或升级两个控制组件，不会停止 sing-box 或移除已生效的凭据。开启托管模式后，应用变更会触发 sing-box 的受控重载，现有连接有可能短暂中断。

## 用预编译包安装

支持 Linux/systemd、amd64 和 arm64。GitHub Release 提供 `install.sh`、对应架构的压缩包和 `SHA256SUMS`。安装时需要 SQLite CLI 3.38 或以上，并可选使用 vnStat。安装器可在 apt 或 dnf 系统补齐缺失的 SQLite CLI 和 curl。

从 [GitHub Release](https://github.com/niu-hb/sing-box-control/releases) 下载 `install.sh`。

```bash
sudo bash install.sh server --repo niu-hb/sing-box-control --public-url http://192.0.2.10:2026
sudo bash install.sh server --repo niu-hb/sing-box-control --public-url https://192.0.2.10:2026 --mode self-signed
```

两行是独立安装选项，任选其一。管理端单监听提供面板、上报和订阅，按路由和凭据区分。默认 HTTP 监听 `0.0.0.0:2026`。可用 `--listen` 调整地址和端口。公网 HTTP 的登录密码、会话、节点凭证和下发配置是明文。安装器交互读取管理员密码，也可使用 `--admin-user` 配合 `--admin-password-file` 或 `--admin-password-stdin`。密码固定保存在带随机盐的 PBKDF2-HMAC-SHA256 哈希中。

如已有证书，可设置 `--mode files --certificate /path/fullchain.pem --key /path/private.key --certificate-roots /path`。确保 `sbc-server` 可以读取对应证书和私钥，私钥权限限制在授权账户内。自签证书的公开证书可从管理端数据目录或面板下载，在另一台机器使用前通过可信渠道核验指纹。

首次启动会创建一个启用的默认接入用户，为 VLESS 生成随机 UUID，为 Hysteria2 和 AnyTLS 分别生成密码。可在用户详情查看接入凭据，创建主机时会自动分配默认用户。托管节点应用后可用，纯监控节点须独立在匹配的 sing-box 服务配置该 UUID。接入已有节点或迁移旧服务时，管理员可通过 `bootstrap_uuid_file` 指定首启导入文件，仅接受权限为 0600 的本机文件。已有三协议凭据时可改用 `bootstrap_credentials_file`，内容为以 `vless`、`hysteria2`、`anytls` 为键的 JSON 对象。首次初始化完成后可移除该导入文件。

在面板创建节点，复制短期一次性票据到权限为 `0600` 的本地文件，再安装节点。

```bash
sudo bash install.sh agent --repo niu-hb/sing-box-control \
  --manager-url https://192.0.2.10:2026 --name node-a --interface eth0 \
  --ca-file /etc/sing-box-control/management-ca.pem --ticket-file /root/node.ticket
```

HTTP 使用 `http://` 并省略 `--ca-file`。受系统信任的公开 CA 证书也可省略 `--ca-file`。同一台机器可安装两个角色，节点端无需入站端口。离线安装使用 `--bundle ARCHIVE --checksums SHA256SUMS`。安装器的 `--check` 显示参数和目标路径，完整安装会另行校验发布包、程序配置和 systemd 状态。

## 配置与日常操作

- 管理端配置 `/etc/sing-box-control/server.json`，示例见 [server.example.json](config/server.example.json)。包含数据目录、证书目录、受信反代网段、登录有效期和流量保留期。
- 管理端状态目录中的 `transport.json` 保存生效及上一版监听配置。安装配置里的 `transport` 是首次启动值。面板的「访问与证书」支持预检、公开证书下载、应用和轮换。已有系统可在停服后编辑该文件，并用管理端 `check` 验证。通过受信 HTTPS 或本机回环才可上传私钥。自行使用 HTTPS 反代时，应由反代覆盖 `X-Forwarded-Proto`，并把程序监听限制在反代可达的地址。
- 节点端配置 `/etc/sing-box-control/agent.json`，示例见 [agent.example.json](config/agent.example.json)。状态及用户计数默认每 10 秒采样，上报默认每 30 秒。修改文件后重启对应服务。
- 安装器在 `/usr/local/bin` 创建 `sbc-control` 和 `sbc-node` 的命令入口。分别运行 `sbc-control help` 和 `sbc-node help` 查看完整命令及参数。管理端未知网页地址返回 404 页面。面板入口固定为 `/sbc/panel/`。直接运行 `sbc-control status` 或 `sbc-node status` 查看基本状态，加 `sudo` 查看详细状态。
- 忘记密码时，执行 `sudo sbc-control admin reset-password --user admin`，以标准输入或私有文件提供新密码。现有管理员会话随之失效。
- 入口不可达时，执行 `sudo sbc-control transport rollback --restart` 恢复访问配置并重启管理服务。
- 需要轮换节点凭证时，在面板重签票据，再执行 `sudo sbc-node enroll --ticket-file -`，从标准输入提供票据。新凭证首次同步成功后撤销旧凭证。

## 节点采集和受管入站

配置网卡后优先读取 vnStat 的小时和日累计快照。管理端按节点和时间窗口保存最新快照，展示时汇总各节点。vnStat 日窗口与 UTC 不对齐时，使用 UTC 小时快照汇总。未安装或未配置 vnStat 的节点继续使用 Linux 网卡计数差值。默认每 10 秒采集、每 30 秒上报，节点和管理端保存最近 365 天的 UTC 小时数据。用户流量按采样结束时间归属，超前的采样按管理端接收时间入账。有效历史补报按原周期入账，找不到对应周期时使用管理端当前生效周期。上报确认后清除节点待传批次，管理端按节点和批次 ID 去重。兼容清单见 [compatibility.json](config/compatibility.json)。

可选项均通过节点配置开启。

| 配置 | 行为 |
| --- | --- |
| `clash_url`、`clash_secret_file` | 连接节点本机回环 Clash API。控制台接收连接数摘要。 |
| `stats_address`、`stats_user_map` | 连接具备 V2Ray Stats 能力的本机回环 sing-box。按入站用户名归集，已托管用户使用控制台生成的稳定用户 ID 作为入站用户名。只监控时在映射表中将本机用户名映射到面板用户 ID，例如 `"local-user": "<user-id>"`。 |
| `singbox_config`、`singbox_inbounds`、`singbox_reload`、`singbox_verified_versions` | 启用 VLESS、Hysteria2 和 AnyTLS 的用户自动应用。为节点账户配置指定目录的写权限和受限重载权限，并通过 systemd drop-in 设置对应的 `ReadWritePaths`。用本机实际验收的版本填入允许清单，例如以 `sing-box version` 的版本号为准。 |

启用托管前，为节点账户配置目标目录的写入和受限重载权限，并为本地实际验证的版本配置允许清单。控制台只管理自己下发且仍匹配的用户，保留现有本地账号和其他入站。只监控节点配置用户后，到面板按协议确认，再发放订阅链接。

启用按用户统计时，在带 `with_v2ray_api` 的 sing-box 构建中配置本机 API。下面的用户名应与 sing-box 入站中的用户名一致。

```json
{
  "experimental": {
    "v2ray_api": {
      "listen": "127.0.0.1:18091",
      "stats": { "enabled": true, "users": ["local-user"] }
    }
  }
}
```

节点配置填写 `"stats_address": "127.0.0.1:18091"`。只监控节点再将 `local-user` 映射到面板的用户 ID，托管节点使用自己的稳定用户 ID。API 无需公网端口。修改 sing-box 配置后先用其 `check` 命令校验，再按现有服务方式应用配置。

## 订阅与规则

- 主机页面展开后管理 VLESS、Hysteria2 和 AnyTLS 协议记录。用户页面可查看每种协议的接入凭据、单独停用或生成订阅，以及联合轮换。联合轮换会立即撤销旧链接，新凭据由托管节点应用或只监控节点人工确认。
- 新版链接统一使用 `/sbc/subscription/<token>`。由本服务生成的原路径 `/subscription/<token>` 仍可使用同一个令牌。可用 `?format=singbox`、`?format=clash` 和 `?format=base64`。未指定时识别客户端，未知客户端返回 Base64。远程规则集由同一管理端提供。
- 策略页支持查看保存稿的三种输出、发布和恢复内置默认。代理连接地址的直连项从订阅中的已确认端点生成。
- 用户页支持用 M 或 G 输入订阅流量总量，可填写小数。留空使用服务器的 `subscription_quota_bytes`，填 0 表示不限量，1 G 等于 1024 M。新周期默认在每月 1 日 UTC 0 点刷新，也可选择永久累计或设置 UTC 开始时间和有效月数。按自然月计算到期时间，目标月份没有对应日期时取该月最后一天。
- 获取订阅的 GET 和 HEAD 响应会返回 `Subscription-Userinfo`，其中 `upload`、`download` 和 `total` 的单位均为字节。有到期时间时同时返回 `expire`（Unix 秒）和 `Subscription-Remaining-Seconds`（距到期的秒数），到期后剩余秒数为 0。
- 配额使用 sing-box 用户上传与下载之和。勾选「管控代理接入」后，配额超量、到期或尚未生效时，托管节点会移除该用户的接入配置。只监控节点需手动处理。月度配额每月 1 日 UTC 0 点开启新周期并解除上月的配额停用状态，管理员停用需要手动解除。「修改现有周期」保留开始时间和已用量，手动设定新到期时间后按固定期限执行。「开启新周期」会保留历史并从零开始计量。新设固定周期可从当前分钟或未来开始，选择未来时间时，接入暂停至新周期生效。
- 配额周期独立于小时历史的保留期。升级按已有采样或日汇总初始化已配置的周期。仅保留日汇总时，该日流量按 UTC 0 点计入。已清理的旧流量无法恢复。

本轮部署从新的管理端和节点端状态目录初始化。先保留旧状态和原服务可回退，重新注册主机并发放新订阅，客户端重新导入。使用新订阅前先验证各协议可以连接。

## 备份、升级和发布

两端均提供 `backup --output FILE --password-file FILE` 和 `restore --input FILE --destination NEW_DIR --password-file FILE`。备份使用 SQLite 一致快照、配置和应用密钥并以 AES-GCM 加密。请用尚未存在的目录演练恢复。恢复应在停服后换回原状态目录路径，核对账户权限再启动服务。引用外部证书时需另行备份证书。首次安装后可通过 `help` 查询命令。

```bash
sudo bash install.sh upgrade server --repo niu-hb/sing-box-control --version v0.3.5
sudo bash install.sh upgrade agent --repo niu-hb/sing-box-control --version v0.3.5
```

升级换发二进制前应完成角色的备份。安装器保留旧版二进制，并在启动检查失败时尝试恢复。仓库的 [GitHub Actions](.github/workflows/release.yml) 在 PR 和主分支检查代码并生成构建产物，推送合法版本标签后发布 GitHub Release。第一次发布需要把本地仓库关联至实际远端，并推送代码和标签。

## 开发检查

使用 Go 1.26 或更新版本。运行 `go vet ./...`、`go test ./...`、`bash -n install.sh` 与 `node --check internal/server/web/panel.js`。二进制运行依赖系统 SQLite CLI。管理端使用 Go 库生成订阅二维码，前端无需 npm 构建。









### Stats 版 sing-box 安装与升级

GitHub Release 同时发布 amd64 和 arm64 的 `sing-box-stats` DEB 包。校验 `SHA256SUMS` 后执行 `sudo apt install ./sing-box-stats_<版本>-<修订>_<架构>.deb`。包仅提供 `/usr/bin/sing-box-stats`，管理员自行选择要使用它的 sing-box 服务和配置。可和官方包并存。

升级时更新 `config/compatibility.json` 中的上游版本、Go 版本和包修订，使用固定的上游 tag 构建。验证配置和运行后发布新的项目版本，通过 APT 安装新包。安装完成后先用新二进制执行 `check`，再更新托管版本白名单并重启 sing-box。保留上一版经校验的 DEB 可用于降级。节点不会随官方包自动切换到新二进制。

托管既有 sing-box 时，默认保护本机已有用户。仅在管理员已经确认面板凭据与本机完全一致、并且希望把该用户交给面板时，在节点配置中设置 `singbox_adopt_matching_users: true`。该选项只在初次应用时生效。使用受限的外部应用命令时，可将 `singbox_apply_validates` 设为 `true`，由该命令先检查候选配置再重载。仓库内的 `deploy/apply-sing-box-users.py` 可作为 Linux 部署参考。需要由管理员配置固定的托管路径、入站标签与 systemd 授权。正式配置仍由 root 持有。

### 节点、协议与订阅

一台物理主机或虚拟机默认运行一个节点 Agent，注册为一个节点。一个节点可配置多个协议入口，也可在不同地址或端口发布同一种协议。面板中的协议入口字段用于生成订阅，实际协议监听配置由节点上的 sing-box 管理。托管同步应用用户列表，不替换协议监听配置。

已签发的订阅令牌以摘要校验，并加密保存用于管理员复制和本机生成二维码。历史上仅保存摘要的令牌可以在用户页凭原地址导入，校验通过后继续使用同一个令牌。用户流量按稳定用户 ID 和 UTC 小时汇总，和日流量分别保存。升级时使用保留的原始采样批次回填小时数据。

Go 管理端可以直接监听 HTTPS。复用现有自动续签证书时，建议由续签钩子将证书和私钥发布到服务账户的受限证书目录，并在验证证书后重启管理服务。监听地址与对外地址分别控制实际绑定和公开链接生成。

访问设置支持 `panel_path` 和 `subscription_path`。管理端和订阅路径须独立，保留节点接口、规则集和错误页资源的固定路由。修改后预检并应用，使用新面板地址登录。订阅令牌可继续使用，客户端的地址需换成新前缀。监听端口变更与公开域名、端口和反向代理的映射分别配置。

概览按 UTC 日分别显示网卡和 sing-box 代理近 7 天趋势和当月累计。无数据的日期显示为 0。代理总量汇总所有节点上 Stats API 的用户计数，包含未映射到面板用户的计数。旧 Agent 历史数据使用已记录的用户流量回填。用户详情可切换近 24 小时与近 30 天。托管版本的两个值分别是节点已应用版本和面板目标版本。

归档节点会吊销同步凭证。归档用户会撤销订阅，并在托管节点同步后移除接入权限。监控节点需要在本机移除接入权限。历史流量继续可查，恢复时需要重新注册节点或手动启用用户。已预检的访问设置可在应用前撤销。

控制服务启用 HTTPS 并加载有效证书时，同端口的明文 HTTP 请求会以 308 跳转到配置的 HTTPS 对外地址，保留路径和查询参数。HTTP 模式直接提供原有页面和接口。
