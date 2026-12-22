# Agenux Console

[English](README.md) · [简体中文](README.zh-CN.md)

**为 [Agenux](https://github.com/leo1394/agenux) 提供可自托管的授权服务和管理后台。** 在一个 Console 中接入多台机器上的 Consumer，配置应用能使用哪些 Agent，并从设备授权记录追踪实际处理请求的副本。

[本地试用](#本地试用) · [下载二进制包](#下载二进制包) · [部署服务](#部署服务) · [接入首台-consumer](#接入首台-consumer) · [配置参考](docs/reference.md) · [参与贡献](#参与贡献)

![Agent 管理页面，展示一个 Consumer 下的一个 Agent 副本，两个槽位中已使用一个](docs/agents.png)

*示例使用模拟数据。从应用点击服务标签 `coding` 后，页面同时按绑定资源 `agenux` 和标签筛选。节点 `builder-01` 下有一个 `codex-main` 副本，两个执行槽位中已使用一个。*

| 功能 | 可以做什么 |
| --- | --- |
| 应用接入 | 注册应用，导出 SDK 公共配置，分配服务标签，逐项管理 MCP 工具权限。 |
| 授权管理 | 按设备查找各应用的授权，查看各副本上报的授权使用记录，单独撤销授权。 |
| Agent 管理 | 用一次性接入码绑定 Consumer，查看各副本的槽位占用、排队任务和等待工具的任务。 |
| 安全&登录 | 查看管理员当前登录的浏览器会话，单独退出某个会话或全部退出。 |

## 本地试用

使用普通账号运行以下命令。需要 Bash、curl、Python 3.9+ 和 `redis-server` 6.2+。安装脚本会识别 Linux 或 macOS 及 CPU 架构，下载最新稳定版并在解压前核对 SHA-256。无需 Git、Go 或 Node.js。

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash
```

1. 打开[本机控制台](http://127.0.0.1:19463/)。若浏览器不接受回环地址的 Secure Cookie，请配置[私网 HTTPS](docs/install.md#https)。
2. 在私密环境下读取 `~/.config/agenux-console/operator.key`。输入初始密钥，设置管理员账号和密码，绑定身份验证器。成功后删除该密钥文件。
3. 在 **应用接入 → 创建应用** 中选择租户 `default`、目标资源 `agenux`。进入 **查看详情 → 编辑服务标签**，添加 `coding` 并用新的管理员动态码确认。新应用默认只允许匿名文本对话，没有服务标签和 MCP 工具权限。点击标签即可查看匹配的副本。尚无匹配的 Consumer 上报时，列表为空。

脚本将程序安装到 `~/.local/bin/agenux-console`，初始化私有配置，前台启动 Console 和独立的 Redis。Redis 只开放 Unix 套接字。**Ctrl+C 会停止两项服务**，Redis 重启后原授权和登录会话会失效。本地默认域名仅用于试用，正式部署建议使用独立账号。

## 下载二进制包

| v0.0.2 | x86-64 | ARM64 |
| --- | --- | --- |
| Linux | [amd64](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_linux_amd64.tar.gz) | [arm64](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_linux_arm64.tar.gz) |
| macOS | [amd64 · Intel](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_darwin_amd64.tar.gz) | [arm64 · Apple Silicon](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_darwin_arm64.tar.gz) |

[发布说明](https://github.com/leo1394/agenux-console/releases/tag/v0.0.2) · [SHA256SUMS](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/SHA256SUMS) · [离线安装与源码构建](docs/install.md#offline-and-source-installs)

下载并核对校验值后，解压并进入包目录，执行 `./install.sh` 即可离线安装。仅需可执行文件时，可直接使用包内的 `agenux-console`。在源码仓库中运行 `./install.sh --source` 可从当前代码构建。

## 部署服务

在已启用 systemd 用户服务的 Linux 主机上，使用全新的 Console 服务账号，将两个示例地址换成实际域名后执行。无需 sudo。

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash -s -- --systemd \
  --origin https://ai.example.org \
  --console-url https://console.example.org
```

| 地址 | 用途 | 转发规则 |
| --- | --- | --- |
| `https://ai.example.org` | 应用使用的 AI Service URL | [公网网关](deploy/consumer-routes.conf)将 OAuth 转给 Console 的 `19461`，将聊天请求转给 Agenux 的 `19462`。 |
| `https://console.example.org` | 私网管理后台，Consumer 绑定、上报和鉴权 | [私网 HTTPS 示例](deploy/console-private.conf)转给 Console 的 `19463`。 |

Console 的两个端口只监听本机回环地址。请单独配置 DNS、受信任的 TLS 证书和反向代理，管理接口仅向私网开放。**Agenux 负责运行 Agent 和提供聊天服务。** 多台 Consumer 绑定后由 Console 统一鉴权和监控，业务流量路由需单独配置。

[安装、升级与恢复](docs/install.md) · [手动配置](docs/reference.md#configure-the-two-services) · [管理员初始化](docs/reference.md#operator-dashboard)

## 原地升级

使用运行 Console 的 Linux 服务账号执行[新版安装脚本](install.sh)。脚本会自动识别正在运行的 systemd 用户服务，支持自定义服务名、安装路径和回环端口。

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash -s -- --upgrade
```

加 `--check` 可只读预检。存在多个实例时，用 `--service my-console.service` 指定目标。程序有变化时，脚本先备份，再原地替换可执行文件并重启该 Console。保留原配置、数据和服务定义，Redis 持续运行。在线升级命令与恢复步骤见[原地升级说明](docs/install.md#in-place-upgrades)。

## 接入首台 Consumer

1. 确认 Consumer 所在机器能把 Console 域名解析到私网地址，并信任其证书。以下流程适用于 Agenux 1.0.5 及以上版本，可用 `agenux --version` 和 `agenux consumer bind --help` [检查已安装的 CLI](docs/install.md#check-the-consumer-cli)。
2. 打开 **Agent 管理 → Agent Consumer节点 → 生成接入码**，输入唯一的节点名，选择绑定资源 `agenux`，用新的管理员动态码确认。
3. 新建独立服务池时，在 Consumer 主机上以服务账号执行下方命令。使用 Ubuntu 托管服务时，请按 [Agenux 部署指南](https://github.com/leo1394/agenux#first-deploy)完成绑定与启用。替换域名和配置路径，在隐藏输入提示处输入接入码。接入码五分钟内有效，仅可使用一次。

```sh
agenux consumer bind --console https://console.example.org --config /path/to/resource.json
```

`bind` 会在 `resource.json` 同目录写入 `gateway.json`，保存节点凭据、绑定资源和允许的 Console 租户。若 `resource.json` 不存在，会自动创建模板。在该文件中将 `Runtime` 配置为已注册的运行实例，将 `Tags` 设为 `coding`。服务池默认有一个副本，每个副本有两个执行槽位。

```sh
agenux consumer start --config /path/to/resource.json
```

保持进程运行，另开终端执行 `agenux consumer status --config /path/to/resource.json --json`。首次上报后，在 **Agent 管理** 核对节点的绑定资源、在线状态、就绪副本和槽位。

路由选择要求 Consumer 的绑定资源匹配，且 Agent 至少有一个服务标签与授权中的标签相同。通过后台创建的应用还需匹配允许的租户。筛选结果列出可匹配的副本，实际使用记录可在授权详情中查看。

[节点维护](docs/reference.md#consumer-maintenance) · [应用注册](docs/reference.md#register-an-application) · [宿主工具](docs/reference.md#optional-host-tools) · [日常运维](docs/reference.md#operations)

## 参与贡献

使用 Go 1.23+ 在仓库根目录运行测试。安装测试会使用临时用户目录，需要本机已安装 Redis，且回环端口 19461 和 19463 空闲。服务与升级测试会模拟 systemd 用户服务管理器，运行真实的 Console 和 Redis 进程。

```sh
GOWORK=off go test ./...
python3 tests/install.py
python3 tests/systemd.py
python3 tests/upgrade.py
```

共享的 DPoP 校验、防重放存储接口和 HTTPS 传输逻辑统一在 [internal/consumersecurity](internal/consumersecurity/) 维护。Redis 实现、令牌生命周期和授权策略由 Console 在包外处理。修改共享包时，更新包内的 `VERSION.txt`，运行上述测试，再把 Go 源码和测试同步到 Agenux 仓库。导出前先检查目标目录有无本地修改。两个项目独立构建时都无需运行同步脚本或检出另一个仓库。

```sh
sh scripts/sync-security.sh export ../agenux
sh scripts/sync-security.sh check ../agenux
(cd ../agenux && GOWORK=off go test ./...)
```

欢迎[提交问题](https://github.com/leo1394/agenux-console/issues)，附上版本、平台、复现步骤和预期行为。提交代码时请聚焦一个改动并附回归测试。公开内容中请移除凭据、设备标识、私网主机名和配置文件。

项目采用 [Apache-2.0](LICENSE) 许可证。上游署名见 [NOTICE](NOTICE)。
