# Agenux Console

[English](README.md) · [简体中文](README.zh-CN.md)

**Self-hosted authorization and management for [Agenux](https://github.com/leo1394/agenux) Consumers.** Register an application, decide which Agents it can use and trace a device’s grants back to the replicas that handled its requests. One Console can manage Consumers on multiple machines.

[Quick start](#quick-start) · [Binary downloads](#binary-downloads) · [Deploy](#deploy) · [Connect a Consumer](#connect-a-consumer) · [Operator reference](docs/reference.md) · [Contribute](#contribute)

![Agent management showing one Consumer, one replica and one of two execution slots in use](docs/agents.png)

*The embedded dashboard is in Simplified Chinese. This example uses simulated data. Selecting the application’s `coding` tag also filters by its target resource, `agenux`.*

| Dashboard | What you can do |
| --- | --- |
| 应用接入 · Applications | Register a client, export its public SDK profile, assign service tags and approve individual MCP tools. |
| 授权管理 · Grants | Find a device across applications, inspect individual grants and reported Agent usage, or revoke a single grant. |
| Agent 管理 · Agents | Bind a Consumer with a five-minute code. Inspect each replica’s slots, queue and tasks waiting for tools. |
| 安全&登录 · Security | Review active administrator browser sessions. Sign out one session or all sessions. |

## Quick start

Run as a regular user with Bash, curl, Python 3.9+ and `redis-server` 6.2+ on PATH. The installer detects Linux or macOS and your CPU architecture, downloads the latest stable build and verifies its SHA-256 before unpacking. No Git, Go or Node.js is required.

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash
```

1. Open [the local dashboard](http://127.0.0.1:19463/) in a browser that accepts Secure cookies on loopback. Otherwise use [private HTTPS](docs/install.md#https).
2. Read `~/.config/agenux-console/operator.key` privately. Enter the key, choose an administrator name and password, and enroll an authenticator. Delete the key file once setup succeeds.
3. Try **应用接入 → 创建应用** with tenant `default` and resource `agenux`. Use **查看详情 → 编辑服务标签** to assign `coding` and confirm with a fresh authenticator code. New applications start with anonymous text chat and no service tags or MCP tools. Click the tag to see eligible replicas. The list stays empty until a matching Consumer reports.

The installer writes `~/.local/bin/agenux-console`, initializes private configuration and starts Console and its own Unix-only Redis in the foreground. **Ctrl+C stops both.** Restarting Redis invalidates grants and login sessions. Use a separate account for production. The local defaults are placeholders for HTTPS identities.

## Binary downloads

| v0.0.2 | x86-64 | ARM64 |
| --- | --- | --- |
| Linux | [amd64](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_linux_amd64.tar.gz) | [arm64](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_linux_arm64.tar.gz) |
| macOS | [amd64 · Intel](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_darwin_amd64.tar.gz) | [arm64 · Apple Silicon](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/agenux-console_0.0.2_darwin_arm64.tar.gz) |

[Release notes](https://github.com/leo1394/agenux-console/releases/tag/v0.0.2) · [SHA256SUMS](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/SHA256SUMS) · [Offline and source installs](docs/install.md#offline-and-source-installs)

Verify the archive, extract it and run `./install.sh` inside the package for offline installation. You can also use the packaged `agenux-console` executable directly. To build from a source checkout, run `./install.sh --source`.

## Deploy

For a fresh Linux account with a running systemd user manager, replace both example origins. Run as the Console service owner without sudo.

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash -s -- --systemd \
  --origin https://ai.example.org \
  --console-url https://console.example.org
```

| Address | Traffic | Upstream |
| --- | --- | --- |
| `https://ai.example.org` | Public AI Service URL for applications | [Gateway routes](deploy/consumer-routes.conf) send OAuth to Console on `19461` and chat to Agenux on `19462`. |
| `https://console.example.org` | Private dashboard and Consumer enrollment, reports and checks | [Private HTTPS example](deploy/console-private.conf) forwards to Console on `19463`. |

The installer keeps both Console listeners on loopback. Supply DNS, trusted TLS certificates and the reverse proxy separately. Keep management routes private. **Agenux runs the Agents and serves chat.** Binding multiple Consumers centralizes authorization and monitoring. Configure traffic routing separately.

[Installation, upgrades and recovery](docs/install.md) · [Manual configuration](docs/reference.md#configure-the-two-services) · [Operator enrollment](docs/reference.md#operator-dashboard)

## Upgrade a running Console

Run the [updated installer](install.sh) as the Linux user who owns the running systemd service. This also works with custom service names, paths and loopback ports.

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash -s -- --upgrade
```

Add `--check` for read-only discovery or `--service my-console.service` to select an instance. The installer backs up the current deployment and replaces only the executable. It restarts Console only if the binary changes. Redis stays running. See [in-place upgrades](docs/install.md#in-place-upgrades) for the single-command download and recovery steps.

## Connect a Consumer

1. Configure private HTTPS and check that the Consumer host trusts the certificate and resolves the Console name to a private address. Use Agenux 1.0.5 or later for this workflow. [Check the installed CLI](docs/install.md#check-the-consumer-cli) with `agenux --version` and `agenux consumer bind --help`.
2. In **Agent 管理 → Agent Consumer节点 → 生成接入码**, enter a unique name, select `agenux` and confirm with a fresh authenticator code.
3. For a new standalone pool, run the following as the Consumer service owner. Replace the path and type the code at the hidden prompt within five minutes. For the managed Ubuntu service, use the [Agenux deployment guide](https://github.com/leo1394/agenux#first-deploy) instead.

```sh
agenux consumer bind --console https://console.example.org --config /path/to/resource.json
```

`bind` writes `gateway.json` beside `resource.json` and creates the latter if missing. The gateway receives the node credential, audience and allowed Console tenants. In `resource.json`, configure `Runtime` for a registered instance and set `Tags` to `coding`. By default the pool has one replica with two execution slots.

```sh
agenux consumer start --config /path/to/resource.json
```

Keep the process running. In another terminal, run `agenux consumer status --config /path/to/resource.json --json`. After the first reports, check the node’s binding, online status, ready replicas and slots in **Agent 管理**.

A routed request needs a matching Consumer audience and at least one tag shared by the grant and the Agent. Dashboard registrations also require an allowed tenant. The tag filter shows possible matches. Use grant details for actual usage.

[Consumer maintenance](docs/reference.md#consumer-maintenance) · [Application registration](docs/reference.md#register-an-application) · [Host tools](docs/reference.md#optional-host-tools) · [Operations](docs/reference.md#operations)

## Contribute

Use Go 1.23+ to run tests from the project root. The installation tests need Redis and free loopback ports 19461 and 19463. They use temporary home directories. The service and upgrade tests use a simulated systemd user manager with real Console and Redis processes.

```sh
GOWORK=off go test ./...
python3 tests/install.py
python3 tests/systemd.py
python3 tests/upgrade.py
```

Maintain shared DPoP verification, the replay store interface and HTTPS transport in [internal/consumersecurity](internal/consumersecurity/). Keep Redis, token lifecycle and authorization policy in Console outside this package. For a security package change, update its `VERSION.txt`, run the tests above and sync the Go files and tests to a separate Agenux checkout. Review the destination for local edits before exporting. Both projects build without the sync script or a sibling checkout.

```sh
sh scripts/sync-security.sh export ../agenux
sh scripts/sync-security.sh check ../agenux
(cd ../agenux && GOWORK=off go test ./...)
```

[Open an issue](https://github.com/leo1394/agenux-console/issues) with the versions, platform, reproduction steps and expected behavior, or send a focused pull request with a regression test. Keep credentials, device identifiers, private hostnames and configuration files out of public reports.

Licensed under [Apache-2.0](LICENSE). See [NOTICE](NOTICE) for attribution.
