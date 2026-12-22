# Install and operate Agenux Console

[English home](../README.md) · [中文首页](../README.zh-CN.md) · [Configuration reference](reference.md)

The standalone [release installer](https://github.com/leo1394/agenux-console/releases/latest/download/install.sh) selects a Linux or macOS archive for amd64 or arm64 and verifies the SHA-256 embedded in the script before unpacking. The packaged [Python installer](../deploy/install.py) initializes the issuer once and starts a dedicated Redis and Console. It leaves system packages, existing Redis services, DNS, firewall, Nginx, TLS and the Agenux runtime under your control.

## Download the installer

Save the script in a fresh directory so you can inspect it before running it. Each copy selects one specific version. Use the [latest release](https://github.com/leo1394/agenux-console/releases/latest/download/install.sh) for future upgrades or pin v0.0.2 as shown.

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/download/v0.0.2/install.sh -o install.sh
chmod 700 install.sh
./install.sh --help
```

The online script fetches its archive for each installation or upgrade. The upgrade preflight runs without downloading an archive. Keep an extracted archive for offline use. Check the installed executable with `~/.local/bin/agenux-console --version`. The macOS packages do not carry a Developer ID signature or notarization.

## Choose a mode

| | Foreground | Linux service |
| --- | --- | --- |
| First run | `./install.sh` | `./install.sh --systemd --origin https://ai.example.org --console-url https://console.example.org` |
| Intended use | macOS or Linux trial | Linux host with systemd user services |
| Stop | Ctrl+C | `systemctl --user stop agenux-console.service` leaves Redis up |
| Start again | `./install.sh` | `systemctl --user start agenux-console.service` |

Use an unprivileged account with a private home and the default configuration path. The installer refuses root and checks for conflicting listeners before starting a stopped instance. It refuses to adopt an existing unmanaged installation, switch modes, replace a modified unit or change an existing origin through command-line flags. In service mode, use the account’s registered home directory and the default `~/.config` location. Use separate accounts for trials and deployments. Only one instance can occupy the two loopback ports on a host. For a running custom user service, see [in-place upgrades](#in-place-upgrades). For a new custom deployment, use [manual deployment](reference.md#build-and-run).

### Requirements

- Bash, Python 3.9+ and Redis Server 6.2+ on PATH. Online installation also requires curl and access to GitHub release assets over HTTPS.
- On macOS with Homebrew, `brew install redis python` supplies the runtime tools. On Linux install the corresponding distribution packages and verify their versions. Console launches its own Redis with TCP disabled. It never uses the distribution service.
- Use a short home path for Unix sockets. The service account must own its configuration and installation directories. The installer rejects group or world writable directories and symlinks at managed file paths.
- Run the checks below from a login session as the intended service account. On Linux, `systemctl --user show --property=Version` must succeed for service mode. If it fails, check that a user manager and user bus are available.

```sh
python3 --version
curl --version
redis-server --version
./install.sh --help
```

## Offline and source installs

For an offline host, transfer the [matching archive](../README.md#binary-downloads) and [SHA256SUMS](https://github.com/leo1394/agenux-console/releases/download/v0.0.2/SHA256SUMS). The example below uses Linux amd64. Substitute `linux_arm64`, `darwin_amd64` or `darwin_arm64` as appropriate. Check the hash before extracting. On macOS use `shasum -a 256 -c -` in place of `sha256sum -c -`.

```sh
set -e
name=agenux-console_0.0.2_linux_amd64
grep -F "  $name.tar.gz" SHA256SUMS | sha256sum -c -
tar -xzf "$name.tar.gz"
cd "$name"
./agenux-console --version
./install.sh
```

Each archive includes a local-only installer, the server with embedded dashboard, systemd user units, Nginx examples, license and third-party notices. Use the same `--systemd` and origin options below for persistent installation. If you manage Redis and startup yourself, use the executable with the [manual setup](reference.md#binding-consumers-on-other-machines).

To build a checkout, use Git and Go 1.23+ with access to the modules in [go.mod](../go.mod) or a populated module cache.

```sh
git clone https://github.com/leo1394/agenux-console.git
cd agenux-console
./install.sh --source
```

In a source checkout, `./install.sh` defaults to the release pinned in that checkout. Use `--source` to include local changes or `--binary /absolute/path/to/agenux-console` for an executable you have already verified. Both local modes skip the release download.

## Linux deployment

Choose two distinct, lowercase HTTPS origins. Include any nonstandard port. Omit paths, query strings and trailing slashes. The public origin must match the URL applications actually use. The private name must resolve to a private address on each Consumer and its certificate must be trusted there.

```sh
./install.sh --systemd \
  --origin https://ai.example.org \
  --console-url https://console.example.org
systemctl --user is-enabled agenux-console.service
systemctl --user is-active agenux-console-redis.service agenux-console.service
curl -fsS http://127.0.0.1:19463/api/status
```

Expect `enabled`, two active units and a setup flag. To start the user manager at boot and keep it after logout, have the host administrator enable lingering for the service account where required. Check with `loginctl show-user "$USER" -p Linger`. An administrator can run `loginctl enable-linger ACCOUNT` with the actual account name.

The installer waits for a Redis PING, checks for HTTP 200 from `GET /api/status` and accepts 405 or 503 from `GET /oauth/challenge`. The challenge endpoint requires POST for issuance. A successful listener check alone cannot confirm that OAuth is ready, that the proxy works or that chat succeeds. The [Console unit](../deploy/agenux-console.service) starts its [Redis dependency](../deploy/agenux-console-redis.service). The installer preserves a running Redis during a Console upgrade.

### Files

| Path relative to the account home | Purpose |
| --- | --- |
| `.local/bin/agenux-console` | Installed executable, mode 0700 |
| `.config/agenux-console/issuer.json` | HTTPS origins, listener settings, key material and initial application target, mode 0600 |
| `.config/agenux-console/operator.key` | Bootstrap key, mode 0600, created only on first initialization |
| `.config/agenux-console/issuer-state/` | Administrator, application registry, node bindings, restrictions and replay state |
| `.config/agenux-console/redis/redis.sock` | Dedicated Redis socket, mode 0600. Redis runs without TCP, eviction, RDB saves or AOF. |
| `.config/agenux-console/introspect.sock` | Private authorization socket inside the service account’s 0700 directory. Use private HTTPS binding for a separate Consumer account or host. |
| `.config/agenux-console/.install-mode` | Installer ownership and mode marker |
| `.config/systemd/user/agenux-console*.service` | Linux user units installed in service mode only |

The foreground defaults are `https://localhost:8443` for the AI service and `https://localhost:9444` for the private Console. These are configuration values. The installer starts only the loopback HTTP listeners on 19461 and 19463. Pass both origin options on the first run if you already have TLS endpoints.

## HTTPS

Use two independent server blocks. Keep the private block on a private interface with network access restricted to administrators and trusted Consumer hosts.

1. Copy [console-private.conf](../deploy/console-private.conf), [console-pages.conf](../deploy/console-pages.conf) and [consumer-nodes.conf](../deploy/consumer-nodes.conf) to `/etc/agenux-console/nginx/` on the proxy host. The example assumes Nginx and Console share the host. Include **only** `console-private.conf` once from the `http` context. It includes the other two files inside its server block. Avoid a second wildcard include.
2. Replace the loopback listen address with the private interface, supply the certificate chain and key paths, and replace the example hostname. With a custom port, update `listen`, the exact `$http_host` check and the allowed browser Origin. Keep `server_name` free of ports. The upstream Host and Origin must continue to match AdminListen.
3. In the public TLS server for `ai.example.org`, include [consumer-routes.conf](../deploy/consumer-routes.conf). It assumes Console OAuth on 19461 and one local Agenux resource gateway on 19462. Adjust the resource upstream for your topology. Keep the original public URL intact for proof validation. Never include management or node locations here.
4. Validate with `nginx -t` before reloading Nginx through the host’s service manager. Use the real names below and verify TLS with the normal trust store.

```sh
curl -fsS https://console.example.org/api/status
curl -fsS 'https://console.example.org/agents?audience=agenux&tag=coding' -o /dev/null
curl -sS -o /dev/null -w '%{http_code}\n' https://ai.example.org/api/status
```

The first request should show the setup flag and the second should load the dashboard shell. The public gateway example should return 404 for the third. Keep cookies, tokens, request bodies and setup credentials out of logs.

## Check the Consumer CLI

On the Consumer host, run `command -v agenux`, `agenux --version` and `agenux consumer bind --help` before requesting a code. Agenux 1.0.5 supports the binding and maintenance commands. If the CLI only lists `init`, `start`, `serve` and `router`, check which executable the service account uses and upgrade that installation. Installing Console leaves the Agenux CLI unchanged.

## First sign-in and first grant

Read the operator key file privately, away from shared terminals and recordings. At the private Console URL, enter the key, set a username and password and confirm the authenticator code within ten minutes. Delete the key file after enrollment. The key cannot reset an enrolled administrator. Preserve the account and its initialization marker together.

1. Create an application under **应用接入** with the initial `default` tenant and `agenux` resource. Creation assigns a random public ID and enables anonymous text chat. Open **查看详情 → 编辑服务标签**, assign `coding` and confirm with a fresh authenticator code. Download `agenux-client.json`. For an existing Guard build, use the [matching registration](reference.md#optional-host-tools) instead of creating a new application with the same name.
2. [Bind a trusted Consumer](../README.md#connect-a-consumer) to `agenux`. The binding sets `ConsoleTenants` from the selected audience’s `ApplicationTargets`. Configure a registered runtime and set `Tags` to `coding` in `resource.json`, then start the pool. After a report, verify the node is online and has a ready replica with available slots in **Agent 管理**. A Consumer credential belongs to a single machine.
3. Connect a compatible app using the public profile. Authorize it, send a message and check **授权管理** for the device and its grant. See [application setup](reference.md#dashboard-provisioning) and [routing](reference.md#router-setup) for policy details.

## In-place upgrades

Run the updated [standalone script](../install.sh) as the account that runs Console. It works for both managed and custom systemd user services. Each installer targets a specific release. To upgrade from v0.0.1, use the installer from v0.0.2 or later.

```sh
./install.sh --upgrade
```

This command fetches the latest installer and upgrades in one step.

```sh
curl -fsSL https://github.com/leo1394/agenux-console/releases/latest/download/install.sh | bash -s -- --upgrade
```

For offline upgrades, run the same `./install.sh --upgrade` from the new extracted archive. The bundled installer uses its own binary. From a checkout you can also supply `--source` or `--binary /absolute/path/to/agenux-console` for a trusted versioned build.

- **Preflight** — `./install.sh --upgrade --check` reports the detected service, paths and ports without downloading, writing files or restarting anything. No match stops the upgrade. If several services match, use `./install.sh --upgrade --service my-console.service`. Services sharing an executable need a coordinated manual upgrade.
- **Requirements** — Linux with user systemd, readable procfs and an active service running `/absolute/path/agenux-console /absolute/path/issuer.json` directly. The unit, configuration and executable must be user-owned regular files at their real paths. Keep the configuration and state private. The script checks the existing Redis Unix socket and both HTTP listeners on `127.0.0.1`. It needs Bash, Python 3.9+ and curl for downloads. Redis can run outside the service account's PATH.
- **Cutover** — Schedule a brief Console restart during quiet traffic. Identical binaries skip backup and restart. The script refuses a downgrade when it can identify a newer installed release. It creates a private `.agenux-console-backup-*` directory next to the executable with the old binary, configuration, unit file and a live copy of the state files. Protect these copies as secrets. They exclude sockets and Redis contents. Use a separate consistent backup as described below.
- **Verification** — After atomic replacement, the installer restarts only the selected Console and checks its new process, dashboard setup status, OAuth listener and Redis socket identity. It leaves unit definitions, configuration, state paths, Redis, Consumer and reverse proxy in place. A failed restart or health check triggers restoration of the old executable and a restart attempt. Check the unit journal if recovery fails. Console can update its authorization version during startup. The installer never restores stale authorization state automatically.

## Updates and recovery

- Back up the private configuration, mode marker and complete `issuer-state` together in protected storage. Stop Console for a consistent copy. Leave Redis running. Exclude sockets and lock files. Keep a copy of the previously working executable and unit files. Restoring stale policies can undo revocations.
- For services created by `--systemd` you can also download the new release installer or extract the new archive and run `./install.sh --systemd` again under the same account. A changed binary is replaced atomically. If the service update fails its startup checks and there was a previous binary, the installer attempts to restore it and restart a previously running Console. On a first installation there is no prior binary to restore. An unchanged, active service remains running, so restart it explicitly with `systemctl --user restart agenux-console.service` after editing `issuer.json`. This does not roll back state changes. To use a saved compatible build, run `./install.sh --systemd --binary /absolute/path/to/previous` from a source checkout.
- If a unit differs, compare it with the templates and review changes manually. If startup fails, check `journalctl --user -u agenux-console.service -u agenux-console-redis.service -n 60`. Keep diagnostics private. If the project directory was only partially initialized, inspect it and recover the original files before retrying. Do not regenerate keys over a live issuer.
- The Redis unit has no automatic restart. A Redis process change invalidates grants and administrator sessions. After a Redis failure, start the Redis unit and restart Console. Allow 66 seconds for replay protection after a generation change, then sign in and authorize clients again. A foreground stop also ends Redis.
- To retire the service, run `systemctl --user disable --now agenux-console.service` and then `systemctl --user stop agenux-console-redis.service`. Remove the two installed unit files after reviewing them, run `systemctl --user daemon-reload` and remove the executable. Retain private state until its backup and retirement policy are settled.

For more detail see [operator access](reference.md#operator-dashboard), [node maintenance](reference.md#consumer-maintenance) and [operations](reference.md#operations).
