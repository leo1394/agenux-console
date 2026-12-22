# Agenux Console reference

[Home](../README.md) · [Installation](install.md) · [Private HTTPS example](../deploy/console-private.conf)

Agenux Console (`agenux-console`) handles device registration, browser login, token exchange, refresh, revocation, resource authorization and DPoP replay protection. Agenux serves chat. Conven Guard uses a single HTTPS origin and a registered pair of public identifiers, `client_id` and `client_name` (`conven-guard`). Its device key is generated separately and proves possession with DPoP. It never receives the introspection secret, Redis credentials, provider credentials or an SSH account.

## Build and run

For prebuilt packages, see [binary downloads](../README.md#binary-downloads) and [installation modes](install.md#choose-a-mode). The packaged executable supports `agenux-console --version`. A plain `go build` reports `dev` unless the version is set at link time.

The issuer builds independently. Console maintains the [shared security package](../internal/consumersecurity/) and Agenux includes a versioned copy. Run `GOWORK=off go test ./...` to verify Console without a workspace. Go 1.24 or later enables hybrid TLS, and Go 1.23 supports compatibility mode.

```sh
cd agenux-console
go build -o ./agenux-console ./cmd/agenux-console
./agenux-console /etc/agenux-console/issuer.json
```

To prepare a release, set `VERSION.txt` and run `python3 scripts/release.py --update-pins` from a clean source checkout. Review and commit the updated installer hashes before tagging. Use `python3 tests/release.py` to check the archives and exercise the native installer with simulated downloads. Publish the four archives, `install.sh` and `SHA256SUMS` from `dist/v<version>/` together. The installer pins depend on the build toolchain and package contents.

Run the matching Agenux build as a separate service. Use the [Router setup](#router-setup) for one or more replicas or the [direct setup](#direct-setup) for a standalone Consumer. Use distinct unprivileged service accounts for Console and Agenux and non-overlapping state directories (0700). All JSON files must be private regular files (0600). Run one writer per state directory. Store keys outside source control.

## Operator dashboard

The [installer](install.md) and `agenux-console init` both enable the dashboard. The installer stores the generated key in `~/.config/agenux-console/operator.key`. Manual initialization prints it once. In either case use the existing key, skip steps 1 and 2, and continue with the running dashboard in step 3. Steps 1 and 2 apply only when adding a dashboard to a manually configured issuer.

The embedded Chinese-language dashboard is optional. Existing deployments keep serving OAuth with no management listener until both settings below are added. Start with the [issuer configuration](#issuerjson) and a registered application. Redis must also allow `SCAN`, `HGET` and `PTTL` on Console's own grant namespace.

1. Run `./agenux-console admin-key` in a private terminal. Store the **Operator key** in a password manager. Only the hash belongs in the private configuration file. Do not log the command output or give either value to an application.
2. Merge these two fields into the top level of `issuer.json`, replacing the placeholder with the generated hash.

```json
{
  "AdminListen": "127.0.0.1:19463",
  "AdminKeyHash": "<generated AdminKeyHash>"
}
```

3. For a manual deployment, start `./agenux-console /etc/agenux-console/issuer.json`. For an installer-managed deployment, leave the existing process running. Open the private HTTPS dashboard. Direct `http://127.0.0.1:19463/` on the Console host requires a browser that accepts Secure cookies on loopback. On first use, verify the existing operator key. Within ten minutes choose a username (3–32 ASCII letters, digits, dots, hyphens or underscores) and a password (12–128 characters including uppercase, lowercase, a digit and an ASCII symbol). Scan the QR code in an authenticator or enter the secret manually. Enter a six-digit code to create the administrator and sign in. After setup only the username, password and a fresh TOTP code can sign in. The management listener only accepts IPv4 loopback. Keep it out of the public gateway and the resource authorization socket.
4. In **授权管理**, the initial page and **刷新** count all retained grants for the current issuer and Redis generation. The server deduplicates grant IDs across scan batches and groups devices by full key thumbprint across applications. The list defaults to **有效设备**, which includes devices with at least one active grant. Choose **历史设备** for devices with none, or **全部设备** for both. The history covers grant records still retained in Redis. Search and status filters run across the full set before pagination. A match on any grant selects its device, while status and counts use all grants for that device. Grant searches in the detail view stay within the selected device. Dashboard totals remain global. **加载更多** retrieves the next 25 matching rows, ordered by latest authorization time and grant ID. Choose **查看授权** to inspect a device's grants, then **查看详情** to inspect or revoke one grant. A fresh anonymous or authorization-code exchange creates a separate grant. Token refresh and successful in-place `reauthorize` both keep the grant ID and original authorization time. The displayed expiry is the earlier of the current grant TTL and absolute deadline. Replacing the device key creates a separate device identity. **有效授权** counts active grant IDs. It does not measure live connections or chat sessions.
5. Open **应用接入** to list registered applications. Search by name, ID or audience, filter by status, then choose **查看详情** on the matching row. **返回应用列表** preserves the search and filter. For Conven Guard, first verify that the registration has anonymous access and matches both the `conven-guard` name and the public ID compiled into the app. A dashboard-created application receives a random ID, so using the same name alone will not connect an existing Guard build. After checking both identifiers, copy **AI Service URL** to Settings. For other native clients, download the public JSON profile. The SDK requires `ai_service_url`, `client_id` and `client_name`. A single gateway serves both authorization and resources.

   ```go
   cfg, err := consumer.ParseConfig(profileJSON)
   if err != nil { return err }
   client, err := consumer.NewClient(cfg.AIServiceURL, cfg.ClientID, cfg.ClientName, signer, nil)
   if err != nil { return err }
   ```

   Use a device-owned proof signer. The profile assumes a single HTTPS gateway and contains no bearer credentials. The host obtains tokens through OAuth at runtime. The downloaded JSON contains `ai_service_url`, `client_id` and `client_name`. For MCP apps it also lists the available `scope` and any `mcp_permissions` and `mcp_disabled_tools`. These fields describe the registration. The device still has to request the scopes and obtain authorization. The SDK defaults to DPoP when `token_type` is omitted. OAuth token responses must still explicitly specify `DPoP`.

Keep separate credentials for independent workspaces and environments on the same device. Ordinary renewal can only narrow the grant. Use [manual tool reauthorization](#manual-tool-reauthorization) to renegotiate a live anonymous grant in the same partition. To sign out, send the current refresh token as `token` with `client_id`, `client_name` and the device's DPoP proof to `POST /oauth/revoke`. Revocation blocks the grant. Never revoke a token as part of renewal or reauthorization. A 204 response also covers unknown or already revoked tokens.

**撤销授权** denies subsequent use of a grant's access and refresh tokens. An anonymous client can request a new grant. **封禁设备** denies the same device key across applications on this issuer. A new key has a new identity. **封禁用户** denies the selected subject, which is app-specific for anonymous users. These restrictions persist in the private state directory and cannot be undone in the dashboard. Confirm the scope before applying them. Existing streams are subject to the resource server's next authorization check.

**安全&登录 → 当前登录** lists active administrator browser sessions with the browser, platform, login time and remaining lifetime. The device label comes from the browser and is descriptive only. Force a selected session offline or use **全部退出** to revoke every administrator session, including your own. Revocation takes effect at the next authenticated request. Application OAuth grants are independent.

Administrator sessions expire after **one hour of inactivity**. Authenticated dashboard operations and input such as clicking, typing or scrolling renew the current session’s Redis TTL and secure cookie together. Other devices keep independent deadlines. Console restarts preserve them if the Redis process and administrator credentials stay the same. Redis failure blocks authenticated operations. A Redis generation change invalidates existing sessions, even if an old snapshot is restored. A browser receives a host-only `__Secure-agenux_console` cookie scoped to `/api/` with `HttpOnly`, `Secure` and `SameSite=Strict`. Tabs in the same browser profile share this cookie. Restoring a page, checking session status and switching tabs do not extend the idle deadline. When a tab reaches its local deadline it checks Redis for activity in other tabs before signing out. Sign in once after upgrading from the in-memory session implementation.

A setup ticket expires after 10 minutes, on restart or when replaced. Each TOTP step is accepted once. After enrollment the bootstrap key cannot sign in or reset the administrator, even if the configured hash changes.

Keep `StateDir/console-admin.json` (0600) and its `.initialized` marker together in private backups. The account file contains an Argon2id verifier, the TOTP secret and the last used step. Loss of the file with the marker present blocks setup. Restore the pair from a trusted backup. Do not downgrade to a key-only release after enrollment.

A dedicated private reverse proxy must validate its exact Host and browser POST Origin before normalizing them to the loopback origin. Allow only `/`, `/logo.svg`, `/favicon.ico`, `/console.css`, `/console.js`, and the following management paths under `/api/` — `status`, `setup`, `enroll`, `confirm`, `login`, `logout`, `sessions`, `applications`, `grants`, `agents`, `nodes`, `restrict`. Forward the dashboard Cookie and User-Agent headers and pass Set-Cookie back unchanged. Never log cookies, dynamic codes or request bodies. Never forward those routes through the public OAuth or resource gateway.

Include [console-pages.conf](../deploy/console-pages.conf) in the same private server block for History API navigation. Match the upstream and Host to the Console listener. Place the include before any catch-all regular expression. It serves only the dashboard shell on GET for `/grants`, `/grants/sessions`, `/apps`, `/apps/<client_id>`, `/agents` and `/security`. Only `/agents` accepts the optional `audience` and `tag` query parameters, each at most once with a nonempty value. For example, clicking an application tag navigates to `/agents?audience=agenux&tag=coding`. Changing or clearing filters on that page replaces its current history entry. Back returns to the previous page and Forward restores the last filter. Keep API and node routes separate. Device selection and list searches stay in the browser history entry. Opening `/grants/sessions` without that entry returns to the device list.

If the private server rejects `$request_uri != $uri` globally, scope that check to the existing dashboard assets, API and node locations. The page location checks the original path separately so that query parameters reach Console. Apply the same allowed browser Origin check as for other dashboard GET requests.

### Binding Consumers on other machines

If you used [install.sh](install.md), configure the [private HTTPS routes](install.md#https) and go directly to the numbered steps. For a fresh manual deployment, put the matching standalone `agenux-console` on PATH. Supply a private Redis Unix socket and two HTTPS origins. Save the one-time operator key privately. Initialization refuses to overwrite an existing configuration. The default path is `~/.config/agenux-console/issuer.json`.

```sh
agenux-console init --origin https://ai.example.org --console-url https://console.example.org --redis-socket /run/redis-issuer/redis.sock
agenux-console "$HOME/.config/agenux-console/issuer.json"
```

Agenux 1.0.5 also provides `agenux console init` and `agenux console start [--config FILE]` as wrappers around the separately installed binary on PATH. The standalone command takes the config path directly. If needed, add `~/.local/bin` to PATH to use the wrappers with an installer-managed executable. Neither wrapper starts Redis. Avoid starting a second process against the same state directory.

For an existing installation, keep the original issuer configuration, state and keys. Set `ConsumerURL` to the private HTTPS Console origin and restart Console. Omitting the field disables network binding. On the **private** reverse proxy include [consumer-nodes.conf](../deploy/consumer-nodes.conf) inside the Console server block, adjust the loopback port if needed, and keep browser Origin checks in the dashboard location. Never expose node routes through the public gateway. Use a system-trusted certificate and private network addresses. No redirects are followed.

1. In **Agent 管理 → Agent Consumer节点 → 生成接入码**, assign a unique name (up to 64 characters, case-insensitive uniqueness) and resource audience, then confirm with a new authenticator code. Each node can check authorizations for its assigned audience. Only enroll trusted machines. The registry holds up to 128 bound nodes and unexpired invitations combined.
2. On that machine run `agenux consumer bind --console https://console.example.org --config /path/to/resource.json` and enter the code at the hidden prompt within five minutes. One successful exchange consumes it. Console stores verification hashes in `StateDir/consumers.json`. Agenux creates `resource.json` if needed and writes the node credential, `NodeID`, `Issuer`, `Origin`, `Audience`, `ConsoleTenants` and private endpoint to the adjacent `gateway.json`. Do not copy the credential between machines. Use `rebind` with a fresh invitation to replace a configured gateway.
3. Configure the registered runtime and `Tags` in `resource.json`. A pool defaults to `Replicas: 1` and `MaxConcurrent: 2` per replica in multiplexed mode. Start a standalone Router with `agenux consumer start --config /path/to/resource.json`. It reports immediately and every 10 seconds. After 35 seconds without a report its slots stop contributing to totals. Reports are cached in memory and resume after a Console restart. Grant history queries may need two reporting cycles. When a Router also exposes a local `AgentStatusSocket` with the bound Node ID, Console matches the issuer, audience and node, then counts only the network reports. For older Routers without this metadata, remove the redundant local polling configuration when migrating.
4. Cancel a pending invitation or unbind a node in the dashboard. Unbinding rejects further reports and authorization checks from that credential. Other nodes keep their credentials. A new invitation is required to reconnect.

The Console service owner can pipe `agenux-console node CONFIG invite NAME AUDIENCE` to the bind command with `--code-stdin` on a trusted host, inspect metadata with `agenux-console node CONFIG list` and remove a single ID with `agenux-console node CONFIG remove ID`. Never put a code in shell arguments or logs. Binding centralizes authorization and monitoring. Configure application traffic routing separately.

### Consumer maintenance

Use matching Console and Agenux versions. Update the private reverse proxy allowlist from [consumer-nodes.conf](../deploy/consumer-nodes.conf) before using the maintenance commands. Run them as the Consumer service owner. Start with `agenux consumer status` or `agenux consumer status --json`. Select the intended target explicitly with `--config` in automation. An initial bind uses a new invitation. `refresh` rotates the node credential and reloads the Console profile, including allowed tenants, while keeping the node ID. `restart` operates on an existing managed service. For an independent foreground pool, stop it before changing the binding, then start it again with `consumer start`. A successful offline bind or refresh alone does not imply that any replica is ready.

```sh
agenux consumer refresh --config /target/resource.json
agenux consumer restart --config /target/resource.json
```

To move a binding on the same machine, stop the source and wait until it shows offline with no pending rotation or tasks. Use separate source and target gateway directories. Use `agenux consumer migrate --from /source/resource.json --config /target/resource.json`. To switch to a new node use `agenux consumer rebind --console https://console.example.org --config /target/resource.json`. The CLI verifies the new binding before retiring the old node. Confirm removal in Console. A Router's existing state cannot be reused under a different issuer or audience. To disconnect, use `agenux consumer unbind --config /target/resource.json`. Drain active tasks before changing a running service. Check the service path, port, data directory and ready slots after the change.

`agenux consumer status --json` returns an array, even with a single `--config`. `bound` describes local configuration. Check `error` and `node.online` for the remote result. `node.ready` counts ready replicas and `node.slots` is their combined capacity. `node.tasks` counts pending work, while `node.pending` indicates a credential rotation. The dashboard shows used slots over total slots.

The private node API uses authenticated JSON POSTs to `/nodes/v1/status`, `refresh`, `commit`, `cancel` and `unbind`. A refresh reserves one replacement verifier for 180 seconds. The current credential remains usable until confirmation. During this interval both credentials can authorize and report, but only the committed credential contributes to dashboard totals. Each credential sees its own heartbeat, so the prior process cannot satisfy a replacement's readiness check. Committing with the replacement invalidates the original. Cancelling with the original and the matching candidate or letting the window expire keeps the original. If a confirmation response is lost, check status with the new credential before restoring any backup. Previous gateway backups contain invalid credentials after successful rotation. Protect backups as private files.

### Agent management

**Agent 管理** groups Agent replicas by Consumer node. Each replica has its own execution slots. Node and dashboard totals show used slots over total slots for online replicas. Open **查看详情** for the parent Consumer, runtime instance, service tags, current tasks and recent device fingerprints.

Console assigns each remote replica its authenticated node's `NodeID` in `/api/agents`. Replica names and runtime IDs can repeat on different nodes. The local `/internal/v1/agents` request selects a single pool by Unix socket path and sends only grant references. Local results appear under **本机 Consumer** unless the pool matches a bound node by issuer, audience and node ID, in which case only the network report counts.

In **Agent 管理**, use the resource and service tag selectors beside **生成接入码** independently or together. Selecting a tag in the **应用接入** list or application details sets both selectors to the application's resource and the exact tag. Each node shows the combined tags of its visible replicas. The filter applies to capacity and task totals across refreshes. Select **清除筛选** to restore the full view. A tag match shows configured routing eligibility only. Actual execution history is tracked separately.

**授权管理 → 查看授权 → 实际使用的 Agent** shows the replicas that report retained execution records for that grant. The dashboard looks up grants in batches of up to 128. An offline replica, missing status source or expired history can leave the list incomplete. Opening a chat, waiting in the queue or replaying an idempotent submission does not count. Existing grants acquire history on their next execution. No historical assignments are inferred from tags.

To enable the read-only view for one local resource pool, add the same top-level field in Console's `issuer.json` and the Router's `gateway.json` (for direct mode, the Consumer's `resource.json`).

```json
{
  "AgentStatusSocket": "/run/agenux-status/agents.sock"
}
```

1. Create a dedicated runtime directory owned by the Agenux service account. Use mode 0750 and a dedicated group shared with the Console account. Arrange group inheritance for the socket, e.g. a setgid directory (2750) on Linux. Recreate the directory on boot. For a single service account, 0700 also works. Keep the status socket separate from Redis, introspection, the Router authority and private worker sockets.
2. Upgrade the Consumers and Router together after draining work. The Router (or direct Consumer) creates the socket with mode 0660. Restart Console with its matching setting. Console checks the returned issuer against its stable Origin and the audience against ResourceSecrets. Allow authenticated dashboard POSTs to `/api/agents` on the private management proxy only. Never publish the socket or its internal route.
3. Verify the expected replicas and effective slots. The visible view polls every 10 seconds without renewing the operator session. An unavailable replica is excluded from totals and its grant history cannot be verified. Other audiences show as unconnected. Remove the setting from both configurations to disable the listener and polling data source before reverting to older binaries.

The Consumer stores a SHA-256 reference to each executing grant, the public device key thumbprint and the last execution start in its own SQLite database. The lookup window is 30 days. New executions remove expired entries. This additive table is independent of the optional status listener. Queries show up to 100 current tasks and 20 distinct devices from the 100 latest grants per replica. The private status response omits chat content, raw grant IDs, tokens, provider credentials and tool arguments.

### Upgrading from the former issuer

The module, directory and executable are now named `agenux-console`. Update the service executable path when installing the new build. Keep the existing issuer origin, keys, state directory, Redis database, client mappings and private socket path. Example paths below are for a fresh installation. Never point an upgrade at an empty state directory, as it would omit persisted restrictions.

## Register an application

### Dashboard provisioning

An operator can enable self-contained registration for a specific tenant and resource. The installer and `agenux-console init` already configure tenant `default` for audience `agenux`. For a custom deployment, the following example uses tenant `example` instead. Merge the following field into `issuer.json`, preserving any other targets. Each audience in `ApplicationTargets` must have an existing entry in `ResourceSecrets`.

```json
{
  "ApplicationTargets": [{"tenant": "example", "audience": "agenux"}]
}
```

After changing `ApplicationTargets`, restart Console. A bound Router receives `ConsoleTenants` for its audience from Console on bind. For an existing binding, drain the pool and use `agenux consumer refresh --config /path/to/resource.json` to reload the profile. For a manually configured Router or direct Consumer, add the matching field below to `gateway.json` or `resource.json` respectively and restart the affected service. Existing static registrations remain in place.

```json
{
  "ConsoleTenants": ["example"]
}
```

In **应用接入 → 创建应用**, enter a unique application name and select the tenant and resource. Console generates the public ID. Choose **查看详情** in the new row. Download the profile and import it into the Host SDK. Each application has a separate session namespace. Dashboard registrations start with anonymous text chat. An operator can grant host tools separately. They cannot inherit another application's attachments, local tools or login policy. Later registrations require no service restart. Without the opt-in, only statically configured applications are accepted.

**编辑服务标签**, **编辑 MCP 权限**, **撤销应用** and **激活应用** each require a fresh six-digit MFA code. A time step used for login or any of these actions cannot be reused. Wait for the next code before confirming another change.

**撤销应用** suspends the selected application across all devices. New authorization, refresh and resource checks fail. Open streams and running turns stop on their next authorization check. **激活应用** keeps the registration and history, and requires fresh authorization. Pre-suspension tokens, codes and challenges remain invalid. The controls also apply to static registrations. Other applications and SSH instances are unaffected.

Use one Console process per issuer state directory. Back up `StateDir/applications/registry.json` with the administrator and restriction files. Restoring stale registry data can undo suspensions and permission reductions. An initialized registry directory with a missing or invalid file prevents startup.

### Static registration for custom policies

1. Run `agenux-console client-id` once per registration. Store the generated 43-character base64url ID in Console `Clients`. Reuse it across starts and device installations. A routed pool uses Console as its only static application registry. Only direct standalone Consumers configure the corresponding `Applications` entry.
2. Set `ClientName` on the Console registration. Use 1–64 lowercase ASCII letters, digits, dots, underscores or hyphens, starting with a letter or digit. Set `Tenant` and `App` on the Console registration and match them in any direct standalone Consumer. The ID below is illustrative.
3. Export the public profile from **应用接入 → 查看详情**. Every OAuth challenge, token exchange (including refresh), revoke form and browser authorization query must include exactly one `client_id` and one `client_name` matching the same registration. Console binds both to the challenge, authorization code and grant. The upstream identity provider keeps its own client registration.
4. Upgrade Console, the resource configuration and clients together. A former name-only registration or grant cannot authenticate. Obtain fresh authorization. The pair identifies the application and is public. DPoP still binds access to a device key.

## One address for Conven Guard

In Settings, enter **AI service URL**, for example `https://ai.example.org`. Opening Diagnostics does not request credentials. Sending the first message triggers authorization and session creation. Use one public origin for OAuth requests and resource requests, including the port if it is nonstandard.

Set `AIServiceURL` in Console to this public HTTPS origin. Omitting it or setting it to the empty string uses Console `Origin`. Use a lowercase host and an optional port from 1 to 65535. Omit credentials, paths, trailing slashes, query strings and fragments. Console exports this address as `ai_service_url` for both static and managed applications. It verifies the DPoP `htu` for `/oauth/token` and `/oauth/revoke` against this address, ignoring Host and forwarding headers.

Keep Console `Origin` stable. It identifies the issuer in grants and OIDC responses and isolates Redis state. Set resource `Issuer` to Console `Origin` and resource `Origin` to the effective `AIServiceURL`. When changing gateways, update the resource origin, gateway routes and client settings together. With the same issuer, keys, state, Redis process and policies, existing grants still work at the new address. Generate fresh proofs for it. Proofs for the previous gateway fail immediately.

Run both services on loopback and include [consumer-routes.conf](../deploy/consumer-routes.conf) in a dedicated Nginx server block. Keep the original path intact so the DPoP target matches the public URL. The OAuth routes go to port 19461, capabilities, session and attachment routes to 19462. The public proxy excludes private authorization endpoints. Local integrations use the private socket, while bound nodes call the private Console over HTTPS. The example assumes Nginx terminates TLS on the same host as both services.

```nginx
server {
    listen 443 ssl;
    server_name ai.example.org;
    ssl_certificate /etc/nginx/tls/fullchain.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    ssl_protocols TLSv1.3;
    include /etc/nginx/snippets/consumer-routes.conf;
}
```

Use a certificate trusted by the application. Keep the two loopback ports private. The Nginx configuration disables request access logs, response buffering for events and upstream retries. Keep any additional proxy logs free of credentials, tokens and query strings.

## Configure the two services

Only Agenux Console connects to Redis. Allow the dedicated `agx:console:session:*` namespace for operator session hashes and expiring keys. Keep it separate from the OAuth and proof namespaces. Use a local Redis 6.2+ instance with a private Unix socket, access controls, no eviction and sufficient capacity. Console needs PING, INFO server, string, hash, expiration, counter and script operations. Configure `RedisSocket` and optional `RedisUser` and `RedisPassword` on **Console only**. The installer runs Redis and Console under the same account with a private 0600 Redis socket. Consumers need no Redis access. For manual local resource authorization across service accounts, put `PrivateSocket` in a separate directory writable only by Console. Give the Consumer group directory traversal and access to the 0660 authorization socket. Keep the Redis socket and issuer state private.

### Private resource authorization

Choose a private authorization path for each Consumer. The paths in the table are relative to the selected endpoint prefix. Keep all three off public proxies and disable request, header and body logging.

- **Bound node.** `consumer bind` sets `IntrospectionURL` to the private Console origin plus `/nodes/v1/oauth/introspect`. Use the [node routes](../deploy/consumer-nodes.conf) under `/nodes/v1/`. HTTP Basic uses the audience and this node’s own credential. The private node listener rejects the shared resource secret.
- **Manual integration.** Match `IntrospectionSocket` on Agenux to `PrivateSocket` on Console, with filesystem access for the service owner. Alternatively, use a private TLS proxy with `IntrospectionURL` ending in `/oauth/introspect` and forward the two internal routes under the same prefix. Use the audience and its shared resource secret for HTTP Basic. Configure only one introspection transport.

| Private POST | Purpose |
| --- | --- |
| `/internal/v1/authorize` | Accepts form fields `token`, `proof`, `method` and `uri`. Console checks token status, blocks, audience, signed request, key binding and token hash. It reserves the key thumbprint and hashed `jti` atomically for 66 seconds. An active response includes `proof_hash`, the unpadded base64url SHA-256 of the submitted compact proof. |
| `/oauth/introspect` | Checks whether a token remains active for an existing request or stream. This operation does not consume a proof. Its response cannot authorize a new request. |
| `/internal/v1/authorization-events` | Long polls for a global invalidation version. Returns only `epoch`, `cursor` and `reset`. |

Agenux verifies the signature and request binding against its configured public origin, checks the returned proof digest and token key binding, then enforces application, subject, scope and resource ownership. A rejected proof or token yields 401. Infrastructure failure yields 503. A retry requires a new proof and should retain the original message idempotency key.

#### Authorization changes for idle SSE heartbeats

Use one sequential poll loop per resource service. Send `application/x-www-form-urlencoded` with `epoch=&cursor=` initially. On HTTP 200, pass the returned opaque epoch and positive decimal integer cursor into the next poll. A first poll, a different epoch, a cursor ahead of the server or a gap of more than one version returns `reset=true`. Even a one-step change with `reset=false` invalidates all cached checks. A poll checks for changes every 60 ms and normally returns an unchanged heartbeat after 600 ms.

Clear cached checks on any change, reset, interruption, invalid response or error. Discard any earlier in-flight response that could repopulate a stale check. Fall back to real-time introspection when the endpoint is absent or unhealthy. Fail closed if the original authorization cannot be verified. Only idle SSE heartbeats may briefly reuse a check, bounded by the original token expiry and a healthy poll loop. Always verify new DPoP requests, data delivery, queued work, MCP claims, results and resumed steps in real time. Refresh never extends a pending request's original expiry.

The cursor combines a Redis counter updated atomically on refresh binding changes or replay with a locked counter in `StateDir/authorization.version` for registry writes and durable grant, device and subject blocks. Use the matching Console binary for offline `block` operations. Preserve this file alongside the application registry and block records. Run a single issuer writer per state directory. Issuer restart changes the epoch. Redis errors or a missing counter return 503. Token expiry is enforced separately. Polls never disclose affected identities or grant details.

#### Coordinated rollout and rollback

These rollout steps apply to manual deployments upgrading from a stack without the event feed. Agenux 1.0.5 enables `AuthorizationEvents` when it binds, refreshes or migrates a node. Install the complete private route set before using those commands.

1. Leave `AuthorizationEvents` disabled on every Agenux resource instance during the upgrade. Back up the issuer binary, configuration and state. Preserve the Redis instance, `replay.epoch`, application registry, block records and `authorization.version` if present.
2. Upgrade the Console issuer and every copy of the `agenux-console CONFIG block` CLI together. Check the SHA-256 of the running executable and the binaries used by operators, scripts and scheduled jobs. Use the same build and the same issuer state directory. Older CLIs can write a denial without advancing the cursor, leaving idle streams unaware of the block.
3. Verify the private route with resource authentication. Expect an initial reset and an unchanged heartbeat. With a disposable grant in isolation, run the matching CLI to block the grant. Verify that the cursor advances and introspection returns `active=false`. Repeat with a separate grant using OAuth revocation. Confirm a disconnected poll drops the idle lease and forces real-time checks.
4. Enable `"AuthorizationEvents": true` in the Router's `gateway.json` or the direct Consumer's `resource.json` only after those checks pass. Restart the affected resource instances and verify that queued or suspended work is cancelled after revocation. Keep the endpoint private.

For rollback, disable the feed on all resource instances first and restart them to discard leases. Verify real-time introspection before reverting the issuer and CLI together. Omit the configuration field when reverting to a resource build that predates it. Preserve current denials and replay state. Never restore an older authorization snapshot over live state.

On 2026-12-17, isolated integration tests with Console, the SDK and Agenux measured 103 ms from revocation to release for queued multiplexed work, 53 ms for multiplexed MCP waits and 104 ms for exclusive MCP waits. Both late receipts returned HTTP 401. Neither result was stored or resumed. These are individual observations with A2X in exclusive mode.

### Upgrade from separate replay storage

Deploy Console first and preserve its Redis, private socket and issuer state. Remove all three Redis connection fields from the resource configuration. Updated Agenux rejects unknown configuration fields. Drain old resource workers for the entire audience and wait at least 66 seconds after the last accepted proof before sending traffic to new workers. Use the same drain procedure if rolling back to the old store. Do not run the two replay stores concurrently for one audience. The previous resource `replay.epoch` is unused. Preserve session data and Console's own `replay.epoch`.

Generate IndexKey and the shared resource secret independently using 32 random bytes each, encoded as unpadded base64url. Replace all placeholders. Match the issuer identity and audience across both files. Use the same client mapping wherever both services define it. Use separate audiences for independent deployments. A routed group of Consumers can share one audience with explicit service permissions.

### issuer.json

```json
{
  "Origin": "https://issuer.example.org",
  "AIServiceURL": "https://ai.example.org",
  "Listen": "127.0.0.1:19461",
  "RedisSocket": "/run/redis-issuer/redis.sock",
  "StateDir": "/var/lib/agenux-console",
  "PrivateSocket": "/run/agenux-console/introspect.sock",
  "KeyID": "v1",
  "IndexKey": "<issuer-only-random-key>",
  "ResourceSecrets": {"agenux": "<shared-resource-secret>"},
  "Clients": {
    "1gGYUqgK97lLHZQ5g24gBlWsPq-7EyIpJarwEVDAgZM": {
      "ClientName": "conven-guard",
      "Tenant": "example",
      "App": "guard",
      "Audience": "agenux",
      "Anonymous": true,
      "Redirect": "dev.conven.guard.prototype:/oauth/callback",
      "AllowedSubjects": ["<approved-upstream-sub>"]
    }
  }
}
```

This example enables anonymous access. The public ID is illustrative. For a preconfigured app such as Guard, replace it in both the registration and any direct Consumer mapping with the ID from that build. For account login, also set OIDCProvider, OIDCClient and OIDCSecret at the top level. Register `https://issuer.example.org/oauth/callback` with the upstream provider. When the hosts differ, route browser login through the stable issuer host for both `/oauth/authorize` and `/oauth/callback` so the host-only login cookie reaches the callback. Clients that require a single host for browser login should use the same origin for both settings. Set OIDCCAFile only for a private provider CA. AllowedSubjects contains exact upstream subject IDs. An empty list denies account login. Changes to login eligibility should be accompanied by revocation of existing grants.

#### Server-side Consumer pools

Applications keep one public service URL. They use `GET /v1/capabilities`, create a session with `POST /v1/sessions` and `{}`, and list sessions with `GET /v1/sessions`. The Router assigns a backend and keeps each session on its original service. Public OAuth requests cannot select a service or a tag. Keep the usual login and refresh parameters. The public token response and Host SDK export contain no pool policy. First the Consumer audience must match the grant. Within that pool, at least one effective grant tag must match a replica tag. Tenant, ownership and scope checks still apply.

**Assign by tag.** Set `"AgentTags": "coding, support_team"` on a static entry under `Clients` in the issuer configuration. Set `Tags` in the service's `resource.json` when using `consumer start`. Any shared tag qualifies a service for the pool, subject to the remaining access checks. For example, a Consumer tagged `coding,fast` qualifies through `coding`. A new replica with an already authorized tag can join the same pool without listing applications or changing their grants. Review tag assignments as access changes.

Use up to 64 comma-separated tags. Console trims each tag, converts ASCII letters to lowercase and sorts the list. Each normalized value must match `^[a-z][a-z0-9_-]{0,62}$`. Empty items, duplicates after normalization and wildcards are invalid. The empty string clears the assignment. Tags select eligible replicas within the matching audience. The issuer rejects the removed `AgentIDs` field even when empty.

**Edit an existing application.** In **应用接入 → 查看详情 → 编辑服务标签**, enter the tags and save with a fresh administrator MFA code. Removing all text and saving clears access to the routed pool. A saved tag override, even an empty one, takes precedence over static tag defaults and survives restart in `StateDir/applications/registry.json`. Use the editor for subsequent changes. The editor checks the reviewed `tag_revision`, preserves suspension, MCP and attachment settings, and publishes an invalidation without restarting Console. Back up the registry together with the matching issuer version before upgrading.

Creating an application never grants tags. Only a separate administrator edit can assign them to a dynamic registration. Private decisions still carry `console_managed=true`. The Router or direct Consumer must explicitly permit the tenant in `ConsoleTenants` and retain the anonymous identity, attachment and tool restrictions. Routed services must omit `Applications`, including an empty map. Static clients must have a valid Console identity, audience and matching tag. A tag never bypasses tenant or session ownership checks.

**Enforce the grant.** Both private authorization and introspection return an `agent_tags` array on active decisions. New grants inherit the current policy. Each existing grant keeps only assignments authorized at issuance and continuously present since then. Removing a tag narrows access on recheck. Adding or restoring one requires a new grant for that tag. Neither refresh nor same-ID tool reauthorization adds Agent tags. Refresh cannot expand the grant. Restart the issuer after file changes and recheck on epoch reset. Run a single issuer writer per origin and Redis generation.

A routed Consumer denies access when tags are empty, missing or unmatched. A standalone Consumer without routing keeps its previous behavior. Check eligibility on admission and every recheck alongside tenant, application, audience, device, session ownership and tool permissions. Consume each external DPoP proof once. Reauthorize existing clients before moving them into a pool. Drain bound sessions before reverting to a standalone service.

### Router setup

The following example uses manual local socket authentication. For [one-time binding](#binding-consumers-on-other-machines), keep the generated `gateway.json` and use only the runtime and tag settings below. For a new manual deployment, run `agenux consumer init --config /etc/agenux-consumer/resource.json` as the Agenux service user in a writable private directory. This creates two files and refuses to overwrite either one. For the static client in [issuer.json](#issuerjson), add `"AgentTags": "coding"` to its Console registration before authorization. For a dashboard registration, [allow the tenant](#dashboard-provisioning) in `gateway.json` and assign the tag in **应用接入 → 查看详情 → 编辑服务标签**.

In `gateway.json`, match `Origin` to Console's effective `AIServiceURL`, `Issuer` to Console's stable `Origin`, and `Secret` to `ResourceSecrets[Audience]`. The Router listens on `127.0.0.1:19462` by default.

```json
{
  "Origin": "https://ai.example.org",
  "Issuer": "https://issuer.example.org",
  "Audience": "agenux",
  "IntrospectionSocket": "/run/agenux-console/introspect.sock",
  "Secret": "<shared-resource-secret>"
}
```

In `resource.json`, configure the service tags and registered instance. Keep Console credentials and public addresses in `gateway.json`. Omit `Applications` from both files.

```json
{
  "Tags": "coding",
  "Runtime": {
    "Instance": "codex-main",
    "CodexAuthFile": "/var/lib/agenux-consumer/.codex/auth.json"
  }
}
```

Replace the secret placeholder and set `CodexAuthFile` to the service account's private (0600) file for the registered Codex instance. Run `agenux consumer start --config /etc/agenux-consumer/resource.json`. It reads the adjacent `gateway.json` and starts the Router and one replica by default. `Replicas` accepts 1–64 and `MaxConcurrent` accepts 1–256 slots per replica. The Router chooses among its own eligible replicas. Binding multiple Routers to Console does not add cross-machine load balancing.

### Direct setup

For a direct standalone Consumer, use the single file below with `agenux consumer serve --config /etc/agenux-consumer/resource.json`. Set `RouterEnabled` to `false` explicitly and match static `Applications` to Console. Use separate state directories for direct and routed deployments. Do not import old service-ID bindings or grants missing explicit tool decisions.

```json
{
  "RouterEnabled": false,
  "Origin": "https://ai.example.org",
  "Listen": "127.0.0.1:19462",
  "StateDir": "/var/lib/agenux-consumer",
  "Issuer": "https://issuer.example.org",
  "Audience": "agenux",
  "IntrospectionSocket": "/run/agenux-console/introspect.sock",
  "Secret": "<shared-resource-secret>",
  "Applications": {"1gGYUqgK97lLHZQ5g24gBlWsPq-7EyIpJarwEVDAgZM": {"Tenant": "example", "App": "guard"}},
  "MaxConcurrent": 8,
  "Limits": {
    "Tenant": {"DailyTurns": 5000},
    "App": {"MaxConcurrent": 6},
    "Owner": {"MaxConcurrent": 1, "DailyTurns": 50}
  },
  "Runtime": {
    "Instance": "codex-main",
    "Agent": "codex",
    "CodexAuthFile": "/var/lib/agenux-consumer/.codex/auth.json"
  }
}
```

The example terminates TLS at Nginx. Use the advertised origin without a trailing slash. Enforce any required hybrid key exchange at the TLS terminator and verify it with compatible clients. For separate direct TLS listeners, configure CertFile, KeyFile and StrictPQ on both services to require X25519MLKEM768. StrictPQ rejects plaintext loopback configurations. Device signatures remain ES256. Disable request body, query string and authorization header logging at all intermediaries. Disable buffering on SSE paths.

The example requires a running managed Codex instance on Linux. The resource account owns its private `auth.json` with mode `0600`. Agenux selects the managed Codex model by default. Console does not receive provider credentials.

For Linux Pi or OpenCode, configure the resource server's `Runtime.Instance` and `Runtime.Model`. Install bubblewrap at `/usr/bin/bwrap`. Grant the resource account read access to the registered runtime and configure application-specific provider settings. Each turn uses a fresh home and isolated filesystem, with no SSH profile or shared session history. Enforce egress and CPU/memory limits at deployment time. The sandbox shares the host network. Use a dedicated provider with tools disabled.

The limits apply per resource process. A zero limit disables that dimension. Optional Limits.TurnCostMicros reserves a conservative provider cost per admitted turn against Tenant, App and Owner DailyBudgetMicros, in millionths of the same currency. Reservations include failed attempts. The ledger resets at UTC midnight. Enforce the actual maximum cost at the provider.

## Optional host tools

Match the host’s exact `client_id` and `client_name` in **应用接入**. Check **注册方式** before changing permissions. Both kinds of registration start without tool permissions unless explicitly configured. For Guard, keep the existing identity, tenant, application, audience and anonymous access. Do not create another registration or copy the illustrative ID above.

### Edit an existing application

Use matching Console and Agenux HTTPS resource builds that enforce the private `mcp_tools` list. Deploy the resource-side check first. An older resource that checks only scopes cannot distinguish two tools with the same scope. Keep the existing `ApplicationTargets` and `ConsoleTenants` restrictions for dynamic registrations. Both static and dynamic apps support editing, including when creation is disabled. In **应用接入 → 查看详情 → 编辑 MCP 权限**, leave the built-in checkboxes off for extension-only access. Current Conven Guard builds register eight application tools. To allow all eight, enter this line in **扩展工具白名单** and save with a fresh MFA code. The list includes actions such as starting services and enabling protection. Omit any tool the application should not use.

```text
guard: guard_usage, guard_status, guard_services, guard_enable_protection, guard_start, guard_operation_status, guard_diagnostics, guard_watch_task
```

#### Optional read-only Guard task monitoring

Existing seven-tool registrations keep their current permissions. If the host requests all eight tools but the allowlist lacks only `guard_watch_task`, expect `partial` with `guard/guard_watch_task` denied. Publish only granted tools to the resource server. If a requested decision is missing or malformed, do not publish or invoke any tools.

To add task monitoring to an existing policy, append `guard_watch_task` to the current `guard` line. Preserve any narrower choices. For a policy limited to usage and task monitoring, use the following line.

```text
guard: guard_usage, guard_watch_task
```

Keep `mcp:discover` and `mcp:invoke` and preserve all other settings. No built-in, file, shell or additional action permission is required. Save through the editor to rotate the revision and require fresh authorization on every device. A saved registry override takes precedence over the initial static MCP configuration. The host enforces read-only behavior and local approval for actions. Console receives only the tool name for authorization.

#### Editing rules

Use one line per extension and exact, case-sensitive names of 1–64 ASCII letters, digits, underscores or hyphens. Limit the policy to 48 extension tools total. The `builtin` namespace and built-in tool names are reserved. Never include executable paths, arguments or credentials. Each built-in scope is independent. For Coding MCP select only required scopes from `workspace:read`, `workspace:write`, `workspace:delete` and `shell:run`.

Within a selected group, uncheck any built-in tool to disable it independently. For example, enable `app:inspect`, keep `app_inspect` and uncheck `app_wait`. Clearing the last tool turns off the group. Remove individual extension names from the allowlist to disable them. Save with a fresh MFA code. The private dashboard submits the reviewed `managed_revision`, `mcp_scopes`, `mcp_permissions` and `mcp_disabled_tools` (for example `["builtin/app_wait"]`). The editor preserves the remaining groups and extension names.

Saving replaces the full MCP policy. **清空全部 MCP 权限** followed by **保存 MCP 权限** removes tool access while retaining chat. A changed policy rotates the application revision and invalidates outstanding challenges, access and refresh grants on every device. Reauthorize even for chat. Editing a suspended app leaves it suspended. Concurrent edits against an old revision fail. Reload the application before trying again. The policy survives restart in the private registry.

### Static applications

Select the existing static registration in **应用接入 → 查看详情 → 编辑 MCP 权限**. No JSON edit, new ID or service restart is needed. The first policy change stores a private override in `StateDir/applications/registry.json`, bound to the client ID, name, tenant, app and audience. Later edits replace it. An empty override keeps MCP off after restart even when the original file lists tools. Reusing the ID for a different identity with an existing override fails validation. Preserve the registry across deployments. Login, anonymous access, attachments, resource mapping and suspension remain unchanged.

For initial provisioning before any override, these fields on the static issuer client describe the full eight-tool Guard example.

```json
{
  "MCPScopes": [],
  "MCPPermissions": {
    "guard": ["guard_usage", "guard_status", "guard_services", "guard_enable_protection", "guard_start", "guard_operation_status", "guard_diagnostics", "guard_watch_task"]
  }
}
```

### Host application UI automation

Host UI automation uses server `builtin` and is independent of Coding MCP, attachments and the eight Guard extension tools. All three scopes default to off. Select only the required checkboxes under **应用接入 → 查看详情 → 编辑 MCP 权限 → 宿主应用界面自动化** for either registration type. For example, `"MCPScopes": ["app:inspect"]` permits inspection and waiting without actions or screenshots. Preserve the existing `MCPPermissions.guard` entry.

| OAuth scope | Reserved built-in tools |
| --- | --- |
| `app:inspect` | `app_inspect`, `app_wait` |
| `app:execute` | `app_execute` |
| `app:snapshot` | `app_snapshot` |

Request the selected scopes alongside `mcp:discover mcp:invoke` and chat scopes on a fresh grant. No scope implies either of the other two. The host discovers windows, controls and actions at runtime and enforces local approval. Console does not register individual UI elements. Neither `builtin` nor the four reserved tool names may appear as an extension server or extension tool respectively. Extension-only clients also send an explicit tool list. Enable UI scopes only with a compatible host and resource service.

### Per-tool OAuth decisions

For anonymous tool access, obtain a one-use nonce from `POST /oauth/challenge` using `client_id`, `client_name` and the device thumbprint `jkt`. Within one minute send a nonce-bound DPoP proof to `POST /oauth/token` with `grant_type=anonymous` and the same client identifiers. Include an explicit space-separated `scope` with both `mcp:discover` and `mcp:invoke`, the necessary built-in scopes, and chat scopes for fallback. Include exactly one `mcp_tools` form field containing a JSON array of up to 48 unique, case-sensitive `server/name` strings. For authorization-code grants, request the scopes during browser authorization and supply the tool list at code exchange. Omit `scope` from the code exchange itself. Never send schemas, arguments, UI content or executable paths.

A missing list for tool access, malformed entries, duplicate names, duplicate scopes and unauthorized attachment scopes fail with HTTP 400. Console evaluates each requested tool independently. Every successful tool-list exchange returns the actual `scope` and a complete `mcp_access` decision. Treat missing or inconsistent decisions as a failure and do not expose any tools.

For example, request `session:create session:read chat:send mcp:discover mcp:invoke app:inspect app:snapshot` with `["guard/guard_usage","builtin/app_inspect","builtin/app_wait","builtin/app_snapshot"]`. If only the Guard tool and inspection are allowed, the following fields accompany the token pair.

```json
{
  "scope": "session:create session:read chat:send mcp:discover mcp:invoke app:inspect",
  "mcp_access": {
    "status": "partial",
    "granted": ["guard/guard_usage", "builtin/app_inspect"],
    "denied": ["builtin/app_wait", "builtin/app_snapshot"]
  }
}
```

The two arrays partition the request in input order. Both are always present. Status is `granted` for all, `partial` for a mix or `denied` for none, including an empty list. With no approved tools the issuer strips the two MCP scopes and all built-in scopes. Include chat scopes so the grant can still carry chat. An individual built-in requires both the corresponding requested scope and the registered permission. Extensions require exact allowlist entries. Both need discovery and invocation.

When refreshing a grant with tool access, send `mcp_tools` again. Omitting the field returns HTTP 400. An omitted refresh `scope` keeps the original scope ceiling. A narrower tool decision applies to the whole grant family, including existing access tokens. Send `[]` to drop all tools while retaining the granted chat scopes. Regaining removed tools requires a fresh authorization decision. Chat-only clients may omit the field and receive the actual scope without a tool decision.

Both private endpoints always include `mcp_tools` as an array on active decisions, including `[]` for chat and complete denial. The exact granted names and the required scopes must both match. `mcp_permissions` includes only granted extension tools. Missing lists never imply all configured tools.

### Manual tool reauthorization

For an existing anonymous grant, request a fresh one-use challenge with the same device key and application registration. Send a nonce-bound DPoP proof to `POST /oauth/token` with `grant_type=reauthorize`, the partition's current `refresh_token`, explicit `scope`, `mcp_tools`, `client_id` and `client_name`. Console checks the application policy again. Only tools may be expanded. The current refresh token selects the grant. Console does not choose a grant by device or infer a workspace partition. The stored device, subject, agent restrictions, first authorization time, absolute deadline and grant ID stay in place.

The response has the same shape as an anonymous tool decision. Console atomically replaces the binding and token pair, advances the authorization event cursor and invalidates older token revisions. Persist the new refresh token in the original partition before probing capabilities. Serialize exchanges and never send the old token to the revocation endpoint. A dropped response can leave the local record stale.

- HTTP 400 `invalid_grant` can indicate an invalid proof, a device or client mismatch, a blocked device or an invalid scope. Do not use it as a signal to replace a grant.
- HTTP 409 `stale_grant` indicates a superseded credential. Reload the partition and resolve the conflict. A timeout, malformed response or ambiguous failure must not automatically create another grant.
- HTTP 410 `invalid_grant` indicates an unavailable grant, including expiry, explicit grant revocation or an invalidated application revision. Obtain a new challenge and follow the normal anonymous flow if the application is still eligible.
- Deploy Console before updating clients. Older issuers cannot consume the versioned bindings created by manual reauthorization.

### Verify access

For extension-only access, keep Guard’s built-in tools and app automation off. The token exchange can grant a subset of requested tools. Send only that subset in the runtime catalog. A catalog containing an unapproved tool is rejected. Request `session:create session:read chat:send mcp:discover mcp:invoke` and `mcp_tools=["guard/guard_usage"]` with a fresh device grant. For built-ins, also request the corresponding enabled scopes. Refresh cannot expand a grant. A successful challenge alone does not establish tool access. Verify the token scope, the private authorization decision and the exact extension list. Chat-only private decisions contain an empty tool array. For extension-only Guard, verify that neither `shell:run` nor `workspace:read` appears in the issued scope. Local host approval still applies.

Use the updated [gateway routes](../deploy/consumer-routes.conf) with the matching Agenux resource server. The app checks `client_tools`, submits its catalog with a message and claims pending requests on the original device. Only the host starts the configured MCP processes. Console does not run tools.

## Optional application attachments

For upload and read access only, set `"AttachmentScopes": ["attachment:upload", "attachment:read"]` on the existing static client in `issuer.json`. Omit `Attachments`. The legacy `"Attachments": true` allows all three scopes including deletion and cannot be combined with an explicit list. Upload requires read in the allowlist. The host requests the two scopes alongside chat and any approved MCP scopes. A request including `attachment:delete` fails unless explicitly allowed or enabled by the legacy setting. Anonymous grants with no requested scope retain the original text permissions. A refresh cannot add scopes. Disabling the client setting invalidates grants carrying these permissions on subsequent introspection or refresh.

On the resource server, set `Runtime.InputMedia` to an array such as `["image/png", "image/jpeg", "text/plain"]` for a compatible model. The proxy allows up to 4 MiB on attachment paths. The issuer never receives file content. Only the resource service can resolve a session attachment. Read `input_media` and `input_modes` from `GET /v1/capabilities` before offering file input. The resource server selects native input or local conversion through `Runtime.InputModes`. Keep the temporary attachment directory on encrypted storage.

## Operations

- Access tokens last up to five minutes. Refresh tokens rotate with seven days of inactivity and a 30-day absolute lifetime. Serialize refresh. Replaying a rotated refresh token from the current tool revision with the bound device key can invalidate the grant family. A manual `reauthorize` with a superseded credential follows the separate HTTP 409 path while the old reference is retained.
- For a durable operator block in the manual deployment example, use `./agenux-console /etc/agenux-console/issuer.json block grant ID`. In an installer-managed deployment, use `~/.local/bin/agenux-console ~/.config/agenux-console/issuer.json block grant ID`. Replace grant with device or subject for wider scope. Use the corresponding audit identifier. Protect state and forward logs to a separate audit sink.
- When Redis changes process, Console rejects requests until restarted. Console then waits 66 seconds on a generation change recorded in its state directory. Users must authorize again. Restore snapshots only into a new process. Never restore a stale authorization database in place.
- Back up block records and session data separately with encryption. The resource store contains plaintext conversation data. A service restart terminates unfinished turns without automatic replay.
- Run `go test -race ./...` in each module. Set AGENUX_TEST_REDIS_SOCKET to a disposable instance to exercise the Redis integration tests. Run `go test -race -count=1 ./internal/consumerauth -run '^TestRedisManagedMCPOAuth$/^(grant_replacement|reauthorize)$'` with this socket to check refresh, replacement, abandoned grants and same-device isolation. With sibling SDK and Guard checkouts, run `python3 tests/guard-https/run.py` from `agenux-host-sdk` for the local cross-project test.
