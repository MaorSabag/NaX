# Listeners

NaX supports four transport types, each implemented as a separate Adaptix listener plugin. All four share the same wire protocol (AES-128-CBC encrypted frames) and the same beacon command set — the transport is chosen at payload generation time and baked into Config.h.

---

## Transport Comparison

| | HTTP | SMB | TCP | Blob |
|---|---|---|---|---|
| **Direction** | Beacon polls server | Parent writes pipe | Parent connects to bound socket | Beacon polls Azure Blob Storage |
| **Encryption** | AES-128-CBC + TLS | AES-128-CBC (pipe is local) | AES-128-CBC (raw TCP) | AES-128-CBC + TLS (HTTPS to Azure) |
| **Egress** | Direct or via proxy (WinHTTP auto-proxy) | None — child routes through parent | None — child routes through parent | HTTPS 443 to `*.blob.core.windows.net` |
| **Latency** | Real-time at sleep 0 | Event-driven via pipe events | Event-driven via WSA events | Double-hop: beacon poll + server poll |
| **Malleable profile** | Yes — full GET/POST config | No | No | No |
| **Pivoting** | Can be SMB/TCP parent | Cannot be parent (child only) | Cannot be parent (child only) | Can be SMB/TCP parent |
| **Cross-platform** | No | No | Yes — compatible with NaxDarks TCP | No |
| **Use case** | Primary egress channel | Lateral movement (Windows only) | Cross-platform pivoting (Linux ↔ Windows) | Restrictive networks, domain-fronting alternative, long-haul C2 |

---

## HTTP Listener

The HTTP listener is the primary transport. It runs a Go HTTP(S) server inside the Adaptix teamserver process and handles malleable C2 profile encoding/decoding for both GET (heartbeat) and POST (results) transactions.

### Creating an HTTP Listener

In the Adaptix UI: **Listeners > New > NoNameAx HTTP**

#### Network Tab

| Field | Default | Description |
|-------|---------|-------------|
| Host & Port | `0.0.0.0 : 8080` | Bind address and port. The dropdown lists all server interfaces. |
| Encryption Key | *(auto-generated)* | 32 hex chars (16-byte AES-128 key). Click **Generate** for a new one. |
| Use SSL (HTTPS) | Unchecked | Enable TLS. Requires a certificate (`.crt`/`.pem`) and private key (`.key`/`.pem`). |

#### General Tab

| Field | Default | Description |
|-------|---------|-------------|
| User-Agent | `Mozilla/5.0 (Windows NT 6.2; rv:20.0) ...` | Sent on every beacon request |
| Beacon ID | `X-Beacon-Id` | HTTP header carrying the beacon's session identifier |
| Rotation | `sequential` | URI rotation strategy: `sequential` or `random` |
| Hosts | `192.168.77.128:8080` | Callback host(s). The beacon rotates through these on each cycle. |
| Profile | *(empty)* | Import a JSON profile file to configure GET/POST transactions |

#### GET Tab (Heartbeat)

Configures how the beacon's heartbeat requests are shaped. The beacon sends its session metadata (encrypted session ID) in a GET request; the server returns queued tasks in the response body.

| Field | Default | Description |
|-------|---------|-------------|
| URIs | `/news/feed` | GET URI path(s). Rotated per the General tab strategy. |
| Headers | *(none)* | Extra HTTP headers added to GET requests |
| Params | *(none)* | URL query parameters |
| Metadata | `base64` / `cookie` / `__session` | Where/how the beacon ID is placed: format, placement, name |
| Server | `raw` / `body` | How the server encodes its response |

#### POST Tab (Results)

Configures how the beacon sends command output back. The beacon sends results (encrypted wire frames) in a POST request.

| Field | Default | Description |
|-------|---------|-------------|
| URIs | `/api/submit` | POST URI path(s) |
| Headers | *(none)* | Extra HTTP headers |
| Metadata | `raw` / `header` / `X-Request-Id` | Session ID placement in POST |
| Output | `raw` / `body` | How command output is placed in the body |
| Server | `raw` / `body` | Server response encoding |

#### Error Tab

Controls the response for unknown or non-beacon requests (decoy page).

| Field | Default | Description |
|-------|---------|-------------|
| Status | `404` | HTTP status code |
| Body | `<!DOCTYPE html><html>...404 Not Found...` | Response body |
| Headers | `Content-Type: text/html` | Response headers |

### Malleable Profiles

HTTP listeners support full malleable C2 profiles that control the exact wire format of HTTP transactions. Profiles are JSON files that configure URIs, headers, cookies, parameters, and encoding pipelines for both GET and POST requests.

**Import at listener creation:** Use the General tab's Profile field to select a JSON file, then click **Import**.

**Runtime update:** Use the `profile` command on a live HTTP beacon to push a new profile without redeploying.

**Export:** Click **Export JSON** to save the current configuration as a profile file.

See [Malleable C2 Profiles](Malleable-C2-Profiles.md) for the full JSON schema and encoding pipeline details.

### OPSEC Notes

- Enable SSL in production — cleartext HTTP is trivially detected
- Rotate callback hosts to avoid single-IP indicators
- Choose URIs and headers that blend with legitimate site traffic
- The error page response is served for all non-beacon requests — make it match the profile's cover site

---

## SMB Listener

The SMB listener creates a bind-type named pipe listener. The beacon opens a named pipe and waits for a parent agent to connect. All C2 traffic flows through the parent's transport channel (HTTP or Blob). SMB beacons do not egress directly — they are used for internal pivoting and lateral movement.

### Creating an SMB Listener

In the Adaptix UI: **Listeners > New > NoNameAx SMB**

| Field | Default | Description |
|-------|---------|-------------|
| Pipename | `naxsmb` | Named pipe name (without `\\.\pipe\` prefix) |
| Encryption Key | *(auto-generated)* | 32 hex chars (16-byte AES-128 key). Click **Generate** for a new one. |

The SMB listener is an **internal** listener — it has no bind address or port. It registers with Adaptix so the agent extender can generate SMB payloads and route pivot traffic.

### Deployment Flow

1. Create the SMB listener in Adaptix
2. Generate an SMB beacon payload (the payload generation UI hides HTTP-specific fields)
3. Deploy the SMB beacon on the target via file upload, lateral movement, or any execution method
4. The SMB beacon opens `\\.\pipe\<pipename>` and waits for a parent connection
5. From an HTTP (or Blob) parent beacon, run `link smb <target> <pipename>`
6. The parent connects to the child's pipe, reads the registration frame, and forwards it to the teamserver
7. The child beacon appears as a linked agent in the Adaptix UI

### How Traffic Flows

```
Child SMB beacon ←→ Named Pipe ←→ Parent HTTP beacon ←→ Teamserver
```

The parent runs `NaxProcessPivots` on each heartbeat cycle, polling all linked pipes for pending data. Tasks for the child are delivered via `CMD_PIVOT_EXEC`, which writes them to the child's pipe.

### OPSEC Notes

- Choose a pipe name that blends with the target environment (e.g., `msagent_<hex>`, `TSVCPIPE-<guid>`)
- The default `naxsmb` is recognizable — always change it for real operations
- Named pipe connections are visible to EDR products monitoring pipe creation and `CreateFileA` calls
- SMB beacons have no direct network egress — they are invisible to network-level monitoring

---

## TCP Listener

The TCP listener creates a bind-type TCP socket listener. The beacon binds to a port and waits for a parent agent to connect. All C2 traffic flows through the parent's transport channel (HTTP, Blob, or any other egress transport). TCP beacons do not egress directly — they are used for cross-platform pivoting between NaX (Windows) and NaxDarks (Linux) agents.

The TCP wire protocol is compatible with NaxDarks TCP bind, enabling all pivoting combinations:

```
NaxDarks (HTTPS/TCP/GitLab/Graph) → NaX TCP bind → ...
NaX (HTTP/SMB/Blob)               → NaX TCP bind → ...
NaX (HTTP/SMB/Blob)               → NaxDarks TCP bind → ...
```

### Creating a TCP Listener

In the Adaptix UI: **Listeners > New > NoNameAx TCP**

| Field | Default | Description |
|-------|---------|-------------|
| Bind Host | `0.0.0.0` | Interface the beacon listens on. Use `0.0.0.0` for all interfaces or a specific IP to restrict binding. |
| Port | `7443` | TCP port the beacon binds to. |
| Encryption Key | *(auto-generated)* | 32 hex chars (16-byte AES-128 key). Click **Generate** for a new one. |

The TCP listener is an **internal** listener — it has no server-side network component. It registers with Adaptix so the agent extender can generate TCP payloads and route pivot traffic.

### Deployment Flow

1. Create the TCP listener in Adaptix
2. Generate a TCP beacon payload (sleep and jitter are automatically set to 0 — TCP beacons are passive)
3. Deploy the TCP beacon on the target via file upload, lateral movement, or any execution method
4. The TCP beacon binds to `<bind_host>:<port>` and waits for a parent connection
5. From a parent beacon (HTTP, Blob, or any egress transport), run `link tcp <target> <port>`
6. The parent connects to the child's socket, reads the registration frame, and forwards it to the teamserver
7. The child beacon appears as a linked agent in the Adaptix UI

### How Traffic Flows

```
Child TCP beacon ←→ Raw TCP socket ←→ Parent beacon ←→ Teamserver
```

The parent includes the child's TCP socket event in its `WaitForMultipleObjects` array, so it wakes immediately when the child has data — no polling. Tasks for the child are delivered via `CMD_PIVOT_EXEC`, which writes them to the child's socket using the length-prefixed (LP) wire format.

### Wire Protocol (v2 Beat)

The TCP bind beacon uses the v2 registration beat format, which embeds the child's AES key so the parent can send encrypted pings (NO_TASKS keepalives):

```
LP: [wm(4)] [aes_key(16)] [sessionId(16)] [AES-CBC(REGISTER_frame)]
```

This is the same format used by NaxDarks TCP bind, ensuring cross-platform compatibility. The parent auto-detects TLS vs raw TCP by peeking at the first byte (0x16 = TLS ClientHello). NaX TCP beacons always use raw TCP (no TLS).

### Cross-Platform Pivoting

TCP is the only NaX transport designed for cross-platform pivoting with NaxDarks. Both agents use the same wire-v0 frame format and v2 beat registration, allowing seamless chaining:

| Parent | Child | Command |
|--------|-------|---------|
| NaX HTTP/Blob/SMB | NaX TCP | `link tcp <ip> <port>` |
| NaX HTTP/Blob/SMB | NaxDarks TCP | `link tcp <ip> <port>` |
| NaxDarks HTTPS/TCP/Gitlab/Blob | NaX TCP | `link tcp <ip> <port> <raw>` |

Multi-hop chains work as expected:

```
NaX Blob → NaX SMB bind → NaX TCP bind → NaX TCP bind → ...
NaX HTTP → NaX TCP bind → NaxDarks TCP bind → ...
```

### OPSEC Notes

- TCP bind beacons open a listening socket — this is visible to EDR products monitoring `bind()` and `listen()` calls
- Choose a port that blends with the target environment (e.g., common service ports)
- Use the Bind Host field to restrict the listening interface when only internal pivoting is needed (e.g., `127.0.0.1` or the internal network interface)
- Raw TCP (no TLS) is used for NaxDarks compatibility — traffic content is AES-128-CBC encrypted but the TCP stream itself is unencrypted
- TCP beacons have no direct network egress — they are invisible to network-level monitoring unless the bind port is scanned

---

## Blob Listener (Azure Blob Storage)

The Blob listener implements a dead-drop transport using Azure Blob Storage as the intermediary. The beacon uploads checkin blobs to a storage container; the server polls the container, processes each blob, and uploads response blobs. Neither the beacon nor the server connects directly to the other.

This transport is designed for restrictive networks where direct HTTP egress is blocked but HTTPS to `*.blob.core.windows.net` is allowed (common in enterprise environments using Microsoft 365/Azure services).

### Architecture

```
Beacon                    Azure Blob Storage                Server
  │                            │                              │
  ├── PUT c_<sid>_<nonce>.dat ─→                              │
  │                            │  ←── LIST c_* (poll loop) ──┤
  │                            │  ──→ download + delete ──────┤
  │                            │  ←── PUT r_<sid>_<nonce>.dat ┤
  ←── GET r_<sid>_<nonce>.dat ─┤                              │
  │   (delete after read)      │                              │
```

**Blob naming convention:**
- `c_<sid>_<nonce>.dat` — checkin blob (beacon → server)
- `r_<sid>_<nonce>.dat` — response blob (server → beacon)

### Creating a Blob Listener

In the Adaptix UI: **Listeners > New > NoNameAx Blob**

| Field | Default | Description |
|-------|---------|-------------|
| Storage Account | *(empty)* | Azure storage account name (e.g., `mystorageaccount`) |
| Access Key | *(empty)* | Base64 storage access key — enables auto SAS generation (recommended) |
| Container | `sync-data` | Blob container name |
| SAS Token (manual) | *(empty)* | Pre-generated SAS token — use if you cannot provide the access key |
| SAS Expiry (days) | `90` | Auto-generated SAS token lifetime |
| Encryption Key | *(auto-generated)* | 32 hex chars (16-byte AES-128 key) |
| Beacon Poll (ms) | `3000` | How often the beacon polls for response blobs |
| Beacon Poll Attempts | `15` | Max poll attempts before the beacon gives up and sleeps |
| Stale TTL (min) | `10` | Server-side sweep interval — blobs older than this are auto-deleted |

**Authentication modes:**

| Mode | When to use |
|------|-------------|
| Access Key (recommended) | You have the storage account key. The listener auto-generates SAS tokens and refreshes them before expiry. |
| Manual SAS Token | You have a pre-generated SAS token (e.g., from a compromised storage account). No auto-refresh — you must rotate manually. |

### Azure Setup (CLI)

Step-by-step setup using Azure CLI. All commands use generic names — substitute your own.

#### 1. Create the infrastructure

```bash
# Create a resource group (pick a region where your targets operate)
az group create --name rg-sync --location eastus2

# Create the storage account
# OPSEC: use a generic name that blends with enterprise naming conventions
az storage account create \
  --name stsyncdataprod01 \
  --resource-group rg-sync \
  --location eastus2 \
  --sku Standard_LRS \
  --kind StorageV2 \
  --min-tls-version TLS1_2 \
  --allow-blob-public-access false
```

> **OPSEC:** Storage account names are globally unique DNS labels (`<name>.blob.core.windows.net`). Choose names that look like legitimate enterprise resources — `stsyncdataprod01` beats `c2storage`. Avoid anything containing `hack`, `pentest`, `c2`, or `payload`.

#### 2. Retrieve the access key

```bash
az storage account keys list \
  --account-name stsyncdataprod01 \
  --resource-group rg-sync \
  --query '[0].value' -o tsv
```

Paste this key into the listener's **Access Key** field. The listener will auto-generate SAS tokens from it.

#### 3. Create the container (optional)

The listener auto-creates the container on startup if it doesn't exist. To pre-create it:

```bash
az storage container create \
  --name sync-data \
  --account-name stsyncdataprod01 \
  --auth-mode key
```

> **OPSEC:** Container names appear in Azure activity logs. Use bland names like `sync-data`, `telemetry`, `backup-staging` — not `beacon-drops`.

#### 4. Configure the listener

In the Adaptix UI:
1. **Storage Account:** `stsyncdataprod01`
2. **Access Key:** *(paste the key from step 2)*
3. **Container:** `sync-data`
4. Leave other fields at defaults for initial testing

Start the listener. Check the Adaptix Event Log for the `[+] started: account=... container=... poll=3000ms` confirmation.

#### 5. Generate and deploy

Generate a Blob beacon from the Adaptix UI. Deploy it on the target. The first checkin blob appears in the container within seconds; the server picks it up on its next poll cycle.

### SAS Token Lifecycle

SAS (Shared Access Signature) tokens are time-limited credentials that grant scoped access to the blob container. NaX handles them automatically when the access key is provided.

**Auto-generation flow:**
1. On listener start, the server generates a SAS token valid for `sas_expiry_days` (default: 90 days)
2. The SAS token is baked into the beacon's Config.h at generation time
3. Every 5 minutes, the server checks if the token is within 24 hours of expiry
4. If expiring, the server generates a new SAS token and prepends a `PROFILE` frame to the next response — the beacon receives and applies the new token transparently
5. The beacon continues operating with no interruption

**Manual SAS mode:**
When using a manual SAS token (no access key), auto-refresh is disabled. You must:
1. Generate a new SAS token before the old one expires
2. Edit the listener configuration with the new token
3. The updated token will be pushed to beacons via `PROFILE` frames

**SAS permissions required:** Read, Add, Create, Write, Delete, List (container-scoped, HTTPS only).

### Poll Timing

The Blob transport has two independent timing mechanisms:

| Timer | Location | Default | Purpose |
|-------|----------|---------|---------|
| **Heartbeat sleep** | Beacon | `sleep` command (default: 10s) | Interval between full heartbeat cycles (checkin + poll + sleep) |
| **Poll interval** | Beacon | `3000 ms` | Delay between individual poll attempts within one cycle |
| **Poll attempts** | Beacon | `15` | Max polls before giving up on a response blob |
| **Server poll** | Server | Same as poll interval | How often the server scans for `c_*` blobs (uses listener's `poll_interval` setting) |
| **Stale sweep** | Server | Every 60s, TTL 10min | Background cleanup of old blobs |

**Effective latency per cycle:**
1. Beacon uploads `c_<sid>_<nonce>.dat`
2. Server picks it up (0 to `server_poll_interval` delay)
3. Server processes and uploads `r_<sid>_<nonce>.dat`
4. Beacon polls for response (0 to `poll_interval × poll_attempts` worst case)
5. Beacon sleeps for `NaxEffectiveSleep()` (sleep ± jitter%)
6. Repeat

Typical round-trip at defaults: **3–9 seconds** (server poll + beacon poll). Worst case with no tasks: beacon polls for `3s × 15 = 45s`, then sleeps.

### OPSEC Notes

- All blob traffic goes to `<account>.blob.core.windows.net` over HTTPS — looks like standard Azure SDK activity
- Storage account names and containers appear in Azure activity logs and Storage Analytics
- The stale blob sweep (default: 10 min TTL) prevents artifact accumulation, but consider shorter TTLs for high-OPSEC operations
- Blob transport supports SMB pivoting — a Blob parent can `link smb` to child beacons, avoiding direct HTTP egress from the child
- Enterprise proxies that inspect TLS may flag Azure storage if the certificate chain doesn't match expected pinning — test connectivity first
- SAS tokens in the beacon binary are extractable via memory dump — the auto-refresh mechanism limits exposure window

### Teardown

Post-engagement cleanup for Azure resources. Run these commands to remove all traces:

```bash
# Delete all blobs in the container (catches any stragglers the sweep missed)
az storage blob delete-batch \
  --account-name stsyncdataprod01 \
  --source sync-data \
  --auth-mode key

# Delete the container
az storage container delete \
  --name sync-data \
  --account-name stsyncdataprod01 \
  --auth-mode key

# Delete the storage account
az storage account delete \
  --name stsyncdataprod01 \
  --resource-group rg-sync \
  --yes

# Delete the resource group (removes everything)
az group delete --name rg-sync --yes --no-wait
```

> **Post-teardown check:** Verify that `az storage account list --resource-group rg-sync` returns empty. Azure soft-deletes storage accounts for 14 days — use `az storage account list --include-deleted` and `az storage account recover` if you need to verify no data remains.

---

## Feature Matrix

Which features work on which transports.

| Feature | HTTP | SMB | TCP | Blob |
|---------|------|-----|-----|------|
| Direct egress | Yes | No (routed via parent) | No (routed via parent) | Yes (via Azure) |
| Malleable C2 profile | Yes | No | No | No |
| `profile` command | Yes | No | No | No |
| `sleep` / `jitter` | Yes | Yes | No (passive, always 0) | Yes |
| BeaconGate / Sleepmask | Yes | Yes | Yes | Yes |
| BOF execution (sync/async) | Yes | Yes | Yes | Yes |
| File ops (cat/upload/download) | Yes | Yes | Yes | Yes |
| Token operations | Yes | Yes | Yes | Yes |
| Process operations | Yes | Yes | Yes | Yes |
| SMB pivoting (as parent) | Yes | No | No | Yes |
| SMB pivoting (as child) | No | Yes | No | No |
| TCP pivoting (as parent) | Yes | No | No | Yes |
| TCP pivoting (as child) | No | No | Yes | No |
| Cross-platform pivoting | No | No | Yes (NaxDarks compatible) | No |
| Tunneling (SOCKS/portfwd) | Yes | Yes | Yes | Yes |
| SSL/TLS | Configurable | N/A (local pipe) | No (raw TCP) | Always (Azure HTTPS) |
| Proxy-aware | Yes (WinHTTP auto-proxy) | N/A | N/A | Yes (WinHTTP auto-proxy) |
| Auto SAS refresh | N/A | N/A | N/A | Yes (with access key) |
