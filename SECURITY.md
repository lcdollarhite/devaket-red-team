# Security Hardening Guide

This document describes every security improvement made to the PentAGI deployment
configuration and the reasoning behind each change.

## Threat Model

PentAGI is an **autonomous AI agent that executes arbitrary shell commands** in
Docker containers while having access to the Docker daemon.  The threat model
assumes:

| Threat                          | Severity | Mitigation                               |
|---------------------------------|----------|------------------------------------------|
| Default credential exploitation | Critical | Bootstrap generates unique secrets        |
| Docker socket → host escape     | Critical | `:ro` mount, documented risk, two-node   |
| Prompt injection from target    | High     | Agent isolation, network segmentation     |
| API key exfiltration            | High     | `.env` chmod 0600, no logging of secrets  |
| Lateral movement via bridge net | High     | Internal-only networks, no host ports     |
| TLS interception                | Medium   | SSL enforced, INSECURE=false default      |
| Unauthenticated access          | Medium   | Localhost-only binding, signup disabled   |
| Container privilege escalation  | Medium   | no-new-privileges, cap_drop ALL           |
| VXControl phone-home telemetry  | Low      | Telemetry disabled, cloud keys blank      |

---

## Changes Summary

### 1. Credential Management

**Problem:** Upstream ships with hardcoded default passwords (`postgres/postgres`,
`admin/admin`, `salt`, `clickhouse/clickhouse`, `someuser/somepass`, etc.) across
30+ variables.  A single `docker compose up` creates a fully exploitable deployment.

**Fix:**
- `secure-bootstrap.sh` generates **cryptographically random** credentials for
  every secret using `openssl rand`.
- The `.env` file is created with `chmod 0600` (owner-only read/write).
- `preflight-check.sh` validates that no known weak values remain before launch.
- No fallback defaults in compose files — if `.env` is missing, compose fails
  loudly rather than silently using `postgres/postgres`.

**Affected variables (all now randomly generated):**
```
COOKIE_SIGNING_SALT, PENTAGI_POSTGRES_USER, PENTAGI_POSTGRES_PASSWORD,
LOCAL_SCRAPER_USERNAME, LOCAL_SCRAPER_PASSWORD, LANGFUSE_POSTGRES_USER,
LANGFUSE_POSTGRES_PASSWORD, LANGFUSE_CLICKHOUSE_USER, LANGFUSE_CLICKHOUSE_PASSWORD,
LANGFUSE_S3_ACCESS_KEY_ID, LANGFUSE_S3_SECRET_ACCESS_KEY, LANGFUSE_REDIS_AUTH,
LANGFUSE_SALT, LANGFUSE_ENCRYPTION_KEY, LANGFUSE_NEXTAUTH_SECRET,
LANGFUSE_INIT_PROJECT_PUBLIC_KEY, LANGFUSE_INIT_PROJECT_SECRET_KEY,
LANGFUSE_INIT_USER_PASSWORD, NEO4J_PASSWORD
```

### 2. Network Exposure

**Problem:** Upstream exposes PostgreSQL (5432), pg-exporter (9187), and scraper
(9443) to the host.  Even bound to 127.0.0.1, this creates unnecessary attack
surface and risks misconfiguration.

**Fix:**
- `pgvector`: Host port mapping **removed entirely**.  Only the pentagi container
  (on the same Docker network) can reach it.  Commented-out port block included
  for debugging.
- `pgexporter`: Host port mapping **removed**.  Only reachable from the
  observability network.
- `scraper`: Host port mapping **removed**.  Only reachable from pentagi-network.
- All remaining host-bound services default to `127.0.0.1`.
- `preflight-check.sh` validates every `*_LISTEN_IP` variable.

### 3. Container Hardening

**Problem:** Upstream containers run with default Docker capabilities and writable
filesystems, allowing privilege escalation and persistent compromise.

**Fix applied to every service:**

| Control                    | What it does                                          |
|----------------------------|-------------------------------------------------------|
| `security_opt: no-new-privileges` | Prevents `setuid`/`setgid` escalation within container |
| `read_only: true`         | Filesystem is immutable (where compatible)            |
| `cap_drop: ALL`           | Drops all Linux capabilities                          |
| `tmpfs: /tmp:noexec,nosuid` | Temp space that can't execute binaries               |

**Services with `read_only: true`:** pgexporter, node-exporter, cadvisor, otel,
loki, redis.

**Services that cannot be read-only** (they write to data volumes): pentagi,
pgvector, clickhouse, minio, victoriametrics, grafana, jaeger.  These still get
`no-new-privileges` and `tmpfs /tmp`.

### 4. Docker Socket Security

**Problem:** The pentagi container mounts `/var/run/docker.sock` with read-write
access and runs as `root:root`.  This is equivalent to root access on the host.

**Fix:**
- Docker socket mounted as **`:ro`** (read-only).  The Docker API itself is still
  read-write over the socket, but this prevents the container from replacing the
  socket file or its permissions.
- `DOCKER_INSIDE` defaults to **`false`** (was `true`) — no Docker-in-Docker by
  default.
- `DOCKER_NET_ADMIN` defaults to **`false`** (was `true`) — no `NET_ADMIN`
  capability on spawned agent containers.
- `DOCKER_PUBLIC_IP` defaults to **`127.0.0.1`** (was `0.0.0.0`) — agent container
  port bindings are localhost-only.
- Health check added to the pentagi service.

**Recommended:** For production, use the two-node architecture with TLS-secured
remote Docker access instead of socket mounting.

### 5. SSL/TLS Hardening

**Problem:** `EXTERNAL_SSL_INSECURE` was not explicitly set, and the database
uses `sslmode=disable`.

**Fix:**
- `EXTERNAL_SSL_INSECURE` defaults to **`false`** in both `.env` and compose.
- `SERVER_USE_SSL` defaults to **`true`**.
- PostgreSQL uses **`scram-sha-256`** authentication (via `POSTGRES_INITDB_ARGS`).
- Grafana gets security headers: `cookie_secure`, `strict_transport_security`,
  `x_content_type_options`, `x_xss_protection`.

### 6. Redis Hardening

**Problem:** Upstream Redis has no memory limits, no dangerous command restrictions,
and a weak default password.

**Fix:**
- Password is randomly generated (40+ chars).
- Dangerous commands disabled:
  `FLUSHALL`, `FLUSHDB`, `CONFIG`, `DEBUG` renamed to `""` (disabled).
- Memory capped at **256MB** with `allkeys-lru` eviction.
- `read_only: true` filesystem with tmpfs for data.
- `cap_drop: ALL`.

### 7. Authentication Hardening

**Problem:** Langfuse allows public signup, uses a 240-minute session, and ships
with `admin/P3nTagIsD0d` credentials.

**Fix:**
- `LANGFUSE_AUTH_DISABLE_SIGNUP=true` — no self-registration.
- `AUTH_SESSION_MAX_AGE=60` — sessions expire after 1 hour.
- Admin credentials randomly generated by bootstrap.
- `LANGFUSE_ALLOWED_ORGANIZATION_CREATORS` locked to the admin email.

### 8. Telemetry & Phone-Home

**Problem:** VXControl Cloud SDK integration and Langfuse telemetry may send data
to external servers.

**Fix:**
- `LANGFUSE_TELEMETRY_ENABLED=false` (explicit).
- `INSTALATION_ID` and `LICENSE_KEY` left blank by default.
- `preflight-check.sh` flags when these are configured.

### 9. Observability Stack

**Problem:** cadvisor had `/var/run` mounted `:rw`, Grafana configs were `:rw`,
and the jaeger plugin directory was writable.

**Fix:**
- cadvisor `/var/run` changed to **`:ro`**.
- Grafana config and dashboard mounts changed to **`:ro`**.
- Jaeger plugin directory changed to **`:ro`**.
- OTel config directory changed to **`:ro`**.
- All services get `no-new-privileges`.

### 10. Network Segmentation

**Problem:** All three Docker networks (`pentagi-network`, `observability-network`,
`langfuse-network`) are bridge networks reachable from the host.

**Fix:**
- `observability-network` and `langfuse-network` set to **`internal: true`** in
  the main compose file.  Containers on these networks cannot reach the internet
  or the host network directly — they can only communicate with other containers
  on the same network.
- `pentagi-network` remains non-internal because the pentagi container needs
  outbound internet access for LLM APIs and target scanning.

---

## Deployment Checklist

```
[ ] Run ./secure-bootstrap.sh to generate credentials
[ ] Add your LLM API keys to .env
[ ] Run ./preflight-check.sh (must pass with 0 errors)
[ ] Run ./preflight-check.sh --strict (should pass for production)
[ ] docker compose up -d
[ ] Verify https://localhost:8443 loads the PentAGI UI
[ ] Change the admin password in the UI on first login
[ ] For production: use two-node architecture (see upstream docs)
[ ] For production: place behind a reverse proxy with WAF
[ ] Schedule credential rotation (re-run bootstrap quarterly)
```

---

## Files in This Repository

| File                              | Purpose                                       |
|-----------------------------------|-----------------------------------------------|
| `secure-bootstrap.sh`            | One-time credential generator                 |
| `preflight-check.sh`             | Pre-launch security validator                 |
| `docker-compose.yml`             | Hardened core stack                           |
| `docker-compose-langfuse.yml`    | Hardened analytics stack                      |
| `docker-compose-observability.yml` | Hardened monitoring stack                   |
| `.env.example`                   | Template (DO NOT use directly — run bootstrap)|
| `.gitignore`                     | Prevents .env from being committed            |
| `SECURITY.md`                    | This document                                 |
