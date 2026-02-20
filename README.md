# PentAGI – Security-Hardened Deployment

This repository contains a **security-hardened deployment configuration** for
[PentAGI](https://github.com/vxcontrol/pentagi), an autonomous AI-powered
penetration testing platform.

> ⚠️ **This is a deployment overlay, not a fork of the full source code.**
> It replaces the Docker Compose files, environment configuration, and adds
> automated credential generation and pre-flight security checks.

## What's Different from Upstream

| Area                  | Upstream Default              | This Repo                          |
|-----------------------|-------------------------------|------------------------------------|
| Credentials           | Hardcoded (`postgres/postgres`, `admin/admin`, etc.) | Random 32-48 char per secret |
| Network exposure      | DB, scraper, exporter on host | Internal-only; localhost where needed |
| Container privileges  | Default caps, writable FS     | `no-new-privileges`, `cap_drop ALL`, `read_only` |
| Docker socket         | `:rw`                         | `:ro`                              |
| Docker-in-Docker      | Enabled                       | Disabled                           |
| NET_ADMIN capability  | Enabled                       | Disabled                           |
| Agent port binding    | `0.0.0.0`                     | `127.0.0.1`                        |
| TLS verification      | Unset                         | `false` (enforced)                 |
| Langfuse signup       | Open                          | Disabled                           |
| Session duration      | 240 min                       | 60 min                             |
| Redis                 | No restrictions               | Dangerous commands disabled, memory capped |
| Telemetry             | Unset                         | Explicitly disabled                |
| PostgreSQL auth       | `trust` / `md5`               | `scram-sha-256`                    |
| Observability mounts  | `:rw`                         | `:ro`                              |

See [SECURITY.md](SECURITY.md) for the complete audit trail.

## Quick Start

```bash
# 1. Generate all credentials
chmod +x secure-bootstrap.sh preflight-check.sh
./secure-bootstrap.sh

# 2. Add your LLM API keys to .env (if you skipped the prompts)
# nano .env

# 3. Validate security posture
./preflight-check.sh

# 4. Launch
docker compose up -d

# 5. (Optional) Add Langfuse analytics
docker compose -f docker-compose.yml -f docker-compose-langfuse.yml up -d

# 6. (Optional) Add observability stack
docker compose -f docker-compose.yml -f docker-compose-langfuse.yml \
  -f docker-compose-observability.yml up -d
```

Access the UI at **https://localhost:8443**

## Files

| File | Description |
|------|-------------|
| `secure-bootstrap.sh` | Generates random credentials, writes `.env` |
| `preflight-check.sh` | Validates `.env` security before launch |
| `docker-compose.yml` | Hardened core (pentagi + pgvector + scraper) |
| `docker-compose-langfuse.yml` | Hardened LLM analytics stack |
| `docker-compose-observability.yml` | Hardened monitoring stack |
| `.env.example` | Template — DO NOT use directly |
| `example.provider.yml` | Custom LLM provider template |
| `SECURITY.md` | Full audit of every hardening change |
| `.gitignore` | Prevents `.env` from being committed |

## Production Recommendations

1. **Run on a dedicated VM** — treat the host as compromised-by-design.
2. **Use the [two-node architecture](https://github.com/vxcontrol/pentagi/blob/master/examples/guides/worker_node.md)** — isolate worker execution from the control plane.
3. **Place behind a reverse proxy** (nginx/Caddy/Traefik) with a WAF.
4. **Build images from source** rather than pulling pre-built Docker Hub images.
5. **Monitor outbound connections** — the pentagi container needs internet access for LLM APIs, but everything else should be locked down.
6. **Rotate credentials** quarterly by re-running `./secure-bootstrap.sh`.

## Upstream

Based on [vxcontrol/pentagi](https://github.com/vxcontrol/pentagi) (MIT License).
See upstream for the full application source code, development setup, and documentation.

## License

Configuration files in this repository: MIT License.
PentAGI application code: see [upstream LICENSE](https://github.com/vxcontrol/pentagi/blob/master/LICENSE).
VXControl Cloud SDK: AGPL-3.0 for forks — see upstream NOTICE.
