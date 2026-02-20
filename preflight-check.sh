#!/usr/bin/env bash
###############################################################################
# PentAGI Pre-flight Security Check
# ---------------------------------------------------------------------------
# Validates that the .env file has no weak/default credentials and that the
# host environment is reasonably secure before launching the stack.
#
# Usage:  ./preflight-check.sh [--strict]
#
# --strict  treats warnings as failures (recommended for production)
###############################################################################
set -euo pipefail

ENV_FILE=".env"
STRICT=false
[[ "${1:-}" == "--strict" ]] && STRICT=true

ERRORS=0
WARNINGS=0

RED='\033[0;31m'
YLW='\033[0;33m'
GRN='\033[0;32m'
CYN='\033[0;36m'
RST='\033[0m'

pass()  { echo -e "  ${GRN}✔${RST} $1"; }
warn()  { echo -e "  ${YLW}⚠${RST} $1"; ((WARNINGS++)); }
fail()  { echo -e "  ${RED}✘${RST} $1"; ((ERRORS++)); }
info()  { echo -e "  ${CYN}ℹ${RST} $1"; }

get_env() {
    local key="$1"
    grep -E "^${key}=" "$ENV_FILE" 2>/dev/null | head -1 | cut -d= -f2- | sed 's/^"//' | sed 's/"$//' | xargs 2>/dev/null || echo ""
}

echo "============================================================"
echo "  PentAGI Pre-flight Security Check"
echo "============================================================"
echo ""

# -----------------------------------------------------------------------
# 1. File existence and permissions
# -----------------------------------------------------------------------
echo "[1] Environment file"

if [[ ! -f "$ENV_FILE" ]]; then
    fail ".env file not found. Run ./secure-bootstrap.sh first."
    echo ""
    echo "Result: FAILED ($((ERRORS)) errors)"
    exit 1
fi
pass ".env file exists"

PERMS=$(stat -c "%a" "$ENV_FILE" 2>/dev/null || stat -f "%Lp" "$ENV_FILE" 2>/dev/null)
if [[ "$PERMS" == "600" ]]; then
    pass ".env permissions are 0600 (owner-only)"
elif [[ "$PERMS" == "640" || "$PERMS" == "644" ]]; then
    warn ".env permissions are $PERMS — should be 0600.  Run: chmod 0600 .env"
else
    fail ".env permissions are $PERMS — world-readable!  Run: chmod 0600 .env"
fi

# -----------------------------------------------------------------------
# 2. Check for known weak/default credentials
# -----------------------------------------------------------------------
echo ""
echo "[2] Credential strength"

KNOWN_WEAK=(
    "postgres"
    "password"
    "admin"
    "salt"
    "secret"
    "mysecret"
    "myglobalsalt"
    "someuser"
    "somepass"
    "accesskey"
    "secretkey"
    "minio"
    "miniosecret"
    "myredissecret"
    "redispassword"
    "clickhouse"
    "devpassword"
    "P3nTagIsD0d"
    "0000000000000000000000000000000000000000000000000000000000000000"
    "pk-lf-00000000-0000-0000-0000-000000000000"
    "sk-lf-00000000-0000-0000-0000-000000000000"
    "pk-lf-5946031c-ae6c-4451-98d2-9882a59e1707"
    "sk-lf-d9035680-89dd-4950-8688-7870720bf359"
)

CRED_VARS=(
    "PENTAGI_POSTGRES_PASSWORD"
    "PENTAGI_POSTGRES_USER"
    "COOKIE_SIGNING_SALT"
    "LOCAL_SCRAPER_USERNAME"
    "LOCAL_SCRAPER_PASSWORD"
    "LANGFUSE_POSTGRES_PASSWORD"
    "LANGFUSE_POSTGRES_USER"
    "LANGFUSE_CLICKHOUSE_USER"
    "LANGFUSE_CLICKHOUSE_PASSWORD"
    "LANGFUSE_S3_ACCESS_KEY_ID"
    "LANGFUSE_S3_SECRET_ACCESS_KEY"
    "LANGFUSE_REDIS_AUTH"
    "LANGFUSE_SALT"
    "LANGFUSE_ENCRYPTION_KEY"
    "LANGFUSE_NEXTAUTH_SECRET"
    "LANGFUSE_INIT_PROJECT_PUBLIC_KEY"
    "LANGFUSE_INIT_PROJECT_SECRET_KEY"
    "LANGFUSE_INIT_USER_PASSWORD"
    "NEO4J_PASSWORD"
)

for var in "${CRED_VARS[@]}"; do
    val="$(get_env "$var")"
    if [[ -z "$val" ]]; then
        info "$var is empty (OK if service not used)"
        continue
    fi
    is_weak=false
    for weak in "${KNOWN_WEAK[@]}"; do
        if [[ "$val" == "$weak" ]]; then
            fail "$var uses known default/weak value: '$weak'"
            is_weak=true
            break
        fi
    done
    if ! $is_weak; then
        if [[ ${#val} -lt 12 ]]; then
            warn "$var is only ${#val} chars – recommend 20+ for passwords"
        else
            pass "$var looks strong (${#val} chars)"
        fi
    fi
done

# -----------------------------------------------------------------------
# 3. SSL / TLS settings
# -----------------------------------------------------------------------
echo ""
echo "[3] SSL/TLS configuration"

SSL_INSECURE="$(get_env EXTERNAL_SSL_INSECURE)"
if [[ "$SSL_INSECURE" == "true" ]]; then
    fail "EXTERNAL_SSL_INSECURE=true — TLS verification is DISABLED"
else
    pass "TLS certificate verification enabled"
fi

SERVER_USE_SSL="$(get_env SERVER_USE_SSL)"
if [[ "$SERVER_USE_SSL" == "false" ]]; then
    warn "SERVER_USE_SSL=false — web UI served over plain HTTP"
else
    pass "Web UI SSL enabled"
fi

# -----------------------------------------------------------------------
# 4. Network binding
# -----------------------------------------------------------------------
echo ""
echo "[4] Network binding (localhost-only check)"

BIND_VARS=(
    "PENTAGI_LISTEN_IP"
    "PGVECTOR_LISTEN_IP"
    "SCRAPER_LISTEN_IP"
    "LANGFUSE_LISTEN_IP"
    "GRAFANA_LISTEN_IP"
    "OTEL_GRPC_LISTEN_IP"
    "OTEL_HTTP_LISTEN_IP"
    "POSTGRES_EXPORTER_LISTEN_IP"
)

for var in "${BIND_VARS[@]}"; do
    val="$(get_env "$var")"
    if [[ -z "$val" || "$val" == "127.0.0.1" ]]; then
        pass "$var bound to localhost"
    elif [[ "$val" == "0.0.0.0" ]]; then
        fail "$var=0.0.0.0 — service exposed to ALL interfaces!"
    else
        warn "$var=$val — verify this is intentional"
    fi
done

# -----------------------------------------------------------------------
# 5. Docker security
# -----------------------------------------------------------------------
echo ""
echo "[5] Docker security posture"

DOCKER_INSIDE="$(get_env DOCKER_INSIDE)"
if [[ "$DOCKER_INSIDE" == "true" ]]; then
    warn "DOCKER_INSIDE=true — containers can spawn nested containers (DinD)"
else
    pass "Docker-in-Docker disabled"
fi

DOCKER_NET_ADMIN="$(get_env DOCKER_NET_ADMIN)"
if [[ "$DOCKER_NET_ADMIN" == "true" ]]; then
    warn "DOCKER_NET_ADMIN=true — agent containers get NET_ADMIN capability"
else
    pass "NET_ADMIN capability disabled for agent containers"
fi

DOCKER_PUBLIC_IP="$(get_env DOCKER_PUBLIC_IP)"
if [[ "$DOCKER_PUBLIC_IP" == "0.0.0.0" ]]; then
    fail "DOCKER_PUBLIC_IP=0.0.0.0 — agent port bindings exposed to all interfaces"
elif [[ -z "$DOCKER_PUBLIC_IP" || "$DOCKER_PUBLIC_IP" == "127.0.0.1" ]]; then
    pass "Agent port bindings restricted to localhost"
else
    warn "DOCKER_PUBLIC_IP=$DOCKER_PUBLIC_IP — verify this is intentional"
fi

# -----------------------------------------------------------------------
# 6. Telemetry / Phone-home
# -----------------------------------------------------------------------
echo ""
echo "[6] Telemetry & external connectivity"

LF_TELEM="$(get_env LANGFUSE_TELEMETRY_ENABLED)"
if [[ "$LF_TELEM" == "true" ]]; then
    warn "Langfuse telemetry is enabled — data sent to Langfuse cloud"
else
    pass "Langfuse telemetry disabled"
fi

INSTALL_ID="$(get_env INSTALATION_ID)"
LICENSE_KEY="$(get_env LICENSE_KEY)"
if [[ -n "$INSTALL_ID" || -n "$LICENSE_KEY" ]]; then
    info "VXControl Cloud integration configured (INSTALATION_ID/LICENSE_KEY set)"
else
    pass "VXControl Cloud integration not configured"
fi

# -----------------------------------------------------------------------
# 7. Auth hardening
# -----------------------------------------------------------------------
echo ""
echo "[7] Authentication hardening"

LF_SIGNUP="$(get_env LANGFUSE_AUTH_DISABLE_SIGNUP)"
if [[ "$LF_SIGNUP" == "true" ]]; then
    pass "Langfuse public signup disabled"
else
    warn "LANGFUSE_AUTH_DISABLE_SIGNUP is not 'true' — anyone can register"
fi

LF_SESSION_AGE="$(get_env LANGFUSE_AUTH_SESSION_MAX_AGE)"
if [[ -n "$LF_SESSION_AGE" && "$LF_SESSION_AGE" -le 120 ]] 2>/dev/null; then
    pass "Langfuse session max age: ${LF_SESSION_AGE} min"
else
    warn "Langfuse session max age is ${LF_SESSION_AGE:-240} min — consider lowering to 60-120"
fi

SEARXNG_SAFE="$(get_env SEARXNG_SAFESEARCH)"
if [[ "$SEARXNG_SAFE" == "0" ]]; then
    warn "SEARXNG_SAFESEARCH=0 — no content filtering on search results"
else
    pass "SEARXNG_SAFESEARCH=$SEARXNG_SAFE"
fi

# -----------------------------------------------------------------------
# Summary
# -----------------------------------------------------------------------
echo ""
echo "============================================================"
if $STRICT; then
    TOTAL=$((ERRORS + WARNINGS))
else
    TOTAL=$ERRORS
fi

if [[ $TOTAL -gt 0 ]]; then
    echo -e "  ${RED}FAILED${RST}: $ERRORS error(s), $WARNINGS warning(s)"
    if $STRICT; then
        echo "  (strict mode: warnings count as failures)"
    fi
    echo ""
    echo "  Fix the issues above before running docker compose up."
    echo "============================================================"
    exit 1
else
    echo -e "  ${GRN}PASSED${RST}: 0 errors, $WARNINGS warning(s)"
    echo ""
    echo "  Your environment looks good.  Run: docker compose up -d"
    echo "============================================================"
    exit 0
fi
