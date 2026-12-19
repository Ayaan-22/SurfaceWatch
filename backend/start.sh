#!/bin/sh
set -eu

PORT="${PORT:-8000}"
export PORT

# Render services and their databases can briefly be unavailable during a
# restart. Keep startup bounded and leave a clear failure in the service logs.
attempt=1
max_attempts=5
until alembic upgrade head; do
    if [ "$attempt" -ge "$max_attempts" ]; then
        echo "Database migrations failed after ${attempt} attempts; refusing to start API." >&2
        exit 1
    fi
    delay=$((attempt * 2))
    echo "Database migration attempt ${attempt}/${max_attempts} failed; retrying in ${delay}s." >&2
    sleep "$delay"
    attempt=$((attempt + 1))
done

exec uvicorn app.main:app \
    --host 0.0.0.0 \
    --port "$PORT" \
    --no-proxy-headers \
    --timeout-keep-alive 5 \
    --timeout-graceful-shutdown 25
