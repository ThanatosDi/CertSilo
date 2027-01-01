#!/usr/bin/env bash
# Start compose.yml with the image in CERTSILO_IMAGE, in a separate project, and check that it
# works. Port 8080 must be free.
set -euo pipefail

: "${CERTSILO_IMAGE:?}"
# Special characters on purpose: they must survive compose.yml, the Redis configuration and the URLs.
special='a@b"c\d/e:f %40#?$x'
# Looked for in the output below. Has no special characters, so it is also found in an encoded URL.
marker=$(od -An -N8 -tx1 /dev/urandom | tr -d ' \n')
export CERTSILO_ENCRYPTION_KEY="$marker-1 $special"
export POSTGRES_PASSWORD="$marker-2 $special"
export REDIS_PASSWORD="$marker-3 $special"

work=$(mktemp -d)
printf 'services: {db: {volumes: !override [pg:/var/lib/postgresql/data]}}\nvolumes: {pg: }\n' \
  >"$work/volumes.yml"
compose=(docker compose --env-file /dev/null -p certsilo-smoke -f compose.yml -f "$work/volumes.yml")

finish() {
  status=$?
  [ "$status" -eq 0 ] || "${compose[@]}" logs --tail 100 || true
  "${compose[@]}" down -v || true
  rm -r "$work"
  [ "$status" -eq 0 ] && echo "smoke test passed" || echo "smoke test FAILED"
}
trap finish EXIT

"${compose[@]}" up -d --wait --wait-timeout 120
curl -fsS http://127.0.0.1:8080/api/health
curl -fsS http://127.0.0.1:8080/ | grep -q '<div id="app">'

echo "user-$marker" |
  "${compose[@]}" exec -T certsilo certsilo user create smoke --password-stdin
"${compose[@]}" exec -T certsilo lego --version
"${compose[@]}" exec -T certsilo grep . /app/VERSION

# The workers start after the API: give them some time.
for _ in $(seq 10); do
  nodes=$("${compose[@]}" exec -T certsilo celery -A certsilo.worker.celery_app inspect ping || true)
  echo "$nodes"
  if grep -q "celery@" <<<"$nodes" && grep -q "deploy@" <<<"$nodes"; then
    worker=ok
    break
  fi
  sleep 2
done
[ "${worker:-}" = ok ]

"${compose[@]}" exec -T redis redis-cli ping | grep -q NOAUTH

# None of the secrets may be visible from outside the containers.
{
  "${compose[@]}" config
  "${compose[@]}" ps -q | xargs docker inspect
  "${compose[@]}" logs
} >"$work/output"
if grep -qF "$marker" "$work/output"; then
  echo "a secret is visible in the configuration or the logs" >&2
  exit 1
fi
