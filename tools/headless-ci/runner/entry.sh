#!/bin/sh
set -eu

[ "$(/bin/proc-guard /opt/droid --version </dev/null)" = '1.29.0' ] && [ -S /control/proxy.sock ] || exit 1
/bin/socat TCP4-LISTEN:3128,bind=127.0.0.1,reuseaddr,fork UNIX-CONNECT:/control/proxy.sock </dev/null &
export HTTPS_PROXY=http://127.0.0.1:3128
# A real TLS connection (not a DNS lookup) must work through the proxy.
upstream=$(/bin/curl -q -sS --retry 3 --retry-connrefused --retry-delay 1 --max-time 5 \
  --proxy "$HTTPS_PROXY" --output /dev/null -w '%{http_connect}:%{http_code}:%{ssl_verify_result}' "https://$2/" </dev/null) || exit 1
case "$upstream" in 200:[234][0-9][0-9]:0) ;; *) exit 1 ;; esac
status=$(/bin/curl -q -s --max-time 4 --proxy "$HTTPS_PROXY" -o /dev/null \
  -w '%{http_connect}' https://example.org/ </dev/null || :)
[ "$status" = 403 ] || exit 1
# No key in argv, a mounted file, /proc, or a probe process environment.
IFS= read -r FACTORY_API_KEY
[ -n "$FACTORY_API_KEY" ] || exit 1
export FACTORY_API_KEY
exec /bin/proc-guard /opt/droid exec --cwd /evidence --settings /control/settings.json \
  --disable-builtin-skills --only-tools Read --model "$1" --reasoning-effort "$3" \
  -o json -f /control/diagnose.txt </dev/null
