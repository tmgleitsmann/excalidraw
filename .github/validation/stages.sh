#!/bin/sh
# Immutable container entry point. stdin is a tar of verified regular blobs.
set -eu
test "$#" -eq 2
umask 077
export HOME=/work/home PATH=/usr/local/bin:/usr/bin:/bin CI=true HUSKY=0
unset NODE_OPTIONS BASH_ENV ENV
/usr/local/bin/node /opt/validate/isolation.mjs
mkdir -p "$HOME" /work/src /work/store
cd /work/src
tar --extract --file=- --no-same-owner --no-same-permissions
sha256sum --check --status /opt/validate/trusted-manifests.sha256
cp -R /opt/validate/store/. /work/store/
mkdir -p "$HOME/.cache/pnpm"
cp -R /opt/validate/policy/. "$HOME/.cache/pnpm/"
exec /usr/local/bin/node /opt/validate/stages.mjs "$1" "$2"
