#!/bin/sh
# Get a certificate from CertSilo and apply it; see docs/deploy.md.
#
#   certsilo-pull                 download it; run this every hour
#   certsilo-pull receive <file>  take it from CertSilo over SSH: the forced command of its key.
#                                 <file> has the settings; URL and TOKEN_FILE are not needed
#
# Settings (environment):
#   CERTSILO_URL         https://certsilo.example.com
#   CERTSILO_TOKEN_FILE  file with the deploy token, readable only by this user
#   CERTSILO_DIR         where the files go: <dir>/current/fullchain.pem and privkey.pem
#   CERTSILO_DOMAIN      optional: the certificate must be valid for this host name
#   CERTSILO_RELOAD      optional: command that checks and reloads the service. If it fails,
#                        the previous certificate is put back
#
# Nothing changes unless a complete, matching and valid certificate has arrived.
set -eu
umask 077
export LC_ALL=C

log() { echo "certsilo-pull: $*" >&2; }
die() { log "$*"; exit 1; }

# Only answers to CertSilo go to the real output, not those of other commands.
exec 3>&1 1>&2

mode=${1:-pull}
case $mode in
pull)
    : "${CERTSILO_URL:?}" "${CERTSILO_TOKEN_FILE:?}"
    case $CERTSILO_URL in https://*) ;; *) die "CERTSILO_URL must start with https://" ;; esac
    token=$(cat "$CERTSILO_TOKEN_FILE") || die "cannot read $CERTSILO_TOKEN_FILE"
    # Also keeps quotes and line breaks out of the curl configuration below.
    case $token in '' | *[!A-Za-z0-9_-]*) die "$CERTSILO_TOKEN_FILE must only contain the token" ;; esac
    wait=0
    ;;
receive)
    # What the client asked for is only compared, never executed.
    request=${SSH_ORIGINAL_COMMAND:-}
    case $request in check | apply) ;; *) die "only accepts requests from CertSilo" ;; esac
    case ${2:-} in /*) ;; *) die "needs the absolute path of the settings" ;; esac
    [ -r "$2" ] || die "cannot read $2"
    set -a
    # shellcheck source=/dev/null
    . "$2"
    set +a
    wait=30
    ;;
*) die "unknown mode $mode" ;;
esac
: "${CERTSILO_DIR:?}"

mkdir -p "$CERTSILO_DIR/versions"
cd "$CERTSILO_DIR"
exec 9>lock
# Not "flock -w": BusyBox (Alpine) does not have it.
until flock -n 9; do
    [ $? -eq 1 ] || die "flock failed"
    [ "$wait" -gt 0 ] || die "already running"
    wait=$((wait - 1))
    sleep 1
done
rm -rf tmp # left by an interrupted run
mkdir tmp
trap 'rm -rf tmp' EXIT
trap 'exit 1' HUP INT TERM

fingerprint() {
    openssl x509 -in "$1" -noout -fingerprint -sha256 | sed 's/^.*=//; s/://g' | tr A-F a-f
}

# Point "current" to a version, in one step; without a version, remove it.
switch() {
    if [ -n "$1" ]; then
        rm -f tmp/link
        ln -s "versions/$1" tmp/link
        mv -T tmp/link current
    else
        rm -f current
    fi
}

# "applied" is written after the reload. If an earlier run was interrupted before that, go back,
# so that CertSilo is not told that the service uses a certificate it may not have loaded.
applied=
[ ! -f applied ] || applied=$(cat applied)
[ -n "$applied" ] && [ -f "versions/$applied/fullchain.pem" ] || applied=
[ "$(readlink current || true)" = "${applied:+versions/$applied}" ] || switch "$applied"

if [ "$mode" = receive ]; then
    if [ "$request" = check ]; then
        echo "$applied" >&3
        exit 0
    fi
    head -c 1048577 >tmp/response
    [ "$(wc -c <tmp/response)" -le 1048576 ] || die "received too much data"
else
    # The token is passed through stdin: arguments are visible to all users.
    code=$(
        printf 'header = "Authorization: Bearer %s"\n' "$token" |
            curl --config - --silent --show-error --proto '=https' --max-time 60 \
                --max-filesize 1048576 --header "If-None-Match: \"$applied\"" \
                --output tmp/response --write-out '%{http_code}' \
                "${CERTSILO_URL%/}/api/deploy/certificate"
    ) || die "download failed; the current certificate stays in use"
    case $code in
    200) ;;
    304) exit 0 ;;
    *) die "CertSilo answered $code: $(head -c 300 tmp/response 2>/dev/null | tr -cd '[:print:]')" ;;
    esac
fi

mkdir tmp/new
awk '/^-----BEGIN CERTIFICATE-----/,/^-----END CERTIFICATE-----/' tmp/response >tmp/new/fullchain.pem
awk '/^-----BEGIN .*PRIVATE KEY-----/,/^-----END .*PRIVATE KEY-----/' tmp/response >tmp/new/privkey.pem
cert_key=$(openssl x509 -in tmp/new/fullchain.pem -noout -pubkey) || die "not a valid certificate"
private_key=$(openssl pkey -in tmp/new/privkey.pem -pubout) || die "not a valid private key"
[ "$cert_key" = "$private_key" ] || die "certificate and private key do not match"
openssl x509 -in tmp/new/fullchain.pem -noout -checkend 0 >/dev/null || die "certificate has expired"
if [ -n "${CERTSILO_DOMAIN:-}" ]; then
    openssl x509 -in tmp/new/fullchain.pem -noout -checkhost "$CERTSILO_DOMAIN" |
        grep -q 'does match certificate' || die "certificate is not valid for $CERTSILO_DOMAIN"
fi

new=$(fingerprint tmp/new/fullchain.pem)
[ "${#new}" -eq 64 ] || die "cannot read the fingerprint of the certificate"
if [ "$new" != "$applied" ]; then
    rm -rf "versions/$new"
    mv tmp/new "versions/$new"
fi
switch "$new"
# Not quoted: the setting may have arguments.
if [ -n "${CERTSILO_RELOAD:-}" ] && ! $CERTSILO_RELOAD </dev/null 3>&- 9>&-; then
    switch "$applied"
    # Do not leave a private key behind that is not in use.
    [ "$new" = "$applied" ] || rm -rf "versions/$new"
    # It may have failed halfway.
    [ -z "$applied" ] || $CERTSILO_RELOAD </dev/null 3>&- 9>&- || log "the reload with the previous certificate failed too"
    die "reload failed; the previous certificate was put back"
fi
echo "$new" >tmp/applied
mv tmp/applied applied
log "applied certificate $new"

# Keep the previous one, for going back by hand.
for version in versions/*; do
    case ${version#versions/} in "$new" | "$applied") ;; *) rm -rf "$version" ;; esac
done
[ "$mode" = pull ] || echo "$new" >&3
