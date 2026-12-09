#!/usr/bin/env bash
# Create and verify a release on an authorized, dedicated Ubuntu 24.04 amd64 host.
# Supply a verified git archive extracted into a trusted source directory.
set -euo pipefail

if [[ $EUID != 0 || $# != 3 || ! $2 =~ ^[0-9a-f]{40}$ ]] ||
   ! python3 -c 'import ipaddress,sys; ip=ipaddress.IPv4Address(sys.argv[1]); sys.exit(not (ip.is_global and not ip.is_multicast and not ip.is_reserved))' "$3"; then
    echo "Usage: sudo bash install-release.sh SOURCE_DIRECTORY FULL_COMMIT_SHA ELASTIC_IPV4" >&2
    exit 2
fi
source_dir=$(realpath -- "$1")
revision=$2
hostname=$3
host_files=$source_dir/deployment/host
release=/opt/clouddr/releases/$revision
target=/var/lib/clouddr
lineage=/etc/letsencrypt/live/clouddr-ip
[[ -f $source_dir/clouddr/web.py && -f $source_dir/requirements-lock.txt &&
   -f $host_files/clouddr.service && -f $host_files/clouddr.nginx.conf.in ]] || exit 1
# Requiring a mounted EBS volume prevents writing service state to ephemeral storage.
mountpoint -q "$target" || { echo "Mount the approved data EBS first" >&2; exit 1; }
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 && $(uname -m) == x86_64 ]] || exit 1

getent passwd clouddr >/dev/null ||
    useradd --system --user-group --home-dir /var/lib/clouddr --shell /usr/sbin/nologin clouddr
install -d -m 0700 -o clouddr -g clouddr "$target/runtime"
install -d -m 0750 -o root -g clouddr /etc/clouddr
[[ -f /etc/clouddr/clouddr.env && ! -L /etc/clouddr/clouddr.env &&
   -r $lineage/fullchain.pem && -r $lineage/privkey.pem &&
   -L /etc/nginx/sites-enabled/clouddr-acme ]] || {
    echo "Install the reviewed environment and run bootstrap-ip-tls.sh first" >&2; exit 1;
}
chown root:clouddr /etc/clouddr/clouddr.env
chmod 0640 /etc/clouddr/clouddr.env
grep -Fx "CLOUDDR_HOSTS=$hostname" /etc/clouddr/clouddr.env >/dev/null
for setting in CLOUDDR_REQUIRE_HTTPS=1 CLOUDDR_SECURE_COOKIE=1 CLOUDDR_MODE=local CLOUDDR_STORE=s3; do
    grep -Fx "$setting" /etc/clouddr/clouddr.env >/dev/null
done

# This security group permits outbound HTTPS. Use the official HTTPS Ubuntu mirrors.
test ! -e /etc/apt/sources.list.d/ubuntu.sources ||
    sed -i 's@http://@https://@g' /etc/apt/sources.list.d/ubuntu.sources
apt-get update
DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3.12-venv nginx ca-certificates openssl sqlite3
openssl verify -verify_ip "$hostname" -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted "$lineage/chain.pem" "$lineage/cert.pem"
openssl x509 -in "$lineage/cert.pem" -checkend 86400 -noout

install -d -m 0755 /opt/clouddr/releases
if [[ ! -e $release/.install-verified ]]; then
    [[ ! -e $release ]] || { echo "Incomplete release directory exists. Inspect it before retrying." >&2; exit 1; }
    install -d -m 0755 "$release"
    (
        # A provisioning umask of 077 must not prevent the service user from
        # traversing the root-owned, non-secret application and virtualenv.
        umask 022
        cp -R "$source_dir/clouddr" "$release/"
        install -m 0644 "$source_dir/requirements-lock.txt" "$release/requirements-lock.txt"
        python3.12 -m venv "$release/.venv"
        "$release/.venv/bin/python" -m pip --isolated install --only-binary=:all: -r "$release/requirements-lock.txt"
        "$release/.venv/bin/python" -m pip check
    )
    # A private archive can still contain 0700 package directories after copy.
    chgrp -hR clouddr "$release/clouddr" "$release/.venv"
    chmod -R g+rX "$release/clouddr" "$release/.venv"
    touch "$release/.install-verified"
fi

install -m 0644 "$host_files/clouddr.service" /etc/systemd/system/clouddr.service
sed "s/__CLOUDDR_HOST__/$hostname/g" "$host_files/clouddr.nginx.conf.in" >/etc/nginx/sites-available/clouddr
ln -sfn /etc/nginx/sites-available/clouddr /etc/nginx/sites-enabled/clouddr
if [[ $(readlink /etc/nginx/sites-enabled/default 2>/dev/null || true) == /etc/nginx/sites-available/default ]]; then
    unlink /etc/nginx/sites-enabled/default
fi
nginx -t
if [[ -L /opt/clouddr/current ]]; then
    echo "Release staged at $release. Stop and snapshot the application before switching."
else
    ln -s "$release" /opt/clouddr/current
    echo "First release linked. Initialize the runtime and create accounts before starting."
fi
systemctl daemon-reload
