#!/usr/bin/env bash
# Obtain the trusted certificate on the dedicated CloudDR instance before serving the app.
set -euo pipefail

if [[ $EUID != 0 || $# != 1 ]] || ! python3 -c 'import ipaddress,sys; ip=ipaddress.IPv4Address(sys.argv[1]); sys.exit(not (ip.is_global and not ip.is_multicast and not ip.is_reserved))' "$1"; then
    echo "Usage: sudo bash bootstrap-ip-tls.sh ELASTIC_IPV4" >&2
    exit 2
fi
address=$1
here=$(dirname -- "$(realpath -- "$0")")
. /etc/os-release
[[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || exit 1

install -d -m 0755 /var/lib/clouddr-acme/.well-known/acme-challenge
mask_marker=/var/lib/clouddr-acme/.nginx-masked-by-cloud-dr
install -d -m 0755 /etc/nginx/sites-available /etc/nginx/sites-enabled
sed "s/__CLOUDDR_HOST__/$address/g" "$here/clouddr.acme.conf.in" >/etc/nginx/sites-available/clouddr-acme
if ! command -v nginx >/dev/null; then
    # Block the distro default server before opening the dedicated ACME site.
    systemctl mask nginx.service
    install -m 0600 /dev/null "$mask_marker"
    test ! -e /etc/apt/sources.list.d/ubuntu.sources || sed -i 's@http://@https://@g' /etc/apt/sources.list.d/ubuntu.sources
    apt-get update
    DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends nginx ca-certificates snapd
fi
if [[ $(readlink /etc/nginx/sites-enabled/default 2>/dev/null || true) == /etc/nginx/sites-available/default ]]; then
    unlink /etc/nginx/sites-enabled/default
fi
ln -sfn /etc/nginx/sites-available/clouddr-acme /etc/nginx/sites-enabled/clouddr-acme
nginx -t
if [[ -f $mask_marker ]]; then
    systemctl unmask nginx.service
    rm -- "$mask_marker"
fi
systemctl enable --now nginx.service
systemctl reload nginx.service

if [[ ! -x /snap/bin/certbot ]]; then
    snap install certbot --classic
fi
certbot=/snap/bin/certbot
version=$($certbot --version | awk '{print $2}')
if ! dpkg --compare-versions "$version" ge 5.4; then
    echo "Certbot 5.4 or later is required for IP webroot validation" >&2
    exit 1
fi

lineage=/etc/letsencrypt/live/clouddr-ip
install -d -m 0755 /etc/letsencrypt/renewal-hooks/deploy
cat > /etc/letsencrypt/renewal-hooks/deploy/50-clouddr-nginx <<'SH'
#!/bin/sh
set -eu
[ "${RENEWED_LINEAGE:-}" = /etc/letsencrypt/live/clouddr-ip ] || exit 0
/usr/sbin/nginx -t
/usr/bin/systemctl reload nginx.service
SH
chmod 0755 /etc/letsencrypt/renewal-hooks/deploy/50-clouddr-nginx

request=(certonly --non-interactive --agree-tos --register-unsafely-without-email --preferred-profile shortlived
         --webroot --webroot-path /var/lib/clouddr-acme --ip-address "$address" --cert-name clouddr-ip)
if [[ ! -e $lineage/cert.pem ]]; then
    "$certbot" "${request[@]}" --dry-run
fi
"$certbot" "${request[@]}" --keep-until-expiring
openssl verify -verify_ip "$address" -CAfile /etc/ssl/certs/ca-certificates.crt -untrusted "$lineage/chain.pem" "$lineage/cert.pem"
openssl x509 -in "$lineage/cert.pem" -noout -dates -ext subjectAltName -checkend 86400
systemctl is-enabled snap.certbot.renew.timer
systemctl is-active snap.certbot.renew.timer
