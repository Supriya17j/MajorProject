#!/usr/bin/env bash
# Mount exactly the approved attached Nitro EBS volume. Runs only on the approved host.
set -euo pipefail

if [[ $EUID != 0 || $# -lt 2 || $# -gt 3 || ! $2 =~ ^vol-[0-9a-f]{17}$ ||
      ( $# == 3 && $3 != --initialize-empty ) ]]; then
    echo "Usage: sudo bash mount-data.sh /dev/nvmeXn1 vol-<id> [--initialize-empty]" >&2
    exit 2
fi

device=$(readlink -f -- "$1")
volume=$2
mountpoint=/var/lib/clouddr
[[ -b $device && $(lsblk -dn -o TYPE "$device") == disk ]] || { echo "Expected one attached disk" >&2; exit 1; }
[[ $(lsblk -dn -o SERIAL "$device" | tr -d ' ') == "${volume/-/}" ]] || { echo "Volume serial mismatch" >&2; exit 1; }
[[ $(lsblk -n -o NAME "$device" | wc -l) -eq 1 ]] || { echo "Partitioned device refused" >&2; exit 1; }

mounted=$(lsblk -dn -o MOUNTPOINT "$device")
[[ -z $mounted || $mounted == "$mountpoint" ]] || { echo "Volume mounted elsewhere" >&2; exit 1; }
filesystem=$(blkid -s TYPE -o value "$device" || true)
if [[ -z $filesystem ]]; then
    if [[ ${3:-} != --initialize-empty || -n $mounted || -n $(wipefs --noheadings "$device") ]]; then
        echo "Only an explicitly approved empty unsigned disk may be initialized" >&2
        exit 1
    fi
    mkfs.ext4 -L clouddr-data "$device"
elif [[ $filesystem != ext4 ]]; then
    echo "Existing non-ext4 filesystem refused" >&2
    exit 1
fi

uuid=$(blkid -s UUID -o value "$device")
[[ $uuid =~ ^[0-9a-fA-F-]{36}$ ]] || exit 1
install -d -m 0755 "$mountpoint"
if mountpoint -q "$mountpoint"; then
    [[ $(findmnt -n -o UUID --mountpoint "$mountpoint") == "$uuid" ]] || { echo "Unexpected mounted volume" >&2; exit 1; }
elif [[ -n $(ls -A "$mountpoint") ]]; then
    echo "Mount point is nonempty" >&2
    exit 1
fi
record=$(awk '$2=="/var/lib/clouddr" { print $1 }' /etc/fstab)
if [[ -n $record && $record != "UUID=$uuid" ]]; then
    echo "Existing fstab entry does not match" >&2
    exit 1
fi
if [[ -z $record ]]; then
    cp -a /etc/fstab "/etc/fstab.clouddr.$(date +%s)"
    printf 'UUID=%s %s ext4 defaults,nodev,nosuid,noexec 0 2\n' "$uuid" "$mountpoint" >> /etc/fstab
fi
systemctl daemon-reload
mountpoint -q "$mountpoint" || mount "$mountpoint"
