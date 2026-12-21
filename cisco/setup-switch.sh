#!/bin/bash
# setup-switch.sh config|probe - give a Catalyst its base config (base-config.txt) over its console cable.
# The cable plugs into some Linux machine reachable over SSH; this script copies console.py there and runs it.
#
# Environment (all required unless noted):
#   CONSOLE_SSH   user@host of the machine the console cable is plugged into
#   CONSOLE_DEV   device path or glob on it, e.g. '/dev/serial/by-id/usb-FTDI_*' (first match is used)
#   CONSOLE_SUDO  "sudo" if that user needs it to open the device (optional)
#   CISCO_USER, CISCO_PW   the local admin to create (and to log in with once it exists)
#   SW_HOST, SW_MGMT, SW_DATA   hostname, management (Gi0/0) and Vlan1 addresses, /24 (config only)
# "probe" only reads the switch's inventory. The switch must be fully booted, or the console shows boot messages.
set -euo pipefail
cd "$(dirname "$0")"
mode=${1:-}
case "$mode" in config|probe) ;; *) echo "usage: $0 config|probe" >&2; exit 2 ;; esac
: "${CONSOLE_SSH:?}" "${CONSOLE_DEV:?}" "${CISCO_USER:?}" "${CISCO_PW:?}"
if [ "$mode" = config ]; then : "${SW_HOST:?}" "${SW_MGMT:?}" "${SW_DATA:?}"; fi
scp -q console.py "$CONSOLE_SSH:/tmp/switch-console.py"
{
  printf '%s\n%s\n' "$CISCO_USER" "$CISCO_PW"
  if [ "$mode" = probe ]; then
    printf 'terminal length 0\nshow inventory | include PID\n'
  else
    sed -e "s/{HOST}/$SW_HOST/; s/{MGMT}/$SW_MGMT/; s/{DATA}/$SW_DATA/; s/{USER}/$CISCO_USER/" \
        -e "s/{PASSWORD}/$CISCO_PW/" base-config.txt
  fi
} | ssh "$CONSOLE_SSH" "dev=\$(ls $CONSOLE_DEV 2>/dev/null | head -1); [ -n \"\$dev\" ] || { echo 'no console device found' >&2; exit 3; }; ${CONSOLE_SUDO:-} python3 -I /tmp/switch-console.py \"\$dev\"; rc=\$?; rm -f /tmp/switch-console.py; exit \$rc"
