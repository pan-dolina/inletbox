#!/bin/sh
# The only thing a key can run: a read-only rsync daemon confined to one account's directory.
# What the client asked to execute (SSH_ORIGINAL_COMMAND) is deliberately not looked at.
set -eu
account=$1
dir=/export/$account
if [ ! -d "$dir" ]; then
  echo "inletbox: no files available for this key" >&2
  exit 1
fi
conf=$(mktemp /tmp/rsyncd.XXXXXX)
cat > "$conf" <<CONF
use chroot = no
read only = yes
log file = /proc/1/fd/1
transfer logging = yes
log format = $account %o %b/%l %f
max verbosity = 1
[cases]
path = $dir
comment = inletbox files of $account
CONF
# rsync has the file open once it starts; nothing is left behind even if the connection drops.
(sleep 5; rm -f "$conf") >/dev/null 2>&1 </dev/null &
exec rsync --server --daemon --config="$conf" .
