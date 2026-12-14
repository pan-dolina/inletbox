#!/bin/sh
# Turns /config/keys ("<inletbox account> <ssh public key>" per line) into authorized_keys
# and keeps it current, so adding or removing a person needs no restart.
set -eu
umask 077
KEYS=/config/keys
OUT=/tmp/authorized_keys

build() {
  n=0
  : > "$OUT.new"
  while read -r account type key _comment || [ -n "${account:-}" ]; do
    n=$((n + 1))
    case "$account" in ''|'#'*) account=''; continue ;; esac
    # Everything that reaches authorized_keys is checked: a stray quote would change its meaning.
    if ! printf '%s' "$account" | grep -Eqx '[A-Za-z0-9_@-][A-Za-z0-9._@-]{1,63}' ||
       ! printf '%s' "$type" | grep -Eqx '(sk-)?(ssh-ed25519|ecdsa-sha2-nistp(256|384|521))(@openssh\.com)?|ssh-rsa' ||
       ! printf '%s' "$key" | grep -Eqx '[A-Za-z0-9+/]+={0,3}'; then
      echo "keys: line $n ignored (expected: <account> <ssh public key>)"
      account=''; continue
    fi
    echo "restrict,command=\"/usr/local/bin/serve.sh $account\" $type $key $account" >> "$OUT.new"
    account=''
  done < "$KEYS"
  mv "$OUT.new" "$OUT"
  echo "keys: $(wc -l < "$OUT") loaded"
}

[ -f "$KEYS" ] || { echo "missing $KEYS: create it from rsync/config/keys.example"; exit 1; }
[ -f /hostkey/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -N '' -C inletbox-rsync -f /hostkey/ssh_host_ed25519_key
echo "host key: $(ssh-keygen -lf /hostkey/ssh_host_ed25519_key.pub)"
build
(
  seen=$(cksum < "$KEYS")
  while sleep 10; do
    # An unreadable file (being replaced) changes nothing; the next round sees it again.
    current=$(cksum < "$KEYS" 2>/dev/null) || continue
    [ "$current" = "$seen" ] && continue
    seen=$current
    build
  done
) &
exec /usr/sbin/sshd -D -e -f /etc/inletbox-rsync/sshd_config
