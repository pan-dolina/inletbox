# inletbox-rsync — read-only rsync over SSH for the files in inletbox (docs/downloading.md).
# It mounts only the export tree: no database, no configuration, nothing writable but its host key.
FROM alpine:3.22
# uid 1000 is the user the inletbox image runs as: the tree is readable to it alone.
# '*' rather than '!' in the password field: no password works, but the account is not locked,
# which sshd would take as a refusal of keys as well.
RUN apk add --no-cache openssh-server rsync tini \
 && adduser -D -u 1000 -h /home/inletbox -s /bin/sh inletbox \
 && sed -i 's/^inletbox:[^:]*:/inletbox:*:/' /etc/shadow \
 && install -d -o inletbox -g inletbox -m 700 /hostkey \
 && install -d /export /config
COPY sshd_config /etc/inletbox-rsync/sshd_config
COPY entrypoint.sh serve.sh /usr/local/bin/
USER inletbox
VOLUME ["/hostkey"]
EXPOSE 2222
ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/entrypoint.sh"]
