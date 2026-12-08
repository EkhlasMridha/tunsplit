#!/bin/sh
# Environment (set by docker-compose.yml):
#   NAME          label shown by the test web site
#   ROUTE_NET     network announced to clients, e.g. 10.210.0.0
#   POOL_NET      client address pool, e.g. 10.211.0.0
#   SITE_IP       web server inside ROUTE_NET
#   DNS_IP        DNS server inside ROUTE_NET (pushed to clients)
#   EXTRA_IP      web server OUTSIDE the announced routes (reachable only by DNS-derived routes)
#   DNS_RECORDS   dnsmasq address= lines, separated by spaces
#   VPN_USER / VPN_PASS  test login
set -eu
mkdir -p /etc/ocserv/pki && cd /etc/ocserv/pki
if [ ! -f server-cert.pem ]; then
  certtool --generate-privkey --outfile ca-key.pem >/dev/null 2>&1
  printf 'cn = "MultiVPN Test CA %s"\nca\ncert_signing_key\nexpiration_days = 3650\n' "$NAME" > ca.tmpl
  certtool --generate-self-signed --load-privkey ca-key.pem --template ca.tmpl --outfile ca-cert.pem >/dev/null 2>&1
  certtool --generate-privkey --outfile server-key.pem >/dev/null 2>&1
  printf 'cn = "localhost"\ndns_name = "localhost"\nip_address = "127.0.0.1"\ntls_www_server\nencryption_key\nsigning_key\nexpiration_days = 3650\n' > server.tmpl
  certtool --generate-certificate --load-privkey server-key.pem --load-ca-certificate ca-cert.pem \
    --load-ca-privkey ca-key.pem --template server.tmpl --outfile server-cert.pem >/dev/null 2>&1
fi
echo "PIN pin-sha256:$(certtool --key-id --hash=sha256 --infile server-cert.pem 2>/dev/null | head -1 | xxd -r -p 2>/dev/null | base64 || true)"
printf '%s\n' "$VPN_PASS" "$VPN_PASS" | ocpasswd -c /etc/ocserv/ocpasswd "$VPN_USER"

# Services reachable through the tunnel live on a dummy interface.
ip link add svc0 type dummy 2>/dev/null || true
ip link set svc0 up
for a in "$SITE_IP" "$DNS_IP" "$EXTRA_IP"; do ip addr add "$a/32" dev svc0 2>/dev/null || true; done

mkdir -p /srv/site
printf 'MultiVPN test site %s (%s)\n' "$NAME" "$SITE_IP" > /srv/site/index.html
( cd /srv/site && python3 -m http.server 80 --bind "$SITE_IP" >/dev/null 2>&1 & )
mkdir -p /srv/extra
printf 'MultiVPN test site %s extra (%s)\n' "$NAME" "$EXTRA_IP" > /srv/extra/index.html
( cd /srv/extra && python3 -m http.server 80 --bind "$EXTRA_IP" >/dev/null 2>&1 & )

: > /etc/dnsmasq.d/test.conf
for r in $DNS_RECORDS; do echo "address=$r" >> /etc/dnsmasq.d/test.conf; done
dnsmasq --no-resolv --no-hosts --listen-address="$DNS_IP" --bind-interfaces \
        --conf-file=/etc/dnsmasq.d/test.conf --local-ttl=120 --log-queries --log-facility=-  &

cat > /etc/ocserv/ocserv.conf <<CONF
auth = "plain[passwd=/etc/ocserv/ocpasswd]"
tcp-port = 443
udp-port = 443
socket-file = /run/ocserv-socket
server-cert = /etc/ocserv/pki/server-cert.pem
server-key = /etc/ocserv/pki/server-key.pem
isolate-workers = false
max-clients = 16
max-same-clients = 4
keepalive = 300
dpd = 60
mobile-dpd = 300
try-mtu-discovery = false
tls-priorities = "NORMAL:%SERVER_PRECEDENCE"
auth-timeout = 240
cookie-timeout = 300
deny-roaming = false
rekey-time = 172800
rekey-method = ssl
use-occtl = true
pid-file = /run/ocserv.pid
device = vpns
predictable-ips = true
ipv4-network = $POOL_NET
ipv4-netmask = 255.255.255.0
dns = $DNS_IP
route = $ROUTE_NET/255.255.255.0
ping-leases = false
cisco-client-compat = true
dtls-legacy = true
CONF
exec ocserv --foreground --config /etc/ocserv/ocserv.conf
