# Local ocserv test server for MultiVPN Manager (test use only; never for real VPNs).
FROM debian:bookworm-slim
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      ocserv gnutls-bin dnsmasq iproute2 python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 443/tcp 443/udp
ENTRYPOINT ["/entrypoint.sh"]
