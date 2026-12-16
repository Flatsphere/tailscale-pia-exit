FROM tailscale/tailscale:stable AS tailscale
FROM thrnz/docker-wireguard-pia:latest

# Retain thrnz's patched wg-quick across Alpine security upgrades. An optional
# build-only CA bundle supports TLS-inspecting build environments.
RUN --mount=type=secret,id=build_ca,target=/run/build-ca \
    export SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt && \
    if [ -f /run/build-ca ]; then export SSL_CERT_FILE=/run/build-ca; fi && \
    sha256sum /usr/bin/wg-quick > /tmp/quick.sha && \
    apk upgrade --no-cache --ignore wireguard-tools wireguard-tools-wg wireguard-tools-wg-quick && \
    apk add --no-cache nftables python3 && \
    sha256sum -c /tmp/quick.sha && \
    grep -q ALLOW_MISSING_IPTABLES_RULES /usr/bin/wg-quick && \
    test -x /scripts/pia-auth.sh && test -x /scripts/wg-gen.sh && \
    curl --help all | grep -q -- --doh-url

COPY --from=tailscale /usr/local/bin/tailscaled /usr/local/bin/tailscaled
COPY --from=tailscale /usr/local/bin/tailscale /usr/local/bin/tailscale
COPY *.py /opt/
VOLUME /var/lib/tailscale
HEALTHCHECK --interval=30s --timeout=15s --start-period=90s --retries=3 CMD ["python3", "/opt/manager.py", "health"]
ENTRYPOINT ["/sbin/tini", "--", "python3", "-u", "/opt/manager.py"]
