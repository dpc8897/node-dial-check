FROM alpine:3.20 AS dl
RUN apk add --no-cache curl gzip
RUN curl -fsSL -o /tmp/core.gz https://github.com/MetaCubeX/mihomo/releases/download/v1.19.36/mihomo-linux-amd64-v1.19.36.gz && gzip -d /tmp/core.gz && mv /tmp/core /core && chmod +x /core
RUN curl -fsSL -o /tmp/caddy.tar.gz https://github.com/caddyserver/caddy/releases/download/v2.10.2/caddy_2.10.2_linux_amd64.tar.gz && tar -xzf /tmp/caddy.tar.gz -C /tmp caddy && mv /tmp/caddy /edge && chmod +x /edge
FROM alpine:3.20
RUN apk add --no-cache ca-certificates curl python3
COPY deploy/ /app/deploy/
COPY state.enc /app/state.enc
COPY --from=dl /core /usr/local/bin/core
COPY --from=dl /edge /usr/local/bin/edge
RUN chmod +x /app/deploy/start.sh
EXPOSE 8080
CMD ["/bin/sh","/app/deploy/start.sh"]
