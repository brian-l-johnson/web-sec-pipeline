FROM ghcr.io/zaproxy/zaproxy:2.17.1@sha256:d0fa70b1d435b883ed66ab97f8b50a5406dc75e9fbaeef80a8884293c8f9437c

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# 8080 = HTTP proxy port (route browser/httpx traffic through ZAP)
# 8090 = ZAP REST API port
EXPOSE 8080 8090

ENTRYPOINT ["/entrypoint.sh"]
