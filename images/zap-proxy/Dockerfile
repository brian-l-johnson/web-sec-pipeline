FROM ghcr.io/zaproxy/zaproxy:2.17.0@sha256:9624669db72f54d86c4b46a7064518bd9bf79d8c61a4c31befa9923489f328af

COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh

# 8080 = HTTP proxy port (route browser/httpx traffic through ZAP)
# 8090 = ZAP REST API port
EXPOSE 8080 8090

ENTRYPOINT ["/entrypoint.sh"]
