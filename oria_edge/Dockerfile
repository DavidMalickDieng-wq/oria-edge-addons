# Pinned by digest (supply-chain: the boxes build from THIS exact base only).
ARG BUILD_FROM=ghcr.io/home-assistant/amd64-base:3.19@sha256:064e13687f5d2b839c2f7304ae57c71fed4d60f5311e8c8b11ae75fa32c11c6f
FROM ${BUILD_FROM}

RUN apk add --no-cache python3 py3-pip ca-certificates && \
    pip3 install --no-cache-dir --break-system-packages \
        paho-mqtt cryptography requests websocket-client

COPY run.sh /
COPY app /app
WORKDIR /app
# Belt and braces against Windows CRLF checkouts (the s6 init would otherwise
# fail with "/run.sh: not found"): strip any \r + force the exec bit.
RUN sed -i 's/\r$//' /run.sh && chmod a+x /run.sh && head -1 /run.sh | od -c | head -2

CMD ["/run.sh"]
