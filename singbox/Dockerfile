FROM alpine:3.24
ARG TARGETARCH
ARG TARGETVARIANT
ARG SINGBOX_VERSION=
RUN set -ex \
    && apk add --no-cache curl ca-certificates tzdata nftables \
    && case "${TARGETARCH}${TARGETVARIANT}" in \
         amd64)   arch="amd64" ;; \
         arm64)   arch="arm64" ;; \
         armv7)   arch="armv7" ;; \
         arm)     arch="armv7" ;; \
         386)     arch="386" ;; \
         riscv64) arch="riscv64" ;; \
         *) echo "unsupported arch: ${TARGETARCH}${TARGETVARIANT}" >&2; exit 1 ;; \
       esac \
    && ver="${SINGBOX_VERSION#v}" \
    && if [ -z "$ver" ]; then \
         url="$(curl -fsSLI -o /dev/null -w '%{url_effective}' https://github.com/Leadaxe/sing-box-lx/releases/latest)"; \
         ver="${url##*/tag/v}"; \
       fi \
    && mkdir -p /tmp/sb \
    && curl -fsSL "https://github.com/Leadaxe/sing-box-lx/releases/download/v${ver}/sing-box-${ver}-linux-${arch}.tar.gz" \
       | tar -xz -C /tmp/sb --strip-components=1 \
    && mv /tmp/sb/sing-box /usr/local/bin/sing-box \
    && chmod +x /usr/local/bin/sing-box \
    && rm -rf /tmp/sb \
    && apk del curl
ENTRYPOINT ["sing-box"]
