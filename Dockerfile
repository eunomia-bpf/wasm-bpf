# The binary is built on the ubuntu-24.04 runner (see
# .github/workflows/release-container.yml) and needs its glibc (2.38+).
FROM ubuntu:24.04
RUN apt-get update \
    && apt-get install -y --no-install-recommends libelf1t64 zlib1g \
    && rm -rf /var/lib/apt/lists/*

COPY ./runtime/target/release/wasm-bpf /root/wasm-bpf

WORKDIR /root

ENTRYPOINT ["./wasm-bpf"]
