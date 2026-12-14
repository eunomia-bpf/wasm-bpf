## Docker image

build the docker images

```sh
make build-rust
docker build -t ghcr.io/eunomia-bpf/wasm-bpf:latest .
```

The image copies the `wasm-bpf` binary built on the host into an `ubuntu:24.04` base, so build it on an x86-64 host whose glibc is not newer than Ubuntu 24.04's (2.39).

The published image `ghcr.io/eunomia-bpf/wasm-bpf` is built by [.github/workflows/release-container.yml](../.github/workflows/release-container.yml): every push to `main` updates `:latest`, and a `v*` tag (for example `v0.2.0`) also publishes `:0.2.0` and `:0.2`.

```sh
wget https://eunomia-bpf.github.io/wasm-bpf/examples/bootstrap/bootstrap.wasm
docker run --rm -it --privileged \
  -v $(pwd):/examples \
  -v /sys/kernel/debug:/sys/kernel/debug:ro \
  -v /sys/fs/cgroup:/sys/fs/cgroup:ro \
  ghcr.io/eunomia-bpf/wasm-bpf:latest /examples/bootstrap.wasm
```
