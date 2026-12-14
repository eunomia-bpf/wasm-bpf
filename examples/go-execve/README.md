# go example of execve

## build

install go and tinygo:

```sh
	wget https://github.com/tinygo-org/tinygo/releases/download/v0.27.0/tinygo_0.27.0_amd64.deb
    sudo dpkg -i tinygo_0.27.0_amd64.deb
```

run make:

```
make
```

## event type

`comm_event.go` is generated from `struct comm_event` in `execve.h` by
[rust-struct-bindgen](https://github.com/eunomia-bpf/rust-struct-bindgen), and
`main.go` decodes each ring buffer record with `comm_event.FromBytes`. After
changing `execve.h`, regenerate it (needs `clang` and `rust-struct-bindgen-cli`
on `PATH`, or set `RUST_STRUCT_BINDGEN`):

```sh
make bindings
```
