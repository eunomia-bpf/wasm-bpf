# Example: Use Rust to write user-space program

## bootstrap

This example is similar to the [bootstrap](../bootstrap) example in C/C++, but written in rust.

Just run make to build the wasm binary:

```sh
make
```

## Details for how to create a rust wasm-bpf program

### Create a Rust project 
```console
rustup target add wasm32-wasip1
cargo new rust-helloworld
```

### Add `wasm-bpf-binding` as a dependency

```toml
wasm-bpf-binding = { path = "wasm-bpf-binding"}
```

This package provides bindings to functions that wasm-bpf exposed to guest programs.

### Add `wit-bindgen-guest-rust` as a dependency and patch it

```toml
[dependencies]
wit-bindgen-guest-rust = { git = "https://github.com/bytecodealliance/wit-bindgen", version = "0.3.0" }

[patch.crates-io]
wit-component = {git = "https://github.com/bytecodealliance/wasm-tools", version = "0.5.0", rev = "9640d187a73a516c42b532cf2a10ba5403df5946"}
wit-parser = {git = "https://github.com/bytecodealliance/wasm-tools", version = "0.5.0", rev = "9640d187a73a516c42b532cf2a10ba5403df5946"}
```

This package supports generating bindings for rust guest program with wit files. You don't have to run `wit-bindgen` manually.


### Generate the event struct binding with `rust-struct-bindgen`

The ring buffer carries `struct event` from [bootstrap.h](bootstrap.h). Instead of writing a `#[repr(C, packed)]` copy of it by hand, the example generates the Rust binding from the struct's BTF with [rust-struct-bindgen](https://github.com/eunomia-bpf/rust-struct-bindgen), so the Rust side always follows the C header.

1. Compile a small C file that references the struct, with BTF (`btf/event-def.c` is just `#include "../bootstrap.h"` and `struct event* ptr;`):

    ```sh
    clang -target bpf -g -c btf/event-def.c -o btf/event-def.bpf.o
    ```

    `make` does this for you (`make -C btf event-def.bpf.o`).

2. Add the proc-macro crate as a dependency:

    ```toml
    rust-struct-bindgen-proc-macro = { git = "https://github.com/eunomia-bpf/rust-struct-bindgen", rev = "b0870d552fab9376579bf7dae2f24ef242692b87" }
    ```

3. Generate the binding at compile time. The path is relative to the directory of `Cargo.toml`:

    ```rust
    mod binding_event {
        rust_struct_bindgen_proc_macro::btf_struct_bindgen_with_elf!("btf/event-def.bpf.o");
    }
    use binding_event::event as Event;
    ```

The generated `event` type has one public field per C field, prefixed with `f_` (`f_pid`, `f_comm`, ...), plus `event::from_bytes(&[u8])` and `event.to_bytes()`, which follow the C layout (including `packed`) recorded in BTF. `char` arrays are read as zero-terminated strings and come back as `String`, so the BPF program must leave a `0` in every `char` array it sends, including padding such as `pad0` (see [bootstrap.bpf.c](bootstrap.bpf.c)).

If you prefer to check the generated code in, the CLI writes the same code to a file: `rust-struct-bindgen-cli btf/event-def.bpf.o -f -o src/event.rs`.

### Host function bindings for `wasmtime` (optional)

The `wasmtime` feature imports the host functions through `wit-bindgen` and [wit/import.wit](wit/import.wit), which `make -C btf generate` regenerates from `btf/import.c` with `btf2wit` (`cargo install btf2wit`). The default build uses `wasm-bpf-binding` and does not need it.

### Add `#![no_main]` attribute for `main.rs` and modify the `main` function

To adapt `wasm-bpf`, the entry point for the wasm module we wrote should be a function called `__main_argc_argv` with signature `(u32,i32)->i32`.

So modify `main` function to:

```rust
#[export_name = "__main_argc_argv"]
fn main(_env_json: u32, _str_len: i32) -> i32 {

    return 0;
}
```

### Write your program to load the bpf program and attach it

Please refer to [src/main.rs](src/main.rs). All you need to do is similar to C, for example, load and attach the eBPF program:

```rust
    let obj_ptr =
        binding::wasm_load_bpf_object(bpf_object.as_ptr() as u32, bpf_object.len() as i32);
    if obj_ptr == 0 {
        println!("Failed to load bpf object");
        return 1;
    }
    let attach_result = binding::wasm_attach_bpf_program(
        obj_ptr,
        "handle_exec\0".as_ptr() as u32,
        "\0".as_ptr() as u32,
    );
    ...
```

polling ring buffer：

```rust
    let map_fd = binding::wasm_bpf_map_fd_by_name(obj_ptr, "rb\0".as_ptr() as u32);
    if map_fd < 0 {
        println!("Failed to get map fd: {}", map_fd);
        return 1;
    }
    // binding::wasm
    let buffer = [0u8; 256];
    loop {
        // polling the buffer
        binding::wasm_bpf_buffer_poll(
            obj_ptr,
            map_fd,
            handle_event as i32,
            0,
            buffer.as_ptr() as u32,
            buffer.len() as i32,
            100,
        );
    }
```
handle the event：

```rust
extern "C" fn handle_event(_ctx: u32, data: u32, data_sz: u32) -> i32 {
    let bytes = unsafe { slice::from_raw_parts(data as *const u8, data_sz as usize) };
    let event = match Event::from_bytes(bytes) {
        Ok(event) => event,
        Err(err) => {
            eprintln!("Failed to decode event: {}", err);
            return 0;
        }
    };
    if event.f_exit_event == 1 {
        print!(
            "{:<8} {:<5} {:<16} {:<7} {:<7} [{}]",
            "TIME", "EXIT", event.f_comm, event.f_pid, event.f_ppid, event.f_exit_code
        );
        ...
}
```

Compile and run with cargo：
```console
$ cargo build --target wasm32-wasip1
```
- Note: this will produce a wasm binary that can be used to run on the current wasm-bpf (using wasm-micro-runtime, which will put all imported functions at module `$root`) 
- We are trying `wasmtime`, use `cargo build --target wasm32-wasip1 --features wasmtime` to produce a binary that can be used under `wasmtime`, together with `wit-bindgen` (See [https://github.com/eunomia-bpf/wasmtime-test](https://github.com/eunomia-bpf/wasmtime-test) for details)


```console
$ sudo wasm-bpf ./target/wasm32-wasip1/debug/rust-helloworld.wasm
TIME     EXEC  sh               180245  33666   /bin/sh
TIME     EXEC  which            180246  180245  /usr/bin/which
TIME     EXIT  which            180246  180245  [0] (1ms)
TIME     EXIT  sh               180245  33666   [0] (3ms)
TIME     EXEC  sh               180247  33666   /bin/sh
TIME     EXEC  ps               180248  180247  /usr/bin/ps
TIME     EXIT  ps               180248  180247  [0] (23ms)
TIME     EXIT  sh               180247  33666   [0] (25ms)
TIME     EXEC  sh               180249  33666   /bin/sh
TIME     EXEC  cpuUsage.sh      180250  180249  /root/.vscode-server-insiders/bin/a7d49b0f35f50e460835a55d20a00a735d1665a3/out/vs/base/node/cpuUsage.sh
```


## Note

- Strings (e.g `&str`) are **NOT** zero-terminated. Be care when pass a pointer to foreign functions.
- Functions that be will be called by foreign code should have a signature `extern "C"` to ensure ABI.
