#![no_main]

mod wit_binding {
    wit_bindgen::generate!("import");
}
use std::slice;
#[cfg(not(feature = "wasmtime"))]
use wasm_bpf_binding::binding as binding;
#[cfg(feature = "wasmtime")]
use wit_binding as binding;
#[export_name = "__main_argc_argv"]
fn main(_env_json: u32, _str_len: i32) -> i32 {
    // embed and open the bpf object
    let bpf_object = include_bytes!("../bootstrap.bpf.o");
    // load the object
    let obj_ptr =
        binding::wasm_load_bpf_object(bpf_object.as_ptr() as u32, bpf_object.len() as i32);
    if obj_ptr == 0 {
        println!("Failed to load bpf object");
        return 1;
    }
    // attach bpf program to func
    let attach_result = binding::wasm_attach_bpf_program(
        obj_ptr,
        "handle_exec\0".as_ptr() as u32,
        "\0".as_ptr() as u32,
    );
    if attach_result < 0 {
        println!("Attach handle_exit failed: {}", attach_result);
        return 1;
    }
    // attach bpf program to func
    let attach_result = binding::wasm_attach_bpf_program(
        obj_ptr,
        "handle_exit\0".as_ptr() as u32,
        "\0".as_ptr() as u32,
    );
    if attach_result < 0 {
        println!("Attach handle_exit failed: {}", attach_result);
        return 1;
    }
    // get the map fd for ring buffer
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
}

/// `struct event` from `bootstrap.h`, generated from the BTF of
/// `btf/event-def.bpf.o` by rust-struct-bindgen: `event::from_bytes` reads the
/// packed C layout, and the `char` arrays come back as `String`s.
mod binding_event {
    rust_struct_bindgen_proc_macro::btf_struct_bindgen_with_elf!("btf/event-def.bpf.o");
}
use binding_event::event as Event;

/// handle ring buffer events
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
        if event.f_duration_ns != 0 {
            print!(" ({}ms)", event.f_duration_ns / 1000000);
        }
        println!();
    } else {
        println!(
            "{:<8} {:<5} {:<16} {:<7} {:<7} {}",
            "TIME", "EXEC", event.f_comm, event.f_pid, event.f_ppid, event.f_filename
        );
    }
    0
}
