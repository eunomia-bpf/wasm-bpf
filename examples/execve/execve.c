#include <stdbool.h>
#include <stdio.h>
#include "execve.skel.h"
#include "libbpf-wasm.h"
#include "execve.h"
static int handle_event(void* ctx, void* data, size_t data_sz) {
    struct comm_event* st = (struct comm_event*)data;
    printf("[%d] %s -> %s\n", st->pid, st->parent_proc, st->command);
    return 0;
}

int main() {
    struct execve_bpf* skel = execve_bpf__open_and_load();
    if (!skel) {
        fprintf(stderr, "Failed to open and load BPF skeleton\n");
        return 1;
    }
    if (execve_bpf__attach(skel)) {
        fprintf(stderr, "Failed to attach BPF skeleton\n");
        execve_bpf__destroy(skel);
        return 1;
    }
    /* poll comm_event and call handle_event for every event */
    int err = bpf_buffer__run_event_loop(skel->maps.comm_event, handle_event,
                                         NULL, 0, NULL);
    execve_bpf__destroy(skel);
    return err < 0 ? -err : 0;
}