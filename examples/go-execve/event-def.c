// The Go toolchain skips this file: it is built by clang, not by TinyGo.
//go:build ignore

// Only references struct comm_event, so its BTF holds just the event type
// that `make bindings` turns into comm_event.go.
#include "execve.h"

struct comm_event* ptr;
