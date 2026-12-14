package main

import (
	"bytes"
	_ "embed"
	"fmt"
	helper "github.com/eunomia-bpf/wasm-bpf/wasm-sdk/go_sdk"
	"unsafe"
)

type CString struct {
	s []byte
}

func (c CString) new(s string) *CString {
	c.s = bytes.Join([][]byte{[]byte(s), {0}}, nil)
	return &c
}

func (c *CString) toWasmPtr() int32 {
	return int32(uintptr(unsafe.Pointer(&(c.s[0]))))

}

//go:embed execve.bpf.o
var obj []byte

//export go-callback
func callback(ctx, data, size uint32) uint32 {
	// comm_event is generated from struct comm_event in execve.h by
	// `make bindings` (see comm_event.go).
	var event comm_event
	record := unsafe.Slice((*byte)(unsafe.Pointer(uintptr(data))), size)
	if err := event.FromBytes(record); err != nil {
		fmt.Printf("bad comm_event record: %v\n", err)
		return 0
	}
	fmt.Printf("[%d] %s -> %s\n", event.Pid, event.ParentProc, event.Command)
	return 0
}

func main() {
	var bpfObj int32 = int32(uintptr(unsafe.Pointer(&obj[0])))
	objPtr := helper.WasmLoadBpfObject(bpfObj, int32(len(obj)))
	helper.WasmAttachBpfProgram(objPtr, CString{}.new("sys_enter_execve").toWasmPtr(), 0)
	mapFd := helper.WasmBpfMapFdByName(objPtr, CString{}.new("comm_event").toWasmPtr())
	buf := make([]byte, 512, 512)

	for {
		helper.PerfBufferPoll(objPtr, mapFd, 0, int32(uintptr(unsafe.Pointer(&buf[0]))), int32(len(buf)), 100)
	}

}
