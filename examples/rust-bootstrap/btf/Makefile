export PATH := $(HOME)/.cargo/bin:$(PATH)

# struct event: rust-struct-bindgen reads this object's BTF at compile time
event-def.bpf.o: event-def.c ../bootstrap.h
	clang -target bpf -g -c event-def.c -o $@

# host functions for the `wasmtime` feature (wit-bindgen)
generate: install-deps import.wit
	cp import.wit ../wit/

install-deps:
	cargo install btf2wit
	sudo apt install pahole

import.o: import.c
	gcc import.c -c -o import.o -g 
	pahole -J import.o

import.wit: import.o
	btf2wit import.o -o import.wit --world-name import
	
	# Currently, WIT doesn't support identifiers with two continuous `-`
	sed -i 's/--/s-/g' import.wit 

host.rs: import.wit
	wit-bindgen import.wit

clean:
	rm -rf *.o *.wit
