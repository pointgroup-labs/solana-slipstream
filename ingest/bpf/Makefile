# Build the XDP redirect program for AF_XDP shred ingest.
#
# Needs clang and libbpf-dev. `-I$(ARCH_INCLUDE)` is not optional: under
# `-target bpf` clang stops finding `asm/types.h`, which `linux/bpf.h` pulls in,
# and the build fails on the very first include.
CLANG      ?= clang
ARCH_INCLUDE ?= /usr/include/$(shell uname -m)-linux-gnu
CFLAGS     ?= -O2 -g -Wall -Werror -target bpf -D__TARGET_ARCH_x86 -I$(ARCH_INCLUDE)

OBJ = xdp_shred_redirect.o

all: $(OBJ)

$(OBJ): xdp_shred_redirect.c
	$(CLANG) $(CFLAGS) -c $< -o $@

# Load without attaching. The kernel verifier is the real test — it rejects any
# missing bounds check — so run this before going anywhere near a live NIC.
verify: $(OBJ)
	bpftool prog load $(OBJ) /sys/fs/bpf/xdp_shred_verify
	bpftool prog show pinned /sys/fs/bpf/xdp_shred_verify
	rm -f /sys/fs/bpf/xdp_shred_verify

# Attach on a throwaway interface and detach again: proves the program loads,
# attaches and unloads on this kernel without touching production traffic.
smoke: $(OBJ)
	ip link add xdpsmoke type dummy
	ip link set xdpsmoke up
	ip link set dev xdpsmoke xdpgeneric obj $(OBJ) sec xdp
	ip link show xdpsmoke | grep -q xdpgeneric && echo "attach OK"
	ip link set dev xdpsmoke xdpgeneric off
	ip link del xdpsmoke

clean:
	rm -f $(OBJ)

.PHONY: all verify smoke clean
