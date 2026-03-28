# SPDX-License-Identifier: BSD-2-Clause
##############################################################################
# snipr Makefile
#
# Run from the project root (the directory containing this file):
#   cd /path/to/SNIpR && make
#
# $(CURDIR) is set by GNU make to the absolute path of the directory where
# make was invoked — no shell tricks needed, always correct.
##############################################################################

IFACE        ?= eth0
BPF_TARGET   := bpfel-unknown-none
BPF_MANIFEST := $(CURDIR)/sni-router-ebpf/Cargo.toml
BPF_TARGET_DIR := $(CURDIR)/sni-router-ebpf/target
BPF_OBJ      := $(BPF_TARGET_DIR)/$(BPF_TARGET)/release/libsni_router_ebpf.so
USERSPACE    := $(CURDIR)/target/release/snipr

RUSTUP := $(shell command -v rustup 2>/dev/null)
ifdef RUSTUP
    NIGHTLY_CARGO := rustup run nightly cargo
else
    NIGHTLY_CARGO := cargo
endif

.PHONY: all ebpf userspace run clean install-tools debug

all: ebpf userspace

debug:
	@echo "CURDIR       = $(CURDIR)"
	@echo "BPF_MANIFEST = $(BPF_MANIFEST)"
	@echo "BPF_OBJ      = $(BPF_OBJ)"
	@echo "USERSPACE    = $(USERSPACE)"
	@ls $(BPF_MANIFEST) 2>&1

ebpf:
	@echo "==> Building BPF program (target: $(BPF_TARGET))"
	$(NIGHTLY_CARGO) build \
	    --manifest-path $(BPF_MANIFEST) \
	    --release \
	    --target $(BPF_TARGET) \
	    -Z build-std=core \
	    --target-dir $(BPF_TARGET_DIR)
	@echo "==> Stripping BPF object"
	llvm-strip -g $(BPF_OBJ) 2>/dev/null || true
	@echo "==> BPF object: $(BPF_OBJ)"

userspace:
	@echo "==> Building snipr"
	cargo build --release --package snipr
	@echo "==> Binary: $(USERSPACE)"

run: all
	@echo "==> Running snipr on $(IFACE) (Ctrl-C to stop)"
	sudo $(USERSPACE) --iface $(IFACE) --bpf $(BPF_OBJ)

install-tools:
	rustup toolchain install nightly
	rustup component add rust-src --toolchain nightly
	cargo install bpf-linker

clean:
	cargo clean --manifest-path $(BPF_MANIFEST) --target-dir $(BPF_TARGET_DIR)
	cargo clean
