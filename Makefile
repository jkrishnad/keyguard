# Run everything inside the Lima VM from the Mac terminal.
# Usage: make build | make check | make run | make audit [CONFIG=path] | make lint | make clean
VM     := ebpf-dev
REPO   := $(CURDIR)
CONFIG ?= /etc/keyguard/keyguard.toml
LIMA   := limactl shell --workdir $(REPO) $(VM) -- bash -lc

.PHONY: build check run audit lint clean

build:
	$(LIMA) "cargo build --release"

check: build
	$(LIMA) "target/release/keyguard check -c $(CONFIG)"

run: build
	$(LIMA) "sudo target/release/keyguard run -c $(CONFIG)"

audit: build
	$(LIMA) "sudo target/release/keyguard run -c $(CONFIG) --mode audit"

lint:
	$(LIMA) "cargo fmt && cargo clippy --release"

clean:
	$(LIMA) "cargo clean"
