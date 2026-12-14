.PHONY: all build build-go build-rust test test-go test-rust test-all run clean fmt deps vet

APP_NAME=dns-sentinel
BUILD_DIR=bin
RUST_WORKER_DIR=rust/dns-pcap-worker
RUST_WORKER_BIN=dns-pcap-worker

all: build

deps:
	go mod tidy

fmt:
	go fmt ./...

vet:
	go vet ./...

build: deps fmt build-rust build-go

build-go:
	mkdir -p $(BUILD_DIR)
	CGO_CFLAGS="-Wno-discarded-qualifiers" go build -o $(BUILD_DIR)/$(APP_NAME) ./cmd/dns-sentinel

build-rust:
	cargo build --release --manifest-path $(RUST_WORKER_DIR)/Cargo.toml
	mkdir -p $(BUILD_DIR)
	cp $(RUST_WORKER_DIR)/target/release/$(RUST_WORKER_BIN) $(BUILD_DIR)/$(RUST_WORKER_BIN)

# The Go tests (PCAP integration tests and the health endpoint check) need the
# Rust worker binary in bin/, so build it first.
test: build-rust test-go

test-go: fmt
	CGO_CFLAGS="-Wno-discarded-qualifiers" go test ./...

test-rust:
	cargo test --manifest-path $(RUST_WORKER_DIR)/Cargo.toml

test-all: build-rust test-go test-rust

# Build everything if needed and start the dashboard on http://127.0.0.1:8080
run: build-go
	./scripts/run.sh

clean:
	rm -rf $(BUILD_DIR)
	rm -rf $(RUST_WORKER_DIR)/target
	rm -f data/dns_sentinel.db data/dns_sentinel.db-wal data/dns_sentinel.db-shm
	rm -f data/test_monitor.db data/test_monitor.db-wal data/test_monitor.db-shm
	rm -rf data/pcap_results
	rm -f internal/api/test_api.db
