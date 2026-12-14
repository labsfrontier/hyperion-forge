SHELL := /bin/sh
RUST_DIR := rust
GO_DIR := go
STATIC_DIR := $(GO_DIR)/internal/webui/static
RUST_BIN := $(RUST_DIR)/target/release/hyperion-core
GO_BIN := $(GO_DIR)/bin/hyperion-ctl
SEED ?= 2026
BUDGET ?= 4000
BIND ?= 127.0.0.1:8999

.PHONY: all build build-rust build-go test test-rust test-go check-web showcase fuzz decompile verify-vault serve clean

all: build

build: build-rust build-go

build-rust:
	cd $(RUST_DIR) && cargo build --release

build-go:
	mkdir -p $(GO_DIR)/bin
	cd $(GO_DIR) && CGO_ENABLED=0 go build -trimpath -o bin/hyperion-ctl ./cmd/hyperion-ctl

test-rust:
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test --workspace --all-targets
	cd $(RUST_DIR) && RUSTFLAGS="-D warnings" cargo test --workspace --doc
	cd $(RUST_DIR) && RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps

test-go: build-rust
	cd $(GO_DIR) && go vet ./...
	cd $(GO_DIR) && HYPERION_CORE_BIN="$(CURDIR)/$(RUST_BIN)" go test -race -cover -count=1 ./...

check-web:
	node --check $(STATIC_DIR)/app.js
	! grep -nE 'innerHTML|outerHTML|insertAdjacentHTML|document\.write|\beval\s*\(|new\s+Function' $(STATIC_DIR)/app.js
	! grep -nE '\s(style|on[a-z]+)=' $(STATIC_DIR)/index.html
	! grep -nE '\.style\.' $(STATIC_DIR)/app.js
	! grep -nE 'https?://' $(STATIC_DIR)/index.html $(STATIC_DIR)/app.css
	! (grep -nE 'https?://' $(STATIC_DIR)/app.js | grep -v 'http://www.w3.org/2000/svg')

test: test-rust check-web test-go

showcase: build
	./$(GO_BIN) showcase --engine-bin ./$(RUST_BIN) --seed $(SEED) --budget $(BUDGET) --stress

fuzz: build-rust
	./$(RUST_BIN) fuzz --target framed-protocol --seed $(SEED) --budget $(BUDGET)

decompile: build-rust
	./$(RUST_BIN) decompile --sample wasm_mba_checksum

verify-vault: build-rust
	./$(RUST_BIN) verify-vault

serve: build
	./$(GO_BIN) serve --bind $(BIND) --engine-bin ./$(RUST_BIN)

clean:
	rm -rf $(RUST_DIR)/target $(GO_DIR)/bin *.out $(GO_DIR)/*.out
