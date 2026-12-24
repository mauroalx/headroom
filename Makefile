# headroom build helpers. All targets are plain cargo invocations.

PREFIX  ?= /usr/local
MUSL    := x86_64-unknown-linux-musl
BIN     := headroom

.PHONY: all build release release-musl install uninstall test lint fmt fmt-check check fixtures clean

all: check

build:
	cargo build

release:
	cargo build --release

# Static, dependency-free binary for any x86_64 Linux distribution.
# Needs a musl C compiler for the bundled SQLite (Debian/Ubuntu: musl-tools).
release-musl:
	rustup target add $(MUSL)
	cargo build --release --target $(MUSL)
	@echo "static binary: target/$(MUSL)/release/$(BIN)"

install: release
	install -Dm755 target/release/$(BIN) $(DESTDIR)$(PREFIX)/bin/$(BIN)

uninstall:
	rm -f $(DESTDIR)$(PREFIX)/bin/$(BIN)

test:
	cargo test

lint:
	cargo clippy --all-targets -- -D warnings

fmt:
	cargo fmt

fmt-check:
	cargo fmt --check

# Everything CI runs.
check: fmt-check lint test

# Regenerate golden fixture trees from their generators.
fixtures:
	python3 tests/fixtures/gen_gateway_7547.py

clean:
	cargo clean
