# Test vectors for draft-rosenberg-tls-secp521r1mlkem1024: regenerate them and
# cross-check them against independent implementations.
#
# None of this is needed to build the draft. The generated files
# (test-vectors.json and secp521r1mlkem1024.md) are committed, and the
# top-level Makefile only reads them. Run these targets after changing a
# generator, then commit both generated files together.
#
#   make              generate, verify, compare-openssl, compare-rust,
#                     test-rust, and the Mbed TLS checks if MBEDTLS_PREFIX is
#                     set
#   make generate     regenerate both files with the Go generator
#   make verify       check the committed JSON with verify.py
#   make compare-openssl
#                     regenerate with the OpenSSL generator into a scratch
#                     directory and require byte-identical output
#   make compare-rust the same with the Rust (RustCrypto) generator
#   make test-rust    unit tests for the RustCrypto behaviours in the README
#   make compare-mbedtls check-mbedtls MBEDTLS_PREFIX=/path/to/install
#                     the same with the Mbed TLS 4 generator, and its check
#                     mode
#   make clean        remove the compiled generators
#
# Requirements: Go 1.26 or later; Python 3.8 or later; OpenSSL 3.5 or later
# (the command line tool, and libcrypto through pkg-config); a C11 compiler;
# Rust 1.89 or later with Cargo (crates are fetched from crates.io on the
# first build, at the versions in generate-rust/Cargo.lock); optionally an
# Mbed TLS 4.x install prefix.

JSON := test-vectors.json
MD   := secp521r1mlkem1024.md

# Set explicitly: the top-level i-d-template Makefile passes
# --no-builtin-variables to sub-makes, so make's default CC is not defined.
CC         ?= cc
GO         ?= go
CARGO      ?= cargo
PYTHON     ?= python3
PKG_CONFIG ?= pkg-config
STRICT_CFLAGS := -std=c11 -O2 -Wall -Wextra -Werror -pedantic

# Platform-specific settings. On macOS the system openssl and libcrypto are
# LibreSSL, which has no ML-KEM, so Homebrew's keg-only OpenSSL is used when
# it is installed. Elsewhere the openssl on PATH and the libcrypto that
# pkg-config finds are used. Set OPENSSL or OPENSSL_PKG_CONFIG_PATH to
# override either choice.
ifeq ($(shell uname -s),Darwin)
BREW_OPENSSL := $(shell brew --prefix openssl 2>/dev/null)
endif
ifneq ($(BREW_OPENSSL),)
OPENSSL                 ?= $(BREW_OPENSSL)/bin/openssl
OPENSSL_PKG_CONFIG_PATH ?= $(BREW_OPENSSL)/lib/pkgconfig
else
OPENSSL                 ?= openssl
endif
OPENSSL_PC = $(if $(OPENSSL_PKG_CONFIG_PATH),PKG_CONFIG_PATH="$(OPENSSL_PKG_CONFIG_PATH)$${PKG_CONFIG_PATH:+:$$PKG_CONFIG_PATH}") $(PKG_CONFIG)

OPENSSL_GENERATOR := generate-openssl/generate-openssl
RUST_MANIFEST     := generate-rust/Cargo.toml
RUST_GENERATOR    := generate-rust/target/release/generate-rust
MBEDTLS_MAKE = $(MAKE) -C generate-mbedtls MBEDTLS_PREFIX="$(MBEDTLS_PREFIX)"

.DEFAULT_GOAL := all
.PHONY: all generate verify openssl-generator compare-openssl \
	rust-generator compare-rust test-rust mbedtls-generator compare-mbedtls check-mbedtls clean

# Run in order: the checks compare against the freshly generated files.
all:
	$(MAKE) generate
	$(MAKE) verify
	$(MAKE) compare-openssl
	$(MAKE) compare-rust
	$(MAKE) test-rust
ifneq ($(MBEDTLS_PREFIX),)
	$(MAKE) compare-mbedtls
	$(MAKE) check-mbedtls
else
	@echo "Skipping the Mbed TLS checks; set MBEDTLS_PREFIX to an Mbed TLS 4.x install prefix to run them."
endif

# Reference generator: Go standard library only.
generate:
	$(GO) run ./generate -json $(JSON) -md $(MD)

# Independent check: pure-Python P-521 and the OpenSSL CLI for ML-KEM-1024.
verify:
	OPENSSL="$(OPENSSL)" $(PYTHON) -I verify.py $(JSON)

# Second generator, in C against OpenSSL 3.5+ libcrypto only.
openssl-generator: $(OPENSSL_GENERATOR)

$(OPENSSL_GENERATOR): generate-openssl/main.c
	$(CC) $(STRICT_CFLAGS) $$($(OPENSSL_PC) --cflags libcrypto) -o $@ $< \
	    $$($(OPENSSL_PC) --libs libcrypto)

compare-openssl: $(OPENSSL_GENERATOR)
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	  $(OPENSSL_GENERATOR) -json "$$tmp/$(JSON)" -md "$$tmp/$(MD)" && \
	  cmp "$$tmp/$(JSON)" $(JSON) && \
	  cmp "$$tmp/$(MD)" $(MD) && \
	  echo "OpenSSL generator output is byte-identical to the committed vectors."

# Third generator, in Rust against the RustCrypto crates only (p521, ml-kem,
# shake, hkdf, sha2), at the versions pinned in generate-rust/Cargo.lock.
# Cargo decides whether a rebuild is needed, so this target always runs it.
rust-generator:
	$(CARGO) build --release --locked --quiet --manifest-path $(RUST_MANIFEST)

compare-rust: rust-generator
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	  $(RUST_GENERATOR) -json "$$tmp/$(JSON)" -md "$$tmp/$(MD)" && \
	  cmp "$$tmp/$(JSON)" $(JSON) && \
	  cmp "$$tmp/$(MD)" $(MD) && \
	  echo "Rust generator output is byte-identical to the committed vectors."

# Unit tests for the RustCrypto behaviours recorded in the README.
test-rust:
	$(CARGO) test --release --locked --quiet --manifest-path $(RUST_MANIFEST)

# Fourth generator and checker, in C against the Mbed TLS 4 PSA Crypto API.
# TF-PSA-Crypto has no ML-KEM, so the ML-KEM-1024 values come from the JSON.
mbedtls-generator:
	$(MBEDTLS_MAKE)

compare-mbedtls:
	$(MBEDTLS_MAKE) compare

check-mbedtls:
	$(MBEDTLS_MAKE) check

clean:
	rm -f $(OPENSSL_GENERATOR)
	$(CARGO) clean --quiet --manifest-path $(RUST_MANIFEST)
	$(MAKE) -C generate-mbedtls clean
