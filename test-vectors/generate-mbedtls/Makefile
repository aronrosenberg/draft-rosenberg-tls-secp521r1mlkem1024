# Build and run the Mbed TLS 4 / TF-PSA-Crypto test vector generator.
#
# MBEDTLS_PREFIX is an Mbed TLS 4.x install prefix (the result of
# `cmake --install`), containing include/psa/crypto.h and
# lib/libtfpsacrypto.a. Only the crypto library is linked.
#
#   make -C test-vectors/generate-mbedtls MBEDTLS_PREFIX=/path/to/install check compare

# There is no default: Mbed TLS 4 is rarely installed system-wide, and
# Homebrew's mbedtls formula may be 3.x, which lacks the PSA APIs used here.
ifeq (,$(MBEDTLS_PREFIX))
ifneq (clean,$(MAKECMDGOALS))
$(error Set MBEDTLS_PREFIX to an Mbed TLS 4.x install prefix (see the comment at the top of this file))
endif
endif

HERE    := $(patsubst %/,%,$(dir $(abspath $(lastword $(MAKEFILE_LIST)))))
VECTORS := $(HERE)/..
BIN     := $(HERE)/generate-mbedtls

CC      ?= cc
CFLAGS  ?= -std=c11 -O2 -Wall -Wextra -Werror -pedantic
CPPFLAGS += -I$(MBEDTLS_PREFIX)/include
LDLIBS  += $(MBEDTLS_PREFIX)/lib/libtfpsacrypto.a

.PHONY: all check compare clean

all: $(BIN)

$(BIN): $(HERE)/main.c $(MBEDTLS_PREFIX)/lib/libtfpsacrypto.a
	$(CC) $(CPPFLAGS) $(CFLAGS) -o $@ $(HERE)/main.c $(LDFLAGS) $(LDLIBS)

# Recompute and verify every non-ML-KEM value in the committed JSON; the
# ML-KEM-1024 values are taken as given (TF-PSA-Crypto has no ML-KEM).
check: $(BIN)
	$(BIN) check $(VECTORS)/test-vectors.json

# Regenerate both files into a scratch directory and require them to match
# the committed ones byte for byte. ML-KEM-1024 outputs are taken from the
# committed JSON (TF-PSA-Crypto has no ML-KEM); everything else is
# recomputed with Mbed TLS.
compare: $(BIN)
	@tmp=$$(mktemp -d) && trap 'rm -rf "$$tmp"' EXIT && \
	  $(BIN) generate -mlkem-from $(VECTORS)/test-vectors.json \
	    -json "$$tmp/test-vectors.json" -md "$$tmp/secp521r1mlkem1024.md" && \
	  cmp "$$tmp/test-vectors.json" $(VECTORS)/test-vectors.json && \
	  cmp "$$tmp/secp521r1mlkem1024.md" $(VECTORS)/secp521r1mlkem1024.md && \
	  echo "Mbed TLS generator output is byte-identical to the committed vectors" \
	       "(ML-KEM values taken as given)."

clean:
	rm -f $(BIN)
