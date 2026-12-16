LIBDIR := lib
-include $(LIBDIR)/main.mk

$(LIBDIR)/main.mk:
ifneq (,$(shell grep "path *= *$(LIBDIR)" .gitmodules 2>/dev/null))
	git submodule sync
	git submodule update --init
else
ifneq (,$(wildcard $(ID_TEMPLATE_HOME)))
	ln -s "$(ID_TEMPLATE_HOME)" $(LIBDIR)
else
	git clone -q --depth 10 -b main \
	    https://github.com/martinthomson/i-d-template $(LIBDIR)
endif
endif

# The test vector appendix (test-vectors/secp521r1mlkem1024.md) is generated
# and committed. The draft only reads it, so the default target needs none of
# the test vector tools; i-d-template derives the dependency from {::include}.
#
# Regenerate and cross-check the test vectors. Everything that depends on the
# platform or on Go, Python, OpenSSL or Mbed TLS is in test-vectors/Makefile.
#   make test-vectors              generate and run every check
#   make test-vectors-<target>     one target from test-vectors/Makefile,
#                                  e.g. test-vectors-verify
.PHONY: test-vectors
test-vectors:
	$(MAKE) -C test-vectors

test-vectors-%:
	$(MAKE) -C test-vectors $*
