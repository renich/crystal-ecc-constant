.DEFAULT_GOAL := all
.DELETE_ON_ERROR:
.SUFFIXES:
MAKEFLAGS += --warn-undefined-variables
MAKEFLAGS += --no-builtin-rules

SHELL = /bin/sh
.SHELLFLAGS := -ec

CRYSTAL      ?= crystal
SHARDS       ?= shards
CRFLAGS      ?=
CRSPECFLAGS  ?=
CRSTLINT     ?= crstlint
RSTCHECK     ?= rstcheck
SPHINXBUILD  ?= sphinx-build
INSTALL      ?= install
INSTALL_DATA ?= $(INSTALL) -m 0644

PREFIX      ?= /usr/local
prefix      ?= $(PREFIX)
datarootdir ?= $(prefix)/share
docdir      ?= $(datarootdir)/doc/crystal-ecc-constant
DESTDIR     ?=

RST_FILES := $(wildcard *.rst) $(shell find docs -path 'docs/build' -prune -o -path 'docs/technical/api' -prune -o -type f -name '*.rst' -print 2>/dev/null)

.PHONY: all build check test lint doc-check format docs pages install uninstall mostlyclean clean distclean maintainer-clean help

all: build ## Compile and type-check library sources

build: ## Type-check library entrypoint without emitting an executable
	$(CRYSTAL) build --no-codegen $(CRFLAGS) src/crystal-ecc-constant.cr

bin:
	mkdir -p $@

lib/.shards.info: shard.yml
	$(SHARDS) install
	rm -f shard.lock
	touch $@

bin/ameba: lib/.shards.info | bin
	$(CRYSTAL) build lib/ameba/src/cli.cr -o $@

bin/flaw: lib/.shards.info | bin
	$(CRYSTAL) build lib/flaw/src/main.cr -o $@

check: ## Run Crystal spec test suite
	$(CRYSTAL) spec $(CRSPECFLAGS)

test: check ## Convenience alias for check

lint: bin/ameba bin/flaw ## Run formatter check, Ameba, and Flaw static analysis
	$(CRYSTAL) tool format --check src spec
	./bin/ameba --all
	./bin/flaw scan .

doc-check: ## Validate reStructuredText documentation with crstlint and rstcheck
	@if command -v $(CRSTLINT) >/dev/null 2>&1; then $(CRSTLINT) $(RST_FILES); fi
	@if command -v $(RSTCHECK) >/dev/null 2>&1; then $(RSTCHECK) $(RST_FILES); fi

format: ## Format Crystal source and spec files
	$(CRYSTAL) tool format src spec

docs: ## Generate Crystal API reference and Sphinx dirhtml portal
	rm -rf docs/technical/api
	$(CRYSTAL) docs -o docs/technical/api
	$(MAKE) -C docs dirhtml SPHINXBUILD="$(SPHINXBUILD)"

pages: docs ## Assemble rendered Sphinx and Crystal API HTML into public/
	rm -rf public
	mkdir -p public/technical/api
	cp -R docs/build/dirhtml/. public/
	rm -rf public/.doctrees public/.buildinfo public/_sources
	cp -R docs/technical/api/. public/technical/api/
	test -f public/index.html
	test -f public/technical/api/index.html
	test -z "$$(find public -name '*.rst' -o -name '*.rst.txt' -o -name 'conf.py')"

install: all ## Install documentation into DESTDIR/docdir
	$(INSTALL) -d $(DESTDIR)$(docdir)
	$(INSTALL_DATA) LICENSE LICENSE-DOCS README.md $(DESTDIR)$(docdir)/
	@if [ -d docs/build/dirhtml ]; then cp -R docs/build/dirhtml/. $(DESTDIR)$(docdir)/ && rm -rf $(DESTDIR)$(docdir)/.doctrees $(DESTDIR)$(docdir)/.buildinfo $(DESTDIR)$(docdir)/_sources; fi
	@if [ -d docs/technical/api ]; then $(INSTALL) -d $(DESTDIR)$(docdir)/technical/api && cp -R docs/technical/api/. $(DESTDIR)$(docdir)/technical/api/; fi

uninstall: ## Remove installed documentation from DESTDIR/docdir
	rm -rf $(DESTDIR)$(docdir)

mostlyclean: ## Remove generated documentation and caches while keeping bin/ and lib/
	rm -rf docs/technical/api docs/build public .crystal coverage

clean: mostlyclean ## Remove built artifacts and generated documentation while preserving lib/
	rm -rf bin

distclean: clean ## Remove installed shard dependencies and lockfiles
	rm -rf lib .shards shard.lock

maintainer-clean: distclean ## Remove all build, dependency, and maintainer-generated artifacts
	@printf '%s\n' "This command is intended for maintainers to use; it deletes files that may need special tools to rebuild."

help: ## Display available targets
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  %-16s %s\n", $$1, $$2}'
