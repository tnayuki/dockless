# dockless builds on Apple Silicon macOS: SwiftPM builds it, this signs it with the hypervisor entitlement
# and stages it in bin/. See BUILDING.md.
BUILD_CONFIGURATION ?= debug
WARNINGS_AS_ERRORS ?= true
SWIFT ?= /usr/bin/swift
SWIFT_CONFIGURATION = $(if $(filter-out false,$(WARNINGS_AS_ERRORS)),-Xswiftc -warnings-as-errors -Xcc -Werror) --disable-automatic-resolution
SWIFT_BUILD = $(SWIFT) build -c $(BUILD_CONFIGURATION) $(SWIFT_CONFIGURATION)
BUILD_BIN_DIR = $(shell $(SWIFT_BUILD) --show-bin-path)
CODESIGN_OPTS ?= --force --sign - --timestamp=none
DEST_DIR ?= /usr/local/
INSTALL_BIN = $(patsubst %/,%,$(DEST_DIR))/bin
SWIFT_SRC = $(shell find Sources Tests Package.swift -type f -name '*.swift')

.PHONY: all
all: dockless

.PHONY: build
build:
	@$(SWIFT_BUILD) --product dockless

.PHONY: dockless
dockless: build
	@mkdir -p bin
	@cp "$(BUILD_BIN_DIR)/dockless" bin/dockless
	@codesign $(CODESIGN_OPTS) --entitlements signing/dockless.entitlements bin/dockless
	@echo "bin/dockless ($(BUILD_CONFIGURATION))"

.PHONY: release
release: BUILD_CONFIGURATION = release
release: all

# unit tests: the commands' Swift, no VM
.PHONY: test
test:
	@$(SWIFT) test $(SWIFT_CONFIGURATION) --skip IntegrationTests

# unit tests with coverage: a summary per file (.build keeps the profile for line-by-line views)
.PHONY: coverage
coverage:
	@$(SWIFT) test $(SWIFT_CONFIGURATION) --enable-code-coverage --skip IntegrationTests
	@scripts/coverage.sh

# the x86-64 runner (FEX's JIT), for linux/amd64 images: built with zig into bin/dkl-amd64, beside
# bin/dockless (which finds it there), FEX's sources in .build/fex
.PHONY: fex
fex:
	@scripts/build-fex.sh bin

# docker-init, the init docker run --init runs a container's command under: tini, built with zig into
# bin/docker-init, beside bin/dockless (which finds it there), its sources in .build/tini
.PHONY: init
init:
	@scripts/build-init.sh bin

# dockless on Linux programs; needs zig, and network access once for an Alpine rootfs (in .test-data)
.PHONY: integration
integration: dockless init
	@DOCKLESS="$${DOCKLESS:-$(CURDIR)/bin/dockless}" $(SWIFT) test $(SWIFT_CONFIGURATION) --filter IntegrationTests

.PHONY: verify
verify: all test integration

# the widely used images, each pulled (once, kept for the next run) and checked: on a release build
.PHONY: compat
compat: release
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/compat.sh $(IMAGES)

# the same, their linux/amd64 images on FEX's JIT (make fex's runner, bin/dkl-amd64)
.PHONY: compat-amd64
compat-amd64: release
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/compat.sh --amd64 $(IMAGES)

# the compatibility run's store of images, this checkout's store format's, gone
.PHONY: compat-clean
compat-clean:
	@scripts/compat.sh --clean

# where time goes: the general and the file-call benchmarks, on a release build
.PHONY: bench
bench: release
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/bench/run.sh

.PHONY: install
install: release
	@install -d "$(INSTALL_BIN)"
	@install -m 755 bin/dockless "$(INSTALL_BIN)/dockless"
	@echo "installed $(INSTALL_BIN)/dockless"
	@if [ -f bin/dkl-amd64 ]; then install -m 755 bin/dkl-amd64 "$(INSTALL_BIN)/dkl-amd64" && \
	  echo "installed $(INSTALL_BIN)/dkl-amd64"; else echo "no bin/dkl-amd64 (make fex): linux/amd64 images will not run"; fi
	@if [ -f bin/docker-init ]; then install -m 755 bin/docker-init "$(INSTALL_BIN)/docker-init" && \
	  echo "installed $(INSTALL_BIN)/docker-init"; else echo "no bin/docker-init (make init): --init will not run"; fi

.PHONY: fmt
fmt:
	@$(SWIFT) format --recursive --configuration .swift-format -i $(SWIFT_SRC)

.PHONY: check
check:
	@$(SWIFT) format lint --recursive --strict --configuration .swift-format-nolint $(SWIFT_SRC)

.PHONY: clean
clean:
	@rm -rf bin .build .test-data
