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
	@$(SWIFT_BUILD) --product dockless -Xlinker -sectcreate -Xlinker __TEXT -Xlinker __info_plist -Xlinker "$(CURDIR)/signing/Info.plist"

.PHONY: dockless
dockless: build
	@mkdir -p bin
	@# Concurrent suites must only see a complete, signed executable.
	@set -eu; stage=$$(mktemp -d bin/.sign.XXXXXXXX); \
	  trap 'rm -f "$$stage/dockless"; rmdir "$$stage"' EXIT; \
	  cp "$(BUILD_BIN_DIR)/dockless" "$$stage/dockless"; \
	  codesign $(CODESIGN_OPTS) --entitlements signing/dockless.entitlements "$$stage/dockless"; \
	  mv -f "$$stage/dockless" bin/dockless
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

# docker-init, the init docker run --init runs a container's command under: tini, built with zig into
# bin/docker-init, beside bin/dockless (which finds it there), its sources in .build/tini
.PHONY: init
init:
	@scripts/build-init.sh bin

# the GPU's Mac libraries, gfxstream and Mesa's KosmicKrisp, beside bin/dockless (which loads
# them there), their sources and build in .build/gpu
.PHONY: gpu
gpu:
	@scripts/build-gpu.sh bin

# the Windows containers' (docs/windows.md) guest programs, built with zig (with no C runtime) into bin/ beside
# bin/dockless, which finds them there: the Winsock name provider, the ICMP functions,
# http.sys's TLS program and the container user's logon
.PHONY: windows
windows: dockless
	@inc="$$(zig env | sed -n 's/.*\.lib_dir = "\(.*\)".*/\1/p')/libc/include/any-windows-any"; \
	zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=undefined -fno-stack-protector -shared -nostdlib \
	  -isystem "$$inc" -Wl,--entry,DllMain windows/guest/nsp.c windows/guest/mem.c windows/guest/nsp.def \
	  -lkernel32 -lws2_32 -o bin/dockless-nsp-x86_64.dll
	@echo "bin/dockless-nsp-x86_64.dll"
	@inc="$$(zig env | sed -n 's/.*\.lib_dir = "\(.*\)".*/\1/p')/libc/include/any-windows-any"; \
	zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=undefined -fno-stack-protector -shared -nostdlib \
	  -isystem "$$inc" -Wl,--entry,DllMain windows/guest/icmp.c windows/guest/mem.c windows/guest/icmp.def \
	  -lkernel32 -lntdll -o bin/dockless-icmp-x86_64.dll
	@echo "bin/dockless-icmp-x86_64.dll"
	@inc="$$(zig env | sed -n 's/.*\.lib_dir = "\(.*\)".*/\1/p')/libc/include/any-windows-any"; \
	zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=undefined -fno-stack-protector -fno-builtin -nostdlib \
	  -isystem "$$inc" -Wl,--entry,start windows/guest/tls.c -lkernel32 -lsecur32 -lcrypt32 \
	  -o bin/dockless-tls-x86_64.exe
	@echo "bin/dockless-tls-x86_64.exe"
	@inc="$$(zig env | sed -n 's/.*\.lib_dir = "\(.*\)".*/\1/p')/libc/include/any-windows-any"; \
	zig cc -target x86_64-windows-gnu -O2 -fno-sanitize=undefined -fno-stack-protector -fno-builtin -nostdlib \
	  -isystem "$$inc" -Wl,--entry,start windows/guest/logon.c -lkernel32 \
	  -o bin/dockless-logon-x86_64.exe
	@echo "bin/dockless-logon-x86_64.exe"

# dockless on Linux programs; needs zig, and network access once for an Alpine rootfs (in .test-data)
.PHONY: integration
integration: dockless init
	@DOCKLESS="$${DOCKLESS:-$(CURDIR)/bin/dockless}" $(SWIFT) test $(SWIFT_CONFIGURATION) --filter IntegrationTests

.PHONY: test-buildkit
test-buildkit: dockless
	@DOCKLESS="$(CURDIR)/bin/dockless" $(SWIFT) test $(SWIFT_CONFIGURATION) --filter 'ApiTests.(buildKit|buildsKeepLinuxNames|layerlessContainer|volumesKeepLinuxNames)'

.PHONY: verify
verify: all test integration

# the widely used images, each pulled (once, kept for the next run) and checked: on a release build, with
# docker-init beside it (tests run containers with --init)
.PHONY: compat
compat: release init
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/compat.sh $(IMAGES)

# the same, their linux/amd64 images on FEX's JIT
.PHONY: compat-amd64
compat-amd64: release init
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/compat.sh --amd64 $(IMAGES)

# the compatibility run's store of images, this checkout's store format's, gone
.PHONY: compat-clean
compat-clean:
	@scripts/compat.sh --clean

# where time goes: the general and the file-call benchmarks, on a release build
.PHONY: bench
bench: release
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/bench/run.sh

# the x86 translator's lookups and compiles, from eight threads of an x86-64 JIT-like program
.PHONY: bench-jit
bench-jit: release
	@DOCKLESS="$(CURDIR)/bin/dockless" scripts/bench/jit.sh

.PHONY: install
install: release
	@install -d "$(INSTALL_BIN)"
	@install -m 755 bin/dockless "$(INSTALL_BIN)/dockless"
	@echo "installed $(INSTALL_BIN)/dockless"
	@if [ -f bin/docker-init ]; then install -m 755 bin/docker-init "$(INSTALL_BIN)/docker-init" && \
	  echo "installed $(INSTALL_BIN)/docker-init"; else echo "no bin/docker-init (make init): --init will not run"; fi
	@if [ -f bin/libgfxstream_backend.dylib ] && [ -f bin/libvulkan_kosmickrisp.dylib ]; then \
	  for l in libgfxstream_backend.dylib libvulkan_kosmickrisp.dylib; do \
	    install -m 755 "bin/$$l" "$(INSTALL_BIN)/$$l" && echo "installed $(INSTALL_BIN)/$$l"; done; \
	  else echo "no GPU libraries in bin (make gpu): --gpus will not run"; fi

.PHONY: fmt
fmt:
	@$(SWIFT) format --recursive --configuration .swift-format -i $(SWIFT_SRC)

.PHONY: check
check:
	@$(SWIFT) format lint --recursive --strict --configuration .swift-format-nolint $(SWIFT_SRC)

.PHONY: clean
clean:
	@rm -rf bin .build .test-data
