# FEXCore for dockless

SwiftPM compiles this fork for Apple Silicon. The C interface shared by
[host/host.cpp](host/host.cpp) and CDockless lives in [fex_host.h](../CDockless/vm/fex_host.h).
[host/bridge.cpp](host/bridge.cpp) supplies the arm64 fallback call sequence.

The source under `vendor/` comes from [FEX-2612](https://github.com/FEX-Emu/FEX/tree/76adaa0f69d5534cd4d6978983d3a165ae39242c)
(`76adaa0f69d5534cd4d6978983d3a165ae39242c`). [vendor.sh](../../scripts/fex/vendor.sh)
applies the patches beside it: `musl-libcxx`, `safepoints`, `fex-darwin`, `tsc` (`PR_SET_TSC`),
`movable` (translations that can be moved) and `exit-stubs` (their exits' stubs after the code), in
that order. [host-features.py](../../scripts/fex/host-features.py) extracts
the register decoder and JIT feature mapping from FEX's Source/Common/HostFeatures
into DarwinFeatures.h and DarwinFeatures.cpp. The bridge supplies HVF register
values directly, so Linux probes and command-line overrides are omitted.

A relocatable link rooted at `_fex_create` selects the Darwin
archive members. Ninja's dependency records supply their sources and headers, including
CodeEmitter, FEXHeaderUtils, SoftFloat-3e, Cephes, fmt, xxHash and unordered_dense.
See [NOTICE](../../NOTICE) and [LICENSES](../../LICENSES) for attribution.

`vendor/Generated` contains the IR definitions and dispatch table, configuration options
and values, and Git version header. These are build inputs for SwiftPM. The regeneration
script also normalizes whitespace and includes [SwiftPM.h](SwiftPM.h) in the core and
SoftFloat platform header. Keep local changes in the patches, the script, the private
header or `host/`. See [Updating FEXCore](../../BUILDING.md#updating-fexcore).
