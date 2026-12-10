# CMake toolchain: arm64 Linux, static, with zig (its clang, libc++ and musl) from the Mac.
# scripts/build-fex.sh passes ZIG_WRAPPERS, a directory with zig-ar and zig-ranlib: the Mac's ar
# writes archives whose symbol index lld cannot read.
set(CMAKE_SYSTEM_NAME Linux)
set(CMAKE_SYSTEM_PROCESSOR aarch64)
set(CMAKE_C_COMPILER zig cc)
set(CMAKE_C_COMPILER_ARG1 "-target aarch64-linux-musl")
set(CMAKE_CXX_COMPILER zig c++)
set(CMAKE_CXX_COMPILER_ARG1 "-target aarch64-linux-musl")
set(CMAKE_C_COMPILER_TARGET aarch64-linux-musl)
set(CMAKE_CXX_COMPILER_TARGET aarch64-linux-musl)
set(CMAKE_AR ${ZIG_WRAPPERS}/zig-ar)
set(CMAKE_RANLIB ${ZIG_WRAPPERS}/zig-ranlib)
# nothing of the Mac's (Homebrew's fmt) in a Linux binary: FEX's own copies only
set(CMAKE_FIND_ROOT_PATH /nonexistent-linux-sysroot)
set(CMAKE_FIND_ROOT_PATH_MODE_PROGRAM NEVER)
set(CMAKE_FIND_ROOT_PATH_MODE_LIBRARY ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_INCLUDE ONLY)
set(CMAKE_FIND_ROOT_PATH_MODE_PACKAGE ONLY)
set(CMAKE_IGNORE_PREFIX_PATH /opt/homebrew /usr/local)
