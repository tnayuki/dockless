# The upstream suites the conformance run builds, pinned: the built suites are cached under a key made of
# this file and their build script, so a suite is rebuilt only when one of them changes.

# gVisor's syscall tests (test/syscalls), arm64 and amd64: written to pass on Linux and on gVisor alike
GVISOR_COMMIT=2321cd5c2068e360b9b6b38588d436c613251e28
BAZELISK_VERSION=1.31.0
BAZELISK_SHA256_amd64=37c6c243a5a0d2cb6a16a74012c108c47ae9eb5c0455251881e66e7f393a4ce1
BAZELISK_SHA256_arm64=202bd85dfd6b427187ffa0cf4892dbae7796ddd37a66f69c75519260492c4aaf

# the Linux Test Project's syscalls tests, arm64, amd64 and i386 (gVisor's tests are 64-bit only)
LTP_VERSION=20260930
LTP_SHA256=b9837481134fa6eabce91c2fba57d96695f81360468f83e11e6982584ad4d29d

# the images the suites run in: the libraries they were built against. By digest (each a multi-platform
# index; its tag in the comment): Linux's results are kept for a week under a key of this file, and a tag
# that moved would change them under the same key
GVISOR_IMAGE=public.ecr.aws/docker/library/ubuntu@sha256:b70dd3c4c01054b2d52f59986b17a9b070612a0a8eee1bc8a8dde885bd120e18  # 24.04
LTP_IMAGE=public.ecr.aws/docker/library/debian@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c  # bookworm-slim
LTP_BUILD_IMAGE=public.ecr.aws/docker/library/debian@sha256:b67460dbc208490b4a9bc304fbf64bdbba683ac535343686e2fe5639eeffd9e6  # bookworm
