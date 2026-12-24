# Experimental Windows support

This support is experimental and may change or go away in any release. dockless provides no
Windows files: the images, pulled from their registry, bring them. Nothing here activates or
licenses Windows, and nothing here bypasses activation.

dockless pulls windows/amd64 images into the store. It does not run them yet.

## Images

`dockless manifest` reads an image's manifest and config without downloading its layers.

    dockless manifest mcr.microsoft.com/windows/servercore/iis:windowsservercore-ltsc2022 windows/amd64

An optional third argument selects an exact os.version. The command works with any OS/ARCH,
and it verifies the digests of the manifest and the config.

`docker pull --platform windows/amd64` reads each layer into the store Linux images use
(`layers/<diffID>` and `chains/<chainID>`, [storage.md](storage.md)) as it is downloaded, and the
compressed blob is not kept. A Windows layer's `Files/` becomes the tree (C:), with its whiteouts as a
Linux layer's; its `Hives/` (the registry deltas a Windows build writes) is kept beside, under
`windows/images/amd64/hives/<chainID>`; `UtilityVM/` (Hyper-V isolation's) is left out. A layer that
carries a hive as a delta whites out the hive file below it (`config/SOFTWARE` and the like,
servercore's update layer does): that whiteout is skipped, so the hive below stays for the delta to
be read over. Each layer's
uncompressed bytes are checked against its diff ID, and a reference (under
`windows/images/amd64/refs`) becomes visible only after every layer is in. `docker image inspect`
finds the image (without `--platform` too, when no Linux image has that name). Linux image listing,
removal and prune do not list these images; the layer sweep keeps their chains.
