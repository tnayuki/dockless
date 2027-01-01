# How dockless stores images and containers

An image supplies the lower layer, a read-only tree shared by its containers. Each container has
its own upper layer for the files it adds, changes or removes. Build stages use the same file
system. Volumes and cache mounts use it without an image underneath.

These files belong to this Mac's dockless. It reads structs as they lie. The formats are not
portable or intended for other programs. The structs in `Sources/CDockless/sys/sys.h` and
`index.c` and the `CREATE TABLE` statements in `store.c` define the exact layouts. A format
change updates its version and this page in the same commit.

Image references use a SHA-256 filename over the normalized registry, repository and
tag or digest, separated by NUL bytes. A legacy filename with underscores is used
only when its stored reference matches the requested name. A legacy record containing
only a config ID cannot prove which repository owned it. Its image is still available
by ID and can be tagged again.

## The home directory

`~/.dockless`, or `$DOCKLESS_HOME`. The path is kept short because a container's unix sockets become host
paths, and macOS caps those at 104 bytes.

| Path | What |
|---|---|
| `blobs/sha256/<hex>` | layers and configs as fetched (a layer is removed once it has been read in) |
| `blobs/sha256/<hex>.part.<pid>` | a blob being fetched; one a stopped pull left is kept a day for the next pull to resume |
| `refs/<ref>` | the image (config digest) a reference names, one per platform pulled under it, and the manifest or index digest a pull or push recorded (its `RepoDigests`; a tag copies it) |
| `i/<id>/config.json`, `i/<id>/chain` | an image's config, and its top chain's ID (empty: no layers) |
| `i/<id>/content-size` | the image's `Size`, cached: the bytes of its layers' regular files |
| `i/<id>/held-<pid>-<op>` | a build under way that holds the image: one made only on the way to its outputs, removed once they are made unless something keeps it; without a live one, an image like any other |
| `i/<id>/steps`, `i/<id>/base`, `i/<id>/base-history` | a built image's layer time for each step, and how many of its layers and history items are its base image's (kept for `rewrite-timestamp` and an output's own epoch) |
| `tar-metadata/<diffID>` | compressed tar framing and references to regular file contents for OCI export |
| `layers/<diffID>` | the contents of the files one layer added (the lower layer, below) |
| `chains/<chainID>` | the table of an image's tree up to one layer (the lower layer, below) |
| `c/<id>/` | a container's record, logs and state |
| `api/events/<n>`, `api/events/lock` | [Docker's events](architecture.md#events), a line each: the last two files, up to 1 MiB each |
| `store.noindex/c/<id>` | a container's root, including one without image layers |
| `c/<id>/lower` | the path to the image's table, or `chains/empty` for a container without layers |
| `b/` | builds under way and the build cache |
| `store.noindex/b/<pid>/<n>` | a stage's root, from the first instruction even for `FROM scratch`, removed with the build |
| `store.noindex/v/<name>` | a named volume, created on first use |
| `store.noindex/m/<sha256 of id>` | a build cache mount (`RUN --mount=type=cache`), created on first use |
| `tmp/` | work in progress, renamed into place when complete |

dockless refuses to start unless its home is on APFS. Everything in it is on one volume, so
`clonefile` never crosses volumes. dockless clones files from images and from each other
without falling back to a copy.

**Time Machine** leaves out what can be fetched or built again (`blobs`, `refs`, `i`, `layers`,
`chains`, `b`, `tmp`), container and stage roots (`store.noindex/c`, `store.noindex/b`) and build
cache mounts (`store.noindex/m`). Each exclusion covers the whole directory so that `names.db`, its
WAL and `data/` stay together. dockless excludes each directory once, when it creates it.

Volumes, container records and logs, and settings stay backed up. A backup of `store.noindex/v`
while a container writes to a volume can capture `names.db` and its WAL at slightly different
moments. SQLite reads the earlier state. dockless never clears a user's exclusion.

**Spotlight** skips hidden homes such as `~/.dockless`. Wherever the home is, the `.noindex`
suffix keeps Spotlight out of `store.noindex/`. Spotlight ignores `.metadata_never_index`
below a volume's root.

## Images (the lower layer)

A pull fetches a blob into `<hex>.part.<pid>` and verifies its digest before renaming it.
A transfer that is cut off resumes with a `Range` request from the end of the file. A later
pull also resumes a part that a pull which has gone left behind: it rehashes the part first.
If the server sends only part of the rest, the pull asks for the remainder. If the server
ignores the range, the pull starts the file over. If the server refuses it (416) or answers
with an unusable `Content-Range`, the pull fetches the whole blob again and asks that server for
no more ranges for it. A blob finished by a range request that does not match its digest is
fetched whole again too.
Retries end after four failures in a row; a retry that gets the file further than before does
not count as one.

A pull reads each layer's tar once. Both pulls and build commits record the bytes needed
to reproduce its diff ID. The store discards the input tar after import.

- **`tar-metadata/<diffID>`** stores a gzip stream of pairs of 64-bit integers in host byte order.
  A zero offset introduces the given number of literal bytes, including headers, whiteouts
  and padding. A nonzero offset and length reference the regular file body in `layers/<diffID>`.
  OCI export reads the records in order, recompresses the layer and verifies the uncompressed
  SHA-256 against the diff ID before publishing. The layer sweep removes both files together.
  For older chains missing these records, export combines the prefix through the last missing
  record into one layer and preserves the newer layers above it.

- **`layers/<diffID>`** holds the contents of the files that layer added, once, whatever chains use them. It
  starts with a 16 KB header (`LAYER_MAGIC`, then zeros). A file likely to be mapped (any ELF file, or any of
  1 MB or more) gets 16 KB pages to itself, so a guest's private mapping can be the layer's own pages. The
  rest are packed, 16-byte aligned, and never start on a 16 KB boundary.
- **`chains/<chainID>`** is a table of the tree up to that layer: a hash table from canonical guest path to
  an entry (`struct idx_ent`). An entry holds the stat Linux gives, a symlink's target, a directory's
  children, and where a file's bytes are: which layer's data file, at what offset. Its extended attributes
  are in a section of their own (below). A table holds metadata only. dockless maps it read-only.
- **`chains/empty`** is the shared lower table for a root without an image chain. It contains
  only `/` and references no blobs. It is published by rename and survives a sweep, which collects only
  chain IDs. It never enters an image or a cache key. The first layer's chain ID is its diff ID. A
  container that names it makes it again when it is of another version, since no pull does.
- **Versions.** `IDX_MAGIC` and `LAYER_MAGIC` are the formats' versions. Files of another version are not
  read, and a pull writes them again. `DKXDIX5` (0.6.0) added extended attributes; an image whose table is
  `DKXDIX4` is not read, so a pull fetches its layers again and a build makes it again.

### Extended attributes

An entry is one logical model in both layers: the stat Linux gives, a symlink's target, and extended
attributes. The upper layer keeps them in `names.db`'s `xattr` table. The lower layer keeps them in its
table: the header's `xattrs_off` points at one `struct idx_xattr` (an offset and a length into the string
area) per entry, in entry order, and is 0 when no entry has any. A lookup never reads that section, so an
entry stays the size it was. In the string area an entry's attributes are records: the name, a NUL, the
value's length (a host `uint32_t`, unaligned) and the value's bytes. There is one record per name, in the
order the layer gave them.

The import reads them from a layer's PAX records:

| PAX record | attribute | value |
|---|---|---|
| `SCHILY.xattr.<name>` (GNU tar, Go, BuildKit) | `<name>` | the record's bytes |
| `LIBARCHIVE.xattr.<name>` (bsdtar; the name %-escaped) | `<name>` | the record base64-decoded |
| `MSWINDOWS.fileattr` (decimal) | `system.ntfs_attrib` | a little-endian `uint32_t` |
| `MSWINDOWS.rawsd` (base64) | `system.ntfs_acl` | the self-relative security descriptor's bytes |
| `LIBARCHIVE.creationtime` (seconds.fraction since 1970) | `system.ntfs_crtime` | a little-endian `uint64_t` of 100 ns units since 1601 |

The NTFS names and forms are ntfs-3g's, reserved for a Windows layer's metadata. A later record of the
same name replaces an earlier one. bsdtar writes each attribute twice, `LIBARCHIVE.xattr.<name>` and then
`SCHILY.xattr.<name>`, with the name %-escaped in both. A `SCHILY.xattr` record whose key a
`LIBARCHIVE.xattr` record of the entry had is that pair's second record, so it is skipped. A `SCHILY.xattr`
record alone keeps its name as it is. Only names the guest could set are kept: `user.`, `trusted.`,
`security.` and the three NTFS names. A name outside Linux's namespaces, such as the `com.apple.*` ones a
Mac's bsdtar writes, is left out. So are POSIX ACLs (`system.posix_acl_access`, `system.posix_acl_default`)
and other `system.*` names: no permission check reads them, the guest could not remove them, and a commit
would write them out again. A name of 256 bytes or more or a value over 64 KB is left out too. A hard link has its target's attributes. A layer that writes an entry
again replaces the entry's attributes.

The guest's `getxattr`, `lgetxattr`, `fgetxattr`, `listxattr`, `llistxattr` and `flistxattr` read them in
either layer: the store's where it has the entry, else the image's. A descriptor reads the file it has open,
or that file's copy in the store once it has been copied up, even after the file has been removed. A
directory removed while open keeps its store inode until the last close, as Linux keeps the inode: `fstat`
gives that inode's stat with no link, and its attributes can still be read, set and removed through the
descriptor. An image's directory copied up while open, through the descriptor or by its path, keeps its
copy's inode the same way. The root
is always the store's, so it shows the image root's attributes until the first change to the root's. That
change copies them into the store's root, as a copy-up would, in the change's own transaction, so a change
that fails copies nothing. From then on the root has its own, even after all of them are removed. An archive
extracted onto the root (`docker cp` to `/`) whose `./` entry has attributes does the same.
`system.ntfs_*` is returned when asked for by name and never listed, as ntfs-3g does. As on Linux,
`trusted.*` is read and listed only with `CAP_SYS_ADMIN`. A `user.*` value needs read permission on a
regular file or directory, through a descriptor too. An `O_PATH` descriptor gets `EBADF`. The 64 KB limit
of a listing counts only the names the caller sees.

A bind mount's file has none and takes none (`EOPNOTSUPP`), as Docker Desktop's shares are mounted
`no_xattr`. A tmpfs mount's file keeps `user.`, `trusted.` and `security.` ones, as Linux's tmpfs does, as
attributes of the host file, each name prefixed `dev.tnayuki.dockless.x.`. A Mac name is at most 127 bytes,
so a name too long for the prefix cannot be set there (`ENOSPC`).

`mknod` makes a device (with `CAP_MKNOD`) or a socket in the name store and in tmpfs mounts. The store keeps
its type and number. In a tmpfs mount it is an empty host file that the engine knows by its inode number for
as long as the mount lives. Opening one reaches the Mac's device for `null`, `zero`, `random` and `urandom`
(1:3, 1:5, 1:8, 1:9), and `fstat` of its descriptor shows the node, as it was opened once its
name is gone or another's; any other is `EPERM`, as Docker's device cgroup answers. A bind mount takes none
(`EPERM`). `name_to_handle_at` gives a file's inode number as its handle. `open_by_handle_at` opens none:
`EPERM` without `CAP_DAC_READ_SEARCH`, as in Docker's default container, and `ENOSYS` with it.

`O_TMPFILE` creates an unnamed file on a tmpfs mount. Its bytes count against the
mount's size, and the last reference releases the file. An open with `O_EXCL` prevents
the file from ever taking a name (`ENOENT`). Otherwise `linkat` can give it a name
through `/proc/self/fd/N` with `AT_SYMLINK_FOLLOW` or through the descriptor with
`AT_EMPTY_PATH`. Open descriptors and mappings continue to refer to the same file.
A destination on another mount returns `EXDEV`.

The engine prepares unnamed files and copies of image files in a private directory on
the destination volume so that it can publish them with an atomic rename. When the Mac's
temporary directory is on another volume, the engine creates a private directory outside
the guest tree before sandboxing. The sandbox grants access to that directory alone
for staging. The engine removes it on normal exit. A crash or forced termination
can leave a `.dockless-stage.*` directory behind. If no such directory is available,
`O_TMPFILE` on that volume returns `EOPNOTSUPP`.

`setxattr`, `lsetxattr`, `fsetxattr`, `removexattr`, `lremovexattr` and `fremovexattr` change them in the
store, with Linux's checks in Linux's order (`fs/xattr.c`, `security/commoncap.c`):

- The arguments come first. Flags other than `XATTR_CREATE` and `XATTR_REPLACE` get `EINVAL`. An empty name
  or one over 255 bytes gets `ERANGE`, and a value over 64 KB gets `E2BIG`.
- Then the file. A read-only bind mount or volume gets `EROFS`, and an `O_PATH` descriptor `EBADF`. A
  descriptor needs no write access.
- Then the caller. `trusted.*` needs `CAP_SYS_ADMIN`. `security.capability` needs `CAP_SETFCAP`, and any other
  `security.*` needs `CAP_SYS_ADMIN`. `user.*` is only on a regular file or a directory. In a sticky directory
  it needs the directory's owner or `CAP_FOWNER`, and it always needs write permission. Each of these failures
  is `EPERM`, except write permission, which is `EACCES`.
- Then the name. A namespace's prefix alone (`user.`) gets `EINVAL`. A name outside `user.`, `trusted.`,
  `security.` and the names below gets `EOPNOTSUPP`. `XATTR_CREATE` gets `EEXIST` when the name is there,
  and `XATTR_REPLACE` gets `ENODATA` when it is not.

The file's ctime changes and an inotify watch gets `IN_ATTRIB`. An image's file is copied up first, with its
attributes, so the new one sits beside them. A change that fails (a removal of a name the image's file does
not have, say) copies nothing up. A descriptor of the image's file sets on that copy. Once
another file has its path, the descriptor gets `ENOENT`.

Some names have rules of their own:

- `security.capability` must be a v2 value (20 bytes) or a v3 value (24 bytes, with its namespace root's
  uid), else `EINVAL`. A v3 value for uid 0 is kept as the v2 value Linux reads it back as.
- `system.posix_acl_access` and `system.posix_acl_default` get `EOPNOTSUPP` when set and `ENODATA` when
  removed or read. dockless's permission checks do not read ACLs, so a stored ACL would grant nothing.
- `system.ntfs_attrib`, `system.ntfs_acl` and `system.ntfs_crtime` can be set by the file's owner or with
  `CAP_FOWNER`, as ntfs-3g allows. An attribute word must be 4 bytes, a time 8 bytes, and a security
  descriptor at least its 20-byte header, else `EINVAL`. They are never removed (`EPERM`, as ntfs-3g
  answers). This lets a Windows container's tools change a file's NTFS metadata, and a commit writes it out
  as the `MSWINDOWS` and `LIBARCHIVE` records it came from. Other `system.*` names get `EOPNOTSUPP`.

A bind mount has no extended attributes, as Docker Desktop's file shares have none (they are mounted
`no_xattr`). Reading, listing, setting and removing one there all get `EOPNOTSUPP`, after the checks that
come first on Linux: the arguments, `EROFS` for a read-only mount, and the caller's permission. The Mac's
own attributes (`com.apple.*`, dockless's records) never reach the guest, and the guest's never reach the
Mac's files. A program that needs them uses a volume, as with Docker Desktop. A root that is a plain
directory (no name store) and dockless's own files (`/proc`, devices) have none either: reading one there
gets `ENODATA`, a listing is empty, and setting one gets `EOPNOTSUPP`.

A copy-up carries the image entry's attributes into the store in the same transaction as the entry, so no
reader sees the entry without them and a crash leaves neither. As on Linux, a write, a truncation or a
change of owner removes a file's `security.capability`. A commit writes the store's attributes back as the
records above (the NTFS ones as the `MSWINDOWS` and `LIBARCHIVE` records they came from), however many
names there are. It never writes the root's, as Docker's diff never carries the root. An archive extracted
into a store (`docker cp`, `ADD`) sets the attributes its records carry. The archive of a stage's files that
`COPY --from` reads, and a build's exported image, carry all of them. `docker cp` out of a container carries
only `security.capability`, as Docker's does.

#### File capabilities

An exec reads the program's `security.capability`, as Linux's `get_vfs_caps_from_disk` and
`cap_bprm_creds_from_file` do:

- The new permitted set is the file's permitted capabilities that the bounding set has, plus its inheritable
  ones that the thread's inheritable set has. With the file's effective bit, they are all effective.
- If the effective bit is set and a file-permitted capability is not in the bounding set, the exec fails with
  `EPERM`, for root too. Docker's default bounding set has no `CAP_SYS_ADMIN`, so `setcap cap_sys_admin+ep`
  makes a program that does not run.
- Root (real or effective uid 0, without `SECBIT_NOROOT`) still gets root's capabilities. The exception is a
  set-user-ID-root program run by another user, which gets only the file's.
- `no_new_privs` keeps the permitted set from growing.
- File capabilities clear the ambient set.
- An exec that raised the permitted set is secure: it gets `AT_SECURE`, its process is not dumpable, and
  personality flags clear as for a set-ID program.
- A v3 value for a root other than uid 0 belongs to another user namespace and gives nothing. An invalid value
  fails the exec with `EINVAL`.
- An x86 program's file capabilities are ignored, as its set-ID bits are: the translator in its address space
  takes settings from its environment.

`setcap cap_net_raw+ep` on a program lets another user open raw ICMP sockets with it, as on Linux.

## The container file system (the upper layer)

Each root, volume or cache mount is a directory with a SQLite database (`names.db`) for Linux
names, inodes and attributes, and host objects (`data/`) for file contents. A directory uses
this layout if the SQLite `application_id` in the header of `names.db` is `dkln` (0x646b6c6e).
dockless reads the header without opening the database. A user's directory containing an
unrelated `names.db` stays a bind mount.

APFS can fold case and Unicode forms, and host paths stop at 1,024 bytes. Linux distinguishes
`Makefile` from `makefile` and NFC from NFD, and accepts paths up to 4,096 bytes. The table
keeps each name as the guest supplied it, up to 255 bytes. Reads, writes, mmap and clones
operate directly on host files.

The overlay looks up a path in the upper layer first, then in the image's chain. A whiteout
hides a name in the image. An opaque directory hides the whole image directory below it.
Changing an image entry copies it up. For a file, dockless makes a host object for its contents
(a clone where possible) before adding the row.

Threads and containers can change a name between an open's lookup and the open itself. The open then
starts over from the lookup, permissions included: `O_CREAT` alone opens the file another made, or makes
one again if it has gone, `O_EXCL` gives `EEXIST` for one that is there, and an open without `O_CREAT`
gives `ENOENT` only when the name is missing. The host file of a name found is never created by an open.

### Guest OverlayFS

A privileged program in a container can mount an overlay over directories it can
already reach. This is how the [BuildKit container driver](buildkit-native.md)
assembles a snapshot to run the next command in a Dockerfile. The backing
directories can be in the container's filesystem, a volume or a guest tmpfs.
Both `mount` and the [descriptor API](architecture.md#guest-mount-descriptors)
use [guestoverlay.c](../Sources/CDockless/sys/guestoverlay.c).

* `lowerdir` lists directories in decreasing priority, separated by colons.
  `fsconfig` can also append individual directories with `lowerdir+`. An overlay
  with only lower layers is read-only. To write, provide both `upperdir` and
  `workdir` on the same writable filesystem and mount. Keep them separate from
  each other and from the lower directories.
* A lookup searches each component in priority order. A non-directory entry,
  whiteout or opaque directory cuts off lower layers at that point. Directory
  reads merge the names, hiding whiteouts and reporting each name once.
  `statfs` and `fstatfs` identify the mounted filesystem as OverlayFS.
* A write copies the selected lower file and its metadata into the upper
  directory, creating missing parent directories as needed.
  [layerio.c](../Sources/CDockless/sys/layerio.c) stages copies in the work
  directory and publishes them by rename. Deletion leaves a whiteout where
  the name would otherwise reappear. A directory created over a whiteout is
  opaque so that old children stay hidden. The markers persist across unmount
  and remount. With `userxattr` the engine reads and writes markers under
  `user.overlay.` instead of `trusted.overlay.`. Both control prefixes are
  private in the merged view. A character device with device number 0:0
  marks a whiteout in either mode.
* A bind mount or cloned mount namespace retains the same overlay. A different
  upper directory and work directory can share the same lower layers. Use a
  single writer for a given upper and work pair across container engines.
* A lower directory can be a merged directory from another guest overlay.
  Each layer holds a reference to the inner mount, even after a lazy unmount.
  The stack can contain up to four overlays. Escape a control attribute
  intended for the next overlay with one extra `overlay.` prefix per level.
  Upper and work directories must be ordinary writable directories. An
  [ID-mapped mount](idmapped-mounts.md) cannot serve as a backing layer.
* `redirect_dir=on` permits renaming a merged or lower directory. The engine
  moves the upper directory and records where to look for its lower children.
  Redirects stay inside the layer. Without redirect creation, such a rename
  returns `EXDEV`.
* `metacopy=on` copies metadata into a sparse upper file on a permission,
  ownership, timestamp or xattr change. Reads still use the lower data.
  Opening for writing promotes the data into the same upper inode. If a
  tmpfs runs out of space, the lower data remains readable and the write
  can be retried. Reading a pending copy after remounting with `metacopy=off`
  fails with `EIO`. Remount with `metacopy=on` to read it again.
  Indexed hard links and copies of existing split files use full copy-up.
  Executing a split file honors the upper mode and suppresses set-ID and
  file capabilities. `metacopy=on` cannot be combined with `userxattr`.
* A double colon in `lowerdir=metadata::data` starts the data-only layers.
  `fsconfig` can append these with `datadir+`. Only redirected file data
  comes from these layers. Their names are hidden in the merged directory.
* `index=on` keeps a hard link under `workdir/index` for each copied-up
  lower hard-link group. That link can affect the link count and lifetime.
  The engine verifies the upper and ordered lower directory identities
  before reusing the index. `xino=on` encodes the backing device in the
  high bits of inode numbers when they fit.

Keep the backing directories in place while mounted. The engine resolves their
guest paths and verifies their identities. An open file may retain its lower
contents after copy-up. A descriptor mutation can return `ESTALE` if the
visible name has changed identity. Export handles are unsupported. The engine
accepts `volatile` and `xino=auto` with its usual backing-store durability
and inode numbering.

### Containers and build stages

The engine runs in the root's host directory. Its working directory has no host path, so the
engine receives the guest path as `--workdir`. The server also works on the root directly to
read `/etc/passwd`, create the working directory and handle `docker cp` in both directions.
It advances the shared generation after changes so running engines see them.

`docker cp` reads and writes archives using the table, preserving Linux names, owners and modes
without passing names through the host file system. The server ends a chunked archive response
only after reading to EOF and checking the archive writer or host tar process. On failure it
closes the connection without sending the final chunk.

A stage starts with a fresh upper layer over the base's table or `chains/empty`. An inherited stage and a
cache hit use the same rule. A stage without layers has no parent chain and its cache entry starts
with `-`. As a source for `COPY --from` it supplies an empty tree with mode 0755.
Failure to create or open a stage's root stops the build. Each RUN starts in the root's directory
with the lower table and guest working directory supplied to the engine.

The builder writes `COPY` and heredoc files by guest path. It extracts local `ADD` archives and
transfers `COPY --from` entries as archives from the source chain. Wildcard matches come from the chain.
A matching filename with invalid UTF-8 stops the copy and the error names its directory.
The builder applies include and exclude patterns while copying the selected entries.
An explicitly named source must exist even if an exclusion filters it out. When the
destination already has layers, wildcard matches omit character and block devices.

For a `RUN` bind mount, the builder writes only the selected file or directory to the
Mac. A build can reuse that copy for read-only mounts of the same source. Writable
mounts get a separate copy. A cache mount can take its initial contents directly
from the source chain.

Local `ADD` streams plain, gzip, bzip2, xz and zstd tar archives through the same extractor.
It rejects GNU sparse files and unknown entry types. It reads concatenated members through
the end of the compressed input. In the first layer, archive entries from `ADD` belong to root.
Layers preserve character and block devices with their Linux major and minor numbers.

A first-layer `COPY --from` creates a separate copy for each
name with the time of the copy and root ownership unless `--chown` specifies another owner.
It accepts regular files, directories and symlinks. After exclusions, it rejects other types
selected by name or wildcard and skips them inside directories. A short read or error
while hashing or writing the archive fails the copy. Existing directories keep their modes.
New directories take the source modes.

The builder removes mount points it created for a step if the step leaves them empty. A stage's commit
writes the layer from the table: names in byte order, a whiteout as `.wh.<name>`, an opaque directory with
`.wh..wh..opq`.

### `names.db` (SQLite, WAL)

- **`meta(key, value)`**: `format` is the file system version (`NS_FORMAT`, now `"1"`). dockless refuses
  to open any other format.
- **`inode(ino, mode, uid, gid, nlink, rdev, flags, parent, data, ctime, mtime, atime, target)`**
  - `ino`: never used again (`AUTOINCREMENT`). 1 is the root.
  - `mode`, `uid`, `gid`, `rdev`: Linux's.
  - `nlink`: Linux's. A directory's is 2, plus one for each directory in it.
  - `flags`: `NS_OPAQUE` (1) on a directory hides the image's directory of the same path.
  - `parent`: a directory's own parent (a directory has one name). 0 for other inodes.
  - `data`: the id of the inode's host object (below), 0 for none. Opening a format 1 store adds the
    `inode_data` index if absent so collection can look up each host object by id.
  - times: in nanoseconds. A regular file's size, mtime and atime are its host file's, and its ctime is
    the later of the table's and the host file's.
  - `target`: a symlink's target, as written. A symlink's size is the target's length.
- **`dirent(parent, name, ino)`**: one row per name. `name` is the bytes Linux was given. `ino` 0 is a
  whiteout: it hides the image's entry of that name.
- **`xattr(ino, name, value)`**: extended attributes, Linux's limits (names up to 255 bytes, values up to
  64 KB).

The guest sees upper-layer inode numbers with bit 48 set, so they never meet the image's.

### `data/xx/<id>`: host objects

A regular file, a FIFO and a bound unix socket each have a host object. Its id is a random 64-bit number,
and `xx` is the id's top byte in hex. A host object is mode 0600 on the Mac, and its guest mode is the
inode's. Directories, symlinks and devices have no host object.

Directory descriptors are virtual. Path-relative calls such as `openat` and `mkdirat` resolve
from the directory in the store. Unimplemented calls such as `openat2` return `ENOSYS` and go
through the unsupported syscall logger even when passed a virtual descriptor.

Host objects carry two extended attributes:

- **`dev.tnayuki.dockless.ino`**: the inode number within its own file system, in hex. A descriptor open on a host
  object finds its inode through it (fstat, fchmod, fchown, `/proc/self/fd`), even after the file has no name
  left. The number never carries a volume's tree: a volume is tree 2 in one container and tree 1 in another,
  so the tree comes from where the host object is. Size, blocks, atime and mtime are the descriptor's own
  fstat (the host object may have no path left), the rest the inode's.
- **`dev.tnayuki.dockless.origin`**: on a file copied up from the image, which image entry it came from.

### Volumes and cache mounts

In API binds, a source starting with `/`, `.` or `~` is a host path. The server resolves relative
paths from `/` and expands `~` to its home. A structured bind requires a path. Inspect shows the
resolved source and counts only named and anonymous volumes as volume users. Tmpfs mounts have
no external source. In comma-separated options only a whole `ro` marks a mount read-only.
A tmpfs mount (`--tmpfs`, or `Mounts` of type `tmpfs`) is a host directory of the container's that
the engine treats as a tmpfs (`tmpfs=SIZE`): statfs says tmpfs, and its `size=` (`k`, `m`, `g`, `t`
binary suffixes) or `SizeBytes` limits it. The limit is counted again only when the last count plus
the growth since would pass it. A read-only one stays a plain read-only directory.

Bind mounts (`-v /host/path:...`) expose the user's own Mac files with APFS names.
The server passes its bind mounts to the engine with the `caller` option. Under that option, a file the Mac
user owns with no recorded owner (`dev.tnayuki.dockless.owner`) is owned by the calling process's fs uid and
gid, as Docker Desktop's osxfs reported it. A dev container's user (`vscode`, 1000) can therefore read and
write the project, as the devcontainer CLI expects on a Mac, where it does not change the user's uid.
A `chown` records the owner, root's included, and permission checks use that recorded owner from then on.
A file made there is recorded as its creator's. Mounts without `caller` (a build's, `--init`'s, tmpfs) show
the Mac user's files as root's.
Mounts may nest (`-v .:/app` with `-v vol:/app/node_modules`, or a file on `/etc/resolv.conf` inside
a mounted `/etc`), whatever the order of the `-v` flags: the engine sets them up parent first. A path
belongs to the innermost mount at its place, whether bind or volume. Without the layers, the lookup
keeps the guest path it has reached, so it enters a mount by its place, not by a host path. Two mounts
of one directory thus stay apart. As in Docker, an inner mount point is created in the outer mount's
source, not in the root it hides. In a read-only source, the mount point must already exist. A mount
point cannot be removed or renamed. As on Linux, `unlink`, `rmdir` and `rename` give `EBUSY` after
their own errors (`EXDEV`, `EROFS` from a read-only parent, `ENOENT`, `ENOTDIR`, `EISDIR`), and the
Mac's file stays. A file mounted on `/etc/hosts` or `/etc/resolv.conf` replaces the engine's own. If
the image has a link there, the mount sits at the link's target.
A volume or cache mount has its own database and host objects and no lower layer. Each engine
opens it as it opens the root. The root's connection routes requests by mount point.

- **Inode numbers.** The root identifies an inode on mount `t` by `(t << 40) | ino`, where `ino` is
  local to the mount. Mounts are numbered 1 to 63 in mount order. The container root is 0.
  Lookups at or below a mount point start at the mounted root and never see image entries there.
- **Across mounts.** A rename or hard link across file systems gives `EXDEV`, as on Linux
  (`mv` copies). `rmdir`, `unlink` or `rename` of the mount's place is `EBUSY`.
- **Read-only** (`:ro`, `ro` of a cache mount): every change to its rows, and every write to its host
  objects, is `EROFS`. The engine still opens it to read and write its database, since SQLite writes its WAL
  index even to read.
- **Generations.** Each mount has a generation of its own, in shared memory named after its
  directory, so a change one container makes is seen by every other that mounts it. A process's lookups
  remember the generations of the root and all its mounts.
- **Making one.** A new volume starts as a copy of the container's directory where it is first mounted
  (its entries, and its own mode, owner and times), as Docker's does: the server writes that tree as an
  archive and extracts it into a directory beside the final name, then renames it into place.
  A cache mount starts empty with the mount's `mode`, `uid` and `gid`, or as a copy of `from`'s `source`
  (that stage's or image's chain).

Cache mounts share one lock per ID at `b/mounts/<sha256>.lock`. A RUN takes these locks in
path order before using the mounts. The builder looks first in `b/mounts`, then in `store.noindex/m`.
A new cache appears only after initialization. Shared users release the lock before
RUN, locked users hold it through RUN, and a private user finding it busy gets a temporary cache.

### Writes and crashes

- **Each change is one transaction** (`BEGIN IMMEDIATE`). The journal is WAL with `synchronous=NORMAL`: a
  crash of dockless loses nothing committed. A crash of the Mac may lose the last transactions, never the
  database's consistency. The log is written into the database, and both synced, each 4000 pages (16 MB),
  not SQLite's 1000: a sync holds up every other change of the store.
- **A host object is made before the rows that name it are committed.** It is removed only after those
  rows are gone. A crash halfway leaves, at most, a host object that no row names, which `ns_gc` removes.
- **The `dev.tnayuki.dockless.ino` attribute is set right after the row commits.** A crash between the two
  leaves a host object without it. A descriptor opened on that file later is answered with the host
  file's owner and mode until the attribute is set again: `ns_gc` sets it on every named host object
  that lacks it.
- **Removal.** When a file's last name goes, its row stays with `nlink` 0, and its host object is unlinked.
  Descriptors open on it keep reading and writing the unlinked host file, as on Linux. `ns_gc` removes rows
  that no name has, and host objects that no row has. It can run only when no process is using the file system (no
  table yet records which process holds which unlinked inode): the server runs it on a container's root
  each time it starts the container, before its engine, unless a `docker cp` is writing into it then.
  Volumes and build cache mounts, which other containers may be using, are not collected.
- **File contents** are not part of a transaction. A write reaches the host file as it would on Linux, and
  `fsync` is the guest's to call.

On APFS a sync can allocate a small file's holes. Before `fsync` or `fdatasync` the
[engine](../Sources/CDockless/sys/file.c) walks a sparse file of up to 16 MiB through
a separate open description, leaving the caller's offset alone. If the allocation
grows it keeps the old extents for `SEEK_DATA` and `SEEK_HOLE` in a cache of 64 files
with up to 64 holes each. It checks the device, inode, size, modification and change
times, and reads back the hole to check it still holds zeros. An incomplete walk,
an evicted entry or a failed check leaves the answer to the host filesystem.

### Several processes

Every dockless process on a root (the container's engine, `docker exec`'s, a build step's) opens the database
itself, with one connection per process. A process forked from one with a connection opens its own and
never uses or closes the parent's. A writer waits up to 30 s for another. Lookups are remembered per
process, keyed by a generation that every change moves. The generation is shared by all processes on the
root (POSIX shared memory named after the resolved directory). After extracting an archive the server
increments the path, permission and overlay generations in place, so running engines see the writes.
Discarding a root or mount removes its path and overlay generations and its event ring. This
also applies to build stages and private caches.

An inode's row, and that it has no extended attributes, is kept in memory too (`row_cached` in
[store.c](../Sources/CDockless/sys/store.c)): an open asks for them several times, and a read of the
database takes and drops a file lock each time. A kept row is good while nothing was committed since it was
read. That is told from the header of SQLite's WAL index, which every commit of any process rewrites and
which SQLite itself compares to see whether its page cache is still good. The engine reads it in SQLite's own
mapping of `names.db-shm`, got through the file's methods (`SQLITE_FCNTL_FILE_POINTER`, `xShmMap`). It never
opens that file itself, since closing a descriptor of it would drop the locks SQLite holds on it. The
header is there twice. Two copies that differ mean a commit is being written, and the row is then read
from the database. A regular file's size and times are its host file's, asked for each time.

A host object belongs to one inode for good, so a process remembers which one by the host file's device,
inode number and birth time (`ov_ns_inode` in [overlay.c](../Sources/CDockless/sys/overlay.c)), from its
making or from the first read of its `dev.tnayuki.dockless.ino`. A host file without the attribute is not
remembered, since it may be set later.

### Watching (inotify)

Guest directories have no host paths for FSEvents to watch. As on Linux, inotify watches
inodes. Watching an image entry first copies it up.

- **Events.** Each file system has a ring of its last 4,096 events in shared memory (`/dkle.<hash of
  its directory>`), written by every process that changes it: a name made, removed or moved (with the
  directory, the name and the entry's inode; a rename's two halves share a cookie), an inode's attributes
  changed, a file written (`IN_MODIFY`, with the name it has then) and its last descriptor opened to write
  closed (`IN_CLOSE_WRITE`). A copy up writes none, since nothing the guest sees changes. While an engine
  watches a store itself, it also writes its own opens (`IN_OPEN`), reads and directory listings
  (`IN_ACCESS`) and read-only closes (`IN_CLOSE_NOWRITE`), for descriptors opened since; another container's
  on a shared volume are not told. A watching process reads the rings it watches every 20 ms, and at the end of a call that filled a quarter of one. One too far behind gets `IN_Q_OVERFLOW`.
- **Merging.** An `IN_MODIFY` or `IN_ACCESS` of the inode the last event was about is left out while no reader has read
  that one yet, and a watch's queue drops an event the same as its last unread one, as Linux merges them.
- **Delivery** follows Linux: a directory's watch hears its entries by name, a file's watch hears itself,
  and an inode's last name gone ends its watch (`IN_DELETE_SELF`, `IN_IGNORED`). An `IN_ONESHOT` watch
  ends with its first event. A read takes what the rings hold at once, without waiting for the next tick,
  and so does a change of the watches, so an event goes to the watches there were when it happened.
- **A tmpfs mount** (`-v DIR:PATH:tmpfs=SIZE`) gets the same ring, in the engine's own memory since only it
  changes the mount, made when the mount is first watched and written only while a watch is on it. Its
  watches are by host inode. The engine writes every event Linux has for the calls it makes there: opens
  (`IN_OPEN`, and `IN_CREATE` for a file the open made), reads (`IN_ACCESS`), writes and truncations
  (`IN_MODIFY`), each descriptor's last close (`IN_CLOSE_WRITE` or `IN_CLOSE_NOWRITE`), names made, removed
  and moved, and attributes changed. An exchange is two moves; a rename onto the same file is none. A file a
  rename replaces gets `IN_ATTRIB`, and `IN_DELETE_SELF` once no name or descriptor of it is left. A file
  still open after its last name is gone is told of by the name it was opened with, as Linux still finds
  its directory, except to a watch with `IN_EXCL_UNLINK`. `/proc/<pid>/fdinfo` lists each watch's mask.
- **dnotify** (`F_NOTIFY`) takes the same events as they are written, not from the ring, so its signal is
  pending before the call that made the change returns, as on Linux: `F_SETSIG`'s with `POLL_MSG` and the
  descriptor, or `SIGIO`. A directory hears its own inode's changes and its entries', `DN_RENAME` only for
  a rename within it, and once unless `DN_MULTISHOT`. A close of the directory in the descriptor table that
  asked ends it, whatever duplicates are left. In a bind mount it hears the container's own
  changes, not the Mac's.
- **A bind mount** has a tmpfs mount's ring for the container's own calls, with the same events in the same
  order. What the Mac, or another container, changes there comes from FSEvents by the host path, with this
  engine's own changes marked (`MarkSelf`) and left out, so each is told once. FSEvents merges flags, reports
  no opens, reads or closes without a write (a write is `IN_MODIFY` and `IN_CLOSE_WRITE`), gives a rename's
  halves no cookie, and comes about 20 ms late. A change of the Mac's that FSEvents merges with one of the
  container's to the same file is left out with it.
- **FSEvents' streams.** An inotify instance has one stream for each bind mount it watches, on the directory that
  all its watches there are under (a watched file's directory). FSEvents is recursive, so a watch added under
  that directory needs no new stream, and one removed leaves the stream until the mount's last watch goes. A
  watch elsewhere in the mount widens the stream to the directory both are in, at most as often as the path is
  deep. The wider stream starts before the old one stops. The old one is heard up to the event id of that moment
  and the wider one after it, so a change is neither lost nor told twice. The old one stops
  two seconds later, once FSEvents has handed over all it has for it. When no wider stream can be started, the
  one there is stays, and the next watch added tries again. A watch takes only events after the id at the time
  it was added. FSEvents gives a change its id some 10 ms late, so during a watch's first second a file whose
  ctime is older than the watch is also taken as unchanged (on APFS, whose times are exact). When FSEvents drops
  events (`MustScanSubDirs`), the reader gets `IN_Q_OVERFLOW`, as from a full queue on Linux. The engine
  looks up each path by its hash and drops what no watch covers, so changes elsewhere under the
  directory cost it little. Watches in a root with APFS names in place work the same way, by their path alone.

### Rules

- **Errors** are negative Linux errnos.
- **Limits.** A name is 1 to 255 bytes, with no `/` or NUL, and is not `.` or `..`. The tables put no
  limit on depth or path length. Guest paths have Linux's 4,096-byte limit. A symlink's target
  is under 4,096 bytes.
- **Directory listings.** A descriptor lists a directory once, at its first `getdents` (and again after a
  seek to 0). It lists upper names first, then image names the upper layer neither has nor hides.
  `d_off` is the position in that list, stable for that descriptor whatever changes meanwhile.

### Not yet

- **Small files in the table.** Files up to 16 KB (one host page) as blobs in `names.db`, copied out to a
  host object when mapped or opened for writing. This was the fastest option measured, but it is not in
  format 1. Adding the column will make the format 2; the limit itself is decided file by file (does a row
  have contents, or a host object's id?), so changing it later will not change the format again.
- **A session table** would track which processes still hold each unlinked inode so `ns_gc` can
  run while the file system is in use.

## The layout before 0.4.0

dockless reads and writes existing host directories with APFS names in place. It never creates
a root, volume or cache mount in this layout or migrates one automatically. Both layouts use
the same images.

- **Containers.** Each process picks the root at startup. It uses `store.noindex/c/<id>` if
  present, otherwise `c/<id>/rootfs`. A root in the layout before 0.4.0 with an empty
  `c/<id>/lower` runs without a lower table.
- **Volumes.** Both layouts can mount an existing `volumes/<name>`. A container using the
  layout before 0.4.0 gets an error if it requests a new volume or one in `store.noindex/v`.
  The error comes before any allocation.
- **Cache mounts.** A build reuses `b/mounts/<sha256 of id>` when present, with the same lock
  per ID as a mount in `store.noindex/m`.
