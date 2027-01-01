# ID-mapped mounts

An ID-mapped bind mount lets two guest paths present different owners for the
same files. For example, a UID map of `0 2000 100` makes a file stored with UID
1 appear to belong to UID 2001 through the mapped mount. Changing the owner to
UID 2003 through that mount stores UID 3. Other aliases still show the stored
UID. The inode and its contents stay the same.

## Creating a mapping

1. Create a user namespace with `unshare(CLONE_NEWUSER)` or
   `clone(CLONE_NEWUSER)`. Open `/proc/<pid>/ns/user` to retain a reference
   to the namespace and its initially empty maps.
2. Write `/proc/<pid>/uid_map` and `/proc/<pid>/gid_map`. Each line contains
   three decimal numbers giving the first namespace ID, the first ID in the
   initial guest namespace and the range length. Each map accepts a single
   write and requires disjoint ranges on both sides. A caller in the initial
   namespace with the relevant capability can configure a child's maps.
   Other callers can map only the creator's own UID or GID. For such a GID
   map, write `deny` to `setgroups` first.
3. As a privileged guest, create a detached bind clone of an ordinary guest
   directory or tmpfs with `open_tree(OPEN_TREE_CLONE)`. Use `mount_setattr`
   with `MOUNT_ATTR_IDMAP` and the user namespace descriptor, then attach
   the tree with `move_mount`. The mount retains both maps even after the
   creating task exits and the namespace descriptor closes. Bind clones,
   namespace copies and propagated mounts inherit the mapping.

## Ownership and permissions

The engine translates stored IDs for access checks, `stat`, `fstat` and
`statx`. Creation and `chown` translate IDs in the reverse direction.
Permission checks use the logical mount of each path component or the mount
retained by an open descriptor. Unmapped owners appear as the overflow ID
65534. Creation and ownership changes fail if the required IDs cannot be
represented. Binding a Unix socket to a pathname checks the mapped parent
directory's write and search permissions. The new socket inherits the
parent group in a setgid directory. A missing mapping for that group
prevents the bind.

A detached tree must be private and have no existing map or active writers.
The initial user namespace cannot supply an ID map. Synthetic filesystems
and guest OverlayFS mounts cannot receive one. A new user namespace drops
the capabilities of the initial namespace, clears the bounding set and sets
`no_new_privs`. Authorization uses the process's actual credentials in the
initial namespace. UID and GID queries translate the results into the calling
process's namespace. Nested user namespaces and namespace-scoped capabilities
are unavailable. Execution through an ID-mapped mount uses mapped ownership
for access and set-ID bits. File capabilities on that mount are suppressed.

The [guest probe](../scripts/buildkit-native/idmap.c) runs on ARM64 and
x86-64. It checks retained descriptors, one-time map configuration, file
ownership, non-root access, creation, `chown`, bind aliases and error cases.
It also exercises Unix sockets in the name store and tmpfs. Two concurrent
callers compete for one pathname. The caller that receives `EADDRINUSE`
must still be able to bind its socket to a different name.
