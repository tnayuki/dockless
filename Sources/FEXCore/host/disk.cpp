// Translations kept across engine processes (docs/x86.md, "Translations on disk"). Each process maps
// the segments already written for its image, and writes what it compiled as one new segment at exit.
// A segment is immutable once renamed into place: a header, records, and an index sorted by key.
#include "Disk.h"
#include <algorithm>
#include <cerrno>
#include <dirent.h>
#include <fcntl.h>
#include <mutex>
#include <stdio.h>
#include <stdlib.h>
#include <string>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <unordered_set>
#include <vector>
#include <xxhash.h>

namespace disk {
namespace {
constexpr char magic[8] = {'D', 'K', 'L', 'X', '8', '6', 'C', '2'};
constexpr U page = 4096;
constexpr size_t max_segments = 8;              // more, and the next process merges them into one
constexpr size_t max_pending = 64 << 20;        // bytes queued by one process; later blocks are not kept
constexpr size_t flush_at = 16 << 20;           // write a segment before exit once this much is queued
constexpr size_t max_directory = 256 << 20;     // a merge keeps the newest records up to this size
constexpr time_t stale = 7 * 24 * 3600;         // other builds' segments, unused this long, are removed

struct Header {
  char magic[8];
  uint8_t key[16];
  U count, index, sum;  // records, index offset, checksum()
};
// Followed by exits, guest opcodes, relocations, Arm code and input bytes, each padded to 8 bytes.
struct Record {
  U pc;
  uint32_t end, entry, arm;  // end - pc, Arm entry offset, Arm bytes
  uint16_t low, input, exits, ops, relocs;
  uint8_t compat, movable;
};
static_assert(sizeof(Header) == 48 && sizeof(Record) == 32);
static_assert(sizeof(Exit) == 16 && sizeof(Op) == 16);
struct Index {
  U key, offset;
};
struct Segment {
  const uint8_t *base;
  size_t size;
  const Index *index;
  size_t count;
};

// The records, then the index seeded with the records' hash.
U checksum(const void *data, size_t n, const void *index, size_t m) {
  return XXH3_64bits_withSeed(index, m, XXH3_64bits(data, n));
}
U pad8(U n) { return (n + 7) & ~U(7); }

char directory[1024];
uint8_t build[16];
char prefix[33];
char nonce[17];  // this process's file names, unlike any earlier process's with the same PID
// Never destroyed: guest tasks still compiling when the engine calls exit() keep using them after
// flush_at_exit and while static destructors run.
std::vector<Segment> &segments = *new std::vector<Segment>;  // fixed after open
std::mutex &lock = *new std::mutex;                          // the queue below
std::vector<uint8_t> &pending = *new std::vector<uint8_t>;
std::vector<Index> &pending_index = *new std::vector<Index>;
size_t queued, written_segments;
bool closed;  // flushed at exit; later blocks are not kept
U found, kept, mapped;

// Check a record entirely within the data area. A damaged segment must not
// make the engine write outside the block it publishes.
bool view(const uint8_t *base, U offset, U limit, Entry &e) {
  if (offset % 8 || offset > limit || limit - offset < sizeof(Record)) return false;
  Record r;
  memcpy(&r, base + offset, sizeof r);
  U exits = U(r.exits) * sizeof(Exit), ops = U(r.ops) * sizeof(Op), relocs = U(r.relocs) * sizeof(Reloc);
  U total = sizeof r + exits + ops + relocs + pad8(r.arm) + pad8(r.input);
  if (total > limit - offset || !r.arm || r.arm % 4 || r.entry >= r.arm || !r.input || r.low + U(r.input) > page ||
      !r.end || r.compat > 1 || r.movable > 1 || (r.relocs && !r.movable))
    return false;
  auto p = base + offset + sizeof r;
  auto exit = reinterpret_cast<const Exit *>(p);
  for (size_t i = 0; i < r.exits; i++)
    if (exit[i].HostOffset % 4 || exit[i].HostOffset + 4 > r.arm) return false;
  auto op = reinterpret_cast<const Op *>(p + exits);
  for (size_t i = 0; i < r.ops; i++)
    if (op[i].HostEntryOffset < 0 || U(op[i].HostEntryOffset) >= r.arm) return false;
  auto reloc = reinterpret_cast<const Reloc *>(p + exits + ops);
  for (size_t i = 0; i < r.relocs; i++) {
    auto &x = reloc[i];
    U size = x.kind == Reloc::move ? 16 : 8;
    if (x.kind > Reloc::literal || x.reg > 31 || x.offset % 4 || x.offset + size > r.arm) return false;
  }
  auto arm = p + exits + ops + relocs;
  e = {r.pc, r.pc + r.end, r.entry, r.low, bool(r.compat), bool(r.movable), {arm + pad8(r.arm), r.input},
       {arm, r.arm}, {exit, r.exits}, {op, r.ops}, {reloc, r.relocs}};
  return true;
}

void append(std::vector<uint8_t> &data, std::vector<Index> &index, U key, const Entry &e) {
  Record r{e.pc,
           uint32_t(e.end - e.pc),
           uint32_t(e.entry),
           uint32_t(e.arm.size()),
           uint16_t(e.low),
           uint16_t(e.input.size()),
           uint16_t(e.exits.size()),
           uint16_t(e.ops.size()),
           uint16_t(e.relocs.size()),
           e.compat,
           e.movable};
  index.push_back({key, data.size()});
  auto put = [&](const void *p, size_t n) {
    auto b = static_cast<const uint8_t *>(p);
    data.insert(data.end(), b, b + n);
    data.resize(pad8(data.size()));
  };
  put(&r, sizeof r);
  put(e.exits.data(), e.exits.size_bytes());
  put(e.ops.data(), e.ops.size_bytes());
  put(e.relocs.data(), e.relocs.size_bytes());
  put(e.arm.data(), e.arm.size());
  put(e.input.data(), e.input.size());
}

bool fits(const Entry &e) {
  return e.input.size() && e.input.size() <= page && e.arm.size() && e.arm.size() < (1u << 31) &&
         e.exits.size() < 65536 && e.ops.size() < 65536 && e.relocs.size() < 65536 && (e.movable || e.relocs.empty()) && e.end > e.pc && e.end - e.pc <= 2 * page;
}

// Write the records as a new segment: a temporary file renamed into place whole, never over
// another file. False if records were given and are not in place.
bool write_segment(const std::vector<uint8_t> &data, std::vector<Index> index, const char *tag) {
  if (index.empty()) return true;
  std::stable_sort(index.begin(), index.end(), [](const Index &a, const Index &b) { return a.key < b.key; });
  for (auto &i : index) i.offset += sizeof(Header);
  Header h{};
  memcpy(h.magic, magic, sizeof magic);
  memcpy(h.key, build, sizeof build);
  h.count = index.size();
  h.index = sizeof h + data.size();
  h.sum = checksum(data.data(), data.size(), index.data(), index.size() * sizeof(Index));
  mkdir(directory, 0700);
  char tmp[1100], name[1100];
  snprintf(tmp, sizeof tmp, "%s/tmp.%d.%s.%zu", directory, getpid(), nonce, written_segments);
  snprintf(name, sizeof name, "%s/%s-%d-%s-%s%zu.seg", directory, prefix, getpid(), nonce, tag, written_segments++);
  int fd = ::open(tmp, O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600);
  if (fd < 0) return false;
  auto all = [fd](const void *p, size_t n) {
    for (auto b = static_cast<const uint8_t *>(p); n;) {
      ssize_t k = write(fd, b, n);
      if (k <= 0) return false;
      b += k;
      n -= size_t(k);
    }
    return true;
  };
  bool ok = all(&h, sizeof h) && all(data.data(), data.size()) && all(index.data(), index.size() * sizeof(Index));
  close(fd);
  if (ok && !renamex_np(tmp, name, RENAME_EXCL)) return true;
  unlink(tmp);
  return false;
}

void flush_locked() {
  write_segment(pending, std::move(pending_index), "");
  pending.clear();
  pending_index.clear();
}

void flush_at_exit() {
  std::lock_guard guard(lock);
  flush_locked();
  closed = true;
}

// Map a whole segment after checking its header, key, index and checksum.
bool map_segment(const char *path, Segment &s) {
  int fd = ::open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return false;
  struct stat st;
  void *p = MAP_FAILED;
  if (!fstat(fd, &st) && st.st_size >= off_t(sizeof(Header)))
    p = mmap(nullptr, size_t(st.st_size), PROT_READ, MAP_PRIVATE, fd, 0);
  close(fd);
  if (p == MAP_FAILED) return false;
  auto base = static_cast<const uint8_t *>(p);
  size_t size = size_t(st.st_size);
  Header h;
  memcpy(&h, base, sizeof h);
  bool ok = !memcmp(h.magic, magic, sizeof magic) && !memcmp(h.key, build, sizeof build) && h.index % 8 == 0 &&
            h.index >= sizeof h && h.index <= size && h.count == (size - h.index) / sizeof(Index) &&
            h.index + h.count * sizeof(Index) == size &&
            checksum(base + sizeof h, h.index - sizeof h, base + h.index, size - h.index) == h.sum;
  if (!ok) {
    munmap(p, size);
    return false;
  }
  s = {base, size, reinterpret_cast<const Index *>(base + h.index), h.count};
  return true;
}

struct Listed {
  std::string path;
  time_t mtime;
};

// This build's segments, newest first. Other builds' segments and abandoned
// temporary files are removed once unused for a while.
std::vector<Listed> list() {
  std::vector<Listed> ours;
  DIR *d = opendir(directory);
  if (!d) return ours;
  time_t now = time(nullptr);
  while (auto ent = readdir(d)) {
    std::string name = ent->d_name, path = std::string(directory) + "/" + name;
    bool segment = name.size() > 4 && name.ends_with(".seg"), temporary = name.starts_with("tmp.");
    if (!segment && !temporary) continue;
    struct stat st;
    if (lstat(path.c_str(), &st) || !S_ISREG(st.st_mode)) continue;
    if (segment && name.starts_with(prefix) && name[32] == '-') {
      ours.push_back({path, st.st_mtime});
    } else if (now - st.st_mtime > (temporary ? 3600 : stale)) {
      unlink(path.c_str());
    }
  }
  closedir(d);
  std::sort(ours.begin(), ours.end(), [](const Listed &a, const Listed &b) { return a.mtime > b.mtime; });
  return ours;
}

// Merge many segments into one, the newest copy of each translation first,
// then remove the inputs once the result is in place. Processes still mapping them keep their pages.
void merge(const std::vector<Listed> &files) {
  std::vector<Segment> inputs;
  std::vector<const Listed *> merged;
  for (auto &f : files) {
    Segment s;
    if (map_segment(f.path.c_str(), s)) {
      inputs.push_back(s);
    }
    merged.push_back(&f);
  }
  std::vector<uint8_t> data;
  std::vector<Index> index;
  std::unordered_set<U> seen;
  for (auto &s : inputs) {
    for (size_t i = 0; i < s.count && data.size() < max_directory; i++) {
      Entry e;
      if (!view(s.base, s.index[i].offset, U(reinterpret_cast<const uint8_t *>(s.index) - s.base), e)) continue;
      // A movable translation serves its bytes at any address: one copy of each is enough.
      U key = s.index[i].key;
      U h = XXH3_64bits_withSeed(e.input.data(), e.input.size(), (e.movable ? key : e.pc * 2 + e.compat) + (e.low << 48));
      if (seen.insert(h).second) append(data, index, key, e);
    }
  }
  bool published = write_segment(data, std::move(index), "m");
  for (auto &s : inputs) munmap(const_cast<uint8_t *>(s.base), s.size);
  if (published)
    for (auto f : merged) unlink(f->path.c_str());
}
}  // namespace

Mode mode() {
  static Mode m = [] {
    const char *e = getenv("DOCKLESS_X86_CACHE");
    if (e && !strcmp(e, "0")) return off;
    if (e && !strcmp(e, "verify")) return verify;
    return on;
  }();
  return directory[0] ? m : off;
}

void open(const uint8_t key[16]) {
  if (!directory[0]) return;
  memcpy(build, key, sizeof build);
  for (int i = 0; i < 16; i++) snprintf(prefix + 2 * i, 3, "%02x", build[i]);
  if (mode() == off) return;
  snprintf(nonce, sizeof nonce, "%08x%08x", arc4random(), arc4random());
  mkdir(directory, 0700);
  char lockpath[1100];
  snprintf(lockpath, sizeof lockpath, "%s/lock", directory);
  int fd = ::open(lockpath, O_CREAT | O_RDWR | O_CLOEXEC, 0600);
  int locked = -1;  // one merge at a time; mapping needs no lock
  while (fd >= 0 && (locked = flock(fd, LOCK_EX)) && errno == EINTR) {}
  auto files = list();
  if (files.size() > max_segments && !locked) {
    merge(files);
    files = list();
  }
  if (fd >= 0) close(fd);
  for (auto &f : files) {
    Segment s;
    if (map_segment(f.path.c_str(), s)) {
      segments.push_back(s);
      mapped += s.count;
    }
  }
  atexit(flush_at_exit);
}

U content_key(bool compat, U pc, const uint8_t *page_bytes) {
  U off = pc & (page - 1), n = std::min<U>(16, page - off);
  return XXH3_64bits_withSeed(page_bytes + off, n, off << 1 | compat);
}

bool find(U key, bool compat, U pc, const uint8_t *page_bytes, Entry &out) {
  for (auto &s : segments) {
    U limit = U(reinterpret_cast<const uint8_t *>(s.index) - s.base);
    auto at = std::lower_bound(s.index, s.index + s.count, key, [](const Index &i, U k) { return i.key < k; });
    for (; at != s.index + s.count && at->key == key; ++at) {
      if (view(s.base, at->offset, limit, out) && out.compat == compat &&
          (out.pc == pc || (out.movable && !compat && ((out.pc ^ pc) & (page - 1)) == 0)) &&
          !memcmp(out.input.data(), page_bytes + out.low, out.input.size())) {
        __atomic_fetch_add(&found, 1, __ATOMIC_RELAXED);
        return true;
      }
    }
  }
  return false;
}

void save(U key, const Entry &e) {
  if (mode() == off || !fits(e)) return;
  std::lock_guard guard(lock);
  if (closed) return;
  size_t before = pending.size();
  if (queued + 64 + e.input.size() + e.arm.size() + (e.exits.size() + e.ops.size() + e.relocs.size()) * 16 > max_pending)
    return;
  append(pending, pending_index, key, e);
  queued += pending.size() - before;
  kept++;
  if (pending.size() >= flush_at) flush_locked();
}

void stats() {
  if (mode() == off) return;
  fprintf(stderr, "[dockless] FEX disk %zu segments %llu mapped %llu found %llu kept\n", segments.size(), mapped, found,
          kept);
}
}  // namespace disk

// Set by the engine before it enters its sandbox, which allows this directory.
void fex_cache_dir(const char *dir) { strlcpy(disk::directory, dir, sizeof disk::directory); }

// What was compiled since the last segment, written now (a process that ends with _exit)
void fex_cache_flush(void) { disk::flush_at_exit(); }
const char *fex_cache_path(void) { return disk::directory[0] ? disk::directory : nullptr; }
