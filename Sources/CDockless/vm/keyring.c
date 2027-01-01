// Kernel keyrings are local to this engine. A session keyring is a credential reference,
// inherited across clone and exec. Never forward a key operation to the Mac.
#include "vm.h"

struct session_ring {
  struct session_ring *next;
  int refs, serial;
  uint32_t uid, gid, perm;
  char name[];
};
static struct session_ring *rings;
static int next_id = 1;

void session_leave_locked(vtask_t *t) {
  struct session_ring *r = t->session_ring;
  t->session_ring = NULL;
  if (!r || --r->refs) return;
  struct session_ring **p = &rings;
  while (*p != r) p = &(*p)->next;
  *p = r->next;
  free(r);
}
void session_inherit_locked(vtask_t *t, vtask_t *parent) {
  if ((t->session_ring = parent->session_ring)) t->session_ring->refs++;
}
static unsigned rights(const vtask_t *t, const struct session_ring *r) {
  int shift = t->ids.fs_uid == r->uid ? 16 : t->ids.fs_gid == r->gid ? 8 : 0;
  unsigned possessor = t->session_ring == r ? r->perm >> 24 : 0;
  return (possessor | (r->perm >> shift)) & 63;
}
static int join_locked(vtask_t *t, const char *name) {
  struct session_ring *r = NULL;
  if (name) {
    if (*name == '.') return -EPERM;
    for (r = rings; r; r = r->next) if (!strcmp(r->name, name) && (rights(t, r) & 8)) break;
  }
  if (!r) {
    if (!name) name = "_ses";
    if (next_id == INT32_MAX) return -28;
    r = calloc(1, sizeof *r + strlen(name) + 1);
    if (!r) return -ENOMEM;
    r->serial = next_id++;
    r->uid = t->ids.fs_uid; r->gid = t->ids.fs_gid;
    r->perm = 0x3f030000;
    strcpy(r->name, name);
    r->next = rings; rings = r;
  }
  r->refs++;
  session_leave_locked(t);
  t->session_ring = r;
  return r->serial;
}
int64_t do_keyctl(vtask_t *t, const uint64_t *a) {
  // Retain the default container policy. Only privileged containers can create a session.
  if (!t->session_ring && !dkl_cap(&t->caps, 21)) return -EPERM;
  char name[4096], desc[4200];
  int op = (int)a[0], id = (int)a[1], n = 0;
  if (op == 1 && a[1]) {
    int e = user_str(t->mm, a[1], name, sizeof name);
    if (e) return e;
  }
  pthread_mutex_lock(&proc_lock);
  struct session_ring *r = t->session_ring;
  int result;
  if (op == 1) result = join_locked(t, a[1] ? name : NULL);
  else if (!op && id == -3 && !r && a[2]) result = join_locked(t, NULL);
  else if (!r || (id != -3 && id != r->serial)) result = -126;  // ENOKEY
  else if (op == 0) result = (rights(t, r) & 8) ? r->serial : -EACCES;
  else if (op == 5) {  // SETPERM
    if (a[2] & ~0x3f3f3f3full) result = -EINVAL;
    else if (!(rights(t, r) & 32) || (r->uid != t->ids.fs_uid && !dkl_cap(&t->caps, 21))) result = -EACCES;
    else { r->perm = (uint32_t)a[2]; result = 0; }
  } else if (op == 6) {  // DESCRIBE includes the final NUL
    if (!(rights(t, r) & 1)) result = -EACCES;
    else result = n = snprintf(desc, sizeof desc, "keyring;%u;%u;%08x;%s", r->uid, r->gid, r->perm, r->name) + 1;
  } else if (op == 11) result = rights(t, r) & 2 ? 0 : -EACCES;  // no linked keys
  else result = -95;
  pthread_mutex_unlock(&proc_lock);
  if (n && a[2] && a[3] >= (unsigned)n && user_write(t->mm, a[2], desc, (size_t)n)) return -EFAULT;
  return result;
}
