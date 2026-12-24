// Job objects: a set of the container's processes and its limit flags. Of the limits, only
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE does anything: the job's processes ended when its last handle closes.
// The rest (times, memory, breakaway) are kept to be read back, not enforced.
#include "nt.h"

#define JOB_MAX 256
#define KILL_ON_CLOSE 0x2000u
#define NT_PROCESS ((uint64_t)-1)  // (the current process's pseudo-handle)

typedef struct nt_job {
  int refs;  // the handles to it
  uint8_t limits[0x90];  // JOBOBJECT_EXTENDED_LIMIT_INFORMATION as set (its basic part's LimitFlags at 0x10)
  int n;
  nt_proc *procs[JOB_MAX];
  struct nt_job *next;
} nt_job;
static nt_job *jobs;  // every job of the container's processes

static nt_job *job_of(uint64_t h) {
  nt_handle *o = nt_get(h);
  return o && o->kind == NT_OBJ && !strcmp(o->path, "Job") ? o->data : NULL;
}

static nt_proc *proc_of(uint64_t h) {
  if (h == NT_PROCESS) return self->nt->proc;
  nt_handle *o = nt_get(h);
  return o && o->proc ? o->proc : NULL;
}

static int has(nt_job *j, nt_proc *p) {
  for (int i = 0; i < j->n; i++)
    if (j->procs[i] == p) return 1;
  return 0;
}

static void terminate(nt_job *j, uint32_t status, nt_proc *spare) {
  for (int i = 0; i < j->n; i++)
    if (j->procs[i] != spare && !j->procs[i]->done) nt_proc_kill(j->procs[i], status);
}

void nt_job_retain(nt_handle *o) {
  if (o->kind == NT_OBJ && !strcmp(o->path, "Job") && o->data) ((nt_job *)o->data)->refs++;
}

// a handle to a job closed: the last one ends its processes if it was set to (not the one closing it, which is
// ending or goes on as Windows' own would only if it were outside the job)
void nt_job_release(nt_handle *o) {
  if (o->kind != NT_OBJ || strcmp(o->path, "Job") || !o->data) return;
  nt_job *j = o->data;
  o->data = NULL;
  if (--j->refs > 0) return;
  uint32_t flags;
  memcpy(&flags, j->limits + 0x10, 4);
  if (flags & KILL_ON_CLOSE) terminate(j, 0, self && self->nt ? self->nt->proc : NULL);
  for (int i = 0; i < j->n; i++) nt_proc_put(j->procs[i]);
  for (nt_job **q = &jobs; *q; q = &(*q)->next)
    if (*q == j) { *q = j->next; break; }
  free(j);
}

static int nt_proc_in_job(nt_proc *p, uint64_t job);

uint32_t nt_jobs(const char *name, uint64_t *a) {
  if (!strcmp(name, "NtCreateJobObject")) {  // (*handle, access, attributes): a name not kept
    nt_job *j = calloc(1, sizeof *j);
    if (!j) return NT_NOMEM;
    uint64_t h = nt_new(NT_OBJ, "Job", -1);
    if (!h) { free(j); return NT_NOMEM; }
    j->refs = 1;
    j->next = jobs;
    jobs = j;
    nt_get(h)->data = j;
    nt_put64(a[0], h);
    return 0;
  }
  if (!strcmp(name, "NtOpenJobObject")) return NT_MISSING;  // (no named jobs)
  if (!strcmp(name, "NtAssignProcessToJobObject")) {  // (job, process)
    nt_job *j = job_of(a[0]);
    nt_proc *p = proc_of(a[1]);
    if (!j || !p) return NT_BAD_HANDLE;
    if (has(j, p)) return 0;
    if (j->n == JOB_MAX) return 0xc0000044u;  // STATUS_QUOTA_EXCEEDED
    p->refs++;
    j->procs[j->n++] = p;
    return 0;
  }
  if (!strcmp(name, "NtIsProcessInJob")) {  // (process, job: 0 any)
    nt_proc *p = proc_of(a[0]);
    if (!p) return NT_BAD_HANDLE;
    if (a[1] && !job_of(a[1])) return NT_BAD_HANDLE;
    return nt_proc_in_job(p, a[1]) ? 0x124u : 0x123u;  // STATUS_PROCESS_IN_JOB, STATUS_PROCESS_NOT_IN_JOB
  }
  if (!strcmp(name, "NtTerminateJobObject")) {  // (job, status)
    nt_job *j = job_of(a[0]);
    if (!j) return NT_BAD_HANDLE;
    terminate(j, (uint32_t)a[1], NULL);
    return 0;
  }
  if (!strcmp(name, "NtSetInformationJobObject")) {  // (job, class, buffer, length)
    nt_job *j = job_of(a[0]);
    if (!j) return NT_BAD_HANDLE;
    uint32_t cls = (uint32_t)a[1], len = (uint32_t)a[3];
    if (cls == 2 || cls == 9) {  // JobObjectBasicLimitInformation (0x40), JobObjectExtendedLimitInformation (0x90)
      uint32_t want = cls == 2 ? 0x40 : 0x90;
      if (len < want) return NT_LENGTH;
      return user_read(self->mm, a[2], j->limits, want) ? NT_FAULT : 0;
    }
    return 0;  // (the other limits and notifications: taken, not kept)
  }
  if (!strcmp(name, "NtQueryInformationJobObject")) {  // (job, class, buffer, length, *returned)
    nt_job *j = a[0] ? job_of(a[0]) : NULL;
    if (a[0] && !j) return NT_BAD_HANDLE;
    uint32_t cls = (uint32_t)a[1], len = (uint32_t)a[3], n;
    uint8_t b[8 + 8 * JOB_MAX] = {0};
    switch (cls) {
      case 1: n = 0x30; break;  // JobObjectBasicAccountingInformation: no times, its processes counted
      case 2: n = 0x40; if (j) memcpy(b, j->limits, n); break;
      case 9: n = 0x90; if (j) memcpy(b, j->limits, n); break;
      case 3: {  // JobObjectBasicProcessIdList: assigned and listed counts, then the ids
        uint32_t k = 0;
        for (int i = 0; j && i < j->n; i++)
          if (!j->procs[i]->done && 8 + 8 * (k + 1) <= len) { uint64_t pid = j->procs[i]->pid; memcpy(b + 8 + 8 * k++, &pid, 8); }
        uint32_t all = 0;
        for (int i = 0; j && i < j->n; i++) all += !j->procs[i]->done;
        memcpy(b, &all, 4);
        memcpy(b + 4, &k, 4);
        n = 8 + 8 * k;
        break;
      }
      default: return NT_BAD_CLASS;
    }
    if (cls == 1 && j) {
      uint32_t all = 0, active = 0;
      for (int i = 0; i < j->n; i++) all++, active += !j->procs[i]->done;
      memcpy(b + 0x24, &all, 4);     // TotalProcesses
      memcpy(b + 0x28, &active, 4);  // ActiveProcesses
    }
    if (a[4]) nt_put32(a[4], n);
    if (len < n) return NT_LENGTH;
    return user_write(self->mm, a[2], b, n) ? NT_FAULT : 0;
  }
  return NT_UNIMPLEMENTED;
}

// whether a process is in the job (0: in any)
static int nt_proc_in_job(nt_proc *p, uint64_t job) {
  if (job) return has(job_of(job), p);
  for (nt_job *j = jobs; j; j = j->next)
    if (has(j, p)) return 1;
  return 0;
}
