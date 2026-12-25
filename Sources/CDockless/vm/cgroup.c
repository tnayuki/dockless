// The text of the cgroup's files that change (sys/cgroup.c), made when one is read: nothing is counted for them
// meanwhile. The engine is the container, so its CPU time and memory are the cgroup's, as docker stats has them
// (DklCore's Stats.swift).
#include "vm.h"
#include <libproc.h>
#include <mach/mach_time.h>

static uint64_t usec(uint64_t ticks) {
  mach_timebase_info_data_t tb;
  mach_timebase_info(&tb);
  return ticks * tb.numer / tb.denom / 1000;
}

char *cgroup_text(enum cgroup_live file, size_t *len) {
  char *text = NULL;
  FILE *f = open_memstream(&text, len);
  if (!f) return NULL;
  struct rusage_info_v4 u = {0};
  if (file != CG_PROCS && file != CG_THREADS && file != CG_PIDS) proc_pid_rusage(getpid(), RUSAGE_INFO_V4, (rusage_info_t *)&u);
  uint64_t tasks = 0;
  switch (file) {
    case CG_PROCS: case CG_THREADS: case CG_PIDS:
      for (int i = 0; i < MAXPROC; i++) {
        proc_t *p = procs[i];
        if (!p || p->reaped) continue;
        int n = p->ntasks + p->leader_gone;
        tasks += n ? (uint64_t)n : 1;  // (a zombie counts until it is waited for, and is in neither list)
        if (p->zombie) continue;
        if (file == CG_PROCS) fprintf(f, "%d\n", p->pid);
        for (vtask_t *t = p->tasks; t && file == CG_THREADS; t = t->next) if (!t->dead) fprintf(f, "%d\n", t->tid);
      }
      if (file == CG_PIDS) fprintf(f, "%llu\n", tasks);
      break;
    case CG_CPU_STAT: {
      uint64_t user = usec(u.ri_user_time), system = usec(u.ri_system_time);
      fprintf(f, "usage_usec %llu\nuser_usec %llu\nsystem_usec %llu\nnr_periods 0\nnr_throttled 0\nthrottled_usec 0\nnr_bursts 0\nburst_usec 0\n",
              user + system, user, system);
      break;
    }
    case CG_MEM_CURRENT: fprintf(f, "%llu\n", u.ri_phys_footprint); break;
    case CG_MEM_PEAK: fprintf(f, "%llu\n", u.ri_lifetime_max_phys_footprint); break;
    case CG_MEM_STAT: {
      // anon: guest memory in use, a file's mapped pages too, which are copies there. The files themselves are
      // in the Mac's cache and not in memory.current, so none of it is a cache that could be given back
      uint64_t used = ram_used();
      fprintf(f, "anon %llu\nfile 0\ninactive_file 0\nactive_file 0\n", used < u.ri_phys_footprint ? used : u.ri_phys_footprint);
      break;
    }
    case CG_FIXED: break;
  }
  if (fclose(f)) { free(text); return NULL; }
  return text;
}
