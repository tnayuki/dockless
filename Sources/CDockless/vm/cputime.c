// A host thread's CPU time, as Mach keeps it: each guest thread runs on one, so a process's is its threads'
// (times, getrusage). Apart from the rest of vm/: Mach's headers name functions vm/ names too.
#include <mach/mach.h>
#include <pthread.h>
#include <stdint.h>

unsigned cpu_thread_self(void) { return pthread_mach_thread_np(pthread_self()); }

// the thread's user and system time, in nanoseconds, added to u and s
void cpu_thread_add(unsigned port, uint64_t *u, uint64_t *s) {
  thread_basic_info_data_t i;
  mach_msg_type_number_t n = THREAD_BASIC_INFO_COUNT;
  if (!port || thread_info((thread_act_t)port, THREAD_BASIC_INFO, (thread_info_t)&i, &n) != KERN_SUCCESS) return;
  *u += (uint64_t)i.user_time.seconds * 1000000000ull + (uint64_t)i.user_time.microseconds * 1000ull;
  *s += (uint64_t)i.system_time.seconds * 1000000000ull + (uint64_t)i.system_time.microseconds * 1000ull;
}
