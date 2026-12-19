// SysV message queues and semaphores, the engine's own: types picked as Linux picks them, a full or empty
// queue's waits woken by another process, removal (EIDRM) and a signal (EINTR, SA_RESTART or not) ending a
// wait, semtimedop's timeout, SEM_UNDO undone when its process ends, GETNCNT counting a sleeper
#define _GNU_SOURCE
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/msg.h>
#include <sys/sem.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

struct m { long type; char text[16]; };
static const char *e(int r) {
  if (r >= 0) return "ok";
  switch (errno) {
    case ENOMSG: return "ENOMSG"; case E2BIG: return "E2BIG"; case EIDRM: return "EIDRM"; case EINTR: return "EINTR";
    case EAGAIN: return "EAGAIN"; case EINVAL: return "EINVAL"; case EEXIST: return "EEXIST"; case ENOENT: return "ENOENT";
    case EFBIG: return "EFBIG"; case ERANGE: return "ERANGE";
  }
  return "?";
}
static void snd(int q, long type, const char *s) { struct m b = {type}; strcpy(b.text, s); msgsnd(q, &b, strlen(s) + 1, 0); }
static void on_alarm(int s) { (void)s; }
// as LTP's TST_PROCESS_STATE_WAIT: the child's state in /proc/<pid>/stat polled until it is S
static void wait_sleeping(int pid) {
  char path[64], b[256];
  snprintf(path, sizeof path, "/proc/%d/stat", pid);
  for (int k = 0; k < 5000; k++) {
    FILE *f = fopen(path, "r");
    char st = 0;
    if (f) { if (fgets(b, sizeof b, f) && strrchr(b, ')')) st = strrchr(b, ')')[2]; fclose(f); }
    if (st == 'S') return;
    usleep(1000);
  }
}
// lines of a /proc/sysvipc file with this key in its first column
static int listed(const char *file, int key) {
  FILE *f = fopen(file, "r");
  char b[512];
  int n = 0, k;
  while (f && fgets(b, sizeof b, f)) if (sscanf(b, "%d", &k) == 1 && k == key) n++;
  if (f) fclose(f);
  return n;
}

int main(void) {
  int q = msgget(IPC_PRIVATE, 0600);
  if (q < 0) return perror("msgget"), 1;
  snd(q, 3, "three"); snd(q, 1, "one"); snd(q, 2, "two"); snd(q, 1, "uno");
  struct m b;
  printf("type2 %s", msgrcv(q, &b, 16, 2, 0) > 0 ? b.text : "?");
  printf(" except1 %s", msgrcv(q, &b, 16, 1, MSG_EXCEPT) > 0 ? b.text : "?");
  printf(" le1 %s", msgrcv(q, &b, 16, -1, 0) > 0 ? b.text : "?");
  printf(" any %s\n", msgrcv(q, &b, 16, 0, 0) > 0 ? b.text : "?");
  printf("empty %s", e(msgrcv(q, &b, 16, 0, IPC_NOWAIT)));
  snd(q, 5, "toolong");
  printf(" small %s", e(msgrcv(q, &b, 2, 0, IPC_NOWAIT)));
  long n = msgrcv(q, &b, 2, 0, MSG_NOERROR);
  printf(" noerror %ld %.2s\n", n, b.text);
  struct msqid_ds ds;
  snd(q, 7, "a"); snd(q, 7, "bb");
  msgctl(q, IPC_STAT, &ds);
  printf("stat qnum %lu cbytes %lu qbytes %lu\n", (unsigned long)ds.msg_qnum, (unsigned long)ds.__msg_cbytes, (unsigned long)ds.msg_qbytes);
  msgrcv(q, &b, 16, 0, 0); msgrcv(q, &b, 16, 0, 0);

  fflush(stdout);
  if (fork() == 0) { usleep(100000); snd(q, 9, "late"); _exit(0); }  // a sleeper woken by another process
  printf("waited %s", msgrcv(q, &b, 16, 9, 0) > 0 ? b.text : "?");
  wait(NULL);
  fflush(stdout);
  if (fork() == 0) { usleep(100000); msgctl(q, IPC_RMID, NULL); _exit(0); }
  printf(" removed %s", e(msgrcv(q, &b, 16, 0, 0)));
  wait(NULL);
  printf(" gone %s\n", e(msgsnd(q, &b, 1, 0)));

  struct sigaction sa = {.sa_handler = on_alarm, .sa_flags = SA_RESTART};
  sigaction(SIGALRM, &sa, NULL);
  q = msgget(IPC_PRIVATE, 0600);
  ualarm(100000, 0);
  printf("signal %s", e(msgrcv(q, &b, 16, 0, 0)));
  msgctl(q, IPC_RMID, NULL);
  int key = 0x5eed;
  int k1 = msgget(key, IPC_CREAT | 0600);
  printf(" key %s", msgget(key, 0) == k1 ? "same" : "?");
  printf(" excl %s", e(msgget(key, IPC_CREAT | IPC_EXCL | 0600)));
  printf(" listed %d", listed("/proc/sysvipc/msg", key));
  fflush(stdout);
  int busy = fork();
  if (busy == 0) { for (;;) {} }  // running guest code: R
  usleep(50000);
  char path[64], sb[256] = "";
  snprintf(path, sizeof path, "/proc/%d/stat", busy);
  FILE *sf = fopen(path, "r");
  if (sf) { if (!fgets(sb, sizeof sb, sf)) sb[0] = 0; fclose(sf); }
  printf(" busy %c", strrchr(sb, ')') ? strrchr(sb, ')')[2] : '?');
  kill(busy, SIGKILL);
  waitpid(busy, NULL, 0);
  fflush(stdout);
  int c = fork();
  if (c == 0) { printf(" asleep %s", e(msgrcv(k1, &b, 16, 0, 0))); fflush(stdout); _exit(0); }
  wait_sleeping(c);
  msgctl(k1, IPC_RMID, NULL);
  waitpid(c, NULL, 0);
  printf(" nokey %s\n", e(msgget(key, 0)));

  int s = semget(IPC_PRIVATE, 2, 0600);
  struct semid_ds sd;
  semctl(s, 0, IPC_STAT, &sd);
  printf("semlisted %d nsems %lu\n", listed("/proc/sysvipc/sem", 0), (unsigned long)sd.sem_nsems);
  if (s < 0) return perror("semget"), 1;
  semctl(s, 0, SETVAL, 1);
  struct sembuf down = {0, -1, 0}, up = {0, 1, 0}, both[2] = {{0, -1, 0}, {1, -1, IPC_NOWAIT}};
  semop(s, &down, 1);
  printf("sem val %d", semctl(s, 0, GETVAL));
  semop(s, &up, 1);
  printf(" atomic %s val %d", e(semop(s, both, 2)), semctl(s, 0, GETVAL));  // sem 1 is 0: neither done
  struct sembuf far = {3, 1, 0}, big = {0, 32767, 0};
  printf(" efbig %s erange %s\n", e(semop(s, &far, 1)), e(semop(s, &big, 1)));
  semop(s, &down, 1);
  struct timespec ts = {0, 100000000};
  printf("timeout %s", e(semtimedop(s, &down, 1, &ts)));
  fflush(stdout);
  if (fork() == 0) {
    usleep(100000);
    printf(" ncnt %d", semctl(s, 0, GETNCNT));
    fflush(stdout);
    semop(s, &up, 1);
    _exit(0);
  }
  printf(" waited %s", e(semop(s, &down, 1)));
  wait(NULL);
  fflush(stdout);
  if (fork() == 0) { struct sembuf u = {1, 5, SEM_UNDO}; semop(s, &u, 1); _exit(0); }
  wait(NULL);
  printf(" undone %d", semctl(s, 1, GETVAL));
  ualarm(100000, 0);
  printf(" signal %s", e(semop(s, &down, 1)));
  unsigned short all[2] = {4, 6}, got[2] = {0, 0};
  semctl(s, 0, SETALL, all);
  semctl(s, 0, GETALL, got);
  printf(" all %u %u", got[0], got[1]);
  semctl(s, 0, IPC_RMID);
  printf(" gone %s\n", e(semctl(s, 0, GETVAL)));
  return 0;
}
