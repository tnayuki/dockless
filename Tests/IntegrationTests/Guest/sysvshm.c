// SysV shared memory as Linux keeps it: IPC_SET's mode, IPC_INFO and SHM_INFO, SHM_LOCK's flag, a removed
// segment living on (SHM_DEST, its key private) while attached and gone after, sizes and flags refused
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/ipc.h>
#include <sys/shm.h>

static const char *e(long r) {
  if (r >= 0) return "ok";
  return errno == EINVAL ? "EINVAL" : errno == EEXIST ? "EEXIST" : errno == ENOENT ? "ENOENT" : "?";
}

int main(void) {
  int id = shmget(0x5ee0, 4096, IPC_CREAT | 0600);
  struct shmid_ds ds;
  shmctl(id, IPC_STAT, &ds);
  printf("mode %o size %zu", ds.shm_perm.mode & 07777, ds.shm_segsz);
  ds.shm_perm.mode = 0640;
  shmctl(id, IPC_SET, &ds);
  shmctl(id, IPC_STAT, &ds);
  printf(" set %o", ds.shm_perm.mode & 07777);
  shmctl(id, SHM_LOCK, NULL);
  shmctl(id, IPC_STAT, &ds);
  printf(" locked %o", ds.shm_perm.mode & 02000);
  shmctl(id, SHM_UNLOCK, NULL);
  struct shminfo si;
  struct shm_info su;
  printf(" info %s used %s %d\n", shmctl(0, IPC_INFO, (struct shmid_ds *)&si) >= 0 && si.shmmin == 1 ? "ok" : "?",
         shmctl(0, SHM_INFO, (struct shmid_ds *)&su) >= 0 ? "ok" : "?", su.used_ids);
  char *a = shmat(id, NULL, 0);
  strcpy(a, "kept");
  shmctl(id, IPC_RMID, NULL);
  shmctl(id, IPC_STAT, &ds);
  printf("removed key %d dest %o nattch %lu", ds.shm_perm.__key, ds.shm_perm.mode & 01000, (unsigned long)ds.shm_nattch);
  char *b = shmat(id, NULL, SHM_RDONLY);
  printf(" again %s", b != (void *)-1 ? b : "?");
  printf(" bykey %s", e(shmget(0x5ee0, 4096, 0)));
  shmdt(b);
  shmdt(a);
  printf(" gone %s\n", e(shmctl(id, IPC_STAT, &ds)));
  printf("zero %s excl %s", e(shmget(IPC_PRIVATE, 0, 0600)), e(shmget(0x5ee1, 4096, IPC_CREAT | 0600)));
  printf(" %s bigger %s\n", e(shmget(0x5ee1, 4096, IPC_CREAT | IPC_EXCL | 0600)), e(shmget(0x5ee1, 8192, 0600)));
  shmctl(shmget(0x5ee1, 0, 0), IPC_RMID, NULL);
  return 0;
}
