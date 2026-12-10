#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

static int allow_read(int rules, const char *path, int directory) {
  int fd = open(path, O_PATH | O_CLOEXEC);
  if (fd < 0) return directory && errno == ENOENT ? 0 : -1;
  struct landlock_path_beneath_attr entry = {
    .parent_fd = fd,
    .allowed_access = LANDLOCK_ACCESS_FS_READ_FILE |
      (directory ? LANDLOCK_ACCESS_FS_READ_DIR : 0),
  };
  int result = syscall(SYS_landlock_add_rule, rules, LANDLOCK_RULE_PATH_BENEATH, &entry, 0);
  close(fd);
  return result;
}

int main(int argc, char **argv) {
  if (argc < 2) return 125;
  struct landlock_ruleset_attr policy = {
    .handled_access_fs = LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR,
  };
  int rules = syscall(SYS_landlock_create_ruleset, &policy, sizeof(policy), 0);
  if (rules < 0) return 125;
  /* These are from the synthetic mount namespace, never the runner's root. */
  const char *dirs[] = {"/bin", "/lib", "/lib64", "/usr", "/etc", "/dev", "/opt",
                        "/home", "/tmp", "/evidence", "/control", NULL};
  for (const char **d = dirs; *d; ++d) if (allow_read(rules, *d, 1) < 0) return 125;
  /* Bun initializes its main-thread stack from its own live memory map.
     Grant that file, not process memory, environment, fds or the proc tree. */
  if (allow_read(rules, "/proc/self/maps", 0) < 0 ||
      prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) ||
      syscall(SYS_landlock_restrict_self, rules, 0)) return 125;
  close(rules);
  execv(argv[1], argv + 1);
  return 125;
}
