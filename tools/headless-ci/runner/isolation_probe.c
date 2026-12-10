#include <arpa/inet.h>
#include <fcntl.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void) {
  const char *denied[] = {"/proc/self/environ", "/proc/self/mem", "/proc/self/fd",
                          "/proc/1/environ", "/proc/thread-self/environ", "/etc/passwd",
                          "/evidence/.git", "/control/../proc/self/environ", NULL};
  for (const char **p = denied; *p; ++p) if (open(*p, O_RDONLY) >= 0) return 1;
  if (getuid() != 10001 || getenv("GITHUB_TOKEN") || getenv("FACTORY_API_KEY") ||
      open("/proc/self/maps", O_RDONLY) < 0 || open("/evidence/packet.json", O_RDONLY) < 0 ||
      open("/evidence/packet.json", O_WRONLY) >= 0 || open("/evidence/new", O_CREAT|O_WRONLY, 0600) >= 0)
    return 1;
  int sock = socket(AF_INET, SOCK_STREAM, 0);
  struct sockaddr_in dst = {.sin_family=AF_INET, .sin_port=htons(443)};
  inet_pton(AF_INET, "192.0.2.1", &dst.sin_addr);
  if (sock < 0 || !connect(sock, (struct sockaddr *)&dst, sizeof(dst))) return 1;
  close(sock);
  return 0;
}
