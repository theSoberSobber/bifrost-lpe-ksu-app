#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <sys/syscall.h>
#include <sys/ioctl.h>
#include <string.h>
#include <errno.h>
#include <stdint.h>

#define KSU_INSTALL_MAGIC1 0xDEADBEEF
#define KSU_INSTALL_MAGIC2 0xCAFEBABE

struct ksu_get_info_cmd { uint32_t version, flags, features, uapi_version; };
#define KSU_IOCTL_GET_INFO _IOR('K', 2, struct ksu_get_info_cmd)
#define KSU_IOCTL_GET_MANAGER_APPID _IOC(_IOC_READ, 'K', 10, 0)
#define KSU_IOCTL_GRANT_ROOT _IOC(_IOC_NONE, 'K', 1, 0)

int main() {
  int fd = -1;
  errno = 0;
  long r = syscall(__NR_reboot, KSU_INSTALL_MAGIC1, KSU_INSTALL_MAGIC2, 0, &fd);
  printf("reboot ret=%ld errno=%d(%s) fd=%d\n", r, errno, strerror(errno), fd);
  if (fd < 0) return 1;
  struct ksu_get_info_cmd info; memset(&info, 0, sizeof(info));
  errno = 0;
  int rc = ioctl(fd, KSU_IOCTL_GET_INFO, &info);
  printf("GET_INFO rc=%d errno=%d version=%u flags=0x%x features=%u uapi=%u\n",
         rc, errno, info.version, info.flags, info.features, info.uapi_version);
  uint32_t appid = 0; errno = 0;
  rc = ioctl(fd, KSU_IOCTL_GET_MANAGER_APPID, &appid);
  printf("GET_MANAGER_APPID rc=%d errno=%d appid=%u\n", rc, errno, appid);
  return 0;
}
