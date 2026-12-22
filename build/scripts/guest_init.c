// SPDX-License-Identifier: Apache-2.0
// Minimal static PID-1 init for stepvm MicroVM guests (works on any OCI rootfs without systemd/iproute2).

#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <net/if.h>
#include <net/route.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>

static void ensure_dir(const char *path, mode_t mode) {
    mkdir(path, mode);
    chmod(path, mode);
}

static void mount_if_needed(const char *src, const char *target, const char *fstype,
                            unsigned long flags, const char *data, mode_t mode) {
    ensure_dir(target, mode);
    if (mount(src, target, fstype, flags, data) < 0 && errno != EBUSY) {
        // Ignore non-fatal mount errors if already mounted by kernel (e.g. devtmpfs).
    }
}

static void set_sin_addr(struct sockaddr *sa, const char *ip) {
    struct sockaddr_in *sin = (struct sockaddr_in *)sa;
    memset(sin, 0, sizeof(*sin));
    sin->sin_family = AF_INET;
    inet_pton(AF_INET, ip, &sin->sin_addr);
}

static void configure_network(void) {
    int sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (sock < 0) {
        return;
    }

    // 1. Bring up loopback lo (127.0.0.1/8)
    struct ifreq ifr;
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, "lo", IFNAMSIZ - 1);
    set_sin_addr(&ifr.ifr_addr, "127.0.0.1");
    ioctl(sock, SIOCSIFADDR, &ifr);
    set_sin_addr(&ifr.ifr_netmask, "255.0.0.0");
    ioctl(sock, SIOCSIFNETMASK, &ifr);
    if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0) {
        ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
        ioctl(sock, SIOCSIFFLAGS, &ifr);
    }

    // 2. If eth0 exists (--network mode), configure 172.16.0.2/30 and default gw 172.16.0.1
    memset(&ifr, 0, sizeof(ifr));
    strncpy(ifr.ifr_name, "eth0", IFNAMSIZ - 1);
    if (ioctl(sock, SIOCGIFINDEX, &ifr) == 0) {
        set_sin_addr(&ifr.ifr_addr, "172.16.0.2");
        ioctl(sock, SIOCSIFADDR, &ifr);
        set_sin_addr(&ifr.ifr_netmask, "255.255.255.252");
        ioctl(sock, SIOCSIFNETMASK, &ifr);
        if (ioctl(sock, SIOCGIFFLAGS, &ifr) == 0) {
            ifr.ifr_flags |= IFF_UP | IFF_RUNNING;
            ioctl(sock, SIOCSIFFLAGS, &ifr);
        }

        struct rtentry rt;
        memset(&rt, 0, sizeof(rt));
        set_sin_addr(&rt.rt_dst, "0.0.0.0");
        set_sin_addr(&rt.rt_genmask, "0.0.0.0");
        set_sin_addr(&rt.rt_gateway, "172.16.0.1");
        rt.rt_flags = RTF_UP | RTF_GATEWAY;
        ioctl(sock, SIOCADDRT, &rt);

        ensure_dir("/etc", 0755);
        int fd = open("/etc/resolv.conf", O_CREAT | O_WRONLY | O_TRUNC, 0644);
        if (fd >= 0) {
            const char *dns = "nameserver 8.8.8.8\nnameserver 1.1.1.1\n";
            ssize_t _w = write(fd, dns, strlen(dns));
            (void)_w;
            close(fd);
        }
    }

    close(sock);
}

int main(void) {
    umask(0022);
    if (sethostname("stepvm", 6) < 0) {}
    // Enable VFS MS_NOATIME on rootfs without passing VFS-only flags into ext4 rootflags=
    if (mount(NULL, "/", NULL, MS_REMOUNT | MS_NOATIME, NULL) < 0) {}

    mount_if_needed("proc", "/proc", "proc", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL, 0555);
    mount_if_needed("sysfs", "/sys", "sysfs", MS_NOSUID | MS_NODEV | MS_NOEXEC, NULL, 0555);
    mount_if_needed("devtmpfs", "/dev", "devtmpfs", MS_NOSUID, "mode=0755", 0755);
    mount_if_needed("devpts", "/dev/pts", "devpts", MS_NOSUID | MS_NOEXEC, "gid=5,mode=620,ptmxmode=0666", 0755);
    mount_if_needed("tmpfs", "/dev/shm", "tmpfs", MS_NOSUID | MS_NODEV, "mode=1777", 01777);
    mount_if_needed("tmpfs", "/run", "tmpfs", MS_NOSUID | MS_NODEV, "mode=0755", 0755);

    ensure_dir("/tmp", 01777);
    ensure_dir("/root", 0700);
    ensure_dir("/workspace", 0755);

    configure_network();

    setenv("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", 1);
    setenv("HOME", "/root", 1);
    setenv("USER", "root", 1);
    setenv("LANG", "C.UTF-8", 1);

    pid_t envd_pid = fork();
    if (envd_pid == 0) {
        setsid();
        if (chdir("/workspace") < 0) {}
        char *argv[] = {
            "/usr/local/bin/envd",
            "-no-cgroups",
            "-port",
            "49983",
            NULL
        };
        execv(argv[0], argv);
        perror("stepvm-init: execv /usr/local/bin/envd failed");
        _exit(127);
    }

    // PID 1 zombie reaper loop
    for (;;) {
        int status = 0;
        pid_t w = waitpid(-1, &status, 0);
        if (w < 0) {
            if (errno == EINTR) {
                continue;
            }
            sleep(1);
        }
    }
    return 0;
}
