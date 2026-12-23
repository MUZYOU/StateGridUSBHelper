#include "edp_crypto.h"
#include "edp_disk.h"
#include "edp_http_server.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop = 0;

static void on_sig(int sig) {
    (void)sig;
    g_stop = 1;
}

static void dump_sector_magic(int fd, uint32_t sec_sz, uint64_t sector_no, const char *name) {
    uint8_t buf[4096];
    if (sec_sz > sizeof(buf)) sec_sz = sizeof(buf);
    ssize_t n = pread(fd, buf, sec_sz, (off_t)(sector_no * sec_sz));
    if (n < 16) {
        printf("  [diag] %s (sector %llu): read failed (errno=%d)\n",
               name, (unsigned long long)sector_no, errno);
        return;
    }
    printf("  [diag] %s (sector %llu) first 16B: ", name, (unsigned long long)sector_no);
    for (int i = 0; i < 16; i++) printf("%02x ", buf[i]);
    printf(" |");
    for (int i = 0; i < 16; i++) {
        putchar((buf[i] >= 32 && buf[i] < 127) ? (char)buf[i] : '.');
    }
    printf("|\n");
}

static void print_usage(const char *argv0) {
    fprintf(stderr,
            "用法（纯只读验证工具，绝不向 U 盘写入任何数据）:\n"
            "  sudo %s --disk /dev/rdiskN [--vid XXXX] [--pid XXXX] [--serial SERIAL] [--mount-ro]\n",
            argv0);
}

static bool run_hdiutil_attach_ro(const char *url, char out_dev[64], char out_mnt[256]) {
    out_dev[0] = '\0';
    out_mnt[0] = '\0';

    int pipefd[2];
    if (pipe(pipefd) != 0) return false;

    pid_t pid = fork();
    if (pid < 0) {
        close(pipefd[0]);
        close(pipefd[1]);
        return false;
    }
    if (pid == 0) {
        close(pipefd[0]);
        dup2(pipefd[1], STDOUT_FILENO);
        close(pipefd[1]);
        execl("/usr/bin/hdiutil", "hdiutil", "attach",
              "-readonly",
              "-noautoopen",
              "-noautofsck",
              "-noverify",
              "-imagekey", "diskimage-class=CRawDiskImage",
              url, (char *)NULL);
        _exit(127);
    }
    close(pipefd[1]);

    char output[4096];
    size_t used = 0;
    while (used + 1 < sizeof(output)) {
        ssize_t n = read(pipefd[0], output + used, sizeof(output) - 1 - used);
        if (n <= 0) break;
        used += (size_t)n;
    }
    output[used] = '\0';
    close(pipefd[0]);

    int status = 0;
    waitpid(pid, &status, 0);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        fprintf(stderr, "hdiutil attach 失败 (exit=%d)\n%s\n",
                WIFEXITED(status) ? WEXITSTATUS(status) : -1, output);
        return false;
    }

    /* Parse lines: "/dev/disk6   <fs>   /Volumes/..." */
    char *line = output;
    while (line && *line) {
        char *nl = strchr(line, '\n');
        if (nl) *nl = '\0';
        if (strncmp(line, "/dev/disk", 9) == 0) {
            if (out_dev[0] == '\0') {
                sscanf(line, "%63s", out_dev);
            }
            char *vol = strstr(line, "/Volumes/");
            if (vol && out_mnt[0] == '\0') {
                /* trim trailing whitespace */
                size_t vlen = strlen(vol);
                while (vlen > 0 && (vol[vlen - 1] == '\r' || vol[vlen - 1] == ' ' || vol[vlen - 1] == '\t')) {
                    vol[--vlen] = '\0';
                }
                snprintf(out_mnt, 256, "%s", vol);
            }
        }
        line = nl ? (nl + 1) : NULL;
    }
    return out_dev[0] != '\0';
}

static void run_hdiutil_detach(const char *dev) {
    if (!dev || !dev[0]) return;
    pid_t pid = fork();
    if (pid == 0) {
        execl("/usr/bin/hdiutil", "hdiutil", "detach", dev, (char *)NULL);
        _exit(127);
    }
    if (pid > 0) {
        int status = 0;
        waitpid(pid, &status, 0);
    }
}

int main(int argc, char **argv) {
    const char *disk_path = NULL;
    const char *vid = NULL;
    const char *pid_str = NULL;
    const char *serial = NULL;
    const char *pwd_arg = NULL;
    bool mount_ro = false;
    bool no_prompt = false;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--disk") == 0 && i + 1 < argc) {
            disk_path = argv[++i];
        } else if (strcmp(argv[i], "--vid") == 0 && i + 1 < argc) {
            vid = argv[++i];
        } else if (strcmp(argv[i], "--pid") == 0 && i + 1 < argc) {
            pid_str = argv[++i];
        } else if (strcmp(argv[i], "--serial") == 0 && i + 1 < argc) {
            serial = argv[++i];
        } else if (strcmp(argv[i], "--password") == 0 && i + 1 < argc) {
            pwd_arg = argv[++i];
        } else if (strcmp(argv[i], "--mount-ro") == 0) {
            mount_ro = true;
        } else if (strcmp(argv[i], "--meta-only") == 0) {
            no_prompt = true;
        } else if (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        } else {
            fprintf(stderr, "未知参数: %s\n", argv[i]);
            print_usage(argv[0]);
            return 2;
        }
    }

    if (!disk_path) {
        print_usage(argv[0]);
        return 2;
    }

    printf("=== 国网安全 U 盘只读验证工具 (edp-probe) ===\n");
    printf("[安全保证] 本工具仅以 O_RDONLY 模式打开设备，不包含任何写盘代码。\n");
    printf("目标设备: %s\n", disk_path);

    int fd = open(disk_path, O_RDONLY);
    if (fd < 0) {
        fprintf(stderr, "打开 %s 失败: %s（提示：读取原始物理磁盘需要 sudo 权限）\n",
                disk_path, strerror(errno));
        return 1;
    }

    uint64_t disk_bytes = 0;
    uint32_t sec_sz = 512;
    if (edp_get_device_geometry(fd, &disk_bytes, &sec_sz)) {
        printf("物理容量: %llu 字节 (%.2f GB), 扇区大小: %u 字节\n",
               (unsigned long long)disk_bytes,
               (double)disk_bytes / (1000.0 * 1000.0 * 1000.0),
               sec_sz);
    }

    edp_disk_meta_t meta;
    char err[256] = {0};
    if (!edp_probe_disk(fd, disk_path, vid, pid_str, serial, &meta, err, sizeof(err))) {
        fprintf(stderr, "[失败] 元数据探测失败: %s\n", err);
        dump_sector_magic(fd, sec_sz, 0, "MBR/Sector 0");
        dump_sector_magic(fd, sec_sz, 4, "TagIndex/Sector 4");
        dump_sector_magic(fd, sec_sz, 11, "BackDev/Sector 11");
        dump_sector_magic(fd, sec_sz, 12, "PartInfo/Sector 12");
        if (disk_bytes > 0x80000u + 9u * sec_sz) {
            uint64_t bkp_sec = (disk_bytes - 0x80000u) / sec_sz;
            dump_sector_magic(fd, sec_sz, bkp_sec, "Backup TagIndex");
        }
        close(fd);
        return 1;
    }

    printf("[成功] 已识别 EdpEDisk 分区结构!\n");
    printf("  格式版本: 0x%04x (%s)\n", meta.format_version,
           meta.used_backup_meta ? "来自盘尾备份区" : "来自主元数据区");
    printf("  扇区偏移: %u, 分区表扇区: %u\n", meta.sector_offset, meta.part_info_sector);
    printf("  匹配到的 UniqueID 长度: %zu 字节\n", strlen(meta.unique_id));

    for (int i = 0; i < 3; i++) {
        const edp_partition_info_t *p = &meta.partitions[i];
        if (p->part_type == 0 || p->partition_size == 0) continue;
        const char *tname = (p->part_type == EDP_PART_TYPE_BOOT) ? "启动区" :
                            (p->part_type == EDP_PART_TYPE_SHARE) ? "交换区" :
                            (p->part_type == EDP_PART_TYPE_ENCRYPT) ? "保密区" : "其他";
        printf("  分区[%d]: 类型=%u(%s), 加密=%u, 模式=%u(%s), 起始扇区=%llu, 容量=%.2f GB\n",
               i, p->part_type, tname, p->is_encrypted, p->encrypt_mode,
               edp_encrypt_mode_name(p->encrypt_mode),
               (unsigned long long)p->start_sector,
               (double)p->partition_size / (1024.0 * 1024.0 * 1024.0));
    }

    if (no_prompt) {
        close(fd);
        return 0;
    }

    char pwd_buf[128] = {0};
    if (pwd_arg) {
        snprintf(pwd_buf, sizeof(pwd_buf), "%s", pwd_arg);
    } else {
        char *gp = getpass("请输入交换区密码（不会回显）: ");
        if (!gp || !gp[0]) {
            fprintf(stderr, "未输入密码，已退出。\n");
            close(fd);
            return 1;
        }
        snprintf(pwd_buf, sizeof(pwd_buf), "%s", gp);
        edp_secure_zero(gp, strlen(gp));
    }

    edp_session_t sess;
    if (!edp_unlock_exchange(fd, &meta, pwd_buf, &sess, err, sizeof(err))) {
        edp_secure_zero(pwd_buf, sizeof(pwd_buf));
        fprintf(stderr, "[失败] 解锁校验失败: %s\n", err);
        close(fd);
        return 1;
    }
    edp_secure_zero(pwd_buf, sizeof(pwd_buf));

    printf("[成功] 密码校验与密钥派生通过!\n");
    printf("  交换区文件系统: %s\n", edp_fs_type_name(sess.fs_type));
    printf("  交换区总大小  : %llu 字节 (%.2f GiB)\n",
           (unsigned long long)sess.share.partition_size,
           (double)sess.share.partition_size / (1024.0 * 1024.0 * 1024.0));

    /* Print first 16 bytes of decrypted VBR as sanity proof */
    uint8_t vbr[512];
    if (edp_session_pread_decrypted(&sess, 0, vbr, sizeof(vbr))) {
        printf("  解密后引导扇区前 16B: ");
        for (int i = 0; i < 16; i++) printf("%02x ", vbr[i]);
        printf(" |sig=%02x%02x|\n", vbr[510], vbr[511]);
    }

    if (mount_ro) {
        edp_http_server_t *srv = edp_http_server_start(&sess, err, sizeof(err));
        if (!srv) {
            fprintf(stderr, "[失败] 启动本地解密服务失败: %s\n", err);
            edp_session_wipe(&sess);
            close(fd);
            return 1;
        }
        char url[256];
        edp_http_server_get_url(srv, url, sizeof(url));
        printf("本地只读解密服务已就绪，正在调用 macOS 原生只读挂载...\n");

        char dev[64], mnt[256];
        if (!run_hdiutil_attach_ro(url, dev, mnt)) {
            fprintf(stderr, "[失败] 只读挂载失败。\n");
            edp_http_server_stop(srv);
            edp_session_wipe(&sess);
            close(fd);
            return 1;
        }

        printf("[成功] 已只读挂载!\n");
        printf("  虚拟设备: %s\n", dev);
        printf("  挂载目录: %s\n", mnt[0] ? mnt : "(未自动分配挂载点，请用 diskutil list 查看)");
        printf("现在可以在访达查看文件（只读保护，无法误改 U 盘）。按 Ctrl+C 安全卸载退出...\n");
        fflush(stdout);

        signal(SIGINT, on_sig);
        signal(SIGTERM, on_sig);
        while (!g_stop) {
            usleep(100000);
        }

        printf("\n正在安全卸载 %s...\n", dev);
        run_hdiutil_detach(dev);
        uint64_t total_read = edp_http_server_bytes_read(srv);
        edp_http_server_stop(srv);
        printf("已安全卸载退出，本次只读读取总流量: %.2f MB\n",
               (double)total_read / (1024.0 * 1024.0));
    }

    edp_session_wipe(&sess);
    close(fd);
    return 0;
}
