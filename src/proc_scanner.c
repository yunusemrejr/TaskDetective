#include "proc_scanner.h"

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

uint64_t td_monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

void td_snapshot_free(TdSnapshot *snap) {
    if (!snap) return;
    if (snap->groups) {
        for (size_t i = 0; i < snap->group_count; i++) {
            free(snap->groups[i].member_indices);
        }
        free(snap->groups);
    }
    free(snap->procs);
    memset(snap, 0, sizeof(*snap));
}

void td_scanner_init(TdScanner *sc) {
    memset(sc, 0, sizeof(*sc));
    sc->clk_tck = sysconf(_SC_CLK_TCK);
    if (sc->clk_tck <= 0) sc->clk_tck = 100;
    sc->page_size = sysconf(_SC_PAGESIZE);
    if (sc->page_size <= 0) sc->page_size = 4096;
    long nproc = sysconf(_SC_NPROCESSORS_ONLN);
    sc->num_cores = (nproc > 0 && nproc <= 1024) ? (int)nproc : 1;
}

void td_scanner_free(TdScanner *sc) {
    if (!sc) return;
    free(sc->prev_procs);
    free(sc->focus_pids);
    memset(sc, 0, sizeof(*sc));
}

void td_scanner_set_focus_pids(TdScanner *sc, const pid_t *pids, size_t count) {
    if (!sc) return;
    free(sc->focus_pids);
    sc->focus_pids = NULL;
    sc->focus_count = 0;
    if (!pids || count == 0) return;
    if (count > 256) count = 256;
    sc->focus_pids = malloc(count * sizeof(pid_t));
    if (!sc->focus_pids) return;
    memcpy(sc->focus_pids, pids, count * sizeof(pid_t));
    sc->focus_count = count;
}

static bool is_focus_pid(const TdScanner *sc, pid_t pid) {
    for (size_t i = 0; i < sc->focus_count; i++) {
        if (sc->focus_pids[i] == pid) return true;
    }
    return false;
}

static ssize_t read_small_file(const char *path, char *buf, size_t buf_sz) {
    if (!buf || buf_sz < 2) return -1;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    ssize_t total = 0;
    while ((size_t)total < buf_sz - 1) {
        ssize_t r = read(fd, buf + total, buf_sz - 1 - (size_t)total);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -1;
        }
        if (r == 0) break;
        total += r;
    }
    close(fd);
    buf[total] = '\0';
    return total;
}

bool td_parse_proc_stat(const char *stat_line, TdProcess *out) {
    if (!stat_line || !out) return false;

    const char *lp = strchr(stat_line, '(');
    const char *rp = strrchr(stat_line, ')');
    if (!lp || !rp || rp <= lp) return false;

    /* PID before '(' */
    char *endp = NULL;
    long pid_v = strtol(stat_line, &endp, 10);
    if (endp == stat_line || pid_v <= 0) return false;
    out->pid = (pid_t)pid_v;

    /* comm inside '(' ... ')' */
    size_t clen = (size_t)(rp - (lp + 1));
    if (clen >= sizeof(out->comm)) clen = sizeof(out->comm) - 1;
    memcpy(out->comm, lp + 1, clen);
    out->comm[clen] = '\0';

    /* Fields after ") ":
     * 3:state 4:ppid 5:pgrp 6:session 7:tty_nr 8:tpgid 9:flags
     * 10:minflt 11:cminflt 12:majflt 13:cmajflt 14:utime 15:stime
     * 16:cutime 17:cstime 18:priority 19:nice 20:num_threads 21:itrealvalue 22:starttime
     */
    const char *p = rp + 1;
    while (*p == ' ') p++;
    if (*p == '\0') return false;
    out->state = *p++;

    long long fields[20];
    int nf = 0;
    while (nf < 19 && *p) {
        while (*p == ' ') p++;
        if (*p == '\0') break;
        char *next = NULL;
        fields[nf++] = strtoll(p, &next, 10);
        if (next == p) break;
        p = next;
    }
    if (nf < 19) return false;

    out->ppid            = (pid_t)fields[0];
    out->pgrp            = (pid_t)fields[1];
    out->session         = (pid_t)fields[2];
    /* fields[3] = tty_nr */
    out->tpgid           = (pid_t)fields[4];
    out->utime_ticks     = (uint64_t)(fields[10] >= 0 ? fields[10] : 0);
    out->stime_ticks     = (uint64_t)(fields[11] >= 0 ? fields[11] : 0);
    out->nice_val        = (int)fields[15];
    out->num_threads     = (int)(fields[16] > 0 ? fields[16] : 1);
    out->starttime_ticks = (uint64_t)(fields[18] >= 0 ? fields[18] : 0);
    out->is_kernel       = (out->pid == 2 || out->ppid == 2);
    return true;
}

static void push_ring(float *arr, int *count, float val) {
    if (*count < TD_HISTORY_LEN) {
        arr[(*count)++] = val;
    } else {
        memmove(arr, arr + 1, (TD_HISTORY_LEN - 1) * sizeof(float));
        arr[TD_HISTORY_LEN - 1] = val;
    }
}

static int cmp_prev_pid(const void *a, const void *b) {
    const TdPrevProcEntry *pa = (const TdPrevProcEntry *)a;
    const TdPrevProcEntry *pb = (const TdPrevProcEntry *)b;
    if (pa->pid < pb->pid) return -1;
    if (pa->pid > pb->pid) return 1;
    return 0;
}

static const TdPrevProcEntry *find_prev(const TdScanner *sc, pid_t pid, uint64_t starttime) {
    if (!sc->prev_procs || sc->prev_count == 0) return NULL;
    size_t lo = 0, hi = sc->prev_count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (sc->prev_procs[mid].pid < pid) lo = mid + 1;
        else hi = mid;
    }
    if (lo < sc->prev_count &&
        sc->prev_procs[lo].pid == pid &&
        sc->prev_procs[lo].starttime_ticks == starttime) {
        return &sc->prev_procs[lo];
    }
    return NULL;
}

static void read_system_cpu(TdScanner *sc, TdHardwareStats *hw) {
    char buf[1024];
    if (read_small_file("/proc/stat", buf, sizeof(buf)) <= 0) return;

    unsigned long long user = 0, nice = 0, sys = 0, idle = 0, iowait = 0, irq = 0, softirq = 0, steal = 0;
    if (sscanf(buf, "cpu %llu %llu %llu %llu %llu %llu %llu %llu",
               &user, &nice, &sys, &idle, &iowait, &irq, &softirq, &steal) < 4) {
        return;
    }

    uint64_t idle_all = idle + iowait;
    uint64_t user_all = user + nice;
    uint64_t sys_all  = sys + irq + softirq + steal;
    uint64_t total    = idle_all + user_all + sys_all;

    if (sc->has_prev_cpu && total > sc->prev_cpu_total) {
        uint64_t dt = total - sc->prev_cpu_total;
        uint64_t di = (idle_all >= sc->prev_cpu_idle) ? (idle_all - sc->prev_cpu_idle) : 0;
        uint64_t du = (user_all >= sc->prev_cpu_user) ? (user_all - sc->prev_cpu_user) : 0;
        uint64_t ds = (sys_all  >= sc->prev_cpu_sys)  ? (sys_all  - sc->prev_cpu_sys)  : 0;
        uint64_t dw = (iowait   >= sc->prev_cpu_iowait) ? (iowait - sc->prev_cpu_iowait) : 0;

        hw->cpu_total_pct  = 100.0 * (double)(dt - (di > dt ? dt : di)) / (double)dt;
        hw->cpu_user_pct   = 100.0 * (double)du / (double)dt;
        hw->cpu_sys_pct    = 100.0 * (double)ds / (double)dt;
        hw->cpu_iowait_pct = 100.0 * (double)dw / (double)dt;
    }

    sc->has_prev_cpu    = true;
    sc->prev_cpu_total  = total;
    sc->prev_cpu_idle   = idle_all;
    sc->prev_cpu_user   = user_all;
    sc->prev_cpu_sys    = sys_all;
    sc->prev_cpu_iowait = iowait;

    /* Load average */
    char lbuf[128];
    if (read_small_file("/proc/loadavg", lbuf, sizeof(lbuf)) > 0) {
        sscanf(lbuf, "%lf %lf %lf", &hw->load_1m, &hw->load_5m, &hw->load_15m);
    }
}

static void read_system_mem(TdHardwareStats *hw) {
    FILE *f = fopen("/proc/meminfo", "r");
    if (!f) return;

    uint64_t mem_total_kb = 0, mem_avail_kb = 0, mem_free_kb = 0;
    uint64_t buffers_kb = 0, cached_kb = 0;
    uint64_t swap_total_kb = 0, swap_free_kb = 0;
    bool has_avail = false;

    char line[256];
    while (fgets(line, sizeof(line), f)) {
        unsigned long long val = 0;
        if (sscanf(line, "MemTotal: %llu kB", &val) == 1) mem_total_kb = val;
        else if (sscanf(line, "MemAvailable: %llu kB", &val) == 1) { mem_avail_kb = val; has_avail = true; }
        else if (sscanf(line, "MemFree: %llu kB", &val) == 1) mem_free_kb = val;
        else if (sscanf(line, "Buffers: %llu kB", &val) == 1) buffers_kb = val;
        else if (sscanf(line, "Cached: %llu kB", &val) == 1) cached_kb = val;
        else if (sscanf(line, "SwapTotal: %llu kB", &val) == 1) swap_total_kb = val;
        else if (sscanf(line, "SwapFree: %llu kB", &val) == 1) swap_free_kb = val;
    }
    fclose(f);

    if (!has_avail) mem_avail_kb = mem_free_kb + buffers_kb + cached_kb;
    if (mem_avail_kb > mem_total_kb) mem_avail_kb = mem_total_kb;

    hw->mem_total_bytes     = mem_total_kb * 1024ULL;
    hw->mem_available_bytes = mem_avail_kb * 1024ULL;
    hw->mem_used_bytes      = (mem_total_kb - mem_avail_kb) * 1024ULL;
    if (mem_total_kb > 0) {
        hw->mem_used_pct = 100.0 * (double)(mem_total_kb - mem_avail_kb) / (double)mem_total_kb;
    }

    hw->swap_total_bytes = swap_total_kb * 1024ULL;
    hw->swap_free_bytes  = swap_free_kb * 1024ULL;
    hw->swap_used_bytes  = (swap_total_kb >= swap_free_kb) ? (swap_total_kb - swap_free_kb) * 1024ULL : 0;
    if (swap_total_kb > 0) {
        hw->swap_used_pct = 100.0 * (double)(swap_total_kb - swap_free_kb) / (double)swap_total_kb;
    }
}

static bool is_whole_disk_name(const char *name) {
    /* Match nvme0n1 (not nvme0n1p1), sda (not sda1), vda (not vda1), mmcblk0 (not mmcblk0p1) */
    if (strncmp(name, "nvme", 4) == 0) {
        return strchr(name, 'p') == NULL;
    }
    if (strncmp(name, "mmcblk", 6) == 0) {
        return strchr(name, 'p') == NULL;
    }
    if ((strncmp(name, "sd", 2) == 0 || strncmp(name, "vd", 2) == 0 || strncmp(name, "hd", 2) == 0) &&
        strlen(name) >= 3) {
        return !isdigit((unsigned char)name[strlen(name) - 1]);
    }
    return false;
}

static void read_system_disk(TdScanner *sc, TdHardwareStats *hw, double dt_sec) {
    FILE *f = fopen("/proc/diskstats", "r");
    if (!f) return;

    uint64_t r_sec = 0, w_sec = 0;
    char line[512];
    while (fgets(line, sizeof(line), f)) {
        unsigned int maj = 0, min = 0;
        char name[64];
        unsigned long long rd_ios = 0, rd_merges = 0, rd_sectors = 0, rd_ticks = 0;
        unsigned long long wr_ios = 0, wr_merges = 0, wr_sectors = 0;
        if (sscanf(line, " %u %u %63s %llu %llu %llu %llu %llu %llu %llu",
                   &maj, &min, name, &rd_ios, &rd_merges, &rd_sectors, &rd_ticks,
                   &wr_ios, &wr_merges, &wr_sectors) >= 10) {
            if (is_whole_disk_name(name)) {
                r_sec += rd_sectors;
                w_sec += wr_sectors;
            }
        }
    }
    fclose(f);

    if (sc->has_prev_disk && dt_sec > 0.05) {
        uint64_t dr = (r_sec >= sc->prev_disk_read_sectors) ? (r_sec - sc->prev_disk_read_sectors) : 0;
        uint64_t dw = (w_sec >= sc->prev_disk_write_sectors) ? (w_sec - sc->prev_disk_write_sectors) : 0;
        hw->disk_read_bps  = ((double)dr * 512.0) / dt_sec;
        hw->disk_write_bps = ((double)dw * 512.0) / dt_sec;
    }

    sc->has_prev_disk           = true;
    sc->prev_disk_read_sectors  = r_sec;
    sc->prev_disk_write_sectors = w_sec;
}

static bool parse_psi_some10(const char *path, double *out_val) {
    char buf[256];
    if (read_small_file(path, buf, sizeof(buf)) <= 0) return false;
    const char *p = strstr(buf, "some avg10=");
    if (!p) return false;
    *out_val = strtod(p + 11, NULL);
    return true;
}

static void read_system_psi(TdHardwareStats *hw) {
    bool ok1 = parse_psi_some10("/proc/pressure/cpu", &hw->psi_cpu_some10);
    bool ok2 = parse_psi_some10("/proc/pressure/memory", &hw->psi_mem_some10);
    bool ok3 = parse_psi_some10("/proc/pressure/io", &hw->psi_io_some10);
    hw->has_psi = ok1 || ok2 || ok3;
}

static void read_system_gpu_and_temps(TdHardwareStats *hw) {
    /* GPU busy & VRAM via DRM sysfs (works natively for amdgpu, i915/xe where exposed) */
    DIR *drm = opendir("/sys/class/drm");
    if (drm) {
        struct dirent *de;
        while ((de = readdir(drm)) != NULL) {
            if (strncmp(de->d_name, "card", 4) != 0 || strchr(de->d_name, '-') != NULL) continue;
            char path[256], buf[64];
            snprintf(path, sizeof(path), "/sys/class/drm/%s/device/gpu_busy_percent", de->d_name);
            if (read_small_file(path, buf, sizeof(buf)) > 0) {
                hw->has_gpu = true;
                hw->gpu_busy_pct = strtod(buf, NULL);
                snprintf(path, sizeof(path), "/sys/class/drm/%s/device/mem_info_vram_used", de->d_name);
                if (read_small_file(path, buf, sizeof(buf)) > 0) {
                    hw->gpu_vram_used_bytes = strtoull(buf, NULL, 10);
                }
                snprintf(path, sizeof(path), "/sys/class/drm/%s/device/mem_info_vram_total", de->d_name);
                if (read_small_file(path, buf, sizeof(buf)) > 0) {
                    hw->gpu_vram_total_bytes = strtoull(buf, NULL, 10);
                }
                break;
            }
        }
        closedir(drm);
    }

    /* CPU & GPU temps via hwmon (prefer direct CPU die sensors over acpitz) */
    DIR *hm = opendir("/sys/class/hwmon");
    if (hm) {
        int cpu_temp_prio = 0;
        struct dirent *de;
        while ((de = readdir(hm)) != NULL) {
            if (strncmp(de->d_name, "hwmon", 5) != 0) continue;
            char npath[256], name[64];
            snprintf(npath, sizeof(npath), "/sys/class/hwmon/%s/name", de->d_name);
            if (read_small_file(npath, name, sizeof(name)) <= 0) continue;
            size_t nl = strlen(name);
            while (nl > 0 && (name[nl - 1] == '\n' || name[nl - 1] == '\r')) name[--nl] = '\0';

            char tpath[256], tbuf[64];
            snprintf(tpath, sizeof(tpath), "/sys/class/hwmon/%s/temp1_input", de->d_name);
            if (read_small_file(tpath, tbuf, sizeof(tbuf)) <= 0) continue;
            double temp_c = strtod(tbuf, NULL) / 1000.0;
            if (temp_c <= 0.0 || temp_c > 150.0) continue;

            int prio = 0;
            if (strcmp(name, "k10temp") == 0 || strcmp(name, "coretemp") == 0 ||
                strcmp(name, "zenpower") == 0) {
                prio = 3;
            } else if (strcmp(name, "thinkpad") == 0 || strcmp(name, "dell_smm") == 0) {
                prio = 2;
            } else if (strcmp(name, "acpitz") == 0) {
                prio = 1;
            }

            if (prio > cpu_temp_prio) {
                cpu_temp_prio = prio;
                hw->has_cpu_temp = true;
                hw->cpu_temp_c = temp_c;
            } else if (!hw->has_gpu_temp &&
                       (strcmp(name, "amdgpu") == 0 || strcmp(name, "nouveau") == 0 ||
                        strcmp(name, "radeon") == 0)) {
                hw->has_gpu_temp = true;
                hw->gpu_temp_c = temp_c;
            }
        }
        closedir(hm);
    }
}

static bool read_proc_smaps_pss(pid_t pid, uint64_t *out_pss_bytes) {
    char path[64], buf[1024];
    snprintf(path, sizeof(path), "/proc/%d/smaps_rollup", (int)pid);
    ssize_t n = read_small_file(path, buf, sizeof(buf));
    if (n <= 0) return false;
    const char *p = strstr(buf, "Pss:");
    if (!p) return false;
    unsigned long long kb = 0;
    if (sscanf(p, "Pss: %llu kB", &kb) == 1) {
        *out_pss_bytes = kb * 1024ULL;
        return true;
    }
    return false;
}

static void read_proc_cmdline(pid_t pid, char *out, size_t out_sz) {
    out[0] = '\0';
    char path[64];
    snprintf(path, sizeof(path), "/proc/%d/cmdline", (int)pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return;

    char raw[TD_MAX_CMDLINE];
    ssize_t n = read(fd, raw, sizeof(raw) - 1);
    close(fd);
    if (n <= 0) return;

    /* Replace internal NUL separators with spaces, keep trailing clean */
    size_t len = (size_t)n;
    while (len > 0 && raw[len - 1] == '\0') len--;
    size_t j = 0;
    for (size_t i = 0; i < len && j + 1 < out_sz; i++) {
        char c = raw[i];
        if (c == '\0' || c == '\n' || c == '\r' || c == '\t') {
            out[j++] = ' ';
        } else if ((unsigned char)c >= 0x20) {
            out[j++] = c;
        }
    }
    while (j > 0 && out[j - 1] == ' ') j--;
    out[j] = '\0';
}

static void read_proc_cgroup(pid_t pid, char *out, size_t out_sz) {
    out[0] = '\0';
    char path[64], buf[512];
    snprintf(path, sizeof(path), "/proc/%d/cgroup", (int)pid);
    if (read_small_file(path, buf, sizeof(buf)) <= 0) return;

    /* Unified cgroup v2 line starts with "0::" */
    const char *p = strstr(buf, "0::");
    if (p) {
        p += 3;
    } else {
        /* Fallback: after second ':' on first line */
        const char *c1 = strchr(buf, ':');
        const char *c2 = c1 ? strchr(c1 + 1, ':') : NULL;
        p = c2 ? c2 + 1 : buf;
    }
    size_t j = 0;
    while (p[j] && p[j] != '\n' && p[j] != '\r' && j + 1 < out_sz) {
        out[j] = p[j];
        j++;
    }
    out[j] = '\0';
}

static void read_proc_io(pid_t pid, TdProcess *proc) {
    char path[64], buf[512];
    snprintf(path, sizeof(path), "/proc/%d/io", (int)pid);
    if (read_small_file(path, buf, sizeof(buf)) <= 0) return;

    const char *rb = strstr(buf, "read_bytes:");
    const char *wb = strstr(buf, "write_bytes:");
    if (rb && wb) {
        unsigned long long r = 0, w = 0;
        if (sscanf(rb, "read_bytes: %llu", &r) == 1 &&
            sscanf(wb, "write_bytes: %llu", &w) == 1) {
            proc->io_read_bytes = r;
            proc->io_write_bytes = w;
            proc->has_io = true;
        }
    }
}

bool td_scanner_sample(TdScanner *sc, TdSnapshot *snap) {
    if (!sc || !snap) return false;
    memset(snap, 0, sizeof(*snap));

    uint64_t now_ms = td_monotonic_ms();
    double dt_sec = (sc->prev_time_ms > 0 && now_ms > sc->prev_time_ms)
                        ? (double)(now_ms - sc->prev_time_ms) / 1000.0
                        : 0.0;

    snap->timestamp_ms = now_ms;
    snap->hw.num_cores = sc->num_cores;

    read_system_cpu(sc, &snap->hw);
    read_system_mem(&snap->hw);
    read_system_disk(sc, &snap->hw, dt_sec);
    read_system_psi(&snap->hw);
    read_system_gpu_and_temps(&snap->hw);

    /* Update rolling hardware history */
    int hc = sc->hist_count;
    push_ring(sc->cpu_hist, &hc, (float)snap->hw.cpu_total_pct);
    int hc2 = sc->hist_count;
    push_ring(sc->mem_hist, &hc2, (float)snap->hw.mem_used_pct);
    int hc3 = sc->hist_count;
    float disk_mbps = (float)((snap->hw.disk_read_bps + snap->hw.disk_write_bps) / (1024.0 * 1024.0));
    push_ring(sc->disk_hist_mbps, &hc3, disk_mbps);
    int hc4 = sc->hist_count;
    push_ring(sc->gpu_hist, &hc4, (float)snap->hw.gpu_busy_pct);
    sc->hist_count = hc;

    memcpy(snap->hw.cpu_hist, sc->cpu_hist, sizeof(sc->cpu_hist));
    memcpy(snap->hw.mem_hist, sc->mem_hist, sizeof(sc->mem_hist));
    memcpy(snap->hw.disk_hist_mbps, sc->disk_hist_mbps, sizeof(sc->disk_hist_mbps));
    memcpy(snap->hw.gpu_hist, sc->gpu_hist, sizeof(sc->gpu_hist));
    snap->hw.hist_count = sc->hist_count;

    DIR *proc_dir = opendir("/proc");
    if (!proc_dir) return false;

    size_t cap = 512;
    TdProcess *procs = calloc(cap, sizeof(TdProcess));
    if (!procs) {
        closedir(proc_dir);
        return false;
    }
    size_t count = 0;

    uid_t my_uid = getuid();
    sc->tick_counter++;

    struct dirent *de;
    while ((de = readdir(proc_dir)) != NULL) {
        if (!isdigit((unsigned char)de->d_name[0])) continue;
        char *endp = NULL;
        long pid_l = strtol(de->d_name, &endp, 10);
        if (!endp || *endp != '\0' || pid_l <= 0) continue;

        if (count == cap) {
            size_t new_cap = cap * 2;
            if (new_cap > SIZE_MAX / sizeof(TdProcess)) break;
            TdProcess *tmp = realloc(procs, new_cap * sizeof(TdProcess));
            if (!tmp) break;
            procs = tmp;
            cap = new_cap;
        }

        TdProcess *pr = &procs[count];
        memset(pr, 0, sizeof(*pr));
        pr->group_index = -1;

        char pdir[64];
        snprintf(pdir, sizeof(pdir), "/proc/%ld", pid_l);

        struct stat st;
        if (stat(pdir, &st) != 0) continue;
        pr->uid = st.st_uid;

        char path[96], buf[1024];
        snprintf(path, sizeof(path), "%s/stat", pdir);
        if (read_small_file(path, buf, sizeof(buf)) <= 0) continue;
        if (!td_parse_proc_stat(buf, pr)) continue;

        /* Memory from O(1) statm */
        snprintf(path, sizeof(path), "%s/statm", pdir);
        if (read_small_file(path, buf, sizeof(buf)) > 0) {
            unsigned long long size_p = 0, res_p = 0, shr_p = 0;
            if (sscanf(buf, "%llu %llu %llu", &size_p, &res_p, &shr_p) >= 2) {
                pr->rss_bytes = res_p * (uint64_t)sc->page_size;
                pr->shared_bytes = shr_p * (uint64_t)sc->page_size;
            }
        }

        if (!pr->is_kernel) {
            read_proc_cmdline(pr->pid, pr->cmdline, sizeof(pr->cmdline));
            read_proc_cgroup(pr->pid, pr->cgroup, sizeof(pr->cgroup));

            /* Readlink exe and cwd only for readable/own processes */
            if (pr->uid == my_uid || my_uid == 0) {
                snprintf(path, sizeof(path), "%s/exe", pdir);
                ssize_t el = readlink(path, pr->exe_path, sizeof(pr->exe_path) - 1);
                if (el > 0) pr->exe_path[el] = '\0';

                snprintf(path, sizeof(path), "%s/cwd", pdir);
                ssize_t cl = readlink(path, pr->cwd_path, sizeof(pr->cwd_path) - 1);
                if (cl > 0) pr->cwd_path[cl] = '\0';

                read_proc_io(pr->pid, pr);
            }
        } else {
            snprintf(pr->cgroup, sizeof(pr->cgroup), "/");
        }

        const TdPrevProcEntry *prev = find_prev(sc, pr->pid, pr->starttime_ticks);

        /* CPU delta keyed by (pid, starttime_ticks) */
        uint64_t cur_ticks = pr->utime_ticks + pr->stime_ticks;
        if (prev && dt_sec > 0.05 && cur_ticks >= prev->cpu_ticks) {
            uint64_t dticks = cur_ticks - prev->cpu_ticks;
            double cpu_sec = (double)dticks / (double)sc->clk_tck;
            pr->cpu_pct_core = 100.0 * cpu_sec / dt_sec;
            if (pr->cpu_pct_core > 100.0 * sc->num_cores) {
                pr->cpu_pct_core = 100.0 * sc->num_cores;
            }
            pr->cpu_pct_total = pr->cpu_pct_core / (double)sc->num_cores;
            if (pr->cpu_pct_total > 100.0) pr->cpu_pct_total = 100.0;
        }

        /* IO delta */
        if (pr->has_io && prev && prev->has_io && dt_sec > 0.05) {
            if (pr->io_read_bytes >= prev->io_read_bytes) {
                pr->io_read_bps = (double)(pr->io_read_bytes - prev->io_read_bytes) / dt_sec;
            }
            if (pr->io_write_bytes >= prev->io_write_bytes) {
                pr->io_write_bps = (double)(pr->io_write_bytes - prev->io_write_bytes) / dt_sec;
            }
        }

        /* Staggered PSS via smaps_rollup:
         * - Immediate for focused/inspected group PIDs
         * - Staggered across 4 ticks (by pid % 4) for owned user processes >= 2 MB RSS
         * - Cached between refreshes so CPU overhead stays < 5ms per tick!
         */
        bool want_fresh_pss = false;
        if (!pr->is_kernel && (pr->uid == my_uid || my_uid == 0) && pr->rss_bytes >= 2ULL * 1024ULL * 1024ULL) {
            if (is_focus_pid(sc, pr->pid)) {
                want_fresh_pss = true;
            } else if (!prev || !prev->has_cached_pss) {
                /* Stagger initial population across first 3 ticks for non-huge procs, immediate for >30MB */
                if (pr->rss_bytes >= 30ULL * 1024ULL * 1024ULL ||
                    ((uint64_t)pr->pid % 3ULL) == (sc->tick_counter % 3ULL)) {
                    want_fresh_pss = true;
                }
            } else if (((uint64_t)pr->pid % 4ULL) == (sc->tick_counter % 4ULL) &&
                       (sc->tick_counter - prev->pss_sample_tick) >= 4ULL) {
                want_fresh_pss = true;
            }
        }

        if (want_fresh_pss) {
            uint64_t pss = 0;
            if (read_proc_smaps_pss(pr->pid, &pss)) {
                pr->pss_bytes = pss;
                pr->has_pss = true;
            }
        } else if (prev && prev->has_cached_pss) {
            pr->pss_bytes = prev->cached_pss_bytes;
            pr->has_pss = true;
        }

        pr->mem_bytes = pr->has_pss ? pr->pss_bytes : pr->rss_bytes;
        count++;
    }
    closedir(proc_dir);

    /* Rebuild prev_procs table into a separate array so find_prev() reads intact sorted data */
    TdPrevProcEntry *next_prev = count > 0 ? calloc(count, sizeof(TdPrevProcEntry)) : NULL;
    if (next_prev || count == 0) {
        for (size_t i = 0; i < count; i++) {
            const TdProcess *pr = &procs[i];
            const TdPrevProcEntry *old = find_prev(sc, pr->pid, pr->starttime_ticks);
            TdPrevProcEntry *dst = &next_prev[i];
            dst->pid              = pr->pid;
            dst->starttime_ticks  = pr->starttime_ticks;
            dst->cpu_ticks        = pr->utime_ticks + pr->stime_ticks;
            dst->io_read_bytes    = pr->io_read_bytes;
            dst->io_write_bytes   = pr->io_write_bytes;
            dst->has_io           = pr->has_io;
            dst->cached_pss_bytes = pr->pss_bytes;
            dst->has_cached_pss   = pr->has_pss;
            if (pr->has_pss) {
                bool refreshed = (!old || !old->has_cached_pss ||
                                  is_focus_pid(sc, pr->pid) ||
                                  (((uint64_t)pr->pid % 4ULL) == (sc->tick_counter % 4ULL) &&
                                   (sc->tick_counter - old->pss_sample_tick) >= 4ULL));
                dst->pss_sample_tick = refreshed ? sc->tick_counter : old->pss_sample_tick;
            } else {
                dst->pss_sample_tick = 0;
            }
        }
        if (count > 1) {
            qsort(next_prev, count, sizeof(TdPrevProcEntry), cmp_prev_pid);
        }
        free(sc->prev_procs);
        sc->prev_procs = next_prev;
        sc->prev_count = count;
        sc->prev_cap   = count;
    }

    sc->prev_time_ms = now_ms;
    snap->procs = procs;
    snap->proc_count = count;
    return true;
}
