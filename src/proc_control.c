#include "proc_control.h"
#include "proc_scanner.h"

#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static bool read_proc_stat_info(pid_t pid, uint64_t *out_starttime, char *out_state) {
    if (pid <= 0) return false;

    char path[64];
    int pn = snprintf(path, sizeof(path), "/proc/%ld/stat", (long)pid);
    if (pn <= 0 || (size_t)pn >= sizeof(path)) return false;

    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return false;

    char buf[1024];
    ssize_t total = 0;
    while ((size_t)total < sizeof(buf) - 1) {
        ssize_t r = read(fd, buf + total, sizeof(buf) - 1 - (size_t)total);
        if (r < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return false;
        }
        if (r == 0) break;
        total += r;
    }
    close(fd);
    buf[total] = '\0';

    TdProcess tmp;
    memset(&tmp, 0, sizeof(tmp));
    if (!td_parse_proc_stat(buf, &tmp)) return false;

    if (out_starttime) *out_starttime = tmp.starttime_ticks;
    if (out_state) *out_state = tmp.state;
    return true;
}

static ptrdiff_t find_proc_by_pid(const TdProcess *all_procs, size_t proc_count, pid_t pid) {
    if (!all_procs || pid <= 0) return -1;
    for (size_t i = 0; i < proc_count; i++) {
        if (all_procs[i].pid == pid) return (ptrdiff_t)i;
    }
    return -1;
}

bool td_is_forbidden_pid(pid_t pid, pid_t self_pid, const TdProcess *all_procs, size_t proc_count) {
    if (pid <= 1 || pid == 2) return true;
    if (self_pid > 0 && pid == self_pid) return true;

    if (all_procs && proc_count > 0) {
        ptrdiff_t idx = find_proc_by_pid(all_procs, proc_count, pid);
        if (idx >= 0) {
            if (all_procs[idx].is_kernel || all_procs[idx].ppid == 2) {
                return true;
            }
        }

        /* Walk ancestors of self_pid (up to 64 hops, cycle-guarded) */
        if (self_pid > 0) {
            pid_t visited[64];
            size_t vcount = 0;
            pid_t cur = self_pid;

            for (int hop = 0; hop < 64 && cur > 1; hop++) {
                bool seen = false;
                for (size_t v = 0; v < vcount; v++) {
                    if (visited[v] == cur) { seen = true; break; }
                }
                if (seen) break;
                visited[vcount++] = cur;

                ptrdiff_t cidx = find_proc_by_pid(all_procs, proc_count, cur);
                if (cidx < 0) break;

                pid_t par = all_procs[cidx].ppid;
                if (par == pid) return true;
                if (par <= 1 || par == cur) break;
                cur = par;
            }
        }
    }

    return false;
}

typedef struct {
    TdTargetProc target;
    int          depth;
} TargetWithDepth;

typedef struct {
    pid_t  pid;
    size_t idx;
} TargetPidMap;

static int cmp_target_pidmap(const void *a, const void *b) {
    const TargetPidMap *pa = (const TargetPidMap *)a;
    const TargetPidMap *pb = (const TargetPidMap *)b;
    if (pa->pid < pb->pid) return -1;
    if (pa->pid > pb->pid) return 1;
    return 0;
}

static ptrdiff_t target_pidmap_find(const TargetPidMap *map, size_t count, pid_t pid) {
    if (pid <= 0 || count == 0) return -1;
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (map[mid].pid < pid) lo = mid + 1;
        else hi = mid;
    }
    if (lo < count && map[lo].pid == pid) return (ptrdiff_t)map[lo].idx;
    return -1;
}

static int cmp_target_depth(const void *a, const void *b) {
    const TargetWithDepth *ta = (const TargetWithDepth *)a;
    const TargetWithDepth *tb = (const TargetWithDepth *)b;
    if (ta->depth != tb->depth) return (ta->depth < tb->depth) ? -1 : 1;
    if (ta->target.pid < tb->target.pid) return -1;
    if (ta->target.pid > tb->target.pid) return 1;
    return 0;
}

size_t td_collect_group_targets(const TdSnapshot *snap,
                                size_t group_index,
                                pid_t self_pid,
                                TdTargetProc **out_targets) {
    if (out_targets) *out_targets = NULL;
    if (!snap || !out_targets || group_index >= snap->group_count || !snap->procs) {
        return 0;
    }

    const TdAppGroup *g = &snap->groups[group_index];
    if (g->proc_count == 0 || !g->member_indices) return 0;

    TargetWithDepth *items = calloc(g->proc_count, sizeof(TargetWithDepth));
    if (!items) return 0;

    size_t count = 0;
    for (size_t i = 0; i < g->proc_count; i++) {
        size_t pidx = g->member_indices[i];
        if (pidx >= snap->proc_count) continue;
        const TdProcess *p = &snap->procs[pidx];
        if (p->is_kernel) continue;
        if (td_is_forbidden_pid(p->pid, self_pid, snap->procs, snap->proc_count)) {
            continue;
        }
        TdTargetProc *t = &items[count].target;
        t->pid = p->pid;
        t->ppid = p->ppid;
        t->starttime_ticks = p->starttime_ticks;
        snprintf(t->comm, sizeof(t->comm), "%s", p->comm);
        items[count].depth = 0;
        count++;
    }

    if (count == 0) {
        free(items);
        return 0;
    }

    /* Build PID->index map inside target set to compute tree depth cleanly */
    TargetPidMap *map = malloc(count * sizeof(TargetPidMap));
    if (map) {
        for (size_t i = 0; i < count; i++) {
            map[i].pid = items[i].target.pid;
            map[i].idx = i;
        }
        qsort(map, count, sizeof(TargetPidMap), cmp_target_pidmap);

        for (size_t i = 0; i < count; i++) {
            pid_t visited[64];
            size_t vcount = 0;
            visited[vcount++] = items[i].target.pid;

            int depth = 0;
            pid_t par = items[i].target.ppid;
            while (par > 1 && depth < 64) {
                bool seen = false;
                for (size_t v = 0; v < vcount; v++) {
                    if (visited[v] == par) { seen = true; break; }
                }
                if (seen) break;
                if (vcount < 64) visited[vcount++] = par;

                ptrdiff_t pidx = target_pidmap_find(map, count, par);
                if (pidx < 0) break;
                depth++;
                if (items[pidx].target.ppid == par) break;
                par = items[pidx].target.ppid;
            }
            items[i].depth = depth;
        }
        free(map);
    }

    /* Sort top-down: shallowest parents/supervisors first, leaf workers last */
    if (count > 1) {
        qsort(items, count, sizeof(TargetWithDepth), cmp_target_depth);
    }

    TdTargetProc *out = malloc(count * sizeof(TdTargetProc));
    if (!out) {
        free(items);
        return 0;
    }
    for (size_t i = 0; i < count; i++) {
        out[i] = items[i].target;
    }
    free(items);

    *out_targets = out;
    return count;
}

static void tally_signal_errno(TdSignalReport *report, int rc, int err) {
    if (rc == 0) {
        report->signaled++;
    } else if (err == ESRCH) {
        report->already_exited++;
    } else if (err == EPERM) {
        report->permission_denied++;
    } else {
        report->failed_other++;
    }
}

TdSignalReport td_signal_targets(const TdTargetProc *targets,
                                 size_t count,
                                 int sig,
                                 pid_t self_pid) {
    TdSignalReport report;
    memset(&report, 0, sizeof(report));
    if (!targets || count == 0) return report;

    for (size_t i = 0; i < count; i++) {
        const TdTargetProc *t = &targets[i];
        report.targeted++;

        if (t->pid <= 1 || t->pid == 2 || (self_pid > 0 && t->pid == self_pid)) {
            report.skipped_protected++;
            continue;
        }

#ifdef SYS_pidfd_open
        int pidfd = (int)syscall(SYS_pidfd_open, t->pid, 0);
        if (pidfd >= 0) {
            uint64_t cur_start = 0;
            if (!read_proc_stat_info(t->pid, &cur_start, NULL) ||
                cur_start != t->starttime_ticks) {
                close(pidfd);
                report.already_exited++;
                continue;
            }
#ifdef SYS_pidfd_send_signal
            int rc = (int)syscall(SYS_pidfd_send_signal, pidfd, sig, NULL, 0);
            int err = errno;
            close(pidfd);
            tally_signal_errno(&report, rc, err);
#else
            close(pidfd);
            int rc = kill(t->pid, sig);
            int err = errno;
            tally_signal_errno(&report, rc, err);
#endif
            continue;
        }

        int open_err = errno;
        if (open_err == ESRCH) {
            report.already_exited++;
            continue;
        }
        if (open_err == EPERM) {
            report.permission_denied++;
            continue;
        }
        if (open_err != ENOSYS) {
            report.failed_other++;
            continue;
        }
#endif
        /* Safe fallback when pidfd_open is unavailable (ENOSYS) */
        uint64_t cur_start = 0;
        if (!read_proc_stat_info(t->pid, &cur_start, NULL) ||
            cur_start != t->starttime_ticks) {
            report.already_exited++;
            continue;
        }
        int rc = kill(t->pid, sig);
        int err = errno;
        tally_signal_errno(&report, rc, err);
    }

    return report;
}

size_t td_count_alive_targets(const TdTargetProc *targets, size_t count) {
    if (!targets || count == 0) return 0;
    size_t alive = 0;
    for (size_t i = 0; i < count; i++) {
        uint64_t cur_start = 0;
        char state = '\0';
        if (read_proc_stat_info(targets[i].pid, &cur_start, &state)) {
            if (cur_start == targets[i].starttime_ticks && state != 'Z' && state != 'X') {
                alive++;
            }
        }
    }
    return alive;
}
