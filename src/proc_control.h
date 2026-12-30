#ifndef TASKDETECTIVE_PROC_CONTROL_H
#define TASKDETECTIVE_PROC_CONTROL_H

#include "model.h"

#include <stdbool.h>
#include <stddef.h>
#include <sys/types.h>

typedef struct {
    pid_t    pid;
    pid_t    ppid;
    uint64_t starttime_ticks;
    char     comm[64];
} TdTargetProc;

typedef struct {
    size_t targeted;
    size_t signaled;
    size_t already_exited;
    size_t permission_denied;
    size_t skipped_protected;
    size_t failed_other;
} TdSignalReport;

/* Check whether a PID is strictly forbidden from being signaled automatically
 * (PID <= 1, kernel thread, self_pid, or any ancestor of self_pid). */
bool td_is_forbidden_pid(pid_t pid, pid_t self_pid, const TdProcess *all_procs, size_t proc_count);

/* Build a top-down ordered list of target PIDs (parents before children so
 * supervisors stop respawning workers) for an entire AppGroup.
 * Caller frees *out_targets. Returns count of safe targetable processes. */
size_t td_collect_group_targets(const TdSnapshot *snap,
                                size_t group_index,
                                pid_t self_pid,
                                TdTargetProc **out_targets);

/* Send a POSIX signal (SIGTERM, SIGKILL, SIGSTOP, SIGCONT) safely to every
 * target using pidfd_open + starttime verification + pidfd_send_signal
 * (falling back safely if pidfd_open is unavailable). */
TdSignalReport td_signal_targets(const TdTargetProc *targets,
                                 size_t count,
                                 int sig,
                                 pid_t self_pid);

/* Check how many of the previously collected targets are STILL alive with
 * the exact same starttime_ticks. */
size_t td_count_alive_targets(const TdTargetProc *targets, size_t count);

#endif /* TASKDETECTIVE_PROC_CONTROL_H */
