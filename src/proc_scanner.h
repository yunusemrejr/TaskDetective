#ifndef TASKDETECTIVE_PROC_SCANNER_H
#define TASKDETECTIVE_PROC_SCANNER_H

#include "model.h"

#include <stdbool.h>
#include <stdint.h>

typedef struct {
    pid_t    pid;
    uint64_t starttime_ticks;
    uint64_t cpu_ticks;       /* utime + stime */
    uint64_t io_read_bytes;
    uint64_t io_write_bytes;
    bool     has_io;
    uint64_t cached_pss_bytes;
    bool     has_cached_pss;
    uint64_t pss_sample_tick;
} TdPrevProcEntry;

typedef struct {
    /* Previous system CPU jiffies */
    bool     has_prev_cpu;
    uint64_t prev_cpu_total;
    uint64_t prev_cpu_idle;
    uint64_t prev_cpu_user;
    uint64_t prev_cpu_sys;
    uint64_t prev_cpu_iowait;

    /* Previous system disk sectors */
    bool     has_prev_disk;
    uint64_t prev_disk_read_sectors;
    uint64_t prev_disk_write_sectors;

    /* Previous timestamp */
    uint64_t prev_time_ms;
    uint64_t tick_counter;

    /* Cached constants */
    long     clk_tck;
    long     page_size;
    int      num_cores;

    /* Previous per-process cache (sorted by pid for O(log N) binary search) */
    TdPrevProcEntry *prev_procs;
    size_t           prev_count;
    size_t           prev_cap;

    /* Rolling hardware history */
    float    cpu_hist[TD_HISTORY_LEN];
    float    mem_hist[TD_HISTORY_LEN];
    float    disk_hist_mbps[TD_HISTORY_LEN];
    float    gpu_hist[TD_HISTORY_LEN];
    int      hist_count;

    /* Optional focus PIDs (e.g. selected group) for fresh smaps_rollup reads */
    pid_t   *focus_pids;
    size_t   focus_count;
} TdScanner;

void td_scanner_init(TdScanner *sc);
void td_scanner_free(TdScanner *sc);

/* Set optional focus PIDs (currently inspected group) to get exact PSS every tick */
void td_scanner_set_focus_pids(TdScanner *sc, const pid_t *pids, size_t count);

/* Parse a /proc/<pid>/stat line safely (handles spaces and ')' inside comm) */
bool td_parse_proc_stat(const char *stat_line, TdProcess *out);

/* Read a full snapshot of hardware stats and all running processes.
 * Populates snap->timestamp_ms, snap->hw, snap->procs, snap->proc_count. */
bool td_scanner_sample(TdScanner *sc, TdSnapshot *snap);

uint64_t td_monotonic_ms(void);

#endif /* TASKDETECTIVE_PROC_SCANNER_H */
