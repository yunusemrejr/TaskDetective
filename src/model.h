#ifndef TASKDETECTIVE_MODEL_H
#define TASKDETECTIVE_MODEL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>

#define TD_MAX_NAME       128
#define TD_MAX_KEY        256
#define TD_MAX_CMDLINE    512
#define TD_MAX_PATH       256
#define TD_MAX_CGROUP     256
#define TD_MAX_CLUE       256
#define TD_MAX_ICON       128
#define TD_HISTORY_LEN    60
#define TD_MAX_WARNINGS   32

typedef enum {
    TD_CAT_APP = 0,        /* User desktop apps, terminal workloads, Flatpak/Snap apps */
    TD_CAT_BACKGROUND = 1, /* User/system services, daemons, containers */
    TD_CAT_KERNEL = 2      /* Kernel threads (ppid == 2 || pid == 2) */
} TdCategory;

typedef enum {
    TD_WARN_NONE = 0,
    TD_WARN_WARNING = 1,
    TD_WARN_CRITICAL = 2
} TdSeverity;

typedef enum {
    TD_ANOMALY_CPU_HIGH = 0,
    TD_ANOMALY_CPU_PINNED,
    TD_ANOMALY_MEM_HIGH,
    TD_ANOMALY_MEM_LEAK,
    TD_ANOMALY_FORK_STORM,
    TD_ANOMALY_ZOMBIE_HANG,
    TD_ANOMALY_SYS_MEM_PRESSURE,
    TD_ANOMALY_SWAP_THRASH,
    TD_ANOMALY_THERMAL_GPU
} TdAnomalyKind;

typedef struct {
    pid_t    pid;
    pid_t    ppid;
    pid_t    pgrp;
    pid_t    session;
    pid_t    tpgid;
    uid_t    uid;
    char     state;                 /* R, S, D, Z, T, t, X, I */
    int      num_threads;
    int      nice_val;

    uint64_t starttime_ticks;       /* /proc/<pid>/stat field 22 (unique w/ pid) */
    uint64_t utime_ticks;
    uint64_t stime_ticks;

    double   cpu_pct_total;         /* 0..100 normalized across all CPU cores */
    double   cpu_pct_core;          /* 0..(100*ncores) single-core equivalent */

    uint64_t rss_bytes;             /* Resident set size from statm */
    uint64_t shared_bytes;          /* Shared pages from statm */
    uint64_t pss_bytes;             /* Proportional set size (from smaps_rollup if available) */
    uint64_t mem_bytes;             /* Display memory: pss_bytes if has_pss else rss_bytes */
    bool     has_pss;

    uint64_t io_read_bytes;         /* Cumulative /proc/<pid>/io read_bytes */
    uint64_t io_write_bytes;        /* Cumulative /proc/<pid>/io write_bytes */
    double   io_read_bps;           /* Delta bytes/sec */
    double   io_write_bps;          /* Delta bytes/sec */
    bool     has_io;

    char     comm[64];
    char     cmdline[TD_MAX_CMDLINE];
    char     exe_path[TD_MAX_PATH];
    char     cwd_path[TD_MAX_PATH];
    char     cgroup[TD_MAX_CGROUP];

    /* Computed during grouping */
    int      group_index;
    bool     is_kernel;
    bool     is_self_or_ancestor;
} TdProcess;

typedef struct {
    char       group_key[TD_MAX_KEY];      /* Stable identifier across ticks */
    char       display_name[TD_MAX_NAME];  /* Human-friendly name, e.g. "Google Chrome" or "networkpanda (Rust build)" */
    char       subtitle[TD_MAX_NAME];      /* Short role/source tag, e.g. "Flatpak" or "Process tree" */
    char       clue[TD_MAX_CLUE];          /* "Why grouped" explanation */
    char       icon_name[TD_MAX_ICON];     /* Icon name or absolute icon path */
    TdCategory category;

    /* Protection / safety flags */
    bool       is_protected;               /* Critical OS/desktop session or self/ancestor */
    bool       is_self_group;              /* Contains TaskDetective itself */
    bool       is_paused;                  /* Majority of member procs in T/t state */

    /* Aggregated live stats */
    size_t     proc_count;
    int        total_threads;
    int        zombie_count;
    int        dstate_count;
    int        stopped_count;
    pid_t      lead_pid;                   /* Root/representative PID for sorting & inspection */

    double     cpu_pct_total;              /* 0..100 normalized across machine */
    double     cpu_pct_core;               /* Core-equivalent %, e.g. 420% = 4.2 cores */
    double     max_proc_cpu_core;          /* Highest single-process core % in this group */
    pid_t      hot_pid;                    /* PID of hottest single process */

    uint64_t   mem_bytes;                  /* Total display memory (PSS preferred, else RSS) */
    uint64_t   rss_bytes;
    bool       mem_is_pss;                 /* True if majority/all memory came from PSS */
    double     mem_pct;                    /* % of system MemTotal */

    double     io_read_bps;
    double     io_write_bps;

    TdSeverity alert_severity;             /* Highest active warning on this group */

    /* Member process indices into Snapshot.procs (ordered parent-first, then by mem desc) */
    size_t    *member_indices;
    size_t     member_cap;

    /* 60-sample ring history copied from tracker for Inspector sparkline */
    float      cpu_hist[TD_HISTORY_LEN];
    float      mem_hist_mb[TD_HISTORY_LEN];
    int        hist_count;
} TdAppGroup;

typedef struct {
    int      num_cores;
    double   cpu_total_pct;                /* 0..100 */
    double   cpu_user_pct;
    double   cpu_sys_pct;
    double   cpu_iowait_pct;
    double   load_1m;
    double   load_5m;
    double   load_15m;

    uint64_t mem_total_bytes;
    uint64_t mem_available_bytes;
    uint64_t mem_used_bytes;               /* MemTotal - MemAvailable */
    double   mem_used_pct;

    uint64_t swap_total_bytes;
    uint64_t swap_free_bytes;
    uint64_t swap_used_bytes;
    double   swap_used_pct;

    double   disk_read_bps;
    double   disk_write_bps;

    bool     has_gpu;
    double   gpu_busy_pct;
    uint64_t gpu_vram_used_bytes;
    uint64_t gpu_vram_total_bytes;

    bool     has_cpu_temp;
    double   cpu_temp_c;
    bool     has_gpu_temp;
    double   gpu_temp_c;

    bool     has_psi;
    double   psi_cpu_some10;
    double   psi_mem_some10;
    double   psi_io_some10;

    /* System history ring buffers for top Hardware Strip sparklines */
    float    cpu_hist[TD_HISTORY_LEN];
    float    mem_hist[TD_HISTORY_LEN];
    float    disk_hist_mbps[TD_HISTORY_LEN];
    float    gpu_hist[TD_HISTORY_LEN];
    int      hist_count;
} TdHardwareStats;

typedef struct {
    char          id[TD_MAX_KEY];          /* Stable alert ID (kind + group_key) for dismiss tracking */
    TdAnomalyKind kind;
    TdSeverity    severity;
    char          group_key[TD_MAX_KEY];   /* Empty for pure system alerts without a group */
    char          group_name[TD_MAX_NAME];
    size_t        proc_count;
    bool          can_stop;                /* True if a non-protected group can be stopped */
    char          headline[192];           /* Plain-English summary */
    char          detail[256];             /* Actionable technical context */
    double        duration_sec;            /* How long condition has persisted */
} TdWarning;

typedef struct {
    double cpu_warn_pct;         /* Default: 45% of total CPU */
    double cpu_crit_pct;         /* Default: 75% of total CPU */
    double single_core_pin_pct;  /* Default: 92% of 1 core sustained */
    double mem_group_warn_pct;   /* Default: 25% of system RAM */
    double mem_group_crit_pct;   /* Default: 45% of system RAM */
    double mem_sys_warn_pct;     /* Default: 82% of system RAM */
    double mem_sys_crit_pct;     /* Default: 92% of system RAM */
    double leak_mb_window;       /* Default: +180 MB monotonic growth */
    int    fork_count_warn;      /* Default: 45 procs in an app group */
    int    fork_delta_warn;      /* Default: +15 procs sudden jump */
    int    zombie_warn_count;    /* Default: 3 zombies */
    double swap_warn_pct;        /* Default: 60% swap used */
    double temp_warn_c;          /* Default: 86 C */
    double temp_crit_c;          /* Default: 94 C */
    int    sustain_ticks;        /* Default: 3 ticks (~4.5s) before firing CPU/temp */
} TdThresholds;

typedef struct {
    uint64_t        timestamp_ms;
    TdHardwareStats hw;

    TdProcess      *procs;
    size_t          proc_count;

    TdAppGroup     *groups;
    size_t          group_count;

    TdWarning       warnings[TD_MAX_WARNINGS];
    size_t          warning_count;

    size_t          app_group_count;
    size_t          bg_group_count;
    size_t          total_user_procs;
} TdSnapshot;

static inline TdThresholds td_thresholds_default(void) {
    TdThresholds t;
    t.cpu_warn_pct        = 45.0;
    t.cpu_crit_pct        = 75.0;
    t.single_core_pin_pct = 92.0;
    t.mem_group_warn_pct  = 25.0;
    t.mem_group_crit_pct  = 45.0;
    t.mem_sys_warn_pct    = 82.0;
    t.mem_sys_crit_pct    = 92.0;
    t.leak_mb_window      = 180.0;
    t.fork_count_warn     = 45;
    t.fork_delta_warn     = 15;
    t.zombie_warn_count   = 3;
    t.swap_warn_pct       = 60.0;
    t.temp_warn_c         = 86.0;
    t.temp_crit_c         = 94.0;
    t.sustain_ticks       = 3;
    return t;
}

void td_snapshot_free(TdSnapshot *snap);

#endif /* TASKDETECTIVE_MODEL_H */
