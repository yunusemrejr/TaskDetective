#include "anomaly.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct TdGroupTracker {
    char     group_key[TD_MAX_KEY];
    float    cpu_hist[TD_HISTORY_LEN];
    float    mem_hist_mb[TD_HISTORY_LEN];
    int      hist_count;

    int      cpu_high_ticks;
    int      cpu_crit_ticks;
    int      core_pin_ticks;
    int      dstate_ticks;
    size_t   prev_proc_count;
    bool     has_prev_proc_count;
    int      proc_jump_ticks;

    uint64_t last_seen_seq;
};

static const char *anomaly_kind_tag(TdAnomalyKind kind) {
    switch (kind) {
        case TD_ANOMALY_CPU_HIGH:         return "cpu_high";
        case TD_ANOMALY_CPU_PINNED:       return "cpu_pinned";
        case TD_ANOMALY_MEM_HIGH:         return "mem_high";
        case TD_ANOMALY_MEM_LEAK:         return "mem_leak";
        case TD_ANOMALY_FORK_STORM:       return "fork_storm";
        case TD_ANOMALY_ZOMBIE_HANG:      return "zombie_hang";
        case TD_ANOMALY_SYS_MEM_PRESSURE: return "sys_mem_pressure";
        case TD_ANOMALY_SWAP_THRASH:      return "swap_thrash";
        case TD_ANOMALY_THERMAL_GPU:      return "thermal_gpu";
    }
    return "unknown";
}

static void push_ring(float *arr, int *count, float val) {
    if (*count < TD_HISTORY_LEN) {
        arr[(*count)++] = val;
    } else {
        memmove(arr, arr + 1, (TD_HISTORY_LEN - 1) * sizeof(float));
        arr[TD_HISTORY_LEN - 1] = val;
    }
}

static TdGroupTracker *find_or_add_tracker(TdAnomalyEngine *eng, const char *group_key) {
    for (size_t i = 0; i < eng->tracker_count; i++) {
        if (strcmp(eng->trackers[i].group_key, group_key) == 0) {
            return &eng->trackers[i];
        }
    }
    if (eng->tracker_count == eng->tracker_cap) {
        size_t ncap = eng->tracker_cap ? eng->tracker_cap * 2 : 64;
        if (ncap > SIZE_MAX / sizeof(TdGroupTracker)) return NULL;
        TdGroupTracker *tmp = realloc(eng->trackers, ncap * sizeof(TdGroupTracker));
        if (!tmp) return NULL;
        eng->trackers = tmp;
        eng->tracker_cap = ncap;
    }
    TdGroupTracker *tr = &eng->trackers[eng->tracker_count++];
    memset(tr, 0, sizeof(*tr));
    snprintf(tr->group_key, sizeof(tr->group_key), "%s", group_key);
    return tr;
}

static bool is_dismissed(const TdAnomalyEngine *eng, const char *id) {
    if (!eng || !id || !*id) return false;
    for (size_t i = 0; i < eng->dismissed_count; i++) {
        if (strcmp(eng->dismissed_ids[i], id) == 0) return true;
    }
    return false;
}

typedef struct {
    TdWarning *items;
    size_t     count;
    size_t     cap;
} WarnList;

static bool warnlist_push(WarnList *wl, const TdWarning *w) {
    if (wl->count == wl->cap) {
        size_t ncap = wl->cap ? wl->cap * 2 : 16;
        if (ncap > SIZE_MAX / sizeof(TdWarning)) return false;
        TdWarning *tmp = realloc(wl->items, ncap * sizeof(TdWarning));
        if (!tmp) return false;
        wl->items = tmp;
        wl->cap = ncap;
    }
    wl->items[wl->count++] = *w;
    return true;
}

static bool warnlist_contains_id(const WarnList *wl, const char *id) {
    for (size_t i = 0; i < wl->count; i++) {
        if (strcmp(wl->items[i].id, id) == 0) return true;
    }
    return false;
}

static int cmp_warnings(const void *a, const void *b) {
    const TdWarning *wa = (const TdWarning *)a;
    const TdWarning *wb = (const TdWarning *)b;
    if (wa->severity != wb->severity) {
        return (wa->severity > wb->severity) ? -1 : 1;
    }
    if (wa->kind != wb->kind) {
        return (wa->kind < wb->kind) ? -1 : 1;
    }
    if (wa->duration_sec > wb->duration_sec + 1e-6) return -1;
    if (wa->duration_sec + 1e-6 < wb->duration_sec) return 1;
    return strcmp(wa->id, wb->id);
}

static void init_group_warning(TdWarning *w,
                               TdAnomalyKind kind,
                               TdSeverity sev,
                               const TdAppGroup *g,
                               double duration_sec) {
    memset(w, 0, sizeof(*w));
    const char *tag = anomaly_kind_tag(kind);
    size_t tag_len = strlen(tag);
    int key_max = (tag_len + 2 < sizeof(w->id)) ? (int)(sizeof(w->id) - tag_len - 2) : 0;
    snprintf(w->id, sizeof(w->id), "%s:%.*s", tag, key_max, g->group_key);
    w->kind = kind;
    w->severity = sev;
    snprintf(w->group_key, sizeof(w->group_key), "%s", g->group_key);
    snprintf(w->group_name, sizeof(w->group_name), "%s", g->display_name);
    w->proc_count = g->proc_count;
    w->can_stop = !g->is_protected;
    w->duration_sec = duration_sec;
}

static bool detect_mem_leak(const TdGroupTracker *tr, double leak_mb_window,
                            double *out_growth_mb, int *out_window_len) {
    if (tr->hist_count < 10 || leak_mb_window <= 0.0) return false;
    int w = (tr->hist_count >= 15) ? 15 : tr->hist_count;
    int start = tr->hist_count - w;
    int end = tr->hist_count - 1;
    double growth = (double)tr->mem_hist_mb[end] - (double)tr->mem_hist_mb[start];
    if (growth < leak_mb_window) return false;

    int steps = end - start;
    int non_dec = 0;
    for (int i = start; i < end; i++) {
        if (tr->mem_hist_mb[i + 1] + 0.01f >= tr->mem_hist_mb[i]) {
            non_dec++;
        }
    }
    if (steps <= 0 || non_dec * 10 < steps * 7) return false;

    if (out_growth_mb) *out_growth_mb = growth;
    if (out_window_len) *out_window_len = w;
    return true;
}

void td_anomaly_init(TdAnomalyEngine *eng, TdThresholds thresholds) {
    if (!eng) return;
    memset(eng, 0, sizeof(*eng));
    eng->thresholds = thresholds;
}

void td_anomaly_free(TdAnomalyEngine *eng) {
    if (!eng) return;
    free(eng->trackers);
    free(eng->dismissed_ids);
    memset(eng, 0, sizeof(*eng));
}

void td_anomaly_set_thresholds(TdAnomalyEngine *eng, TdThresholds thresholds) {
    if (!eng) return;
    eng->thresholds = thresholds;
}

void td_anomaly_dismiss(TdAnomalyEngine *eng, const char *warning_id) {
    if (!eng || !warning_id || !*warning_id) return;
    if (is_dismissed(eng, warning_id)) return;
    if (eng->dismissed_count == eng->dismissed_cap) {
        size_t ncap = eng->dismissed_cap ? eng->dismissed_cap * 2 : 16;
        if (ncap > SIZE_MAX / TD_MAX_KEY) return;
        char (*tmp)[TD_MAX_KEY] = realloc(eng->dismissed_ids, ncap * TD_MAX_KEY);
        if (!tmp) return;
        eng->dismissed_ids = tmp;
        eng->dismissed_cap = ncap;
    }
    snprintf(eng->dismissed_ids[eng->dismissed_count], TD_MAX_KEY, "%s", warning_id);
    eng->dismissed_count++;
}

void td_anomaly_clear_dismissed(TdAnomalyEngine *eng) {
    if (!eng) return;
    eng->dismissed_count = 0;
}

size_t td_anomaly_dismissed_count(const TdAnomalyEngine *eng) {
    return eng ? eng->dismissed_count : 0;
}

void td_anomaly_evaluate(TdAnomalyEngine *eng, TdSnapshot *snap) {
    if (!eng || !snap) return;

    eng->tick_seq++;
    double dt_sec = 1.5;
    if (eng->last_tick_ms > 0 && snap->timestamp_ms > eng->last_tick_ms) {
        dt_sec = (double)(snap->timestamp_ms - eng->last_tick_ms) / 1000.0;
        if (dt_sec < 0.2) dt_sec = 0.2;
        if (dt_sec > 30.0) dt_sec = 30.0;
    }
    if (snap->timestamp_ms > 0) {
        eng->last_tick_ms = snap->timestamp_ms;
    }

    const TdThresholds *th = &eng->thresholds;
    int sustain = (th->sustain_ticks > 0) ? th->sustain_ticks : 1;

    snap->warning_count = 0;
    memset(snap->warnings, 0, sizeof(snap->warnings));

    WarnList active = {0};

    /* Track heaviest non-kernel RAM group for system memory/swap alerts */
    size_t heaviest_idx = SIZE_MAX;
    uint64_t heaviest_mem = 0;

    for (size_t i = 0; i < snap->group_count; i++) {
        TdAppGroup *g = &snap->groups[i];
        g->alert_severity = TD_WARN_NONE;

        if (g->category != TD_CAT_KERNEL && g->mem_bytes > heaviest_mem) {
            heaviest_mem = g->mem_bytes;
            heaviest_idx = i;
        }

        TdGroupTracker *tr = find_or_add_tracker(eng, g->group_key);
        if (!tr) continue;

        tr->last_seen_seq = eng->tick_seq;

        float mem_mb = (float)((double)g->mem_bytes / (1024.0 * 1024.0));
        int mem_cnt = tr->hist_count;
        push_ring(tr->cpu_hist, &tr->hist_count, (float)g->cpu_pct_total);
        /* Keep mem_hist_mb synchronized in lockstep with cpu_hist */
        push_ring(tr->mem_hist_mb, &mem_cnt, mem_mb);
        memcpy(g->cpu_hist, tr->cpu_hist, sizeof(g->cpu_hist));
        memcpy(g->mem_hist_mb, tr->mem_hist_mb, sizeof(g->mem_hist_mb));
        g->hist_count = tr->hist_count;

        /* Skip kernel threads for all group anomaly checks */
        if (g->category == TD_CAT_KERNEL) {
            continue;
        }

        /* Update sustained counters */
        if (g->cpu_pct_total >= th->cpu_warn_pct) tr->cpu_high_ticks++;
        else tr->cpu_high_ticks = 0;

        if (g->cpu_pct_total >= th->cpu_crit_pct) tr->cpu_crit_ticks++;
        else tr->cpu_crit_ticks = 0;

        if (g->max_proc_cpu_core >= th->single_core_pin_pct) tr->core_pin_ticks++;
        else tr->core_pin_ticks = 0;

        if (g->dstate_count >= 1) tr->dstate_ticks++;
        else tr->dstate_ticks = 0;

        int proc_delta = 0;
        if (tr->has_prev_proc_count) {
            proc_delta = (int)g->proc_count - (int)tr->prev_proc_count;
            if (proc_delta >= th->fork_delta_warn) tr->proc_jump_ticks++;
            else tr->proc_jump_ticks = 0;
        }
        tr->prev_proc_count = g->proc_count;
        tr->has_prev_proc_count = true;

        /* 1. Sustained CPU high / critical */
        bool fired_cpu_high = false;
        if (tr->cpu_crit_ticks >= sustain) {
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_CPU_HIGH, TD_WARN_CRITICAL, g,
                               (double)tr->cpu_crit_ticks * dt_sec);
            snprintf(w.headline, sizeof(w.headline),
                     "%s is consuming %.0f%% of total CPU",
                     g->display_name, g->cpu_pct_total);
            snprintf(w.detail, sizeof(w.detail),
                     "Sustained critical load (%.0f%% core-equiv) across %zu %s.",
                     g->cpu_pct_core, g->proc_count,
                     (g->proc_count == 1) ? "process" : "processes");
            warnlist_push(&active, &w);
            fired_cpu_high = true;
        } else if (tr->cpu_high_ticks >= sustain) {
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_CPU_HIGH, TD_WARN_WARNING, g,
                               (double)tr->cpu_high_ticks * dt_sec);
            snprintf(w.headline, sizeof(w.headline),
                     "%s is using elevated CPU (%.0f%%)",
                     g->display_name, g->cpu_pct_total);
            snprintf(w.detail, sizeof(w.detail),
                     "Above %.0f%% threshold (%.0f%% core-equiv) for %.1fs.",
                     th->cpu_warn_pct, g->cpu_pct_core, w.duration_sec);
            warnlist_push(&active, &w);
            fired_cpu_high = true;
        }

        /* 2. Single-core pinned thread/process (when group didn't fire CPU_HIGH) */
        if (!fired_cpu_high && tr->core_pin_ticks >= sustain + 1) {
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_CPU_PINNED, TD_WARN_WARNING, g,
                               (double)tr->core_pin_ticks * dt_sec);
            snprintf(w.headline, sizeof(w.headline),
                     "%s has a process pinning one CPU core (%.0f%%)",
                     g->display_name, g->max_proc_cpu_core);
            snprintf(w.detail, sizeof(w.detail),
                     "PID %ld is saturating a single core (possible spin/loop) for %.1fs.",
                     (long)g->hot_pid, w.duration_sec);
            warnlist_push(&active, &w);
        }

        /* 3. Group memory high / critical */
        if (g->mem_pct >= th->mem_group_crit_pct) {
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_MEM_HIGH, TD_WARN_CRITICAL, g, dt_sec);
            snprintf(w.headline, sizeof(w.headline),
                     "%s is using %.1f%% of system RAM",
                     g->display_name, g->mem_pct);
            snprintf(w.detail, sizeof(w.detail),
                     "Critical memory footprint (%.0f MB %s) across %zu %s.",
                     (double)mem_mb, g->mem_is_pss ? "PSS" : "RSS",
                     g->proc_count, (g->proc_count == 1) ? "process" : "processes");
            warnlist_push(&active, &w);
        } else if (g->mem_pct >= th->mem_group_warn_pct) {
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_MEM_HIGH, TD_WARN_WARNING, g, dt_sec);
            snprintf(w.headline, sizeof(w.headline),
                     "%s is using %.1f%% of system RAM",
                     g->display_name, g->mem_pct);
            snprintf(w.detail, sizeof(w.detail),
                     "Above %.0f%% RAM threshold (%.0f MB %s).",
                     th->mem_group_warn_pct, (double)mem_mb, g->mem_is_pss ? "PSS" : "RSS");
            warnlist_push(&active, &w);
        }

        /* 4. Steady memory leak climb */
        double growth_mb = 0.0;
        int win_len = 0;
        if (detect_mem_leak(tr, th->leak_mb_window, &growth_mb, &win_len)) {
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_MEM_LEAK, TD_WARN_WARNING, g,
                               (double)(win_len - 1) * dt_sec);
            snprintf(w.headline, sizeof(w.headline),
                     "%s memory climbed +%.0f MB steadily",
                     g->display_name, growth_mb);
            snprintf(w.detail, sizeof(w.detail),
                     "Possible leak: monotonic growth over the last %d samples (~%.0fs).",
                     win_len, w.duration_sec);
            warnlist_push(&active, &w);
        }

        /* 5. Fork storm (skip containers) */
        bool is_container = (strncmp(g->group_key, "container:", 10) == 0);
        if (!is_container &&
            ((int)g->proc_count >= th->fork_count_warn || proc_delta >= th->fork_delta_warn)) {
            TdSeverity sev = ((int)g->proc_count >= th->fork_count_warn * 2)
                             ? TD_WARN_CRITICAL : TD_WARN_WARNING;
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_FORK_STORM, sev, g,
                               (tr->proc_jump_ticks > 0 ? tr->proc_jump_ticks : 1) * dt_sec);
            if (proc_delta >= th->fork_delta_warn) {
                snprintf(w.headline, sizeof(w.headline),
                         "%s spawned +%d processes suddenly (%zu total)",
                         g->display_name, proc_delta, g->proc_count);
            } else {
                snprintf(w.headline, sizeof(w.headline),
                         "%s has %zu active processes",
                         g->display_name, g->proc_count);
            }
            snprintf(w.detail, sizeof(w.detail),
                     "Unusually high process count or fork rate (warn >= %d, jump >= +%d).",
                     th->fork_count_warn, th->fork_delta_warn);
            warnlist_push(&active, &w);
        }

        /* 6. Zombie buildup or sustained D-state hang */
        if (g->zombie_count >= th->zombie_warn_count || tr->dstate_ticks >= sustain + 3) {
            bool crit_dstate = (tr->dstate_ticks >= sustain + 3 && g->dstate_count >= 3);
            TdWarning w;
            init_group_warning(&w, TD_ANOMALY_ZOMBIE_HANG,
                               crit_dstate ? TD_WARN_CRITICAL : TD_WARN_WARNING,
                               g,
                               (tr->dstate_ticks >= sustain + 3)
                               ? (double)tr->dstate_ticks * dt_sec : dt_sec);
            if (tr->dstate_ticks >= sustain + 3 && g->zombie_count >= th->zombie_warn_count) {
                snprintf(w.headline, sizeof(w.headline),
                         "%s has %d zombie and %d hung (D-state) processes",
                         g->display_name, g->zombie_count, g->dstate_count);
            } else if (tr->dstate_ticks >= sustain + 3) {
                snprintf(w.headline, sizeof(w.headline),
                         "%s has %d process(es) stuck in kernel I/O wait",
                         g->display_name, g->dstate_count);
            } else {
                snprintf(w.headline, sizeof(w.headline),
                         "%s has %d unreaped zombie processes",
                         g->display_name, g->zombie_count);
            }
            snprintf(w.detail, sizeof(w.detail),
                     "Parent may be unresponsive or blocked on disk/NFS I/O.");
            warnlist_push(&active, &w);
        }
    }

    /* 7. System-wide memory pressure */
    const TdHardwareStats *hw = &snap->hw;
    bool sys_mem_high = (hw->mem_used_pct >= th->mem_sys_warn_pct) ||
                        (hw->has_psi && hw->psi_mem_some10 >= 15.0);
    if (sys_mem_high) eng->sys_mem_high_ticks++;
    else eng->sys_mem_high_ticks = 0;

    if (eng->sys_mem_high_ticks >= 2) {
        TdWarning w;
        memset(&w, 0, sizeof(w));
        snprintf(w.id, sizeof(w.id), "%s:system", anomaly_kind_tag(TD_ANOMALY_SYS_MEM_PRESSURE));
        w.kind = TD_ANOMALY_SYS_MEM_PRESSURE;
        w.severity = (hw->mem_used_pct >= th->mem_sys_crit_pct) ? TD_WARN_CRITICAL : TD_WARN_WARNING;
        w.duration_sec = (double)eng->sys_mem_high_ticks * dt_sec;

        if (heaviest_idx != SIZE_MAX) {
            const TdAppGroup *hg = &snap->groups[heaviest_idx];
            snprintf(w.group_key, sizeof(w.group_key), "%s", hg->group_key);
            snprintf(w.group_name, sizeof(w.group_name), "%s", hg->display_name);
            w.proc_count = hg->proc_count;
            w.can_stop = !hg->is_protected;
            snprintf(w.headline, sizeof(w.headline),
                     "System RAM pressure (%.1f%% used) — top: %s",
                     hw->mem_used_pct, hg->display_name);
            snprintf(w.detail, sizeof(w.detail),
                     "Largest consumer: %s (%.1f%% RAM). PSI mem10: %.1f%%.",
                     hg->display_name, hg->mem_pct, hw->has_psi ? hw->psi_mem_some10 : 0.0);
        } else {
            snprintf(w.headline, sizeof(w.headline),
                     "System RAM pressure (%.1f%% used)", hw->mem_used_pct);
            snprintf(w.detail, sizeof(w.detail),
                     "Available memory is low. PSI mem10: %.1f%%.",
                     hw->has_psi ? hw->psi_mem_some10 : 0.0);
        }
        warnlist_push(&active, &w);
    }

    /* 8. Swap thrash */
    bool swap_high = (hw->swap_total_bytes > 0 && hw->swap_used_pct >= th->swap_warn_pct);
    if (swap_high) eng->swap_high_ticks++;
    else eng->swap_high_ticks = 0;

    if (eng->swap_high_ticks >= 2) {
        TdWarning w;
        memset(&w, 0, sizeof(w));
        snprintf(w.id, sizeof(w.id), "%s:system", anomaly_kind_tag(TD_ANOMALY_SWAP_THRASH));
        w.kind = TD_ANOMALY_SWAP_THRASH;
        w.severity = (hw->swap_used_pct >= 90.0) ? TD_WARN_CRITICAL : TD_WARN_WARNING;
        w.duration_sec = (double)eng->swap_high_ticks * dt_sec;

        if (heaviest_idx != SIZE_MAX) {
            const TdAppGroup *hg = &snap->groups[heaviest_idx];
            snprintf(w.group_key, sizeof(w.group_key), "%s", hg->group_key);
            snprintf(w.group_name, sizeof(w.group_name), "%s", hg->display_name);
            w.proc_count = hg->proc_count;
            w.can_stop = !hg->is_protected;
            snprintf(w.headline, sizeof(w.headline),
                     "Heavy swap usage (%.1f%%) — top RAM: %s",
                     hw->swap_used_pct, hg->display_name);
            snprintf(w.detail, sizeof(w.detail),
                     "System is paging heavily; closing %s (%.1f%% RAM) may restore responsiveness.",
                     hg->display_name, hg->mem_pct);
        } else {
            snprintf(w.headline, sizeof(w.headline),
                     "Heavy swap usage (%.1f%%)", hw->swap_used_pct);
            snprintf(w.detail, sizeof(w.detail),
                     "Swap usage exceeded %.0f%% threshold.", th->swap_warn_pct);
        }
        warnlist_push(&active, &w);
    }

    /* 9. Thermal / GPU saturation */
    bool temp_high = (hw->has_cpu_temp && hw->cpu_temp_c >= th->temp_warn_c) ||
                     (hw->has_gpu_temp && hw->gpu_temp_c >= th->temp_warn_c);
    bool temp_crit = (hw->has_cpu_temp && hw->cpu_temp_c >= th->temp_crit_c) ||
                     (hw->has_gpu_temp && hw->gpu_temp_c >= th->temp_crit_c);
    bool gpu_high  = (hw->has_gpu && hw->gpu_busy_pct >= 92.0);

    if (temp_high) eng->temp_high_ticks++;
    else eng->temp_high_ticks = 0;

    if (gpu_high) eng->gpu_high_ticks++;
    else eng->gpu_high_ticks = 0;

    if (eng->temp_high_ticks >= sustain || eng->gpu_high_ticks >= sustain) {
        TdWarning w;
        memset(&w, 0, sizeof(w));
        snprintf(w.id, sizeof(w.id), "%s:system", anomaly_kind_tag(TD_ANOMALY_THERMAL_GPU));
        w.kind = TD_ANOMALY_THERMAL_GPU;
        w.severity = temp_crit ? TD_WARN_CRITICAL : TD_WARN_WARNING;
        int ticks = (eng->temp_high_ticks > eng->gpu_high_ticks)
                    ? eng->temp_high_ticks : eng->gpu_high_ticks;
        w.duration_sec = (double)ticks * dt_sec;

        if (eng->temp_high_ticks >= sustain) {
            double peak = 0.0;
            const char *sensor = "CPU";
            if (hw->has_cpu_temp && hw->cpu_temp_c >= peak) {
                peak = hw->cpu_temp_c;
                sensor = "CPU";
            }
            if (hw->has_gpu_temp && hw->gpu_temp_c > peak) {
                peak = hw->gpu_temp_c;
                sensor = "GPU";
            }
            snprintf(w.headline, sizeof(w.headline),
                     "High %s temperature (%.0f C)", sensor, peak);
            snprintf(w.detail, sizeof(w.detail),
                     "Sustained thermal load above %.0f C%s.",
                     th->temp_warn_c,
                     (eng->gpu_high_ticks >= sustain) ? " with GPU saturated" : "");
        } else {
            snprintf(w.headline, sizeof(w.headline),
                     "GPU utilization saturated (%.0f%%)", hw->gpu_busy_pct);
            snprintf(w.detail, sizeof(w.detail),
                     "Sustained >= 92%% GPU load for %.1fs.", w.duration_sec);
        }
        warnlist_push(&active, &w);
    }

    /* Auto-prune dismissed IDs whose condition is no longer active */
    size_t keep = 0;
    for (size_t i = 0; i < eng->dismissed_count; i++) {
        if (warnlist_contains_id(&active, eng->dismissed_ids[i])) {
            if (keep != i) {
                memcpy(eng->dismissed_ids[keep], eng->dismissed_ids[i], TD_MAX_KEY);
            }
            keep++;
        }
    }
    eng->dismissed_count = keep;

    /* Collect non-dismissed warnings into a sortable list */
    WarnList emitted = {0};
    for (size_t i = 0; i < active.count; i++) {
        if (!is_dismissed(eng, active.items[i].id)) {
            warnlist_push(&emitted, &active.items[i]);
        }
    }
    free(active.items);

    /* Stamp group alert_severity from all non-dismissed warnings targeting that group */
    for (size_t i = 0; i < emitted.count; i++) {
        const TdWarning *w = &emitted.items[i];
        if (w->group_key[0] == '\0') continue;
        for (size_t gi = 0; gi < snap->group_count; gi++) {
            TdAppGroup *g = &snap->groups[gi];
            if (strcmp(g->group_key, w->group_key) == 0) {
                if (w->severity > g->alert_severity) {
                    g->alert_severity = w->severity;
                }
                break;
            }
        }
    }

    /* Sort by severity desc, then deterministic tie-breakers; cap at TD_MAX_WARNINGS */
    if (emitted.count > 1) {
        qsort(emitted.items, emitted.count, sizeof(TdWarning), cmp_warnings);
    }
    size_t out_n = (emitted.count > TD_MAX_WARNINGS) ? TD_MAX_WARNINGS : emitted.count;
    if (out_n > 0) {
        memcpy(snap->warnings, emitted.items, out_n * sizeof(TdWarning));
    }
    snap->warning_count = out_n;
    free(emitted.items);

    /* Prune trackers unseen for > 20 ticks */
    size_t tkeep = 0;
    for (size_t i = 0; i < eng->tracker_count; i++) {
        if (eng->tick_seq - eng->trackers[i].last_seen_seq <= 20) {
            if (tkeep != i) {
                eng->trackers[tkeep] = eng->trackers[i];
            }
            tkeep++;
        }
    }
    eng->tracker_count = tkeep;
}
