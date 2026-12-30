#ifndef TASKDETECTIVE_ANOMALY_H
#define TASKDETECTIVE_ANOMALY_H

#include "model.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

typedef struct TdGroupTracker TdGroupTracker;

typedef struct {
    TdThresholds     thresholds;
    TdGroupTracker  *trackers;
    size_t           tracker_count;
    size_t           tracker_cap;

    /* Dismissed alert IDs (auto-cleared once condition resolves) */
    char           (*dismissed_ids)[TD_MAX_KEY];
    size_t           dismissed_count;
    size_t           dismissed_cap;

    /* System-level sustained counters */
    int              sys_mem_high_ticks;
    int              swap_high_ticks;
    int              temp_high_ticks;
    int              gpu_high_ticks;
    uint64_t         last_tick_ms;
    uint64_t         tick_seq;
} TdAnomalyEngine;

void td_anomaly_init(TdAnomalyEngine *eng, TdThresholds thresholds);
void td_anomaly_free(TdAnomalyEngine *eng);

void td_anomaly_set_thresholds(TdAnomalyEngine *eng, TdThresholds thresholds);

/* Evaluate current snapshot:
 * - Updates per-group 60-sample CPU & RAM sparkline histories and copies them onto snap->groups[i]
 * - Computes active warnings into snap->warnings / snap->warning_count
 * - Sets snap->groups[i].alert_severity for matching groups
 * - Clears dismissed state automatically when an alert condition disappears */
void td_anomaly_evaluate(TdAnomalyEngine *eng, TdSnapshot *snap);

/* Dismiss an active warning by ID until the underlying condition clears */
void td_anomaly_dismiss(TdAnomalyEngine *eng, const char *warning_id);

/* Clear all dismissed warnings (e.g. from settings/menu) */
void td_anomaly_clear_dismissed(TdAnomalyEngine *eng);

/* Count currently muted warnings */
size_t td_anomaly_dismissed_count(const TdAnomalyEngine *eng);

#endif /* TASKDETECTIVE_ANOMALY_H */
