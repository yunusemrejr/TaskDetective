#ifndef TASKDETECTIVE_WIDGETS_H
#define TASKDETECTIVE_WIDGETS_H

#include "model.h"
#include "theme.h"

#include <gtk/gtk.h>

typedef enum {
    TD_METER_CPU  = 0,
    TD_METER_MEM  = 1,
    TD_METER_DISK = 2,
    TD_METER_GPU  = 3
} TdMeterKind;

typedef void (*TdMeterClickCb)(TdMeterKind kind, gpointer user_data);

typedef struct TdHwStrip TdHwStrip;
typedef struct TdGroupChart TdGroupChart;

/* Compact 4-meter hardware telemetry strip with live 60s Cairo sparklines.
 * Clicking CPU or Memory sorts the main task list by that resource. */
TdHwStrip *td_hw_strip_new(const TdPalette *pal, TdMeterClickCb on_click, gpointer user_data);
GtkWidget *td_hw_strip_widget(TdHwStrip *strip);
void       td_hw_strip_update(TdHwStrip *strip, const TdHardwareStats *hw, const TdPalette *pal);
void       td_hw_strip_free(TdHwStrip *strip);

/* Live dual-metric (CPU % + Memory MB) Cairo sparkline chart for the Inspector Drawer */
TdGroupChart *td_group_chart_new(const TdPalette *pal);
GtkWidget    *td_group_chart_widget(TdGroupChart *chart);
void          td_group_chart_update(TdGroupChart *chart, const TdAppGroup *grp, const TdPalette *pal);
void          td_group_chart_clear(TdGroupChart *chart, const TdPalette *pal);
void          td_group_chart_free(TdGroupChart *chart);

/* Human-readable formatters (tabular-friendly) */
void td_format_bytes(uint64_t bytes, char *out, size_t out_sz);
void td_format_rate(double bps, char *out, size_t out_sz);

#endif /* TASKDETECTIVE_WIDGETS_H */
