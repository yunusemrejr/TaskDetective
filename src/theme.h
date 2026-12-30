#ifndef TASKDETECTIVE_THEME_H
#define TASKDETECTIVE_THEME_H

#include <gtk/gtk.h>
#include <stdbool.h>

typedef enum {
    TD_THEME_SYSTEM = 0,
    TD_THEME_LIGHT  = 1,
    TD_THEME_DARK   = 2
} TdThemeMode;

typedef struct {
    bool is_dark;
    /* Normalized RGB [0..1] for Cairo custom drawing */
    double bg[3];
    double surface[3];
    double surface_alt[3];
    double border[3];
    double text[3];
    double text_muted[3];
    double accent[3];
    double accent_soft[3];
    double cpu_line[3];
    double mem_line[3];
    double disk_line[3];
    double gpu_line[3];
    double warn[3];
    double warn_bg[3];
    double crit[3];
    double crit_bg[3];
    double ok[3];
    double bar_track[3];
} TdPalette;

/* Detect whether GNOME/GTK prefers dark theme right now */
bool td_system_prefers_dark(void);

/* Apply CSS stylesheet & GtkSettings preference for the given mode; fills out_pal */
void td_theme_apply(TdThemeMode mode, GtkCssProvider **provider_slot, TdPalette *out_pal);

#endif /* TASKDETECTIVE_THEME_H */
