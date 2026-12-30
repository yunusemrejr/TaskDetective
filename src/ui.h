#ifndef TASKDETECTIVE_UI_H
#define TASKDETECTIVE_UI_H

#include "theme.h"

#include <stdbool.h>

typedef struct {
    TdThemeMode theme_mode;
    const char *screenshot_path;    /* Non-NULL: capture PNG after real samples and exit cleanly */
    int         screenshot_width;   /* Default 1280 */
    int         screenshot_height;  /* Default 820 */
    bool        expand_first_group; /* Useful for screenshot inspection */
    bool        select_top_group;   /* Select top app group on first paint */
    bool        demo_alert_test;    /* Opt-in test flag: verify warning banner layout deterministically */
} TdAppOptions;

int td_ui_run(int argc, char **argv, const TdAppOptions *opts);

#endif /* TASKDETECTIVE_UI_H */
