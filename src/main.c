#include "ui.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TD_VERSION "0.1.0"

static void print_usage(const char *prog) {
    fprintf(stdout,
            "Usage: %s [OPTIONS]\n"
            "\n"
            "TaskDetective — Grouped process monitor & anomaly inspector\n"
            "\n"
            "Options:\n"
            "  --theme system|light|dark   Set initial color theme (default: system)\n"
            "  --screenshot <path.png>     Capture window PNG after real samples and exit\n"
            "  --width <W>                 Window/screenshot width (default: 1280)\n"
            "  --height <H>                Window/screenshot height (default: 820)\n"
            "  --expand-first              Expand the top process group on launch\n"
            "  --demo-alerts               Opt-in: inject sample warnings on real top groups\n"
            "  -h, --help                  Show this help and exit\n"
            "  -v, --version               Show version and exit\n",
            prog ? prog : "task-detective");
}

static bool parse_int_arg(const char *s, int min_v, int max_v, int *out) {
    if (!s || !s[0]) {
        return false;
    }
    char *end = NULL;
    errno = 0;
    long v = strtol(s, &end, 10);
    if (errno != 0 || !end || *end != '\0' || v < min_v || v > max_v) {
        return false;
    }
    *out = (int)v;
    return true;
}

int main(int argc, char **argv) {
    TdAppOptions opts;
    memset(&opts, 0, sizeof(opts));
    opts.theme_mode = TD_THEME_SYSTEM;
    opts.screenshot_width = 1280;
    opts.screenshot_height = 820;
    opts.select_top_group = true;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage(argv[0]);
            return 0;
        }
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "--version") == 0) {
            fprintf(stdout, "TaskDetective %s\n", TD_VERSION);
            return 0;
        }
        if (strcmp(arg, "--theme") == 0) {
            if (i + 1 >= argc) {
                fprintf(stderr, "Error: --theme requires system, light, or dark\n");
                return 2;
            }
            const char *val = argv[++i];
            if (strcmp(val, "system") == 0) {
                opts.theme_mode = TD_THEME_SYSTEM;
            } else if (strcmp(val, "light") == 0) {
                opts.theme_mode = TD_THEME_LIGHT;
            } else if (strcmp(val, "dark") == 0) {
                opts.theme_mode = TD_THEME_DARK;
            } else {
                fprintf(stderr, "Error: invalid --theme value '%s'\n", val);
                return 2;
            }
            continue;
        }
        if (strcmp(arg, "--screenshot") == 0) {
            if (i + 1 >= argc || argv[i + 1][0] == '\0') {
                fprintf(stderr, "Error: --screenshot requires a file path\n");
                return 2;
            }
            opts.screenshot_path = argv[++i];
            continue;
        }
        if (strcmp(arg, "--width") == 0) {
            if (i + 1 >= argc || !parse_int_arg(argv[++i], 640, 4096, &opts.screenshot_width)) {
                fprintf(stderr, "Error: --width must be an integer between 640 and 4096\n");
                return 2;
            }
            continue;
        }
        if (strcmp(arg, "--height") == 0) {
            if (i + 1 >= argc || !parse_int_arg(argv[++i], 420, 2560, &opts.screenshot_height)) {
                fprintf(stderr, "Error: --height must be an integer between 420 and 2560\n");
                return 2;
            }
            continue;
        }
        if (strcmp(arg, "--expand-first") == 0) {
            opts.expand_first_group = true;
            continue;
        }
        if (strcmp(arg, "--demo-alerts") == 0) {
            opts.demo_alert_test = true;
            continue;
        }
        fprintf(stderr, "Error: unknown option '%s'\n", arg);
        print_usage(argv[0]);
        return 2;
    }

    return td_ui_run(argc, argv, &opts);
}
