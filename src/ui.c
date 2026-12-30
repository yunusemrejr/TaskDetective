#include "ui.h"

#include "anomaly.h"
#include "desktop_db.h"
#include "grouper.h"
#include "model.h"
#include "proc_control.h"
#include "proc_scanner.h"
#include "theme.h"
#include "widgets.h"

#include <cairo.h>
#include <ctype.h>
#include <gdk/gdkkeysyms.h>
#include <gtk/gtk.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define TD_REFRESH_MS        1500
#define TD_STOP_POLL_MS      300
#define TD_STOP_MAX_POLLS    12
#define TD_TOAST_AUTOHIDE_MS 5000
#define TD_MAX_INSPECT_PROCS 40
#define TD_MAX_VISIBLE_WARNS 3

typedef enum {
    TD_FILTER_APPS = 0,
    TD_FILTER_BACKGROUND = 1,
    TD_FILTER_ALL = 2
} TdFilterMode;

typedef enum {
    TD_SORT_NAME = 0,
    TD_SORT_PROCS = 1,
    TD_SORT_CPU = 2,
    TD_SORT_MEM = 3
} TdSortCol;

enum {
    COL_PIXBUF = 0,
    COL_NAME_MARKUP,
    COL_PROCS_TEXT,
    COL_CPU_VAL,
    COL_CPU_TEXT,
    COL_MEM_VAL,
    COL_MEM_TEXT,
    COL_MEM_PCT,
    COL_STATE_TEXT,
    COL_STATE_COLOR,
    COL_GROUP_KEY,
    COL_IS_GROUP,
    COL_PID,
    COL_PROCS_SORT,
    COL_NAME_SORT,
    COL_SHOW_MEM_BAR,
    COL_TOOLTIP,
    NUM_COLS
};

typedef struct {
    bool          active;
    char          label[TD_MAX_NAME];
    TdTargetProc *targets;
    size_t        count;
    int           polls_done;
    guint         timer_id;
} TdStopTracker;

typedef struct {
    TdAppOptions    opts;
    pid_t           self_pid;
    TdThemeMode     theme_mode;
    TdPalette       pal;
    GtkCssProvider *css_provider;
    int             exit_code;

    /* Core backend state */
    TdDesktopDb     desktop_db;
    TdScanner       scanner;
    TdAnomalyEngine anomaly;
    TdThresholds    thresholds;
    GMutex          eng_mutex;

    /* Background worker thread */
    GThread        *worker_thread;
    GMutex          worker_mutex;
    GCond           worker_cond;
    bool            stop_requested;
    bool            force_sample;
    bool            paused;
    pid_t          *pending_focus_pids;
    size_t          pending_focus_count;
    TdSnapshot     *pending_snap;
    bool            idle_queued;

    /* Main-thread active snapshot */
    TdSnapshot     *current_snap;
    bool            demo_alerts_enabled;

    /* View state */
    TdFilterMode    filter_mode;
    char            search_query[128];
    TdSortCol       sort_col;
    bool            sort_desc;
    bool            inspector_visible;
    bool            warnings_expanded;
    char            sel_group_key[TD_MAX_KEY];
    pid_t           sel_pid;
    bool            updating_tree;
    char            last_warn_sig[2048];
    char            last_insp_key[TD_MAX_KEY];
    pid_t           last_insp_pid;
    size_t          last_insp_count;

    /* Icon cache */
    GHashTable     *icon_cache;
    char           *app_icon_path;

    /* Async stop tracking */
    TdStopTracker   stop_tracker;
    guint           toast_hide_id;

    /* Top-level GTK widgets */
    GtkWidget      *window;
    GtkWidget      *header;
    GtkWidget      *filter_apps_btn;
    GtkWidget      *filter_bg_btn;
    GtkWidget      *filter_all_btn;
    GtkWidget      *search_entry;
    GtkWidget      *pause_btn;
    GtkWidget      *inspector_btn;
    GtkWidget      *menu_btn;
    GtkWidget      *menu_popover;
    GtkWidget      *theme_sys_btn;
    GtkWidget      *theme_light_btn;
    GtkWidget      *theme_dark_btn;

    TdHwStrip      *hw_strip;
    GtkWidget      *warnings_box;
    GtkWidget      *paned;
    GtkWidget      *tree_scroll;
    GtkWidget      *tree_view;
    GtkTreeStore   *tree_store;
    GtkTreeViewColumn *col_name;
    GtkTreeViewColumn *col_procs;
    GtkTreeViewColumn *col_cpu;
    GtkTreeViewColumn *col_mem;
    GtkTreeViewColumn *col_state;
    gulong          sel_changed_id;
    GtkWidget      *empty_box;

    /* Inspector drawer */
    GtkWidget      *inspector_scroll;
    GtkWidget      *insp_content;
    GtkWidget      *insp_empty;
    GtkWidget      *insp_icon;
    GtkWidget      *insp_title;
    GtkWidget      *insp_subtitle;
    GtkWidget      *insp_prot_badge;
    GtkWidget      *insp_clue_label;
    GtkWidget      *insp_stop_btn;
    GtkWidget      *insp_pause_btn;
    GtkWidget      *insp_kill_btn;
    GtkWidget      *insp_child_box;
    GtkWidget      *insp_child_stop_btn;
    GtkWidget      *insp_child_kill_btn;
    TdGroupChart   *group_chart;
    GtkWidget      *stat_cpu_val;
    GtkWidget      *stat_cpu_sub;
    GtkWidget      *stat_mem_val;
    GtkWidget      *stat_mem_sub;
    GtkWidget      *stat_disk_val;
    GtkWidget      *stat_disk_sub;
    GtkWidget      *stat_threads_val;
    GtkWidget      *stat_threads_sub;
    GtkWidget      *stat_procs_val;
    GtkWidget      *stat_procs_sub;
    GtkWidget      *stat_state_val;
    GtkWidget      *stat_state_sub;
    GtkWidget      *insp_procs_box;
    GtkWidget      *insp_procs_scroll;

    /* Toast / stop feedback bar */
    GtkWidget      *toast_box;
    GtkWidget      *toast_label;
    GtkWidget      *toast_force_btn;
    GtkWidget      *toast_close_btn;

    /* Status bar */
    GtkWidget      *status_left;
    GtkWidget      *status_right;

    /* Dialog pointer for live updates */
    bool            paned_initialized;
} TdApp;

/* --- Utilities --- */

static void rgb_to_hex(const double rgb[3], char out[8]) {
    int r = (int)lround(rgb[0] * 255.0);
    int g = (int)lround(rgb[1] * 255.0);
    int b = (int)lround(rgb[2] * 255.0);
    if (r < 0) r = 0; else if (r > 255) r = 255;
    if (g < 0) g = 0; else if (g > 255) g = 255;
    if (b < 0) b = 0; else if (b > 255) b = 255;
    snprintf(out, 8, "#%02X%02X%02X", r, g, b);
}

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!needle || !needle[0]) return true;
    if (!haystack || !haystack[0]) return false;
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) return true;
    }
    return false;
}

static const char *proc_state_label(char st) {
    switch (st) {
        case 'R': return "Running";
        case 'S': return "Sleeping";
        case 'D': return "I/O Wait";
        case 'Z': return "Zombie";
        case 'T':
        case 't': return "Paused";
        case 'I': return "Idle";
        case 'X': return "Dead";
        default:  return "Active";
    }
}

static const char *category_label(TdCategory cat) {
    switch (cat) {
        case TD_CAT_APP:        return "Application";
        case TD_CAT_BACKGROUND: return "Background";
        case TD_CAT_KERNEL:     return "Kernel";
        default:                return "Process";
    }
}

static void find_app_icon_path(TdApp *app) {
    const char *candidates[] = {
        "assets/task-detective.svg",
        "/usr/share/icons/hicolor/scalable/apps/task-detective.svg",
        NULL
    };
    for (int i = 0; candidates[i]; i++) {
        if (g_file_test(candidates[i], G_FILE_TEST_IS_REGULAR)) {
            app->app_icon_path = g_strdup(candidates[i]);
            return;
        }
    }
    char *exe = g_file_read_link("/proc/self/exe", NULL);
    if (exe) {
        char *dir = g_path_get_dirname(exe);
        char *rel = g_build_filename(dir, "..", "assets", "task-detective.svg", NULL);
        if (g_file_test(rel, G_FILE_TEST_IS_REGULAR)) {
            app->app_icon_path = rel;
        } else {
            g_free(rel);
        }
        g_free(dir);
        g_free(exe);
    }
}

static GdkPixbuf *load_cached_icon(TdApp *app, const char *icon_name, int size) {
    const char *name = (icon_name && icon_name[0]) ? icon_name : "application-x-executable";
    char key[TD_MAX_ICON + 16];
    snprintf(key, sizeof(key), "%d:%s", size, name);

    GdkPixbuf *cached = g_hash_table_lookup(app->icon_cache, key);
    if (cached) {
        return cached;
    }

    GdkPixbuf *pb = NULL;
    if (name[0] == '/' && g_file_test(name, G_FILE_TEST_IS_REGULAR)) {
        pb = gdk_pixbuf_new_from_file_at_size(name, size, size, NULL);
    }
    if (!pb) {
        GtkIconTheme *theme = gtk_icon_theme_get_default();
        if (theme) {
            pb = gtk_icon_theme_load_icon(theme, name, size,
                                          GTK_ICON_LOOKUP_FORCE_SIZE, NULL);
            if (!pb) {
                /* Try stripping extension or common fallbacks */
                char base[TD_MAX_ICON];
                g_strlcpy(base, name, sizeof(base));
                char *dot = strrchr(base, '.');
                if (dot && (g_ascii_strcasecmp(dot, ".png") == 0 ||
                            g_ascii_strcasecmp(dot, ".svg") == 0 ||
                            g_ascii_strcasecmp(dot, ".xpm") == 0)) {
                    *dot = '\0';
                    pb = gtk_icon_theme_load_icon(theme, base, size,
                                                  GTK_ICON_LOOKUP_FORCE_SIZE, NULL);
                }
            }
            if (!pb) {
                pb = gtk_icon_theme_load_icon(theme, "application-x-executable-symbolic", size,
                                              GTK_ICON_LOOKUP_FORCE_SIZE, NULL);
            }
            if (!pb) {
                pb = gtk_icon_theme_load_icon(theme, "application-x-executable", size,
                                              GTK_ICON_LOOKUP_FORCE_SIZE, NULL);
            }
        }
    }
    if (pb) {
        g_hash_table_insert(app->icon_cache, g_strdup(key), pb);
    }
    return pb;
}

static gint find_group_index_by_key(const TdSnapshot *snap, const char *key) {
    if (!snap || !key || !key[0]) return -1;
    for (size_t i = 0; i < snap->group_count; i++) {
        if (strcmp(snap->groups[i].group_key, key) == 0) {
            return (gint)i;
        }
    }
    return -1;
}

static bool group_matches_filter(const TdApp *app, const TdSnapshot *snap, const TdAppGroup *grp) {
    if (app->filter_mode == TD_FILTER_APPS && grp->category != TD_CAT_APP) {
        return false;
    }
    if (app->filter_mode == TD_FILTER_BACKGROUND && grp->category == TD_CAT_APP) {
        return false;
    }
    if (!app->search_query[0]) {
        return true;
    }
    if (str_contains_ci(grp->display_name, app->search_query) ||
        str_contains_ci(grp->subtitle, app->search_query) ||
        str_contains_ci(grp->group_key, app->search_query)) {
        return true;
    }
    for (size_t i = 0; i < grp->proc_count; i++) {
        const TdProcess *p = &snap->procs[grp->member_indices[i]];
        char pid_buf[24];
        snprintf(pid_buf, sizeof(pid_buf), "%d", (int)p->pid);
        if (str_contains_ci(pid_buf, app->search_query) ||
            str_contains_ci(p->comm, app->search_query) ||
            str_contains_ci(p->cmdline, app->search_query)) {
            return true;
        }
    }
    return false;
}

typedef struct {
    const TdSnapshot *snap;
    TdSortCol         col;
    bool              desc;
} TdSortCtx;

static int compare_groups_qsort(const void *a, const void *b, void *user_data) {
    const TdSortCtx *ctx = (const TdSortCtx *)user_data;
    size_t ia = *(const size_t *)a;
    size_t ib = *(const size_t *)b;
    const TdAppGroup *ga = &ctx->snap->groups[ia];
    const TdAppGroup *gb = &ctx->snap->groups[ib];

    int cmp = 0;
    switch (ctx->col) {
        case TD_SORT_NAME:
            cmp = g_ascii_strcasecmp(ga->display_name, gb->display_name);
            break;
        case TD_SORT_PROCS:
            if (ga->proc_count < gb->proc_count) cmp = -1;
            else if (ga->proc_count > gb->proc_count) cmp = 1;
            break;
        case TD_SORT_MEM:
            if (ga->mem_bytes < gb->mem_bytes) cmp = -1;
            else if (ga->mem_bytes > gb->mem_bytes) cmp = 1;
            break;
        case TD_SORT_CPU:
        default:
            if (ga->cpu_pct_total < gb->cpu_pct_total - 0.001) cmp = -1;
            else if (ga->cpu_pct_total > gb->cpu_pct_total + 0.001) cmp = 1;
            break;
    }

    if (cmp == 0) {
        /* Deterministic tie-breakers: Memory desc, then name asc */
        if (ga->mem_bytes != gb->mem_bytes) {
            return (ga->mem_bytes > gb->mem_bytes) ? -1 : 1;
        }
        return g_ascii_strcasecmp(ga->display_name, gb->display_name);
    }
    return ctx->desc ? -cmp : cmp;
}

/* Opt-in demo alerts for deterministic banner screenshot verification only */
static void inject_demo_alerts(TdSnapshot *snap) {
    if (!snap || snap->group_count == 0) return;

    /* Pick top 2 groups by memory/CPU (preferring TD_CAT_APP) */
    size_t top_a = 0, top_b = 0;
    bool have_a = false, have_b = false;
    uint64_t best_mem = 0, second_mem = 0;

    for (size_t i = 0; i < snap->group_count; i++) {
        const TdAppGroup *g = &snap->groups[i];
        if (g->category != TD_CAT_APP) continue;
        if (!have_a || g->mem_bytes > best_mem) {
            if (have_a) {
                top_b = top_a;
                second_mem = best_mem;
                have_b = true;
            }
            top_a = i;
            best_mem = g->mem_bytes;
            have_a = true;
        } else if (!have_b || g->mem_bytes > second_mem) {
            top_b = i;
            second_mem = g->mem_bytes;
            have_b = true;
        }
    }
    if (!have_a) {
        top_a = 0;
        have_a = true;
        if (snap->group_count > 1) {
            top_b = 1;
            have_b = true;
        }
    }

    snap->warning_count = 0;
    if (have_a && snap->warning_count < TD_MAX_WARNINGS) {
        TdAppGroup *ga = &snap->groups[top_a];
        TdWarning *w = &snap->warnings[snap->warning_count++];
        memset(w, 0, sizeof(*w));
        snprintf(w->id, sizeof(w->id), "demo_crit_%.240s", ga->group_key);
        w->kind = TD_ANOMALY_CPU_HIGH;
        w->severity = TD_WARN_CRITICAL;
        g_strlcpy(w->group_key, ga->group_key, sizeof(w->group_key));
        g_strlcpy(w->group_name, ga->display_name, sizeof(w->group_name));
        w->proc_count = ga->proc_count;
        w->can_stop = !ga->is_protected;
        snprintf(w->headline, sizeof(w->headline),
                 "%s is holding high CPU across %zu %s",
                 ga->display_name, ga->proc_count, ga->proc_count == 1 ? "process" : "processes");
        char mem_buf[32];
        td_format_bytes(ga->mem_bytes, mem_buf, sizeof(mem_buf));
        snprintf(w->detail, sizeof(w->detail),
                 "Demo alert preview · live %.1f%% CPU · %s RAM · sustained check active",
                 ga->cpu_pct_total, mem_buf);
        ga->alert_severity = TD_WARN_CRITICAL;
    }
    if (have_b && snap->warning_count < TD_MAX_WARNINGS) {
        TdAppGroup *gb = &snap->groups[top_b];
        TdWarning *w = &snap->warnings[snap->warning_count++];
        memset(w, 0, sizeof(*w));
        snprintf(w->id, sizeof(w->id), "demo_warn_%.240s", gb->group_key);
        w->kind = TD_ANOMALY_MEM_LEAK;
        w->severity = TD_WARN_WARNING;
        g_strlcpy(w->group_key, gb->group_key, sizeof(w->group_key));
        g_strlcpy(w->group_name, gb->display_name, sizeof(w->group_name));
        w->proc_count = gb->proc_count;
        w->can_stop = !gb->is_protected;
        snprintf(w->headline, sizeof(w->headline),
                 "%s memory footprint climbing steadily",
                 gb->display_name);
        char mem_buf[32];
        td_format_bytes(gb->mem_bytes, mem_buf, sizeof(mem_buf));
        snprintf(w->detail, sizeof(w->detail),
                 "Demo alert preview · %s across %zu %s",
                 mem_buf, gb->proc_count, gb->proc_count == 1 ? "process" : "processes");
        if (gb->alert_severity < TD_WARN_WARNING) {
            gb->alert_severity = TD_WARN_WARNING;
        }
    }
}

/* Forward declarations */
static void ui_apply_snapshot(TdApp *app, TdSnapshot *snap);
static void ui_rebuild_tree(TdApp *app, bool force_expand_first);
static void ui_update_warnings(TdApp *app);
static void ui_update_inspector(TdApp *app, bool force_rebuild_procs);
static void ui_update_status(TdApp *app);
static void ui_update_sort_indicators(TdApp *app);
static void ui_show_toast(TdApp *app, const char *msg, bool is_warn, bool show_force_kill, bool auto_hide);
static void ui_hide_toast(TdApp *app);
static void request_immediate_sample(TdApp *app);
static void sync_focus_pids_to_worker(TdApp *app);

/* --- Safe Toast --- */

static gboolean on_toast_autohide(gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    app->toast_hide_id = 0;
    ui_hide_toast(app);
    return G_SOURCE_REMOVE;
}

static void ui_hide_toast(TdApp *app) {
    if (app->toast_hide_id) {
        g_source_remove(app->toast_hide_id);
        app->toast_hide_id = 0;
    }
    gtk_widget_hide(app->toast_box);
}

static void ui_show_toast(TdApp *app, const char *msg, bool is_warn, bool show_force_kill, bool auto_hide) {
    if (app->toast_hide_id) {
        g_source_remove(app->toast_hide_id);
        app->toast_hide_id = 0;
    }
    gtk_label_set_text(GTK_LABEL(app->toast_label), msg ? msg : "");
    GtkStyleContext *ctx = gtk_widget_get_style_context(app->toast_box);
    if (is_warn) {
        gtk_style_context_add_class(ctx, "warn");
    } else {
        gtk_style_context_remove_class(ctx, "warn");
    }
    gtk_widget_set_visible(app->toast_force_btn, show_force_kill);
    gtk_widget_show(app->toast_box);
    if (auto_hide) {
        app->toast_hide_id = g_timeout_add(TD_TOAST_AUTOHIDE_MS, on_toast_autohide, app);
    }
}

/* --- Async Stop Group / Signal Workflow --- */

static void stop_tracker_clear(TdStopTracker *st) {
    if (st->timer_id) {
        g_source_remove(st->timer_id);
        st->timer_id = 0;
    }
    g_free(st->targets);
    st->targets = NULL;
    st->count = 0;
    st->polls_done = 0;
    st->active = false;
    st->label[0] = '\0';
}

static gboolean on_stop_poll(gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    TdStopTracker *st = &app->stop_tracker;
    if (!st->active || st->count == 0) {
        st->timer_id = 0;
        return G_SOURCE_REMOVE;
    }

    size_t alive = td_count_alive_targets(st->targets, st->count);
    st->polls_done++;

    if (alive == 0) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Stopped %s (%zu %s)",
                 st->label, st->count, st->count == 1 ? "process" : "processes");
        stop_tracker_clear(st);
        ui_show_toast(app, msg, false, false, true);
        request_immediate_sample(app);
        return G_SOURCE_REMOVE;
    }

    if (st->polls_done >= TD_STOP_MAX_POLLS) {
        char msg[256];
        snprintf(msg, sizeof(msg), "%s: %zu of %zu still running after SIGTERM",
                 st->label, alive, st->count);
        char btn_lbl[64];
        snprintf(btn_lbl, sizeof(btn_lbl), "Force Kill Remaining (%zu)", alive);
        gtk_button_set_label(GTK_BUTTON(app->toast_force_btn), btn_lbl);
        ui_show_toast(app, msg, true, true, false);
        st->timer_id = 0;
        request_immediate_sample(app);
        return G_SOURCE_REMOVE;
    }

    char msg[256];
    snprintf(msg, sizeof(msg), "Stopping %s… %zu/%zu remaining",
             st->label, alive, st->count);
    ui_show_toast(app, msg, false, false, false);
    return G_SOURCE_CONTINUE;
}

static void on_toast_force_kill_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    TdStopTracker *st = &app->stop_tracker;
    if (!st->active || !st->targets || st->count == 0) {
        ui_hide_toast(app);
        return;
    }
    TdSignalReport rep = td_signal_targets(st->targets, st->count, SIGKILL, app->self_pid);
    char msg[256];
    if (rep.permission_denied > 0) {
        snprintf(msg, sizeof(msg), "Force killed %zu in %s (%zu permission denied)",
                 rep.signaled, st->label, rep.permission_denied);
        ui_show_toast(app, msg, true, false, true);
    } else {
        snprintf(msg, sizeof(msg), "Force killed %s (%zu signaled)",
                 st->label, rep.signaled);
        ui_show_toast(app, msg, false, false, true);
    }
    stop_tracker_clear(st);
    request_immediate_sample(app);
}

static void on_toast_close_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    stop_tracker_clear(&app->stop_tracker);
    ui_hide_toast(app);
}

static void confirm_and_signal_group(TdApp *app, const char *group_key, int sig) {
    if (!app->current_snap || !group_key || !group_key[0]) return;
    gint idx = find_group_index_by_key(app->current_snap, group_key);
    if (idx < 0) return;
    const TdAppGroup *grp = &app->current_snap->groups[idx];
    if (grp->is_protected) {
        ui_show_toast(app, "Protected system or TaskDetective group cannot be stopped.", true, false, true);
        return;
    }

    if (sig == SIGSTOP || sig == SIGCONT) {
        TdTargetProc *targets = NULL;
        size_t n = td_collect_group_targets(app->current_snap, (size_t)idx, app->self_pid, &targets);
        if (n == 0) {
            g_free(targets);
            ui_show_toast(app, "No targetable processes in group.", true, false, true);
            return;
        }
        TdSignalReport rep = td_signal_targets(targets, n, sig, app->self_pid);
        g_free(targets);
        char msg[256];
        const char *verb = (sig == SIGSTOP) ? "Paused" : "Resumed";
        if (rep.permission_denied > 0) {
            snprintf(msg, sizeof(msg), "%s %zu in %s (%zu permission denied)",
                     verb, rep.signaled, grp->display_name, rep.permission_denied);
            ui_show_toast(app, msg, true, false, true);
        } else {
            snprintf(msg, sizeof(msg), "%s %s (%zu %s)",
                     verb, grp->display_name, rep.signaled, rep.signaled == 1 ? "process" : "processes");
            ui_show_toast(app, msg, false, false, true);
        }
        request_immediate_sample(app);
        return;
    }

    bool is_kill = (sig == SIGKILL);
    char heading[256];
    char body[512];
    if (is_kill) {
        snprintf(heading, sizeof(heading), "Force kill %s (%zu %s)?",
                 grp->display_name, grp->proc_count, grp->proc_count == 1 ? "process" : "processes");
        snprintf(body, sizeof(body),
                 "This immediately sends SIGKILL to all %zu targetable processes in %s. Unsaved work will be lost.",
                 grp->proc_count, grp->display_name);
    } else {
        snprintf(heading, sizeof(heading), "Stop %s (%zu %s)?",
                 grp->display_name, grp->proc_count, grp->proc_count == 1 ? "process" : "processes");
        snprintf(body, sizeof(body),
                 "TaskDetective will send SIGTERM to %s so it can shut down cleanly. Any unsaved work may be lost.",
                 grp->display_name);
    }

    GtkWidget *dlg = gtk_message_dialog_new(
        GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        is_kill ? GTK_MESSAGE_ERROR : GTK_MESSAGE_WARNING,
        GTK_BUTTONS_NONE,
        "%s", heading);
    gtk_message_dialog_format_secondary_text(GTK_MESSAGE_DIALOG(dlg), "%s", body);
    gtk_dialog_add_button(GTK_DIALOG(dlg), "Cancel", GTK_RESPONSE_CANCEL);
    GtkWidget *act = gtk_dialog_add_button(GTK_DIALOG(dlg),
                                           is_kill ? "Force Kill" : "Stop Group",
                                           GTK_RESPONSE_ACCEPT);
    gtk_style_context_add_class(gtk_widget_get_style_context(act), "td-destructive-primary");
    gtk_dialog_set_default_response(GTK_DIALOG(dlg), GTK_RESPONSE_CANCEL);

    int resp = gtk_dialog_run(GTK_DIALOG(dlg));
    gtk_widget_destroy(dlg);
    if (resp != GTK_RESPONSE_ACCEPT) return;

    /* Re-lookup group safely after modal dialog */
    if (!app->current_snap) return;
    idx = find_group_index_by_key(app->current_snap, group_key);
    if (idx < 0) return;
    grp = &app->current_snap->groups[idx];

    TdTargetProc *targets = NULL;
    size_t n = td_collect_group_targets(app->current_snap, (size_t)idx, app->self_pid, &targets);
    if (n == 0) {
        g_free(targets);
        ui_show_toast(app, "No targetable processes remain.", false, false, true);
        return;
    }

    TdSignalReport rep = td_signal_targets(targets, n, sig, app->self_pid);
    if (rep.signaled == 0 && rep.permission_denied > 0) {
        g_free(targets);
        char msg[256];
        snprintf(msg, sizeof(msg), "Permission denied stopping %s (%zu processes).",
                 grp->display_name, rep.permission_denied);
        ui_show_toast(app, msg, true, false, true);
        return;
    }

    if (is_kill) {
        char msg[256];
        snprintf(msg, sizeof(msg), "Force killed %s (%zu signaled%s)",
                 grp->display_name, rep.signaled,
                 rep.permission_denied ? ", some permission denied" : "");
        g_free(targets);
        ui_show_toast(app, msg, rep.permission_denied > 0, false, true);
        request_immediate_sample(app);
        return;
    }

    /* Non-blocking SIGTERM watcher */
    stop_tracker_clear(&app->stop_tracker);
    app->stop_tracker.active = true;
    g_strlcpy(app->stop_tracker.label, grp->display_name, sizeof(app->stop_tracker.label));
    app->stop_tracker.targets = targets;
    app->stop_tracker.count = n;
    app->stop_tracker.polls_done = 0;

    char msg[256];
    snprintf(msg, sizeof(msg), "Stopping %s… (%zu %s signaled)",
             grp->display_name, rep.signaled, rep.signaled == 1 ? "process" : "processes");
    ui_show_toast(app, msg, false, false, false);
    app->stop_tracker.timer_id = g_timeout_add(TD_STOP_POLL_MS, on_stop_poll, app);
}

static void confirm_and_signal_pid(TdApp *app, pid_t pid, int sig) {
    if (!app->current_snap || pid <= 1) return;
    if (td_is_forbidden_pid(pid, app->self_pid, app->current_snap->procs, app->current_snap->proc_count)) {
        ui_show_toast(app, "Protected process cannot be signaled.", true, false, true);
        return;
    }
    const TdProcess *target_p = NULL;
    for (size_t i = 0; i < app->current_snap->proc_count; i++) {
        if (app->current_snap->procs[i].pid == pid) {
            target_p = &app->current_snap->procs[i];
            break;
        }
    }
    if (!target_p) {
        ui_show_toast(app, "Process already exited.", false, false, true);
        return;
    }

    bool is_kill = (sig == SIGKILL);
    char heading[192];
    snprintf(heading, sizeof(heading), "%s PID %d (%s)?",
             is_kill ? "Force kill" : "Stop", (int)pid, target_p->comm);

    GtkWidget *dlg = gtk_message_dialog_new(
        GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        is_kill ? GTK_MESSAGE_ERROR : GTK_MESSAGE_WARNING,
        GTK_BUTTONS_NONE,
        "%s", heading);
    gtk_message_dialog_format_secondary_text(
        GTK_MESSAGE_DIALOG(dlg),
        "%s",
        is_kill ? "Sends SIGKILL immediately. Unsaved work will be lost."
                : "Sends SIGTERM so the process can exit cleanly.");
    gtk_dialog_add_button(GTK_DIALOG(dlg), "Cancel", GTK_RESPONSE_CANCEL);
    GtkWidget *act = gtk_dialog_add_button(GTK_DIALOG(dlg),
                                           is_kill ? "Force Kill" : "Stop Process",
                                           GTK_RESPONSE_ACCEPT);
    gtk_style_context_add_class(gtk_widget_get_style_context(act), "td-destructive-primary");
    int resp = gtk_dialog_run(GTK_DIALOG(dlg));
    gtk_widget_destroy(dlg);
    if (resp != GTK_RESPONSE_ACCEPT) return;

    TdTargetProc t;
    memset(&t, 0, sizeof(t));
    t.pid = target_p->pid;
    t.ppid = target_p->ppid;
    t.starttime_ticks = target_p->starttime_ticks;
    g_strlcpy(t.comm, target_p->comm, sizeof(t.comm));

    TdSignalReport rep = td_signal_targets(&t, 1, sig, app->self_pid);
    char msg[192];
    if (rep.permission_denied > 0) {
        snprintf(msg, sizeof(msg), "Permission denied signaling PID %d.", (int)pid);
        ui_show_toast(app, msg, true, false, true);
    } else if (rep.signaled > 0) {
        snprintf(msg, sizeof(msg), "Sent %s to PID %d (%s).",
                 is_kill ? "SIGKILL" : "SIGTERM", (int)pid, t.comm);
        ui_show_toast(app, msg, false, false, true);
    } else {
        snprintf(msg, sizeof(msg), "PID %d has already exited.", (int)pid);
        ui_show_toast(app, msg, false, false, true);
    }
    request_immediate_sample(app);
}

/* --- Background Sampling Thread --- */

static gboolean on_snapshot_idle(gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    TdSnapshot *snap = NULL;

    g_mutex_lock(&app->worker_mutex);
    snap = app->pending_snap;
    app->pending_snap = NULL;
    app->idle_queued = false;
    g_mutex_unlock(&app->worker_mutex);

    if (snap) {
        if (app->demo_alerts_enabled) {
            inject_demo_alerts(snap);
        }
        ui_apply_snapshot(app, snap);
    }
    return G_SOURCE_REMOVE;
}

static TdSnapshot *take_one_sample(TdApp *app) {
    TdSnapshot *snap = g_new0(TdSnapshot, 1);

    /* Apply latest focus PIDs */
    pid_t *focus = NULL;
    size_t focus_n = 0;
    g_mutex_lock(&app->worker_mutex);
    if (app->pending_focus_count > 0 && app->pending_focus_pids) {
        focus_n = app->pending_focus_count;
        focus = g_memdup2(app->pending_focus_pids, focus_n * sizeof(pid_t));
    }
    g_mutex_unlock(&app->worker_mutex);
    td_scanner_set_focus_pids(&app->scanner, focus, focus_n);
    g_free(focus);

    if (!td_scanner_sample(&app->scanner, snap)) {
        td_snapshot_free(snap);
        g_free(snap);
        return NULL;
    }

    td_group_processes(snap, &app->desktop_db, app->self_pid);

    g_mutex_lock(&app->eng_mutex);
    td_anomaly_evaluate(&app->anomaly, snap);
    g_mutex_unlock(&app->eng_mutex);

    return snap;
}

static gpointer worker_thread_func(gpointer user_data) {
    TdApp *app = (TdApp *)user_data;

    for (;;) {
        g_mutex_lock(&app->worker_mutex);
        if (app->stop_requested) {
            g_mutex_unlock(&app->worker_mutex);
            break;
        }
        bool should_sample = (!app->paused) || app->force_sample;
        app->force_sample = false;
        g_mutex_unlock(&app->worker_mutex);

        if (should_sample) {
            TdSnapshot *snap = take_one_sample(app);
            if (snap) {
                bool schedule = false;
                g_mutex_lock(&app->worker_mutex);
                if (app->stop_requested) {
                    g_mutex_unlock(&app->worker_mutex);
                    td_snapshot_free(snap);
                    g_free(snap);
                    break;
                }
                if (app->pending_snap) {
                    td_snapshot_free(app->pending_snap);
                    g_free(app->pending_snap);
                }
                app->pending_snap = snap;
                if (!app->idle_queued) {
                    app->idle_queued = true;
                    schedule = true;
                }
                g_mutex_unlock(&app->worker_mutex);

                if (schedule) {
                    g_idle_add_full(G_PRIORITY_DEFAULT_IDLE, on_snapshot_idle, app, NULL);
                }
            }
        }

        g_mutex_lock(&app->worker_mutex);
        if (!app->stop_requested && !app->force_sample) {
            gint64 end_time = g_get_monotonic_time() + (gint64)TD_REFRESH_MS * G_TIME_SPAN_MILLISECOND;
            g_cond_wait_until(&app->worker_cond, &app->worker_mutex, end_time);
        }
        g_mutex_unlock(&app->worker_mutex);
    }
    return NULL;
}

static void request_immediate_sample(TdApp *app) {
    g_mutex_lock(&app->worker_mutex);
    app->force_sample = true;
    g_cond_signal(&app->worker_cond);
    g_mutex_unlock(&app->worker_mutex);
}

static void sync_focus_pids_to_worker(TdApp *app) {
    pid_t *pids = NULL;
    size_t count = 0;
    if (app->current_snap && app->sel_group_key[0]) {
        gint idx = find_group_index_by_key(app->current_snap, app->sel_group_key);
        if (idx >= 0) {
            const TdAppGroup *grp = &app->current_snap->groups[idx];
            count = grp->proc_count;
            if (count > 32) count = 32; /* cap smaps_rollup reads */
            if (count > 0) {
                pids = g_new(pid_t, count);
                for (size_t i = 0; i < count; i++) {
                    pids[i] = app->current_snap->procs[grp->member_indices[i]].pid;
                }
            }
        }
    }
    g_mutex_lock(&app->worker_mutex);
    g_free(app->pending_focus_pids);
    app->pending_focus_pids = pids;
    app->pending_focus_count = count;
    g_mutex_unlock(&app->worker_mutex);
}

/* --- UI Update Helpers --- */

static void ui_apply_snapshot(TdApp *app, TdSnapshot *snap) {
    if (app->current_snap) {
        td_snapshot_free(app->current_snap);
        g_free(app->current_snap);
    }
    app->current_snap = snap;

    td_hw_strip_update(app->hw_strip, &snap->hw, &app->pal);
    ui_update_warnings(app);
    ui_rebuild_tree(app, false);
    ui_update_inspector(app, false);
    ui_update_status(app);
}

static void ui_update_status(TdApp *app) {
    char left[192];
    if (app->current_snap) {
        snprintf(left, sizeof(left), "%zu apps  ·  %zu background  ·  %zu processes",
                 app->current_snap->app_group_count,
                 app->current_snap->bg_group_count,
                 app->current_snap->total_user_procs);
    } else {
        snprintf(left, sizeof(left), "Sampling processes…");
    }
    gtk_label_set_text(GTK_LABEL(app->status_left), left);

    char right[192];
    snprintf(right, sizeof(right), "%s  ·  Ctrl+F Search  ·  Ctrl+I Inspector  ·  ? Shortcuts",
             app->paused ? "Paused" : "Live 1.5s");
    gtk_label_set_text(GTK_LABEL(app->status_right), right);
}

static void clear_container_children(GtkWidget *container) {
    GList *children = gtk_container_get_children(GTK_CONTAINER(container));
    for (GList *l = children; l; l = l->next) {
        gtk_widget_destroy(GTK_WIDGET(l->data));
    }
    g_list_free(children);
}

typedef struct {
    TdApp *app;
    char   warning_id[TD_MAX_KEY];
    char   group_key[TD_MAX_KEY];
} TdBannerData;

static void on_banner_data_free(gpointer data, GClosure *closure) {
    (void)closure;
    g_free(data);
}

static void select_and_scroll_to_group(TdApp *app, const char *group_key) {
    if (!app->current_snap || !group_key || !group_key[0]) return;
    gint idx = find_group_index_by_key(app->current_snap, group_key);
    if (idx < 0) return;

    const TdAppGroup *grp = &app->current_snap->groups[idx];
    if (!group_matches_filter(app, app->current_snap, grp)) {
        /* Clear search or switch filter to All so target is visible */
        if (app->search_query[0]) {
            gtk_entry_set_text(GTK_ENTRY(app->search_entry), "");
            app->search_query[0] = '\0';
        }
        if ((app->filter_mode == TD_FILTER_APPS && grp->category != TD_CAT_APP) ||
            (app->filter_mode == TD_FILTER_BACKGROUND && grp->category == TD_CAT_APP)) {
            gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->filter_all_btn), TRUE);
            app->filter_mode = TD_FILTER_ALL;
        }
    }

    g_strlcpy(app->sel_group_key, group_key, sizeof(app->sel_group_key));
    app->sel_pid = 0;

    if (!app->inspector_visible) {
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->inspector_btn), TRUE);
    }

    ui_rebuild_tree(app, false);
    ui_update_inspector(app, true);
    sync_focus_pids_to_worker(app);

    /* Scroll tree to selected row */
    GtkTreeModel *model = GTK_TREE_MODEL(app->tree_store);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter_first(model, &iter)) {
        do {
            char *k = NULL;
            gtk_tree_model_get(model, &iter, COL_GROUP_KEY, &k, -1);
            if (k && strcmp(k, group_key) == 0) {
                GtkTreePath *path = gtk_tree_model_get_path(model, &iter);
                gtk_tree_view_scroll_to_cell(GTK_TREE_VIEW(app->tree_view), path, NULL, TRUE, 0.25f, 0.0f);
                gtk_tree_path_free(path);
                g_free(k);
                break;
            }
            g_free(k);
        } while (gtk_tree_model_iter_next(model, &iter));
    }
}

static void on_banner_inspect(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdBannerData *bd = (TdBannerData *)user_data;
    select_and_scroll_to_group(bd->app, bd->group_key);
}

static void on_banner_stop(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdBannerData *bd = (TdBannerData *)user_data;
    confirm_and_signal_group(bd->app, bd->group_key, SIGTERM);
}

static void on_banner_dismiss(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdBannerData *bd = (TdBannerData *)user_data;
    TdApp *app = bd->app;
    g_mutex_lock(&app->eng_mutex);
    td_anomaly_dismiss(&app->anomaly, bd->warning_id);
    g_mutex_unlock(&app->eng_mutex);

    /* Remove matching warning immediately from current_snap so UI reacts instantaneously */
    if (app->current_snap) {
        size_t out = 0;
        for (size_t i = 0; i < app->current_snap->warning_count; i++) {
            if (strcmp(app->current_snap->warnings[i].id, bd->warning_id) != 0) {
                if (out != i) {
                    app->current_snap->warnings[out] = app->current_snap->warnings[i];
                }
                out++;
            }
        }
        app->current_snap->warning_count = out;
    }
    app->last_warn_sig[0] = '\0';
    ui_update_warnings(app);
}

static void on_toggle_more_warnings(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    app->warnings_expanded = !app->warnings_expanded;
    app->last_warn_sig[0] = '\0';
    ui_update_warnings(app);
}

static int compare_warning_ptrs(const void *a, const void *b) {
    const TdWarning *wa = *(const TdWarning *const *)a;
    const TdWarning *wb = *(const TdWarning *const *)b;
    if (wa->severity != wb->severity) {
        return (wa->severity > wb->severity) ? -1 : 1;
    }
    return strcmp(wa->id, wb->id);
}

static void ui_update_warnings(TdApp *app) {
    if (!app->current_snap || app->current_snap->warning_count == 0) {
        app->last_warn_sig[0] = '\0';
        clear_container_children(app->warnings_box);
        gtk_widget_hide(app->warnings_box);
        return;
    }

    size_t n = app->current_snap->warning_count;
    const TdWarning *sorted[TD_MAX_WARNINGS];
    if (n > TD_MAX_WARNINGS) n = TD_MAX_WARNINGS;
    for (size_t i = 0; i < n; i++) {
        sorted[i] = &app->current_snap->warnings[i];
    }
    qsort(sorted, n, sizeof(sorted[0]), compare_warning_ptrs);

    size_t show_n = app->warnings_expanded ? n : (n > TD_MAX_VISIBLE_WARNS ? TD_MAX_VISIBLE_WARNS : n);

    /* Compute signature to avoid rebuilding unchanged banners (preserves hover/focus/clicks) */
    char sig[2048];
    size_t pos = 0;
    pos += (size_t)snprintf(sig + pos, sizeof(sig) - pos, "%zu:%d:%d|", n, app->warnings_expanded ? 1 : 0, app->pal.is_dark ? 1 : 0);
    for (size_t i = 0; i < show_n && pos + 64 < sizeof(sig); i++) {
        pos += (size_t)snprintf(sig + pos, sizeof(sig) - pos, "%s:%d:%s;",
                                sorted[i]->id, (int)sorted[i]->severity, sorted[i]->headline);
    }
    if (strcmp(sig, app->last_warn_sig) == 0) {
        gtk_widget_show(app->warnings_box);
        return;
    }
    g_strlcpy(app->last_warn_sig, sig, sizeof(app->last_warn_sig));

    clear_container_children(app->warnings_box);

    for (size_t i = 0; i < show_n; i++) {
        const TdWarning *w = sorted[i];
        bool is_crit = (w->severity == TD_WARN_CRITICAL);

        GtkWidget *row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
        GtkStyleContext *rctx = gtk_widget_get_style_context(row);
        gtk_style_context_add_class(rctx, "td-warning-banner");
        gtk_style_context_add_class(rctx, is_crit ? "crit" : "warn");

        GtkWidget *ico = gtk_image_new_from_icon_name(
            is_crit ? "dialog-error-symbolic" : "dialog-warning-symbolic",
            GTK_ICON_SIZE_BUTTON);
        gtk_widget_set_valign(ico, GTK_ALIGN_CENTER);
        gtk_box_pack_start(GTK_BOX(row), ico, FALSE, FALSE, 0);

        GtkWidget *tag = gtk_label_new(is_crit ? "CRITICAL" : "WARNING");
        gtk_style_context_add_class(gtk_widget_get_style_context(tag), "td-warning-tag");
        gtk_widget_set_valign(tag, GTK_ALIGN_CENTER);
        gtk_box_pack_start(GTK_BOX(row), tag, FALSE, FALSE, 0);

        GtkWidget *text_col = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
        gtk_widget_set_valign(text_col, GTK_ALIGN_CENTER);
        GtkWidget *hl = gtk_label_new(w->headline);
        gtk_label_set_xalign(GTK_LABEL(hl), 0.0f);
        gtk_label_set_ellipsize(GTK_LABEL(hl), PANGO_ELLIPSIZE_END);
        gtk_style_context_add_class(gtk_widget_get_style_context(hl), "td-warning-headline");
        gtk_box_pack_start(GTK_BOX(text_col), hl, FALSE, FALSE, 0);

        if (w->detail[0]) {
            GtkWidget *dt = gtk_label_new(w->detail);
            gtk_label_set_xalign(GTK_LABEL(dt), 0.0f);
            gtk_label_set_ellipsize(GTK_LABEL(dt), PANGO_ELLIPSIZE_END);
            gtk_style_context_add_class(gtk_widget_get_style_context(dt), "td-warning-detail");
            gtk_box_pack_start(GTK_BOX(text_col), dt, FALSE, FALSE, 0);
        }
        gtk_box_pack_start(GTK_BOX(row), text_col, TRUE, TRUE, 0);

        GtkWidget *actions = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
        gtk_widget_set_valign(actions, GTK_ALIGN_CENTER);

        if (w->group_key[0]) {
            GtkWidget *insp_btn = gtk_button_new_with_label("Inspect");
            TdBannerData *bd = g_new0(TdBannerData, 1);
            bd->app = app;
            g_strlcpy(bd->warning_id, w->id, sizeof(bd->warning_id));
            g_strlcpy(bd->group_key, w->group_key, sizeof(bd->group_key));
            g_signal_connect_data(insp_btn, "clicked", G_CALLBACK(on_banner_inspect),
                                  bd, on_banner_data_free, 0);
            gtk_box_pack_start(GTK_BOX(actions), insp_btn, FALSE, FALSE, 0);
        }

        if (w->can_stop && w->group_key[0]) {
            GtkWidget *stop_btn = gtk_button_new_with_label("Stop Group");
            gtk_style_context_add_class(gtk_widget_get_style_context(stop_btn), "td-banner-stop");
            TdBannerData *bd = g_new0(TdBannerData, 1);
            bd->app = app;
            g_strlcpy(bd->warning_id, w->id, sizeof(bd->warning_id));
            g_strlcpy(bd->group_key, w->group_key, sizeof(bd->group_key));
            g_signal_connect_data(stop_btn, "clicked", G_CALLBACK(on_banner_stop),
                                  bd, on_banner_data_free, 0);
            gtk_box_pack_start(GTK_BOX(actions), stop_btn, FALSE, FALSE, 0);
        }

        GtkWidget *dis_btn = gtk_button_new_with_label("Dismiss");
        TdBannerData *bd_d = g_new0(TdBannerData, 1);
        bd_d->app = app;
        g_strlcpy(bd_d->warning_id, w->id, sizeof(bd_d->warning_id));
        g_strlcpy(bd_d->group_key, w->group_key, sizeof(bd_d->group_key));
        g_signal_connect_data(dis_btn, "clicked", G_CALLBACK(on_banner_dismiss),
                              bd_d, on_banner_data_free, 0);
        gtk_box_pack_start(GTK_BOX(actions), dis_btn, FALSE, FALSE, 0);

        gtk_box_pack_end(GTK_BOX(row), actions, FALSE, FALSE, 0);
        gtk_box_pack_start(GTK_BOX(app->warnings_box), row, FALSE, FALSE, 0);
    }

    if (n > TD_MAX_VISIBLE_WARNS) {
        char lbl[64];
        if (app->warnings_expanded) {
            snprintf(lbl, sizeof(lbl), "Show fewer warnings");
        } else {
            snprintf(lbl, sizeof(lbl), "+%zu more warnings", n - TD_MAX_VISIBLE_WARNS);
        }
        GtkWidget *more_btn = gtk_button_new_with_label(lbl);
        gtk_style_context_add_class(gtk_widget_get_style_context(more_btn), "td-btn");
        gtk_widget_set_halign(more_btn, GTK_ALIGN_START);
        gtk_widget_set_margin_bottom(more_btn, 4);
        g_signal_connect(more_btn, "clicked", G_CALLBACK(on_toggle_more_warnings), app);
        gtk_box_pack_start(GTK_BOX(app->warnings_box), more_btn, FALSE, FALSE, 0);
    }

    gtk_widget_show_all(app->warnings_box);
}

static void ui_update_sort_indicators(TdApp *app) {
    gtk_tree_view_column_set_sort_indicator(app->col_name,  app->sort_col == TD_SORT_NAME);
    gtk_tree_view_column_set_sort_indicator(app->col_procs, app->sort_col == TD_SORT_PROCS);
    gtk_tree_view_column_set_sort_indicator(app->col_cpu,   app->sort_col == TD_SORT_CPU);
    gtk_tree_view_column_set_sort_indicator(app->col_mem,   app->sort_col == TD_SORT_MEM);

    GtkSortType st = app->sort_desc ? GTK_SORT_DESCENDING : GTK_SORT_ASCENDING;
    if (app->sort_col == TD_SORT_NAME)  gtk_tree_view_column_set_sort_order(app->col_name, st);
    if (app->sort_col == TD_SORT_PROCS) gtk_tree_view_column_set_sort_order(app->col_procs, st);
    if (app->sort_col == TD_SORT_CPU)   gtk_tree_view_column_set_sort_order(app->col_cpu, st);
    if (app->sort_col == TD_SORT_MEM)   gtk_tree_view_column_set_sort_order(app->col_mem, st);

    int tag = 0;
    if (app->sort_col == TD_SORT_CPU) tag = TD_METER_CPU + 1;
    else if (app->sort_col == TD_SORT_MEM) tag = TD_METER_MEM + 1;
    GtkWidget *strip_w = td_hw_strip_widget(app->hw_strip);
    if (strip_w) {
        g_object_set_data(G_OBJECT(strip_w), "td-sort-meter", GINT_TO_POINTER(tag));
        gtk_widget_queue_draw(strip_w);
    }
}

static void ui_rebuild_tree(TdApp *app, bool force_expand_first) {
    if (!app->current_snap) return;

    const TdSnapshot *snap = app->current_snap;
    GtkTreeView *tv = GTK_TREE_VIEW(app->tree_view);
    GtkTreeModel *model = GTK_TREE_MODEL(app->tree_store);

    /* Preserve expanded group_keys, scroll offset */
    GHashTable *expanded = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, NULL);
    GtkTreeIter iter;
    if (gtk_tree_model_get_iter_first(model, &iter)) {
        do {
            GtkTreePath *path = gtk_tree_model_get_path(model, &iter);
            if (gtk_tree_view_row_expanded(tv, path)) {
                char *key = NULL;
                gtk_tree_model_get(model, &iter, COL_GROUP_KEY, &key, -1);
                if (key) {
                    g_hash_table_add(expanded, key);
                }
            }
            gtk_tree_path_free(path);
        } while (gtk_tree_model_iter_next(model, &iter));
    }

    GtkAdjustment *vadj = gtk_scrollable_get_vadjustment(GTK_SCROLLABLE(tv));
    double saved_scroll = vadj ? gtk_adjustment_get_value(vadj) : 0.0;

    /* Collect and sort visible group indices */
    size_t *visible = g_new(size_t, snap->group_count > 0 ? snap->group_count : 1);
    size_t vis_n = 0;
    for (size_t i = 0; i < snap->group_count; i++) {
        if (group_matches_filter(app, snap, &snap->groups[i])) {
            visible[vis_n++] = i;
        }
    }
    TdSortCtx sctx = { snap, app->sort_col, app->sort_desc };
    if (vis_n > 1) {
        g_sort_array(visible, vis_n, sizeof(size_t), compare_groups_qsort, &sctx);
    }

    /* Auto-select top group if nothing selected yet and select_top_group enabled */
    if (!app->sel_group_key[0] && app->opts.select_top_group && vis_n > 0) {
        g_strlcpy(app->sel_group_key, snap->groups[visible[0]].group_key, sizeof(app->sel_group_key));
        app->sel_pid = 0;
    }

    char muted_hex[8], warn_hex[8], crit_hex[8], ok_hex[8];
    rgb_to_hex(app->pal.text_muted, muted_hex);
    rgb_to_hex(app->pal.warn, warn_hex);
    rgb_to_hex(app->pal.crit, crit_hex);
    rgb_to_hex(app->pal.ok, ok_hex);
    if (app->pal.is_dark) {
        g_strlcpy(warn_hex, "#FDE68A", sizeof(warn_hex));
        g_strlcpy(crit_hex, "#FECACA", sizeof(crit_hex));
    }

    app->updating_tree = true;
    g_signal_handler_block(gtk_tree_view_get_selection(tv), app->sel_changed_id);

    gtk_tree_store_clear(app->tree_store);

    GtkTreePath *sel_path = NULL;
    GList *paths_to_expand = NULL;

    for (size_t v = 0; v < vis_n; v++) {
        const TdAppGroup *grp = &snap->groups[visible[v]];
        GdkPixbuf *icon = load_cached_icon(app, grp->icon_name, 24);

        char *esc_name = g_markup_escape_text(grp->display_name, -1);
        char *esc_sub = g_markup_escape_text(grp->subtitle, -1);
        char markup[512];
        if (grp->subtitle[0]) {
            snprintf(markup, sizeof(markup),
                     "<b>%s</b>\n<span size=\"small\" foreground=\"%s\">%s</span>",
                     esc_name, muted_hex, esc_sub);
        } else {
            snprintf(markup, sizeof(markup), "<b>%s</b>", esc_name);
        }
        g_free(esc_name);
        g_free(esc_sub);

        char procs_txt[32];
        snprintf(procs_txt, sizeof(procs_txt), "%zu %s",
                 grp->proc_count, grp->proc_count == 1 ? "proc" : "procs");

        char cpu_txt[32];
        snprintf(cpu_txt, sizeof(cpu_txt), "%.1f%%", grp->cpu_pct_total);

        char mem_txt[32];
        td_format_bytes(grp->mem_bytes, mem_txt, sizeof(mem_txt));
        int mem_pct_i = (int)lround(grp->mem_pct);
        if (mem_pct_i < 0) mem_pct_i = 0;
        if (mem_pct_i > 100) mem_pct_i = 100;

        const char *state_txt = "Running";
        const char *state_col = muted_hex;
        if (grp->alert_severity == TD_WARN_CRITICAL) {
            state_txt = "Critical";
            state_col = crit_hex;
        } else if (grp->alert_severity == TD_WARN_WARNING) {
            state_txt = "Warning";
            state_col = warn_hex;
        } else if (grp->is_paused) {
            state_txt = "Paused";
            state_col = warn_hex;
        } else if (grp->is_protected) {
            state_txt = "Protected";
            state_col = muted_hex;
        } else if (grp->zombie_count > 0) {
            state_txt = "Zombie";
            state_col = warn_hex;
        } else if (grp->cpu_pct_total >= 1.0) {
            state_txt = "Active";
            state_col = ok_hex;
        }

        char *tooltip = g_markup_escape_text(grp->clue, -1);

        GtkTreeIter parent_iter;
        gtk_tree_store_append(app->tree_store, &parent_iter, NULL);
        gtk_tree_store_set(app->tree_store, &parent_iter,
                           COL_PIXBUF, icon,
                           COL_NAME_MARKUP, markup,
                           COL_PROCS_TEXT, procs_txt,
                           COL_CPU_VAL, grp->cpu_pct_total,
                           COL_CPU_TEXT, cpu_txt,
                           COL_MEM_VAL, (guint64)grp->mem_bytes,
                           COL_MEM_TEXT, mem_txt,
                           COL_MEM_PCT, mem_pct_i,
                           COL_STATE_TEXT, state_txt,
                           COL_STATE_COLOR, state_col,
                           COL_GROUP_KEY, grp->group_key,
                           COL_IS_GROUP, TRUE,
                           COL_PID, 0,
                           COL_PROCS_SORT, (gint)grp->proc_count,
                           COL_NAME_SORT, grp->display_name,
                           COL_SHOW_MEM_BAR, TRUE,
                           COL_TOOLTIP, tooltip,
                           -1);
        g_free(tooltip);

        bool should_expand = g_hash_table_contains(expanded, grp->group_key) ||
                             (force_expand_first && v == 0 && grp->proc_count > 1) ||
                             (app->search_query[0] != '\0' && grp->proc_count > 1 && v < 3);

        if (strcmp(app->sel_group_key, grp->group_key) == 0 && app->sel_pid == 0) {
            sel_path = gtk_tree_model_get_path(model, &parent_iter);
        }

        if (should_expand) {
            paths_to_expand = g_list_prepend(paths_to_expand,
                                             gtk_tree_model_get_path(model, &parent_iter));
        }

        /* Add child rows */
        for (size_t c = 0; c < grp->proc_count; c++) {
            const TdProcess *p = &snap->procs[grp->member_indices[c]];
            char *esc_comm = g_markup_escape_text(p->comm, -1);
            char snippet[128] = "";
            if (p->cmdline[0]) {
                g_strlcpy(snippet, p->cmdline, sizeof(snippet));
                if (strlen(p->cmdline) >= sizeof(snippet)) {
                    g_strlcpy(snippet + sizeof(snippet) - 4, "…", 4);
                }
            }
            char *esc_snip = g_markup_escape_text(snippet, -1);
            char c_markup[640];
            if (esc_snip[0]) {
                snprintf(c_markup, sizeof(c_markup),
                         "%s  <span size=\"small\" foreground=\"%s\">%s</span>",
                         esc_comm, muted_hex, esc_snip);
            } else {
                snprintf(c_markup, sizeof(c_markup), "%s", esc_comm);
            }
            g_free(esc_comm);
            g_free(esc_snip);

            char pid_txt[24];
            snprintf(pid_txt, sizeof(pid_txt), "%d", (int)p->pid);

            char c_cpu[32];
            snprintf(c_cpu, sizeof(c_cpu), "%.1f%%", p->cpu_pct_total);

            char c_mem[32];
            td_format_bytes(p->mem_bytes, c_mem, sizeof(c_mem));

            double c_mem_pct = 0.0;
            if (snap->hw.mem_total_bytes > 0) {
                c_mem_pct = (double)p->mem_bytes * 100.0 / (double)snap->hw.mem_total_bytes;
            }
            int c_pct_i = (int)lround(c_mem_pct);
            if (c_pct_i < 0) c_pct_i = 0;
            if (c_pct_i > 100) c_pct_i = 100;

            const char *cst = proc_state_label(p->state);
            const char *csc = muted_hex;
            if (p->state == 'Z' || p->state == 'D' || p->state == 'T' || p->state == 't') {
                csc = warn_hex;
            } else if (p->state == 'R') {
                csc = ok_hex;
            }

            char *c_tip = g_markup_escape_text(p->cmdline[0] ? p->cmdline : p->comm, -1);

            GtkTreeIter child_iter;
            gtk_tree_store_append(app->tree_store, &child_iter, &parent_iter);
            gtk_tree_store_set(app->tree_store, &child_iter,
                               COL_PIXBUF, NULL,
                               COL_NAME_MARKUP, c_markup,
                               COL_PROCS_TEXT, pid_txt,
                               COL_CPU_VAL, p->cpu_pct_total,
                               COL_CPU_TEXT, c_cpu,
                               COL_MEM_VAL, (guint64)p->mem_bytes,
                               COL_MEM_TEXT, c_mem,
                               COL_MEM_PCT, c_pct_i,
                               COL_STATE_TEXT, cst,
                               COL_STATE_COLOR, csc,
                               COL_GROUP_KEY, grp->group_key,
                               COL_IS_GROUP, FALSE,
                               COL_PID, (gint)p->pid,
                               COL_PROCS_SORT, (gint)p->pid,
                               COL_NAME_SORT, p->comm,
                               COL_SHOW_MEM_BAR, FALSE,
                               COL_TOOLTIP, c_tip,
                               -1);
            g_free(c_tip);

            if (app->sel_pid == p->pid && strcmp(app->sel_group_key, grp->group_key) == 0) {
                if (sel_path) gtk_tree_path_free(sel_path);
                sel_path = gtk_tree_model_get_path(model, &child_iter);
            }
        }
    }

    for (GList *l = paths_to_expand; l; l = l->next) {
        GtkTreePath *p = (GtkTreePath *)l->data;
        gtk_tree_view_expand_row(tv, p, FALSE);
        gtk_tree_path_free(p);
    }
    g_list_free(paths_to_expand);

    if (sel_path) {
        gtk_tree_selection_select_path(gtk_tree_view_get_selection(tv), sel_path);
        gtk_tree_path_free(sel_path);
    }

    if (vadj && saved_scroll > 0.0) {
        double max_scroll = gtk_adjustment_get_upper(vadj) - gtk_adjustment_get_page_size(vadj);
        if (max_scroll < 0.0) max_scroll = 0.0;
        if (saved_scroll > max_scroll) saved_scroll = max_scroll;
        gtk_adjustment_set_value(vadj, saved_scroll);
    }

    g_signal_handler_unblock(gtk_tree_view_get_selection(tv), app->sel_changed_id);
    app->updating_tree = false;

    gtk_widget_set_visible(app->empty_box, vis_n == 0);

    g_free(visible);
    g_hash_table_destroy(expanded);
}

/* --- Inspector Drawer --- */

typedef struct {
    TdApp *app;
    char   group_key[TD_MAX_KEY];
    pid_t  pid;
} TdProcClickData;

static void on_proc_click_data_free(gpointer data, GClosure *closure) {
    (void)closure;
    g_free(data);
}

static gboolean on_insp_proc_clicked(GtkWidget *w, GdkEventButton *ev, gpointer user_data) {
    (void)w;
    if (ev->type != GDK_BUTTON_PRESS || ev->button != 1) return FALSE;
    TdProcClickData *cd = (TdProcClickData *)user_data;
    TdApp *app = cd->app;
    g_strlcpy(app->sel_group_key, cd->group_key, sizeof(app->sel_group_key));
    app->sel_pid = cd->pid;
    ui_update_inspector(app, true);
    return TRUE;
}

static void ui_update_inspector(TdApp *app, bool force_rebuild_procs) {
    if (!app->current_snap || !app->sel_group_key[0]) {
        gtk_widget_hide(app->insp_content);
        gtk_widget_show(app->insp_empty);
        td_group_chart_clear(app->group_chart, &app->pal);
        return;
    }

    gint idx = find_group_index_by_key(app->current_snap, app->sel_group_key);
    if (idx < 0) {
        gtk_widget_hide(app->insp_content);
        gtk_widget_show(app->insp_empty);
        td_group_chart_clear(app->group_chart, &app->pal);
        return;
    }

    const TdSnapshot *snap = app->current_snap;
    const TdAppGroup *grp = &snap->groups[idx];

    gtk_widget_hide(app->insp_empty);
    gtk_widget_show(app->insp_content);

    /* Header */
    GdkPixbuf *icon = load_cached_icon(app, grp->icon_name, 36);
    if (icon) {
        gtk_image_set_from_pixbuf(GTK_IMAGE(app->insp_icon), icon);
    }
    gtk_label_set_text(GTK_LABEL(app->insp_title), grp->display_name);

    char sub[192];
    if (grp->subtitle[0]) {
        snprintf(sub, sizeof(sub), "%s · %s", category_label(grp->category), grp->subtitle);
    } else {
        snprintf(sub, sizeof(sub), "%s", category_label(grp->category));
    }
    gtk_label_set_text(GTK_LABEL(app->insp_subtitle), sub);
    gtk_widget_set_visible(app->insp_prot_badge, grp->is_protected);

    /* Clue box */
    gtk_label_set_text(GTK_LABEL(app->insp_clue_label),
                       grp->clue[0] ? grp->clue : "Single standalone process.");

    /* Buttons */
    char stop_lbl[64];
    snprintf(stop_lbl, sizeof(stop_lbl), "Stop App (%zu)", grp->proc_count);
    gtk_button_set_label(GTK_BUTTON(app->insp_stop_btn), stop_lbl);
    gtk_button_set_label(GTK_BUTTON(app->insp_pause_btn), grp->is_paused ? "Resume" : "Pause");

    bool can_act = !grp->is_protected;
    const char *prot_tip = grp->is_self_group
        ? "Cannot stop TaskDetective itself"
        : (grp->is_protected ? "Protected system or desktop session group" : NULL);
    gtk_widget_set_sensitive(app->insp_stop_btn, can_act);
    gtk_widget_set_sensitive(app->insp_pause_btn, can_act);
    gtk_widget_set_sensitive(app->insp_kill_btn, can_act);
    gtk_widget_set_tooltip_text(app->insp_stop_btn, can_act ? "Send SIGTERM to all processes in group" : prot_tip);
    gtk_widget_set_tooltip_text(app->insp_pause_btn, can_act ? "Send SIGSTOP / SIGCONT to group" : prot_tip);
    gtk_widget_set_tooltip_text(app->insp_kill_btn, can_act ? "Send SIGKILL immediately" : prot_tip);

    /* Child-level action row when a specific child PID is selected */
    if (app->sel_pid > 0) {
        char cs[64];
        snprintf(cs, sizeof(cs), "Stop PID %d", (int)app->sel_pid);
        gtk_button_set_label(GTK_BUTTON(app->insp_child_stop_btn), cs);
        bool child_forbidden = td_is_forbidden_pid(app->sel_pid, app->self_pid, snap->procs, snap->proc_count);
        gtk_widget_set_sensitive(app->insp_child_stop_btn, !child_forbidden);
        gtk_widget_set_sensitive(app->insp_child_kill_btn, !child_forbidden);
        gtk_widget_show(app->insp_child_box);
    } else {
        gtk_widget_hide(app->insp_child_box);
    }

    /* Chart */
    td_group_chart_update(app->group_chart, grp, &app->pal);

    /* Stats grid */
    char buf1[64], buf2[64];
    snprintf(buf1, sizeof(buf1), "%.1f%%", grp->cpu_pct_total);
    snprintf(buf2, sizeof(buf2), "%.2f cores eq.", grp->cpu_pct_core / 100.0);
    gtk_label_set_text(GTK_LABEL(app->stat_cpu_val), buf1);
    gtk_label_set_text(GTK_LABEL(app->stat_cpu_sub), buf2);

    td_format_bytes(grp->mem_bytes, buf1, sizeof(buf1));
    snprintf(buf2, sizeof(buf2), "%.1f%% RAM · %s", grp->mem_pct, grp->mem_is_pss ? "PSS" : "RSS");
    gtk_label_set_text(GTK_LABEL(app->stat_mem_val), buf1);
    gtk_label_set_text(GTK_LABEL(app->stat_mem_sub), buf2);

    char rbuf[24], wbuf[24];
    td_format_rate(grp->io_read_bps, rbuf, sizeof(rbuf));
    td_format_rate(grp->io_write_bps, wbuf, sizeof(wbuf));
    td_format_rate(grp->io_read_bps + grp->io_write_bps, buf1, sizeof(buf1));
    snprintf(buf2, sizeof(buf2), "R %s · W %s", rbuf, wbuf);
    gtk_label_set_text(GTK_LABEL(app->stat_disk_val), buf1);
    gtk_label_set_text(GTK_LABEL(app->stat_disk_sub), buf2);

    snprintf(buf1, sizeof(buf1), "%d", grp->total_threads);
    snprintf(buf2, sizeof(buf2), "lead PID %d", (int)grp->lead_pid);
    gtk_label_set_text(GTK_LABEL(app->stat_threads_val), buf1);
    gtk_label_set_text(GTK_LABEL(app->stat_threads_sub), buf2);

    snprintf(buf1, sizeof(buf1), "%zu", grp->proc_count);
    if (grp->zombie_count > 0 || grp->dstate_count > 0) {
        snprintf(buf2, sizeof(buf2), "%d zombie · %d I/O wait", grp->zombie_count, grp->dstate_count);
    } else {
        snprintf(buf2, sizeof(buf2), "0 zombie · 0 stuck");
    }
    gtk_label_set_text(GTK_LABEL(app->stat_procs_val), buf1);
    gtk_label_set_text(GTK_LABEL(app->stat_procs_sub), buf2);

    const char *st_lbl = grp->alert_severity == TD_WARN_CRITICAL ? "Critical" :
                         grp->alert_severity == TD_WARN_WARNING  ? "Warning" :
                         grp->is_paused ? "Paused" :
                         grp->is_protected ? "Protected" : "Healthy";
    snprintf(buf2, sizeof(buf2), "%d paused", grp->stopped_count);
    gtk_label_set_text(GTK_LABEL(app->stat_state_val), st_lbl);
    gtk_label_set_text(GTK_LABEL(app->stat_state_sub), buf2);

    /* Member processes list */
    bool need_procs_rebuild = force_rebuild_procs ||
                              strcmp(app->last_insp_key, grp->group_key) != 0 ||
                              app->last_insp_pid != app->sel_pid ||
                              app->last_insp_count != grp->proc_count;

    if (need_procs_rebuild) {
        g_strlcpy(app->last_insp_key, grp->group_key, sizeof(app->last_insp_key));
        app->last_insp_pid = app->sel_pid;
        app->last_insp_count = grp->proc_count;

        GtkAdjustment *va = gtk_scrolled_window_get_vadjustment(GTK_SCROLLED_WINDOW(app->insp_procs_scroll));
        double prev_v = va ? gtk_adjustment_get_value(va) : 0.0;

        clear_container_children(app->insp_procs_box);

        size_t show_n = grp->proc_count;
        if (show_n > TD_MAX_INSPECT_PROCS) show_n = TD_MAX_INSPECT_PROCS;

        for (size_t i = 0; i < show_n; i++) {
            const TdProcess *p = &snap->procs[grp->member_indices[i]];
            GtkWidget *eb = gtk_event_box_new();
            GtkWidget *card = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
            GtkStyleContext *cctx = gtk_widget_get_style_context(card);
            gtk_style_context_add_class(cctx, "td-proc-row");
            if (app->sel_pid == p->pid) {
                gtk_style_context_add_class(cctx, "selected");
            }

            GtkWidget *top = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
            char pid_str[24];
            snprintf(pid_str, sizeof(pid_str), "%d", (int)p->pid);
            GtkWidget *pid_lbl = gtk_label_new(pid_str);
            gtk_style_context_add_class(gtk_widget_get_style_context(pid_lbl), "td-mono");
            gtk_style_context_add_class(gtk_widget_get_style_context(pid_lbl), "td-muted");
            gtk_box_pack_start(GTK_BOX(top), pid_lbl, FALSE, FALSE, 0);

            GtkWidget *comm_lbl = gtk_label_new(p->comm);
            gtk_label_set_ellipsize(GTK_LABEL(comm_lbl), PANGO_ELLIPSIZE_END);
            PangoAttrList *attrs = pango_attr_list_new();
            pango_attr_list_insert(attrs, pango_attr_weight_new(PANGO_WEIGHT_BOLD));
            pango_attr_list_insert(attrs, pango_attr_font_features_new("tnum"));
            gtk_label_set_attributes(GTK_LABEL(comm_lbl), attrs);
            pango_attr_list_unref(attrs);
            gtk_box_pack_start(GTK_BOX(top), comm_lbl, TRUE, TRUE, 0);
            gtk_label_set_xalign(GTK_LABEL(comm_lbl), 0.0f);

            char pm_buf[64], m_buf[24];
            td_format_bytes(p->mem_bytes, m_buf, sizeof(m_buf));
            snprintf(pm_buf, sizeof(pm_buf), "%.1f%% · %s", p->cpu_pct_total, m_buf);
            GtkWidget *meta_lbl = gtk_label_new(pm_buf);
            gtk_style_context_add_class(gtk_widget_get_style_context(meta_lbl), "td-mono");
            gtk_style_context_add_class(gtk_widget_get_style_context(meta_lbl), "td-muted");
            gtk_box_pack_end(GTK_BOX(top), meta_lbl, FALSE, FALSE, 0);
            gtk_box_pack_start(GTK_BOX(card), top, FALSE, FALSE, 0);

            if (p->cmdline[0]) {
                GtkWidget *cmd_lbl = gtk_label_new(p->cmdline);
                gtk_label_set_xalign(GTK_LABEL(cmd_lbl), 0.0f);
                gtk_label_set_ellipsize(GTK_LABEL(cmd_lbl), PANGO_ELLIPSIZE_END);
                gtk_style_context_add_class(gtk_widget_get_style_context(cmd_lbl), "td-mono");
                gtk_style_context_add_class(gtk_widget_get_style_context(cmd_lbl), "td-muted");
                gtk_widget_set_tooltip_text(cmd_lbl, p->cmdline);
                gtk_box_pack_start(GTK_BOX(card), cmd_lbl, FALSE, FALSE, 0);
            }

            if (p->cwd_path[0] && strcmp(p->cwd_path, "/") != 0) {
                char cwd_line[TD_MAX_PATH + 8];
                snprintf(cwd_line, sizeof(cwd_line), "cwd: %s", p->cwd_path);
                GtkWidget *cwd_lbl = gtk_label_new(cwd_line);
                gtk_label_set_xalign(GTK_LABEL(cwd_lbl), 0.0f);
                gtk_label_set_ellipsize(GTK_LABEL(cwd_lbl), PANGO_ELLIPSIZE_MIDDLE);
                gtk_style_context_add_class(gtk_widget_get_style_context(cwd_lbl), "td-mono");
                gtk_style_context_add_class(gtk_widget_get_style_context(cwd_lbl), "td-muted");
                gtk_box_pack_start(GTK_BOX(card), cwd_lbl, FALSE, FALSE, 0);
            }

            gtk_container_add(GTK_CONTAINER(eb), card);
            gtk_widget_add_events(eb, GDK_BUTTON_PRESS_MASK);
            TdProcClickData *cd = g_new0(TdProcClickData, 1);
            cd->app = app;
            g_strlcpy(cd->group_key, grp->group_key, sizeof(cd->group_key));
            cd->pid = p->pid;
            g_signal_connect_data(eb, "button-press-event", G_CALLBACK(on_insp_proc_clicked),
                                  cd, on_proc_click_data_free, 0);
            gtk_box_pack_start(GTK_BOX(app->insp_procs_box), eb, FALSE, FALSE, 0);
        }

        if (grp->proc_count > show_n) {
            char more[64];
            snprintf(more, sizeof(more), "+%zu more processes in group", grp->proc_count - show_n);
            GtkWidget *ml = gtk_label_new(more);
            gtk_label_set_xalign(GTK_LABEL(ml), 0.0f);
            gtk_style_context_add_class(gtk_widget_get_style_context(ml), "td-muted");
            gtk_box_pack_start(GTK_BOX(app->insp_procs_box), ml, FALSE, FALSE, 4);
        }

        gtk_widget_show_all(app->insp_procs_box);
        if (va && prev_v > 0.0 && strcmp(app->last_insp_key, grp->group_key) == 0) {
            gtk_adjustment_set_value(va, prev_v);
        }
    }
}

/* --- Dialogs --- */

typedef struct {
    GtkWidget *cpu_warn;
    GtkWidget *cpu_crit;
    GtkWidget *mem_grp_warn;
    GtkWidget *mem_sys_warn;
    GtkWidget *leak_mb;
    GtkWidget *temp_warn;
    GtkWidget *fork_warn;
    GtkWidget *restore_btn;
    TdApp     *app;
} TdThreshDlg;

static void apply_preset_to_spins(TdThreshDlg *d, double cw, double cc, double mg, double ms,
                                  double lk, double tw, double fk) {
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->cpu_warn), cw);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->cpu_crit), cc);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->mem_grp_warn), mg);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->mem_sys_warn), ms);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->leak_mb), lk);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->temp_warn), tw);
    gtk_spin_button_set_value(GTK_SPIN_BUTTON(d->fork_warn), fk);
}

static void on_preset_relaxed(GtkButton *b, gpointer u) {
    (void)b;
    apply_preset_to_spins((TdThreshDlg *)u, 65.0, 90.0, 40.0, 90.0, 320.0, 92.0, 80.0);
}
static void on_preset_balanced(GtkButton *b, gpointer u) {
    (void)b;
    TdThresholds def = td_thresholds_default();
    apply_preset_to_spins((TdThreshDlg *)u, def.cpu_warn_pct, def.cpu_crit_pct,
                          def.mem_group_warn_pct, def.mem_sys_warn_pct,
                          def.leak_mb_window, def.temp_warn_c, (double)def.fork_count_warn);
}
static void on_preset_strict(GtkButton *b, gpointer u) {
    (void)b;
    apply_preset_to_spins((TdThreshDlg *)u, 25.0, 50.0, 15.0, 70.0, 96.0, 78.0, 25.0);
}

static void on_restore_dismissed(GtkButton *b, gpointer u) {
    (void)b;
    TdThreshDlg *d = (TdThreshDlg *)u;
    g_mutex_lock(&d->app->eng_mutex);
    td_anomaly_clear_dismissed(&d->app->anomaly);
    g_mutex_unlock(&d->app->eng_mutex);
    gtk_button_set_label(GTK_BUTTON(d->restore_btn), "Restore Dismissed Warnings (0)");
    gtk_widget_set_sensitive(d->restore_btn, FALSE);
    request_immediate_sample(d->app);
}

static void add_spin_row(GtkGrid *grid, int row, const char *label, GtkWidget *spin) {
    GtkWidget *lbl = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
    gtk_grid_attach(grid, lbl, 0, row, 1, 1);
    gtk_grid_attach(grid, spin, 1, row, 1, 1);
}

static void show_thresholds_dialog(TdApp *app) {
    gtk_popover_popdown(GTK_POPOVER(app->menu_popover));

    GtkWidget *dlg = gtk_dialog_new_with_buttons(
        "Warning Thresholds",
        GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "Cancel", GTK_RESPONSE_CANCEL,
        "Apply", GTK_RESPONSE_ACCEPT,
        NULL);
    gtk_style_context_add_class(gtk_widget_get_style_context(dlg), "td-dialog");
    gtk_window_set_default_size(GTK_WINDOW(dlg), 400, -1);

    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
    gtk_container_set_border_width(GTK_CONTAINER(content), 16);
    gtk_box_set_spacing(GTK_BOX(content), 12);

    TdThreshDlg td;
    memset(&td, 0, sizeof(td));
    td.app = app;

    /* Preset row */
    GtkWidget *prow = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    GtkWidget *plbl = gtk_label_new("Presets:");
    gtk_style_context_add_class(gtk_widget_get_style_context(plbl), "td-muted");
    gtk_box_pack_start(GTK_BOX(prow), plbl, FALSE, FALSE, 0);

    GtkWidget *b_rel = gtk_button_new_with_label("Relaxed");
    GtkWidget *b_bal = gtk_button_new_with_label("Balanced");
    GtkWidget *b_str = gtk_button_new_with_label("Strict");
    gtk_style_context_add_class(gtk_widget_get_style_context(b_rel), "td-btn");
    gtk_style_context_add_class(gtk_widget_get_style_context(b_bal), "td-btn");
    gtk_style_context_add_class(gtk_widget_get_style_context(b_str), "td-btn");
    g_signal_connect(b_rel, "clicked", G_CALLBACK(on_preset_relaxed), &td);
    g_signal_connect(b_bal, "clicked", G_CALLBACK(on_preset_balanced), &td);
    g_signal_connect(b_str, "clicked", G_CALLBACK(on_preset_strict), &td);
    gtk_box_pack_start(GTK_BOX(prow), b_rel, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(prow), b_bal, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(prow), b_str, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(content), prow, FALSE, FALSE, 0);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 16);

    td.cpu_warn     = gtk_spin_button_new_with_range(5, 99, 1);
    td.cpu_crit     = gtk_spin_button_new_with_range(10, 100, 1);
    td.mem_grp_warn = gtk_spin_button_new_with_range(5, 95, 1);
    td.mem_sys_warn = gtk_spin_button_new_with_range(40, 99, 1);
    td.leak_mb      = gtk_spin_button_new_with_range(32, 4096, 16);
    td.temp_warn    = gtk_spin_button_new_with_range(50, 110, 1);
    td.fork_warn    = gtk_spin_button_new_with_range(10, 500, 5);

    apply_preset_to_spins(&td, app->thresholds.cpu_warn_pct, app->thresholds.cpu_crit_pct,
                          app->thresholds.mem_group_warn_pct, app->thresholds.mem_sys_warn_pct,
                          app->thresholds.leak_mb_window, app->thresholds.temp_warn_c,
                          (double)app->thresholds.fork_count_warn);

    add_spin_row(GTK_GRID(grid), 0, "CPU Warning (%)", td.cpu_warn);
    add_spin_row(GTK_GRID(grid), 1, "CPU Critical (%)", td.cpu_crit);
    add_spin_row(GTK_GRID(grid), 2, "Group RAM Warning (%)", td.mem_grp_warn);
    add_spin_row(GTK_GRID(grid), 3, "System RAM Warning (%)", td.mem_sys_warn);
    add_spin_row(GTK_GRID(grid), 4, "Memory Growth Leak (MB)", td.leak_mb);
    add_spin_row(GTK_GRID(grid), 5, "Temperature Warning (°C)", td.temp_warn);
    add_spin_row(GTK_GRID(grid), 6, "Process Fork Count Warning", td.fork_warn);
    gtk_box_pack_start(GTK_BOX(content), grid, FALSE, FALSE, 0);

    g_mutex_lock(&app->eng_mutex);
    size_t dismissed_n = td_anomaly_dismissed_count(&app->anomaly);
    g_mutex_unlock(&app->eng_mutex);

    char rlbl[64];
    snprintf(rlbl, sizeof(rlbl), "Restore Dismissed Warnings (%zu)", dismissed_n);
    td.restore_btn = gtk_button_new_with_label(rlbl);
    gtk_style_context_add_class(gtk_widget_get_style_context(td.restore_btn), "td-btn");
    gtk_widget_set_sensitive(td.restore_btn, dismissed_n > 0);
    g_signal_connect(td.restore_btn, "clicked", G_CALLBACK(on_restore_dismissed), &td);
    gtk_box_pack_start(GTK_BOX(content), td.restore_btn, FALSE, FALSE, 4);

    gtk_widget_show_all(dlg);
    int resp = gtk_dialog_run(GTK_DIALOG(dlg));
    if (resp == GTK_RESPONSE_ACCEPT) {
        double cw = gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.cpu_warn));
        double cc = gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.cpu_crit));
        if (cc <= cw) cc = cw + 5.0;
        if (cc > 100.0) cc = 100.0;

        app->thresholds.cpu_warn_pct = cw;
        app->thresholds.cpu_crit_pct = cc;
        app->thresholds.mem_group_warn_pct = gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.mem_grp_warn));
        app->thresholds.mem_sys_warn_pct = gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.mem_sys_warn));
        app->thresholds.leak_mb_window = gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.leak_mb));
        app->thresholds.temp_warn_c = gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.temp_warn));
        app->thresholds.fork_count_warn = (int)lround(gtk_spin_button_get_value(GTK_SPIN_BUTTON(td.fork_warn)));

        g_mutex_lock(&app->eng_mutex);
        td_anomaly_set_thresholds(&app->anomaly, app->thresholds);
        g_mutex_unlock(&app->eng_mutex);
        request_immediate_sample(app);
    }
    gtk_widget_destroy(dlg);
}

static void show_shortcuts_dialog(TdApp *app) {
    gtk_popover_popdown(GTK_POPOVER(app->menu_popover));

    GtkWidget *dlg = gtk_dialog_new_with_buttons(
        "Keyboard Shortcuts",
        GTK_WINDOW(app->window),
        GTK_DIALOG_MODAL | GTK_DIALOG_DESTROY_WITH_PARENT,
        "Close", GTK_RESPONSE_CLOSE,
        NULL);
    gtk_style_context_add_class(gtk_widget_get_style_context(dlg), "td-dialog");
    gtk_window_set_default_size(GTK_WINDOW(dlg), 360, -1);

    GtkWidget *content = gtk_dialog_get_content_area(GTK_DIALOG(dlg));
    gtk_container_set_border_width(GTK_CONTAINER(content), 16);

    GtkWidget *grid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(grid), 8);
    gtk_grid_set_column_spacing(GTK_GRID(grid), 20);

    const char *items[][2] = {
        { "Ctrl+F",   "Focus search bar" },
        { "Escape",   "Clear search filter" },
        { "Ctrl+I",   "Toggle Inspector drawer" },
        { "Space",    "Pause / resume sampling" },
        { "F5",       "Refresh immediately" },
        { "Delete",   "Stop selected app group" },
        { "?",        "Show keyboard shortcuts" },
        { "Ctrl+Q",   "Quit TaskDetective" }
    };
    for (size_t i = 0; i < G_N_ELEMENTS(items); i++) {
        GtkWidget *k = gtk_label_new(items[i][0]);
        gtk_label_set_xalign(GTK_LABEL(k), 0.0f);
        gtk_style_context_add_class(gtk_widget_get_style_context(k), "td-mono");
        PangoAttrList *al = pango_attr_list_new();
        pango_attr_list_insert(al, pango_attr_weight_new(PANGO_WEIGHT_BOLD));
        gtk_label_set_attributes(GTK_LABEL(k), al);
        pango_attr_list_unref(al);

        GtkWidget *d = gtk_label_new(items[i][1]);
        gtk_label_set_xalign(GTK_LABEL(d), 0.0f);
        gtk_grid_attach(GTK_GRID(grid), k, 0, (gint)i, 1, 1);
        gtk_grid_attach(GTK_GRID(grid), d, 1, (gint)i, 1, 1);
    }

    gtk_box_pack_start(GTK_BOX(content), grid, TRUE, TRUE, 0);
    gtk_widget_show_all(dlg);
    gtk_dialog_run(GTK_DIALOG(dlg));
    gtk_widget_destroy(dlg);
}

static void show_about_dialog(TdApp *app) {
    gtk_popover_popdown(GTK_POPOVER(app->menu_popover));

    GdkPixbuf *logo = NULL;
    if (app->app_icon_path) {
        logo = gdk_pixbuf_new_from_file_at_size(app->app_icon_path, 64, 64, NULL);
    }
    gtk_show_about_dialog(
        GTK_WINDOW(app->window),
        "program-name", "TaskDetective",
        "version", "0.1.0",
        "comments", "Grouped Linux process monitor & anomaly inspector.",
        "license-type", GTK_LICENSE_MIT_X11,
        "logo", logo,
        NULL);
    if (logo) g_object_unref(logo);
}

/* --- Callbacks --- */

static void apply_theme_and_redraw(TdApp *app, TdThemeMode mode) {
    app->theme_mode = mode;
    td_theme_apply(mode, &app->css_provider, &app->pal);

    /* Update active menu check state */
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->theme_sys_btn), mode == TD_THEME_SYSTEM);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->theme_light_btn), mode == TD_THEME_LIGHT);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->theme_dark_btn), mode == TD_THEME_DARK);

    td_hw_strip_update(app->hw_strip, app->current_snap ? &app->current_snap->hw : NULL, &app->pal);
    app->last_warn_sig[0] = '\0';
    ui_update_warnings(app);
    ui_rebuild_tree(app, false);
    ui_update_inspector(app, true);
}

static void on_theme_btn_toggled(GtkToggleButton *btn, gpointer user_data) {
    if (!gtk_toggle_button_get_active(btn)) return;
    TdApp *app = (TdApp *)user_data;
    TdThemeMode target = TD_THEME_SYSTEM;
    if (GTK_WIDGET(btn) == app->theme_light_btn) target = TD_THEME_LIGHT;
    else if (GTK_WIDGET(btn) == app->theme_dark_btn) target = TD_THEME_DARK;
    if (target != app->theme_mode) {
        apply_theme_and_redraw(app, target);
    }
}

static void on_filter_toggled(GtkToggleButton *btn, gpointer user_data) {
    if (!gtk_toggle_button_get_active(btn)) return;
    TdApp *app = (TdApp *)user_data;
    if (GTK_WIDGET(btn) == app->filter_apps_btn) app->filter_mode = TD_FILTER_APPS;
    else if (GTK_WIDGET(btn) == app->filter_bg_btn) app->filter_mode = TD_FILTER_BACKGROUND;
    else app->filter_mode = TD_FILTER_ALL;
    ui_rebuild_tree(app, false);
}

static void on_search_changed(GtkSearchEntry *entry, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    g_strlcpy(app->search_query, gtk_entry_get_text(GTK_ENTRY(entry)), sizeof(app->search_query));
    ui_rebuild_tree(app, false);
}

static void on_clear_filter_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    gtk_entry_set_text(GTK_ENTRY(app->search_entry), "");
    app->search_query[0] = '\0';
    if (app->filter_mode != TD_FILTER_ALL) {
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->filter_all_btn), TRUE);
    } else {
        ui_rebuild_tree(app, false);
    }
}

static void on_pause_toggled(GtkToggleButton *btn, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    bool paused = gtk_toggle_button_get_active(btn);
    g_mutex_lock(&app->worker_mutex);
    app->paused = paused;
    g_mutex_unlock(&app->worker_mutex);

    GtkWidget *img = gtk_image_new_from_icon_name(
        paused ? "media-playback-start-symbolic" : "media-playback-pause-symbolic",
        GTK_ICON_SIZE_BUTTON);
    gtk_button_set_image(GTK_BUTTON(btn), img);
    gtk_widget_set_tooltip_text(GTK_WIDGET(btn), paused ? "Resume live updates (Space)" : "Pause live updates (Space)");
    ui_update_status(app);
}

static void on_inspector_toggled(GtkToggleButton *btn, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    app->inspector_visible = gtk_toggle_button_get_active(btn);
    gtk_widget_set_visible(app->inspector_scroll, app->inspector_visible);
}

static void on_meter_clicked(TdMeterKind kind, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    if (kind == TD_METER_CPU) {
        app->sort_col = TD_SORT_CPU;
        app->sort_desc = true;
    } else if (kind == TD_METER_MEM) {
        app->sort_col = TD_SORT_MEM;
        app->sort_desc = true;
    } else {
        return;
    }
    ui_update_sort_indicators(app);
    ui_rebuild_tree(app, false);
}

static void on_col_header_clicked(GtkTreeViewColumn *col, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    TdSortCol target = TD_SORT_CPU;
    if (col == app->col_name) target = TD_SORT_NAME;
    else if (col == app->col_procs) target = TD_SORT_PROCS;
    else if (col == app->col_mem) target = TD_SORT_MEM;

    if (app->sort_col == target) {
        app->sort_desc = !app->sort_desc;
    } else {
        app->sort_col = target;
        app->sort_desc = (target != TD_SORT_NAME);
    }
    ui_update_sort_indicators(app);
    ui_rebuild_tree(app, false);
}

static void on_selection_changed(GtkTreeSelection *sel, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    if (app->updating_tree) return;

    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (gtk_tree_selection_get_selected(sel, &model, &iter)) {
        char *key = NULL;
        gint pid = 0;
        gtk_tree_model_get(model, &iter, COL_GROUP_KEY, &key, COL_PID, &pid, -1);
        if (key) {
            g_strlcpy(app->sel_group_key, key, sizeof(app->sel_group_key));
            g_free(key);
        }
        app->sel_pid = (pid_t)pid;
    } else {
        app->sel_group_key[0] = '\0';
        app->sel_pid = 0;
    }
    ui_update_inspector(app, true);
    sync_focus_pids_to_worker(app);
}

static void on_insp_stop_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    confirm_and_signal_group(app, app->sel_group_key, SIGTERM);
}

static void on_insp_pause_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    if (!app->current_snap || !app->sel_group_key[0]) return;
    gint idx = find_group_index_by_key(app->current_snap, app->sel_group_key);
    if (idx < 0) return;
    int sig = app->current_snap->groups[idx].is_paused ? SIGCONT : SIGSTOP;
    confirm_and_signal_group(app, app->sel_group_key, sig);
}

static void on_insp_kill_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    confirm_and_signal_group(app, app->sel_group_key, SIGKILL);
}

static void on_insp_child_stop_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    confirm_and_signal_pid(app, app->sel_pid, SIGTERM);
}

static void on_insp_child_kill_clicked(GtkButton *btn, gpointer user_data) {
    (void)btn;
    TdApp *app = (TdApp *)user_data;
    confirm_and_signal_pid(app, app->sel_pid, SIGKILL);
}

/* --- Context Menu --- */

static void on_ctx_stop_group(GtkMenuItem *mi, gpointer u) {
    (void)mi;
    TdApp *app = (TdApp *)u;
    confirm_and_signal_group(app, app->sel_group_key, SIGTERM);
}
static void on_ctx_kill_group(GtkMenuItem *mi, gpointer u) {
    (void)mi;
    TdApp *app = (TdApp *)u;
    confirm_and_signal_group(app, app->sel_group_key, SIGKILL);
}
static void on_ctx_pause_group(GtkMenuItem *mi, gpointer u) {
    (void)mi;
    TdApp *app = (TdApp *)u;
    if (!app->current_snap || !app->sel_group_key[0]) return;
    gint idx = find_group_index_by_key(app->current_snap, app->sel_group_key);
    if (idx < 0) return;
    confirm_and_signal_group(app, app->sel_group_key,
                             app->current_snap->groups[idx].is_paused ? SIGCONT : SIGSTOP);
}
static void on_ctx_stop_pid(GtkMenuItem *mi, gpointer u) {
    (void)mi;
    TdApp *app = (TdApp *)u;
    confirm_and_signal_pid(app, app->sel_pid, SIGTERM);
}
static void on_ctx_toggle_expand(GtkMenuItem *mi, gpointer u) {
    (void)mi;
    TdApp *app = (TdApp *)u;
    GtkTreeSelection *sel = gtk_tree_view_get_selection(GTK_TREE_VIEW(app->tree_view));
    GtkTreeModel *model = NULL;
    GtkTreeIter iter;
    if (!gtk_tree_selection_get_selected(sel, &model, &iter)) return;
    GtkTreePath *path = gtk_tree_model_get_path(model, &iter);
    if (gtk_tree_path_get_depth(path) > 1) {
        gtk_tree_path_up(path);
    }
    if (gtk_tree_view_row_expanded(GTK_TREE_VIEW(app->tree_view), path)) {
        gtk_tree_view_collapse_row(GTK_TREE_VIEW(app->tree_view), path);
    } else {
        gtk_tree_view_expand_row(GTK_TREE_VIEW(app->tree_view), path, FALSE);
    }
    gtk_tree_path_free(path);
}
static void on_ctx_copy_cmdline(GtkMenuItem *mi, gpointer u) {
    (void)mi;
    TdApp *app = (TdApp *)u;
    if (!app->current_snap || !app->sel_group_key[0]) return;
    const char *text = NULL;
    if (app->sel_pid > 0) {
        for (size_t i = 0; i < app->current_snap->proc_count; i++) {
            if (app->current_snap->procs[i].pid == app->sel_pid) {
                text = app->current_snap->procs[i].cmdline[0]
                    ? app->current_snap->procs[i].cmdline
                    : app->current_snap->procs[i].comm;
                break;
            }
        }
    } else {
        gint idx = find_group_index_by_key(app->current_snap, app->sel_group_key);
        if (idx >= 0 && app->current_snap->groups[idx].proc_count > 0) {
            const TdProcess *p = &app->current_snap->procs[app->current_snap->groups[idx].member_indices[0]];
            text = p->cmdline[0] ? p->cmdline : p->comm;
        }
    }
    if (text && text[0]) {
        GtkClipboard *cb = gtk_clipboard_get(GDK_SELECTION_CLIPBOARD);
        gtk_clipboard_set_text(cb, text, -1);
        ui_show_toast(app, "Command line copied to clipboard.", false, false, true);
    }
}

static gboolean on_tree_button_press(GtkWidget *widget, GdkEventButton *ev, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    if (ev->type != GDK_BUTTON_PRESS || ev->button != 3) {
        return FALSE;
    }

    GtkTreePath *path = NULL;
    if (!gtk_tree_view_get_path_at_pos(GTK_TREE_VIEW(widget), (gint)ev->x, (gint)ev->y, &path, NULL, NULL, NULL)) {
        return FALSE;
    }
    gtk_tree_selection_select_path(gtk_tree_view_get_selection(GTK_TREE_VIEW(widget)), path);
    gtk_tree_path_free(path);

    if (!app->current_snap || !app->sel_group_key[0]) return TRUE;
    gint idx = find_group_index_by_key(app->current_snap, app->sel_group_key);
    if (idx < 0) return TRUE;
    const TdAppGroup *grp = &app->current_snap->groups[idx];

    GtkWidget *menu = gtk_menu_new();

    if (app->sel_pid > 0) {
        char lbl[64];
        snprintf(lbl, sizeof(lbl), "Stop PID %d (SIGTERM)", (int)app->sel_pid);
        GtkWidget *mp = gtk_menu_item_new_with_label(lbl);
        gtk_widget_set_sensitive(mp, !td_is_forbidden_pid(app->sel_pid, app->self_pid,
                                 app->current_snap->procs, app->current_snap->proc_count));
        g_signal_connect(mp, "activate", G_CALLBACK(on_ctx_stop_pid), app);
        gtk_menu_shell_append(GTK_MENU_SHELL(menu), mp);
        gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());
    }

    GtkWidget *m_stop = gtk_menu_item_new_with_label("Stop Group (SIGTERM)");
    gtk_widget_set_sensitive(m_stop, !grp->is_protected);
    g_signal_connect(m_stop, "activate", G_CALLBACK(on_ctx_stop_group), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), m_stop);

    GtkWidget *m_kill = gtk_menu_item_new_with_label("Force Kill (SIGKILL)");
    gtk_widget_set_sensitive(m_kill, !grp->is_protected);
    g_signal_connect(m_kill, "activate", G_CALLBACK(on_ctx_kill_group), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), m_kill);

    GtkWidget *m_pause = gtk_menu_item_new_with_label(grp->is_paused ? "Resume Group (SIGCONT)" : "Pause Group (SIGSTOP)");
    gtk_widget_set_sensitive(m_pause, !grp->is_protected);
    g_signal_connect(m_pause, "activate", G_CALLBACK(on_ctx_pause_group), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), m_pause);

    gtk_menu_shell_append(GTK_MENU_SHELL(menu), gtk_separator_menu_item_new());

    GtkWidget *m_exp = gtk_menu_item_new_with_label("Expand / Collapse");
    g_signal_connect(m_exp, "activate", G_CALLBACK(on_ctx_toggle_expand), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), m_exp);

    GtkWidget *m_copy = gtk_menu_item_new_with_label("Copy Command Line");
    g_signal_connect(m_copy, "activate", G_CALLBACK(on_ctx_copy_cmdline), app);
    gtk_menu_shell_append(GTK_MENU_SHELL(menu), m_copy);

    gtk_widget_show_all(menu);
    gtk_menu_popup_at_pointer(GTK_MENU(menu), (const GdkEvent *)ev);
    return TRUE;
}

static void on_menu_thresholds(GtkButton *b, gpointer u) {
    (void)b;
    show_thresholds_dialog((TdApp *)u);
}
static void on_menu_shortcuts(GtkButton *b, gpointer u) {
    (void)b;
    show_shortcuts_dialog((TdApp *)u);
}
static void on_menu_about(GtkButton *b, gpointer u) {
    (void)b;
    show_about_dialog((TdApp *)u);
}

static gboolean on_window_key_press(GtkWidget *w, GdkEventKey *ev, gpointer u) {
    TdApp *app = (TdApp *)u;
    bool ctrl = (ev->state & GDK_CONTROL_MASK) != 0;
    GtkWidget *focus_w = gtk_window_get_focus(GTK_WINDOW(w));
    bool search_focused = gtk_widget_has_focus(app->search_entry);
    bool editable_focused = search_focused || (focus_w && GTK_IS_EDITABLE(focus_w));
    bool button_focused = focus_w && GTK_IS_BUTTON(focus_w);

    if (ctrl && (ev->keyval == GDK_KEY_f || ev->keyval == GDK_KEY_F)) {
        gtk_widget_grab_focus(app->search_entry);
        return TRUE;
    }
    if (ctrl && (ev->keyval == GDK_KEY_i || ev->keyval == GDK_KEY_I)) {
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->inspector_btn),
                                     !app->inspector_visible);
        return TRUE;
    }
    if (ctrl && (ev->keyval == GDK_KEY_q || ev->keyval == GDK_KEY_Q)) {
        gtk_main_quit();
        return TRUE;
    }
    if (ev->keyval == GDK_KEY_Escape) {
        if (search_focused || app->search_query[0]) {
            gtk_entry_set_text(GTK_ENTRY(app->search_entry), "");
            app->search_query[0] = '\0';
            gtk_widget_grab_focus(app->tree_view);
            return TRUE;
        }
    }
    if (ev->keyval == GDK_KEY_F5) {
        request_immediate_sample(app);
        return TRUE;
    }
    if (!editable_focused && !button_focused && ev->keyval == GDK_KEY_space && !ctrl) {
        gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->pause_btn),
                                     !gtk_toggle_button_get_active(GTK_TOGGLE_BUTTON(app->pause_btn)));
        return TRUE;
    }
    if (!editable_focused && !button_focused && ev->keyval == GDK_KEY_Delete && !ctrl) {
        if (app->sel_group_key[0] != '\0') {
            confirm_and_signal_group(app, app->sel_group_key, SIGTERM);
            return TRUE;
        }
    }
    if (!editable_focused && ev->keyval == GDK_KEY_question) {
        show_shortcuts_dialog(app);
        return TRUE;
    }
    return FALSE;
}

static void on_paned_size_allocate(GtkWidget *paned, GtkAllocation *alloc, gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    if (!app->paned_initialized && alloc->width > 400) {
        int left = (int)((double)alloc->width * 0.67);
        int max_left = alloc->width - 340;
        if (left > max_left) left = max_left;
        if (left < 420) left = 420;
        gtk_paned_set_position(GTK_PANED(paned), left);
        app->paned_initialized = true;
    }
}

/* --- Build UI --- */

static GtkWidget *make_ledger_cell(const char *label,
                                   bool has_bottom_sep,
                                   bool has_left_sep,
                                   GtkWidget **out_val,
                                   GtkWidget **out_sub) {
    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 1);
    GtkStyleContext *ctx = gtk_widget_get_style_context(box);
    gtk_style_context_add_class(ctx, "td-ledger-cell");
    if (has_bottom_sep) {
        gtk_style_context_add_class(ctx, "td-ledger-row-sep");
    }
    if (has_left_sep) {
        gtk_style_context_add_class(ctx, "td-ledger-col-sep");
    }

    GtkWidget *lbl = gtk_label_new(label);
    gtk_label_set_xalign(GTK_LABEL(lbl), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(lbl), "td-stat-label");
    gtk_box_pack_start(GTK_BOX(box), lbl, FALSE, FALSE, 0);

    GtkWidget *val = gtk_label_new("—");
    gtk_label_set_xalign(GTK_LABEL(val), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(val), PANGO_ELLIPSIZE_END);
    gtk_style_context_add_class(gtk_widget_get_style_context(val), "td-stat-val");
    gtk_box_pack_start(GTK_BOX(box), val, FALSE, FALSE, 0);

    GtkWidget *sub = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(sub), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(sub), PANGO_ELLIPSIZE_END);
    gtk_style_context_add_class(gtk_widget_get_style_context(sub), "td-stat-sub");
    gtk_box_pack_start(GTK_BOX(box), sub, FALSE, FALSE, 0);

    *out_val = val;
    *out_sub = sub;
    return box;
}

static GtkWidget *make_popover_menu(TdApp *app) {
    GtkWidget *pop = gtk_popover_new(app->menu_btn);
    gtk_style_context_add_class(gtk_widget_get_style_context(pop), "td-popover");

    GtkWidget *box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    gtk_widget_set_size_request(box, 210, -1);

    GtkWidget *hdr = gtk_label_new("APPEARANCE");
    gtk_label_set_xalign(GTK_LABEL(hdr), 0.0f);
    gtk_widget_set_margin_start(hdr, 10);
    gtk_widget_set_margin_top(hdr, 4);
    gtk_widget_set_margin_bottom(hdr, 2);
    gtk_style_context_add_class(gtk_widget_get_style_context(hdr), "td-section-label");
    gtk_box_pack_start(GTK_BOX(box), hdr, FALSE, FALSE, 0);

    app->theme_sys_btn = gtk_radio_button_new_with_label(NULL, "System Default");
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(app->theme_sys_btn), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->theme_sys_btn), "td-menu-item");
    gtk_widget_set_halign(app->theme_sys_btn, GTK_ALIGN_FILL);

    app->theme_light_btn = gtk_radio_button_new_with_label_from_widget(
        GTK_RADIO_BUTTON(app->theme_sys_btn), "Light");
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(app->theme_light_btn), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->theme_light_btn), "td-menu-item");

    app->theme_dark_btn = gtk_radio_button_new_with_label_from_widget(
        GTK_RADIO_BUTTON(app->theme_sys_btn), "Dark");
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(app->theme_dark_btn), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->theme_dark_btn), "td-menu-item");

    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->theme_sys_btn), app->theme_mode == TD_THEME_SYSTEM);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->theme_light_btn), app->theme_mode == TD_THEME_LIGHT);
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->theme_dark_btn), app->theme_mode == TD_THEME_DARK);

    g_signal_connect(app->theme_sys_btn, "toggled", G_CALLBACK(on_theme_btn_toggled), app);
    g_signal_connect(app->theme_light_btn, "toggled", G_CALLBACK(on_theme_btn_toggled), app);
    g_signal_connect(app->theme_dark_btn, "toggled", G_CALLBACK(on_theme_btn_toggled), app);

    gtk_box_pack_start(GTK_BOX(box), app->theme_sys_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), app->theme_light_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(box), app->theme_dark_btn, FALSE, FALSE, 0);

    GtkWidget *sep1 = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_style_context_add_class(gtk_widget_get_style_context(sep1), "td-sep");
    gtk_box_pack_start(GTK_BOX(box), sep1, FALSE, FALSE, 2);

    GtkWidget *b_thr = gtk_button_new_with_label("Warning Thresholds…");
    gtk_button_set_relief(GTK_BUTTON(b_thr), GTK_RELIEF_NONE);
    gtk_style_context_add_class(gtk_widget_get_style_context(b_thr), "td-menu-item");
    g_signal_connect(b_thr, "clicked", G_CALLBACK(on_menu_thresholds), app);
    gtk_box_pack_start(GTK_BOX(box), b_thr, FALSE, FALSE, 0);

    GtkWidget *b_keys = gtk_button_new_with_label("Keyboard Shortcuts");
    gtk_button_set_relief(GTK_BUTTON(b_keys), GTK_RELIEF_NONE);
    gtk_style_context_add_class(gtk_widget_get_style_context(b_keys), "td-menu-item");
    g_signal_connect(b_keys, "clicked", G_CALLBACK(on_menu_shortcuts), app);
    gtk_box_pack_start(GTK_BOX(box), b_keys, FALSE, FALSE, 0);

    GtkWidget *sep2 = gtk_separator_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_style_context_add_class(gtk_widget_get_style_context(sep2), "td-sep");
    gtk_box_pack_start(GTK_BOX(box), sep2, FALSE, FALSE, 2);

    GtkWidget *b_abt = gtk_button_new_with_label("About TaskDetective");
    gtk_button_set_relief(GTK_BUTTON(b_abt), GTK_RELIEF_NONE);
    gtk_style_context_add_class(gtk_widget_get_style_context(b_abt), "td-menu-item");
    g_signal_connect(b_abt, "clicked", G_CALLBACK(on_menu_about), app);
    gtk_box_pack_start(GTK_BOX(box), b_abt, FALSE, FALSE, 0);

    /* Align button labels left */
    GtkWidget *align_list[] = {
        app->theme_sys_btn, app->theme_light_btn, app->theme_dark_btn,
        b_thr, b_keys, b_abt
    };
    for (size_t i = 0; i < G_N_ELEMENTS(align_list); i++) {
        GtkWidget *child = gtk_bin_get_child(GTK_BIN(align_list[i]));
        if (GTK_IS_LABEL(child)) {
            gtk_label_set_xalign(GTK_LABEL(child), 0.0f);
        }
    }

    gtk_widget_show_all(box);
    gtk_container_add(GTK_CONTAINER(pop), box);
    return pop;
}

static void build_window(TdApp *app) {
    app->window = gtk_window_new(GTK_WINDOW_TOPLEVEL);
    gtk_window_set_title(GTK_WINDOW(app->window), "TaskDetective");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->window), "td-window");

    int win_w = app->opts.screenshot_width > 0 ? app->opts.screenshot_width : 1280;
    int win_h = app->opts.screenshot_height > 0 ? app->opts.screenshot_height : 820;
    gtk_window_set_default_size(GTK_WINDOW(app->window), win_w, win_h);
    gtk_window_set_position(GTK_WINDOW(app->window), GTK_WIN_POS_CENTER);

    if (app->app_icon_path) {
        GdkPixbuf *win_icon = gdk_pixbuf_new_from_file_at_size(app->app_icon_path, 64, 64, NULL);
        if (win_icon) {
            gtk_window_set_icon(GTK_WINDOW(app->window), win_icon);
            g_object_unref(win_icon);
        }
    }

    /* HeaderBar */
    app->header = gtk_header_bar_new();
    gtk_header_bar_set_show_close_button(GTK_HEADER_BAR(app->header), TRUE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->header), "td-headerbar");
    gtk_window_set_titlebar(GTK_WINDOW(app->window), app->header);

    /* Left: brand identity + subtle separator + segmented filter */
    GtkWidget *brand_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 7);
    gtk_widget_set_valign(brand_box, GTK_ALIGN_CENTER);
    GdkPixbuf *brand_pb = NULL;
    if (app->app_icon_path) {
        brand_pb = gdk_pixbuf_new_from_file_at_size(app->app_icon_path, 20, 20, NULL);
    }
    if (!brand_pb) {
        GtkIconTheme *it = gtk_icon_theme_get_default();
        if (it) {
            brand_pb = gtk_icon_theme_load_icon(it, "task-detective", 20,
                                                GTK_ICON_LOOKUP_FORCE_SIZE, NULL);
            if (!brand_pb) {
                brand_pb = gtk_icon_theme_load_icon(it, "utilities-system-monitor-symbolic", 20,
                                                    GTK_ICON_LOOKUP_FORCE_SIZE, NULL);
            }
        }
    }
    GtkWidget *brand_img = brand_pb
        ? gtk_image_new_from_pixbuf(brand_pb)
        : gtk_image_new_from_icon_name("utilities-system-monitor-symbolic", GTK_ICON_SIZE_BUTTON);
    if (brand_pb) g_object_unref(brand_pb);
    gtk_widget_set_valign(brand_img, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(brand_box), brand_img, FALSE, FALSE, 0);

    GtkWidget *brand_lbl = gtk_label_new("TaskDetective");
    gtk_style_context_add_class(gtk_widget_get_style_context(brand_lbl), "td-brand-title");
    gtk_widget_set_valign(brand_lbl, GTK_ALIGN_CENTER);
    gtk_box_pack_start(GTK_BOX(brand_box), brand_lbl, FALSE, FALSE, 0);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(app->header), brand_box);

    GtkWidget *brand_sep = gtk_separator_new(GTK_ORIENTATION_VERTICAL);
    gtk_style_context_add_class(gtk_widget_get_style_context(brand_sep), "td-brand-sep");
    gtk_header_bar_pack_start(GTK_HEADER_BAR(app->header), brand_sep);

    GtkWidget *seg = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 0);
    gtk_widget_set_valign(seg, GTK_ALIGN_CENTER);
    gtk_style_context_add_class(gtk_widget_get_style_context(seg), "linked");
    gtk_style_context_add_class(gtk_widget_get_style_context(seg), "td-segmented");

    app->filter_apps_btn = gtk_radio_button_new_with_label(NULL, "Apps");
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(app->filter_apps_btn), FALSE);
    app->filter_bg_btn = gtk_radio_button_new_with_label_from_widget(
        GTK_RADIO_BUTTON(app->filter_apps_btn), "Background");
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(app->filter_bg_btn), FALSE);
    app->filter_all_btn = gtk_radio_button_new_with_label_from_widget(
        GTK_RADIO_BUTTON(app->filter_apps_btn), "All");
    gtk_toggle_button_set_mode(GTK_TOGGLE_BUTTON(app->filter_all_btn), FALSE);

    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->filter_apps_btn), TRUE);
    g_signal_connect(app->filter_apps_btn, "toggled", G_CALLBACK(on_filter_toggled), app);
    g_signal_connect(app->filter_bg_btn, "toggled", G_CALLBACK(on_filter_toggled), app);
    g_signal_connect(app->filter_all_btn, "toggled", G_CALLBACK(on_filter_toggled), app);

    gtk_box_pack_start(GTK_BOX(seg), app->filter_apps_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seg), app->filter_bg_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(seg), app->filter_all_btn, FALSE, FALSE, 0);
    gtk_header_bar_pack_start(GTK_HEADER_BAR(app->header), seg);

    /* Center: Search entry */
    app->search_entry = gtk_search_entry_new();
    gtk_entry_set_placeholder_text(GTK_ENTRY(app->search_entry), "Filter apps, commands, or PID…");
    gtk_widget_set_size_request(app->search_entry, 290, -1);
    g_signal_connect(app->search_entry, "search-changed", G_CALLBACK(on_search_changed), app);
    gtk_header_bar_set_custom_title(GTK_HEADER_BAR(app->header), app->search_entry);

    /* Right: Menu, Inspector, Pause */
    app->menu_btn = gtk_menu_button_new();
    gtk_button_set_image(GTK_BUTTON(app->menu_btn),
                         gtk_image_new_from_icon_name("open-menu-symbolic", GTK_ICON_SIZE_BUTTON));
    gtk_widget_set_tooltip_text(app->menu_btn, "Menu");
    app->menu_popover = make_popover_menu(app);
    gtk_menu_button_set_popover(GTK_MENU_BUTTON(app->menu_btn), app->menu_popover);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(app->header), app->menu_btn);

    app->inspector_btn = gtk_toggle_button_new();
    gtk_button_set_image(GTK_BUTTON(app->inspector_btn),
                         gtk_image_new_from_icon_name("sidebar-show-right-symbolic", GTK_ICON_SIZE_BUTTON));
    if (!gtk_icon_theme_has_icon(gtk_icon_theme_get_default(), "sidebar-show-right-symbolic")) {
        gtk_button_set_image(GTK_BUTTON(app->inspector_btn),
                             gtk_image_new_from_icon_name("dialog-information-symbolic", GTK_ICON_SIZE_BUTTON));
    }
    gtk_widget_set_tooltip_text(app->inspector_btn, "Toggle Inspector (Ctrl+I)");
    gtk_toggle_button_set_active(GTK_TOGGLE_BUTTON(app->inspector_btn), TRUE);
    g_signal_connect(app->inspector_btn, "toggled", G_CALLBACK(on_inspector_toggled), app);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(app->header), app->inspector_btn);

    app->pause_btn = gtk_toggle_button_new();
    gtk_button_set_image(GTK_BUTTON(app->pause_btn),
                         gtk_image_new_from_icon_name("media-playback-pause-symbolic", GTK_ICON_SIZE_BUTTON));
    gtk_widget_set_tooltip_text(app->pause_btn, "Pause live updates (Space)");
    g_signal_connect(app->pause_btn, "toggled", G_CALLBACK(on_pause_toggled), app);
    gtk_header_bar_pack_end(GTK_HEADER_BAR(app->header), app->pause_btn);

    /* Root vertical layout */
    GtkWidget *root = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(app->window), root);

    /* Compact hardware strip */
    app->hw_strip = td_hw_strip_new(&app->pal, on_meter_clicked, app);
    gtk_box_pack_start(GTK_BOX(root), td_hw_strip_widget(app->hw_strip), FALSE, FALSE, 0);

    /* Warning banners stack */
    app->warnings_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->warnings_box), "td-warnings-box");
    gtk_box_pack_start(GTK_BOX(root), app->warnings_box, FALSE, FALSE, 0);

    /* Main Paned split */
    app->paned = gtk_paned_new(GTK_ORIENTATION_HORIZONTAL);
    gtk_box_pack_start(GTK_BOX(root), app->paned, TRUE, TRUE, 0);
    g_signal_connect(app->paned, "size-allocate", G_CALLBACK(on_paned_size_allocate), app);

    /* Left: Overlay(ScrolledWindow(TreeView), EmptyState) */
    GtkWidget *left_overlay = gtk_overlay_new();
    app->tree_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(app->tree_scroll),
                                   GTK_POLICY_AUTOMATIC, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(app->tree_scroll), FALSE);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(app->tree_scroll), FALSE);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->tree_scroll), "td-tree-scroll");

    app->tree_store = gtk_tree_store_new(
        NUM_COLS,
        GDK_TYPE_PIXBUF, /* COL_PIXBUF */
        G_TYPE_STRING,   /* COL_NAME_MARKUP */
        G_TYPE_STRING,   /* COL_PROCS_TEXT */
        G_TYPE_DOUBLE,   /* COL_CPU_VAL */
        G_TYPE_STRING,   /* COL_CPU_TEXT */
        G_TYPE_UINT64,   /* COL_MEM_VAL */
        G_TYPE_STRING,   /* COL_MEM_TEXT */
        G_TYPE_INT,      /* COL_MEM_PCT */
        G_TYPE_STRING,   /* COL_STATE_TEXT */
        G_TYPE_STRING,   /* COL_STATE_COLOR */
        G_TYPE_STRING,   /* COL_GROUP_KEY */
        G_TYPE_BOOLEAN,  /* COL_IS_GROUP */
        G_TYPE_INT,      /* COL_PID */
        G_TYPE_INT,      /* COL_PROCS_SORT */
        G_TYPE_STRING,   /* COL_NAME_SORT */
        G_TYPE_BOOLEAN,  /* COL_SHOW_MEM_BAR */
        G_TYPE_STRING    /* COL_TOOLTIP */
    );

    app->tree_view = gtk_tree_view_new_with_model(GTK_TREE_MODEL(app->tree_store));
    gtk_style_context_add_class(gtk_widget_get_style_context(app->tree_view), "td-tree");
    gtk_tree_view_set_headers_visible(GTK_TREE_VIEW(app->tree_view), TRUE);
    gtk_tree_view_set_enable_search(GTK_TREE_VIEW(app->tree_view), FALSE);
    gtk_tree_view_set_tooltip_column(GTK_TREE_VIEW(app->tree_view), COL_TOOLTIP);
    gtk_tree_view_set_show_expanders(GTK_TREE_VIEW(app->tree_view), TRUE);

    /* Column 1: Name */
    app->col_name = gtk_tree_view_column_new();
    gtk_tree_view_column_set_title(app->col_name, "APPLICATION / PROCESS");
    gtk_tree_view_column_set_expand(app->col_name, TRUE);
    gtk_tree_view_column_set_resizable(app->col_name, TRUE);
    gtk_tree_view_column_set_clickable(app->col_name, TRUE);
    gtk_tree_view_column_set_min_width(app->col_name, 220);

    GtkCellRenderer *r_ico = gtk_cell_renderer_pixbuf_new();
    g_object_set(r_ico, "xpad", 6, "ypad", 4, NULL);
    gtk_tree_view_column_pack_start(app->col_name, r_ico, FALSE);
    gtk_tree_view_column_add_attribute(app->col_name, r_ico, "pixbuf", COL_PIXBUF);
    gtk_tree_view_column_add_attribute(app->col_name, r_ico, "visible", COL_IS_GROUP);

    GtkCellRenderer *r_name = gtk_cell_renderer_text_new();
    g_object_set(r_name, "ellipsize", PANGO_ELLIPSIZE_END, "ypad", 5, "xpad", 4, NULL);
    gtk_tree_view_column_pack_start(app->col_name, r_name, TRUE);
    gtk_tree_view_column_add_attribute(app->col_name, r_name, "markup", COL_NAME_MARKUP);
    gtk_tree_view_append_column(GTK_TREE_VIEW(app->tree_view), app->col_name);
    g_signal_connect(app->col_name, "clicked", G_CALLBACK(on_col_header_clicked), app);

    /* Column 2: Processes / PID */
    app->col_procs = gtk_tree_view_column_new();
    gtk_tree_view_column_set_title(app->col_procs, "PROCS / PID");
    gtk_tree_view_column_set_clickable(app->col_procs, TRUE);
    gtk_tree_view_column_set_min_width(app->col_procs, 88);
    gtk_tree_view_column_set_alignment(app->col_procs, 1.0f);
    GtkCellRenderer *r_procs = gtk_cell_renderer_text_new();
    g_object_set(r_procs, "xalign", 1.0f, "xpad", 10, NULL);
    gtk_tree_view_column_pack_start(app->col_procs, r_procs, TRUE);
    gtk_tree_view_column_add_attribute(app->col_procs, r_procs, "text", COL_PROCS_TEXT);
    gtk_tree_view_append_column(GTK_TREE_VIEW(app->tree_view), app->col_procs);
    g_signal_connect(app->col_procs, "clicked", G_CALLBACK(on_col_header_clicked), app);

    /* Column 3: CPU */
    app->col_cpu = gtk_tree_view_column_new();
    gtk_tree_view_column_set_title(app->col_cpu, "CPU");
    gtk_tree_view_column_set_clickable(app->col_cpu, TRUE);
    gtk_tree_view_column_set_min_width(app->col_cpu, 76);
    gtk_tree_view_column_set_alignment(app->col_cpu, 1.0f);
    GtkCellRenderer *r_cpu = gtk_cell_renderer_text_new();
    g_object_set(r_cpu, "xalign", 1.0f, "xpad", 10, "weight", PANGO_WEIGHT_SEMIBOLD, NULL);
    gtk_tree_view_column_pack_start(app->col_cpu, r_cpu, TRUE);
    gtk_tree_view_column_add_attribute(app->col_cpu, r_cpu, "text", COL_CPU_TEXT);
    gtk_tree_view_append_column(GTK_TREE_VIEW(app->tree_view), app->col_cpu);
    g_signal_connect(app->col_cpu, "clicked", G_CALLBACK(on_col_header_clicked), app);

    /* Column 4: Memory (formatted value + clean horizontal inline bar) */
    app->col_mem = gtk_tree_view_column_new();
    gtk_tree_view_column_set_title(app->col_mem, "MEMORY");
    gtk_tree_view_column_set_clickable(app->col_mem, TRUE);
    gtk_tree_view_column_set_min_width(app->col_mem, 162);
    gtk_tree_view_column_set_alignment(app->col_mem, 1.0f);

    GtkCellRenderer *r_mbar = gtk_cell_renderer_progress_new();
    g_object_set(r_mbar, "text", "", "width", 48, "height", 8,
                 "xalign", 0.5f, "yalign", 0.5f, "xpad", 6, "ypad", 16, NULL);
    gtk_tree_view_column_pack_start(app->col_mem, r_mbar, FALSE);
    gtk_tree_view_column_add_attribute(app->col_mem, r_mbar, "value", COL_MEM_PCT);
    gtk_tree_view_column_add_attribute(app->col_mem, r_mbar, "visible", COL_SHOW_MEM_BAR);

    GtkCellRenderer *r_mem = gtk_cell_renderer_text_new();
    g_object_set(r_mem, "xalign", 1.0f, "xpad", 10, "weight", PANGO_WEIGHT_SEMIBOLD, NULL);
    gtk_tree_view_column_pack_start(app->col_mem, r_mem, TRUE);
    gtk_tree_view_column_add_attribute(app->col_mem, r_mem, "text", COL_MEM_TEXT);
    gtk_tree_view_append_column(GTK_TREE_VIEW(app->tree_view), app->col_mem);
    g_signal_connect(app->col_mem, "clicked", G_CALLBACK(on_col_header_clicked), app);

    /* Column 5: State */
    app->col_state = gtk_tree_view_column_new();
    gtk_tree_view_column_set_title(app->col_state, "STATE");
    gtk_tree_view_column_set_min_width(app->col_state, 86);
    GtkCellRenderer *r_state = gtk_cell_renderer_text_new();
    g_object_set(r_state, "xpad", 10, "weight", PANGO_WEIGHT_SEMIBOLD, NULL);
    gtk_tree_view_column_pack_start(app->col_state, r_state, TRUE);
    gtk_tree_view_column_add_attribute(app->col_state, r_state, "text", COL_STATE_TEXT);
    gtk_tree_view_column_add_attribute(app->col_state, r_state, "foreground", COL_STATE_COLOR);
    gtk_tree_view_append_column(GTK_TREE_VIEW(app->tree_view), app->col_state);

    app->sel_changed_id = g_signal_connect(
        gtk_tree_view_get_selection(GTK_TREE_VIEW(app->tree_view)),
        "changed", G_CALLBACK(on_selection_changed), app);
    g_signal_connect(app->tree_view, "button-press-event",
                     G_CALLBACK(on_tree_button_press), app);

    gtk_container_add(GTK_CONTAINER(app->tree_scroll), app->tree_view);
    gtk_container_add(GTK_CONTAINER(left_overlay), app->tree_scroll);

    /* Empty search state overlay */
    app->empty_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->empty_box), "td-empty-state");
    gtk_widget_set_halign(app->empty_box, GTK_ALIGN_CENTER);
    gtk_widget_set_valign(app->empty_box, GTK_ALIGN_CENTER);
    GtkWidget *empty_lbl = gtk_label_new("No matching apps or processes");
    gtk_style_context_add_class(gtk_widget_get_style_context(empty_lbl), "td-inspector-title");
    GtkWidget *clear_btn = gtk_button_new_with_label("Clear Filter");
    gtk_style_context_add_class(gtk_widget_get_style_context(clear_btn), "td-btn");
    gtk_widget_set_halign(clear_btn, GTK_ALIGN_CENTER);
    g_signal_connect(clear_btn, "clicked", G_CALLBACK(on_clear_filter_clicked), app);
    gtk_box_pack_start(GTK_BOX(app->empty_box), empty_lbl, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->empty_box), clear_btn, FALSE, FALSE, 0);
    gtk_overlay_add_overlay(GTK_OVERLAY(left_overlay), app->empty_box);

    gtk_paned_pack1(GTK_PANED(app->paned), left_overlay, TRUE, FALSE);

    /* Right: Inspector Drawer */
    app->inspector_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(app->inspector_scroll),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(app->inspector_scroll), FALSE);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(app->inspector_scroll), FALSE);
    gtk_widget_set_size_request(app->inspector_scroll, 330, -1);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->inspector_scroll), "td-inspector");

    GtkWidget *insp_outer = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_set_border_width(GTK_CONTAINER(insp_outer), 11);
    gtk_container_add(GTK_CONTAINER(app->inspector_scroll), insp_outer);

    app->insp_empty = gtk_label_new("Select an app group or process to inspect.");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_empty), "td-muted");
    gtk_label_set_line_wrap(GTK_LABEL(app->insp_empty), TRUE);
    gtk_widget_set_margin_top(app->insp_empty, 40);
    gtk_box_pack_start(GTK_BOX(insp_outer), app->insp_empty, FALSE, FALSE, 0);

    app->insp_content = gtk_box_new(GTK_ORIENTATION_VERTICAL, 8);
    gtk_box_pack_start(GTK_BOX(insp_outer), app->insp_content, TRUE, TRUE, 0);

    /* Inspector Header */
    GtkWidget *ihdr = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    app->insp_icon = gtk_image_new();
    gtk_widget_set_size_request(app->insp_icon, 36, 36);
    gtk_box_pack_start(GTK_BOX(ihdr), app->insp_icon, FALSE, FALSE, 0);

    GtkWidget *itit_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 2);
    app->insp_title = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->insp_title), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(app->insp_title), PANGO_ELLIPSIZE_END);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_title), "td-inspector-title");
    gtk_box_pack_start(GTK_BOX(itit_box), app->insp_title, FALSE, FALSE, 0);

    GtkWidget *isub_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->insp_subtitle = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->insp_subtitle), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_subtitle), "td-inspector-sub");
    gtk_box_pack_start(GTK_BOX(isub_row), app->insp_subtitle, FALSE, FALSE, 0);

    app->insp_prot_badge = gtk_label_new("PROTECTED");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_prot_badge), "td-protected-tag");
    gtk_box_pack_start(GTK_BOX(isub_row), app->insp_prot_badge, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(itit_box), isub_row, FALSE, FALSE, 0);

    gtk_box_pack_start(GTK_BOX(ihdr), itit_box, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(app->insp_content), ihdr, FALSE, FALSE, 0);

    /* Clue box */
    GtkWidget *clue_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 3);
    gtk_style_context_add_class(gtk_widget_get_style_context(clue_box), "td-clue-box");
    GtkWidget *clue_hdr = gtk_label_new("WHY GROUPED");
    gtk_label_set_xalign(GTK_LABEL(clue_hdr), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(clue_hdr), "td-section-label");
    gtk_box_pack_start(GTK_BOX(clue_box), clue_hdr, FALSE, FALSE, 0);

    app->insp_clue_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->insp_clue_label), 0.0f);
    gtk_label_set_line_wrap(GTK_LABEL(app->insp_clue_label), TRUE);
    gtk_box_pack_start(GTK_BOX(clue_box), app->insp_clue_label, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->insp_content), clue_box, FALSE, FALSE, 0);

    /* Action buttons row */
    GtkWidget *act_row = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->insp_stop_btn = gtk_button_new_with_label("Stop App");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_stop_btn), "td-destructive-primary");
    g_signal_connect(app->insp_stop_btn, "clicked", G_CALLBACK(on_insp_stop_clicked), app);

    app->insp_pause_btn = gtk_button_new_with_label("Pause");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_pause_btn), "td-btn");
    g_signal_connect(app->insp_pause_btn, "clicked", G_CALLBACK(on_insp_pause_clicked), app);

    app->insp_kill_btn = gtk_button_new_with_label("Force Kill");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_kill_btn), "td-destructive-secondary");
    g_signal_connect(app->insp_kill_btn, "clicked", G_CALLBACK(on_insp_kill_clicked), app);

    gtk_box_pack_start(GTK_BOX(act_row), app->insp_stop_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(act_row), app->insp_pause_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(act_row), app->insp_kill_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->insp_content), act_row, FALSE, FALSE, 0);

    /* Child PID action row */
    app->insp_child_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 6);
    app->insp_child_stop_btn = gtk_button_new_with_label("Stop PID");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_child_stop_btn), "td-btn");
    g_signal_connect(app->insp_child_stop_btn, "clicked", G_CALLBACK(on_insp_child_stop_clicked), app);
    app->insp_child_kill_btn = gtk_button_new_with_label("Kill PID");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->insp_child_kill_btn), "td-destructive-secondary");
    g_signal_connect(app->insp_child_kill_btn, "clicked", G_CALLBACK(on_insp_child_kill_clicked), app);
    gtk_box_pack_start(GTK_BOX(app->insp_child_box), app->insp_child_stop_btn, TRUE, TRUE, 0);
    gtk_box_pack_start(GTK_BOX(app->insp_child_box), app->insp_child_kill_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->insp_content), app->insp_child_box, FALSE, FALSE, 0);

    /* Group 60s chart */
    GtkWidget *chart_hdr = gtk_label_new("60-SECOND HISTORY");
    gtk_label_set_xalign(GTK_LABEL(chart_hdr), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(chart_hdr), "td-section-label");
    gtk_box_pack_start(GTK_BOX(app->insp_content), chart_hdr, FALSE, FALSE, 0);

    app->group_chart = td_group_chart_new(&app->pal);
    gtk_box_pack_start(GTK_BOX(app->insp_content), td_group_chart_widget(app->group_chart), FALSE, FALSE, 0);

    /* Hairline-divided telemetry ledger (2x3) */
    GtkWidget *ledger = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_style_context_add_class(gtk_widget_get_style_context(ledger), "td-stat-ledger");

    GtkWidget *sgrid = gtk_grid_new();
    gtk_grid_set_row_spacing(GTK_GRID(sgrid), 0);
    gtk_grid_set_column_spacing(GTK_GRID(sgrid), 0);
    gtk_grid_set_column_homogeneous(GTK_GRID(sgrid), TRUE);

    gtk_grid_attach(GTK_GRID(sgrid), make_ledger_cell("CPU", true, false, &app->stat_cpu_val, &app->stat_cpu_sub), 0, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(sgrid), make_ledger_cell("MEMORY", true, true, &app->stat_mem_val, &app->stat_mem_sub), 1, 0, 1, 1);
    gtk_grid_attach(GTK_GRID(sgrid), make_ledger_cell("DISK I/O", true, false, &app->stat_disk_val, &app->stat_disk_sub), 0, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(sgrid), make_ledger_cell("THREADS", true, true, &app->stat_threads_val, &app->stat_threads_sub), 1, 1, 1, 1);
    gtk_grid_attach(GTK_GRID(sgrid), make_ledger_cell("PROCESSES", false, false, &app->stat_procs_val, &app->stat_procs_sub), 0, 2, 1, 1);
    gtk_grid_attach(GTK_GRID(sgrid), make_ledger_cell("STATUS", false, true, &app->stat_state_val, &app->stat_state_sub), 1, 2, 1, 1);
    gtk_box_pack_start(GTK_BOX(ledger), sgrid, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(app->insp_content), ledger, FALSE, FALSE, 0);

    /* Processes & Commands list */
    GtkWidget *phdr = gtk_label_new("PROCESSES & COMMANDS");
    gtk_label_set_xalign(GTK_LABEL(phdr), 0.0f);
    gtk_style_context_add_class(gtk_widget_get_style_context(phdr), "td-section-label");
    gtk_box_pack_start(GTK_BOX(app->insp_content), phdr, FALSE, FALSE, 0);

    app->insp_procs_scroll = gtk_scrolled_window_new(NULL, NULL);
    gtk_scrolled_window_set_policy(GTK_SCROLLED_WINDOW(app->insp_procs_scroll),
                                   GTK_POLICY_NEVER, GTK_POLICY_AUTOMATIC);
    gtk_scrolled_window_set_propagate_natural_width(GTK_SCROLLED_WINDOW(app->insp_procs_scroll), FALSE);
    gtk_scrolled_window_set_propagate_natural_height(GTK_SCROLLED_WINDOW(app->insp_procs_scroll), FALSE);
    gtk_widget_set_size_request(app->insp_procs_scroll, -1, 140);
    app->insp_procs_box = gtk_box_new(GTK_ORIENTATION_VERTICAL, 0);
    gtk_container_add(GTK_CONTAINER(app->insp_procs_scroll), app->insp_procs_box);
    gtk_box_pack_start(GTK_BOX(app->insp_content), app->insp_procs_scroll, TRUE, TRUE, 0);

    gtk_paned_pack2(GTK_PANED(app->paned), app->inspector_scroll, FALSE, FALSE);

    /* Toast / Stop Feedback bar */
    app->toast_box = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 10);
    gtk_style_context_add_class(gtk_widget_get_style_context(app->toast_box), "td-toast");
    app->toast_label = gtk_label_new("");
    gtk_label_set_xalign(GTK_LABEL(app->toast_label), 0.0f);
    gtk_label_set_ellipsize(GTK_LABEL(app->toast_label), PANGO_ELLIPSIZE_END);
    gtk_box_pack_start(GTK_BOX(app->toast_box), app->toast_label, TRUE, TRUE, 0);

    app->toast_force_btn = gtk_button_new_with_label("Force Kill Remaining");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->toast_force_btn), "td-destructive-primary");
    g_signal_connect(app->toast_force_btn, "clicked", G_CALLBACK(on_toast_force_kill_clicked), app);
    gtk_box_pack_start(GTK_BOX(app->toast_box), app->toast_force_btn, FALSE, FALSE, 0);

    app->toast_close_btn = gtk_button_new_with_label("Dismiss");
    gtk_style_context_add_class(gtk_widget_get_style_context(app->toast_close_btn), "td-btn");
    g_signal_connect(app->toast_close_btn, "clicked", G_CALLBACK(on_toast_close_clicked), app);
    gtk_box_pack_start(GTK_BOX(app->toast_box), app->toast_close_btn, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), app->toast_box, FALSE, FALSE, 0);

    /* Quiet 1-line status bar */
    GtkWidget *sbar = gtk_box_new(GTK_ORIENTATION_HORIZONTAL, 12);
    gtk_style_context_add_class(gtk_widget_get_style_context(sbar), "td-statusbar");
    app->status_left = gtk_label_new("Sampling processes…");
    gtk_label_set_xalign(GTK_LABEL(app->status_left), 0.0f);
    app->status_right = gtk_label_new("Live 1.5s  ·  Ctrl+F Search  ·  Ctrl+I Inspector  ·  ? Shortcuts");
    gtk_label_set_xalign(GTK_LABEL(app->status_right), 1.0f);
    gtk_box_pack_start(GTK_BOX(sbar), app->status_left, FALSE, FALSE, 0);
    gtk_box_pack_end(GTK_BOX(sbar), app->status_right, FALSE, FALSE, 0);
    gtk_box_pack_start(GTK_BOX(root), sbar, FALSE, FALSE, 0);

    g_signal_connect(app->window, "destroy", G_CALLBACK(gtk_main_quit), NULL);
    g_signal_connect(app->window, "key-press-event", G_CALLBACK(on_window_key_press), app);

    gtk_widget_show_all(app->window);
    /* Restore conditional hidden state after show_all */
    gtk_widget_hide(app->warnings_box);
    gtk_widget_hide(app->toast_box);
    gtk_widget_hide(app->empty_box);
    gtk_widget_hide(app->insp_child_box);
    gtk_widget_hide(app->insp_content);
    ui_update_sort_indicators(app);
}

/* --- Screenshot Mode --- */

static void pump_gtk_events(void) {
    while (gtk_events_pending()) {
        gtk_main_iteration();
    }
}

static gboolean on_screenshot_capture(gpointer user_data) {
    TdApp *app = (TdApp *)user_data;
    pump_gtk_events();

    int w = gtk_widget_get_allocated_width(app->window);
    int h = gtk_widget_get_allocated_height(app->window);
    if (w <= 0) w = app->opts.screenshot_width > 0 ? app->opts.screenshot_width : 1280;
    if (h <= 0) h = app->opts.screenshot_height > 0 ? app->opts.screenshot_height : 820;

    cairo_surface_t *surf = cairo_image_surface_create(CAIRO_FORMAT_ARGB32, w, h);
    cairo_status_t st = cairo_surface_status(surf);
    if (st != CAIRO_STATUS_SUCCESS) {
        fprintf(stderr, "Error: cairo surface creation failed: %s\n", cairo_status_to_string(st));
        cairo_surface_destroy(surf);
        app->exit_code = 1;
        gtk_main_quit();
        return G_SOURCE_REMOVE;
    }

    cairo_t *cr = cairo_create(surf);
    gtk_widget_draw(app->window, cr);
    cairo_surface_flush(surf);
    cairo_destroy(cr);

    cairo_status_t wst = cairo_surface_write_to_png(surf, app->opts.screenshot_path);
    cairo_surface_destroy(surf);

    if (wst != CAIRO_STATUS_SUCCESS) {
        fprintf(stderr, "Error: failed to write screenshot '%s': %s\n",
                app->opts.screenshot_path, cairo_status_to_string(wst));
        app->exit_code = 1;
    } else {
        fprintf(stdout, "Screenshot saved: %s (%dx%d)\n", app->opts.screenshot_path, w, h);
        app->exit_code = 0;
    }

    gtk_main_quit();
    return G_SOURCE_REMOVE;
}

int td_ui_run(int argc, char **argv, const TdAppOptions *opts) {
    if (!gtk_init_check(&argc, &argv)) {
        fprintf(stderr, "Error: failed to initialize GTK (no display available?)\n");
        return 1;
    }

    TdApp *app = g_new0(TdApp, 1);
    if (opts) {
        app->opts = *opts;
    } else {
        app->opts.theme_mode = TD_THEME_SYSTEM;
        app->opts.screenshot_width = 1280;
        app->opts.screenshot_height = 820;
        app->opts.select_top_group = true;
    }
    app->self_pid = getpid();
    app->theme_mode = app->opts.theme_mode;
    app->filter_mode = TD_FILTER_APPS;
    app->sort_col = TD_SORT_CPU;
    app->sort_desc = true;
    app->inspector_visible = true;
    app->demo_alerts_enabled = app->opts.demo_alert_test;

    app->icon_cache = g_hash_table_new_full(g_str_hash, g_str_equal, g_free, g_object_unref);
    find_app_icon_path(app);

    td_desktop_db_init(&app->desktop_db);
    td_desktop_db_load_system(&app->desktop_db);
    td_scanner_init(&app->scanner);
    app->thresholds = td_thresholds_default();
    td_anomaly_init(&app->anomaly, app->thresholds);
    g_mutex_init(&app->eng_mutex);
    g_mutex_init(&app->worker_mutex);
    g_cond_init(&app->worker_cond);

    td_theme_apply(app->theme_mode, &app->css_provider, &app->pal);
    build_window(app);

    if (app->opts.screenshot_path) {
        /* Deterministic screenshot mode: take 6 real samples (180ms apart) */
        TdSnapshot *last_snap = NULL;
        for (int i = 0; i < 6; i++) {
            TdSnapshot *s = take_one_sample(app);
            if (s) {
                if (last_snap) {
                    td_snapshot_free(last_snap);
                    g_free(last_snap);
                }
                last_snap = s;
            }
            if (i < 5) {
                g_usleep(180 * 1000);
            }
        }
        if (last_snap) {
            if (app->demo_alerts_enabled) {
                inject_demo_alerts(last_snap);
            }
            app->current_snap = last_snap;
            td_hw_strip_update(app->hw_strip, &last_snap->hw, &app->pal);
            ui_update_warnings(app);
            ui_rebuild_tree(app, app->opts.expand_first_group);
            ui_update_inspector(app, true);
            ui_update_status(app);
        }
        pump_gtk_events();
        g_timeout_add(180, on_screenshot_capture, app);
        gtk_main();
    } else {
        /* Interactive mode: start background sampling thread */
        app->worker_thread = g_thread_new("td-sampler", worker_thread_func, app);
        gtk_main();

        /* Clean shutdown of worker thread */
        g_mutex_lock(&app->worker_mutex);
        app->stop_requested = true;
        g_cond_signal(&app->worker_cond);
        g_mutex_unlock(&app->worker_mutex);
        if (app->worker_thread) {
            g_thread_join(app->worker_thread);
            app->worker_thread = NULL;
        }
    }

    int exit_code = app->exit_code;

    /* Cleanup */
    stop_tracker_clear(&app->stop_tracker);
    if (app->toast_hide_id) {
        g_source_remove(app->toast_hide_id);
        app->toast_hide_id = 0;
    }
    g_idle_remove_by_data(app);

    if (app->pending_snap) {
        td_snapshot_free(app->pending_snap);
        g_free(app->pending_snap);
    }
    if (app->current_snap) {
        td_snapshot_free(app->current_snap);
        g_free(app->current_snap);
    }
    g_free(app->pending_focus_pids);
    td_hw_strip_free(app->hw_strip);
    td_group_chart_free(app->group_chart);
    g_hash_table_destroy(app->icon_cache);
    g_free(app->app_icon_path);
    if (app->css_provider) {
        g_object_unref(app->css_provider);
    }
    td_anomaly_free(&app->anomaly);
    td_scanner_free(&app->scanner);
    td_desktop_db_free(&app->desktop_db);
    g_cond_clear(&app->worker_cond);
    g_mutex_clear(&app->worker_mutex);
    g_mutex_clear(&app->eng_mutex);
    g_free(app);

    return exit_code;
}
