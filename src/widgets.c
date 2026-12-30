#include "widgets.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TD_HW_STRIP_HEIGHT    74
#define TD_GROUP_CHART_HEIGHT 98

struct TdHwStrip {
    GtkWidget       *event_box;
    GtkWidget       *area;
    TdPalette        pal;
    TdHardwareStats  hw;
    bool             has_data;
    int              hover_col; /* -1 or 0..3 */
    TdMeterClickCb   on_click;
    gpointer         user_data;
};

struct TdGroupChart {
    GtkWidget *area;
    TdPalette  pal;
    bool       has_data;
    float      cpu_hist[TD_HISTORY_LEN];
    float      mem_hist_mb[TD_HISTORY_LEN];
    int        hist_count;
    double     cur_cpu_pct;
    uint64_t   cur_mem_bytes;
};

void td_format_bytes(uint64_t bytes, char *out, size_t out_sz) {
    if (!out || out_sz == 0) {
        return;
    }
    double b = (double)bytes;
    if (bytes < 1024ULL) {
        snprintf(out, out_sz, "%llu B", (unsigned long long)bytes);
    } else if (bytes < 1024ULL * 1024ULL) {
        snprintf(out, out_sz, "%.0f KB", b / 1024.0);
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL) {
        double mb = b / (1024.0 * 1024.0);
        if (mb >= 100.0) {
            snprintf(out, out_sz, "%.0f MB", mb);
        } else {
            snprintf(out, out_sz, "%.1f MB", mb);
        }
    } else if (bytes < 1024ULL * 1024ULL * 1024ULL * 1024ULL) {
        double gb = b / (1024.0 * 1024.0 * 1024.0);
        if (gb >= 100.0) {
            snprintf(out, out_sz, "%.0f GB", gb);
        } else {
            snprintf(out, out_sz, "%.2f GB", gb);
        }
    } else {
        snprintf(out, out_sz, "%.2f TB", b / (1024.0 * 1024.0 * 1024.0 * 1024.0));
    }
}

void td_format_rate(double bps, char *out, size_t out_sz) {
    if (!out || out_sz == 0) {
        return;
    }
    if (!isfinite(bps) || bps < 0.5) {
        snprintf(out, out_sz, "0 B/s");
        return;
    }
    if (bps < 1024.0) {
        snprintf(out, out_sz, "%.0f B/s", bps);
    } else if (bps < 1024.0 * 1024.0) {
        snprintf(out, out_sz, "%.0f KB/s", bps / 1024.0);
    } else if (bps < 1024.0 * 1024.0 * 1024.0) {
        double mb = bps / (1024.0 * 1024.0);
        if (mb >= 100.0) {
            snprintf(out, out_sz, "%.0f MB/s", mb);
        } else {
            snprintf(out, out_sz, "%.1f MB/s", mb);
        }
    } else {
        snprintf(out, out_sz, "%.2f GB/s", bps / (1024.0 * 1024.0 * 1024.0));
    }
}

static void draw_text(cairo_t *cr,
                      const char *text,
                      const char *font_desc_str,
                      const double rgb[3],
                      double alpha,
                      double x,
                      double y,
                      bool right_align,
                      bool center_align,
                      bool tabular) {
    if (!text || !text[0]) {
        return;
    }
    PangoLayout *layout = pango_cairo_create_layout(cr);
    PangoFontDescription *desc = pango_font_description_from_string(font_desc_str);
    pango_layout_set_font_description(layout, desc);
    pango_font_description_free(desc);

    if (tabular) {
        PangoAttrList *attrs = pango_attr_list_new();
        pango_attr_list_insert(attrs, pango_attr_font_features_new("tnum"));
        pango_layout_set_attributes(layout, attrs);
        pango_attr_list_unref(attrs);
    }

    pango_layout_set_text(layout, text, -1);

    int tw = 0, th = 0;
    pango_layout_get_pixel_size(layout, &tw, &th);
    double dx = x;
    if (right_align) {
        dx = x - (double)tw;
    } else if (center_align) {
        dx = x - (double)tw * 0.5;
    }
    cairo_set_source_rgba(cr, rgb[0], rgb[1], rgb[2], alpha);
    cairo_move_to(cr, dx, y);
    pango_cairo_show_layout(cr, layout);
    g_object_unref(layout);
}

static void draw_sparkline(cairo_t *cr,
                           const float *hist,
                           int count,
                           double max_val,
                           double x,
                           double y,
                           double w,
                           double h,
                           const double line_rgb[3],
                           const double track_rgb[3]) {
    if (w < 8.0 || h < 8.0) {
        return;
    }
    /* Baseline and 50% faint guide */
    cairo_set_source_rgba(cr, track_rgb[0], track_rgb[1], track_rgb[2], 0.9);
    cairo_set_line_width(cr, 1.0);
    cairo_move_to(cr, x, y + h - 0.5);
    cairo_line_to(cr, x + w, y + h - 0.5);
    cairo_stroke(cr);

    if (!hist || count <= 0) {
        return;
    }
    if (max_val <= 1e-6) {
        max_val = 1.0;
    }

    int n = count;
    if (n > TD_HISTORY_LEN) {
        n = TD_HISTORY_LEN;
    }
    int slots = (n < 16) ? 16 : n;
    double step = w / (double)(slots - 1);
    int start_slot = slots - n;

    double first_x = x + (double)start_slot * step;
    double last_x = x + w;
    double last_y = y + h - 1.5;

    if (n == 1) {
        double val = (double)hist[0];
        if (!isfinite(val) || val < 0.0) val = 0.0;
        double norm = val / max_val;
        if (norm > 1.0) norm = 1.0;
        last_y = y + h - 1.5 - norm * (h - 4.0);
        cairo_set_source_rgba(cr, line_rgb[0], line_rgb[1], line_rgb[2], 1.0);
        cairo_arc(cr, last_x - 2.0, last_y, 2.5, 0.0, 2.0 * M_PI);
        cairo_fill(cr);
        return;
    }

    /* Fill path */
    cairo_new_path(cr);
    cairo_move_to(cr, first_x, y + h - 1.0);
    for (int i = 0; i < n; i++) {
        double val = (double)hist[i];
        if (!isfinite(val) || val < 0.0) {
            val = 0.0;
        }
        double norm = val / max_val;
        if (norm > 1.0) {
            norm = 1.0;
        }
        double px = x + (double)(start_slot + i) * step;
        double py = y + h - 1.5 - norm * (h - 4.0);
        cairo_line_to(cr, px, py);
        if (i == n - 1) {
            last_x = px;
            last_y = py;
        }
    }
    cairo_line_to(cr, last_x, y + h - 1.0);
    cairo_close_path(cr);
    cairo_set_source_rgba(cr, line_rgb[0], line_rgb[1], line_rgb[2], 0.16);
    cairo_fill(cr);

    /* Stroke path */
    cairo_new_path(cr);
    for (int i = 0; i < n; i++) {
        double val = (double)hist[i];
        if (!isfinite(val) || val < 0.0) {
            val = 0.0;
        }
        double norm = val / max_val;
        if (norm > 1.0) {
            norm = 1.0;
        }
        double px = x + (double)(start_slot + i) * step;
        double py = y + h - 1.5 - norm * (h - 4.0);
        if (i == 0) {
            cairo_move_to(cr, px, py);
        } else {
            cairo_line_to(cr, px, py);
        }
    }
    cairo_set_line_width(cr, 1.7);
    cairo_set_line_join(cr, CAIRO_LINE_JOIN_ROUND);
    cairo_set_line_cap(cr, CAIRO_LINE_CAP_ROUND);
    cairo_set_source_rgba(cr, line_rgb[0], line_rgb[1], line_rgb[2], 1.0);
    cairo_stroke(cr);

    /* Crisp 2.5px end-point dot at latest sample */
    cairo_set_source_rgba(cr, line_rgb[0], line_rgb[1], line_rgb[2], 1.0);
    cairo_arc(cr, last_x, last_y, 2.5, 0.0, 2.0 * M_PI);
    cairo_fill(cr);
}

static void draw_meter_cell(cairo_t *cr,
                            const TdPalette *pal,
                            double cx,
                            double cw,
                            double h,
                            const char *label,
                            const char *meta_right,
                            const char *primary_val,
                            const char *sub_val,
                            const double line_rgb[3],
                            const float *hist,
                            int hist_count,
                            double max_scale,
                            bool hovered,
                            bool active_sort) {
    if (hovered) {
        cairo_set_source_rgba(cr, pal->surface_alt[0], pal->surface_alt[1], pal->surface_alt[2], 0.55);
        cairo_rectangle(cr, cx, 0, cw, h - 1.0);
        cairo_fill(cr);
    }

    double pad_x = 12.0;
    double inner_w = cw - pad_x * 2.0;
    if (inner_w < 60.0) {
        return;
    }

    /* Split: left text area, right sparkline area when wide enough */
    double spark_w = (inner_w > 180.0) ? floor(inner_w * 0.42) : 0.0;
    if (spark_w > 140.0) {
        spark_w = 140.0;
    }

    /* Label row */
    draw_text(cr, label, "Archivo, Lato, sans-serif Bold 8", pal->text_muted, 1.0,
              cx + pad_x, 9.0, false, false, false);
    if (meta_right && meta_right[0]) {
        draw_text(cr, meta_right, "Lato, sans-serif 8.2", pal->text_muted, 1.0,
                  cx + cw - pad_x, 9.0, true, false, true);
    }

    /* Primary value + subtitle */
    draw_text(cr, primary_val, "Archivo, Lato, sans-serif Bold 14", pal->text, 1.0,
              cx + pad_x, 25.5, false, false, true);
    if (sub_val && sub_val[0]) {
        draw_text(cr, sub_val, "Lato, sans-serif 8.5", pal->text_muted, 1.0,
                  cx + pad_x, 49.5, false, false, true);
    }

    /* Sparkline on the right half */
    if (spark_w > 0.0) {
        double sx = cx + cw - pad_x - spark_w;
        double sy = 28.0;
        double sh = h - 38.0;
        draw_sparkline(cr, hist, hist_count, max_scale, sx, sy, spark_w, sh, line_rgb, pal->bar_track);
    }

    /* Active sort underline (crisp 2px accent) */
    if (active_sort) {
        cairo_set_source_rgba(cr, pal->accent[0], pal->accent[1], pal->accent[2], 1.0);
        cairo_rectangle(cr, cx, h - 3.0, cw, 2.0);
        cairo_fill(cr);
    }
}

static gboolean on_hw_strip_draw(GtkWidget *widget, cairo_t *cr, gpointer user_data) {
    TdHwStrip *strip = (TdHwStrip *)user_data;
    const TdPalette *pal = &strip->pal;
    int w = gtk_widget_get_allocated_width(widget);
    int h = gtk_widget_get_allocated_height(widget);
    if (w <= 0 || h <= 0) {
        return FALSE;
    }

    /* Background */
    cairo_set_source_rgb(cr, pal->surface[0], pal->surface[1], pal->surface[2]);
    cairo_rectangle(cr, 0, 0, w, h);
    cairo_fill(cr);

    /* Bottom 1px hairline border */
    cairo_set_source_rgb(cr, pal->border[0], pal->border[1], pal->border[2]);
    cairo_set_line_width(cr, 1.0);
    cairo_move_to(cr, 0, (double)h - 0.5);
    cairo_line_to(cr, (double)w, (double)h - 0.5);
    cairo_stroke(cr);

    int sort_tag = GPOINTER_TO_INT(g_object_get_data(G_OBJECT(strip->event_box), "td-sort-meter"));
    int active_col = sort_tag - 1; /* -1 if none */

    double cw = (double)w / 4.0;
    const TdHardwareStats *hw = &strip->hw;

    /* 1. CPU */
    char cpu_meta[64] = "";
    char cpu_val[32] = "—";
    char cpu_sub[64] = "Sampling…";
    if (strip->has_data) {
        if (hw->has_cpu_temp) {
            snprintf(cpu_meta, sizeof(cpu_meta), "%d cores · %.0f°C", hw->num_cores, hw->cpu_temp_c);
        } else {
            snprintf(cpu_meta, sizeof(cpu_meta), "%d cores", hw->num_cores);
        }
        snprintf(cpu_val, sizeof(cpu_val), "%.1f%%", hw->cpu_total_pct);
        snprintf(cpu_sub, sizeof(cpu_sub), "usr %.0f%% · sys %.0f%% · io %.0f%%",
                 hw->cpu_user_pct, hw->cpu_sys_pct, hw->cpu_iowait_pct);
    }
    draw_meter_cell(cr, pal, 0.0, cw, (double)h, "CPU", cpu_meta, cpu_val, cpu_sub,
                    pal->cpu_line, hw->cpu_hist, strip->has_data ? hw->hist_count : 0,
                    100.0, strip->hover_col == 0, active_col == 0);

    /* Divider */
    cairo_set_source_rgb(cr, pal->border[0], pal->border[1], pal->border[2]);
    cairo_move_to(cr, floor(cw) + 0.5, 10.0);
    cairo_line_to(cr, floor(cw) + 0.5, (double)h - 10.0);
    cairo_stroke(cr);

    /* 2. Memory */
    char mem_meta[64] = "";
    char mem_val[48] = "—";
    char mem_sub[64] = "Sampling…";
    if (strip->has_data) {
        double used_gb = (double)hw->mem_used_bytes / (1024.0 * 1024.0 * 1024.0);
        double total_gb = (double)hw->mem_total_bytes / (1024.0 * 1024.0 * 1024.0);
        snprintf(mem_val, sizeof(mem_val), "%.1f / %.1f GB", used_gb, total_gb);
        snprintf(mem_meta, sizeof(mem_meta), "%.0f%% used", hw->mem_used_pct);
        if (hw->swap_total_bytes > 0) {
            char sw_used[24];
            td_format_bytes(hw->swap_used_bytes, sw_used, sizeof(sw_used));
            snprintf(mem_sub, sizeof(mem_sub), "swap %s (%.0f%%)", sw_used, hw->swap_used_pct);
        } else {
            snprintf(mem_sub, sizeof(mem_sub), "swap disabled");
        }
    }
    draw_meter_cell(cr, pal, cw, cw, (double)h, "MEMORY", mem_meta, mem_val, mem_sub,
                    pal->mem_line, hw->mem_hist, strip->has_data ? hw->hist_count : 0,
                    100.0, strip->hover_col == 1, active_col == 1);

    /* Divider */
    cairo_set_source_rgb(cr, pal->border[0], pal->border[1], pal->border[2]);
    cairo_move_to(cr, floor(cw * 2.0) + 0.5, 10.0);
    cairo_line_to(cr, floor(cw * 2.0) + 0.5, (double)h - 10.0);
    cairo_stroke(cr);

    /* 3. Disk I/O */
    char disk_meta[64] = "MB/s";
    char disk_val[48] = "—";
    char disk_sub[64] = "Sampling…";
    double disk_max = 10.0;
    if (strip->has_data) {
        double total_bps = hw->disk_read_bps + hw->disk_write_bps;
        char r_str[24], w_str[24];
        td_format_rate(hw->disk_read_bps, r_str, sizeof(r_str));
        td_format_rate(hw->disk_write_bps, w_str, sizeof(w_str));
        td_format_rate(total_bps, disk_val, sizeof(disk_val));
        snprintf(disk_sub, sizeof(disk_sub), "R %s · W %s", r_str, w_str);
        for (int i = 0; i < hw->hist_count; i++) {
            if ((double)hw->disk_hist_mbps[i] > disk_max) {
                disk_max = (double)hw->disk_hist_mbps[i];
            }
        }
        disk_max *= 1.15;
        snprintf(disk_meta, sizeof(disk_meta), "peak %.0f MB/s", disk_max / 1.15);
    }
    draw_meter_cell(cr, pal, cw * 2.0, cw, (double)h, "DISK I/O", disk_meta, disk_val, disk_sub,
                    pal->disk_line, hw->disk_hist_mbps, strip->has_data ? hw->hist_count : 0,
                    disk_max, strip->hover_col == 2, active_col == 2);

    /* Divider */
    cairo_set_source_rgb(cr, pal->border[0], pal->border[1], pal->border[2]);
    cairo_move_to(cr, floor(cw * 3.0) + 0.5, 10.0);
    cairo_line_to(cr, floor(cw * 3.0) + 0.5, (double)h - 10.0);
    cairo_stroke(cr);

    /* 4. GPU or Load / PSI */
    if (strip->has_data && hw->has_gpu) {
        char gpu_meta[64] = "";
        char gpu_val[32];
        char gpu_sub[64] = "";
        snprintf(gpu_val, sizeof(gpu_val), "%.0f%%", hw->gpu_busy_pct);
        if (hw->has_gpu_temp) {
            snprintf(gpu_meta, sizeof(gpu_meta), "%.0f°C", hw->gpu_temp_c);
        }
        if (hw->gpu_vram_total_bytes > 0) {
            char vu[24], vt[24];
            td_format_bytes(hw->gpu_vram_used_bytes, vu, sizeof(vu));
            td_format_bytes(hw->gpu_vram_total_bytes, vt, sizeof(vt));
            snprintf(gpu_sub, sizeof(gpu_sub), "VRAM %s / %s", vu, vt);
        } else {
            snprintf(gpu_sub, sizeof(gpu_sub), "GPU utilization");
        }
        draw_meter_cell(cr, pal, cw * 3.0, (double)w - cw * 3.0, (double)h,
                        "GPU", gpu_meta, gpu_val, gpu_sub,
                        pal->gpu_line, hw->gpu_hist, hw->hist_count,
                        100.0, false, active_col == 3);
    } else {
        char load_meta[64] = "";
        char load_val[32] = "—";
        char load_sub[64] = "Sampling…";
        if (strip->has_data) {
            snprintf(load_val, sizeof(load_val), "%.2f", hw->load_1m);
            snprintf(load_meta, sizeof(load_meta), "5m %.2f · 15m %.2f", hw->load_5m, hw->load_15m);
            if (hw->has_psi) {
                snprintf(load_sub, sizeof(load_sub), "PSI cpu %.1f%% · mem %.1f%%",
                         hw->psi_cpu_some10, hw->psi_mem_some10);
            } else {
                snprintf(load_sub, sizeof(load_sub), "load average (1m)");
            }
        }
        draw_meter_cell(cr, pal, cw * 3.0, (double)w - cw * 3.0, (double)h,
                        "LOAD / PSI", load_meta, load_val, load_sub,
                        pal->gpu_line, hw->cpu_hist, strip->has_data ? hw->hist_count : 0,
                        100.0, false, active_col == 3);
    }

    return FALSE;
}

static gboolean on_hw_strip_button(GtkWidget *widget, GdkEventButton *ev, gpointer user_data) {
    TdHwStrip *strip = (TdHwStrip *)user_data;
    if (ev->type != GDK_BUTTON_PRESS || ev->button != 1) {
        return FALSE;
    }
    int w = gtk_widget_get_allocated_width(widget);
    if (w <= 0) {
        return FALSE;
    }
    int col = (int)(ev->x / ((double)w / 4.0));
    if (col < 0) col = 0;
    if (col > 3) col = 3;
    if (strip->on_click && (col == 0 || col == 1)) {
        strip->on_click((TdMeterKind)col, strip->user_data);
        return TRUE;
    }
    return FALSE;
}

static gboolean on_hw_strip_motion(GtkWidget *widget, GdkEventMotion *ev, gpointer user_data) {
    TdHwStrip *strip = (TdHwStrip *)user_data;
    int w = gtk_widget_get_allocated_width(widget);
    if (w <= 0) {
        return FALSE;
    }
    int col = (int)(ev->x / ((double)w / 4.0));
    if (col != 0 && col != 1) {
        col = -1;
    }
    if (col != strip->hover_col) {
        strip->hover_col = col;
        GdkWindow *win = gtk_widget_get_window(widget);
        if (win) {
            GdkCursor *cur = (col == 0 || col == 1)
                ? gdk_cursor_new_from_name(gdk_window_get_display(win), "pointer")
                : NULL;
            gdk_window_set_cursor(win, cur);
            if (cur) g_object_unref(cur);
        }
        gtk_widget_queue_draw(strip->area);
    }
    return FALSE;
}

static gboolean on_hw_strip_leave(GtkWidget *widget, GdkEventCrossing *ev, gpointer user_data) {
    (void)ev;
    TdHwStrip *strip = (TdHwStrip *)user_data;
    if (strip->hover_col != -1) {
        strip->hover_col = -1;
        GdkWindow *win = gtk_widget_get_window(widget);
        if (win) {
            gdk_window_set_cursor(win, NULL);
        }
        gtk_widget_queue_draw(strip->area);
    }
    return FALSE;
}

TdHwStrip *td_hw_strip_new(const TdPalette *pal, TdMeterClickCb on_click, gpointer user_data) {
    TdHwStrip *strip = g_new0(TdHwStrip, 1);
    if (pal) {
        strip->pal = *pal;
    }
    strip->hover_col = -1;
    strip->on_click = on_click;
    strip->user_data = user_data;

    strip->event_box = gtk_event_box_new();
    gtk_widget_add_events(strip->event_box,
                          GDK_BUTTON_PRESS_MASK |
                          GDK_POINTER_MOTION_MASK |
                          GDK_LEAVE_NOTIFY_MASK);
    gtk_widget_set_hexpand(strip->event_box, TRUE);
    gtk_widget_set_tooltip_text(strip->event_box, "Click CPU or Memory to sort tasks");

    strip->area = gtk_drawing_area_new();
    gtk_widget_set_size_request(strip->area, 480, TD_HW_STRIP_HEIGHT);
    gtk_widget_set_hexpand(strip->area, TRUE);
    gtk_container_add(GTK_CONTAINER(strip->event_box), strip->area);

    g_signal_connect(strip->area, "draw", G_CALLBACK(on_hw_strip_draw), strip);
    g_signal_connect(strip->event_box, "button-press-event", G_CALLBACK(on_hw_strip_button), strip);
    g_signal_connect(strip->event_box, "motion-notify-event", G_CALLBACK(on_hw_strip_motion), strip);
    g_signal_connect(strip->event_box, "leave-notify-event", G_CALLBACK(on_hw_strip_leave), strip);

    return strip;
}

GtkWidget *td_hw_strip_widget(TdHwStrip *strip) {
    return strip ? strip->event_box : NULL;
}

void td_hw_strip_update(TdHwStrip *strip, const TdHardwareStats *hw, const TdPalette *pal) {
    if (!strip) {
        return;
    }
    if (pal) {
        strip->pal = *pal;
    }
    if (hw) {
        strip->hw = *hw;
        strip->has_data = true;
    }
    gtk_widget_queue_draw(strip->area);
}

void td_hw_strip_free(TdHwStrip *strip) {
    g_free(strip);
}

/* --- TdGroupChart --- */

static gboolean on_group_chart_draw(GtkWidget *widget, cairo_t *cr, gpointer user_data) {
    TdGroupChart *chart = (TdGroupChart *)user_data;
    const TdPalette *pal = &chart->pal;
    int w = gtk_widget_get_allocated_width(widget);
    int h = gtk_widget_get_allocated_height(widget);
    if (w <= 4 || h <= 4) {
        return FALSE;
    }

    double r = 6.0;
    double x = 0.5, y = 0.5;
    double rw = (double)w - 1.0;
    double rh = (double)h - 1.0;

    /* Rounded surface_alt card with crisp 1px border */
    cairo_new_sub_path(cr);
    cairo_arc(cr, x + rw - r, y + r, r, -M_PI * 0.5, 0);
    cairo_arc(cr, x + rw - r, y + rh - r, r, 0, M_PI * 0.5);
    cairo_arc(cr, x + r, y + rh - r, r, M_PI * 0.5, M_PI);
    cairo_arc(cr, x + r, y + r, r, M_PI, M_PI * 1.5);
    cairo_close_path(cr);

    cairo_set_source_rgb(cr, pal->surface_alt[0], pal->surface_alt[1], pal->surface_alt[2]);
    cairo_fill_preserve(cr);
    cairo_set_source_rgb(cr, pal->border[0], pal->border[1], pal->border[2]);
    cairo_set_line_width(cr, 1.0);
    cairo_stroke(cr);

    if (!chart->has_data || chart->hist_count <= 0) {
        draw_text(cr, "Select a group to view 60s history", "Lato, sans-serif 9",
                  pal->text_muted, 1.0, (double)w * 0.5, (double)h * 0.5 - 7.0,
                  false, true, false);
        return FALSE;
    }

    double pad = 10.0;
    double plot_x = pad;
    double plot_y = 30.0;
    double plot_w = (double)w - pad * 2.0;
    double plot_h = (double)h - plot_y - 12.0;
    if (plot_w < 20.0 || plot_h < 20.0) {
        return FALSE;
    }

    /* Auto-scale CPU (floor 25% so small changes stay legible, cap 100%) */
    double max_cpu = 25.0;
    double max_mem = 32.0;
    for (int i = 0; i < chart->hist_count; i++) {
        if ((double)chart->cpu_hist[i] > max_cpu) max_cpu = (double)chart->cpu_hist[i];
        if ((double)chart->mem_hist_mb[i] > max_mem) max_mem = (double)chart->mem_hist_mb[i];
    }
    if (max_cpu > 100.0) max_cpu = 100.0;
    else if (max_cpu > 25.0) max_cpu = ceil(max_cpu * 1.15);
    max_mem *= 1.2;

    /* Top legend */
    char mem_str[32];
    td_format_bytes(chart->cur_mem_bytes, mem_str, sizeof(mem_str));
    char cpu_lbl[48], mem_lbl[48], scale_lbl[48];
    snprintf(cpu_lbl, sizeof(cpu_lbl), "CPU %.1f%%", chart->cur_cpu_pct);
    snprintf(mem_lbl, sizeof(mem_lbl), "MEM %s", mem_str);
    snprintf(scale_lbl, sizeof(scale_lbl), "scale %.0f%%", max_cpu);

    /* CPU swatch */
    cairo_set_source_rgb(cr, pal->cpu_line[0], pal->cpu_line[1], pal->cpu_line[2]);
    cairo_rectangle(cr, pad, 13.0, 8.0, 3.0);
    cairo_fill(cr);
    draw_text(cr, cpu_lbl, "Lato, sans-serif Bold 8.5", pal->text, 1.0,
              pad + 12.0, 8.0, false, false, true);

    /* MEM swatch */
    cairo_set_source_rgb(cr, pal->mem_line[0], pal->mem_line[1], pal->mem_line[2]);
    cairo_rectangle(cr, pad + 92.0, 13.0, 8.0, 3.0);
    cairo_fill(cr);
    draw_text(cr, mem_lbl, "Lato, sans-serif Bold 8.5", pal->text, 1.0,
              pad + 104.0, 8.0, false, false, true);

    draw_text(cr, scale_lbl, "Lato, sans-serif 8", pal->text_muted, 1.0,
              (double)w - pad, 8.5, true, false, true);

    /* Subtle horizontal guide lines */
    double dashes[] = {3.0, 3.0};
    cairo_set_source_rgba(cr, pal->border[0], pal->border[1], pal->border[2], 0.9);
    cairo_set_line_width(cr, 1.0);
    cairo_set_dash(cr, dashes, 2, 0);
    cairo_move_to(cr, plot_x, plot_y + 0.5);
    cairo_line_to(cr, plot_x + plot_w, plot_y + 0.5);
    cairo_move_to(cr, plot_x, plot_y + plot_h * 0.5 + 0.5);
    cairo_line_to(cr, plot_x + plot_w, plot_y + plot_h * 0.5 + 0.5);
    cairo_stroke(cr);
    cairo_set_dash(cr, NULL, 0, 0);

    /* Draw Memory behind CPU */
    draw_sparkline(cr, chart->mem_hist_mb, chart->hist_count, max_mem,
                   plot_x, plot_y, plot_w, plot_h, pal->mem_line, pal->border);
    draw_sparkline(cr, chart->cpu_hist, chart->hist_count, max_cpu,
                   plot_x, plot_y, plot_w, plot_h, pal->cpu_line, pal->border);

    return FALSE;
}

TdGroupChart *td_group_chart_new(const TdPalette *pal) {
    TdGroupChart *chart = g_new0(TdGroupChart, 1);
    if (pal) {
        chart->pal = *pal;
    }
    chart->area = gtk_drawing_area_new();
    gtk_widget_set_size_request(chart->area, 260, TD_GROUP_CHART_HEIGHT);
    gtk_widget_set_hexpand(chart->area, TRUE);
    g_signal_connect(chart->area, "draw", G_CALLBACK(on_group_chart_draw), chart);
    return chart;
}

GtkWidget *td_group_chart_widget(TdGroupChart *chart) {
    return chart ? chart->area : NULL;
}

void td_group_chart_update(TdGroupChart *chart, const TdAppGroup *grp, const TdPalette *pal) {
    if (!chart) {
        return;
    }
    if (pal) {
        chart->pal = *pal;
    }
    if (!grp) {
        chart->has_data = false;
        chart->hist_count = 0;
    } else {
        chart->has_data = true;
        chart->hist_count = grp->hist_count;
        if (chart->hist_count > TD_HISTORY_LEN) {
            chart->hist_count = TD_HISTORY_LEN;
        }
        if (chart->hist_count > 0) {
            memcpy(chart->cpu_hist, grp->cpu_hist, (size_t)chart->hist_count * sizeof(float));
            memcpy(chart->mem_hist_mb, grp->mem_hist_mb, (size_t)chart->hist_count * sizeof(float));
        }
        chart->cur_cpu_pct = grp->cpu_pct_total;
        chart->cur_mem_bytes = grp->mem_bytes;
    }
    gtk_widget_queue_draw(chart->area);
}

void td_group_chart_clear(TdGroupChart *chart, const TdPalette *pal) {
    td_group_chart_update(chart, NULL, pal);
}

void td_group_chart_free(TdGroupChart *chart) {
    g_free(chart);
}
