#include "theme.h"

#include <ctype.h>
#include <string.h>

static void hex_to_rgb(const char *hex, double out[3]) {
    unsigned int r = 0, g = 0, b = 0;
    if (hex && hex[0] == '#') {
        hex++;
    }
    if (hex && strlen(hex) == 6 &&
        sscanf(hex, "%02x%02x%02x", &r, &g, &b) == 3) {
        out[0] = (double)r / 255.0;
        out[1] = (double)g / 255.0;
        out[2] = (double)b / 255.0;
    } else {
        out[0] = out[1] = out[2] = 0.5;
    }
}

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !needle[0]) {
        return false;
    }
    size_t nlen = strlen(needle);
    for (const char *p = haystack; *p; p++) {
        size_t i = 0;
        while (i < nlen && p[i] &&
               tolower((unsigned char)p[i]) == tolower((unsigned char)needle[i])) {
            i++;
        }
        if (i == nlen) {
            return true;
        }
    }
    return false;
}

bool td_system_prefers_dark(void) {
    GSettingsSchemaSource *source = g_settings_schema_source_get_default();
    if (source) {
        GSettingsSchema *schema = g_settings_schema_source_lookup(
            source, "org.gnome.desktop.interface", TRUE);
        if (schema) {
            bool has_color_scheme = g_settings_schema_has_key(schema, "color-scheme");
            bool has_gtk_theme = g_settings_schema_has_key(schema, "gtk-theme");
            g_settings_schema_unref(schema);

            GSettings *gs = g_settings_new("org.gnome.desktop.interface");
            if (gs) {
                if (has_color_scheme) {
                    char *scheme = g_settings_get_string(gs, "color-scheme");
                    if (scheme) {
                        if (g_strcmp0(scheme, "prefer-dark") == 0) {
                            g_free(scheme);
                            g_object_unref(gs);
                            return true;
                        }
                        if (g_strcmp0(scheme, "prefer-light") == 0) {
                            g_free(scheme);
                            g_object_unref(gs);
                            return false;
                        }
                        g_free(scheme);
                    }
                }
                if (has_gtk_theme) {
                    char *theme = g_settings_get_string(gs, "gtk-theme");
                    if (theme) {
                        bool dark = str_contains_ci(theme, "dark");
                        g_free(theme);
                        if (dark) {
                            g_object_unref(gs);
                            return true;
                        }
                    }
                }
                g_object_unref(gs);
            }
        }
    }

    GtkSettings *settings = gtk_settings_get_default();
    if (settings) {
        gboolean prefer_dark = FALSE;
        g_object_get(settings, "gtk-application-prefer-dark-theme", &prefer_dark, NULL);
        if (prefer_dark) {
            return true;
        }
        char *theme_name = NULL;
        g_object_get(settings, "gtk-theme-name", &theme_name, NULL);
        if (theme_name) {
            bool dark = str_contains_ci(theme_name, "dark");
            g_free(theme_name);
            if (dark) {
                return true;
            }
        }
    }
    return false;
}

static void fill_palette(TdPalette *pal, bool is_dark) {
    pal->is_dark = is_dark;
    if (is_dark) {
        hex_to_rgb("#161920", pal->bg);
        hex_to_rgb("#1E222B", pal->surface);
        hex_to_rgb("#252A35", pal->surface_alt);
        hex_to_rgb("#303846", pal->border);
        hex_to_rgb("#E8ECF2", pal->text);
        hex_to_rgb("#9BA5B6", pal->text_muted);
        hex_to_rgb("#60A5FA", pal->accent);
        hex_to_rgb("#1E3254", pal->accent_soft);
        hex_to_rgb("#60A5FA", pal->cpu_line);
        hex_to_rgb("#4EA885", pal->mem_line);
        hex_to_rgb("#D9A05B", pal->disk_line);
        hex_to_rgb("#81A1C1", pal->gpu_line);
        hex_to_rgb("#F59E0B", pal->warn);
        hex_to_rgb("#2E2411", pal->warn_bg);
        hex_to_rgb("#EF4444", pal->crit);
        hex_to_rgb("#33171A", pal->crit_bg);
        hex_to_rgb("#4EA885", pal->ok);
        hex_to_rgb("#2A3140", pal->bar_track);
    } else {
        hex_to_rgb("#F4F5F7", pal->bg);
        hex_to_rgb("#FFFFFF", pal->surface);
        hex_to_rgb("#ECEFF4", pal->surface_alt);
        hex_to_rgb("#D5DBE5", pal->border);
        hex_to_rgb("#171C26", pal->text);
        hex_to_rgb("#4F5B6E", pal->text_muted);
        hex_to_rgb("#1D4ED8", pal->accent);
        hex_to_rgb("#DBEAFE", pal->accent_soft);
        hex_to_rgb("#1D4ED8", pal->cpu_line);
        hex_to_rgb("#0F766E", pal->mem_line);
        hex_to_rgb("#B45309", pal->disk_line);
        hex_to_rgb("#0369A1", pal->gpu_line);
        hex_to_rgb("#92400E", pal->warn);
        hex_to_rgb("#FEF3C7", pal->warn_bg);
        hex_to_rgb("#991B1B", pal->crit);
        hex_to_rgb("#FEE2E2", pal->crit_bg);
        hex_to_rgb("#15803D", pal->ok);
        hex_to_rgb("#E2E7EF", pal->bar_track);
    }
}

void td_theme_apply(TdThemeMode mode, GtkCssProvider **provider_slot, TdPalette *out_pal) {
    bool is_dark = false;
    if (mode == TD_THEME_DARK) {
        is_dark = true;
    } else if (mode == TD_THEME_LIGHT) {
        is_dark = false;
    } else {
        is_dark = td_system_prefers_dark();
    }

    if (out_pal) {
        fill_palette(out_pal, is_dark);
    }

    GtkSettings *settings = gtk_settings_get_default();
    if (settings) {
        g_object_set(settings, "gtk-application-prefer-dark-theme", is_dark ? TRUE : FALSE, NULL);
    }

    const char *bg           = is_dark ? "#161920" : "#F4F5F7";
    const char *surface      = is_dark ? "#1E222B" : "#FFFFFF";
    const char *surface_alt  = is_dark ? "#252A35" : "#ECEFF4";
    const char *border       = is_dark ? "#303846" : "#D5DBE5";
    const char *text         = is_dark ? "#E8ECF2" : "#171C26";
    const char *text_muted   = is_dark ? "#9BA5B6" : "#4F5B6E";
    const char *accent       = is_dark ? "#60A5FA" : "#1D4ED8";
    const char *accent_fg    = is_dark ? "#101622" : "#FFFFFF";
    const char *accent_soft  = is_dark ? "#1E3254" : "#DBEAFE";
    const char *row_hover    = is_dark ? "#232833" : "#F1F4F9";
    const char *warn_bg      = is_dark ? "#2E2411" : "#FEF3C7";
    const char *warn_border  = is_dark ? "#F59E0B" : "#92400E";
    const char *warn_fg      = is_dark ? "#FDE68A" : "#92400E";
    const char *crit_bg      = is_dark ? "#33171A" : "#FEE2E2";
    const char *crit_border  = is_dark ? "#EF4444" : "#991B1B";
    const char *crit_fg      = is_dark ? "#FECACA" : "#991B1B";
    const char *ok_fg        = is_dark ? "#4EA885" : "#15803D";
    const char *btn_bg       = is_dark ? "#252A35" : "#FFFFFF";
    const char *btn_hover    = is_dark ? "#2E3543" : "#ECEFF4";
    const char *danger_bg    = is_dark ? "#B91C1C" : "#991B1B";
    const char *danger_hover = is_dark ? "#DC2626" : "#B91C1C";
    const char *danger_sec_fg= is_dark ? "#FCA5A5" : "#991B1B";
    const char *danger_sec_bd= is_dark ? "#7F1D1D" : "#FCA5A5";
    const char *header_bg    = is_dark ? "#1B1F27" : "#FFFFFF";
    const char *bar_track    = is_dark ? "#2A3140" : "#E2E7EF";

    GString *css_buf = g_string_sized_new(8192);
    g_string_append_printf(
        css_buf,
        "window, .td-window {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  font-family: \"Archivo\", \"Lato\", sans-serif;\n"
        "  font-size: 13px;\n"
        "}\n"
        "headerbar.td-headerbar {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  border-bottom: 1px solid %s;\n"
        "  box-shadow: none;\n"
        "  padding: 5px 10px;\n"
        "  min-height: 44px;\n"
        "  color: %s;\n"
        "}\n"
        "headerbar.td-headerbar entry {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px;\n"
        "  padding: 4px 8px;\n"
        "  box-shadow: none;\n"
        "  min-height: 28px;\n"
        "}\n"
        "headerbar.td-headerbar entry:focus {\n"
        "  border-color: %s;\n"
        "  box-shadow: 0 0 0 1px %s;\n"
        "}\n"
        "headerbar.td-headerbar button {\n"
        "  background-image: none;\n"
        "  background-color: transparent;\n"
        "  border: 1px solid transparent;\n"
        "  border-radius: 6px;\n"
        "  color: %s;\n"
        "  box-shadow: none;\n"
        "  padding: 4px 8px;\n"
        "  min-height: 28px;\n"
        "}\n"
        "headerbar.td-headerbar button:hover {\n"
        "  background-color: %s;\n"
        "  border-color: %s;\n"
        "}\n"
        "headerbar.td-headerbar button:checked {\n"
        "  background-color: %s;\n"
        "  border-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        ".td-brand-title {\n"
        "  font-family: \"Archivo\", \"Lato\", sans-serif;\n"
        "  font-size: 13.5px;\n"
        "  font-weight: 800;\n"
        "  letter-spacing: -0.2px;\n"
        "  color: %s;\n"
        "}\n"
        "separator.td-brand-sep {\n"
        "  background-color: %s;\n"
        "  min-width: 1px;\n"
        "  margin: 4px 6px;\n"
        "}\n"
        ".td-segmented {\n"
        "  border: none;\n"
        "  border-radius: 6px;\n"
        "  background-color: transparent;\n"
        "}\n"
        ".td-segmented button,\n"
        "headerbar.td-headerbar .td-segmented button {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  border-style: solid;\n"
        "  border-color: %s;\n"
        "  border-width: 1px;\n"
        "  border-radius: 0;\n"
        "  color: %s;\n"
        "  font-weight: 600;\n"
        "  font-size: 12px;\n"
        "  padding: 0 12px;\n"
        "  margin: 0;\n"
        "  box-shadow: none;\n"
        "  min-height: 28px;\n"
        "}\n"
        ".td-segmented button:first-child,\n"
        "headerbar.td-headerbar .td-segmented button:first-child {\n"
        "  border-radius: 6px 0 0 6px;\n"
        "}\n"
        ".td-segmented button:last-child,\n"
        "headerbar.td-headerbar .td-segmented button:last-child {\n"
        "  border-radius: 0 6px 6px 0;\n"
        "}\n"
        ".td-segmented button:hover,\n"
        "headerbar.td-headerbar .td-segmented button:hover {\n"
        "  color: %s;\n"
        "  background-color: %s;\n"
        "  border-color: %s;\n"
        "}\n"
        ".td-segmented button:checked,\n"
        "headerbar.td-headerbar .td-segmented button:checked {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  border-style: solid;\n"
        "  border-width: 1px;\n"
        "  border-color: %s;\n"
        "  color: %s;\n"
        "  padding: 0 12px;\n"
        "  margin: 0;\n"
        "  box-shadow: none;\n"
        "  min-height: 28px;\n"
        "}\n"
        "button.td-btn {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px;\n"
        "  padding: 5px 11px;\n"
        "  box-shadow: none;\n"
        "  font-weight: 600;\n"
        "  font-size: 12px;\n"
        "}\n"
        "button.td-btn:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "button.td-btn:disabled {\n"
        "  opacity: 0.45;\n"
        "}\n",
        /* window */
        bg, text,
        /* headerbar */
        header_bg, border, text,
        /* headerbar entry */
        surface_alt, text, border, accent, accent,
        /* headerbar button */
        text, btn_hover, border, accent_soft, accent, accent,
        /* brand + segmented */
        text, border,
        surface_alt, border, text_muted,
        text, btn_hover, border,
        accent, accent, accent_fg,
        /* td-btn */
        btn_bg, text, border, btn_hover);
    g_string_append_printf(
        css_buf,
        "button.td-destructive-primary {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  color: #FFFFFF;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px;\n"
        "  padding: 5px 11px;\n"
        "  box-shadow: none;\n"
        "  font-weight: 700;\n"
        "  font-size: 12px;\n"
        "}\n"
        "button.td-destructive-primary:hover {\n"
        "  background-color: %s;\n"
        "  border-color: %s;\n"
        "}\n"
        "button.td-destructive-primary:disabled {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  border-color: %s;\n"
        "  color: %s;\n"
        "  opacity: 0.72;\n"
        "}\n"
        "button.td-destructive-secondary {\n"
        "  background-image: none;\n"
        "  background-color: transparent;\n"
        "  color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px;\n"
        "  padding: 5px 10px;\n"
        "  box-shadow: none;\n"
        "  font-weight: 600;\n"
        "  font-size: 12px;\n"
        "}\n"
        "button.td-destructive-secondary:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "button.td-destructive-secondary:disabled {\n"
        "  opacity: 0.40;\n"
        "}\n"
        ".td-warnings-box {\n"
        "  background-color: %s;\n"
        "  padding: 6px 12px 2px 12px;\n"
        "  border-bottom: 1px solid %s;\n"
        "}\n"
        ".td-warning-banner {\n"
        "  border-radius: 6px;\n"
        "  padding: 7px 10px;\n"
        "  margin-bottom: 4px;\n"
        "}\n"
        ".td-warning-banner.warn {\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "  color: %s;\n"
        "}\n"
        ".td-warning-banner.crit {\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "  color: %s;\n"
        "}\n"
        ".td-warning-tag {\n"
        "  font-weight: 800;\n"
        "  font-size: 11px;\n"
        "  letter-spacing: 0.4px;\n"
        "}\n"
        ".td-warning-headline {\n"
        "  font-weight: 700;\n"
        "  font-size: 12.5px;\n"
        "}\n"
        ".td-warning-detail {\n"
        "  font-family: \"Lato\", sans-serif;\n"
        "  font-size: 12px;\n"
        "  opacity: 0.90;\n"
        "}\n"
        ".td-warning-banner button {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 5px;\n"
        "  padding: 3px 9px;\n"
        "  box-shadow: none;\n"
        "  font-size: 11.5px;\n"
        "  font-weight: 600;\n"
        "  min-height: 24px;\n"
        "}\n"
        ".td-warning-banner button:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        ".td-warning-banner button.td-banner-stop {\n"
        "  background-color: %s;\n"
        "  border-color: %s;\n"
        "  color: #FFFFFF;\n"
        "}\n"
        ".td-warning-banner button.td-banner-stop:hover {\n"
        "  background-color: %s;\n"
        "}\n",
        /* destructive-primary */
        danger_bg, danger_bg, danger_hover, danger_hover,
        surface_alt, border, text_muted,
        /* destructive-secondary */
        danger_sec_fg, danger_sec_bd, crit_bg,
        /* warnings-box */
        bg, border,
        /* warn banner */
        warn_bg, warn_border, warn_fg,
        /* crit banner */
        crit_bg, crit_border, crit_fg,
        /* banner buttons */
        surface, text, border, btn_hover,
        danger_bg, danger_bg, danger_hover);
    g_string_append_printf(
        css_buf,
        "paned > separator {\n"
        "  background-color: %s;\n"
        "  min-width: 1px;\n"
        "  min-height: 1px;\n"
        "}\n"
        ".td-tree-scroll {\n"
        "  background-color: %s;\n"
        "}\n"
        "treeview.td-tree {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  font-family: \"Lato\", sans-serif;\n"
        "  font-size: 12.5px;\n"
        "  font-feature-settings: \"tnum\";\n"
        "  border: none;\n"
        "}\n"
        "treeview.td-tree header button {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  border: none;\n"
        "  border-bottom: 1px solid %s;\n"
        "  border-right: 1px solid %s;\n"
        "  border-radius: 0;\n"
        "  box-shadow: none;\n"
        "  padding: 6px 8px;\n"
        "  font-family: \"Archivo\", \"Lato\", sans-serif;\n"
        "  font-size: 11px;\n"
        "  font-weight: 700;\n"
        "}\n"
        "treeview.td-tree header button:hover {\n"
        "  color: %s;\n"
        "  background-color: %s;\n"
        "}\n"
        "treeview.td-tree:selected {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        "treeview.td-tree row:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "treeview.td-tree.progressbar,\n"
        "treeview.td-tree progressbar progress {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  border: none;\n"
        "  border-radius: 3px;\n"
        "  min-height: 6px;\n"
        "  color: transparent;\n"
        "}\n"
        "treeview.td-tree.trough,\n"
        "treeview.td-tree progressbar trough {\n"
        "  background-image: none;\n"
        "  background-color: %s;\n"
        "  border: none;\n"
        "  border-radius: 3px;\n"
        "  min-height: 6px;\n"
        "}\n"
        ".td-inspector {\n"
        "  background-color: %s;\n"
        "  border-left: 1px solid %s;\n"
        "  color: %s;\n"
        "}\n"
        ".td-inspector-title {\n"
        "  font-family: \"Archivo\", \"Lato\", sans-serif;\n"
        "  font-size: 16px;\n"
        "  font-weight: 700;\n"
        "  color: %s;\n"
        "}\n"
        ".td-inspector-sub {\n"
        "  font-size: 12px;\n"
        "  color: %s;\n"
        "}\n"
        ".td-section-label {\n"
        "  font-family: \"Archivo\", \"Lato\", sans-serif;\n"
        "  font-size: 10.5px;\n"
        "  font-weight: 700;\n"
        "  letter-spacing: 0.6px;\n"
        "  color: %s;\n"
        "}\n"
        ".td-clue-box {\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px;\n"
        "  padding: 8px 10px;\n"
        "}\n"
        ".td-stat-ledger {\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 6px;\n"
        "}\n"
        ".td-ledger-cell {\n"
        "  padding: 6px 10px;\n"
        "}\n"
        ".td-ledger-row-sep {\n"
        "  border-bottom: 1px solid %s;\n"
        "}\n"
        ".td-ledger-col-sep {\n"
        "  border-left: 1px solid %s;\n"
        "}\n"
        ".td-stat-label {\n"
        "  font-size: 10px;\n"
        "  font-weight: 700;\n"
        "  letter-spacing: 0.4px;\n"
        "  color: %s;\n"
        "}\n"
        ".td-stat-val {\n"
        "  font-family: \"Archivo\", \"Lato\", sans-serif;\n"
        "  font-size: 13px;\n"
        "  font-weight: 700;\n"
        "  font-feature-settings: \"tnum\";\n"
        "  color: %s;\n"
        "}\n"
        ".td-stat-sub {\n"
        "  font-size: 10.5px;\n"
        "  font-feature-settings: \"tnum\";\n"
        "  color: %s;\n"
        "}\n"
        ".td-proc-row {\n"
        "  background-color: transparent;\n"
        "  border: none;\n"
        "  border-bottom: 1px solid %s;\n"
        "  padding: 5px 4px;\n"
        "}\n"
        ".td-proc-row:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        ".td-proc-row.selected {\n"
        "  background-color: %s;\n"
        "  border-bottom-color: %s;\n"
        "}\n",
        /* paned separator */
        border,
        /* treeview */
        surface, surface, text,
        surface_alt, text_muted, border, border,
        text, btn_hover,
        accent_soft, text,
        row_hover,
        accent, bar_track,
        /* inspector */
        surface, border, text,
        text, text_muted, text_muted,
        surface_alt, border,
        /* stat ledger */
        surface_alt, border, border, border, text_muted, text, text_muted,
        /* proc rows */
        border, row_hover, accent_soft, accent);
    g_string_append_printf(
        css_buf,
        ".td-mono {\n"
        "  font-family: \"DejaVu Sans Mono\", monospace;\n"
        "  font-size: 11px;\n"
        "  font-feature-settings: \"tnum\";\n"
        "}\n"
        ".td-muted {\n"
        "  color: %s;\n"
        "}\n"
        ".td-ok {\n"
        "  color: %s;\n"
        "  font-weight: 600;\n"
        "}\n"
        ".td-protected-tag {\n"
        "  font-size: 11px;\n"
        "  font-weight: 700;\n"
        "  color: %s;\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 4px;\n"
        "  padding: 1px 6px;\n"
        "}\n"
        ".td-statusbar {\n"
        "  background-color: %s;\n"
        "  border-top: 1px solid %s;\n"
        "  padding: 4px 12px;\n"
        "  font-family: \"Lato\", sans-serif;\n"
        "  font-size: 11.5px;\n"
        "  font-feature-settings: \"tnum\";\n"
        "  color: %s;\n"
        "}\n"
        ".td-toast {\n"
        "  background-color: %s;\n"
        "  border-top: 1px solid %s;\n"
        "  padding: 6px 12px;\n"
        "  color: %s;\n"
        "}\n"
        ".td-toast.warn {\n"
        "  background-color: %s;\n"
        "  border-top: 1px solid %s;\n"
        "  color: %s;\n"
        "}\n"
        ".td-empty-state {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        "popover.td-popover {\n"
        "  background-color: %s;\n"
        "  border: 1px solid %s;\n"
        "  border-radius: 8px;\n"
        "  padding: 6px;\n"
        "  color: %s;\n"
        "}\n"
        "popover.td-popover modelbutton, popover.td-popover button.td-menu-item {\n"
        "  background-image: none;\n"
        "  background-color: transparent;\n"
        "  border: none;\n"
        "  border-radius: 5px;\n"
        "  box-shadow: none;\n"
        "  padding: 5px 10px;\n"
        "  color: %s;\n"
        "  font-weight: 500;\n"
        "}\n"
        "popover.td-popover modelbutton:hover, popover.td-popover button.td-menu-item:hover {\n"
        "  background-color: %s;\n"
        "}\n"
        "popover.td-popover button.td-menu-item:checked {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "  font-weight: 700;\n"
        "}\n"
        "separator.td-sep {\n"
        "  background-color: %s;\n"
        "  min-height: 1px;\n"
        "  margin: 4px 0;\n"
        "}\n"
        "dialog.td-dialog {\n"
        "  background-color: %s;\n"
        "  color: %s;\n"
        "}\n"
        "scrollbar slider {\n"
        "  min-width: 6px;\n"
        "  min-height: 6px;\n"
        "  border-radius: 3px;\n"
        "  background-color: %s;\n"
        "  border: 2px solid transparent;\n"
        "}\n",
        /* muted, ok, protected */
        text_muted, ok_fg,
        text_muted, surface_alt, border,
        /* statusbar */
        header_bg, border, text_muted,
        /* toast */
        surface_alt, border, text,
        warn_bg, warn_border, warn_fg,
        /* empty state */
        surface, text_muted,
        /* popover */
        surface, border, text, text, btn_hover, accent_soft, accent,
        /* sep */
        border,
        /* dialog */
        surface, text,
        /* scrollbar */
        is_dark ? "#3D4658" : "#BCC5D4"
    );

    if (!provider_slot) {
        g_string_free(css_buf, TRUE);
        return;
    }

    GdkScreen *screen = gdk_screen_get_default();
    if (!*provider_slot) {
        *provider_slot = gtk_css_provider_new();
        if (screen) {
            gtk_style_context_add_provider_for_screen(
                screen,
                GTK_STYLE_PROVIDER(*provider_slot),
                GTK_STYLE_PROVIDER_PRIORITY_APPLICATION);
        }
    }

    GError *err = NULL;
    if (!gtk_css_provider_load_from_data(*provider_slot, css_buf->str, (gssize)css_buf->len, &err)) {
        g_warning("TaskDetective CSS error: %s", err ? err->message : "unknown");
        g_clear_error(&err);
    }
    g_string_free(css_buf, TRUE);
}
