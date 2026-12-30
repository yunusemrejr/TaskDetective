#include "desktop_db.h"

#include <ctype.h>
#include <dirent.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void str_to_lower_copy(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; src[i] != '\0' && i + 1 < dst_sz; i++) {
        dst[i] = (char)tolower((unsigned char)src[i]);
    }
    dst[i] = '\0';
}

static void trim_crlf(char *s) {
    size_t len = strlen(s);
    while (len > 0 && (s[len - 1] == '\n' || s[len - 1] == '\r' || s[len - 1] == ' ' || s[len - 1] == '\t')) {
        s[--len] = '\0';
    }
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

void td_systemd_unescape(const char *src, char *dst, size_t dst_sz) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t out = 0;
    for (size_t i = 0; src[i] != '\0' && out + 1 < dst_sz; ) {
        if (src[i] == '\\' && src[i + 1] == 'x' &&
            src[i + 2] != '\0' && src[i + 3] != '\0') {
            int hi = hex_val(src[i + 2]);
            int lo = hex_val(src[i + 3]);
            if (hi >= 0 && lo >= 0) {
                unsigned char ch = (unsigned char)((hi << 4) | lo);
                if (ch >= 0x20 && ch < 0x7f) {
                    dst[out++] = (char)ch;
                } else {
                    dst[out++] = ' ';
                }
                i += 4;
                continue;
            }
        }
        dst[out++] = src[i++];
    }
    dst[out] = '\0';
}

static void extract_exec_base(const char *exec_val, char *out, size_t out_sz) {
    out[0] = '\0';
    if (!exec_val || !*exec_val) return;

    const char *p = exec_val;
    while (*p == ' ' || *p == '\t') p++;

    /* Skip env VAR=VAL prefixes */
    for (int iter = 0; iter < 8 && *p; iter++) {
        const char *tok_start = p;
        bool in_quote = false;
        char quote = 0;
        if (*p == '"' || *p == '\'') {
            in_quote = true;
            quote = *p++;
            tok_start = p;
        }
        while (*p && (in_quote ? (*p != quote) : (*p != ' ' && *p != '\t'))) {
            p++;
        }
        size_t tok_len = (size_t)(p - tok_start);
        if (in_quote && *p == quote) p++;
        while (*p == ' ' || *p == '\t') p++;

        if (tok_len == 0) continue;

        char tok[256];
        if (tok_len >= sizeof(tok)) tok_len = sizeof(tok) - 1;
        memcpy(tok, tok_start, tok_len);
        tok[tok_len] = '\0';

        /* Skip env command and KEY=VALUE assignments */
        const char *slash = strrchr(tok, '/');
        const char *base = slash ? slash + 1 : tok;
        if (strcmp(base, "env") == 0 || strchr(tok, '=') != NULL) {
            continue;
        }
        /* For flatpak run, skip to --command= or flatpak app id */
        if (strcmp(base, "flatpak") == 0) {
            const char *cmd_flag = strstr(exec_val, "--command=");
            if (cmd_flag) {
                cmd_flag += 10;
                const char *end = cmd_flag;
                while (*end && *end != ' ' && *end != '\t') end++;
                size_t clen = (size_t)(end - cmd_flag);
                if (clen >= sizeof(tok)) clen = sizeof(tok) - 1;
                memcpy(tok, cmd_flag, clen);
                tok[clen] = '\0';
                slash = strrchr(tok, '/');
                base = slash ? slash + 1 : tok;
            }
        }
        str_to_lower_copy(base, out, out_sz);
        return;
    }
}

void td_desktop_db_init(TdDesktopDb *db) {
    memset(db, 0, sizeof(*db));
}

void td_desktop_db_free(TdDesktopDb *db) {
    if (!db) return;
    free(db->entries);
    db->entries = NULL;
    db->count = 0;
    db->cap = 0;
}

static bool db_push(TdDesktopDb *db, const TdDesktopEntry *entry) {
    if (db->count == db->cap) {
        size_t new_cap = db->cap ? db->cap * 2 : 128;
        if (new_cap > SIZE_MAX / sizeof(*db->entries)) return false;
        TdDesktopEntry *tmp = realloc(db->entries, new_cap * sizeof(*db->entries));
        if (!tmp) return false;
        db->entries = tmp;
        db->cap = new_cap;
    }
    db->entries[db->count++] = *entry;
    return true;
}

static void parse_desktop_file(TdDesktopDb *db, const char *path, const char *filename) {
    FILE *f = fopen(path, "r");
    if (!f) return;

    TdDesktopEntry entry;
    memset(&entry, 0, sizeof(entry));

    size_t flen = strlen(filename);
    if (flen > 8 && strcmp(filename + flen - 8, ".desktop") == 0) {
        char id_raw[128];
        size_t id_len = flen - 8;
        if (id_len >= sizeof(id_raw)) id_len = sizeof(id_raw) - 1;
        memcpy(id_raw, filename, id_len);
        id_raw[id_len] = '\0';
        str_to_lower_copy(id_raw, entry.desktop_id, sizeof(entry.desktop_id));
    }

    char line[1024];
    bool in_main_section = false;
    bool no_display = false;

    while (fgets(line, sizeof(line), f)) {
        trim_crlf(line);
        if (line[0] == '\0' || line[0] == '#') continue;
        if (line[0] == '[') {
            if (strcmp(line, "[Desktop Entry]") == 0) {
                in_main_section = true;
            } else {
                if (in_main_section) break;
                in_main_section = false;
            }
            continue;
        }
        if (!in_main_section) continue;

        char *eq = strchr(line, '=');
        if (!eq) continue;
        *eq = '\0';
        const char *key = line;
        const char *val = eq + 1;

        if (strcmp(key, "Name") == 0 && entry.name[0] == '\0') {
            snprintf(entry.name, sizeof(entry.name), "%s", val);
        } else if (strcmp(key, "Icon") == 0 && entry.icon[0] == '\0') {
            snprintf(entry.icon, sizeof(entry.icon), "%s", val);
        } else if (strcmp(key, "Exec") == 0 && entry.exec_base[0] == '\0') {
            extract_exec_base(val, entry.exec_base, sizeof(entry.exec_base));
        } else if (strcmp(key, "StartupWMClass") == 0 && entry.wm_class[0] == '\0') {
            str_to_lower_copy(val, entry.wm_class, sizeof(entry.wm_class));
        } else if (strcmp(key, "X-Flatpak") == 0 && entry.flatpak_id[0] == '\0') {
            str_to_lower_copy(val, entry.flatpak_id, sizeof(entry.flatpak_id));
        } else if (strcmp(key, "X-SnapInstanceName") == 0 && entry.snap_name[0] == '\0') {
            str_to_lower_copy(val, entry.snap_name, sizeof(entry.snap_name));
        } else if (strcmp(key, "NoDisplay") == 0 && strcmp(val, "true") == 0) {
            no_display = true;
        }
    }
    fclose(f);

    /* Keep entries with a display name (even NoDisplay ones for background agents like bridge) */
    if (entry.name[0] != '\0' && (!no_display || entry.exec_base[0] != '\0')) {
        db_push(db, &entry);
    }
}

static void scan_desktop_dir(TdDesktopDb *db, const char *dir_path) {
    DIR *dir = opendir(dir_path);
    if (!dir) return;

    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
        size_t len = strlen(de->d_name);
        if (len <= 8 || strcmp(de->d_name + len - 8, ".desktop") != 0) continue;

        char full[512];
        int n = snprintf(full, sizeof(full), "%s/%s", dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(full)) continue;
        parse_desktop_file(db, full, de->d_name);
    }
    closedir(dir);
}

void td_desktop_db_load_system(TdDesktopDb *db) {
    const char *home = getenv("HOME");
    if (home && *home) {
        char user_apps[512];
        snprintf(user_apps, sizeof(user_apps), "%s/.local/share/applications", home);
        scan_desktop_dir(db, user_apps);

        char user_flatpak[512];
        snprintf(user_flatpak, sizeof(user_flatpak), "%s/.local/share/flatpak/exports/share/applications", home);
        scan_desktop_dir(db, user_flatpak);
    }
    scan_desktop_dir(db, "/var/lib/flatpak/exports/share/applications");
    scan_desktop_dir(db, "/var/lib/snapd/desktop/applications");
    scan_desktop_dir(db, "/usr/local/share/applications");
    scan_desktop_dir(db, "/usr/share/applications");
}

static bool ends_with_ci(const char *haystack, const char *suffix) {
    size_t hlen = strlen(haystack);
    size_t slen = strlen(suffix);
    if (slen == 0 || slen > hlen) return false;
    return strcmp(haystack + hlen - slen, suffix) == 0;
}

const TdDesktopEntry *td_desktop_db_lookup(const TdDesktopDb *db,
                                           const char *app_id,
                                           const char *exec_base) {
    if (!db || db->count == 0) return NULL;

    char id_low[128] = {0};
    char exec_low[128] = {0};
    if (app_id) str_to_lower_copy(app_id, id_low, sizeof(id_low));
    if (exec_base) str_to_lower_copy(exec_base, exec_low, sizeof(exec_low));

    /* Pass 1: exact desktop_id / flatpak_id / snap_name match */
    if (id_low[0] != '\0') {
        for (size_t i = 0; i < db->count; i++) {
            const TdDesktopEntry *e = &db->entries[i];
            if (strcmp(e->desktop_id, id_low) == 0 ||
                (e->flatpak_id[0] && strcmp(e->flatpak_id, id_low) == 0) ||
                (e->snap_name[0] && strcmp(e->snap_name, id_low) == 0) ||
                (e->wm_class[0] && strcmp(e->wm_class, id_low) == 0)) {
                return e;
            }
        }
        /* Also check suffix match like "com.google.chrome" -> desktop_id "google-chrome" or reverse */
        for (size_t i = 0; i < db->count; i++) {
            const TdDesktopEntry *e = &db->entries[i];
            char suffix[140];
            snprintf(suffix, sizeof(suffix), ".%s", id_low);
            if (ends_with_ci(e->desktop_id, suffix) ||
                (e->flatpak_id[0] && ends_with_ci(e->flatpak_id, suffix))) {
                return e;
            }
        }
    }

    /* Pass 2: exact exec_base or wm_class match */
    if (exec_low[0] != '\0') {
        /* Avoid matching generic interpreters (including versioned python3.x) to random desktop apps */
        if (strncmp(exec_low, "python", 6) != 0 &&
            strncmp(exec_low, "node", 4) != 0 && strcmp(exec_low, "bash") != 0 &&
            strcmp(exec_low, "sh") != 0 && strcmp(exec_low, "zsh") != 0 &&
            strcmp(exec_low, "fish") != 0 && strcmp(exec_low, "java") != 0 &&
            strcmp(exec_low, "electron") != 0 && strcmp(exec_low, "env") != 0 &&
            strcmp(exec_low, "bwrap") != 0) {
            for (size_t i = 0; i < db->count; i++) {
                const TdDesktopEntry *e = &db->entries[i];
                if ((e->exec_base[0] && strcmp(e->exec_base, exec_low) == 0) ||
                    strcmp(e->desktop_id, exec_low) == 0 ||
                    (e->wm_class[0] && strcmp(e->wm_class, exec_low) == 0)) {
                    return e;
                }
            }
        }
    }

    return NULL;
}

void td_humanize_name(const char *raw, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    if (!raw || !*raw) {
        out[0] = '\0';
        return;
    }
    /* Well-known crisp display overrides */
    if (strcasecmp(raw, "google-chrome") == 0 || strcasecmp(raw, "com.google.chrome") == 0 || strcasecmp(raw, "chrome") == 0) {
        snprintf(out, out_sz, "Google Chrome");
        return;
    }
    if (strcasecmp(raw, "org.gnome.shell") == 0 || strcasecmp(raw, "gnome-shell") == 0) {
        snprintf(out, out_sz, "GNOME Shell");
        return;
    }
    if (strcasecmp(raw, "gvfs-daemon") == 0) {
        snprintf(out, out_sz, "GVFS Virtual Filesystem");
        return;
    }
    if (strcasecmp(raw, "dbus") == 0 || strcasecmp(raw, "dbus-daemon") == 0) {
        snprintf(out, out_sz, "D-Bus Session Bus");
        return;
    }
    if (strcasecmp(raw, "at-spi-dbus-bus") == 0) {
        snprintf(out, out_sz, "Accessibility Bus");
        return;
    }
    if (strcasecmp(raw, "waydroid") == 0) {
        snprintf(out, out_sz, "Waydroid (Android)");
        return;
    }

    size_t j = 0;
    bool cap_next = true;
    for (size_t i = 0; raw[i] != '\0' && j + 1 < out_sz; i++) {
        char c = raw[i];
        if (c == '-' || c == '_') {
            if (j > 0 && out[j - 1] != ' ') {
                out[j++] = ' ';
            }
            cap_next = true;
        } else {
            if (cap_next && isalpha((unsigned char)c)) {
                out[j++] = (char)toupper((unsigned char)c);
                cap_next = false;
            } else {
                out[j++] = c;
                if (c == ' ') cap_next = true;
                else cap_next = false;
            }
        }
    }
    while (j > 0 && out[j - 1] == ' ') j--;
    out[j] = '\0';
}
