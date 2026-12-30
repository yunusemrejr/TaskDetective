#include "grouper.h"

#include <ctype.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* -------------------------------------------------------------------------
 * String & path helpers
 * ------------------------------------------------------------------------- */

static void copy_str(char *dst, size_t dst_sz, const char *src) {
    if (!dst || dst_sz == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_sz) len = dst_sz - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

static void str_lower_copy(char *dst, size_t dst_sz, const char *src) {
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

static bool starts_with(const char *s, const char *prefix) {
    size_t plen = strlen(prefix);
    return strncmp(s, prefix, plen) == 0;
}

static bool ends_with(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen > slen) return false;
    return strcmp(s + slen - xlen, suffix) == 0;
}

static void strip_suffix(char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t xlen = strlen(suffix);
    if (xlen > 0 && slen >= xlen && strcmp(s + slen - xlen, suffix) == 0) {
        s[slen - xlen] = '\0';
    }
}

static void strip_deleted_suffix(char *s) {
    strip_suffix(s, " (deleted)");
}

static void path_basename_copy(const char *path, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return;
    out[0] = '\0';
    if (!path || !*path) return;

    char tmp[TD_MAX_PATH];
    copy_str(tmp, sizeof(tmp), path);
    strip_deleted_suffix(tmp);

    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    const char *slash = strrchr(tmp, '/');
    const char *base = slash ? slash + 1 : tmp;
    copy_str(out, out_sz, base);
}

static bool is_all_digits(const char *s) {
    if (!s || !*s) return false;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p)) return false;
    }
    return true;
}

static bool is_all_hex(const char *s, size_t min_len, size_t max_len) {
    size_t len = strlen(s);
    if (len < min_len || len > max_len) return false;
    for (size_t i = 0; i < len; i++) {
        if (!isxdigit((unsigned char)s[i])) return false;
    }
    return true;
}

/* Matches UUID format xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (36 chars) */
static bool is_uuid_str(const char *s) {
    if (!s || strlen(s) != 36) return false;
    for (size_t i = 0; i < 36; i++) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else if (!isxdigit((unsigned char)s[i])) {
            return false;
        }
    }
    return true;
}

/* Strip trailing -<digits>, -<32 hex>, or -<uuid> from systemd scope IDs */
static void strip_trailing_instance(char *s) {
    size_t len = strlen(s);

    /* -xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx (37 chars) */
    if (len > 37 && s[len - 37] == '-' && is_uuid_str(s + len - 36)) {
        s[len - 37] = '\0';
        return;
    }

    char *dash = strrchr(s, '-');
    if (!dash || dash == s) return;
    const char *tail = dash + 1;
    if (is_all_digits(tail) || is_all_hex(tail, 32, 32)) {
        *dash = '\0';
    }
}

/* Truncate container hex ID after prefix to keep group keys clean & readable */
static void shorten_container_id(const char *prefix, const char *raw_id, char *out, size_t out_sz) {
    char id_part[128];
    copy_str(id_part, sizeof(id_part), raw_id);
    if (strlen(id_part) > 12 && is_all_hex(id_part, 13, 127)) {
        id_part[12] = '\0';
    }
    snprintf(out, out_sz, "%s-%s", prefix, id_part);
}

static void canonicalize_app_alias(char *id, size_t id_sz) {
    if (!id || id_sz == 0 || !*id) return;

    char low[TD_MAX_KEY];
    str_lower_copy(low, sizeof(low), id);

    if (strcmp(low, "com.google.chrome") == 0 ||
        strcmp(low, "google-chrome") == 0 ||
        strcmp(low, "google-chrome-stable") == 0 ||
        strcmp(low, "chrome") == 0) {
        copy_str(id, id_sz, "google-chrome");
    } else if (strcmp(low, "org.mozilla.firefox") == 0 ||
               strcmp(low, "firefox") == 0 ||
               strcmp(low, "firefox-esr") == 0) {
        copy_str(id, id_sz, "firefox");
    } else if (strcmp(low, "com.visualstudio.code") == 0 ||
               strcmp(low, "code") == 0 ||
               strcmp(low, "code-oss") == 0 ||
               strcmp(low, "vscode") == 0) {
        copy_str(id, id_sz, "code");
    }
}

static bool is_terminal_spawn_unit(const char *name) {
    return starts_with(name, "ptyxis-spawn-") ||
           starts_with(name, "vte-spawn-") ||
           strcmp(name, "gnome-terminal-server.service") == 0 ||
           starts_with(name, "kitty-") ||
           starts_with(name, "alacritty-") ||
           starts_with(name, "konsole-") ||
           starts_with(name, "tmux-spawn-");
}

static bool is_generic_dir_name(const char *name) {
    if (!name || !*name) return true;
    static const char *const skip[] = {
        "/", "home", "root", "tmp", "var", "usr", "opt", "etc", "proc", "sys",
        "dev", "run", "bin", "sbin", "lib", "lib64", "share", "local",
        "src", "dist", "build", "out", "cjs", "esm", "node_modules", ".bin",
        "scripts", "script", "app", "apps", "main", "server", "cli", "target",
        "debug", "release", "deps", "pycache", "__pycache__", "site-packages",
        "dist-packages", "venv", ".venv", NULL
    };
    for (int i = 0; skip[i] != NULL; i++) {
        if (strcasecmp(name, skip[i]) == 0) return true;
    }
    return false;
}

static bool is_home_root_path(const char *path) {
    if (!path || !*path) return true;
    char tmp[TD_MAX_PATH];
    copy_str(tmp, sizeof(tmp), path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/') {
        tmp[--len] = '\0';
    }
    if (strcmp(tmp, "/") == 0 || strcmp(tmp, "/root") == 0 ||
        strcmp(tmp, "/tmp") == 0 || strcmp(tmp, "/var/tmp") == 0 ||
        strcmp(tmp, "/home") == 0) {
        return true;
    }
    if (starts_with(tmp, "/home/")) {
        const char *rest = tmp + 6;
        if (*rest != '\0' && strchr(rest, '/') == NULL) {
            return true;
        }
    }
    return false;
}

static bool extract_meaningful_cwd(const char *cwd, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    if (!cwd || !*cwd || is_home_root_path(cwd)) return false;

    char base[TD_MAX_NAME];
    path_basename_copy(cwd, base, sizeof(base));
    if (base[0] == '\0' || is_generic_dir_name(base)) return false;

    copy_str(out, out_sz, base);
    return true;
}

/* Walk backwards through parent directories of a script path, skipping generic
 * folders such as /bin/, /dist/, /build/, /src/, /lib/, /node_modules/. */
static bool extract_script_project_dir(const char *script_path, char *out, size_t out_sz) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';
    if (!script_path || !*script_path) return false;

    char buf[TD_MAX_CMDLINE];
    copy_str(buf, sizeof(buf), script_path);

    /* Strip filename */
    char *slash = strrchr(buf, '/');
    if (!slash) return false;
    if (slash == buf) return false;
    *slash = '\0';

    for (int depth = 0; depth < 6; depth++) {
        if (buf[0] == '\0' || is_home_root_path(buf)) return false;
        slash = strrchr(buf, '/');
        const char *seg = slash ? slash + 1 : buf;
        if (seg[0] != '\0' && !is_generic_dir_name(seg)) {
            /* If inside node_modules/<pkg>, prefer <pkg> directly */
            copy_str(out, out_sz, seg);
            return true;
        }
        if (!slash || slash == buf) return false;
        *slash = '\0';
    }
    return false;
}

/* -------------------------------------------------------------------------
 * 1. Cgroup v2 classifier
 * ------------------------------------------------------------------------- */

static TdCgroupKind classify_unit_segment(const char *seg,
                                          bool is_leaf,
                                          bool in_user_slice,
                                          bool in_system_slice,
                                          char *out_id,
                                          size_t out_id_sz) {
    if (!seg || !*seg) return TD_CG_NONE;

    /* Terminal spawn scopes/services */
    if (is_terminal_spawn_unit(seg)) {
        char id[TD_MAX_KEY];
        copy_str(id, sizeof(id), seg);
        strip_suffix(id, ".scope");
        strip_suffix(id, ".service");
        copy_str(out_id, out_id_sz, id);
        return TD_CG_TERMINAL_SPAWN;
    }

    /* app-gnome-ptyxis-spawn-... or app-vte-spawn-... */
    if (ends_with(seg, ".scope") && starts_with(seg, "app-")) {
        const char *inner = starts_with(seg, "app-gnome-") ? seg + 10 : seg + 4;
        if (is_terminal_spawn_unit(inner)) {
            char id[TD_MAX_KEY];
            copy_str(id, sizeof(id), inner);
            strip_suffix(id, ".scope");
            copy_str(out_id, out_id_sz, id);
            return TD_CG_TERMINAL_SPAWN;
        }
    }

    /* Flatpak scopes: app-flatpak-<appid>-<instance>.scope */
    if (starts_with(seg, "app-flatpak-") && ends_with(seg, ".scope")) {
        char id[TD_MAX_KEY];
        copy_str(id, sizeof(id), seg + 12);
        strip_suffix(id, ".scope");
        strip_trailing_instance(id);
        if (id[0] != '\0') {
            canonicalize_app_alias(id, sizeof(id));
            copy_str(out_id, out_id_sz, id);
            return TD_CG_APP_FLATPAK;
        }
    }

    /* Snap scopes/services: snap.<name>.<app>-<uuid>.scope or .service */
    if (starts_with(seg, "snap.") && (ends_with(seg, ".scope") || ends_with(seg, ".service"))) {
        const char *name_start = seg + 5;
        const char *dot = strchr(name_start, '.');
        size_t len = dot ? (size_t)(dot - name_start) : strlen(name_start);
        if (!dot) {
            /* Strip .scope / .service if there was no second dot */
            char tmp[TD_MAX_KEY];
            copy_str(tmp, sizeof(tmp), name_start);
            strip_suffix(tmp, ".scope");
            strip_suffix(tmp, ".service");
            if (tmp[0] != '\0') {
                canonicalize_app_alias(tmp, sizeof(tmp));
                copy_str(out_id, out_id_sz, tmp);
                return TD_CG_APP_SNAP;
            }
        } else if (len > 0) {
            char id[TD_MAX_KEY];
            if (len >= sizeof(id)) len = sizeof(id) - 1;
            memcpy(id, name_start, len);
            id[len] = '\0';
            canonicalize_app_alias(id, sizeof(id));
            copy_str(out_id, out_id_sz, id);
            return TD_CG_APP_SNAP;
        }
    }

    /* Desktop app scopes: app-gnome-<name>-<pid>.scope or app-<name>-<pid>.scope */
    if (starts_with(seg, "app-") && ends_with(seg, ".scope")) {
        char id[TD_MAX_KEY];
        if (starts_with(seg, "app-gnome-")) {
            copy_str(id, sizeof(id), seg + 10);
        } else if (starts_with(seg, "app-kde-")) {
            copy_str(id, sizeof(id), seg + 8);
        } else {
            copy_str(id, sizeof(id), seg + 4);
        }
        strip_suffix(id, ".scope");
        strip_trailing_instance(id);
        strip_suffix(id, ".desktop");

        if (id[0] != '\0' &&
            strcasecmp(id, "gnome-session-manager") != 0 &&
            strcasecmp(id, "session-manager") != 0) {
            canonicalize_app_alias(id, sizeof(id));
            copy_str(out_id, out_id_sz, id);
            return TD_CG_APP_DESKTOP;
        }
    }

    /* Containers encoded as scope units */
    if (starts_with(seg, "docker-") && ends_with(seg, ".scope")) {
        char raw[TD_MAX_KEY];
        copy_str(raw, sizeof(raw), seg + 7);
        strip_suffix(raw, ".scope");
        if (raw[0] != '\0') {
            shorten_container_id("docker", raw, out_id, out_id_sz);
            return TD_CG_CONTAINER;
        }
    }
    if (starts_with(seg, "libpod-") && ends_with(seg, ".scope")) {
        char raw[TD_MAX_KEY];
        copy_str(raw, sizeof(raw), seg + 7);
        strip_suffix(raw, ".scope");
        if (raw[0] != '\0') {
            shorten_container_id("libpod", raw, out_id, out_id_sz);
            return TD_CG_CONTAINER;
        }
    }

    /* User and system systemd services (match leaf segment only so ancestor
     * user@1000.service never swallows child slices/scopes) */
    if (is_leaf && ends_with(seg, ".service")) {
        char id[TD_MAX_KEY];
        copy_str(id, sizeof(id), seg);
        strip_suffix(id, ".service");
        char *at = strchr(id, '@');
        if (at && at != id) {
            *at = '\0';
        }
        if (id[0] != '\0') {
            if (in_user_slice) {
                copy_str(out_id, out_id_sz, id);
                return TD_CG_USER_SERVICE;
            }
            if (in_system_slice) {
                copy_str(out_id, out_id_sz, id);
                return TD_CG_SYSTEM_SERVICE;
            }
        }
    }

    return TD_CG_NONE;
}

TdCgroupKind td_classify_cgroup(const char *cgroup, char *out_id, size_t out_id_sz) {
    if (out_id && out_id_sz > 0) out_id[0] = '\0';
    if (!cgroup || !*cgroup) return TD_CG_NONE;

    char unesc[TD_MAX_CGROUP * 2];
    td_systemd_unescape(cgroup, unesc, sizeof(unesc));

    /* Trim trailing whitespace and slashes */
    size_t len = strlen(unesc);
    while (len > 0 && (unesc[len - 1] == '\n' || unesc[len - 1] == '\r' ||
                       unesc[len - 1] == ' '  || unesc[len - 1] == '\t' ||
                       (len > 1 && unesc[len - 1] == '/'))) {
        unesc[--len] = '\0';
    }
    if (len == 0 || strcmp(unesc, "/") == 0) return TD_CG_NONE;

    /* Check container path markers across the whole path first
     * (e.g. /lxc.payload.waydroid/system.slice/foo.service -> waydroid). */
    const char *lxc = strstr(unesc, "lxc.payload.");
    if (lxc && (lxc == unesc || lxc[-1] == '/')) {
        const char *name = lxc + 12;
        const char *end = strchr(name, '/');
        size_t nlen = end ? (size_t)(end - name) : strlen(name);
        if (nlen > 0 && out_id && out_id_sz > 0) {
            if (nlen >= out_id_sz) nlen = out_id_sz - 1;
            memcpy(out_id, name, nlen);
            out_id[nlen] = '\0';
        }
        return TD_CG_CONTAINER;
    }

    const char *docker_dir = strstr(unesc, "/docker/");
    if (docker_dir) {
        const char *raw = docker_dir + 8;
        const char *end = strchr(raw, '/');
        char id_buf[128];
        size_t nlen = end ? (size_t)(end - raw) : strlen(raw);
        if (nlen > 0) {
            if (nlen >= sizeof(id_buf)) nlen = sizeof(id_buf) - 1;
            memcpy(id_buf, raw, nlen);
            id_buf[nlen] = '\0';
            if (out_id && out_id_sz > 0) {
                shorten_container_id("docker", id_buf, out_id, out_id_sz);
            }
            return TD_CG_CONTAINER;
        }
    }

    bool in_user_slice   = (strstr(unesc, "/user.slice/") != NULL) || starts_with(unesc, "user.slice/");
    bool in_system_slice = (strstr(unesc, "/system.slice/") != NULL) || starts_with(unesc, "system.slice/");

    /* Inspect path segments from leaf backwards so nested scopes/services win. */
    char scratch[TD_MAX_CGROUP * 2];
    copy_str(scratch, sizeof(scratch), unesc);

    char *p = scratch + strlen(scratch);
    bool is_leaf = true;
    while (p > scratch) {
        while (p > scratch && p[-1] == '/') {
            *--p = '\0';
        }
        if (p == scratch) break;

        char *slash = strrchr(scratch, '/');
        const char *seg = slash ? slash + 1 : scratch;

        char tmp_id[TD_MAX_KEY] = {0};
        TdCgroupKind k = classify_unit_segment(seg, is_leaf, in_user_slice, in_system_slice,
                                               tmp_id, sizeof(tmp_id));
        if (k != TD_CG_NONE) {
            if (out_id && out_id_sz > 0) {
                copy_str(out_id, out_id_sz, tmp_id);
            }
            return k;
        }

        if (!slash) break;
        *slash = '\0';
        p = slash;
        is_leaf = false;
    }

    return TD_CG_NONE;
}

/* -------------------------------------------------------------------------
 * 2. Interpreter / wrapper unwrapper
 * ------------------------------------------------------------------------- */

static int tokenize_cmdline(const char *cmdline, char *buf, size_t buf_sz,
                            char **argv, int max_argv) {
    if (!cmdline || !*cmdline || !buf || buf_sz == 0 || max_argv <= 0) return 0;

    int argc = 0;
    const char *p = cmdline;
    size_t bi = 0;

    while (*p && argc < max_argv) {
        while (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r') p++;
        if (!*p) break;

        if (bi + 1 >= buf_sz) break;
        argv[argc++] = buf + bi;

        char quote = 0;
        while (*p) {
            if (!quote && (*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')) {
                break;
            }
            if (!quote && (*p == '\'' || *p == '"')) {
                quote = *p++;
                continue;
            }
            if (quote && *p == quote) {
                quote = 0;
                p++;
                continue;
            }
            if (*p == '\\' && quote != '\'' && p[1] != '\0') {
                p++;
            }
            if (bi + 1 < buf_sz) {
                buf[bi++] = *p;
            }
            p++;
        }
        buf[bi++] = '\0';
    }
    return argc;
}

static bool is_python_bin(const char *base_low) {
    if (strcmp(base_low, "python") == 0 ||
        strcmp(base_low, "python2") == 0 ||
        strcmp(base_low, "python3") == 0) {
        return true;
    }
    if (starts_with(base_low, "python3.") && isdigit((unsigned char)base_low[8])) return true;
    if (starts_with(base_low, "python2.") && isdigit((unsigned char)base_low[8])) return true;
    return false;
}

static void strip_leading_dot(char *s) {
    if (s && s[0] == '.' && s[1] != '\0' && s[1] != '.') {
        memmove(s, s + 1, strlen(s));
    }
}

static bool extract_python_venv_project(const char *path, char *out, size_t out_sz) {
    if (!path || !*path || !out || out_sz == 0) return false;
    static const char *const markers[] = { "/.venv/", "/venv/", "/.virtualenv/", NULL };
    for (int i = 0; markers[i] != NULL; i++) {
        const char *hit = strstr(path, markers[i]);
        if (!hit || hit == path) continue;

        char parent[TD_MAX_PATH];
        size_t len = (size_t)(hit - path);
        if (len >= sizeof(parent)) len = sizeof(parent) - 1;
        memcpy(parent, path, len);
        parent[len] = '\0';

        if (is_home_root_path(parent)) continue;

        char base[TD_MAX_NAME];
        path_basename_copy(parent, base, sizeof(base));
        if (base[0] == '\0' || is_generic_dir_name(base)) continue;

        strip_leading_dot(base);
        if (base[0] == '\0' || is_generic_dir_name(base)) continue;

        copy_str(out, out_sz, base);
        return true;
    }
    return false;
}

static bool is_python_stdlib_pkg(const char *pkg_low) {
    static const char *const stdlib[] = {
        "os", "sys", "io", "re", "json", "time", "math", "pathlib", "typing",
        "functools", "collections", "subprocess", "threading", "multiprocessing",
        "importlib", "types", "abc", "dataclasses", "unittest", "asyncio",
        "__future__", "argparse", "logging", "shutil", "tempfile", "signal",
        "socket", "http", "urllib", "email", "csv", "sqlite3", "hashlib", NULL
    };
    for (int i = 0; stdlib[i] != NULL; i++) {
        if (strcmp(pkg_low, stdlib[i]) == 0) return true;
    }
    return false;
}

static bool extract_python_pkg_token(const char *raw, char *out, size_t out_sz) {
    if (!raw || !*raw) return false;
    char pkg[TD_MAX_NAME];
    size_t j = 0;
    for (size_t i = 0; raw[i] != '\0' && j + 1 < sizeof(pkg); i++) {
        unsigned char c = (unsigned char)raw[i];
        if (isalnum(c) || c == '_') {
            pkg[j++] = (char)c;
        } else {
            break;
        }
    }
    pkg[j] = '\0';
    if (j < 2) return false;
    char low[TD_MAX_NAME];
    str_lower_copy(low, sizeof(low), pkg);
    if (is_python_stdlib_pkg(low)) return false;
    copy_str(out, out_sz, pkg);
    return true;
}

static bool extract_python_inline_pkg(char **argv, int argc, int start_idx,
                                      char *out, size_t out_sz) {
    if (!out || out_sz == 0) return false;
    out[0] = '\0';

    /* Pass 1: scan for "from <pkg>" in inline code */
    for (int i = start_idx; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "from") == 0 && i + 1 < argc) {
            if (extract_python_pkg_token(argv[i + 1], out, out_sz)) return true;
        }
        const char *p = a;
        while ((p = strstr(p, "from ")) != NULL) {
            if (p == a || !isalnum((unsigned char)p[-1])) {
                if (extract_python_pkg_token(p + 5, out, out_sz)) return true;
            }
            p += 5;
        }
    }

    /* Pass 2: trailing path argument (e.g. /home/yemre/.yuncontext) */
    for (int i = argc - 1; i >= start_idx; i--) {
        const char *a = argv[i];
        if (a[0] == '/' && strlen(a) > 1 && !is_home_root_path(a)) {
            char base[TD_MAX_NAME];
            path_basename_copy(a, base, sizeof(base));
            if (base[0] != '\0' && !is_generic_dir_name(base)) {
                strip_leading_dot(base);
                if (base[0] != '\0' && !is_generic_dir_name(base)) {
                    copy_str(out, out_sz, base);
                    return true;
                }
            }
        }
    }
    return false;
}

static bool is_generic_java_class(const char *s) {
    static const char *const generic[] = {
        "Main", "App", "Application", "Launcher", "Runner",
        "Bootstrap", "Server", "Start", NULL
    };
    for (int i = 0; generic[i] != NULL; i++) {
        if (strcasecmp(s, generic[i]) == 0) return true;
    }
    return false;
}

static bool is_generic_java_pkg_seg(const char *s) {
    static const char *const generic[] = {
        "runtime", "core", "app", "cli", "server", "service", "services",
        "main", "launcher", "bootstrap", "com", "org", "io", "net",
        "edu", "gov", "co", "de", "uk", "src", "impl", "internal",
        "api", "common", "util", "utils", NULL
    };
    for (int i = 0; generic[i] != NULL; i++) {
        if (strcasecmp(s, generic[i]) == 0) return true;
    }
    return false;
}

static bool extract_java_product_from_class(const char *fqcn, char *out, size_t out_sz) {
    if (!fqcn || !*fqcn || !out || out_sz == 0) return false;
    const char *dot = strrchr(fqcn, '.');
    const char *short_name = (dot && dot[1] != '\0') ? dot + 1 : fqcn;

    if (!is_generic_java_class(short_name)) {
        copy_str(out, out_sz, short_name);
        return true;
    }

    if (dot && dot > fqcn) {
        char pkg[TD_MAX_CMDLINE];
        size_t plen = (size_t)(dot - fqcn);
        if (plen >= sizeof(pkg)) plen = sizeof(pkg) - 1;
        memcpy(pkg, fqcn, plen);
        pkg[plen] = '\0';

        while (pkg[0] != '\0') {
            char *sep = strrchr(pkg, '.');
            const char *seg = sep ? sep + 1 : pkg;
            if (seg[0] != '\0' && strlen(seg) >= 2 && !is_generic_java_pkg_seg(seg)) {
                copy_str(out, out_sz, seg);
                return true;
            }
            if (!sep) break;
            *sep = '\0';
        }
    }
    return false;
}

static bool extract_first_jar_from_cp(const char *cp, char *out, size_t out_sz) {
    if (!cp || !*cp || !out || out_sz == 0) return false;
    const char *p = cp;
    while (*p) {
        const char *sep = p;
        while (*sep && *sep != ':' && *sep != ';') sep++;
        size_t len = (size_t)(sep - p);
        if (len > 4) {
            char entry[TD_MAX_PATH];
            if (len >= sizeof(entry)) len = sizeof(entry) - 1;
            memcpy(entry, p, len);
            entry[len] = '\0';

            size_t elen = strlen(entry);
            if (elen > 4 && strcasecmp(entry + elen - 4, ".jar") == 0) {
                char jar_base[TD_MAX_NAME];
                path_basename_copy(entry, jar_base, sizeof(jar_base));
                size_t jlen = strlen(jar_base);
                if (jlen > 4 && strcasecmp(jar_base + jlen - 4, ".jar") == 0) {
                    jar_base[jlen - 4] = '\0';
                }
                if (jar_base[0] != '\0') {
                    copy_str(out, out_sz, jar_base);
                    return true;
                }
            }
        }
        p = (*sep) ? sep + 1 : sep;
    }
    return false;
}

static bool is_generic_runtime_id(const char *id_low) {
    return is_python_bin(id_low) ||
           strcmp(id_low, "node") == 0 ||
           strcmp(id_low, "nodejs") == 0 ||
           strcmp(id_low, "mainthread") == 0 ||
           strcmp(id_low, "java") == 0 ||
           strcmp(id_low, "electron") == 0;
}

static bool is_generic_script_name(const char *base_low) {
    static const char *const generic[] = {
        "main.py", "app.py", "server.py", "cli.py", "__main__.py", "run.py",
        "manage.py", "start.py", "index.py", "bot.py", "worker.py",
        "index.js", "main.js", "app.js", "server.js", "cli.js", "run.js",
        "worker.js", "entry.js", "index.mjs", "main.mjs", "index.cjs",
        "main.ts", "app.ts", "server.ts", "index.ts",
        "main.rb", "app.rb", "server.rb", "main.php", "index.php", "main.pl",
        NULL
    };
    for (int i = 0; generic[i] != NULL; i++) {
        if (strcmp(base_low, generic[i]) == 0) return true;
    }
    return false;
}

static bool is_node_bin(const char *base_low, const char *raw_base) {
    return strcmp(base_low, "node") == 0 ||
           strcmp(base_low, "nodejs") == 0 ||
           strcmp(raw_base, "MainThread") == 0 ||
           strcmp(base_low, "mainthread") == 0;
}

static bool is_shell_name_low(const char *low) {
    return strcmp(low, "bash") == 0 ||
           strcmp(low, "sh") == 0 ||
           strcmp(low, "zsh") == 0 ||
           strcmp(low, "fish") == 0 ||
           strcmp(low, "dash") == 0 ||
           strcmp(low, "csh") == 0 ||
           strcmp(low, "tcsh") == 0 ||
           strcmp(low, "ksh") == 0;
}

static int skip_wrappers(char **argv, int argc) {
    int i = 0;
    for (int iter = 0; iter < 8 && i < argc; iter++) {
        char base[128];
        char base_low[128];
        path_basename_copy(argv[i], base, sizeof(base));
        str_lower_copy(base_low, sizeof(base_low), base);

        if (strcmp(base_low, "env") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strcmp(a, "-u") == 0 || strcmp(a, "-C") == 0 || strcmp(a, "-S") == 0 ||
                    strcmp(a, "--unset") == 0 || strcmp(a, "--chdir") == 0) {
                    i += (i + 1 < argc) ? 2 : 1;
                    continue;
                }
                if (a[0] == '-' || strchr(a, '=') != NULL) {
                    i++;
                    continue;
                }
                break;
            }
            continue;
        }
        if (strcmp(base_low, "sudo") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strcmp(a, "-u") == 0 || strcmp(a, "-g") == 0 || strcmp(a, "-C") == 0 ||
                    strcmp(a, "-D") == 0 || strcmp(a, "-h") == 0 || strcmp(a, "-p") == 0 ||
                    strcmp(a, "-r") == 0 || strcmp(a, "-t") == 0 || strcmp(a, "-U") == 0) {
                    i += (i + 1 < argc) ? 2 : 1;
                    continue;
                }
                if (a[0] == '-') { i++; continue; }
                break;
            }
            continue;
        }
        if (strcmp(base_low, "stdbuf") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strcmp(a, "-i") == 0 || strcmp(a, "-o") == 0 || strcmp(a, "-e") == 0) {
                    i += (i + 1 < argc) ? 2 : 1;
                    continue;
                }
                if (a[0] == '-') { i++; continue; }
                break;
            }
            continue;
        }
        if (strcmp(base_low, "nice") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strcmp(a, "-n") == 0) {
                    i += (i + 1 < argc) ? 2 : 1;
                    continue;
                }
                if (a[0] == '-') { i++; continue; }
                break;
            }
            continue;
        }
        if (strcmp(base_low, "ionice") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strcmp(a, "-c") == 0 || strcmp(a, "-n") == 0 ||
                    strcmp(a, "-p") == 0 || strcmp(a, "-P") == 0 || strcmp(a, "-u") == 0) {
                    i += (i + 1 < argc) ? 2 : 1;
                    continue;
                }
                if (a[0] == '-') { i++; continue; }
                break;
            }
            continue;
        }
        if (strcmp(base_low, "timeout") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (strcmp(a, "-s") == 0 || strcmp(a, "-k") == 0) {
                    i += (i + 1 < argc) ? 2 : 1;
                    continue;
                }
                if (a[0] == '-') { i++; continue; }
                /* First positional argument to timeout is the duration */
                i++;
                break;
            }
            continue;
        }
        if (strcmp(base_low, "systemd-inhibit") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                if (a[0] == '-') { i++; continue; }
                break;
            }
            continue;
        }
        if (strcmp(base_low, "bwrap") == 0) {
            i++;
            while (i < argc) {
                const char *a = argv[i];
                if (strcmp(a, "--") == 0) { i++; break; }
                /* 2-argument flags */
                if (strcmp(a, "--ro-bind") == 0 || strcmp(a, "--bind") == 0 ||
                    strcmp(a, "--dev-bind") == 0 || strcmp(a, "--ro-bind-try") == 0 ||
                    strcmp(a, "--bind-try") == 0 || strcmp(a, "--dev-bind-try") == 0 ||
                    strcmp(a, "--symlink") == 0 || strcmp(a, "--setenv") == 0 ||
                    strcmp(a, "--file") == 0 || strcmp(a, "--bind-data") == 0 ||
                    strcmp(a, "--ro-bind-data") == 0 || strcmp(a, "--chmod") == 0) {
                    i += (i + 2 < argc) ? 3 : (argc - i);
                    continue;
                }
                /* 1-argument flags */
                if (strcmp(a, "--tmpfs") == 0 || strcmp(a, "--dir") == 0 ||
                    strcmp(a, "--proc") == 0 || strcmp(a, "--dev") == 0 ||
                    strcmp(a, "--remount-ro") == 0 || strcmp(a, "--chdir") == 0 ||
                    strcmp(a, "--unsetenv") == 0 || strcmp(a, "--fd") == 0 ||
                    strcmp(a, "--info-fd") == 0 || strcmp(a, "--sync-fd") == 0 ||
                    strcmp(a, "--userns-block-fd") == 0 || strcmp(a, "--uid") == 0 ||
                    strcmp(a, "--gid") == 0 || strcmp(a, "--hostname") == 0 ||
                    strcmp(a, "--perms") == 0 || strcmp(a, "--size") == 0 ||
                    strcmp(a, "--seccomp") == 0 || strcmp(a, "--mqueue") == 0 ||
                    strcmp(a, "--lock-file") == 0 || strcmp(a, "--block-fd") == 0 ||
                    strcmp(a, "--level-prefix") == 0 || strcmp(a, "--args") == 0 ||
                    strcmp(a, "--exec-label") == 0 || strcmp(a, "--file-label") == 0 ||
                    strcmp(a, "--argv0") == 0) {
                    i += (i + 1 < argc) ? 2 : (argc - i);
                    continue;
                }
                if (a[0] == '-') { i++; continue; }
                break;
            }
            continue;
        }
        break;
    }
    return i;
}

static void pick_script_display(const char *script_arg,
                                const char *cwd_path,
                                bool prefer_folder_always,
                                char *out_name,
                                size_t out_sz) {
    char base[TD_MAX_NAME];
    char base_low[TD_MAX_NAME];
    path_basename_copy(script_arg, base, sizeof(base));
    str_lower_copy(base_low, sizeof(base_low), base);

    char folder[TD_MAX_NAME] = {0};
    bool has_folder = extract_script_project_dir(script_arg, folder, sizeof(folder));
    if (!has_folder) {
        has_folder = extract_meaningful_cwd(cwd_path, folder, sizeof(folder));
    }

    if (prefer_folder_always && has_folder) {
        copy_str(out_name, out_sz, folder);
        return;
    }

    if (is_generic_script_name(base_low) && has_folder) {
        copy_str(out_name, out_sz, folder);
        return;
    }

    if (base[0] != '\0') {
        copy_str(out_name, out_sz, base);
    } else if (has_folder) {
        copy_str(out_name, out_sz, folder);
    }
}

void td_unwrap_interpreter(const TdProcess *proc, char *out_name, size_t out_sz,
                           char *out_runtime, size_t rt_sz) {
    if (out_name && out_sz > 0) out_name[0] = '\0';
    if (out_runtime && rt_sz > 0) out_runtime[0] = '\0';
    if (!proc) return;

    char cmd_buf[TD_MAX_CMDLINE];
    char *argv[64];
    int argc = tokenize_cmdline(proc->cmdline, cmd_buf, sizeof(cmd_buf), argv, 64);
    int idx = skip_wrappers(argv, argc);

    char base[TD_MAX_NAME] = {0};
    char base_low[TD_MAX_NAME] = {0};
    if (idx < argc) {
        path_basename_copy(argv[idx], base, sizeof(base));
    } else if (proc->exe_path[0] != '\0') {
        path_basename_copy(proc->exe_path, base, sizeof(base));
    } else {
        copy_str(base, sizeof(base), proc->comm);
    }
    str_lower_copy(base_low, sizeof(base_low), base);

    /* Python */
    if (is_python_bin(base_low)) {
        copy_str(out_runtime, rt_sz, "Python");
        const char *py_argv0 = (idx < argc) ? argv[idx] : "";
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (strcmp(a, "-m") == 0) {
                if (i + 1 < argc && argv[i + 1][0] != '\0') {
                    copy_str(out_name, out_sz, argv[i + 1]);
                    return;
                }
                break;
            }
            if (starts_with(a, "-m") && a[2] != '\0') {
                copy_str(out_name, out_sz, a + 2);
                return;
            }
            if (strcmp(a, "-c") == 0 || (starts_with(a, "-c") && a[2] != '\0')) {
                char picked[TD_MAX_NAME];
                if (extract_python_venv_project(py_argv0, picked, sizeof(picked)) ||
                    extract_python_venv_project(proc->exe_path, picked, sizeof(picked)) ||
                    extract_python_inline_pkg(argv, argc, i, picked, sizeof(picked)) ||
                    extract_meaningful_cwd(proc->cwd_path, picked, sizeof(picked))) {
                    copy_str(out_name, out_sz, picked);
                } else {
                    copy_str(out_name, out_sz, "Python script");
                }
                return;
            }
            if (strcmp(a, "-W") == 0 || strcmp(a, "-X") == 0 ||
                strcmp(a, "--check-hash-based-pycs") == 0) {
                i++;
                continue;
            }
            if (strcmp(a, "--") == 0) {
                if (i + 1 < argc) {
                    pick_script_display(argv[i + 1], proc->cwd_path, false, out_name, out_sz);
                    return;
                }
                break;
            }
            if (a[0] == '-' && a[1] != '\0') {
                continue;
            }
            if (strcmp(a, "-") == 0) break;
            pick_script_display(a, proc->cwd_path, false, out_name, out_sz);
            return;
        }
        char picked[TD_MAX_NAME];
        if (extract_python_venv_project(py_argv0, picked, sizeof(picked)) ||
            extract_python_venv_project(proc->exe_path, picked, sizeof(picked)) ||
            extract_meaningful_cwd(proc->cwd_path, picked, sizeof(picked))) {
            copy_str(out_name, out_sz, picked);
        } else {
            copy_str(out_name, out_sz, "Python script");
        }
        return;
    }

    /* Node.js / MainThread */
    if (is_node_bin(base_low, base)) {
        copy_str(out_runtime, rt_sz, "Node.js");
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (strcmp(a, "-e") == 0 || strcmp(a, "--eval") == 0 ||
                strcmp(a, "-p") == 0 || strcmp(a, "--print") == 0) {
                char cwd_name[TD_MAX_NAME];
                if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
                    copy_str(out_name, out_sz, cwd_name);
                } else {
                    copy_str(out_name, out_sz, "Node script");
                }
                return;
            }
            if (strcmp(a, "-r") == 0 || strcmp(a, "--require") == 0 ||
                strcmp(a, "--loader") == 0 || strcmp(a, "--import") == 0 ||
                strcmp(a, "--input-type") == 0 || strcmp(a, "--max-old-space-size") == 0 ||
                strcmp(a, "--conditions") == 0 || strcmp(a, "--title") == 0) {
                i++;
                continue;
            }
            if (strcmp(a, "--") == 0) {
                if (i + 1 < argc) {
                    const char *s = argv[i + 1];
                    bool in_build_dir = (strstr(s, "/bin/") != NULL || strstr(s, "/dist/") != NULL ||
                                         strstr(s, "/build/") != NULL || strstr(s, "/src/") != NULL ||
                                         strstr(s, "/node_modules/") != NULL);
                    pick_script_display(s, proc->cwd_path, in_build_dir, out_name, out_sz);
                    return;
                }
                break;
            }
            if (a[0] == '-' && a[1] != '\0') continue;
            bool in_build_dir = (strstr(a, "/bin/") != NULL || strstr(a, "/dist/") != NULL ||
                                 strstr(a, "/build/") != NULL || strstr(a, "/src/") != NULL ||
                                 strstr(a, "/node_modules/") != NULL);
            pick_script_display(a, proc->cwd_path, in_build_dir, out_name, out_sz);
            return;
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, "Node script");
        }
        return;
    }

    /* Electron */
    if (strcmp(base_low, "electron") == 0 || strcmp(base_low, "electron-bin") == 0) {
        copy_str(out_runtime, rt_sz, "Electron");
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (a[0] == '-') continue;
            if (ends_with(a, ".asar")) {
                char asar_base[TD_MAX_NAME];
                path_basename_copy(a, asar_base, sizeof(asar_base));
                if (strcasecmp(asar_base, "app.asar") == 0) {
                    char folder[TD_MAX_NAME];
                    if (extract_script_project_dir(a, folder, sizeof(folder))) {
                        copy_str(out_name, out_sz, folder);
                        return;
                    }
                }
                strip_suffix(asar_base, ".asar");
                copy_str(out_name, out_sz, asar_base);
                return;
            }
            if (strcmp(a, ".") == 0) {
                char cwd_name[TD_MAX_NAME];
                if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
                    copy_str(out_name, out_sz, cwd_name);
                    return;
                }
                continue;
            }
            char folder[TD_MAX_NAME];
            if (strchr(a, '/') != NULL) {
                path_basename_copy(a, folder, sizeof(folder));
                if (folder[0] != '\0' && !is_generic_dir_name(folder)) {
                    copy_str(out_name, out_sz, folder);
                    return;
                }
                if (extract_script_project_dir(a, folder, sizeof(folder))) {
                    copy_str(out_name, out_sz, folder);
                    return;
                }
            } else {
                copy_str(out_name, out_sz, a);
                return;
            }
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, "Electron");
        }
        return;
    }

    /* Rust: cargo / rustc */
    if (strcmp(base_low, "cargo") == 0 || strcmp(base_low, "rustc") == 0) {
        copy_str(out_runtime, rt_sz, "Rust build");
        for (int i = idx + 1; i < argc; i++) {
            if (strcmp(argv[i], "--crate-name") == 0 && i + 1 < argc) {
                copy_str(out_name, out_sz, argv[i + 1]);
                return;
            }
            if (starts_with(argv[i], "--crate-name=") && argv[i][13] != '\0') {
                copy_str(out_name, out_sz, argv[i] + 13);
                return;
            }
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, base_low);
        }
        return;
    }

    /* Java */
    if (strcmp(base_low, "java") == 0) {
        copy_str(out_runtime, rt_sz, "Java");
        char first_cp_jar[TD_MAX_NAME] = {0};
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (strcmp(a, "-jar") == 0 && i + 1 < argc) {
                char jar_base[TD_MAX_NAME];
                path_basename_copy(argv[i + 1], jar_base, sizeof(jar_base));
                strip_suffix(jar_base, ".jar");
                copy_str(out_name, out_sz, jar_base[0] ? jar_base : "Java app");
                return;
            }
            if (strcmp(a, "-cp") == 0 || strcmp(a, "-classpath") == 0 ||
                strcmp(a, "--class-path") == 0) {
                if (i + 1 < argc && first_cp_jar[0] == '\0') {
                    extract_first_jar_from_cp(argv[i + 1], first_cp_jar, sizeof(first_cp_jar));
                }
                i++;
                continue;
            }
            if (strcmp(a, "-p") == 0 || strcmp(a, "--module-path") == 0) {
                i++;
                continue;
            }
            if (strcmp(a, "-m") == 0 || strcmp(a, "--module") == 0) {
                if (i + 1 < argc) {
                    const char *mod = argv[i + 1];
                    const char *slash = strchr(mod, '/');
                    const char *cls = slash ? slash + 1 : mod;
                    if (!extract_java_product_from_class(cls, out_name, out_sz)) {
                        if (first_cp_jar[0] != '\0') {
                            copy_str(out_name, out_sz, first_cp_jar);
                        } else {
                            const char *dot = strrchr(cls, '.');
                            copy_str(out_name, out_sz, (dot && dot[1] != '\0') ? dot + 1 : cls);
                        }
                    }
                    return;
                }
                i++;
                continue;
            }
            if (a[0] == '-') continue;
            if (!extract_java_product_from_class(a, out_name, out_sz)) {
                if (first_cp_jar[0] != '\0') {
                    copy_str(out_name, out_sz, first_cp_jar);
                } else {
                    const char *dot = strrchr(a, '.');
                    copy_str(out_name, out_sz, (dot && dot[1] != '\0') ? dot + 1 : a);
                }
            }
            return;
        }
        copy_str(out_name, out_sz, first_cp_jar[0] ? first_cp_jar : "Java app");
        return;
    }

    /* Ruby / Perl / PHP / Go / .NET */
    if (strcmp(base_low, "ruby") == 0 || strcmp(base_low, "perl") == 0 ||
        strcmp(base_low, "php") == 0) {
        if (strcmp(base_low, "ruby") == 0) copy_str(out_runtime, rt_sz, "Ruby");
        else if (strcmp(base_low, "perl") == 0) copy_str(out_runtime, rt_sz, "Perl");
        else copy_str(out_runtime, rt_sz, "PHP");

        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (strcmp(a, "-e") == 0 || strcmp(a, "-r") == 0 || strcmp(a, "-E") == 0) {
                break;
            }
            if (a[0] == '-') continue;
            pick_script_display(a, proc->cwd_path, false, out_name, out_sz);
            return;
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, base);
        }
        return;
    }

    if (strcmp(base_low, "go") == 0) {
        copy_str(out_runtime, rt_sz, "Go");
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (a[0] == '-') continue;
            if (strcmp(a, "run") == 0 || strcmp(a, "build") == 0 ||
                strcmp(a, "test") == 0 || strcmp(a, "install") == 0) {
                continue;
            }
            if (strcmp(a, ".") != 0 && !starts_with(a, "./...")) {
                pick_script_display(a, proc->cwd_path, false, out_name, out_sz);
                return;
            }
            break;
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, "go");
        }
        return;
    }

    if (strcmp(base_low, "dotnet") == 0) {
        copy_str(out_runtime, rt_sz, ".NET");
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (a[0] == '-') continue;
            if (ends_with(a, ".dll")) {
                char dll_base[TD_MAX_NAME];
                path_basename_copy(a, dll_base, sizeof(dll_base));
                strip_suffix(dll_base, ".dll");
                copy_str(out_name, out_sz, dll_base);
                return;
            }
            if (strcmp(a, "run") != 0 && strcmp(a, "build") != 0 && strcmp(a, "exec") != 0) {
                copy_str(out_name, out_sz, a);
                return;
            }
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, "dotnet");
        }
        return;
    }

    /* Shells */
    if (is_shell_name_low(base_low)) {
        copy_str(out_runtime, rt_sz, "Shell");
        for (int i = idx + 1; i < argc; i++) {
            const char *a = argv[i];
            if (strcmp(a, "-o") == 0 || strcmp(a, "+o") == 0 ||
                strcmp(a, "--rcfile") == 0 || strcmp(a, "--init-file") == 0) {
                i++;
                continue;
            }
            if (strcmp(a, "-c") == 0 && i + 1 < argc) {
                char inner_buf[TD_MAX_CMDLINE];
                char *iargv[16];
                int iargc = tokenize_cmdline(argv[i + 1], inner_buf, sizeof(inner_buf), iargv, 16);
                int j = skip_wrappers(iargv, iargc);
                if (j < iargc) {
                    char ibase[TD_MAX_NAME];
                    path_basename_copy(iargv[j], ibase, sizeof(ibase));
                    if (ibase[0] != '\0') {
                        copy_str(out_name, out_sz, ibase);
                        return;
                    }
                }
                break;
            }
            if (a[0] == '-' && a[1] != '\0') continue;
            if (strcmp(a, "-") == 0 || strcmp(a, "--") == 0) continue;
            pick_script_display(a, proc->cwd_path, false, out_name, out_sz);
            return;
        }
        char cwd_name[TD_MAX_NAME];
        if (extract_meaningful_cwd(proc->cwd_path, cwd_name, sizeof(cwd_name))) {
            copy_str(out_name, out_sz, cwd_name);
        } else {
            copy_str(out_name, out_sz, "Shell");
        }
        return;
    }

    /* Default native executable */
    if (proc->exe_path[0] != '\0') {
        path_basename_copy(proc->exe_path, out_name, out_sz);
    } else if (proc->comm[0] != '\0') {
        copy_str(out_name, out_sz, proc->comm);
    } else {
        copy_str(out_name, out_sz, base);
    }
}

/* -------------------------------------------------------------------------
 * 3. Process grouping
 * ------------------------------------------------------------------------- */

typedef struct {
    pid_t  pid;
    size_t idx;
} PidMapEntry;

static int cmp_pidmap(const void *a, const void *b) {
    const PidMapEntry *pa = (const PidMapEntry *)a;
    const PidMapEntry *pb = (const PidMapEntry *)b;
    if (pa->pid < pb->pid) return -1;
    if (pa->pid > pb->pid) return 1;
    return 0;
}

static ptrdiff_t pidmap_find(const PidMapEntry *map, size_t count, pid_t pid) {
    if (pid <= 0 || count == 0) return -1;
    size_t lo = 0, hi = count;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (map[mid].pid < pid) lo = mid + 1;
        else hi = mid;
    }
    if (lo < count && map[lo].pid == pid) {
        return (ptrdiff_t)map[lo].idx;
    }
    return -1;
}

/* Open-addressed string->index hash map for O(1) group lookup by key */
typedef struct {
    uint64_t hash;
    size_t   group_idx;
    bool     used;
} KeySlot;

typedef struct {
    KeySlot *slots;
    size_t   cap;
} KeyMap;

static uint64_t fnv1a_hash(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    return h;
}

typedef struct {
    TdAppGroup   grp;
    TdCgroupKind cg_kind;
    char         app_id[TD_MAX_KEY];
    pid_t        root_pid;
    size_t       pss_count;
    char         unique_cgroups[8][TD_MAX_CGROUP];
    size_t       unique_cg_count;
    bool         cg_overflow;
    bool         has_self_or_ancestor;
    bool         has_critical_proc;
    bool         is_workload;
    bool         is_term_shells;
} GroupMeta;

static bool keymap_init(KeyMap *km, size_t expected) {
    size_t cap = 64;
    while (cap < expected * 2) {
        if (cap > SIZE_MAX / 2) return false;
        cap *= 2;
    }
    km->slots = calloc(cap, sizeof(KeySlot));
    if (!km->slots) return false;
    km->cap = cap;
    return true;
}

static void keymap_free(KeyMap *km) {
    free(km->slots);
    km->slots = NULL;
    km->cap = 0;
}

static ptrdiff_t keymap_find(const KeyMap *km, const GroupMeta *metas, const char *key) {
    if (!km->slots || km->cap == 0) return -1;
    uint64_t h = fnv1a_hash(key);
    size_t mask = km->cap - 1;
    size_t pos = (size_t)h & mask;
    for (size_t probe = 0; probe < km->cap; probe++) {
        const KeySlot *sl = &km->slots[pos];
        if (!sl->used) return -1;
        if (sl->hash == h && strcmp(metas[sl->group_idx].grp.group_key, key) == 0) {
            return (ptrdiff_t)sl->group_idx;
        }
        pos = (pos + 1) & mask;
    }
    return -1;
}

static bool keymap_grow(KeyMap *km, const GroupMeta *metas) {
    size_t new_cap = km->cap * 2;
    KeySlot *ns = calloc(new_cap, sizeof(KeySlot));
    if (!ns) return false;
    size_t mask = new_cap - 1;
    for (size_t i = 0; i < km->cap; i++) {
        if (!km->slots[i].used) continue;
        size_t pos = (size_t)km->slots[i].hash & mask;
        while (ns[pos].used) pos = (pos + 1) & mask;
        ns[pos] = km->slots[i];
    }
    free(km->slots);
    km->slots = ns;
    km->cap = new_cap;
    (void)metas;
    return true;
}

static bool keymap_insert(KeyMap *km, const GroupMeta *metas, size_t count, const char *key, size_t group_idx) {
    if (count * 2 >= km->cap) {
        if (!keymap_grow(km, metas)) return false;
    }
    uint64_t h = fnv1a_hash(key);
    size_t mask = km->cap - 1;
    size_t pos = (size_t)h & mask;
    while (km->slots[pos].used) {
        pos = (pos + 1) & mask;
    }
    km->slots[pos].hash = h;
    km->slots[pos].group_idx = group_idx;
    km->slots[pos].used = true;
    return true;
}

static void record_unique_cgroup(GroupMeta *m, const char *cg) {
    if (!cg || !*cg) return;
    for (size_t i = 0; i < m->unique_cg_count; i++) {
        if (strcmp(m->unique_cgroups[i], cg) == 0) return;
    }
    if (m->unique_cg_count < 8) {
        copy_str(m->unique_cgroups[m->unique_cg_count], sizeof(m->unique_cgroups[0]), cg);
        m->unique_cg_count++;
    } else {
        m->cg_overflow = true;
    }
}

static bool is_interactive_shell_proc(const TdProcess *p) {
    char cmd_buf[TD_MAX_CMDLINE];
    char *argv[32];
    int argc = tokenize_cmdline(p->cmdline, cmd_buf, sizeof(cmd_buf), argv, 32);

    char base[128];
    char low[128];
    if (argc > 0) {
        path_basename_copy(argv[0], base, sizeof(base));
    } else if (p->exe_path[0] != '\0') {
        path_basename_copy(p->exe_path, base, sizeof(base));
    } else {
        copy_str(base, sizeof(base), p->comm);
    }
    /* Strip leading '-' for login shells like "-bash" */
    const char *bp = (base[0] == '-') ? base + 1 : base;
    str_lower_copy(low, sizeof(low), bp);

    if (strcmp(low, "tmux") == 0 || strcmp(low, "screen") == 0 ||
        strcmp(low, "login") == 0 || strcmp(low, "sshd") == 0 ||
        strcmp(low, "sshd-session") == 0) {
        return true;
    }
    if (starts_with(p->comm, "tmux")) return true;

    if (!is_shell_name_low(low)) return false;

    /* A shell running -c <cmd> or a positional script file is a workload, not idle. */
    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "-o") == 0 || strcmp(a, "+o") == 0 ||
            strcmp(a, "--rcfile") == 0 || strcmp(a, "--init-file") == 0) {
            i++;
            continue;
        }
        if (strcmp(a, "-c") == 0) return false;
        if (a[0] == '-' && a[1] != '\0') continue;
        if (strcmp(a, "--") == 0) {
            return (i + 1 >= argc);
        }
        return false;
    }
    return true;
}

static bool is_terminal_emulator_proc(const TdProcess *p) {
    char base[128];
    char low[128];
    if (p->exe_path[0] != '\0') path_basename_copy(p->exe_path, base, sizeof(base));
    else copy_str(base, sizeof(base), p->comm);
    str_lower_copy(low, sizeof(low), base);

    return strcmp(low, "ptyxis") == 0 ||
           strcmp(low, "ptyxis-agent") == 0 ||
           strcmp(low, "gnome-terminal-server") == 0 ||
           strcmp(low, "gnome-terminal") == 0 ||
           strcmp(low, "konsole") == 0 ||
           strcmp(low, "alacritty") == 0 ||
           strcmp(low, "kitty") == 0 ||
           strcmp(low, "wezterm-gui") == 0 ||
           strcmp(low, "foot") == 0 ||
           strcmp(low, "tilix") == 0 ||
           strcmp(low, "xterm") == 0 ||
           strcmp(low, "urxvt") == 0;
}

static bool has_shell_or_terminal_ancestor(const TdProcess *procs,
                                           const PidMapEntry *map,
                                           size_t count,
                                           size_t start_idx) {
    pid_t visited[32];
    size_t vcount = 0;
    pid_t cur_ppid = procs[start_idx].ppid;

    for (int hop = 0; hop < 32 && cur_ppid > 1; hop++) {
        bool seen = false;
        for (size_t v = 0; v < vcount; v++) {
            if (visited[v] == cur_ppid) { seen = true; break; }
        }
        if (seen) break;
        visited[vcount++] = cur_ppid;

        ptrdiff_t pidx = pidmap_find(map, count, cur_ppid);
        if (pidx < 0) break;
        const TdProcess *par = &procs[pidx];
        if (par->is_kernel) break;
        if (is_interactive_shell_proc(par) || is_terminal_emulator_proc(par)) {
            return true;
        }
        if (par->ppid == cur_ppid) break;
        cur_ppid = par->ppid;
    }
    return false;
}

static size_t find_workload_root(const TdProcess *procs,
                                 const PidMapEntry *map,
                                 size_t count,
                                 size_t start_idx,
                                 bool same_cgroup_only) {
    size_t cur = start_idx;
    pid_t visited[64];
    size_t vcount = 0;
    visited[vcount++] = procs[cur].pid;

    for (int hop = 0; hop < 64; hop++) {
        pid_t ppid = procs[cur].ppid;
        if (ppid <= 1 || ppid == procs[cur].pid) break;

        bool seen = false;
        for (size_t v = 0; v < vcount; v++) {
            if (visited[v] == ppid) { seen = true; break; }
        }
        if (seen) break;
        if (vcount < 64) visited[vcount++] = ppid;

        ptrdiff_t pidx = pidmap_find(map, count, ppid);
        if (pidx < 0) break;
        const TdProcess *par = &procs[pidx];
        if (par->is_kernel) break;
        if (same_cgroup_only && strcmp(par->cgroup, procs[start_idx].cgroup) != 0) break;
        if (is_interactive_shell_proc(par) || is_terminal_emulator_proc(par)) break;

        cur = (size_t)pidx;
    }
    return cur;
}

static bool is_critical_process(const TdProcess *p) {
    if (p->pid == 1 || p->is_kernel) return true;

    char exe_base[128];
    path_basename_copy(p->exe_path, exe_base, sizeof(exe_base));

    const char *names[2] = { p->comm, exe_base };
    for (int i = 0; i < 2; i++) {
        const char *n = names[i];
        if (!n || !*n) continue;
        if (strcmp(n, "systemd") == 0 ||
            strcmp(n, "init") == 0 ||
            strcmp(n, "gnome-shell") == 0 ||
            strcmp(n, "Xwayland") == 0 ||
            starts_with(n, "mutter") ||
            strcmp(n, "dbus-daemon") == 0 ||
            strcmp(n, "dbus-broker") == 0 ||
            strcmp(n, "dbus-broker-launch") == 0 ||
            starts_with(n, "gdm") ||
            strcmp(n, "systemd-logind") == 0 ||
            strcmp(n, "systemd-journald") == 0 ||
            strcmp(n, "systemd-udevd") == 0 ||
            strcmp(n, "udevd") == 0 ||
            strcmp(n, "NetworkManager") == 0 ||
            strcmp(n, "pipewire") == 0 ||
            strcmp(n, "wireplumber") == 0) {
            return true;
        }
    }
    return false;
}

static bool is_background_user_service_id(const char *id) {
    char low[TD_MAX_KEY];
    str_lower_copy(low, sizeof(low), id);
    return starts_with(low, "gvfs") ||
           starts_with(low, "dbus") ||
           strcmp(low, "gnome-shell") == 0 ||
           starts_with(low, "org.gnome.shell") ||
           starts_with(low, "at-spi") ||
           starts_with(low, "org.gnome.settingsdaemon") ||
           starts_with(low, "xdg-desktop-portal") ||
           starts_with(low, "xdg-document-portal") ||
           starts_with(low, "xdg-permission-store") ||
           starts_with(low, "evolution-") ||
           starts_with(low, "tracker-") ||
           starts_with(low, "localsearch") ||
           starts_with(low, "pipewire") ||
           starts_with(low, "wireplumber") ||
           starts_with(low, "ibus") ||
           starts_with(low, "gnome-keyring") ||
           starts_with(low, "dconf") ||
           starts_with(low, "gcr-ssh-agent") ||
           starts_with(low, "ssh-agent") ||
           starts_with(low, "pulseaudio") ||
           starts_with(low, "gnome-session");
}

static bool group_push_member(TdAppGroup *g, size_t proc_idx) {
    if (g->proc_count == g->member_cap) {
        size_t ncap = g->member_cap ? g->member_cap * 2 : 8;
        if (ncap > SIZE_MAX / sizeof(size_t)) return false;
        size_t *tmp = realloc(g->member_indices, ncap * sizeof(size_t));
        if (!tmp) return false;
        g->member_indices = tmp;
        g->member_cap = ncap;
    }
    g->member_indices[g->proc_count++] = proc_idx;
    return true;
}

static bool metas_push(GroupMeta **metas, size_t *count, size_t *cap, const GroupMeta *init) {
    if (*count == *cap) {
        size_t ncap = *cap ? (*cap) * 2 : 32;
        if (ncap > SIZE_MAX / sizeof(GroupMeta)) return false;
        GroupMeta *tmp = realloc(*metas, ncap * sizeof(GroupMeta));
        if (!tmp) return false;
        *metas = tmp;
        *cap = ncap;
    }
    (*metas)[(*count)++] = *init;
    return true;
}

static bool str_contains_ci(const char *haystack, const char *needle) {
    if (!haystack || !needle || !*needle) return false;
    char hlow[TD_MAX_NAME];
    char nlow[TD_MAX_NAME];
    str_lower_copy(hlow, sizeof(hlow), haystack);
    str_lower_copy(nlow, sizeof(nlow), needle);
    return strstr(hlow, nlow) != NULL;
}

/* Global sort context for member sorting (single-threaded module call) */
static const TdProcess *g_sort_procs = NULL;
static const TdAppGroup *g_sort_group = NULL;
static const PidMapEntry *g_sort_pidmap = NULL;
static size_t g_sort_proc_count = 0;

static bool is_member_root(size_t proc_idx) {
    pid_t pid = g_sort_procs[proc_idx].pid;
    if (pid == g_sort_group->lead_pid) return true;
    pid_t ppid = g_sort_procs[proc_idx].ppid;
    ptrdiff_t pidx = pidmap_find(g_sort_pidmap, g_sort_proc_count, ppid);
    if (pidx < 0) return true;
    return g_sort_procs[pidx].group_index != g_sort_procs[proc_idx].group_index;
}

static int cmp_member_idx(const void *a, const void *b) {
    size_t ia = *(const size_t *)a;
    size_t ib = *(const size_t *)b;
    const TdProcess *pa = &g_sort_procs[ia];
    const TdProcess *pb = &g_sort_procs[ib];

    bool ra = is_member_root(ia);
    bool rb = is_member_root(ib);
    if (ra != rb) return ra ? -1 : 1;
    if (pa->pid == g_sort_group->lead_pid && pb->pid != g_sort_group->lead_pid) return -1;
    if (pb->pid == g_sort_group->lead_pid && pa->pid != g_sort_group->lead_pid) return 1;

    if (pa->mem_bytes > pb->mem_bytes) return -1;
    if (pa->mem_bytes < pb->mem_bytes) return 1;
    if (pa->cpu_pct_core > pb->cpu_pct_core + 1e-6) return -1;
    if (pa->cpu_pct_core + 1e-6 < pb->cpu_pct_core) return 1;
    if (pa->pid < pb->pid) return -1;
    if (pa->pid > pb->pid) return 1;
    return 0;
}

static int cmp_groups_default(const void *a, const void *b) {
    const TdAppGroup *ga = (const TdAppGroup *)a;
    const TdAppGroup *gb = (const TdAppGroup *)b;

    if (ga->cpu_pct_total > gb->cpu_pct_total + 1e-6) return -1;
    if (ga->cpu_pct_total + 1e-6 < gb->cpu_pct_total) return 1;
    if (ga->mem_bytes > gb->mem_bytes) return -1;
    if (ga->mem_bytes < gb->mem_bytes) return 1;
    int name_cmp = strcasecmp(ga->display_name, gb->display_name);
    if (name_cmp != 0) return name_cmp;
    return strcmp(ga->group_key, gb->group_key);
}

static void format_workload_display(const TdProcess *root,
                                    const TdDesktopDb *db,
                                    char *out_name, size_t out_sz,
                                    char *out_sub, size_t sub_sz,
                                    char *out_icon, size_t icon_sz) {
    char name[TD_MAX_NAME] = {0};
    char rt[TD_MAX_NAME] = {0};
    char cwd_base[TD_MAX_NAME] = {0};

    td_unwrap_interpreter(root, name, sizeof(name), rt, sizeof(rt));
    bool has_cwd = extract_meaningful_cwd(root->cwd_path, cwd_base, sizeof(cwd_base));

    if (rt[0] != '\0') {
        const char *base_name = name[0] ? name : rt;
        if (has_cwd && strcasecmp(base_name, cwd_base) != 0 &&
            !str_contains_ci(base_name, cwd_base)) {
            snprintf(out_name, out_sz, "%s — %s", base_name, cwd_base);
        } else {
            copy_str(out_name, out_sz, base_name);
        }
        copy_str(out_sub, sub_sz, rt);
        if (out_icon && icon_sz > 0) copy_str(out_icon, icon_sz, "utilities-terminal");
        return;
    }

    const TdDesktopEntry *de = td_desktop_db_lookup(db, name, name);
    if (de) {
        if (has_cwd && strcasecmp(de->name, cwd_base) != 0 &&
            !str_contains_ci(de->name, cwd_base)) {
            snprintf(out_name, out_sz, "%s — %s", de->name, cwd_base);
        } else {
            copy_str(out_name, out_sz, de->name);
        }
        copy_str(out_sub, sub_sz, "Terminal workload");
        if (out_icon && icon_sz > 0) copy_str(out_icon, icon_sz, de->icon);
        return;
    }

    const char *base_name = name[0] ? name : root->comm;
    if (has_cwd && base_name[0] != '\0' && strcasecmp(base_name, cwd_base) != 0 &&
        !str_contains_ci(base_name, cwd_base)) {
        snprintf(out_name, out_sz, "%s — %s", base_name, cwd_base);
    } else {
        copy_str(out_name, out_sz, base_name);
    }
    copy_str(out_sub, sub_sz, "Terminal workload");
    if (out_icon && icon_sz > 0) copy_str(out_icon, icon_sz, "utilities-terminal");
}

bool td_group_processes(TdSnapshot *snap, const TdDesktopDb *db, pid_t self_pid) {
    if (!snap) return false;

    /* Free any previously attached groups */
    if (snap->groups) {
        for (size_t i = 0; i < snap->group_count; i++) {
            free(snap->groups[i].member_indices);
        }
        free(snap->groups);
        snap->groups = NULL;
    }
    snap->group_count = 0;
    snap->app_group_count = 0;
    snap->bg_group_count = 0;
    snap->total_user_procs = 0;

    size_t n = snap->proc_count;
    if (n == 0 || !snap->procs) return true;

    /* Build sorted PID -> index table for O(N log N) tree traversal */
    PidMapEntry *pidmap = malloc(n * sizeof(PidMapEntry));
    if (!pidmap) return false;
    for (size_t i = 0; i < n; i++) {
        pidmap[i].pid = snap->procs[i].pid;
        pidmap[i].idx = i;
        snap->procs[i].group_index = -1;
        snap->procs[i].is_self_or_ancestor = false;
    }
    qsort(pidmap, n, sizeof(PidMapEntry), cmp_pidmap);

    /* Mark self_pid and its ancestor chain up to PID 1 */
    if (self_pid > 0) {
        pid_t visited[64];
        size_t vcount = 0;
        pid_t cur = self_pid;
        for (int hop = 0; hop < 64 && cur >= 1; hop++) {
            bool seen = false;
            for (size_t v = 0; v < vcount; v++) {
                if (visited[v] == cur) { seen = true; break; }
            }
            if (seen) break;
            visited[vcount++] = cur;

            ptrdiff_t idx = pidmap_find(pidmap, n, cur);
            if (idx < 0) break;
            snap->procs[idx].is_self_or_ancestor = true;
            if (cur == 1 || snap->procs[idx].ppid == cur) break;
            cur = snap->procs[idx].ppid;
        }
    }

    GroupMeta *metas = NULL;
    size_t meta_count = 0;
    size_t meta_cap = 0;
    KeyMap km;
    if (!keymap_init(&km, n > 32 ? n : 32)) {
        free(pidmap);
        return false;
    }

    for (size_t i = 0; i < n; i++) {
        TdProcess *p = &snap->procs[i];
        if (!p->is_kernel) snap->total_user_procs++;

        char key[TD_MAX_KEY] = {0};
        char cg_id[TD_MAX_KEY] = {0};
        char cg_id_low[TD_MAX_KEY] = {0};
        char exe_base[TD_MAX_NAME] = {0};
        path_basename_copy(p->exe_path, exe_base, sizeof(exe_base));

        TdCgroupKind ck = TD_CG_NONE;
        TdCategory cat = TD_CAT_BACKGROUND;
        pid_t root_pid = p->pid;
        bool is_workload = false;
        bool is_term_shells = false;

        if (p->is_kernel) {
            copy_str(key, sizeof(key), "kernel:threads");
            cat = TD_CAT_KERNEL;
        } else {
            ck = td_classify_cgroup(p->cgroup, cg_id, sizeof(cg_id));
            str_lower_copy(cg_id_low, sizeof(cg_id_low), cg_id);

            if (ck == TD_CG_APP_DESKTOP || ck == TD_CG_APP_FLATPAK || ck == TD_CG_APP_SNAP) {
                snprintf(key, sizeof(key), "app:%s", cg_id_low);
                cat = TD_CAT_APP;
            } else if (ck == TD_CG_CONTAINER) {
                snprintf(key, sizeof(key), "container:%s", cg_id_low);
                cat = TD_CAT_BACKGROUND;
            } else if (ck == TD_CG_TERMINAL_SPAWN) {
                if (is_interactive_shell_proc(p) || is_terminal_emulator_proc(p)) {
                    copy_str(key, sizeof(key), "term:shells");
                    cat = TD_CAT_BACKGROUND;
                    is_term_shells = true;
                } else {
                    size_t ridx = find_workload_root(snap->procs, pidmap, n, i, true);
                    const TdProcess *root = &snap->procs[ridx];
                    root_pid = root->pid;
                    snprintf(key, sizeof(key), "work:%ld:%llu",
                             (long)root->pid, (unsigned long long)root->starttime_ticks);
                    cat = TD_CAT_APP;
                    is_workload = true;
                }
            } else if (ck == TD_CG_USER_SERVICE) {
                const TdDesktopEntry *de = td_desktop_db_lookup(db, cg_id, exe_base);
                char exe_low[TD_MAX_NAME];
                str_lower_copy(exe_low, sizeof(exe_low), exe_base);
                bool is_electron = (strcmp(exe_low, "electron") == 0) ||
                                   (strstr(p->cmdline, "electron") != NULL);
                if (!is_background_user_service_id(cg_id) &&
                    (starts_with(cg_id_low, "app-") ||
                     strcmp(cg_id_low, "laptop-to-drive") == 0 ||
                     is_electron ||
                     de != NULL)) {
                    cat = TD_CAT_APP;
                    snprintf(key, sizeof(key), "app:%s", cg_id_low);
                } else {
                    cat = TD_CAT_BACKGROUND;
                    snprintf(key, sizeof(key), "usvc:%s", cg_id_low);
                }
            } else if (ck == TD_CG_SYSTEM_SERVICE) {
                snprintf(key, sizeof(key), "ssvc:%s", cg_id_low);
                cat = TD_CAT_BACKGROUND;
            } else {
                /* Fallback: root cgroup '/' or unrecognized path */
                if (has_shell_or_terminal_ancestor(snap->procs, pidmap, n, i)) {
                    if (is_interactive_shell_proc(p)) {
                        copy_str(key, sizeof(key), "term:shells");
                        cat = TD_CAT_BACKGROUND;
                        is_term_shells = true;
                    } else {
                        size_t ridx = find_workload_root(snap->procs, pidmap, n, i, false);
                        const TdProcess *root = &snap->procs[ridx];
                        root_pid = root->pid;
                        snprintf(key, sizeof(key), "work:%ld:%llu",
                                 (long)root->pid, (unsigned long long)root->starttime_ticks);
                        cat = TD_CAT_APP;
                        is_workload = true;
                    }
                } else {
                    size_t ridx = find_workload_root(snap->procs, pidmap, n, i, false);
                    const TdProcess *root = &snap->procs[ridx];
                    root_pid = root->pid;

                    char uname[TD_MAX_NAME] = {0};
                    char urt[TD_MAX_NAME] = {0};
                    td_unwrap_interpreter(root, uname, sizeof(uname), urt, sizeof(urt));
                    const TdDesktopEntry *de = td_desktop_db_lookup(db, uname, uname);
                    if (de && de->desktop_id[0] != '\0') {
                        snprintf(key, sizeof(key), "app:%s", de->desktop_id);
                        cat = TD_CAT_APP;
                        is_workload = false;
                    } else if (urt[0] != '\0') {
                        snprintf(key, sizeof(key), "work:%ld:%llu",
                                 (long)root->pid, (unsigned long long)root->starttime_ticks);
                        cat = TD_CAT_APP;
                        is_workload = true;
                    } else {
                        char rexe[TD_MAX_NAME];
                        char rexe_low[TD_MAX_NAME];
                        if (root->exe_path[0] != '\0') path_basename_copy(root->exe_path, rexe, sizeof(rexe));
                        else copy_str(rexe, sizeof(rexe), root->comm);
                        str_lower_copy(rexe_low, sizeof(rexe_low), rexe);
                        if (rexe_low[0] != '\0') {
                            snprintf(key, sizeof(key), "proc:%s", rexe_low);
                        } else {
                            snprintf(key, sizeof(key), "proc:%ld:%llu",
                                     (long)root->pid, (unsigned long long)root->starttime_ticks);
                        }
                        cat = TD_CAT_BACKGROUND;
                    }
                }
            }
        }

        ptrdiff_t gidx = keymap_find(&km, metas, key);
        if (gidx < 0) {
            GroupMeta init;
            memset(&init, 0, sizeof(init));
            copy_str(init.grp.group_key, sizeof(init.grp.group_key), key);
            init.grp.category = cat;
            init.cg_kind = ck;
            copy_str(init.app_id, sizeof(init.app_id), cg_id);
            init.root_pid = root_pid;
            init.grp.lead_pid = root_pid;
            init.is_workload = is_workload;
            init.is_term_shells = is_term_shells;

            if (p->is_kernel) {
                copy_str(init.grp.display_name, sizeof(init.grp.display_name), "Kernel Threads");
                copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Kernel");
                copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "applications-system");
            } else if (is_term_shells) {
                copy_str(init.grp.display_name, sizeof(init.grp.display_name), "Terminal Shells");
                copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Shells");
                copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "utilities-terminal");
            } else if (is_workload) {
                ptrdiff_t ridx = pidmap_find(pidmap, n, root_pid);
                const TdProcess *root = (ridx >= 0) ? &snap->procs[ridx] : p;
                format_workload_display(root, db,
                                        init.grp.display_name, sizeof(init.grp.display_name),
                                        init.grp.subtitle, sizeof(init.grp.subtitle),
                                        init.grp.icon_name, sizeof(init.grp.icon_name));
            } else if (ck == TD_CG_APP_DESKTOP || ck == TD_CG_APP_FLATPAK || ck == TD_CG_APP_SNAP) {
                const TdDesktopEntry *de = td_desktop_db_lookup(db, cg_id, exe_base);
                if (de) {
                    copy_str(init.grp.display_name, sizeof(init.grp.display_name), de->name);
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), de->icon);
                } else {
                    td_humanize_name(cg_id, init.grp.display_name, sizeof(init.grp.display_name));
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), cg_id_low);
                }
                if (ck == TD_CG_APP_FLATPAK) copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Flatpak");
                else if (ck == TD_CG_APP_SNAP) copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Snap");
                else copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Desktop app");
            } else if (ck == TD_CG_CONTAINER) {
                td_humanize_name(cg_id, init.grp.display_name, sizeof(init.grp.display_name));
                copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Container");
                copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "application-x-executable");
            } else if (ck == TD_CG_USER_SERVICE) {
                const TdDesktopEntry *de = td_desktop_db_lookup(db, cg_id, exe_base);
                char uname[TD_MAX_NAME] = {0};
                char urt[TD_MAX_NAME] = {0};
                bool unwrapped = false;
                if (is_generic_runtime_id(cg_id_low)) {
                    td_unwrap_interpreter(p, uname, sizeof(uname), urt, sizeof(urt));
                    if (uname[0] != '\0' &&
                        strcmp(uname, "Python script") != 0 &&
                        strcmp(uname, "Node script") != 0 &&
                        strcmp(uname, "Java app") != 0) {
                        unwrapped = true;
                    }
                }
                if (de && cat == TD_CAT_APP) {
                    copy_str(init.grp.display_name, sizeof(init.grp.display_name), de->name);
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), de->icon);
                    copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "User service");
                } else if (unwrapped) {
                    copy_str(init.grp.display_name, sizeof(init.grp.display_name), uname);
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "system-run");
                    copy_str(init.grp.subtitle, sizeof(init.grp.subtitle),
                             urt[0] ? urt : "User service");
                } else {
                    td_humanize_name(cg_id, init.grp.display_name, sizeof(init.grp.display_name));
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "system-run");
                    copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "User service");
                }
            } else if (ck == TD_CG_SYSTEM_SERVICE) {
                td_humanize_name(cg_id, init.grp.display_name, sizeof(init.grp.display_name));
                copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "System service");
                copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "system-run");
            } else {
                ptrdiff_t ridx = pidmap_find(pidmap, n, root_pid);
                const TdProcess *root = (ridx >= 0) ? &snap->procs[ridx] : p;
                char uname[TD_MAX_NAME] = {0};
                char urt[TD_MAX_NAME] = {0};
                td_unwrap_interpreter(root, uname, sizeof(uname), urt, sizeof(urt));
                const TdDesktopEntry *de = td_desktop_db_lookup(db, uname, uname);
                if (de) {
                    copy_str(init.grp.display_name, sizeof(init.grp.display_name), de->name);
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), de->icon);
                    copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "App");
                } else {
                    td_humanize_name(uname[0] ? uname : root->comm,
                                     init.grp.display_name, sizeof(init.grp.display_name));
                    copy_str(init.grp.icon_name, sizeof(init.grp.icon_name), "system-run");
                    copy_str(init.grp.subtitle, sizeof(init.grp.subtitle), "Process tree");
                }
            }

            if (!metas_push(&metas, &meta_count, &meta_cap, &init) ||
                !keymap_insert(&km, metas, meta_count, key, meta_count - 1)) {
                for (size_t k = 0; k < meta_count; k++) free(metas[k].grp.member_indices);
                free(metas);
                keymap_free(&km);
                free(pidmap);
                return false;
            }
            gidx = (ptrdiff_t)(meta_count - 1);
        }

        GroupMeta *m = &metas[gidx];
        TdAppGroup *g = &m->grp;

        if (!group_push_member(g, i)) {
            for (size_t k = 0; k < meta_count; k++) free(metas[k].grp.member_indices);
            free(metas);
            keymap_free(&km);
            free(pidmap);
            return false;
        }

        p->group_index = (int)gidx;
        record_unique_cgroup(m, p->cgroup);

        /* Safety flags */
        if (self_pid > 0 && p->pid == self_pid) g->is_self_group = true;
        if (p->is_self_or_ancestor) m->has_self_or_ancestor = true;
        if (is_critical_process(p)) m->has_critical_proc = true;

        /* Upgrade category to APP if any member is an explicit app */
        if (cat == TD_CAT_APP && g->category == TD_CAT_BACKGROUND) {
            g->category = TD_CAT_APP;
        }

        /* Aggregate live stats */
        g->total_threads += p->num_threads;
        if (p->state == 'Z') g->zombie_count++;
        if (p->state == 'D') g->dstate_count++;
        if (p->state == 'T' || p->state == 't') g->stopped_count++;

        g->cpu_pct_total += p->cpu_pct_total;
        g->cpu_pct_core  += p->cpu_pct_core;
        if (p->cpu_pct_core > g->max_proc_cpu_core || g->hot_pid == 0) {
            g->max_proc_cpu_core = p->cpu_pct_core;
            g->hot_pid = p->pid;
        }

        g->mem_bytes += p->mem_bytes;
        g->rss_bytes += p->rss_bytes;
        if (p->has_pss) m->pss_count++;

        g->io_read_bps  += p->io_read_bps;
        g->io_write_bps += p->io_write_bps;
    }

    /* Finalize per-group fields, sort member_indices, build clues */
    TdAppGroup *out_groups = malloc(meta_count * sizeof(TdAppGroup));
    if (!out_groups) {
        for (size_t k = 0; k < meta_count; k++) free(metas[k].grp.member_indices);
        free(metas);
        keymap_free(&km);
        free(pidmap);
        return false;
    }

    for (size_t k = 0; k < meta_count; k++) {
        GroupMeta *m = &metas[k];
        TdAppGroup *g = &m->grp;

        if (g->cpu_pct_total > 100.0) g->cpu_pct_total = 100.0;
        if (g->cpu_pct_total < 0.0) g->cpu_pct_total = 0.0;
        g->mem_is_pss = (m->pss_count > 0 && m->pss_count * 2 >= g->proc_count);
        if (snap->hw.mem_total_bytes > 0) {
            g->mem_pct = 100.0 * (double)g->mem_bytes / (double)snap->hw.mem_total_bytes;
            if (g->mem_pct > 100.0) g->mem_pct = 100.0;
        }
        g->is_paused = (g->proc_count > 0 && (size_t)g->stopped_count * 2 >= g->proc_count);
        g->is_protected = (g->category == TD_CAT_KERNEL ||
                           g->is_self_group ||
                           m->has_self_or_ancestor ||
                           m->has_critical_proc);

        /* Order member indices: lead/root first, then memory desc, then CPU desc */
        g_sort_procs = snap->procs;
        g_sort_group = g;
        g_sort_pidmap = pidmap;
        g_sort_proc_count = n;
        if (g->proc_count > 1) {
            qsort(g->member_indices, g->proc_count, sizeof(size_t), cmp_member_idx);
        }
        if (g->proc_count > 0) {
            g->lead_pid = snap->procs[g->member_indices[0]].pid;
        }

        /* Human-friendly grouping clue */
        const char *pword = (g->proc_count == 1) ? "process" : "processes";
        size_t sc = m->unique_cg_count + (m->cg_overflow ? 1 : 0);
        if (g->category == TD_CAT_KERNEL) {
            copy_str(g->clue, sizeof(g->clue), "Linux kernel worker threads");
        } else if (m->is_term_shells) {
            snprintf(g->clue, sizeof(g->clue),
                     "Idle interactive terminal shells · %zu %s", g->proc_count, pword);
        } else if (m->is_workload) {
            ptrdiff_t ridx = pidmap_find(pidmap, n, g->lead_pid);
            const TdProcess *lead = (ridx >= 0) ? &snap->procs[ridx] : &snap->procs[g->member_indices[0]];
            char lead_base[TD_MAX_NAME] = {0};
            if (lead->exe_path[0] != '\0') path_basename_copy(lead->exe_path, lead_base, sizeof(lead_base));
            else copy_str(lead_base, sizeof(lead_base), lead->comm);
            char cwd_base[TD_MAX_NAME] = {0};
            if (extract_meaningful_cwd(lead->cwd_path, cwd_base, sizeof(cwd_base))) {
                snprintf(g->clue, sizeof(g->clue),
                         "Process tree from %s in %s · %zu %s",
                         lead_base, cwd_base, g->proc_count, pword);
            } else {
                snprintf(g->clue, sizeof(g->clue),
                         "Process tree from %s · %zu %s",
                         lead_base, g->proc_count, pword);
            }
        } else if (m->cg_kind == TD_CG_APP_FLATPAK) {
            if (sc > 1) {
                snprintf(g->clue, sizeof(g->clue),
                         "Merged %zu Flatpak scopes · %zu %s", sc, g->proc_count, pword);
            } else {
                snprintf(g->clue, sizeof(g->clue),
                         "Flatpak app · %zu %s grouped", g->proc_count, pword);
            }
        } else if (m->cg_kind == TD_CG_APP_SNAP) {
            if (sc > 1) {
                snprintf(g->clue, sizeof(g->clue),
                         "Merged %zu Snap scopes · %zu %s", sc, g->proc_count, pword);
            } else {
                snprintf(g->clue, sizeof(g->clue),
                         "Snap app · %zu %s grouped", g->proc_count, pword);
            }
        } else if (m->cg_kind == TD_CG_APP_DESKTOP) {
            if (sc > 1) {
                snprintf(g->clue, sizeof(g->clue),
                         "Merged %zu desktop scopes · %zu %s", sc, g->proc_count, pword);
            } else {
                snprintf(g->clue, sizeof(g->clue),
                         "Desktop app · %zu %s grouped", g->proc_count, pword);
            }
        } else if (m->cg_kind == TD_CG_CONTAINER) {
            snprintf(g->clue, sizeof(g->clue),
                     "Container · %zu %s grouped", g->proc_count, pword);
        } else if (m->cg_kind == TD_CG_USER_SERVICE) {
            snprintf(g->clue, sizeof(g->clue),
                     "Systemd user service · %zu %s", g->proc_count, pword);
        } else if (m->cg_kind == TD_CG_SYSTEM_SERVICE) {
            snprintf(g->clue, sizeof(g->clue),
                     "Systemd system service · %zu %s", g->proc_count, pword);
        } else if (g->proc_count == 1) {
            copy_str(g->clue, sizeof(g->clue), "Standalone process");
        } else {
            snprintf(g->clue, sizeof(g->clue),
                     "Grouped by process tree · %zu %s", g->proc_count, pword);
        }

        out_groups[k] = *g;
        if (g->category == TD_CAT_APP) snap->app_group_count++;
        else if (g->category == TD_CAT_BACKGROUND) snap->bg_group_count++;
    }

    /* Sort groups deterministically: CPU desc, then memory desc, then name asc */
    if (meta_count > 1) {
        qsort(out_groups, meta_count, sizeof(TdAppGroup), cmp_groups_default);
    }

    /* Remap every process's group_index to the sorted group array */
    for (size_t gi = 0; gi < meta_count; gi++) {
        TdAppGroup *g = &out_groups[gi];
        for (size_t mi = 0; mi < g->proc_count; mi++) {
            snap->procs[g->member_indices[mi]].group_index = (int)gi;
        }
    }

    snap->groups = out_groups;
    snap->group_count = meta_count;

    free(metas);
    keymap_free(&km);
    free(pidmap);
    return true;
}
