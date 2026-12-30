#ifndef TASKDETECTIVE_DESKTOP_DB_H
#define TASKDETECTIVE_DESKTOP_DB_H

#include <stdbool.h>
#include <stddef.h>

typedef struct {
    char desktop_id[128];   /* Filename without .desktop, lowercased */
    char name[128];         /* Display Name= */
    char icon[128];         /* Icon= */
    char exec_base[128];    /* Basename of Exec= binary, lowercased */
    char wm_class[128];     /* StartupWMClass=, lowercased */
    char flatpak_id[128];   /* X-Flatpak=, lowercased */
    char snap_name[128];    /* X-SnapInstanceName=, lowercased */
} TdDesktopEntry;

typedef struct {
    TdDesktopEntry *entries;
    size_t          count;
    size_t          cap;
} TdDesktopDb;

void td_desktop_db_init(TdDesktopDb *db);
void td_desktop_db_load_system(TdDesktopDb *db);
void td_desktop_db_free(TdDesktopDb *db);

/* Unescape systemd unit escapes like \x2d -> '-', \x20 -> ' ' */
void td_systemd_unescape(const char *src, char *dst, size_t dst_sz);

/* Look up a desktop entry by app id, binary basename, flatpak id, or snap name. */
const TdDesktopEntry *td_desktop_db_lookup(const TdDesktopDb *db,
                                           const char *app_id,
                                           const char *exec_base);

/* Humanize a raw identifier (e.g. "laptop-to-drive" -> "Laptop to Drive") */
void td_humanize_name(const char *raw, char *out, size_t out_sz);

#endif /* TASKDETECTIVE_DESKTOP_DB_H */
