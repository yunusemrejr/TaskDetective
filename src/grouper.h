#ifndef TASKDETECTIVE_GROUPER_H
#define TASKDETECTIVE_GROUPER_H

#include "desktop_db.h"
#include "model.h"

#include <sys/types.h>

/* Group snap->procs into semantically related TdAppGroups.
 * self_pid is TaskDetective's own PID (0 in synthetic tests if none).
 * Populates snap->groups, snap->group_count, snap->app_group_count,
 * snap->bg_group_count, snap->total_user_procs, and each proc->group_index. */
bool td_group_processes(TdSnapshot *snap, const TdDesktopDb *db, pid_t self_pid);

/* Exposed helpers for direct unit testing */
void td_unwrap_interpreter(const TdProcess *proc, char *out_name, size_t out_sz,
                           char *out_runtime, size_t rt_sz);

/* Classify a systemd cgroup v2 path into app_id, kind, and category.
 * Returns true if the cgroup itself identifies a specific app/service/container
 * (not a generic terminal spawn or root cgroup). */
typedef enum {
    TD_CG_NONE = 0,
    TD_CG_APP_DESKTOP,    /* app-gnome-*, app-com.*, etc. */
    TD_CG_APP_FLATPAK,    /* app-flatpak-* */
    TD_CG_APP_SNAP,       /* snap.<name>.* */
    TD_CG_TERMINAL_SPAWN, /* ptyxis-spawn-*, vte-spawn-*, etc. */
    TD_CG_CONTAINER,      /* lxc.payload.*, docker-*, libpod-* */
    TD_CG_USER_SERVICE,   /* user@... app.slice or session.slice service unit */
    TD_CG_SYSTEM_SERVICE  /* system.slice service unit */
} TdCgroupKind;

TdCgroupKind td_classify_cgroup(const char *cgroup, char *out_id, size_t out_id_sz);

#endif /* TASKDETECTIVE_GROUPER_H */
