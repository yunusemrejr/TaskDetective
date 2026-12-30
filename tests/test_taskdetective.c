#include "anomaly.h"
#include "desktop_db.h"
#include "grouper.h"
#include "model.h"
#include "proc_control.h"
#include "proc_scanner.h"

#include <assert.h>
#include <math.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int g_tests_passed = 0;

#define RUN_TEST(fn) do { \
    printf("  [TEST] %s ... ", #fn); \
    fflush(stdout); \
    fn(); \
    g_tests_passed++; \
    printf("OK\n"); \
} while (0)

static TdProcess make_proc(pid_t pid, pid_t ppid, const char *comm,
                           const char *cmdline, const char *cgroup,
                           const char *cwd, double cpu_total, double cpu_core,
                           uint64_t mem_bytes, char state) {
    TdProcess p;
    memset(&p, 0, sizeof(p));
    p.pid = pid;
    p.ppid = ppid;
    p.pgrp = pid;
    p.session = 1000;
    p.uid = 1000;
    p.state = state;
    p.num_threads = 1;
    p.starttime_ticks = 10000ULL + (uint64_t)pid;
    p.cpu_pct_total = cpu_total;
    p.cpu_pct_core = cpu_core;
    p.rss_bytes = mem_bytes;
    p.pss_bytes = mem_bytes;
    p.mem_bytes = mem_bytes;
    p.has_pss = true;
    p.group_index = -1;
    p.is_kernel = (pid == 2 || ppid == 2);
    snprintf(p.comm, sizeof(p.comm), "%s", comm ? comm : "");
    snprintf(p.cmdline, sizeof(p.cmdline), "%s", cmdline ? cmdline : "");
    snprintf(p.cgroup, sizeof(p.cgroup), "%s", cgroup ? cgroup : "/");
    snprintf(p.cwd_path, sizeof(p.cwd_path), "%s", cwd ? cwd : "");
    return p;
}

static void test_proc_stat_parsing(void) {
    TdProcess p;
    memset(&p, 0, sizeof(p));
    /* Tricky comm with spaces AND nested closing parentheses! */
    const char *line =
        "4242 (Web Content (1)) S 1000 4242 1000 0 -1 4194304 "
        "100 0 2 0 550 120 0 0 20 0 14 0 987654 0 0";
    assert(td_parse_proc_stat(line, &p));
    assert(p.pid == 4242);
    assert(strcmp(p.comm, "Web Content (1)") == 0);
    assert(p.state == 'S');
    assert(p.ppid == 1000);
    assert(p.utime_ticks == 550);
    assert(p.stime_ticks == 120);
    assert(p.num_threads == 14);
    assert(p.starttime_ticks == 987654ULL);
    assert(!p.is_kernel);

    /* Kernel thread check */
    const char *kline =
        "88 (kworker/R-ext4) I 2 0 0 0 -1 69238880 "
        "0 0 0 0 10 20 0 0 0 -20 1 0 15 0 0";
    memset(&p, 0, sizeof(p));
    assert(td_parse_proc_stat(kline, &p));
    assert(p.pid == 88);
    assert(p.ppid == 2);
    assert(p.is_kernel);

    /* Invalid lines rejected cleanly */
    assert(!td_parse_proc_stat("malformed line", &p));
    assert(!td_parse_proc_stat("", &p));
}

static void test_systemd_unescape_and_cgroup_classify(void) {
    char out[128];
    td_systemd_unescape("app-gnome-google\\x2dchrome-2895566.scope", out, sizeof(out));
    assert(strcmp(out, "app-gnome-google-chrome-2895566.scope") == 0);

    td_systemd_unescape("Proton\\x20Mail\\x20Bridge", out, sizeof(out));
    assert(strcmp(out, "Proton Mail Bridge") == 0);

    /* Chrome split across two GNOME/XDG scopes MUST map to the exact same canonical ID */
    char id1[128], id2[128];
    TdCgroupKind k1 = td_classify_cgroup(
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-google\\x2dchrome-2895566.scope",
        id1, sizeof(id1));
    TdCgroupKind k2 = td_classify_cgroup(
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-2895566.scope",
        id2, sizeof(id2));
    assert(k1 == TD_CG_APP_DESKTOP);
    assert(k2 == TD_CG_APP_DESKTOP);
    assert(strcasecmp(id1, id2) == 0);

    /* Flatpak two scopes of same app map to same ID */
    TdCgroupKind f1 = td_classify_cgroup(
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.github.IsmaelMartinez.teams_for_linux-1622117275.scope",
        id1, sizeof(id1));
    TdCgroupKind f2 = td_classify_cgroup(
        "/user.slice/user-1000.slice/user@1000.service/app.slice/app-flatpak-com.github.IsmaelMartinez.teams_for_linux-183390609.scope",
        id2, sizeof(id2));
    assert(f1 == TD_CG_APP_FLATPAK);
    assert(f2 == TD_CG_APP_FLATPAK);
    assert(strcasecmp(id1, id2) == 0);

    /* Terminal spawn scope detected */
    TdCgroupKind t1 = td_classify_cgroup(
        "/user.slice/user-1000.slice/user@1000.service/app.slice/ptyxis-spawn-cfe316ec-2a5c-443a-af78-3cba85844daa.scope",
        id1, sizeof(id1));
    assert(t1 == TD_CG_TERMINAL_SPAWN);

    /* Container detected */
    TdCgroupKind c1 = td_classify_cgroup("/lxc.payload.waydroid", id1, sizeof(id1));
    assert(c1 == TD_CG_CONTAINER);
    assert(strcasecmp(id1, "waydroid") == 0);
}

static void test_interpreter_unwrapping(void) {
    char name[128], rt[64];

    TdProcess py = make_proc(200, 100, "python3",
        "/usr/bin/python3 -u /home/yemre/projects/AlphaApp/server.py --port 8080",
        "/", "/home/yemre/projects/AlphaApp", 5.0, 60.0, 50ULL << 20, 'S');
    td_unwrap_interpreter(&py, name, sizeof(name), rt, sizeof(rt));
    assert(strstr(name, "AlphaApp") != NULL || strstr(name, "server.py") != NULL);
    assert(strcmp(name, "python3") != 0);
    assert(strstr(rt, "Python") != NULL);

    TdProcess pymod = make_proc(201, 100, "python3",
        "python3 -m http.server 8000", "/", "/home/yemre", 0.5, 6.0, 20ULL << 20, 'S');
    td_unwrap_interpreter(&pymod, name, sizeof(name), rt, sizeof(rt));
    assert(strstr(name, "http.server") != NULL);

    TdProcess rust = make_proc(202, 100, "rustc",
        "/home/yemre/.rustup/bin/rustc --crate-name networkpanda --edition=2021 src/main.rs",
        "/", "/home/yemre/Desktop/networkpanda", 20.0, 240.0, 200ULL << 20, 'R');
    td_unwrap_interpreter(&rust, name, sizeof(name), rt, sizeof(rt));
    assert(strstr(name, "networkpanda") != NULL);
    assert(strstr(rt, "Rust") != NULL);

    TdProcess node = make_proc(203, 100, "MainThread",
        "/home/yemre/.nvm/node /home/yemre/apps/StudioUI/dist/index.mjs",
        "/", "/home/yemre/apps/StudioUI", 2.0, 24.0, 80ULL << 20, 'S');
    td_unwrap_interpreter(&node, name, sizeof(name), rt, sizeof(rt));
    assert(strstr(name, "StudioUI") != NULL || strstr(name, "index.mjs") != NULL);
    assert(strcmp(name, "MainThread") != 0);

    /* Python virtualenv with -c should resolve project folder (yuncontext), not Python (v3.14) */
    TdProcess pyvenv = make_proc(204, 1, "python",
        "/home/yemre/.yuncontext/.venv/bin/python -I -c import sys; from yuncontext.cli import main /home/yemre/.yuncontext serve",
        "/", "/home/yemre", 0.5, 6.0, 1000ULL << 20, 'S');
    td_unwrap_interpreter(&pyvenv, name, sizeof(name), rt, sizeof(rt));
    assert(strstr(name, "yuncontext") != NULL || strstr(name, "Yuncontext") != NULL);
    assert(strstr(rt, "Python") != NULL);

    /* Java generic Main class should resolve product segment / jar name */
    TdProcess java_main = make_proc(205, 1, "java",
        "java -cp intelligencehub-runtime.jar:lib/* com.highbyte.intelligencehub.runtime.Main start",
        "/", "/opt/hub", 0.5, 6.0, 400ULL << 20, 'S');
    td_unwrap_interpreter(&java_main, name, sizeof(name), rt, sizeof(rt));
    assert(strcasecmp(name, "Main") != 0);
    assert(strstr(name, "intelligencehub") != NULL || strstr(name, "Intelligencehub") != NULL ||
           strstr(name, "IntelligenceHub") != NULL);
    assert(strstr(rt, "Java") != NULL);
}

static void test_grouping_merges_and_splits_properly(void) {
    TdDesktopDb db;
    td_desktop_db_init(&db);

    TdSnapshot snap;
    memset(&snap, 0, sizeof(snap));
    snap.hw.num_cores = 12;
    snap.hw.mem_total_bytes = 32ULL << 30;
    snap.proc_count = 14;
    snap.procs = calloc(snap.proc_count, sizeof(TdProcess));
    assert(snap.procs != NULL);

    const char *cg_chrome1 = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-google\\x2dchrome-100.scope";
    const char *cg_chrome2 = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-com.google.Chrome-100.scope";
    const char *cg_ptyxis  = "/user.slice/user-1000.slice/user@1000.service/app.slice/ptyxis-spawn-cfe316ec-2a5c-443a-af78-3cba85844daa.scope";
    const char *cg_ptyxis2 = "/user.slice/user-1000.slice/user@1000.service/app.slice/ptyxis-spawn-63df26dd-2d92-4d8b-8033-24043730b90f.scope";

    /* 1) Chrome split across two scopes -> MUST become 1 group with 3 procs */
    snap.procs[0] = make_proc(100, 1, "chrome", "/opt/google/chrome/chrome", cg_chrome1, "/home/yemre", 3.0, 36.0, 300ULL << 20, 'S');
    snap.procs[1] = make_proc(101, 100, "chrome", "/opt/google/chrome/chrome --type=renderer", cg_chrome1, "/home/yemre", 4.0, 48.0, 250ULL << 20, 'S');
    snap.procs[2] = make_proc(102, 100, "chrome", "/opt/google/chrome/chrome --type=utility", cg_chrome2, "/home/yemre", 1.0, 12.0, 100ULL << 20, 'S');

    /* 2) Terminal 1: bash -> ogpi -> cargo -> 2x rustc -> MUST group all 4 workload procs under 1 App group! */
    snap.procs[3] = make_proc(200, 1, "bash", "/usr/bin/bash", cg_ptyxis, "/home/yemre/Desktop/networkpanda", 0.0, 0.0, 5ULL << 20, 'S');
    snap.procs[4] = make_proc(201, 200, "ogpi", "ogpi", cg_ptyxis, "/home/yemre/Desktop/networkpanda", 1.0, 12.0, 40ULL << 20, 'S');
    snap.procs[5] = make_proc(202, 201, "cargo", "cargo build --release", cg_ptyxis, "/home/yemre/Desktop/networkpanda", 2.0, 24.0, 80ULL << 20, 'S');
    snap.procs[6] = make_proc(203, 202, "rustc", "rustc --crate-name networkpanda", cg_ptyxis, "/home/yemre/Desktop/networkpanda", 25.0, 300.0, 400ULL << 20, 'R');
    snap.procs[7] = make_proc(204, 202, "rustc", "rustc --crate-name serde", cg_ptyxis, "/home/yemre/Desktop/networkpanda", 20.0, 240.0, 300ULL << 20, 'R');

    /* 3) Terminal 2: bash -> python3 MyApp/worker.py -> 2x python3 children -> 1 App group with 3 procs! */
    snap.procs[8]  = make_proc(300, 1, "bash", "/usr/bin/bash", cg_ptyxis2, "/home/yemre/MyApp", 0.0, 0.0, 5ULL << 20, 'S');
    snap.procs[9]  = make_proc(301, 300, "python3", "python3 /home/yemre/MyApp/main.py", cg_ptyxis2, "/home/yemre/MyApp", 2.0, 24.0, 100ULL << 20, 'S');
    snap.procs[10] = make_proc(302, 301, "python3", "python3 /home/yemre/MyApp/main.py --worker 1", cg_ptyxis2, "/home/yemre/MyApp", 5.0, 60.0, 120ULL << 20, 'R');
    snap.procs[11] = make_proc(303, 301, "python3", "python3 /home/yemre/MyApp/main.py --worker 2", cg_ptyxis2, "/home/yemre/MyApp", 5.0, 60.0, 120ULL << 20, 'R');

    /* 4) Kernel threads -> grouped into 1 kernel group */
    snap.procs[12] = make_proc(2, 0, "kthreadd", "", "/", "", 0.0, 0.0, 0, 'S');
    snap.procs[13] = make_proc(15, 2, "kworker/0:1", "", "/", "", 0.1, 1.2, 0, 'I');

    assert(td_group_processes(&snap, &db, 9999));

    /* Verify exact process-count conservation */
    size_t sum_procs = 0;
    const TdAppGroup *chrome_g = NULL, *rust_g = NULL, *py_g = NULL, *kern_g = NULL;
    for (size_t i = 0; i < snap.group_count; i++) {
        const TdAppGroup *g = &snap.groups[i];
        sum_procs += g->proc_count;
        if (strstr(g->display_name, "Chrome") != NULL) chrome_g = g;
        if (strstr(g->display_name, "ogpi") != NULL || strstr(g->display_name, "networkpanda") != NULL) rust_g = g;
        if (strstr(g->display_name, "MyApp") != NULL) py_g = g;
        if (g->category == TD_CAT_KERNEL) kern_g = g;
    }
    assert(sum_procs == snap.proc_count);

    assert(chrome_g != NULL);
    assert(chrome_g->proc_count == 3);
    assert(chrome_g->mem_bytes == (650ULL << 20));

    assert(rust_g != NULL);
    assert(rust_g->proc_count == 4); /* ogpi + cargo + 2 rustc */
    assert(fabs(rust_g->cpu_pct_total - 48.0) < 0.01);
    assert(rust_g->category == TD_CAT_APP);

    assert(py_g != NULL);
    assert(py_g->proc_count == 3); /* main + 2 workers */
    assert(py_g->mem_bytes == (340ULL << 20));
    assert(py_g->category == TD_CAT_APP);

    assert(kern_g != NULL);
    assert(kern_g->proc_count == 2);
    assert(kern_g->is_protected);

    td_snapshot_free(&snap);
    td_desktop_db_free(&db);
}

static void test_anomaly_engine_hysteresis_leak_and_dismiss(void) {
    TdThresholds th = td_thresholds_default();
    th.sustain_ticks = 3;
    th.leak_mb_window = 150.0;

    TdAnomalyEngine eng;
    td_anomaly_init(&eng, th);

    TdDesktopDb db;
    td_desktop_db_init(&db);

    const char *cg_app = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-heavyapp-500.scope";
    char saved_warn_id[TD_MAX_KEY] = {0};

    /* Tick 1 & 2: high CPU (85%) -> should NOT fire yet because sustain_ticks == 3 */
    for (int tick = 1; tick <= 4; tick++) {
        TdSnapshot snap;
        memset(&snap, 0, sizeof(snap));
        snap.timestamp_ms = (uint64_t)tick * 1500ULL;
        snap.hw.num_cores = 12;
        snap.hw.mem_total_bytes = 32ULL << 30;
        snap.hw.mem_used_bytes = 10ULL << 30;
        snap.hw.mem_used_pct = 31.25;
        snap.proc_count = 1;
        snap.procs = calloc(1, sizeof(TdProcess));
        snap.procs[0] = make_proc(500, 1, "heavyapp", "/usr/bin/heavyapp", cg_app, "/tmp",
                                  85.0, 1020.0, 500ULL << 20, 'R');
        assert(td_group_processes(&snap, &db, 9999));
        td_anomaly_evaluate(&eng, &snap);

        if (tick < 3) {
            assert(snap.warning_count == 0);
        } else {
            assert(snap.warning_count >= 1);
            assert(snap.warnings[0].kind == TD_ANOMALY_CPU_HIGH);
            assert(snap.warnings[0].severity == TD_WARN_CRITICAL);
            snprintf(saved_warn_id, sizeof(saved_warn_id), "%s", snap.warnings[0].id);
        }
        td_snapshot_free(&snap);
    }

    /* Dismiss warning -> next tick with high CPU must hide it */
    assert(saved_warn_id[0] != '\0');
    td_anomaly_dismiss(&eng, saved_warn_id);
    {
        TdSnapshot snap;
        memset(&snap, 0, sizeof(snap));
        snap.timestamp_ms = 5 * 1500ULL;
        snap.hw.num_cores = 12;
        snap.hw.mem_total_bytes = 32ULL << 30;
        snap.proc_count = 1;
        snap.procs = calloc(1, sizeof(TdProcess));
        snap.procs[0] = make_proc(500, 1, "heavyapp", "/usr/bin/heavyapp", cg_app, "/tmp",
                                  85.0, 1020.0, 500ULL << 20, 'R');
        assert(td_group_processes(&snap, &db, 9999));
        td_anomaly_evaluate(&eng, &snap);
        assert(snap.warning_count == 0);
        td_snapshot_free(&snap);
    }

    /* Condition clears (CPU drops to 2%) -> dismiss state should auto-clear */
    {
        TdSnapshot snap;
        memset(&snap, 0, sizeof(snap));
        snap.timestamp_ms = 6 * 1500ULL;
        snap.hw.num_cores = 12;
        snap.hw.mem_total_bytes = 32ULL << 30;
        snap.proc_count = 1;
        snap.procs = calloc(1, sizeof(TdProcess));
        snap.procs[0] = make_proc(500, 1, "heavyapp", "/usr/bin/heavyapp", cg_app, "/tmp",
                                  2.0, 24.0, 500ULL << 20, 'S');
        assert(td_group_processes(&snap, &db, 9999));
        td_anomaly_evaluate(&eng, &snap);
        assert(snap.warning_count == 0);
        assert(td_anomaly_dismissed_count(&eng) == 0);
        td_snapshot_free(&snap);
    }

    /* Memory leak climb test: grow +25 MB every tick for 10 ticks (+250 MB steady) */
    bool leak_fired = false;
    for (int step = 0; step < 12; step++) {
        TdSnapshot snap;
        memset(&snap, 0, sizeof(snap));
        snap.timestamp_ms = (uint64_t)(10 + step) * 1500ULL;
        snap.hw.num_cores = 12;
        snap.hw.mem_total_bytes = 32ULL << 30;
        snap.proc_count = 1;
        snap.procs = calloc(1, sizeof(TdProcess));
        uint64_t mem = (200ULL + (uint64_t)step * 30ULL) << 20;
        snap.procs[0] = make_proc(600, 1, "leaky", "/usr/bin/leaky",
                                  "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-leaky-600.scope",
                                  "/tmp", 3.0, 36.0, mem, 'S');
        assert(td_group_processes(&snap, &db, 9999));
        td_anomaly_evaluate(&eng, &snap);
        for (size_t w = 0; w < snap.warning_count; w++) {
            if (snap.warnings[w].kind == TD_ANOMALY_MEM_LEAK) leak_fired = true;
        }
        td_snapshot_free(&snap);
    }
    assert(leak_fired);

    /* Zombie hang test */
    {
        TdSnapshot snap;
        memset(&snap, 0, sizeof(snap));
        snap.timestamp_ms = 50000ULL;
        snap.hw.num_cores = 12;
        snap.hw.mem_total_bytes = 32ULL << 30;
        snap.proc_count = 4;
        snap.procs = calloc(4, sizeof(TdProcess));
        const char *cg_z = "/user.slice/user-1000.slice/user@1000.service/app.slice/app-gnome-badapp-700.scope";
        snap.procs[0] = make_proc(700, 1, "badapp", "/usr/bin/badapp", cg_z, "/tmp", 0.0, 0.0, 20ULL << 20, 'S');
        snap.procs[1] = make_proc(701, 700, "badapp", "", cg_z, "", 0.0, 0.0, 0, 'Z');
        snap.procs[2] = make_proc(702, 700, "badapp", "", cg_z, "", 0.0, 0.0, 0, 'Z');
        snap.procs[3] = make_proc(703, 700, "badapp", "", cg_z, "", 0.0, 0.0, 0, 'Z');
        assert(td_group_processes(&snap, &db, 9999));
        td_anomaly_evaluate(&eng, &snap);
        bool z_fired = false;
        for (size_t w = 0; w < snap.warning_count; w++) {
            if (snap.warnings[w].kind == TD_ANOMALY_ZOMBIE_HANG) z_fired = true;
        }
        assert(z_fired);
        td_snapshot_free(&snap);
    }

    td_anomaly_free(&eng);
    td_desktop_db_free(&db);
}

static void test_safety_guards_and_live_stop_tree(void) {
    TdProcess chain[5];
    chain[0] = make_proc(1, 0, "systemd", "/sbin/init", "/", "/", 0, 0, 10ULL << 20, 'S');
    chain[1] = make_proc(2, 0, "kthreadd", "", "/", "", 0, 0, 0, 'S');
    chain[2] = make_proc(100, 1, "bash", "/bin/bash", "/", "/", 0, 0, 5ULL << 20, 'S');
    chain[3] = make_proc(200, 100, "task-detective", "./task-detective", "/", "/", 0, 0, 20ULL << 20, 'S');
    chain[4] = make_proc(300, 1, "victim", "/usr/bin/victim", "/", "/", 0, 0, 10ULL << 20, 'S');

    assert(td_is_forbidden_pid(0, 200, chain, 5));
    assert(td_is_forbidden_pid(1, 200, chain, 5));
    assert(td_is_forbidden_pid(2, 200, chain, 5));
    assert(td_is_forbidden_pid(200, 200, chain, 5)); /* self */
    assert(td_is_forbidden_pid(100, 200, chain, 5)); /* self ancestor */
    assert(!td_is_forbidden_pid(300, 200, chain, 5)); /* normal target */

    /* Spawn a real disposable child process and stop it safely via pidfd_send_signal */
    pid_t child = fork();
    assert(child >= 0);
    if (child == 0) {
        /* Disposable sleeper */
        sleep(30);
        _exit(0);
    }

    /* Read real /proc/<child>/stat so we get its authentic starttime_ticks */
    char stat_path[64], buf[1024];
    snprintf(stat_path, sizeof(stat_path), "/proc/%d/stat", (int)child);
    FILE *f = fopen(stat_path, "r");
    assert(f != NULL);
    assert(fgets(buf, sizeof(buf), f) != NULL);
    fclose(f);

    TdProcess cp;
    memset(&cp, 0, sizeof(cp));
    assert(td_parse_proc_stat(buf, &cp));

    TdTargetProc target;
    memset(&target, 0, sizeof(target));
    target.pid = cp.pid;
    target.ppid = cp.ppid;
    target.starttime_ticks = cp.starttime_ticks;
    snprintf(target.comm, sizeof(target.comm), "%s", cp.comm);

    assert(td_count_alive_targets(&target, 1) == 1);

    /* Wrong starttime_ticks must NOT kill the child (PID-reuse race protection!) */
    TdTargetProc wrong = target;
    wrong.starttime_ticks += 99999ULL;
    TdSignalReport rep_wrong = td_signal_targets(&wrong, 1, SIGTERM, getpid());
    assert(rep_wrong.signaled == 0);
    assert(td_count_alive_targets(&target, 1) == 1);

    /* Exact starttime_ticks MUST signal and stop the child cleanly */
    TdSignalReport rep_ok = td_signal_targets(&target, 1, SIGTERM, getpid());
    assert(rep_ok.signaled == 1);

    int status = 0;
    pid_t w = waitpid(child, &status, 0);
    assert(w == child);
    assert(WIFSIGNALED(status) && WTERMSIG(status) == SIGTERM);
    assert(td_count_alive_targets(&target, 1) == 0);
}

static void test_live_proc_scan_and_reconciliation(void) {
    TdDesktopDb db;
    td_desktop_db_init(&db);
    td_desktop_db_load_system(&db);

    TdScanner sc;
    td_scanner_init(&sc);

    TdAnomalyEngine eng;
    td_anomaly_init(&eng, td_thresholds_default());

    TdSnapshot s1, s2;
    assert(td_scanner_sample(&sc, &s1));
    assert(s1.proc_count > 10);
    assert(s1.hw.mem_total_bytes > 0);
    assert(s1.hw.num_cores >= 1);
    td_snapshot_free(&s1);

    usleep(120000); /* 120ms for real CPU delta */

    assert(td_scanner_sample(&sc, &s2));
    assert(td_group_processes(&s2, &db, getpid()));
    td_anomaly_evaluate(&eng, &s2);

    /* Verify exact process count and memory sum reconciliation across all groups */
    size_t total_in_groups = 0;
    bool found_self_protected = false;
    for (size_t i = 0; i < s2.group_count; i++) {
        const TdAppGroup *g = &s2.groups[i];
        total_in_groups += g->proc_count;
        uint64_t sum_mem = 0;
        for (size_t m = 0; m < g->proc_count; m++) {
            size_t idx = g->member_indices[m];
            assert(idx < s2.proc_count);
            sum_mem += s2.procs[idx].mem_bytes;
        }
        assert(sum_mem == g->mem_bytes);
        if (g->is_self_group) {
            assert(g->is_protected);
            found_self_protected = true;
        }
    }
    assert(total_in_groups == s2.proc_count);
    assert(found_self_protected);

    td_snapshot_free(&s2);
    td_anomaly_free(&eng);
    td_scanner_free(&sc);
    td_desktop_db_free(&db);
}

int main(void) {
    printf("Running TaskDetective test suite...\n");
    RUN_TEST(test_proc_stat_parsing);
    RUN_TEST(test_systemd_unescape_and_cgroup_classify);
    RUN_TEST(test_interpreter_unwrapping);
    RUN_TEST(test_grouping_merges_and_splits_properly);
    RUN_TEST(test_anomaly_engine_hysteresis_leak_and_dismiss);
    RUN_TEST(test_safety_guards_and_live_stop_tree);
    RUN_TEST(test_live_proc_scan_and_reconciliation);
    printf("All %d tests passed.\n", g_tests_passed);
    return 0;
}
