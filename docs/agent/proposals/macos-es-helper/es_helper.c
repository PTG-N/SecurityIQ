/*
 * NOT BUILT HERE. UNTESTED. REFERENCE ONLY.
 *
 * SecurityIQ Endpoint Security helper (system extension main executable),
 * reference source for docs/agent/proposals/macos-endpoint-security.md.
 * It has never been compiled: there is no macOS SDK in the environment where
 * it was written. It is in no build, no Makefile and no workflow. The
 * release lane turns it into a real Xcode target only after the architect's
 * rule-5 decision and Apple's entitlement grant, and then it must be
 * compiled, reviewed and tested on a Mac like any new code.
 *
 * What it does:
 *   - creates one ES client and reports the es_new_client result to the agent
 *     (Hello), so "not entitled / no Full Disk Access / not root" shows in the
 *     agent's health instead of a silent nothing;
 *   - connects to the agent's Unix socket, checks the agent's code signature
 *     from the socket's audit token, and mutes the agent and itself;
 *   - forwards NOTIFY events as protocol v1 frames (agent side:
 *     agent/securityiq-agent/internal/sensors/esf/esproto.go; the golden
 *     fixtures in internal/sensors/esf/testdata/esproto/ are the byte-level
 *     contract the unit tests of this file must reproduce);
 *   - subscribes to AUTH_EXEC only after the agent sends Mode{auth_exec=1};
 *     answers each AUTH with the agent's verdict, or ALLOW when the agent is
 *     not connected or has not answered DEADLINE_MARGIN before the ES
 *     deadline (fail-open; see design doc section 9).
 *
 * Build (later, on a macOS runner): Xcode "System Extension" target,
 * product com.securityiq.agent.es.systemextension, linked with
 * libEndpointSecurity.tbd, libbsm.tbd and Security.framework, signed with
 * es_helper.entitlements and a Developer ID provisioning profile that
 * carries the ES entitlement.
 */

#include <EndpointSecurity/EndpointSecurity.h>
#include <Security/Security.h>
#include <bsm/libbsm.h>
#include <dispatch/dispatch.h>
#include <mach/mach.h>
#include <mach/mach_time.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/sysctl.h>
#include <sys/time.h>
#include <sys/un.h>
#include <os/log.h>
#include <unistd.h>

/* ---- configuration (fixed at build time; nothing comes from the agent) ---- */

#define HELPER_VERSION   "1.0.0"
#define AGENT_SOCKET     "/var/run/com.securityiq.agent/es.sock"
/* The agent's designated requirement; TEAMID is replaced at build time. */
#define AGENT_REQUIREMENT \
    "anchor apple generic and identifier \"com.securityiq.agent\" " \
    "and certificate leaf[subject.OU] = \"TEAMID\""
/* High-volume Apple daemons whose FILE events are muted (exec is never
 * muted). Fixed at build time; see design doc section 7.4. */
static const char *const noisy_file_writers[] = {
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mds_stores",
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/Frameworks/Metadata.framework/Versions/A/Support/mdworker_shared",
    "/System/Library/CoreServices/backupd.bundle/Contents/Resources/backupd",
};
#define DEADLINE_MARGIN_NS (1500ull * 1000 * 1000) /* answer allow 1.5 s before the deadline */
#define MAX_NOTIFY_QUEUE 4096                      /* frames waiting for the socket */
#define MAX_PENDING_AUTH 1024

/* ---- protocol v1 (must match esproto.go) ---- */

enum { KIND_HELLO = 1, KIND_NOTIFY = 2, KIND_AUTH_EXEC = 3, KIND_STATUS = 4,
       KIND_VERDICT = 16, KIND_CLEAR_CACHE = 17, KIND_MODE = 18 };
enum { EV_EXEC = 1, EV_EXIT, EV_CREATE, EV_WRITE, EV_RENAME, EV_UNLINK, EV_MOUNT,
       EV_LW_LOGIN, EV_LW_LOGOUT, EV_LW_LOCK, EV_LW_UNLOCK, EV_AUTHENTICATE,
       EV_SSH_LOGIN, EV_SSH_LOGOUT };
enum { T_SEQ = 0x01, T_EVENT = 0x02, T_TIME = 0x03, T_DEADLINE = 0x04,
       T_PROC = 0x10, T_TARGET = 0x20, T_ARGS = 0x2B,
       T_FILE_PATH = 0x30, T_FILE_NEW = 0x31, T_FILE_FLAGS = 0x32,
       T_EXIT = 0x40, T_MNT_POINT = 0x50, T_FSTYPE = 0x51, T_MNT_SRC = 0x52,
       T_USER = 0x60, T_GRAPHICAL = 0x61, T_AUTH_TYPE = 0x62, T_SUCCESS = 0x63, T_REMOTE = 0x64,
       T_HELPER_VER = 0x70, T_CLIENT = 0x71, T_SUBSCR = 0x72, T_OS_VER = 0x73,
       T_DROPPED = 0x80, T_DEFAULTED = 0x81, T_QUEUE = 0x82,
       T_RESULT = 0x90, T_CACHE = 0x91, T_AUTH_MODE = 0x92 };
/* offsets inside a process block */
enum { P_PID, P_PPID, P_PIDVER, P_EUID, P_EGID, P_FLAGS, P_PATH, P_SIGNING_ID,
       P_TEAM_ID, P_CDHASH, P_START };
#define PROC_PLATFORM   0x01
#define PROC_PATH_TRUNC 0x02
#define PROC_ARGS_TRUNC 0x04
#define FILE_PATH_TRUNC 0x01
#define FILE_NEW_TRUNC  0x02
#define HEADER_SIZE 12
#define MAX_FRAME   (64 * 1024)
#define MAX_PATH    1024

typedef struct {
    uint8_t b[MAX_FRAME];
    size_t  n;
    bool    overflow;
} frame_t;

static void put(frame_t *f, const void *p, size_t n) {
    if (f->overflow || f->n + n > MAX_FRAME) { f->overflow = true; return; }
    memcpy(f->b + f->n, p, n);
    f->n += n;
}
static void put_u16(frame_t *f, uint16_t v) { uint8_t b[2] = { v, v >> 8 }; put(f, b, 2); }
static void put_u32(frame_t *f, uint32_t v) { for (int i = 0; i < 4; i++) { uint8_t c = v >> (8 * i); put(f, &c, 1); } }
static void put_u64(frame_t *f, uint64_t v) { for (int i = 0; i < 8; i++) { uint8_t c = v >> (8 * i); put(f, &c, 1); } }

/* Fields must be written in increasing tag order (the decoder refuses
 * anything else). Each writer below is called in tag order. */
static void fld(frame_t *f, uint8_t tag, const void *v, size_t n) {
    put(f, &tag, 1); put_u16(f, (uint16_t)n); put(f, v, n);
}
static void fld_u8(frame_t *f, uint8_t tag, uint8_t v) { fld(f, tag, &v, 1); }
static void fld_u16(frame_t *f, uint8_t tag, uint16_t v) { uint8_t b[2] = { v, v >> 8 }; fld(f, tag, b, 2); }
static void fld_u32(frame_t *f, uint8_t tag, uint32_t v) { uint8_t t = tag; put(f, &t, 1); put_u16(f, 4); put_u32(f, v); }
static void fld_u64(frame_t *f, uint8_t tag, uint64_t v) { uint8_t t = tag; put(f, &t, 1); put_u16(f, 8); put_u64(f, v); }
/* Optional strings are omitted when empty, as the Go encoder does. */
static void fld_tok(frame_t *f, uint8_t tag, es_string_token_t s) {
    if (s.length == 0 || s.data == NULL) return;
    size_t n = s.length > MAX_PATH ? MAX_PATH : s.length;
    fld(f, tag, s.data, n);
}
static void fld_cstr(frame_t *f, uint8_t tag, const char *s) {
    if (s && *s) fld(f, tag, s, strnlen(s, MAX_PATH));
}

static void begin(frame_t *f, uint8_t kind) {
    f->n = 0; f->overflow = false;
    put(f, "SQES", 4);
    uint8_t v[4] = { 1, kind, 0, 0 };
    put(f, v, 4);
    put_u32(f, 0); /* length, patched in end() */
}
static bool end(frame_t *f) {
    if (f->overflow) return false;
    uint32_t len = (uint32_t)(f->n - HEADER_SIZE);
    for (int i = 0; i < 4; i++) f->b[8 + i] = (uint8_t)(len >> (8 * i));
    return true;
}

static uint64_t ts_ns(struct timespec t) { return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_nsec; }
static uint64_t tv_ns(struct timeval t) { return (uint64_t)t.tv_sec * 1000000000ull + (uint64_t)t.tv_usec * 1000ull; }
static uint64_t now_ns(void) { struct timespec t; clock_gettime(CLOCK_REALTIME, &t); return ts_ns(t); }

static mach_timebase_info_data_t timebase;
static uint64_t abs_to_ns(uint64_t a) { return a * timebase.numer / timebase.denom; }

/* Converts the ES deadline (mach absolute time) to Unix ns. */
static uint64_t deadline_unix_ns(const es_message_t *m) {
    uint64_t nowabs = mach_absolute_time();
    uint64_t left = m->deadline > nowabs ? abs_to_ns(m->deadline - nowabs) : 0;
    return now_ns() + left;
}

static void put_process(frame_t *f, uint8_t base, const es_process_t *p, bool args_truncated) {
    uint8_t flags = 0;
    if (p->is_platform_binary) flags |= PROC_PLATFORM;
    if (p->executable->path_truncated || p->executable->path.length > MAX_PATH) flags |= PROC_PATH_TRUNC;
    if (args_truncated) flags |= PROC_ARGS_TRUNC;
    fld_u32(f, base + P_PID, (uint32_t)audit_token_to_pid(p->audit_token));
    fld_u32(f, base + P_PPID, (uint32_t)p->original_ppid);
    fld_u32(f, base + P_PIDVER, (uint32_t)audit_token_to_pidversion(p->audit_token));
    fld_u32(f, base + P_EUID, audit_token_to_euid(p->audit_token));
    fld_u32(f, base + P_EGID, audit_token_to_egid(p->audit_token));
    fld_u8(f, base + P_FLAGS, flags);
    fld_tok(f, base + P_PATH, p->executable->path);
    /* signing_id: the decoder wants UTF-8 without control characters; a
     * signing id that fails that is sent as absent (TODO: count it). */
    fld_tok(f, base + P_SIGNING_ID, p->signing_id);
    if (p->team_id.length == 10) fld_tok(f, base + P_TEAM_ID, p->team_id);
    if (p->codesigning_flags & CS_VALID) fld(f, base + P_CDHASH, p->cdhash, 20);
    fld_u64(f, base + P_START, tv_ns(p->start_time));
}

/* argv, trimmed to what fits in the frame (the remainder is dropped and
 * PROC_ARGS_TRUNC set by the caller, which encodes twice if needed). */
static bool put_args(frame_t *f, const es_event_exec_t *e, size_t budget) {
    uint32_t n = es_exec_arg_count(e);
    if (n == 0) return false;
    if (n > 1024) n = 1024;
    size_t used = 2;
    uint32_t keep = 0;
    for (; keep < n; keep++) {
        es_string_token_t a = es_exec_arg(e, keep);
        if (used + 2 + a.length > budget || a.length > 0xffff) break;
        used += 2 + a.length;
    }
    if (keep == 0) return true;
    uint8_t tag = T_ARGS;
    put(f, &tag, 1); put_u16(f, (uint16_t)used); put_u16(f, (uint16_t)keep);
    for (uint32_t i = 0; i < keep; i++) {
        es_string_token_t a = es_exec_arg(e, i);
        put_u16(f, (uint16_t)a.length); put(f, a.data, a.length);
    }
    return keep < es_exec_arg_count(e);
}

/* ---- state ----
 *
 * Two serial queues, so that a slow agent can never delay an AUTH answer:
 *   sockq  encodes and writes frames (owns seq and the socket). Writes have
 *          SO_SNDTIMEO = WRITE_TIMEOUT_MS: an agent that stops reading is
 *          disconnected, which allows everything pending.
 *   authq  owns the table of pending AUTH messages and their deadline
 *          timers. It never waits on sockq.
 */

#define WRITE_TIMEOUT_MS 200

static es_client_t *client;
static dispatch_queue_t sockq, authq;
static int agent_fd = -1;                 /* sockq */
static atomic_bool agent_up;              /* readable anywhere */
static audit_token_t agent_token;
static uint64_t seq;                      /* helper frame sequence, sockq only */
static atomic_uint_fast64_t dropped, defaulted, queued;
static bool auth_subscribed;              /* authq */

typedef struct { uint64_t seq; es_message_t *msg; } pending_t;
static pending_t pending[MAX_PENDING_AUTH]; /* authq */

static bool send_frame(frame_t *f) { /* sockq only */
    if (agent_fd < 0 || !end(f)) return false;
    size_t off = 0;
    while (off < f->n) {
        ssize_t w = write(agent_fd, f->b + off, f->n - off);
        if (w <= 0) { /* error or SO_SNDTIMEO: drop the agent */
            shutdown(agent_fd, SHUT_RDWR); /* read_agent() sees EOF and cleans up */
            agent_fd = -1;
            atomic_store(&agent_up, false);
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

static void respond_slot(size_t i, es_auth_result_t r, bool cache) { /* authq only */
    es_respond_auth_result(client, pending[i].msg, r, cache);
    es_release_message(pending[i].msg);
    pending[i].msg = NULL;
    pending[i].seq = 0;
}

static void allow_all_pending(void) { /* authq only */
    for (size_t i = 0; i < MAX_PENDING_AUTH; i++)
        if (pending[i].msg) { respond_slot(i, ES_AUTH_RESULT_ALLOW, false); atomic_fetch_add(&defaulted, 1); }
}

/* ---- AUTH_EXEC ---- */

static void encode_exec(frame_t *f, const es_message_t *msg, uint8_t kind, uint64_t deadline) {
    const es_event_exec_t *e = &msg->event.exec;
    begin(f, kind);
    fld_u64(f, T_SEQ, ++seq);
    fld_u16(f, T_EVENT, EV_EXEC);
    fld_u64(f, T_TIME, ts_ns(msg->time));
    if (kind == KIND_AUTH_EXEC) fld_u64(f, T_DEADLINE, deadline);
    put_process(f, T_PROC, msg->process, false);
    size_t mark = f->n;
    put_process(f, T_TARGET, e->target, false);
    if (put_args(f, e, MAX_FRAME - f->n - 3)) { /* truncated: set the flag and encode again */
        f->n = mark;
        put_process(f, T_TARGET, e->target, true);
        put_args(f, e, MAX_FRAME - f->n - 3);
    }
}

static void handle_auth_exec(const es_message_t *m) {
    if (!atomic_load(&agent_up)) { /* no agent: allow at once, uncached */
        es_respond_auth_result(client, m, ES_AUTH_RESULT_ALLOW, false);
        atomic_fetch_add(&defaulted, 1);
        return;
    }
    es_retain_message(m);
    uint64_t dl = deadline_unix_ns(m);
    dispatch_async(authq, ^{
        size_t slot = MAX_PENDING_AUTH;
        for (size_t i = 0; i < MAX_PENDING_AUTH; i++) if (!pending[i].msg) { slot = i; break; }
        if (slot == MAX_PENDING_AUTH) {
            es_respond_auth_result(client, m, ES_AUTH_RESULT_ALLOW, false);
            es_release_message(m);
            atomic_fetch_add(&defaulted, 1);
            return;
        }
        pending[slot].msg = (es_message_t *)m;
        pending[slot].seq = 0; /* set by sockq once the frame has its seq */
        /* Deadline timer on authq: fires even if sockq is stuck. */
        uint64_t now = now_ns();
        uint64_t wait = dl > now + DEADLINE_MARGIN_NS ? dl - now - DEADLINE_MARGIN_NS : 0;
        dispatch_after(dispatch_time(DISPATCH_TIME_NOW, (int64_t)wait), authq, ^{
            if (pending[slot].msg == m) { respond_slot(slot, ES_AUTH_RESULT_ALLOW, false); atomic_fetch_add(&defaulted, 1); }
        });
        dispatch_async(sockq, ^{
            static frame_t f;
            encode_exec(&f, m, KIND_AUTH_EXEC, dl);
            uint64_t s = seq;
            bool sent = send_frame(&f);
            dispatch_async(authq, ^{
                if (pending[slot].msg != m) return; /* already answered by the timer */
                if (sent) pending[slot].seq = s;
                else { respond_slot(slot, ES_AUTH_RESULT_ALLOW, false); atomic_fetch_add(&defaulted, 1); }
            });
        });
    });
}

/* ---- NOTIFY ---- */

static void put_head(frame_t *f, uint16_t ev, const es_message_t *m) {
    fld_u64(f, T_SEQ, ++seq);
    fld_u16(f, T_EVENT, ev);
    fld_u64(f, T_TIME, ts_ns(m->time));
    put_process(f, T_PROC, m->process, false);
}

/* Path of a create/rename destination that may not exist yet. */
static void dest_path(char *out, size_t n, const es_file_t *dir, es_string_token_t name) {
    snprintf(out, n, "%.*s/%.*s", (int)dir->path.length, dir->path.data, (int)name.length, name.data);
}

static void handle_notify(const es_message_t *m) {
    /* Copy what we need now: m is valid only during the callback. */
    /* The queue holds retained ES messages (a few hundred bytes each), not
     * encoded frames; one static 64 KiB frame on sockq does the encoding. */
    if (!atomic_load(&agent_up) || atomic_load(&queued) >= MAX_NOTIFY_QUEUE) { atomic_fetch_add(&dropped, 1); return; }
    es_retain_message(m);
    atomic_fetch_add(&queued, 1);
    dispatch_async(sockq, ^{
        static frame_t frame;
        frame_t *f = &frame;
        const es_message_t *msg = m;
        char buf[MAX_PATH + 256];
        bool ok = true;
        begin(f, KIND_NOTIFY);
        switch (msg->event_type) {
        case ES_EVENT_TYPE_NOTIFY_EXEC:
            encode_exec(f, msg, KIND_NOTIFY, 0);
            break;
        case ES_EVENT_TYPE_NOTIFY_EXIT:
            put_head(f, EV_EXIT, msg);
            fld_u32(f, T_EXIT, (uint32_t)msg->event.exit.stat);
            break;
        case ES_EVENT_TYPE_NOTIFY_CREATE: {
            put_head(f, EV_CREATE, msg);
            const es_event_create_t *c = &msg->event.create;
            if (c->destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
                fld_tok(f, T_FILE_PATH, c->destination.existing_file->path);
            } else {
                dest_path(buf, sizeof buf, c->destination.new_path.dir, c->destination.new_path.filename);
                fld_cstr(f, T_FILE_PATH, buf);
            }
            fld_u8(f, T_FILE_FLAGS, 0);
            break;
        }
        case ES_EVENT_TYPE_NOTIFY_CLOSE:
            if (!msg->event.close.modified) { ok = false; break; }
            put_head(f, EV_WRITE, msg);
            fld_tok(f, T_FILE_PATH, msg->event.close.target->path);
            fld_u8(f, T_FILE_FLAGS, msg->event.close.target->path_truncated ? FILE_PATH_TRUNC : 0);
            break;
        case ES_EVENT_TYPE_NOTIFY_UNLINK:
            put_head(f, EV_UNLINK, msg);
            fld_tok(f, T_FILE_PATH, msg->event.unlink.target->path);
            fld_u8(f, T_FILE_FLAGS, msg->event.unlink.target->path_truncated ? FILE_PATH_TRUNC : 0);
            break;
        case ES_EVENT_TYPE_NOTIFY_RENAME: {
            const es_event_rename_t *r = &msg->event.rename;
            put_head(f, EV_RENAME, msg);
            fld_tok(f, T_FILE_PATH, r->source->path);
            if (r->destination_type == ES_DESTINATION_TYPE_EXISTING_FILE) {
                fld_tok(f, T_FILE_NEW, r->destination.existing_file->path);
            } else {
                dest_path(buf, sizeof buf, r->destination.new_path.dir, r->destination.new_path.filename);
                fld_cstr(f, T_FILE_NEW, buf);
            }
            fld_u8(f, T_FILE_FLAGS, r->source->path_truncated ? FILE_PATH_TRUNC : 0);
            break;
        }
        case ES_EVENT_TYPE_NOTIFY_MOUNT: {
            const struct statfs *s = msg->event.mount.statfs;
            put_head(f, EV_MOUNT, msg);
            fld_cstr(f, T_MNT_POINT, s->f_mntonname);
            fld_cstr(f, T_FSTYPE, s->f_fstypename);
            fld_cstr(f, T_MNT_SRC, s->f_mntfromname);
            break;
        }
        case ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN:
        case ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT:
        case ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK:
        case ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK: {
            /* The four lw_session events share one layout. */
            const es_event_lw_session_login_t *l = msg->event.lw_session_login;
            uint16_t ev = msg->event_type == ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN ? EV_LW_LOGIN
                        : msg->event_type == ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT ? EV_LW_LOGOUT
                        : msg->event_type == ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK ? EV_LW_LOCK : EV_LW_UNLOCK;
            put_head(f, ev, msg);
            fld_tok(f, T_USER, l->username);
            fld_u32(f, T_GRAPHICAL, l->graphical_session_id);
            break;
        }
        case ES_EVENT_TYPE_NOTIFY_AUTHENTICATION: {
            const es_event_authentication_t *a = msg->event.authentication;
            put_head(f, EV_AUTHENTICATE, msg);
            uint8_t type = 0;
            switch (a->type) {
            case ES_AUTHENTICATION_TYPE_OD:
                fld_tok(f, T_USER, a->data.od->record_name); type = 1; break;
            case ES_AUTHENTICATION_TYPE_TOUCHID: type = 2; break; /* uid only; the agent resolves it later if wanted */
            case ES_AUTHENTICATION_TYPE_TOKEN: type = 3; break;
            case ES_AUTHENTICATION_TYPE_AUTO_UNLOCK:
                fld_tok(f, T_USER, a->data.auto_unlock->username); type = 4; break;
            default: ok = false; break;
            }
            fld_u8(f, T_AUTH_TYPE, type);
            fld_u8(f, T_SUCCESS, a->success ? 1 : 0);
            break;
        }
        case ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN: {
            const es_event_openssh_login_t *s = msg->event.openssh_login;
            put_head(f, EV_SSH_LOGIN, msg);
            fld_tok(f, T_USER, s->username);
            fld_u8(f, T_SUCCESS, s->success ? 1 : 0);
            fld_tok(f, T_REMOTE, s->source_address);
            break;
        }
        case ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT: {
            const es_event_openssh_logout_t *s = msg->event.openssh_logout;
            put_head(f, EV_SSH_LOGOUT, msg);
            fld_tok(f, T_USER, s->username);
            fld_tok(f, T_REMOTE, s->source_address);
            break;
        }
        default:
            ok = false;
        }
        /* A frame that is not sent leaves a gap in seq; the agent only
         * requires seq to increase. */
        if (ok && !send_frame(f)) atomic_fetch_add(&dropped, 1);
        es_release_message(msg);
        atomic_fetch_sub(&queued, 1);
    });
}

/* ---- agent connection ---- */

static bool agent_is_genuine(int fd, audit_token_t *tok) {
    socklen_t len = sizeof *tok;
    if (getsockopt(fd, SOL_LOCAL, LOCAL_PEERTOKEN, tok, &len) != 0) return false;
    if (audit_token_to_euid(*tok) != 0) return false;
    CFDataRef data = CFDataCreate(NULL, (const UInt8 *)tok, sizeof *tok);
    const void *k[] = { kSecGuestAttributeAudit };
    const void *v[] = { data };
    CFDictionaryRef attrs = CFDictionaryCreate(NULL, k, v, 1, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
    SecCodeRef code = NULL;
    SecRequirementRef req = NULL;
    bool ok = SecCodeCopyGuestWithAttributes(NULL, attrs, kSecCSDefaultFlags, &code) == errSecSuccess &&
              SecRequirementCreateWithString(CFSTR(AGENT_REQUIREMENT), kSecCSDefaultFlags, &req) == errSecSuccess &&
              SecCodeCheckValidity(code, kSecCSDefaultFlags, req) == errSecSuccess;
    if (code) CFRelease(code);
    if (req) CFRelease(req);
    CFRelease(attrs);
    CFRelease(data);
    return ok;
}

static void set_auth_mode(bool on) { /* authq only */
    if (on == auth_subscribed) return;
    es_event_type_t ev[] = { ES_EVENT_TYPE_AUTH_EXEC };
    if (on ? es_subscribe(client, ev, 1) == ES_RETURN_SUCCESS : es_unsubscribe(client, ev, 1) == ES_RETURN_SUCCESS)
        auth_subscribed = on;
}

/* Reads agent frames (Verdict, ClearCache, Mode). A malformed frame closes
 * the connection, as on the agent side. */
static void read_agent(int fd) {
    uint8_t h[HEADER_SIZE], p[256];
    for (;;) {
        if (read(fd, h, HEADER_SIZE) != HEADER_SIZE) break; /* TODO: loop on short reads */
        uint32_t len = h[8] | h[9] << 8 | h[10] << 16 | (uint32_t)h[11] << 24;
        if (memcmp(h, "SQES", 4) || h[4] != 1 || h[6] || h[7] || len > sizeof p) break;
        if (read(fd, p, len) != (ssize_t)len) break;
        uint8_t kind = h[5];
        /* Minimal strict parse of the three agent kinds (layouts fixed by
         * schema() in esproto.go). */
        if (kind == KIND_VERDICT && len == 19 && p[0] == T_SEQ && p[11] == T_RESULT && p[15] == T_CACHE) {
            uint64_t s = 0;
            for (int i = 0; i < 8; i++) s |= (uint64_t)p[3 + i] << (8 * i);
            uint8_t result = p[14], cache = p[18];
            if ((result != 1 && result != 2) || cache > 1 || (result == 2 && cache)) break;
            dispatch_async(authq, ^{
                for (size_t i = 0; i < MAX_PENDING_AUTH; i++)
                    if (pending[i].msg && pending[i].seq == s) {
                        respond_slot(i, result == 2 ? ES_AUTH_RESULT_DENY : ES_AUTH_RESULT_ALLOW, cache == 1);
                        break;
                    }
                /* No match: the deadline timer already allowed it. */
            });
        } else if (kind == KIND_CLEAR_CACHE && len == 11 && p[0] == T_SEQ) {
            es_clear_cache(client);
        } else if (kind == KIND_MODE && len == 15 && p[0] == T_SEQ && p[11] == T_AUTH_MODE && p[14] <= 1) {
            bool on = p[14] == 1;
            dispatch_async(authq, ^{ set_auth_mode(on); });
        } else {
            break;
        }
    }
    atomic_store(&agent_up, false);
    dispatch_sync(sockq, ^{ if (agent_fd == fd) agent_fd = -1; });
    dispatch_sync(authq, ^{
        /* Agent gone: stop AUTH, allow everything pending. */
        set_auth_mode(false);
        allow_all_pending();
    });
    close(fd);
}

static void send_hello(uint8_t status, uint64_t subscribed) { /* sockq only */
    static frame_t f;
    char osv[64] = "macOS";
    size_t n = sizeof osv;
    sysctlbyname("kern.osproductversion", osv, &n, NULL, 0);
    begin(&f, KIND_HELLO);
    fld_u64(&f, T_SEQ, ++seq);
    fld_cstr(&f, T_HELPER_VER, HELPER_VERSION);
    fld_u8(&f, T_CLIENT, status);
    fld_u64(&f, T_SUBSCR, subscribed);
    fld_cstr(&f, T_OS_VER, osv);
    send_frame(&f);
}

static uint8_t client_status;
static uint64_t subscribed_bits;

static void connect_loop(void) {
    for (;;) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        struct sockaddr_un a = { .sun_family = AF_UNIX };
        strlcpy(a.sun_path, AGENT_SOCKET, sizeof a.sun_path);
        audit_token_t tok;
        struct timeval wt = { 0, WRITE_TIMEOUT_MS * 1000 };
        if (fd >= 0 && connect(fd, (struct sockaddr *)&a, sizeof a) == 0 && agent_is_genuine(fd, &tok) &&
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &wt, sizeof wt) == 0) {
            dispatch_sync(sockq, ^{
                agent_fd = fd;
                atomic_store(&agent_up, true);
                agent_token = tok;
                if (client) es_mute_process(client, &agent_token);
                send_hello(client_status, subscribed_bits);
            });
            read_agent(fd); /* returns when the connection ends */
        } else if (fd >= 0) {
            close(fd);
        }
        sleep(2);
    }
}

int main(void) {
    mach_timebase_info(&timebase);
    sockq = dispatch_queue_create("com.securityiq.es.sock", DISPATCH_QUEUE_SERIAL);
    authq = dispatch_queue_create("com.securityiq.es.auth",
                                  dispatch_queue_attr_make_with_qos_class(DISPATCH_QUEUE_SERIAL, QOS_CLASS_USER_INTERACTIVE, 0));

    es_new_client_result_t r = es_new_client(&client, ^(es_client_t *c, const es_message_t *m) {
        if (m->action_type == ES_ACTION_TYPE_AUTH) {
            if (m->event_type == ES_EVENT_TYPE_AUTH_EXEC) handle_auth_exec(m);
            else es_respond_auth_result(c, m, ES_AUTH_RESULT_ALLOW, false);
        } else {
            handle_notify(m);
        }
    });
    switch (r) {
    case ES_NEW_CLIENT_RESULT_SUCCESS:                client_status = 0; break;
    case ES_NEW_CLIENT_RESULT_ERR_NOT_ENTITLED:       client_status = 1; break;
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PERMITTED:      client_status = 2; break;
    case ES_NEW_CLIENT_RESULT_ERR_NOT_PRIVILEGED:     client_status = 3; break;
    case ES_NEW_CLIENT_RESULT_ERR_TOO_MANY_CLIENTS:   client_status = 4; break;
    case ES_NEW_CLIENT_RESULT_ERR_INVALID_ARGUMENT:   client_status = 5; break;
    default:                                          client_status = 6; break;
    }
    if (r == ES_NEW_CLIENT_RESULT_SUCCESS) {
        audit_token_t self;
        mach_msg_type_number_t n = TASK_AUDIT_TOKEN_COUNT;
        task_info(mach_task_self(), TASK_AUDIT_TOKEN, (task_info_t)&self, &n);
        es_mute_process(client, &self);
        /* The agent is muted by process (es_mute_process on its audit token)
         * when it connects: its own spool and log writes, and its own execs
         * (pfctl), produce no events and never wait for an AUTH answer from
         * itself. The state folder is NOT muted by target path: another
         * process writing there is tampering, which we want to see. */
        es_event_type_t file_events[] = { ES_EVENT_TYPE_NOTIFY_CREATE, ES_EVENT_TYPE_NOTIFY_CLOSE,
                                          ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_UNLINK };
        for (size_t i = 0; i < sizeof noisy_file_writers / sizeof noisy_file_writers[0]; i++)
            es_mute_path_events(client, noisy_file_writers[i], ES_MUTE_PATH_TYPE_LITERAL, file_events, 4);
        es_event_type_t ev[] = {
            ES_EVENT_TYPE_NOTIFY_EXEC, ES_EVENT_TYPE_NOTIFY_EXIT, ES_EVENT_TYPE_NOTIFY_CREATE,
            ES_EVENT_TYPE_NOTIFY_CLOSE, ES_EVENT_TYPE_NOTIFY_RENAME, ES_EVENT_TYPE_NOTIFY_UNLINK,
            ES_EVENT_TYPE_NOTIFY_MOUNT, ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGIN,
            ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOGOUT, ES_EVENT_TYPE_NOTIFY_LW_SESSION_LOCK,
            ES_EVENT_TYPE_NOTIFY_LW_SESSION_UNLOCK, ES_EVENT_TYPE_NOTIFY_AUTHENTICATION,
            ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGIN, ES_EVENT_TYPE_NOTIFY_OPENSSH_LOGOUT,
        };
        if (es_subscribe(client, ev, sizeof ev / sizeof ev[0]) == ES_RETURN_SUCCESS) {
            for (int i = EV_EXEC; i <= EV_SSH_LOGOUT; i++) subscribed_bits |= 1ull << i;
        } else {
            client_status = 7;
        }
    } else {
        os_log_error(OS_LOG_DEFAULT, "es_new_client failed: %d", r);
        /* Keep running so the agent learns why (Hello), instead of a crash loop. */
    }

    /* Periodic counters for the agent's health. */
    dispatch_source_t tick = dispatch_source_create(DISPATCH_SOURCE_TYPE_TIMER, 0, 0, sockq);
    dispatch_source_set_timer(tick, dispatch_time(DISPATCH_TIME_NOW, 30ll * NSEC_PER_SEC), 30ull * NSEC_PER_SEC, NSEC_PER_SEC);
    dispatch_source_set_event_handler(tick, ^{
        static frame_t f;
        begin(&f, KIND_STATUS);
        fld_u64(&f, T_SEQ, ++seq);
        fld_u64(&f, T_DROPPED, atomic_load(&dropped));
        fld_u64(&f, T_DEFAULTED, atomic_load(&defaulted));
        fld_u32(&f, T_QUEUE, (uint32_t)atomic_load(&queued));
        send_frame(&f);
    });
    dispatch_resume(tick);

    dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{ connect_loop(); });
    dispatch_main();
}
