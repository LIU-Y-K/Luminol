/* Tier 1 Host-Native End-to-End Tests for Real s5_plugin_mgr.c + s5_ui_mgr.c + s5_hook.c + s5_kv.c:
 *   1. LIST.TXT parsing (BOM, active entries, `# disabled.s5p` entries, inline comments)
 *   2. Persistent KV retention for disabled plugins across reboots (zero auto-prune!)
 *   3. Lazy auto-scan of A:\MODS\*.s5p upon entering Plugin Management (zero boot scan, 8.3 filter)
 *   4. One-click hot-toggle OFF/ON via UI safepoint (flush dirty KV -> unload -> LIST.TXT -> reload -> KV restore)
 *   5. Handle-based UI focus anchor (removing/adding plugin L1 tabs never jumps out of Plugin Management!)
 *   6. Dynamic reordering via DIAL_L/DIAL_R:
 *        - Instant left-rail L1 tab re-sorting on the same frame
 *        - Debounced LIST.TXT persistence
 *        - Scheme A shared-hook reconciliation (unloads & reloads shared-site plugins in exact new order!)
 *   7. Service consumer protection (S5_ERR_BUSY blocks unload until consumer unloads first)
 */
#define S5_HOST_TEST 1
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "s5_sdk.h"
#include "s5_plugin_abi.h"
#include "s5_ui_abi.h"
#include "s5_sched_abi.h"

/* ========================= Virtual SD & Firmware Stubs ========================= */
#define VSD_MAX_FILES 24u
#define VSD_FILE_CAP  32768u

typedef struct {
    int      used;
    char     path[64];
    uint8_t  data[VSD_FILE_CAP];
    uint32_t len;
} VsdFile;

static VsdFile  v_files[VSD_MAX_FILES];
static uint32_t v_fd_pos[VSD_MAX_FILES];
static int      v_sd_present = 1;
static uint32_t v_tick_ms = 100u;

static void vsd_reset(void) {
    memset(v_files, 0, sizeof(v_files));
    memset(v_fd_pos, 0, sizeof(v_fd_pos));
    v_sd_present = 1;
}

static int vsd_find(const char *path) {
    for (uint32_t i = 0u; i < VSD_MAX_FILES; ++i) {
        if (v_files[i].used && strcasecmp(v_files[i].path, path) == 0)
            return (int)i;
    }
    return -1;
}

static int vsd_find_or_alloc(const char *path) {
    int idx = vsd_find(path);
    if (idx >= 0) return idx;
    for (uint32_t i = 0u; i < VSD_MAX_FILES; ++i) {
        if (!v_files[i].used) {
            v_files[i].used = 1;
            strncpy(v_files[i].path, path, sizeof(v_files[i].path) - 1u);
            v_files[i].path[sizeof(v_files[i].path) - 1u] = '\0';
            v_files[i].len = 0u;
            return (int)i;
        }
    }
    return -1;
}

static void vsd_put(const char *path, const void *data, uint32_t len) {
    int idx = vsd_find_or_alloc(path);
    assert(idx >= 0 && len <= VSD_FILE_CAP);
    memcpy(v_files[idx].data, data, len);
    v_files[idx].len = len;
}

static const char *vsd_get_str(const char *path) {
    int idx = vsd_find(path);
    if (idx < 0) return NULL;
    assert(v_files[idx].len < VSD_FILE_CAP);
    v_files[idx].data[v_files[idx].len] = '\0';
    return (const char *)v_files[idx].data;
}

uint32_t s5_fw_fs_parse_path(const char *p, uint32_t *d, const char **r, uint16_t *f) { *d = 1u; *r = p; *f = 0u; return 0u; }
uint32_t s5_fw_fs_open(uint32_t d, uint32_t *fd, const char *r, uint32_t m) {
    (void)d;
    if (!v_sd_present) return 0xA406u;
    int idx = vsd_find(r);
    if (m == S5_FS_MODE_READ) {
        if (idx < 0) return 0xA406u;
    } else if (m == S5_FS_MODE_CREATE) {
        if (idx >= 0) return 0xA405u;
        idx = vsd_find_or_alloc(r);
        if (idx < 0) return 0xA406u;
        v_files[idx].len = 0u;
    } else if (m == S5_FS_MODE_TRUNC) {
        idx = vsd_find_or_alloc(r);
        if (idx < 0) return 0xA406u;
        v_files[idx].len = 0u;
    } else {
        return 0xA403u;
    }
    v_fd_pos[idx] = 0u;
    *fd = (uint32_t)(idx + 1);
    return 0u;
}
uint32_t s5_fw_fs_write(uint32_t fd, const void *b, uint32_t fl, uint32_t l, uint32_t z, uint32_t *st) {
    (void)fl; (void)z;
    int idx = (int)fd - 1;
    assert(idx >= 0 && idx < (int)VSD_MAX_FILES && v_files[idx].used);
    assert(v_fd_pos[idx] + l <= VSD_FILE_CAP);
    memcpy(v_files[idx].data + v_fd_pos[idx], b, l);
    v_fd_pos[idx] += l;
    if (v_fd_pos[idx] > v_files[idx].len) v_files[idx].len = v_fd_pos[idx];
    st[0] = 0u; st[1] = l;
    return 0u;
}
uint32_t s5_fw_fs_read(uint32_t fd, void *b, uint32_t fl, uint32_t l, uint32_t z, uint32_t *st) {
    (void)fl; (void)z;
    int idx = (int)fd - 1;
    assert(idx >= 0 && idx < (int)VSD_MAX_FILES && v_files[idx].used);
    uint32_t rem = (v_fd_pos[idx] < v_files[idx].len) ? (v_files[idx].len - v_fd_pos[idx]) : 0u;
    uint32_t n = (l < rem) ? l : rem;
    if (n > 0u) memcpy(b, v_files[idx].data + v_fd_pos[idx], n);
    v_fd_pos[idx] += n;
    st[0] = 0u; st[1] = n;
    return 0u;
}
uint32_t s5_fw_fs_seek(uint32_t fd, uint32_t offset, uint32_t whence) {
    int idx = (int)fd - 1;
    assert(idx >= 0 && idx < (int)VSD_MAX_FILES && v_files[idx].used);
    int32_t soff = (int32_t)offset;
    int64_t np = (whence == 1u) ? (int64_t)soff :
                 (whence == 2u) ? (int64_t)v_fd_pos[idx] + soff :
                 (whence == 4u) ? (int64_t)v_files[idx].len + soff : -1;
    if (np < 0 || np > (int64_t)v_files[idx].len) return 0xA401u;
    v_fd_pos[idx] = (uint32_t)np;
    return 0u;
}
int32_t  s5_fw_fs_mkdir(const char *path) { (void)path; return 0; }
uint32_t s5_fw_fs_close(uint32_t fd, uint32_t fl) { (void)fd; (void)fl; return 0u; }
int32_t  s5_fw_fs_file_exists(const char *path) { return (v_sd_present && vsd_find(path) >= 0) ? 1 : 0; }
int32_t  s5_fw_fs_dir_exists(const char *path) { (void)path; return v_sd_present ? 1 : 0; }
int32_t  s5_fw_fs_unlink(const char *path) {
    int idx = vsd_find(path);
    if (idx < 0) return -1;
    v_files[idx].used = 0; v_files[idx].len = 0u;
    return 0;
}
uint32_t s5_fw_fs_get_size(uint32_t fd, uint64_t *out_sz) {
    int idx = (int)fd - 1;
    if (idx < 0 || idx >= (int)VSD_MAX_FILES || !v_files[idx].used) return 1u;
    *out_sz = v_files[idx].len;
    return 0u;
}

typedef struct {
    const char *pattern;
    uint16_t    flags;
    uint16_t    max_count;
    uint32_t    reserved;
    void       *cb;
    void       *cb_ctx;
} HostFindSpec;

uint32_t s5_fw_fs_find_first(uint32_t drv, void *spec_20b, uint32_t *out_handle,
                             void *out_entries, uint32_t *out_count,
                             void *reserved_zero, uint32_t *out_extra) {
    (void)drv; (void)out_entries; (void)reserved_zero;
    HostFindSpec *sp = (HostFindSpec *)spec_20b;
    *out_handle = 0x55AA0001u; *out_extra = 0u; *out_count = 0u;
    if (!v_sd_present) return 0xA406u;
    size_t plen = strlen(sp->pattern);
    size_t pfx_len = plen - 3u;
    typedef int (*fw_cb_fn)(const uint8_t *raw128, const uintptr_t *info);
    fw_cb_fn cb = (fw_cb_fn)sp->cb;
    uintptr_t info[2] = { 0u, (uintptr_t)sp->cb_ctx };
    uint32_t emitted = 0u;
    for (uint32_t i = 0u; i < VSD_MAX_FILES; ++i) {
        if (!v_files[i].used) continue;
        if (strncasecmp(v_files[i].path, sp->pattern, pfx_len) != 0) continue;
        const char *rest = v_files[i].path + pfx_len;
        if (strchr(rest, '\\') != NULL) continue;
        uint8_t raw[128];
        memset(raw, 0, sizeof(raw));
        size_t blen = strlen(rest);
        if (blen > 12u) blen = 12u;
        memcpy(raw, rest, blen);
        size_t flen = strlen(v_files[i].path);
        if (flen > 63u) flen = 63u;
        memcpy(raw + 0x0Du, v_files[i].path, flen);
        raw[0x58u] = (uint8_t)S5_DIR_ATTR_ARCHIVE;
        emitted++;
        if (cb && cb(raw, info) == 0) break;
    }
    *out_count = emitted;
    return (emitted > 0u) ? 0u : 0xA508u;
}
uint32_t s5_fw_fs_find_close(uint32_t handle, uint32_t extra) { (void)handle; (void)extra; return 0u; }

void     s5_fw_dly_tsk(uint32_t ms) { v_tick_ms += ms; }
int32_t  s5_fw_rtos_dly_tsk(uint32_t ms) { v_tick_ms += ms; return 0; }
uint32_t s5_fw_fs_fstat_raw(uint32_t fd, void *stat_buf_576) { (void)fd; (void)stat_buf_576; return 1u; }
int32_t  s5_fw_icc_write(uint16_t ch, const void *b, uint32_t l, int32_t t) { (void)ch;(void)b;(void)l;(void)t; return 0; }
void     s5_fw_vg_seti(uint32_t p, int32_t v) { (void)p;(void)v; }
void     s5_fw_vg_setfv(uint32_t p, int32_t c, const uint32_t *v) { (void)p;(void)c;(void)v; }
int32_t  s5_fw_vg_geti(uint32_t p) { (void)p; return 0; }
void     s5_fw_vg_getfv(uint32_t p, int32_t c, uint32_t *v) { (void)p; if (v) memset(v, 0, (size_t)c * 4u); }
void     s5_fw_vg_clear(int32_t x, int32_t y, int32_t w, int32_t h) { (void)x;(void)y;(void)w;(void)h; }
void     s5_fw_commit_ui(void) {}
uint32_t s5_fw_sys_tick_ms(void) { return v_tick_ms; }
uint32_t s5_fw_get_ms_tick(void) { return v_tick_ms; }
void     s5_fw_get_systime(uint32_t *out) { if (out) { out[0] = v_tick_ms; out[1] = 0u; } }
uint32_t s5_fw_egl_query_surface(uint32_t d, uint32_t s, uint32_t a, int32_t *v) { (void)d;(void)s;(void)a; if (v) *v = 0; return 1u; }
uint32_t s5_fw_vg_create_paint(void) { return 1u; }
void     s5_fw_vg_destroy_paint(uint32_t p) { (void)p; }
void     s5_fw_vg_set_param_fv(uint32_t o, uint32_t p, int32_t c, const uint32_t *v) { (void)o;(void)p;(void)c;(void)v; }
void     s5_fw_vg_set_paint(uint32_t p, uint32_t m) { (void)p;(void)m; }
uint32_t s5_fw_vg_create_path(int32_t f, uint32_t dt, float sc, float bi, int32_t sc2, int32_t cc, uint32_t cap) { (void)f;(void)dt;(void)sc;(void)bi;(void)sc2;(void)cc;(void)cap; return 1u; }
void     s5_fw_vg_destroy_path(uint32_t p) { (void)p; }
void     s5_fw_vg_append_path_data(uint32_t p, int32_t ns, const uint8_t *s, const void *d) { (void)p;(void)ns;(void)s;(void)d; }
void     s5_fw_vg_draw_path(uint32_t p, uint32_t m) { (void)p;(void)m; }
void     s5_fw_vg_set_i(uint32_t t, int32_t v) { (void)t;(void)v; }
int32_t  s5_fw_vg_get_i(uint32_t t) { (void)t; return 0; }
void     s5_fw_vg_load_identity(void) {}
uint32_t s5_fw_vg_get_error(void) { return 0u; }
void     s5_fw_vg_flush(void) {}
void     s5_fw_vg_finish(void) {}
uint32_t s5_fw_vg_create_image(uint32_t f, int32_t w, int32_t h, uint32_t q) { (void)f;(void)w;(void)h;(void)q; return 1u; }
void     s5_fw_vg_destroy_image(uint32_t i) { (void)i; }
void     s5_fw_vg_image_sub_data(uint32_t i, const void *d, int32_t s, uint32_t f, int32_t x, int32_t y, int32_t w, int32_t h) { (void)i;(void)d;(void)s;(void)f;(void)x;(void)y;(void)w;(void)h; }
void     s5_fw_vg_draw_image(uint32_t i) { (void)i; }
void     s5_fw_vg_translate(uint32_t x, uint32_t y) { (void)x;(void)y; }
uint32_t s5_fw_alloc_dram_pool(uint32_t *out_va, uint32_t size, uint32_t align) { (void)out_va;(void)size;(void)align; return 1u; }
uint32_t s5_fw_free_dram_pool(uint32_t va) { (void)va; return 0u; }
void     s5_fw_sha256_init(void *c) { (void)c; }
void     s5_fw_sha256_update(void *c, const void *d, uint32_t l) { (void)c;(void)d;(void)l; }
void     s5_fw_sha256_final(void *c, uint8_t *o) { (void)c; memset(o, 0, 32u); }
void     s5_fw_hw_reboot(void) {}
void     s5_fw_wfi(void) {}
void     s5_fw_icache_inv(void) {}
void     s5_fw_dcache_clean_range(uint32_t a, uint32_t b) { (void)a;(void)b; }
void     s5_fw_dcache_clean_inv_range(uint32_t a, uint32_t b) { (void)a;(void)b; }
void     s5_ui_render_reset(void) {}
void     s5_ui_render_shutdown(void) {}
void     s5_ui_ensure_cjk_font(void) {}
void     s5_ui_gfx_fill_rrect(int32_t x, int32_t y, int32_t w, int32_t h, int32_t r, uint32_t rgba8) { (void)x;(void)y;(void)w;(void)h;(void)r;(void)rgba8; }
void     s5_ui_gfx_draw_text(int32_t x, int32_t y, uint8_t s, uint8_t c, const char *u) { (void)x;(void)y;(void)s;(void)c;(void)u; }
int32_t  s5_ui_gfx_measure_text(uint8_t s, const char *u) { (void)s; return u ? (int32_t)strlen(u) * 8 : 0; }
int      s5_ui_is_rendering(void) { return 0; }
int      s5_ui_render_check_truncated(uint8_t f, int hl2, int sc, const char *l, const char *v, int *ol, int *ov) {
    (void)f;(void)hl2;(void)sc;(void)l;(void)v;
    if (ol) *ol = 0;
    if (ov) *ov = 0;
    return 0;
}

/* ========================= Synthetic S5P3 Builder ========================= */
static void put_valid_s5p(const char *path) {
    uint8_t buf[sizeof(S5PluginHeader) + 32u];
    memset(buf, 0, sizeof(buf));
    uint8_t *payload = buf + sizeof(S5PluginHeader);
    for (uint32_t i = 0u; i < 32u; ++i) payload[i] = (uint8_t)(0xA0u + i);
    S5PluginHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    hdr.magic        = S5_PLUGIN_HDR_MAGIC;
    hdr.abi_major    = S5_PLUGIN_ABI_MAJOR;
    hdr.entry_off    = 1u;
    hdr.payload_size = 32u;
    hdr.bss_size     = 64u;
    hdr.reloc_count  = 0u;
    hdr.crc32        = ~s5_crc32_update(0xFFFFFFFFu, payload, 32u);
    memcpy(buf, &hdr, sizeof(hdr));
    vsd_put(path, buf, (uint32_t)sizeof(buf));
}

/* ========================= Synthetic Mock Plugins A, B, C, D ========================= */
#define SHARED_BL_SITE_ADDR 0x06481000u /* Outside redlines; valid BL callsite in mock */
#define SVC_FOURCC_B        0x42565331u /* "1SVB" */

static char     s_hook_trace[32];
static uint32_t s_hook_trace_len = 0u;
static void trace_reset(void) { s_hook_trace_len = 0u; s_hook_trace[0] = '\0'; }
static void trace_add(char c) {
    if (s_hook_trace_len + 1u < sizeof(s_hook_trace)) {
        s_hook_trace[s_hook_trace_len++] = c;
        s_hook_trace[s_hook_trace_len] = '\0';
    }
}

typedef void (*shared_fn_t)(void);
static void stock_shared_fn(void) { trace_add('S'); }

/* Plugin A state */
static int32_t    s_a_val = 10;
static int        s_a_cfg_ready = 0;
static int        s_a_deinit_cnt = 0;
static S5HookId   s_a_hk = S5_HOOK_INVALID_ID;
static shared_fn_t s_a_next = 0;

static void a_hook_fn(void) { trace_add('A'); if (s_a_next) s_a_next(); }
static int32_t a_get(void *ctx) { (void)ctx; return s_a_val; }
static void    a_set(void *ctx, int32_t v) { (void)ctx; s_a_val = v; }

static int mod_a_reg(const S5PluginCtx *ctx) {
    (void)ctx;
    s_a_val = 10; /* reset to default before KV replay */
    s_a_cfg_ready = 0;
    s_a_hk = S5_HOOK_INVALID_ID;
    s_a_next = 0;
    S5UiHandle tab = s5_ui_add_l1_tab("TabA", 0x41414141u);
    assert(tab >= 0);
    static const S5UiItemSpec it = {
        .plugin_fourcc = 0x41414141u, .item_id = 1u, .kind = S5_UI_INT,
        .flags = S5_UI_FLAG_PERSIST, .label = "A Val",
        .int_min = 0, .int_max = 100, .int_step = 1,
        .get_val = a_get, .set_val = a_set,
    };
    assert(s5_ui_register_item(tab, &it) >= 0);
    assert(s5_hook_bl(SHARED_BL_SITE_ADDR, (void *)a_hook_fn, &s_a_hk, (void **)&s_a_next) == S5_HOOK_OK);
    return 0;
}
static void mod_a_cfg(const S5PluginCtx *ctx) { (void)ctx; s_a_cfg_ready++; }
static void mod_a_deinit(const S5PluginCtx *ctx, s5_deinit_reason_t r) {
    (void)ctx; (void)r;
    s_a_deinit_cnt++;
    s_a_hk = S5_HOOK_INVALID_ID;
    s_a_next = 0;
}
static const S5PluginDesc g_desc_a = {
    .magic = S5_PLUGIN_DESC_MAGIC, .abi_major = S5_PLUGIN_ABI_MAJOR,
    .name = "mod_a", .flags = S5_PLG_FLAG_NONE,
    .on_register = mod_a_reg, .on_config_ready = mod_a_cfg, .on_deinit = mod_a_deinit,
};

/* Plugin B state (shares hook site with A + exports SVC_FOURCC_B) */
static int         s_b_deinit_cnt = 0;
static S5HookId    s_b_hk = S5_HOOK_INVALID_ID;
static shared_fn_t s_b_next = 0;
static const uint32_t g_b_svc_tbl = 0x12345678u;

static void b_hook_fn(void) { trace_add('B'); if (s_b_next) s_b_next(); }

static int mod_b_reg(const S5PluginCtx *ctx) {
    s_b_hk = S5_HOOK_INVALID_ID;
    s_b_next = 0;
    S5UiHandle tab = s5_ui_add_l1_tab("TabB", 0x42424242u);
    assert(tab >= 0);
    assert(s5_hook_bl(SHARED_BL_SITE_ADDR, (void *)b_hook_fn, &s_b_hk, (void **)&s_b_next) == S5_HOOK_OK);
    assert(ctx->register_service(SVC_FOURCC_B, 1u, &g_b_svc_tbl) == S5_OK);
    return 0;
}
static void mod_b_deinit(const S5PluginCtx *ctx, s5_deinit_reason_t r) {
    (void)ctx; (void)r;
    s_b_deinit_cnt++;
    s_b_hk = S5_HOOK_INVALID_ID;
    s_b_next = 0;
}
static const S5PluginDesc g_desc_b = {
    .magic = S5_PLUGIN_DESC_MAGIC, .abi_major = S5_PLUGIN_ABI_MAJOR,
    .name = "mod_b", .flags = S5_PLG_FLAG_NONE,
    .on_register = mod_b_reg, .on_config_ready = 0, .on_deinit = mod_b_deinit,
};

/* Plugin C state (starts disabled in LIST.TXT; consumes SVC_FOURCC_B when enabled; has persisted KV) */
static int32_t s_c_val = 0;
static int     s_c_cfg_ready = 0;
static int     s_c_query_b = 0;

static int32_t c_get(void *ctx) { (void)ctx; return s_c_val; }
static void    c_set(void *ctx, int32_t v) { (void)ctx; s_c_val = v; }

static int mod_c_reg(const S5PluginCtx *ctx) {
    s_c_val = 0;
    s_c_cfg_ready = 0;
    S5UiHandle tab = s5_ui_add_l1_tab("TabC", 0x43434343u);
    assert(tab >= 0);
    static const S5UiItemSpec it = {
        .plugin_fourcc = 0x43434343u, .item_id = 2u, .kind = S5_UI_INT,
        .flags = S5_UI_FLAG_PERSIST, .label = "C Val",
        .int_min = 0, .int_max = 100, .int_step = 1,
        .get_val = c_get, .set_val = c_set,
    };
    assert(s5_ui_register_item(tab, &it) >= 0);
    if (s_c_query_b) {
        const void *svc = ctx->query_service(SVC_FOURCC_B, 1u);
        assert(svc == &g_b_svc_tbl);
    }
    return 0;
}
static void mod_c_cfg(const S5PluginCtx *ctx) { (void)ctx; s_c_cfg_ready++; }
static const S5PluginDesc g_desc_c = {
    .magic = S5_PLUGIN_DESC_MAGIC, .abi_major = S5_PLUGIN_ABI_MAJOR,
    .name = "mod_c", .flags = S5_PLG_FLAG_NONE,
    .on_register = mod_c_reg, .on_config_ready = mod_c_cfg, .on_deinit = 0,
};

/* Plugin D state (unlisted on SD card, discovered only via lazy auto-scan) */
static int s_d_deinit_cnt = 0;
static int mod_d_reg(const S5PluginCtx *ctx) {
    (void)ctx;
    S5UiHandle tab = s5_ui_add_l1_tab("TabD", 0x44444444u);
    assert(tab >= 0);
    return 0;
}
static void mod_d_deinit(const S5PluginCtx *ctx, s5_deinit_reason_t r) { (void)ctx; (void)r; s_d_deinit_cnt++; }
static const S5PluginDesc g_desc_d = {
    .magic = S5_PLUGIN_DESC_MAGIC, .abi_major = S5_PLUGIN_ABI_MAJOR,
    .name = "mod_d", .flags = S5_PLG_FLAG_NONE,
    .on_register = mod_d_reg, .on_config_ready = 0, .on_deinit = mod_d_deinit,
};

/* Plugin E state (NO_HOT_TOGGLE flag) */
static int mod_e_reg(const S5PluginCtx *ctx) {
    (void)ctx;
    return 0;
}
static const S5PluginDesc g_desc_e = {
    .magic = S5_PLUGIN_DESC_MAGIC, .abi_major = S5_PLUGIN_ABI_MAJOR,
    .name = "mod_e", .flags = S5_PLG_FLAG_NO_HOT_TOGGLE,
    .on_register = mod_e_reg, .on_config_ready = 0, .on_deinit = 0,
};

static const S5PluginDesc *host_plugin_resolver(const char *name, uint32_t load_base) {
    (void)load_base;
    if (strcasecmp(name, "mod_a.s5p") == 0) return &g_desc_a;
    if (strcasecmp(name, "mod_b.s5p") == 0) return &g_desc_b;
    if (strcasecmp(name, "mod_c.s5p") == 0) return &g_desc_c;
    if (strcasecmp(name, "mod_d.s5p") == 0) return &g_desc_d;
    if (strcasecmp(name, "mod_e.s5p") == 0) return &g_desc_e;
    return 0;
}

/* Host helper to invoke our mocked hook chain head (in real ARM, BL trampoline jumps to head) */
static void run_shared_hook_chain(void) {
    trace_reset();
    /* Determine head based on which next pointer is wired to the other */
    if (s_a_hk != S5_HOOK_INVALID_ID && s_b_hk != S5_HOOK_INVALID_ID) {
        if (s_a_next == b_hook_fn) {
            a_hook_fn();
            if (s_b_next != a_hook_fn) stock_shared_fn();
        } else if (s_b_next == a_hook_fn) {
            b_hook_fn();
            if (s_a_next != b_hook_fn) stock_shared_fn();
        }
    } else if (s_a_hk != S5_HOOK_INVALID_ID) {
        a_hook_fn();
        stock_shared_fn();
    } else if (s_b_hk != S5_HOOK_INVALID_ID) {
        b_hook_fn();
        stock_shared_fn();
    } else {
        stock_shared_fn();
    }
}

static void boot_core_subsystems(void) {
    s5_hook_init();
    s5_heap_init();
    s5_ui_init();
    s5_kv_init(0u);
    s5_photo_init();
    s5_key_init();
    s5_net_init();
    s5_sched_init();
    s5_service_init();
    s5_plugin_mgr_init();
    s5_plugin_host_set_resolver(host_plugin_resolver);
}

int main(void) {
    vsd_reset();

    /* Prepare virtual SD with valid .s5p binaries + an invalid LFN & non-.s5p file */
    put_valid_s5p("A:\\MODS\\mod_a.s5p");
    put_valid_s5p("A:\\MODS\\mod_b.s5p");
    put_valid_s5p("A:\\MODS\\mod_c.s5p");
    put_valid_s5p("A:\\MODS\\mod_d.s5p");
    vsd_put("A:\\MODS\\longfilename.s5p", "bad", 3u);
    vsd_put("A:\\MODS\\readme.txt", "hi", 2u);

    /* Pre-populate KV on SD for BOTH enabled mod_a AND disabled mod_c! */
    boot_core_subsystems();
    S5KvHandle ka = s5_kv_open_internal("mod_a.s5p", 0u);
    S5KvHandle kc = s5_kv_open_internal("mod_c.s5p", 0u);
    assert(ka != S5_KV_INVALID_HANDLE && kc != S5_KV_INVALID_HANDLE);
    assert(s5_kv_set_i32(ka, "_ui.1", 42) == S5_KV_OK);
    assert(s5_kv_set_i32(kc, "_ui.2", 77) == S5_KV_OK);
    assert(s5_kv_set_str(kc, "custom_note", "preserved!") == S5_KV_OK);
    assert(s5_kv_flush() == S5_KV_OK);

    /* Write LIST.TXT with UTF-8 BOM, active mods, commented disabled mod_c + inline comment */
    const char *list_txt =
        "\xEF\xBB\xBF# Header comment\n"
        "mod_a.s5p  # active A\n"
        "mod_b.s5p\n"
        "# Optional plugins:\n"
        "# mod_c.s5p  # disabled C with comment\n";
    vsd_put("A:\\MODS\\LIST.TXT", list_txt, (uint32_t)strlen(list_txt));

    /* ---- Test 1: Boot Load + Persistent KV Retention (Zero Auto-Prune!) ---- */
    boot_core_subsystems();
    int loaded = s5_plugin_mgr_load_list();
    assert(loaded == 2);
    assert(s5_plugin_catalog_count() == 3u); /* mod_a, mod_b, mod_c (mod_d NOT scanned at boot!) */
    assert(g_kv_state.pruned_mods == 0u);

    s5_ui_finalize_boot();
    s5_plugin_notify_config_ready();

    /* Verify mod_a KV replayed and mod_c KV STILL intact on RAM & SD despite being disabled! */
    assert(s_a_val == 42 && s_a_cfg_ready == 1);
    kc = s5_kv_open_internal("mod_c.s5p", 0u);
    int32_t c_saved = 0;
    char note_buf[32] = { 0 };
    assert(s5_kv_get_i32(kc, "_ui.2", &c_saved) == S5_KV_OK && c_saved == 77);
    assert(s5_kv_get_str(kc, "custom_note", note_buf, sizeof(note_buf), NULL) == S5_KV_OK);
    assert(strcmp(note_buf, "preserved!") == 0);

    /* Verify initial hook chain order: A -> B -> S */
    assert(s5_hook_has_shared_site(0, 1) == 1);
    run_shared_hook_chain();
    assert(strcmp(s_hook_trace, "ABS") == 0);

    /* ---- Test 2: Enter Plugin Management -> Lazy Auto-Scan Discovers mod_d.s5p ---- */
    s5_ui_open(S5_UI_PAGE_ROOT);
    S5UiRailView rv;
    s5_ui_get_rail_view(&rv);
    /* L1 tabs: TabA, TabB, 全局设置 */
    assert(rv.l1_count == 3u);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[0]), "TabA") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[1]), "TabB") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[2]), "全局设置") == 0);

    /* Navigate to L1 -> 全局设置 -> L2 插件管理 -> LIST */
    assert(s5_ui_handle_key(S5_UI_KEY_LEFT) == 1);
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1);
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1);
    s5_ui_get_rail_view(&rv);
    assert(strcmp(s5_ui_get_page_title(rv.active_l1), "全局设置") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.active_l2), "插件管理") == 0);

    /* Safepoint executes auto-scan of A:\MODS\*.s5p */
    s5_ui_on_poll_tick(20u);
    assert(s5_plugin_catalog_count() == 4u); /* mod_a, mod_b, mod_c, mod_d (LFN & txt rejected!) */
    S5PluginCatalogEntry ce;
    assert(s5_plugin_catalog_get(3u, &ce) == S5_OK && strcasecmp(ce.name, "mod_d.s5p") == 0 && ce.enabled == 0u);

    /* Enter LIST of 插件管理 */
    assert(s5_ui_handle_key(S5_UI_KEY_RIGHT) == 1); /* L1 -> L2 */
    assert(s5_ui_handle_key(S5_UI_KEY_RIGHT) == 1); /* L2 -> LIST */
    assert(s5_ui_collect_visible_items(s5_ui_get_current_page(), 0, S5_UI_MAX_ITEMS) == 4u);

    /* DISP opens detail dialog on mod_a.s5p */
    assert(s5_ui_handle_key(S5_UI_KEY_DISP) == 1);
    assert(s5_ui_is_dialog_open() == 1);
    assert(strcmp(s5_ui_get_active_dialog()->title, "mod_a.s5p") == 0);
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1); /* dismiss */
    assert(s5_ui_is_dialog_open() == 0);

    /* ---- Test 3: One-Click Toggle OFF mod_a.s5p (Dirty KV Auto-Saved + Focus Stays Anchored!) ---- */
    s_a_val = 88;
    s5_ui_mark_cfg_dirty();
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1); /* queues DISABLE mod_a.s5p */
    s5_ui_on_poll_tick(20u);                      /* safepoint executes unload! */

    assert(s_a_deinit_cnt == 1);
    assert(g_plugin_ledger.loaded_count == 1u);
    /* Focus MUST stay on 全局设置 -> 插件管理, row 0 (mod_a.s5p) even though TabA disappeared! */
    s5_ui_get_rail_view(&rv);
    assert(rv.l1_count == 2u); /* TabB, 全局设置 */
    assert(strcmp(s5_ui_get_page_title(rv.active_l1), "全局设置") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.active_l2), "插件管理") == 0);
    assert(rv.focus_zone == S5_UI_FOCUS_LIST);
    const char *saved_list = vsd_get_str("A:\\MODS\\LIST.TXT");
    assert(saved_list && strstr(saved_list, "# mod_a.s5p\n") != NULL);
    assert(strstr(saved_list, "\nmod_b.s5p\n") != NULL);

    /* One-Click Toggle ON mod_c.s5p (row 2) -> loads from SD & replays preserved KV = 77! */
    s_c_query_b = 1; /* Also test service consumer tracking against mod_b */
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1); /* row 1: mod_b */
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1); /* row 2: mod_c */
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1);  /* queues ENABLE mod_c.s5p */
    s5_ui_on_poll_tick(20u);                       /* safepoint executes SD load! */

    assert(s_c_val == 77 && s_c_cfg_ready == 1);
    assert(g_plugin_ledger.loaded_count == 2u); /* mod_b, mod_c */

    /* ---- Test 4: Service Consumer Guard Blocks Disabling mod_b While mod_c Depends on It ---- */
    assert(s5_ui_handle_key(S5_UI_KEY_UP) == 1);  /* row 1: mod_b */
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1); /* attempt DISABLE mod_b -> MUST fail S5_ERR_BUSY! */
    s5_ui_on_poll_tick(20u);
    assert(g_plugin_ledger.loaded_count == 2u);   /* mod_b still loaded! */
    assert(s_b_deinit_cnt == 0);

    /* Disable consumer mod_c first, then re-enable mod_a -> verifies dirty value 88 was preserved! */
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1); /* row 2: mod_c */
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1);
    s5_ui_on_poll_tick(20u);
    assert(g_plugin_ledger.loaded_count == 1u);

    assert(s5_ui_handle_key(S5_UI_KEY_UP) == 1);   /* row 1: mod_b */
    assert(s5_ui_handle_key(S5_UI_KEY_UP) == 1);   /* row 0: mod_a */
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1);  /* re-enable mod_a */
    s5_ui_on_poll_tick(20u);
    assert(g_plugin_ledger.loaded_count == 2u);
    assert(s_a_val == 88 && s_a_cfg_ready == 1);   /* Dirty KV flushed before unload was restored! */

    /* Right now catalog order is [mod_a, mod_b, mod_c, mod_d], so L1 tabs MUST be [TabA, TabB, 全局设置]
     * even though mod_a was reloaded AFTER mod_b! */
    s5_ui_get_rail_view(&rv);
    assert(rv.l1_count == 3u);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[0]), "TabA") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[1]), "TabB") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[2]), "全局设置") == 0);

    /* Because mod_a was reloaded after mod_b, hook chain is currently B -> A -> S;
     * let's move mod_a DOWN below mod_b first, wait, then move mod_a UP above mod_b via DIAL_L
     * to verify BOTH live L1 tab reorder AND Scheme A shared-hook chain flip! */
    /* Move cursor to row 1 (mod_b) and press DIAL_L -> moves mod_b to row 0, above mod_a! */
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1); /* cursor = 1 (mod_b) */
    assert(s5_ui_handle_key(S5_UI_KEY_DIAL_L) == 1);
    /* IMMEDIATELY on the same frame: L1 tabs flipped to [TabB, TabA, 全局设置]! */
    s5_ui_get_rail_view(&rv);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[0]), "TabB") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[1]), "TabA") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.active_l2), "插件管理") == 0);

    /* Advance 700ms so debounced LIST.TXT write + Scheme A reconciliation runs */
    v_tick_ms += 700u;
    s5_ui_on_poll_tick(700u);
    saved_list = vsd_get_str("A:\\MODS\\LIST.TXT");
    const char *pos_b = strstr(saved_list, "mod_b.s5p");
    const char *pos_a = strstr(saved_list, "mod_a.s5p");
    assert(pos_b && pos_a && pos_b < pos_a);
    run_shared_hook_chain();
    assert(strcmp(s_hook_trace, "BAS") == 0);

    /* Now press DIAL_R on row 0 (mod_b) -> moves mod_b back BELOW mod_a!
     * Scheme A MUST safely unload & reload [mod_a, mod_b] so hook chain flips from BAS -> ABS! */
    int b_deinits_before = s_b_deinit_cnt;
    int a_deinits_before = s_a_deinit_cnt;
    assert(s5_ui_handle_key(S5_UI_KEY_DIAL_R) == 1);
    s5_ui_get_rail_view(&rv);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[0]), "TabA") == 0);
    assert(strcmp(s5_ui_get_page_title(rv.l1_ids[1]), "TabB") == 0);

    v_tick_ms += 700u;
    s5_ui_on_poll_tick(700u);
    assert(s_a_deinit_cnt > a_deinits_before && s_b_deinit_cnt > b_deinits_before);
    run_shared_hook_chain();
    assert(strcmp(s_hook_trace, "ABS") == 0);
    saved_list = vsd_get_str("A:\\MODS\\LIST.TXT");
    pos_a = strstr(saved_list, "mod_a.s5p");
    pos_b = strstr(saved_list, "mod_b.s5p");
    assert(pos_a && pos_b && pos_a < pos_b);

    /* ---- Test 5: Reordering Non-Shared-Hook Plugins (0 Unloads!) + Close-Before-Debounce Flush ---- */
    /* Enable mod_d (row 3) which has NO shared hook with mod_b */
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1); /* row 2: mod_c */
    assert(s5_ui_handle_key(S5_UI_KEY_DOWN) == 1); /* row 3: mod_d */
    assert(s5_ui_handle_key(S5_UI_KEY_SET) == 1);  /* enable mod_d */
    s5_ui_on_poll_tick(20u);
    assert(g_plugin_ledger.loaded_count == 3u);

    int d_deinits = s_d_deinit_cnt;
    int b_deinits = s_b_deinit_cnt;
    /* Move mod_d UP above mod_c (cursor 3 -> 2), then close menu IMMEDIATELY (before 600ms debounce!) */
    assert(s5_ui_handle_key(S5_UI_KEY_DIAL_L) == 1);
    s5_ui_close(1);
    s5_ui_process_pending_ops(); /* Closing menu expires debounce -> flushes immediately! */
    assert(s_d_deinit_cnt == d_deinits && s_b_deinit_cnt == b_deinits); /* 0 unnecessary reloads! */
    saved_list = vsd_get_str("A:\\MODS\\LIST.TXT");
    const char *pos_d = strstr(saved_list, "mod_d.s5p");
    const char *pos_c = strstr(saved_list, "# mod_c.s5p");
    assert(pos_d && pos_c && pos_d < pos_c);

    /* ---- Test 6: Corrupted CRC Plugin Fails Cleanly With 0 Arena Leak + NO_HOT_TOGGLE Flag ---- */
    uint8_t bad_s5p[sizeof(S5PluginHeader) + 32u];
    memset(bad_s5p, 0, sizeof(bad_s5p));
    S5PluginHeader bh;
    memset(&bh, 0, sizeof(bh));
    bh.magic = S5_PLUGIN_HDR_MAGIC; bh.abi_major = S5_PLUGIN_ABI_MAJOR;
    bh.entry_off = 1u; bh.payload_size = 32u; bh.bss_size = 32u; bh.crc32 = 0xDEADBEEFu;
    memcpy(bad_s5p, &bh, sizeof(bh));
    vsd_put("A:\\MODS\\badcrc.s5p", bad_s5p, (uint32_t)sizeof(bad_s5p));
    uint32_t free_before_bad = s5_plugin_arena_free_bytes();
    assert(s5_plugin_set_enabled("badcrc.s5p", 1) == (int)S5_PLG_ERR_CRC);
    assert(s5_plugin_arena_free_bytes() == free_before_bad);

    put_valid_s5p("A:\\MODS\\mod_e.s5p");
    assert(s5_plugin_set_enabled("mod_e.s5p", 1) == S5_OK);
    assert(s5_plugin_set_enabled("mod_e.s5p", 0) == (int)S5_PLG_NEEDS_REBOOT);
    saved_list = vsd_get_str("A:\\MODS\\LIST.TXT");
    assert(saved_list && strstr(saved_list, "# mod_e.s5p\n") != NULL);

    /* Unload all and verify 0-byte Arena leak! */
    assert(s5_plugin_unload("mod_a.s5p") == S5_OK);
    assert(s5_plugin_unload("mod_b.s5p") == S5_OK);
    assert(s5_plugin_unload("mod_d.s5p") == S5_OK);
    assert(s5_plugin_unload("mod_e.s5p") == S5_OK);
    assert(s5_plugin_arena_free_bytes() == 65536u);

    /* ---- Test 7: Boot With NO LIST.TXT -> Auto-Scan Discovers SD Plugins -> Enable Creates LIST.TXT ---- */
    vsd_reset();
    put_valid_s5p("A:\\MODS\\mod_d.s5p");
    boot_core_subsystems();
    assert(s5_plugin_mgr_load_list() == 0);
    assert(g_plugin_ledger.list_found == 0u && s5_plugin_catalog_count() == 0u);
    s5_ui_finalize_boot();
    assert(s5_plugin_catalog_scan_sd() == 1);
    assert(s5_plugin_catalog_count() == 1u);
    assert(s5_plugin_set_enabled("mod_d.s5p", 1) == S5_OK);
    assert(g_plugin_ledger.list_found == 1u && g_plugin_ledger.loaded_count == 1u);
    saved_list = vsd_get_str("A:\\MODS\\LIST.TXT");
    assert(saved_list && strstr(saved_list, "mod_d.s5p\n") != NULL);

    /* Clean shutdown */
    s5_plugin_deinit_all(S5_DEINIT_UNLOAD);
    s5_hook_remove_all();
    s5_ui_shutdown();
    s5_kv_shutdown();
    s5_heap_shutdown();

    printf("[PASS] Tier 1 Plugin Manager E2E: LIST.TXT + KV Retention + Auto-Scan + One-Click Toggle + Focus Anchor + Live L1 Reorder + Scheme-A Shared-Hook Flip + Service Guard + Zero Arena Leak\n");
    return 0;
}
