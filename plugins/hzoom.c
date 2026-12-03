/* 混合变焦与无级裁切变焦插件 (Hybrid Zoom / Crop Zoom): hzoom.s5p (严格 FAT32 8.3)
 *
 * 项目来源：基于 Panasonic LUMIX DC-S5 (MC801 官方 V2.90) 03_program.bin 静态反汇编逆向。
 * 设计原则：
 *   - 零外部链接符号（仅依赖 s5_plugin_abi.h）、零 FPU / 零 NEON（全整数 Q10 定点数运算）。
 *   - 极小 .bss 占用（< 256 B）、单函数栈占用 < 256 B、完整 register_deinit() 热卸载还原。
 *   - 全部 Hook 地址已核验避让 49 个运行时红线保护区，且严格区分 inline (4B 安全序言) 与 bl hook。
 *
 * 反汇编已核验的固件地址 (03_program.bin, 加载基址 0x06280000):
 *   - 0x065C8DB4 (Thumb inline 安全序言 70 B5 04 46): calc_ex_zoom_ratio_1024(arg)
 *       原厂 80 级线性插值公式: 1024 + ((max_ratio_1024 - 1024) * ulExZoomCount) / 80
 *   - 0x065C8D6C (Thumb func): get_ex_zoom_max_ratio_1024(mode_flags)
 *       按当前传感器宽度与输出画幅计算无损最大 Q10 裁切倍率: (sensor_w << 10) / target_w
 *   - 0x065C8D24 (注意: 字节 2..5 为 32-bit MOVW，禁止 inline hook，仅对其 5 处 BL 点 hook_bl):
 *       calc_dzoom_ratio_1024(info)，5 处 BL 调用点:
 *       0x06525B26 (AF/测光缩放), 0x0653D734 (统一裁切框), 0x0653D7F6 (LiveView 裁切),
 *       0x065C14D6 (视频/LV Q16 总倍率), 0x0671797C (EXIF 元数据)
 *   - 0x090C5D30 (主控全局状态结构体):
 *       +0x4EE (uint16_t): 实时镜头焦距 (单位 0.1 mm，参见 0x0665EEF2 处 +5 除以 10 转整 mm)
 *       +0xA80 (uint16_t): 镜头长焦端上限 focaldist_max (mm，参见 0x06512BA6)
 *       +0xA82 (uint16_t): 镜头广角端下限 focaldist_min (mm，参见 0x06512B96)
 *   - 0x090C9408 + 0x12 (uint16_t): 当前拍照/画幅 mode_flags (参见 0x06599918)
 *   - 0x0B3939D8 (uint8_t): 录像状态标志 (1 = 正在录制视频)
 *
 * 状态声明：
 *   - 本文件为基于静态反汇编完成的初版原型，尚未在实机上完成 DevLink 联调。
 *   - 实机首次联调建议先在「混合变焦 -> 实时镜头遥测」核对 f_now / f_min / f_max 读数，
 *     再通过 DevLink 逐项验证 Crop 模式与 Hybrid 模式的取景刷新、AF 对焦框与成片裁切。
 */
#include <stddef.h>
#include <stdint.h>
#include "s5_plugin_abi.h"

#define FOURCC_HZOM                 0x4D4F5A48u /* "HZOM" */

/* ========================= 反汇编核验的 V2.90 固件地址 ========================= */
#define VA_CALC_EX_ZOOM_RATIO_1024  0x065C8DB4u /* 4B 安全序言: 70 B5 04 46 (push {r4-r6,lr}; mov r4,r0) */
#define VA_GET_EX_ZOOM_MAX_1024     0x065C8D6Cu /* uint32_t(uint32_t mode_flags) -> Q10 无损最大倍率 */

/* calc_dzoom_ratio_1024 (0x065C8D24) 的全部 5 处 32-bit Thumb-2 BL 调用点 */
#define VA_BL_DZOOM_AF_SCALE        0x06525B26u /* AF / 测光坐标缩放 */
#define VA_BL_DZOOM_CROP_UNIFIED    0x0653D734u /* 统一 ISP 裁切框计算 (0x0653D6E0) */
#define VA_BL_DZOOM_CROP_LV         0x0653D7F6u /* LiveView / Resizer 裁切 (0x0653D78C) */
#define VA_BL_DZOOM_Q16_TOTAL       0x065C14D6u /* 视频 / LV Q16 总倍率 (Q10 << 6) */
#define VA_BL_DZOOM_EXIF_META       0x0671797Cu /* EXIF / 元数据数码变焦倍率 */

/* 实时镜头与机身状态 DRAM 地址 */
#define VA_MASTER_LENS_BASE         0x090C5D30u
#define VA_LENS_FOCAL_X10_U16       (VA_MASTER_LENS_BASE + 0x4EEu) /* 当前焦距 (0.1 mm) */
#define VA_LENS_FOCAL_MAX_U16       (VA_MASTER_LENS_BASE + 0xA80u) /* 镜头长焦端 (mm) */
#define VA_LENS_FOCAL_MIN_U16       (VA_MASTER_LENS_BASE + 0xA82u) /* 镜头广角端 (mm) */
#define VA_REC_MODE_FLAGS_U16       (0x090C9408u + 0x12u)          /* 当前画幅/像素 mode_flags */
#define VA_OSD_MOVIE_REC_U8         0x0B3939D8u                    /* 1 = 正在录像 */

/* ========================= 常量与模式定义 ========================= */
#define HZ_Q10_ONE                  1024u       /* 1.00x (Q10) */
#define HZ_PCT_MIN                  100         /* 1.00x (百分比) */
#define HZ_PCT_MAX                  200         /* 2.00x 安全默认上限 (可在实机验证后放宽至 310%) */
#define HZ_PCT_STEP                 5           /* 拨轮单格步进 0.05x */

#define HZ_MODE_OFF                 0
#define HZ_MODE_CROP                1           /* 裁切变焦：手动/拨轮无级控制倍率 (定焦/变焦通用) */
#define HZ_MODE_HYBRID              2           /* 混合变焦：变焦环光学焦距联动裁切倍率 */
#define HZ_MODE_COUNT               3u

#define HZ_START_0PCT               0           /* 全程平滑叠加 (0% 起步) */
#define HZ_START_50PCT              1           /* 过半焦段后叠加 (50% 起步) */
#define HZ_START_80PCT              2           /* 接近长焦端叠加 (80% 起步) */
#define HZ_START_COUNT              3u

#define HZ_DZOOM_BL_COUNT           5u

/* HUD 配色 (对齐 Luminol / dualiso.c 视觉规范) */
#define RGBA_PILL_BG                0x060A0E90u
#define RGBA_PILL_BD                0xA6B8CC66u
#define RGBA_AMBER                  0xF0AD14FFu
#define RGBA_CYAN                   0x33E6F2FFu
#define RGBA_MUTED                  0x8899AAFFu

/* 原厂函数签名 */
typedef uint32_t (*fn_calc_ratio_t)(const void *arg);
typedef uint32_t (*fn_get_ex_max_t)(uint32_t mode_flags);

/* ========================= 紧凑静态状态 (.bss < 256 B) ========================= */
static const S5CoreApi *s_api               = 0;
static volatile uint8_t s_deinited          = 0u;

/* 持久配置项 (由 Luminol UI 自动持久化到 SD 卡) */
static int32_t          s_mode              = HZ_MODE_OFF;
static int32_t          s_target_pct        = 150;  /* Crop 模式当前倍率 / Hybrid 模式最大倍率 (100..200%) */
static int32_t          s_hybrid_start      = HZ_START_0PCT;
static int32_t          s_inject_path       = 0;    /* 0 = ExZoom 路径 (0x065C8DB4), 1 = DZoom 路径 (5x BL) */
static int32_t          s_lossless_cap      = 1;    /* 1 = 启用原厂 0x065C8D6C 无损裁切上限保护 */
static int32_t          s_rec_lock          = 1;    /* 1 = 录像期间锁定当前倍率，防编码器突变 */
static int32_t          s_hud_enable        = 1;    /* 1 = LiveView 显示等效焦距角标 */

/* 运行时计算态 (volatile 保障跨任务/中断可见性) */
static volatile uint32_t s_active_q10       = HZ_Q10_ONE;
static volatile uint32_t s_cached_fw_max    = 0u;   /* 仅在固件原变焦线程中采样 0x065C8D6C 缓存 */
static volatile uint16_t s_last_focal_x10   = 0u;
static volatile uint16_t s_last_fmin        = 0u;
static volatile uint16_t s_last_fmax        = 0u;
static volatile uint8_t  s_hooks_installed  = 0u;

/* 持久化 Hook 句柄与 next_fn 槽位 (严格 static，严禁放栈上) */
static S5HookId         s_hook_ex_id        = S5_HOOK_INVALID_ID;
static void            *s_next_calc_ex      = 0;

static S5HookId         s_hook_dz_ids[HZ_DZOOM_BL_COUNT];
static void            *s_next_calc_dz[HZ_DZOOM_BL_COUNT];

static S5UiHandle       s_hud_handle        = S5_UI_INVALID_HANDLE;
static S5KeyHandle      s_key_dial_l        = S5_KEY_INVALID_HANDLE;
static S5KeyHandle      s_key_dial_r        = S5_KEY_INVALID_HANDLE;

static const uint32_t HZ_DZOOM_BL_SITES[HZ_DZOOM_BL_COUNT] = {
    VA_BL_DZOOM_AF_SCALE,
    VA_BL_DZOOM_CROP_UNIFIED,
    VA_BL_DZOOM_CROP_LV,
    VA_BL_DZOOM_Q16_TOTAL,
    VA_BL_DZOOM_EXIF_META,
};

static const char *const HZ_MODE_LABELS[HZ_MODE_COUNT] = {
    "关闭 (原厂)", "裁切变焦 (Crop)", "混合变焦 (Hybrid)",
};

static const char *const HZ_START_LABELS[HZ_START_COUNT] = {
    "全程平滑 (0%)", "中段切入 (50%)", "长焦端切入 (80%)",
};

static const char *const HZ_PATH_LABELS[2] = {
    "ExZoom (扩展远摄)", "DZoom (数码变焦)",
};

/* ========================= 零外部依赖辅助函数 (纯整数 / static) ========================= */

static inline uint8_t hz_rd8(uint32_t va) {
    return *(const volatile uint8_t *)(uintptr_t)va;
}

static inline uint16_t hz_rd16(uint32_t va) {
    return *(const volatile uint16_t *)(uintptr_t)va;
}

static uint32_t hz_strlen(const char *s) {
    uint32_t n = 0u;
    while (s && s[n]) ++n;
    return n;
}

static void hz_append_str(char *dst, uint32_t *pos, uint32_t cap, const char *src) {
    if (!dst || !pos || !src || cap == 0u) return;
    while (*src && (*pos + 1u) < cap) {
        dst[*pos] = *src++;
        (*pos)++;
    }
    dst[*pos] = '\0';
}

static void hz_append_u32(char *dst, uint32_t *pos, uint32_t cap, uint32_t v) {
    char tmp[12];
    uint32_t n = 0u;
    if (v == 0u) {
        hz_append_str(dst, pos, cap, "0");
        return;
    }
    while (v > 0u && n < sizeof(tmp)) {
        tmp[n++] = (char)('0' + (v % 10u));
        v /= 10u;
    }
    while (n > 0u && (*pos + 1u) < cap) {
        dst[*pos] = tmp[--n];
        (*pos)++;
    }
    dst[*pos] = '\0';
}

/* 将 Q10 定点数格式化为 "X.XX" (如 1536 -> "1.50") */
static void hz_append_q10_x(char *dst, uint32_t *pos, uint32_t cap, uint32_t q10) {
    uint32_t centi = (q10 * 100u + 512u) >> 10; /* 四舍五入至 0.01x */
    uint32_t whole = centi / 100u;
    uint32_t frac  = centi % 100u;
    hz_append_u32(dst, pos, cap, whole);
    hz_append_str(dst, pos, cap, ".");
    if (frac < 10u) hz_append_str(dst, pos, cap, "0");
    hz_append_u32(dst, pos, cap, frac);
}

/* 百分比 (100..310) 转 Q10 定点数 */
static uint32_t hz_pct_to_q10(int32_t pct) {
    if (pct <= HZ_PCT_MIN) return HZ_Q10_ONE;
    if (pct > HZ_PCT_MAX)  pct = HZ_PCT_MAX;
    return (((uint32_t)pct * HZ_Q10_ONE) + 50u) / 100u;
}

/* ========================= 核心数学计算：镜头焦距读取与 Q10 倍率映射 ========================= */

/* 计算当前允许的最大 Q10 裁切倍率（线程安全：绝不在 EGL/HUD 线程跨线程调用固件函数） */
static uint32_t hz_compute_max_q10(void) {
    uint32_t user_max_q10 = hz_pct_to_q10(s_target_pct);
    if (!s_lossless_cap) {
        return user_max_q10;
    }
    uint32_t fw_max_q10 = s_cached_fw_max;
    /* 若原厂变焦线程已采样到合法的 >1.0x 无损上限，则取二者较小值 */
    if (fw_max_q10 > HZ_Q10_ONE && fw_max_q10 < user_max_q10) {
        return fw_max_q10;
    }
    return user_max_q10;
}

/* 仅在固件原变焦线程上下文中调用 0x065C8D6C 刷新无损上限缓存 */
static void hz_sample_fw_max_in_zoom_ctx(void) {
    uint16_t mode_flags = hz_rd16(VA_REC_MODE_FLAGS_U16);
    fn_get_ex_max_t fn_max = (fn_get_ex_max_t)(uintptr_t)(VA_GET_EX_ZOOM_MAX_1024 | 1u);
    s_cached_fw_max = fn_max((uint32_t)mode_flags | 0x8000u);
}

/* 更新当前实时焦距与目标 Q10 缩放倍率（纯整数运算，无除法越界风险） */
static void hz_refresh_target_ratio(void) {
    uint16_t f_now_x10 = hz_rd16(VA_LENS_FOCAL_X10_U16);
    uint16_t f_max     = hz_rd16(VA_LENS_FOCAL_MAX_U16);
    uint16_t f_min     = hz_rd16(VA_LENS_FOCAL_MIN_U16);

    s_last_focal_x10 = f_now_x10;
    s_last_fmin      = f_min;
    s_last_fmax      = f_max;

    if (s_deinited || s_mode == HZ_MODE_OFF) {
        s_active_q10 = HZ_Q10_ONE;
        return;
    }

    /* 录像态防突变保护：正在录视频时保持当前倍率不变 */
    if (s_rec_lock && hz_rd8(VA_OSD_MOVIE_REC_U8) == 1u) {
        return;
    }

    uint32_t max_q10 = hz_compute_max_q10();

    if (s_mode == HZ_MODE_CROP) {
        /* 裁切变焦模式：直接应用用户设定的平滑裁切倍率 */
        s_active_q10 = max_q10;
        return;
    }

    /* 混合变焦模式：根据当前机械变焦环光学焦距位置平滑叠加裁切倍率 */
    if (f_now_x10 == 0u || f_max <= f_min) {
        /* 定焦头或无电子触点镜头，自动安全回退 1.0x，避免除零 */
        s_active_q10 = HZ_Q10_ONE;
        return;
    }

    uint32_t min_x10  = (uint32_t)f_min * 10u;
    uint32_t span_x10 = (uint32_t)(f_max - f_min) * 10u;
    uint32_t cur_x10  = (uint32_t)f_now_x10;

    if (cur_x10 <= min_x10 || span_x10 == 0u) {
        s_active_q10 = HZ_Q10_ONE;
        return;
    }

    uint32_t delta_x10 = cur_x10 - min_x10;
    if (delta_x10 > span_x10) {
        delta_x10 = span_x10;
    }

    /* 归一化光学变焦进度 t_q10 ∈ [0, 1024] */
    uint32_t t_q10 = (delta_x10 << 10) / span_x10;

    /* 按起始切入阈值重映射进度 */
    uint32_t start_q10 = 0u;
    if (s_hybrid_start == HZ_START_50PCT)      start_q10 = 512u;
    else if (s_hybrid_start == HZ_START_80PCT) start_q10 = 819u;

    if (t_q10 <= start_q10) {
        s_active_q10 = HZ_Q10_ONE;
        return;
    }

    uint32_t eff_q10 = ((t_q10 - start_q10) << 10) / (HZ_Q10_ONE - start_q10);
    if (eff_q10 > HZ_Q10_ONE) eff_q10 = HZ_Q10_ONE;

    uint32_t ratio = HZ_Q10_ONE + (((max_q10 - HZ_Q10_ONE) * eff_q10) >> 10);
    if (ratio < HZ_Q10_ONE) ratio = HZ_Q10_ONE;
    if (ratio > max_q10)    ratio = max_q10;
    s_active_q10 = ratio;
}

/* ========================= 固件缩放管线 Hook 回调 ========================= */

/* Inline Hook: 拦截 0x065C8DB4 (calc_ex_zoom_ratio_1024) */
static uint32_t hz_hook_calc_ex_zoom(const void *arg) {
    fn_calc_ratio_t next_fn = (fn_calc_ratio_t)s_next_calc_ex;
    uint32_t stock_q10 = next_fn ? next_fn(arg) : HZ_Q10_ONE;

    if (s_deinited || s_mode == HZ_MODE_OFF) {
        return stock_q10;
    }

    if (s_lossless_cap) {
        hz_sample_fw_max_in_zoom_ctx();
    }

    /* 严格互斥：仅在选定 ExZoom 路径 (s_inject_path == 0) 时由此 Hook 注入，防与 DZoom 双重相乘 */
    if (s_inject_path != 0) {
        return stock_q10;
    }

    /* 若在 Crop 模式下更新了无损上限缓存，也立即同步一次目标倍率 */
    hz_refresh_target_ratio();

    uint32_t req_q10 = s_active_q10;
    return (req_q10 > stock_q10) ? req_q10 : stock_q10;
}

/* BL Hook 通用分发：拦截 calc_dzoom_ratio_1024 (0x065C8D24) 的 5 处调用点 */
static uint32_t hz_dzoom_common(uint32_t slot, const void *info) {
    fn_calc_ratio_t next_fn = (fn_calc_ratio_t)s_next_calc_dz[slot];
    uint32_t stock_q10 = next_fn ? next_fn(info) : HZ_Q10_ONE;

    if (s_deinited || s_mode == HZ_MODE_OFF || s_inject_path != 1) {
        return stock_q10;
    }

    /* 严格互斥：仅在选定 DZoom 路径 (s_inject_path == 1) 时注入（适用于全像素 L 档测试） */
    /* 若在 Crop 模式下更新了无损上限缓存，也立即同步一次目标倍率 */
    hz_refresh_target_ratio();

    uint32_t req_q10 = s_active_q10;
    return (req_q10 > stock_q10) ? req_q10 : stock_q10;
}

static uint32_t hz_hook_dz_0(const void *info) { return hz_dzoom_common(0u, info); }
static uint32_t hz_hook_dz_1(const void *info) { return hz_dzoom_common(1u, info); }
static uint32_t hz_hook_dz_2(const void *info) { return hz_dzoom_common(2u, info); }
static uint32_t hz_hook_dz_3(const void *info) { return hz_dzoom_common(3u, info); }
static uint32_t hz_hook_dz_4(const void *info) { return hz_dzoom_common(4u, info); }

static void *const HZ_DZ_HANDLERS[HZ_DZOOM_BL_COUNT] = {
    (void *)hz_hook_dz_0,
    (void *)hz_hook_dz_1,
    (void *)hz_hook_dz_2,
    (void *)hz_hook_dz_3,
    (void *)hz_hook_dz_4,
};

/* 按需挂载/卸载固件 Hook（关闭模式时 0 Hook 驻留，最大限度保持原厂洁净） */
static void hz_uninstall_fw_hooks(void) {
    if (!s_api || !s_api->hook_remove) return;
    if (s_hook_ex_id != S5_HOOK_INVALID_ID) {
        (void)s_api->hook_remove(s_hook_ex_id);
        s_hook_ex_id = S5_HOOK_INVALID_ID;
    }
    for (uint32_t i = 0u; i < HZ_DZOOM_BL_COUNT; ++i) {
        if (s_hook_dz_ids[i] != S5_HOOK_INVALID_ID) {
            (void)s_api->hook_remove(s_hook_dz_ids[i]);
            s_hook_dz_ids[i] = S5_HOOK_INVALID_ID;
        }
    }
    /* 先通过内存屏障确保移除生效，再清理 next 指针，降低跨核并发窗口 */
    __asm__ volatile("dmb ish" ::: "memory");
    s_next_calc_ex = 0;
    for (uint32_t i = 0u; i < HZ_DZOOM_BL_COUNT; ++i) {
        s_next_calc_dz[i] = 0;
    }
    s_hooks_installed = 0u;
}

static int hz_install_fw_hooks(void) {
    if (s_hooks_installed) return 0;
    if (!s_api || !s_api->hook_inline || !s_api->hook_bl) return -1;

    int rc = s_api->hook_inline(VA_CALC_EX_ZOOM_RATIO_1024, (void *)hz_hook_calc_ex_zoom,
                                &s_hook_ex_id, &s_next_calc_ex);
    if (rc != S5_HOOK_OK) {
        hz_uninstall_fw_hooks();
        return rc;
    }

    for (uint32_t i = 0u; i < HZ_DZOOM_BL_COUNT; ++i) {
        rc = s_api->hook_bl(HZ_DZOOM_BL_SITES[i], HZ_DZ_HANDLERS[i],
                            &s_hook_dz_ids[i], &s_next_calc_dz[i]);
        if (rc != S5_HOOK_OK) {
            hz_uninstall_fw_hooks();
            return rc;
        }
    }

    s_hooks_installed = 1u;
    return 0;
}

/* ========================= 物理拨轮快捷微调 (修饰键 Fn1 + 后拨轮) ========================= */

static int hz_on_dial_key(void *ctx, const S5KeyEvent *ev) {
    int32_t dir = (int32_t)(intptr_t)ctx; /* -1 = 广角缩小, +1 = 长焦放大 */
    if (s_deinited || !ev || s_mode != HZ_MODE_CROP) {
        return S5_KEY_PASS;
    }
    if (s_rec_lock && hz_rd8(VA_OSD_MOVIE_REC_U8) == 1u) {
        return S5_KEY_PASS;
    }

    int32_t next_pct = s_target_pct + (dir * HZ_PCT_STEP);
    if (next_pct < HZ_PCT_MIN) next_pct = HZ_PCT_MIN;
    if (next_pct > HZ_PCT_MAX) next_pct = HZ_PCT_MAX;

    if (next_pct != s_target_pct) {
        s_target_pct = next_pct;
        hz_refresh_target_ratio();
        if (s_api && s_api->ui_mark_cfg_dirty) {
            s_api->ui_mark_cfg_dirty();
        }
    }
    return S5_KEY_CONSUME;
}

/* ========================= LiveView 实时等效焦距 HUD 角标 ========================= */

static void hz_hud_render(void *ctx, int32_t vp_w, int32_t vp_h) {
    (void)ctx;
    (void)vp_w;
    if (s_deinited || !s_api || !s_api->gfx_fill_rrect || !s_api->gfx_draw_text) return;
    if (s_api->ui_is_open && s_api->ui_is_open()) return;
    if (s_api->is_live_shooting_view && !s_api->is_live_shooting_view()) return;

    /* 周期性刷新混合变焦倍率与焦距遥测 */
    hz_refresh_target_ratio();

    if (!s_hud_enable || s_mode == HZ_MODE_OFF) return;

    char txt[40];
    uint32_t pos = 0u;
    txt[0] = '\0';

    hz_append_str(txt, &pos, sizeof(txt), (s_mode == HZ_MODE_HYBRID) ? "HZ " : "CZ ");

    uint32_t q10      = s_active_q10;
    uint32_t f_now_mm = ((uint32_t)s_last_focal_x10 + 5u) / 10u;
    if (f_now_mm > 0u) {
        uint32_t eq_mm = ((uint32_t)s_last_focal_x10 * q10 + 5120u) / 10240u;
        hz_append_u32(txt, &pos, sizeof(txt), eq_mm);
        hz_append_str(txt, &pos, sizeof(txt), "mm (");
        hz_append_q10_x(txt, &pos, sizeof(txt), q10);
        hz_append_str(txt, &pos, sizeof(txt), "x)");
    } else {
        hz_append_q10_x(txt, &pos, sizeof(txt), q10);
        hz_append_str(txt, &pos, sizeof(txt), "x");
    }

    uint32_t acc = (q10 > HZ_Q10_ONE) ? ((s_mode == HZ_MODE_HYBRID) ? RGBA_AMBER : RGBA_CYAN) : RGBA_MUTED;
    uint8_t  cid = (q10 > HZ_Q10_ONE) ? ((s_mode == HZ_MODE_HYBRID) ? S5_UI_COL_AMBER : S5_UI_COL_CYAN) : S5_UI_COL_WHITE;

    int32_t tw = s_api->gfx_measure_text ? s_api->gfx_measure_text(1u, txt) : 0;
    if (tw <= 0) tw = (int32_t)hz_strlen(txt) * 11;
    int32_t bw = tw + 24;
    int32_t bh = 30;
    int32_t bx = 18;
    int32_t by = vp_h - bh - 54;
    if (by < 8) by = 8;

    s_api->gfx_fill_rrect(bx, by, bw, bh, 4, RGBA_PILL_BG);
    s_api->gfx_fill_rrect(bx, by, 4, bh, 2, acc);
    s_api->gfx_fill_rrect(bx - 1, by - 1, bw + 2, 1, 0, RGBA_PILL_BD);
    s_api->gfx_fill_rrect(bx - 1, by + bh, bw + 2, 1, 0, RGBA_PILL_BD);
    s_api->gfx_draw_text(bx + 12, by + 6, 1u, cid, txt);
}

/* ========================= UI 回调与生命周期 ========================= */

static void hz_sync_state(void) {
    if (s_mode == HZ_MODE_OFF) {
        hz_uninstall_fw_hooks();
        s_active_q10 = HZ_Q10_ONE;
    } else {
        if (hz_install_fw_hooks() != 0) {
            /* Hook 失败时立刻安全退回原厂模式并弹窗提示 */
            s_mode       = HZ_MODE_OFF;
            s_active_q10 = HZ_Q10_ONE;
            if (s_api && s_api->ui_toast) {
                s_api->ui_toast("混合变焦 Hook 挂载失败，已退回原厂", 2000u);
            }
        } else {
            hz_refresh_target_ratio();
        }
    }

    if (s_api && s_hud_handle != S5_UI_INVALID_HANDLE && s_api->ui_set_hud_visible) {
        int vis = (!s_deinited && s_mode != HZ_MODE_OFF) ? 1 : 0;
        (void)s_api->ui_set_hud_visible(s_hud_handle, vis);
    }
    if (s_api && s_api->key_set_active) {
        int dial_en = (!s_deinited && s_mode == HZ_MODE_CROP) ? 1 : 0;
        if (s_key_dial_l != S5_KEY_INVALID_HANDLE) (void)s_api->key_set_active(s_key_dial_l, dial_en);
        if (s_key_dial_r != S5_KEY_INVALID_HANDLE) (void)s_api->key_set_active(s_key_dial_r, dial_en);
    }
}

static void hz_on_deinit(void) {
    s_deinited = 1u;
    __asm__ volatile("dmb ish" ::: "memory");

    /* 1. 注销物理按键拦截 */
    if (s_api && s_api->key_unregister) {
        if (s_key_dial_l != S5_KEY_INVALID_HANDLE) {
            (void)s_api->key_unregister(s_key_dial_l);
            s_key_dial_l = S5_KEY_INVALID_HANDLE;
        }
        if (s_key_dial_r != S5_KEY_INVALID_HANDLE) {
            (void)s_api->key_unregister(s_key_dial_r);
            s_key_dial_r = S5_KEY_INVALID_HANDLE;
        }
    }

    /* 2. 彻底移除所有固件 Hook 并还原 1.0x */
    hz_uninstall_fw_hooks();
    s_active_q10 = HZ_Q10_ONE;
    s_mode       = HZ_MODE_OFF;
}

static int32_t hz_get_i32(void *ctx) {
    return *(int32_t *)ctx;
}

static void hz_set_mode(void *ctx, int32_t v) {
    (void)ctx;
    if (v < 0) v = 0;
    if (v >= (int32_t)HZ_MODE_COUNT) v = (int32_t)(HZ_MODE_COUNT - 1u);
    s_mode = v;
    hz_sync_state();
    if (s_api && s_api->ui_is_open && s_api->ui_is_open()) {
        s_api->ui_invalidate();
    }
}

static void hz_set_i32_refresh(void *ctx, int32_t v) {
    *(int32_t *)ctx = v;
    hz_refresh_target_ratio();
    if (s_api && s_api->ui_is_open && s_api->ui_is_open()) {
        s_api->ui_invalidate();
    }
}

static void hz_action_reset_1x(void *ctx) {
    (void)ctx;
    s_target_pct = HZ_PCT_MIN;
    s_active_q10 = HZ_Q10_ONE;
    hz_refresh_target_ratio();
    if (s_api && s_api->ui_toast) {
        s_api->ui_toast("裁切倍率已重置为 1.00x", 1200u);
    }
    if (s_api && s_api->ui_invalidate) {
        s_api->ui_invalidate();
    }
}

/* 菜单只读遥测行：方便实机无需写代码直接核对 0x090C5D30 实时焦距偏移是否准确 */
static void hz_fmt_telemetry(void *ctx, char *buf, uint32_t cap) {
    (void)ctx;
    if (!buf || cap < 16u) return;
    uint32_t pos = 0u;
    buf[0] = '\0';

    hz_refresh_target_ratio();
    uint32_t f_mm = ((uint32_t)s_last_focal_x10 + 5u) / 10u;

    hz_append_str(buf, &pos, cap, "f:");
    hz_append_u32(buf, &pos, cap, f_mm);
    hz_append_str(buf, &pos, cap, " [");
    hz_append_u32(buf, &pos, cap, s_last_fmin);
    hz_append_str(buf, &pos, cap, "-");
    hz_append_u32(buf, &pos, cap, s_last_fmax);
    hz_append_str(buf, &pos, cap, "] ");
    hz_append_q10_x(buf, &pos, cap, s_active_q10);
    hz_append_str(buf, &pos, cap, "x");
}

/* ========================= 插件入口 ========================= */

__attribute__((section(".text.s5_plugin_init")))
int s5_plugin_init(const S5CoreApi *api) {
    if (!api || api->abi_major != S5_PLUGIN_ABI_MAJOR) {
        return -1;
    }

    s_api             = api;
    s_deinited        = 0u;
    s_mode            = HZ_MODE_OFF;
    s_target_pct      = 150;
    s_hybrid_start    = HZ_START_0PCT;
    s_inject_path     = 0;
    s_lossless_cap    = 1;
    s_rec_lock        = 1;
    s_hud_enable      = 1;
    s_active_q10      = HZ_Q10_ONE;
    s_cached_fw_max   = 0u;
    s_hooks_installed = 0u;
    s_hook_ex_id      = S5_HOOK_INVALID_ID;
    s_next_calc_ex    = 0;
    s_hud_handle      = S5_UI_INVALID_HANDLE;
    s_key_dial_l      = S5_KEY_INVALID_HANDLE;
    s_key_dial_r      = S5_KEY_INVALID_HANDLE;
    for (uint32_t i = 0u; i < HZ_DZOOM_BL_COUNT; ++i) {
        s_hook_dz_ids[i]  = S5_HOOK_INVALID_ID;
        s_next_calc_dz[i] = 0;
    }

    /* 注册关机与热卸载善后回调 */
    if (api->struct_size >= (uint32_t)(offsetof(S5CoreApi, register_deinit) + sizeof(api->register_deinit)) &&
        api->register_deinit) {
        (void)api->register_deinit(hz_on_deinit);
    }

    /* 注册取景器实时等效焦距 HUD (100 ms 节拍，同步驱动 Hybrid 模式焦距轮询) */
    static const S5UiHudSpec hud_spec = {
        .plugin_fourcc = FOURCC_HZOM,
        .name          = "Hybrid Zoom HUD",
        .refresh_ms    = 100u,
        .ctx           = 0,
        .on_render     = hz_hud_render,
        .on_key        = 0,
    };
    if (api->ui_register_hud) {
        s_hud_handle = api->ui_register_hud(&hud_spec);
    }

    /* 注册物理拨轮微调：在 LiveView 按住 Fn1 + 转动后拨轮实时调节裁切倍率 (仅 Crop 模式激活) */
    if (api->struct_size >= (uint32_t)(offsetof(S5CoreApi, key_register) + sizeof(api->key_register)) &&
        api->key_register) {
        static const S5KeyHookSpec dial_l_spec = {
            .plugin_fourcc = FOURCC_HZOM,
            .key_id        = S5_KEY_ID_REAR_DIAL_L,
            .scope_mask    = S5_KEY_SCOPE_LIVEVIEW,
            .ev_mask       = S5_KEY_EV_PRESS | S5_KEY_EV_REPEAT,
            .priority      = 10,
            .ctx           = (void *)(intptr_t)(-1),
            .on_key        = hz_on_dial_key,
            .hold_key_id   = S5_KEY_ID_FN1,
        };
        static const S5KeyHookSpec dial_r_spec = {
            .plugin_fourcc = FOURCC_HZOM,
            .key_id        = S5_KEY_ID_REAR_DIAL_R,
            .scope_mask    = S5_KEY_SCOPE_LIVEVIEW,
            .ev_mask       = S5_KEY_EV_PRESS | S5_KEY_EV_REPEAT,
            .priority      = 10,
            .ctx           = (void *)(intptr_t)(+1),
            .on_key        = hz_on_dial_key,
            .hold_key_id   = S5_KEY_ID_FN1,
        };
        s_key_dial_l = api->key_register(&dial_l_spec);
        s_key_dial_r = api->key_register(&dial_r_spec);
    }

    /* 注册 Luminol 中文控制面板一级标签 */
    S5UiHandle l1 = api->ui_add_l1_tab("混合变焦", FOURCC_HZOM);
    if (l1 < 0) return -10;

    static const S5UiItemSpec items[9] = {
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 1u, .kind = S5_UI_ENUM,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "变焦模式",
            .enum_labels = HZ_MODE_LABELS, .enum_count = HZ_MODE_COUNT,
            .ctx = &s_mode, .get_val = hz_get_i32, .set_val = hz_set_mode,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 2u, .kind = S5_UI_INT,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "裁切倍率/上限",
            .int_min = HZ_PCT_MIN, .int_max = HZ_PCT_MAX,
            .int_step = HZ_PCT_STEP, .int_fast_step = 10, .int_unit = "%",
            .ctx = &s_target_pct, .get_val = hz_get_i32, .set_val = hz_set_i32_refresh,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 3u, .kind = S5_UI_ENUM,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "混合切入点",
            .enum_labels = HZ_START_LABELS, .enum_count = HZ_START_COUNT,
            .ctx = &s_hybrid_start, .get_val = hz_get_i32, .set_val = hz_set_i32_refresh,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 4u, .kind = S5_UI_ENUM,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "底层注入管线",
            .enum_labels = HZ_PATH_LABELS, .enum_count = 2u,
            .ctx = &s_inject_path, .get_val = hz_get_i32, .set_val = hz_set_i32_refresh,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 5u, .kind = S5_UI_TOGGLE,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "无损裁切上限保护",
            .ctx = &s_lossless_cap, .get_val = hz_get_i32, .set_val = hz_set_i32_refresh,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 6u, .kind = S5_UI_TOGGLE,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "录像期间锁定倍率",
            .ctx = &s_rec_lock, .get_val = hz_get_i32, .set_val = hz_set_i32_refresh,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 7u, .kind = S5_UI_TOGGLE,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "取景器等效焦距角标",
            .ctx = &s_hud_enable, .get_val = hz_get_i32, .set_val = hz_set_i32_refresh,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 8u, .kind = S5_UI_INFO,
            .flags = S5_UI_FLAG_HIGHLIGHT_ON | S5_UI_FLAG_LIVE,
            .refresh_ms = 200u,
            .label = "镜头遥测(mm/倍率)",
            .format_val = hz_fmt_telemetry,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 9u, .kind = S5_UI_ACTION,
            .flags = S5_UI_FLAG_NONE,
            .label = "重置裁切为 1.0x",
            .on_action = hz_action_reset_1x,
        },
    };

    for (uint32_t i = 0u; i < 9u; ++i) {
        if (api->ui_register_item(l1, &items[i]) < 0) {
            return -11;
        }
    }

    hz_sync_state();
    api->trace_push('Z');
    api->log_str("[hzoom] Hybrid/Crop Zoom prototype initialized (Zero-FPU Q10)\n");
    return 0;
}
