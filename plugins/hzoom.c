/* 混合变焦与无级裁切变焦插件 (Hybrid Zoom / Crop Zoom): hzoom.s5p (严格 FAT32 8.3)
 *
 * 版本：v2.4 — 在 v2.3 实机 1:1 取景/成片对齐基础上新增两项实战功能：
 *   1. 标准 EXIF 35mm 等效焦距写入 (方案 1，对齐 S5M2 / 徕卡 Q3 规范)：
 *      - 保持 EXIF 0x920A (FocalLength) 为真实光学焦距（保障 Lightroom/ACR 镜头校正精准匹配）；
 *      - 通过 07_postboot3.bin 的 2 处纯 32-bit BL Hook (0x07804CB6 & 0x07804CE4，0 Inline Hook)，
 *        将 EXIF 0xA405 (FocalLengthIn35mmFilm) 精确写入裁切后的等效焦距 (如 24mm×1.5=36mm, 2.0=48mm)；
 *      - 快门瞬间锁存 s_last_cap_q10 与 s_last_cap_fx10，写卡前拧变焦环也不串值。
 *   2. 一键秒回 1.00x（双通道零冲突设计，告别从 3.00x 慢慢拧回）：
 *      - 通道 A：取景界面**长按快捷键 0.5s**（默认 Fn2），无论是否处于调倍态，直接秒回 1.00x 并退出调倍态；
 *      - 通道 B：进入 `[调倍]` 态后，点按 **`MENU/SET` 中键**，0.1s 瞬间归 1.00x 并归还拨轮给原厂
 *        （平时不在调倍态时 `MENU/SET` 100% 透传原厂菜单，零冲突）。
 *
 * 全部 8 处纯 32-bit Thumb-2 BL Hook（0 Inline Hook，开关 OFF 时 0/8 驻留）：
 *   1) 0x065C14B8 (BL 0x065C8DB4): LiveView / 视频倍率 ([r4+#0x20C] & Q16 [r4+#0x114])
 *   2) 0x0653D744 (BL 0x065C8DB4): 第二裁切框（精准屏蔽拍照调用者 0x067991D0/0x067992B2，仅放行取景）
 *   3) 0x06530488 (BL 0x065C8DB4): 照片共用倍率 ([r4+#0x620])
 *   4) 0x06525B0A (BL 0x065C8DB4): AF / 测光 ExZoom 坐标缩放
 *   5) 0x067425A6 (BL 0x067422B2): JPEG 描述符构建 (单拍纯 JPEG 路径)
 *   6) 0x06743044 (BL 0x067422B2): JPEG 描述符构建 (RAW+JPEG 孪生路径)
 *   7) 0x07804CB6 (BL 0x078047EE): 07_postboot3 EXIF 标签头识别 (定位 0xA405)
 *   8) 0x07804CE4 (BL 0x078045E2): 07_postboot3 EXIF 0xA405 (35mm 等效焦距) 序列化写入
 */
#include <stddef.h>
#include <stdint.h>
#include "s5_plugin_abi.h"

#define FOURCC_HZOM                 0x4D4F5A48u /* "HZOM" */

/* ========================= 反汇编 + 实机核验的 V2.90 固件地址 ========================= */
#define VA_BL_EXTELE_LV_RATIO       0x065C14B8u /* LiveView / 视频倍率 */
#define VA_BL_EXTELE_STILL_BOX2     0x0653D744u /* 0x0653D6E0 第二裁切框 (取景放行 / 拍照屏蔽防 r²) */
#define VA_BL_EXTELE_STILL_SHARED   0x06530488u /* 照片共用倍率 [r4+#0x620] */
#define VA_BL_EXTELE_AF_SCALE       0x06525B0Au /* AF / 测光 ExZoom 坐标缩放 */

/* 0x0653D6E0 的两处静态拍照调用返回地址 (BL 0x0653D6E0 下一条指令地址，去 Thumb 最低位) */
#define VA_STILL_BOX2_RET_1         0x067991D0u /* 0x067991CC + 4 */
#define VA_STILL_BOX2_RET_2         0x067992B2u /* 0x067992AE + 4 */

#define VA_BL_JPEG_DESC_SINGLE      0x067425A6u /* JPEG 描述符 (单拍主路径) */
#define VA_BL_JPEG_DESC_ALT         0x06743044u /* JPEG 描述符 (RAW+JPEG 孪生路径) */

/* 07_postboot3.bin EXIF 0xA405 (FocalLengthIn35mmFilm) 序列化 BL 位点 (0x07804C96 内) */
#define VA_BL_EXIF_35MM_HDR         0x07804CB6u /* BL 0x078047EE(dst, tag_entry, endian) */
#define VA_BL_EXIF_35MM_VAL         0x07804CE4u /* BL 0x078045E2(dst, src, type, count, endian) */
#define EXIF_TAG_FOCAL_35MM         0xA405u

/* 实时镜头与机身状态 DRAM 地址 (0x06512B92 / 0x0665EEA0 反汇编核验) */
#define VA_MASTER_LENS_BASE         0x090C5D30u
#define VA_LENS_FOCAL_ALT_PTR       (VA_MASTER_LENS_BASE + 0x4E4u) /* 备选实时焦距对象指针 (+0x06, 0.1mm) */
#define VA_LENS_FOCAL_X10_U16       (VA_MASTER_LENS_BASE + 0x4EEu) /* 特殊分支焦距 (0.1 mm) */
#define VA_LENS_FOCAL_MAX_U16       (VA_MASTER_LENS_BASE + 0xA80u) /* 镜头长焦端 (mm，实机验证 105) */
#define VA_LENS_FOCAL_MIN_U16       (VA_MASTER_LENS_BASE + 0xA82u) /* 镜头广角端 (mm，实机验证 24) */
#define VA_LENS_LIVE_OBJ_BASE       0x08E21ED8u                    /* 0x0665EEA8 r8: +0x04->+0x0E (0.1mm), +0x50->+0x10 (mm) */
#define VA_OSD_MOVIE_REC_U8         0x0B3939D8u                    /* 1 = 正在录像 */

/* ========================= 常量与模式定义 ========================= */
#define HZ_Q10_ONE                  1024u       /* 1.00x (Q10) */
#define HZ_Q10_MAX                  3072u       /* 3.00x 实机已验证安全上限 (1968x1312) */
#define HZ_PCT_MIN                  100         /* 1.00x */
#define HZ_PCT_MAX                  300         /* 3.00x */
#define HZ_PCT_STEP                 5           /* 拨轮单格步进 0.05x */

#define HZ_MODE_OFF                 0
#define HZ_MODE_HYBRID              1           /* 混合变焦：广角至长焦全程线性联动 */
#define HZ_MODE_CROP                2           /* 裁切变焦：手动无级裁切 (1.00x..3.00x) */
#define HZ_MODE_COUNT               3u

#define HZ_CROP_TRUE_PIXEL          0           /* 原生裁切像素 (3:2 按 48*u x 32*u 对齐，零插值) */
#define HZ_CROP_RATIO_ONLY          1           /* 仅传 Q10 倍率，保持原目标输出尺寸 */
#define HZ_CROP_STYLE_COUNT         2u

/* 快捷键预设 (默认 Fn2 前键，天然避开 lut17 默认的 [•] 对焦点键) */
enum {
    HZ_KEY_FN2     = 0, /* 前置 Fn2 键 (S5_KEY_ID_FN2) */
    HZ_KEY_FN1_DEL = 1, /* 机背 Fn1/删除返回键 (S5_KEY_ID_DELETE) */
    HZ_KEY_LENS_FN = 2, /* 镜头侧 Fn 键 (S5_KEY_ID_LENS_FN) */
    HZ_KEY_DISP    = 3, /* DISP 键 (S5_KEY_ID_DISP) */
    HZ_KEY_OFF     = 4, /* 关闭快捷键 */
    HZ_KEY_COUNT   = 5,
};

#define HZ_EXTELE_BL_COUNT          4u
#define HZ_JPEG_BL_COUNT            2u

/* HUD 配色 (对齐 Luminol / dualiso.c 视觉规范) */
#define RGBA_PILL_BG                0x060A0E90u
#define RGBA_PILL_BG_ARMED          0x2A1A02D8u
#define RGBA_PILL_BD                0xA6B8CC66u
#define RGBA_AMBER                  0xF0AD14FFu
#define RGBA_CYAN                   0x33E6F2FFu

/* 原厂函数签名 (严格对照 03_program.bin & 07_postboot3.bin 反汇编调用约定) */
typedef uint32_t (*fn_calc_ratio_t)(const void *arg);
typedef void (*fn_jpeg_desc_t)(uint32_t size_code, uint32_t arg1,
                               uint32_t ratio_q10, uint32_t arg3,
                               void *out_desc);
typedef uint32_t (*fn_exif_hdr_t)(void *dst, const void *tag_entry, uint32_t endian);
typedef uint32_t (*fn_exif_val_t)(void *dst, const void *src, uint32_t type,
                                  uint32_t count, uint32_t endian);

/* ========================= 紧凑静态状态 (.bss < 256 B) ========================= */
static const S5CoreApi *s_api               = 0;
static volatile uint8_t s_deinited          = 0u;
static volatile uint8_t s_hooks_quiesce     = 0u;
static uint8_t          s_has_key_api       = 0u;
static uint8_t          s_has_action_api    = 0u;
static uint8_t          s_hooks_installed   = 0u;
static volatile uint8_t s_dial_armed        = 0u; /* 1 = 已按下快捷键进入单手拨轮调倍态 */

/* 配置项（总开关 s_mode 故意不设 S5_UI_FLAG_PERSIST，开机强制安全 OFF） */
static int32_t          s_mode              = HZ_MODE_OFF;
static int32_t          s_target_pct        = 150;
static int32_t          s_hotkey_preset     = HZ_KEY_FN2;
static int32_t          s_crop_style        = HZ_CROP_TRUE_PIXEL;
static int32_t          s_rec_lock          = 1;
static int32_t          s_hud_enable        = 1;

/* 运行时计算态与实机遥测 (volatile 保障跨任务可见性) */
static volatile uint32_t s_active_q10       = HZ_Q10_ONE;
static volatile uint32_t s_last_cap_q10     = HZ_Q10_ONE; /* 快门瞬间锁存倍率，供 EXIF 0xA405 使用 */
static volatile uint16_t s_last_cap_fx10    = 0u;         /* 快门瞬间锁存物理焦距 (0.1mm) */
static volatile uint8_t  s_exif_a405_armed  = 0u;         /* 1 = 当前 EXIF 序列化正在写 0xA405 */
static volatile uint16_t s_last_focal_x10   = 0u;
static volatile uint16_t s_last_fmin        = 0u;
static volatile uint16_t s_last_fmax        = 0u;
static volatile uint32_t s_lv_hits          = 0u;
static volatile uint32_t s_jpeg_hits        = 0u;
static volatile uint16_t s_last_jpeg_w      = 0u;
static volatile uint16_t s_last_jpeg_h      = 0u;

/* 持久化 Hook 句柄与 next_fn 槽位 (严格 static 全局变量，严禁放栈上) */
static S5HookId         s_hook_ex_ids[HZ_EXTELE_BL_COUNT];
static void            *s_next_ex_fn[HZ_EXTELE_BL_COUNT];
static S5HookId         s_hook_jpeg_ids[HZ_JPEG_BL_COUNT];
static void            *s_next_jpeg_fn[HZ_JPEG_BL_COUNT];
static S5HookId         s_hook_exif_hdr_id  = S5_HOOK_INVALID_ID;
static S5HookId         s_hook_exif_val_id  = S5_HOOK_INVALID_ID;
static void            *s_next_exif_hdr     = 0;
static void            *s_next_exif_val     = 0;

static S5UiHandle       s_hud_handle        = S5_UI_INVALID_HANDLE;
static S5KeyHandle      s_act_toggle_h      = S5_KEY_INVALID_HANDLE;
static S5KeyHandle      s_key_toggle_fb_h   = S5_KEY_INVALID_HANDLE;
static S5KeyHandle      s_key_dial_l        = S5_KEY_INVALID_HANDLE;
static S5KeyHandle      s_key_dial_r        = S5_KEY_INVALID_HANDLE;
static S5KeyHandle      s_key_reset_center  = S5_KEY_INVALID_HANDLE;

static const uint32_t HZ_EXTELE_BL_SITES[HZ_EXTELE_BL_COUNT] = {
    VA_BL_EXTELE_LV_RATIO,
    VA_BL_EXTELE_STILL_BOX2,
    VA_BL_EXTELE_STILL_SHARED,
    VA_BL_EXTELE_AF_SCALE,
};

static const uint32_t HZ_JPEG_BL_SITES[HZ_JPEG_BL_COUNT] = {
    VA_BL_JPEG_DESC_SINGLE,
    VA_BL_JPEG_DESC_ALT,
};

static const char *const HZ_MODE_LABELS[HZ_MODE_COUNT] = {
    "关闭 (原厂)", "混合变焦 (Hybrid)", "裁切变焦 (Crop)",
};

static const char *const HZ_CROP_LABELS[HZ_CROP_STYLE_COUNT] = {
    "原生裁切 (48x32)", "仅倍率 (原尺寸)",
};

static const char *const HZ_KEY_LABELS[HZ_KEY_COUNT] = {
    "Fn2(前键)", "Fn1(删除键)", "镜头Fn键", "DISP键", "关闭",
};

/* ========================= 零外部依赖辅助函数 (纯整数 / static) ========================= */

static inline uint8_t hz_rd8(uint32_t va) {
    return *(const volatile uint8_t *)(uintptr_t)va;
}

static inline uint16_t hz_rd16(uint32_t va) {
    return *(const volatile uint16_t *)(uintptr_t)va;
}

static inline uint32_t hz_rd32(uint32_t va) {
    return *(const volatile uint32_t *)(uintptr_t)va;
}

static inline void hz_wr16(uint32_t va, uint16_t v) {
    *(volatile uint16_t *)(uintptr_t)va = v;
}

static inline int hz_is_valid_dram_ptr(uint32_t p) {
    if ((p & 3u) != 0u) return 0;
    uint32_t low = p & 0x7FFFFFFFu;
    return (low >= 0x06000000u && low < 0x3FF00000u) ? 1 : 0;
}

static void hz_append_str(char *dst, uint32_t *pos, uint32_t cap, const char *src) {
    if (!dst || !pos || !src || cap == 0u || *pos >= cap) return;
    while (*src && (*pos + 1u) < cap) {
        dst[*pos] = *src++;
        (*pos)++;
    }
    dst[*pos] = '\0';
}

static void hz_append_u32(char *dst, uint32_t *pos, uint32_t cap, uint32_t v) {
    char tmp[12];
    uint32_t n = 0u;
    if (!dst || !pos || cap == 0u || *pos >= cap) return;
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

static void hz_append_q10_x(char *dst, uint32_t *pos, uint32_t cap, uint32_t q10) {
    uint32_t x100 = (q10 * 100u + 512u) >> 10;
    uint32_t ip = x100 / 100u;
    uint32_t fp = x100 % 100u;
    hz_append_u32(dst, pos, cap, ip);
    hz_append_str(dst, pos, cap, ".");
    if (fp < 10u) hz_append_str(dst, pos, cap, "0");
    hz_append_u32(dst, pos, cap, fp);
    hz_append_str(dst, pos, cap, "x");
}

static uint32_t hz_pct_to_q10(int32_t pct) {
    if (pct <= HZ_PCT_MIN) return HZ_Q10_ONE;
    if (pct >= HZ_PCT_MAX) return HZ_Q10_MAX;
    uint32_t q10 = ((uint32_t)pct * HZ_Q10_ONE + 50u) / 100u;
    if (q10 < HZ_Q10_ONE) q10 = HZ_Q10_ONE;
    if (q10 > HZ_Q10_MAX) q10 = HZ_Q10_MAX;
    return q10;
}

static uint32_t hz_preset_to_key_id(int32_t preset) {
    if (preset == HZ_KEY_FN2)     return S5_KEY_ID_FN2;
    if (preset == HZ_KEY_FN1_DEL) return S5_KEY_ID_DELETE;
    if (preset == HZ_KEY_LENS_FN) return S5_KEY_ID_LENS_FN;
    if (preset == HZ_KEY_DISP)    return S5_KEY_ID_DISP;
    return 0u;
}

/* ========================= 4 路安全实时镜头焦距读取 (对齐 0x0665EEA0) ========================= */

static void hz_read_lens_telemetry(uint16_t *out_fx10, uint16_t *out_fmin, uint16_t *out_fmax) {
    uint16_t fmax = hz_rd16(VA_LENS_FOCAL_MAX_U16);
    uint16_t fmin = hz_rd16(VA_LENS_FOCAL_MIN_U16);
    uint16_t fx10 = 0u;

    /* 路径 1 (0x0665EF20 正常取景主分支): *(0x08E21ED8 + 0x04) -> [+0x0E] (0.1 mm) */
    uint32_t p_live = hz_rd32(VA_LENS_LIVE_OBJ_BASE + 4u);
    if (hz_is_valid_dram_ptr(p_live)) {
        uint16_t v = hz_rd16(p_live + 0x0Eu);
        if (v >= 50u && v <= 20000u) {
            fx10 = v;
        }
        if (fmin == 0u || fmax == 0u) {
            uint16_t pmin = hz_rd16(p_live + 0x0Au);
            uint16_t pmax = hz_rd16(p_live + 0x0Cu);
            if (pmin > 0u && pmax >= pmin && pmax <= 2000u) {
                fmin = pmin;
                fmax = pmax;
            }
        }
    }

    /* 路径 2 (0x0665EF06 备选对象指针): *(0x090C5D30 + 0x4E4) -> [+0x06] (0.1 mm) */
    if (fx10 == 0u) {
        uint32_t p_alt = hz_rd32(VA_LENS_FOCAL_ALT_PTR);
        if (hz_is_valid_dram_ptr(p_alt)) {
            uint16_t v = hz_rd16(p_alt + 0x06u);
            if (v >= 50u && v <= 20000u) fx10 = v;
        }
    }

    /* 路径 3 (0x0665EEF2 兼容字段): 0x090C5D30 + 0x4EE (0.1 mm) */
    if (fx10 == 0u) {
        uint16_t v = hz_rd16(VA_LENS_FOCAL_X10_U16);
        if (v >= 50u && v <= 20000u) fx10 = v;
    }

    /* 路径 4 (0x0665EEC4 整毫米分支): *(0x08E21ED8 + 0x50) -> [+0x10] (mm -> 0.1 mm) */
    if (fx10 == 0u) {
        uint32_t p_mm = hz_rd32(VA_LENS_LIVE_OBJ_BASE + 0x50u);
        if (hz_is_valid_dram_ptr(p_mm)) {
            uint16_t v_mm = hz_rd16(p_mm + 0x10u);
            if (v_mm >= 5u && v_mm <= 2000u) fx10 = (uint16_t)(v_mm * 10u);
        }
    }

    *out_fx10 = fx10;
    *out_fmin = fmin;
    *out_fmax = fmax;
}

/* ========================= 核心倍率计算引擎 (纯整数 Q10) ========================= */

static uint32_t hz_compute_target_q10(void) {
    int32_t mode = s_mode;
    if (mode == HZ_MODE_OFF) {
        s_active_q10 = HZ_Q10_ONE;
        return HZ_Q10_ONE;
    }

    if (s_rec_lock && hz_rd8(VA_OSD_MOVIE_REC_U8) != 0u) {
        uint32_t held = s_active_q10;
        if (held < HZ_Q10_ONE) held = HZ_Q10_ONE;
        if (held > HZ_Q10_MAX) held = HZ_Q10_MAX;
        return held;
    }

    uint16_t focal_x10 = 0u, fmin = 0u, fmax = 0u;
    hz_read_lens_telemetry(&focal_x10, &fmin, &fmax);
    s_last_focal_x10 = focal_x10;
    s_last_fmin      = fmin;
    s_last_fmax      = fmax;

    uint32_t max_q10 = hz_pct_to_q10(s_target_pct);
    uint32_t q10 = HZ_Q10_ONE;

    if (mode == HZ_MODE_CROP) {
        q10 = max_q10;
    } else if (mode == HZ_MODE_HYBRID) {
        /* S5M2 混合变焦：从广角端 fmin 到长焦端 fmax 全程线性平滑联动，零拐点突变 */
        if (fmin > 0u && fmax > fmin && fmax <= 2000u && focal_x10 > 0u) {
            uint32_t fmin_x10 = (uint32_t)fmin * 10u;
            uint32_t fmax_x10 = (uint32_t)fmax * 10u;
            uint32_t span     = fmax_x10 - fmin_x10;
            uint32_t f_cur    = (uint32_t)focal_x10;
            if (f_cur <= fmin_x10) {
                q10 = HZ_Q10_ONE;
            } else if (f_cur >= fmax_x10) {
                q10 = max_q10;
            } else if (span > 0u) {
                uint32_t num = (max_q10 - HZ_Q10_ONE) * (f_cur - fmin_x10);
                q10 = HZ_Q10_ONE + (num / span);
            }
        } else {
            q10 = HZ_Q10_ONE;
        }
    }

    if (q10 < HZ_Q10_ONE) q10 = HZ_Q10_ONE;
    if (q10 > HZ_Q10_MAX) q10 = HZ_Q10_MAX;
    s_active_q10 = q10;
    return q10;
}

/* ========================= 6 处 32-bit BL Hook 回调 (0 Inline Hook) ========================= */

static uint32_t hz_ex_ratio_dispatch(uint32_t idx, const void *arg) {
    fn_calc_ratio_t orig = (fn_calc_ratio_t)s_next_ex_fn[idx];
    uint32_t stock = orig ? orig(arg) : HZ_Q10_ONE;
    if (s_deinited || s_hooks_quiesce || s_mode == HZ_MODE_OFF) {
        return stock;
    }
    if (idx == 0u) s_lv_hits++;
    uint32_t target = hz_compute_target_q10();
    return (target > stock) ? target : stock;
}

static uint32_t hz_hook_ex_lv(const void *arg)     { return hz_ex_ratio_dispatch(0u, arg); }
static uint32_t hz_hook_ex_box2(const void *arg) {
    /* 0x0653D6E0 栈帧布局：push {r4, r5, r6, lr}; sub sp, #56; arg = sp + 44 -> saved lr 位于 arg + 24。
     * 静态拍照路径 (0x067991CC / 0x067992AE) 已由 0x067425A6/0x06743044 精准完成 1 次裁切，
     * 此处仅对取景/视频调用者放行 eff_q10，拍照调用者透传原厂 1.00x，彻底消除 r² 叠加！ */
    if (arg) {
        uint32_t arg_va = (uint32_t)(uintptr_t)arg;
        if (hz_is_valid_dram_ptr(arg_va)) {
            uint32_t caller_lr = hz_rd32(arg_va + 24u) & ~1u;
            if (caller_lr == VA_STILL_BOX2_RET_1 || caller_lr == VA_STILL_BOX2_RET_2) {
                fn_calc_ratio_t orig = (fn_calc_ratio_t)s_next_ex_fn[1u];
                return orig ? orig(arg) : HZ_Q10_ONE;
            }
        }
    }
    return hz_ex_ratio_dispatch(1u, arg);
}
static uint32_t hz_hook_ex_shared(const void *arg) { return hz_ex_ratio_dispatch(2u, arg); }
static uint32_t hz_hook_ex_af(const void *arg)     { return hz_ex_ratio_dispatch(3u, arg); }

static void *const HZ_EXTELE_CALLBACKS[HZ_EXTELE_BL_COUNT] = {
    (void *)hz_hook_ex_lv,
    (void *)hz_hook_ex_box2,
    (void *)hz_hook_ex_shared,
    (void *)hz_hook_ex_af,
};

/* 0x067425A6 & 0x06743044 -> BL 0x067422B2(size_code, arg1, ratio_q10, arg3, out_desc)
 *
 * 反汇编 (0x06741B64 + 0x067422B2 + 0x067448AA) 核验 out_desc (20 B) 完整布局：
 *   +0x00 (u16): out_w  (目标 JPEG 编码宽度，来自 0x06741B64 低 16 位)
 *   +0x02 (u16): out_h  (目标 JPEG 编码高度，来自 0x06741B64 高 16 位)
 *   +0x04 (u16): crop_w (裁切输出宽度，与 out_w 一致)
 *   +0x06 (u16): crop_h (裁切输出高度，与 out_h 一致)
 *   +0x08 (u16): virt_w = (crop_w * ratio_q10) >> 10
 *   +0x0A (u16): virt_h = (crop_h * ratio_q10) >> 10
 *   +0x0C (u32): arg1
 *   +0x10 (u32): ratio_q10
 */
static void hz_jpeg_desc_dispatch(uint32_t idx, uint32_t size_code, uint32_t arg1,
                                  uint32_t ratio_q10, uint32_t arg3,
                                  void *out_desc) {
    fn_jpeg_desc_t orig = (fn_jpeg_desc_t)s_next_jpeg_fn[idx];
    if (!orig) return;

    if (s_deinited || s_hooks_quiesce || s_mode == HZ_MODE_OFF) {
        orig(size_code, arg1, ratio_q10, arg3, out_desc);
        return;
    }

    uint32_t target = hz_compute_target_q10();
    uint32_t eff_q10 = (target > ratio_q10) ? target : ratio_q10;
    s_last_cap_q10  = eff_q10;
    s_last_cap_fx10 = s_last_focal_x10;
    if (eff_q10 <= HZ_Q10_ONE) {
        orig(size_code, arg1, ratio_q10, arg3, out_desc);
        return;
    }

    orig(size_code, arg1, eff_q10, arg3, out_desc);
    s_jpeg_hits++;

    if (!out_desc) return;
    uint32_t base = (uint32_t)(uintptr_t)out_desc;
    uint16_t orig_w = hz_rd16(base + 4u);
    uint16_t orig_h = hz_rd16(base + 6u);

    if (s_crop_style == HZ_CROP_TRUE_PIXEL &&
        orig_w >= 4000u && orig_w <= 6000u &&
        ((uint32_t)orig_w * 2u == (uint32_t)orig_h * 3u)) {
        uint32_t units = (125u * HZ_Q10_ONE) / eff_q10;
        if (units > 125u) units = 125u;
        if (units < 41u)  units = 41u;
        uint16_t new_w = (uint16_t)(48u * units);
        uint16_t new_h = (uint16_t)(32u * units);
        uint16_t sc_w  = (uint16_t)((((uint32_t)new_w * eff_q10) >> 10) & 0xFFFEu);
        uint16_t sc_h  = (uint16_t)((((uint32_t)new_h * eff_q10) >> 10) & 0xFFFEu);
        /* 关键修复：同步更新 +0x00/+0x02、+0x04/+0x06 与 +0x08/+0x0A 三对宽高 */
        hz_wr16(base + 0u, new_w);
        hz_wr16(base + 2u, new_h);
        hz_wr16(base + 4u, new_w);
        hz_wr16(base + 6u, new_h);
        hz_wr16(base + 8u, sc_w);
        hz_wr16(base + 10u, sc_h);
        s_last_jpeg_w = new_w;
        s_last_jpeg_h = new_h;
    } else {
        s_last_jpeg_w = orig_w;
        s_last_jpeg_h = orig_h;
    }
}

static void hz_hook_jpeg_single(uint32_t sc, uint32_t a1, uint32_t q10, uint32_t a3, void *od) {
    hz_jpeg_desc_dispatch(0u, sc, a1, q10, a3, od);
}

static void hz_hook_jpeg_alt(uint32_t sc, uint32_t a1, uint32_t q10, uint32_t a3, void *od) {
    hz_jpeg_desc_dispatch(1u, sc, a1, q10, a3, od);
}

static void *const HZ_JPEG_CALLBACKS[HZ_JPEG_BL_COUNT] = {
    (void *)hz_hook_jpeg_single,
    (void *)hz_hook_jpeg_alt,
};

/* ========================= EXIF 0xA405 (35mm 等效焦距) 写入钩子 ========================= */

static uint32_t hz_hook_exif_35mm_hdr(void *dst, const void *tag_entry, uint32_t endian) {
    uint16_t tag_id = tag_entry ? hz_rd16((uint32_t)(uintptr_t)tag_entry) : 0u;
    s_exif_a405_armed = (tag_id == EXIF_TAG_FOCAL_35MM) ? 1u : 0u;
    fn_exif_hdr_t orig = (fn_exif_hdr_t)s_next_exif_hdr;
    return orig ? orig(dst, tag_entry, endian) : 0u;
}

static uint32_t hz_hook_exif_35mm_val(void *dst, const void *src, uint32_t type,
                                      uint32_t count, uint32_t endian) {
    uint8_t is_a405 = s_exif_a405_armed;
    s_exif_a405_armed = 0u;
    fn_exif_val_t orig = (fn_exif_val_t)s_next_exif_val;
    if (!orig) return 0u;

    if (is_a405 && !s_deinited && !s_hooks_quiesce && s_mode != HZ_MODE_OFF &&
        src && type == 3u && count == 1u) {
        uint32_t q10 = s_last_cap_q10;
        if (q10 <= HZ_Q10_ONE) q10 = hz_compute_target_q10();
        if (q10 > HZ_Q10_ONE) {
            uint16_t orig_mm = hz_rd16((uint32_t)(uintptr_t)src);
            uint32_t fx10 = (uint32_t)s_last_cap_fx10;
            if (fx10 == 0u) fx10 = (uint32_t)s_last_focal_x10;
            uint32_t eq_mm = 0u;
            if (orig_mm > 0u) {
                uint32_t phys_mm = (fx10 + 5u) / 10u;
                int32_t diff = (int32_t)orig_mm - (int32_t)phys_mm;
                if (fx10 > 0u && diff >= -1 && diff <= 1) {
                    /* 全画幅 1:1 场景使用 0.1mm 精度乘法避免二次舍入误差 */
                    eq_mm = (fx10 * q10 + 5120u) / 10240u;
                } else {
                    /* 保留原厂 APS-C 1.5x 等效系数再乘以当前裁切倍率 */
                    eq_mm = ((uint32_t)orig_mm * q10 + 512u) >> 10;
                }
            } else if (fx10 > 0u) {
                eq_mm = (fx10 * q10 + 5120u) / 10240u;
            }
            if (eq_mm > 0u) {
                if (eq_mm > 65535u) eq_mm = 65535u;
                uint16_t eq_u16 = (uint16_t)eq_mm;
                return orig(dst, &eq_u16, type, count, endian);
            }
        }
    }
    return orig(dst, src, type, count, endian);
}

/* ========================= Hook 挂载与按需安全卸载 ========================= */

static void hz_set_dial_armed(uint8_t armed) {
    if (s_mode == HZ_MODE_OFF) armed = 0u;
    s_dial_armed = armed ? 1u : 0u;
    if (s_api && s_has_key_api && s_api->key_set_active) {
        int en = s_dial_armed ? 1 : 0;
        if (s_key_dial_l != S5_KEY_INVALID_HANDLE)       (void)s_api->key_set_active(s_key_dial_l, en);
        if (s_key_dial_r != S5_KEY_INVALID_HANDLE)       (void)s_api->key_set_active(s_key_dial_r, en);
        if (s_key_reset_center != S5_KEY_INVALID_HANDLE) (void)s_api->key_set_active(s_key_reset_center, en);
    }
}

static void hz_uninstall_all_hooks(void) {
    if (!s_api) return;
    s_hooks_quiesce = 1u;
    s_exif_a405_armed = 0u;
    __asm__ volatile("dmb sy" ::: "memory");

    for (uint32_t i = 0u; i < HZ_EXTELE_BL_COUNT; ++i) {
        if (s_hook_ex_ids[i] != S5_HOOK_INVALID_ID) {
            (void)s_api->hook_remove(s_hook_ex_ids[i]);
            s_hook_ex_ids[i] = S5_HOOK_INVALID_ID;
            s_next_ex_fn[i]  = 0;
        }
    }
    for (uint32_t i = 0u; i < HZ_JPEG_BL_COUNT; ++i) {
        if (s_hook_jpeg_ids[i] != S5_HOOK_INVALID_ID) {
            (void)s_api->hook_remove(s_hook_jpeg_ids[i]);
            s_hook_jpeg_ids[i] = S5_HOOK_INVALID_ID;
            s_next_jpeg_fn[i]  = 0;
        }
    }
    if (s_hook_exif_hdr_id != S5_HOOK_INVALID_ID) {
        (void)s_api->hook_remove(s_hook_exif_hdr_id);
        s_hook_exif_hdr_id = S5_HOOK_INVALID_ID;
        s_next_exif_hdr    = 0;
    }
    if (s_hook_exif_val_id != S5_HOOK_INVALID_ID) {
        (void)s_api->hook_remove(s_hook_exif_val_id);
        s_hook_exif_val_id = S5_HOOK_INVALID_ID;
        s_next_exif_val    = 0;
    }

    s_hooks_installed = 0u;
    s_hooks_quiesce   = 0u;
    __asm__ volatile("dmb sy" ::: "memory");
}

static int hz_install_hooks(void) {
    if (!s_api) return -1;
    if (s_hooks_installed) return 0;

    for (uint32_t i = 0u; i < HZ_EXTELE_BL_COUNT; ++i) {
        int rc = s_api->hook_bl(HZ_EXTELE_BL_SITES[i],
                                HZ_EXTELE_CALLBACKS[i],
                                &s_hook_ex_ids[i],
                                &s_next_ex_fn[i]);
        if (rc != 0 || s_hook_ex_ids[i] == S5_HOOK_INVALID_ID) {
            hz_uninstall_all_hooks();
            return -2;
        }
    }
    for (uint32_t i = 0u; i < HZ_JPEG_BL_COUNT; ++i) {
        int rc = s_api->hook_bl(HZ_JPEG_BL_SITES[i],
                                HZ_JPEG_CALLBACKS[i],
                                &s_hook_jpeg_ids[i],
                                &s_next_jpeg_fn[i]);
        if (rc != 0 || s_hook_jpeg_ids[i] == S5_HOOK_INVALID_ID) {
            hz_uninstall_all_hooks();
            return -3;
        }
    }
    /* EXIF 0xA405 钩子在 07_postboot3.bin 中按指纹安全挂载（即使不支持也不阻塞主变焦功能） */
    if (s_api->hook_bl(VA_BL_EXIF_35MM_HDR, (void *)hz_hook_exif_35mm_hdr,
                       &s_hook_exif_hdr_id, &s_next_exif_hdr) == 0 &&
        s_hook_exif_hdr_id != S5_HOOK_INVALID_ID) {
        if (s_api->hook_bl(VA_BL_EXIF_35MM_VAL, (void *)hz_hook_exif_35mm_val,
                           &s_hook_exif_val_id, &s_next_exif_val) != 0 ||
            s_hook_exif_val_id == S5_HOOK_INVALID_ID) {
            (void)s_api->hook_remove(s_hook_exif_hdr_id);
            s_hook_exif_hdr_id = S5_HOOK_INVALID_ID;
            s_next_exif_hdr    = 0;
        }
    }

    s_hooks_installed = 1u;
    return 0;
}

static void hz_sync_state(void) {
    if (s_mode == HZ_MODE_OFF) {
        s_active_q10   = HZ_Q10_ONE;
        s_last_cap_q10 = HZ_Q10_ONE;
        hz_set_dial_armed(0u);
        hz_uninstall_all_hooks();
        if (s_api && s_hud_handle != S5_UI_INVALID_HANDLE) {
            (void)s_api->ui_set_hud_visible(s_hud_handle, 0);
        }
        return;
    }
    if (!s_hooks_installed) {
        if (hz_install_hooks() != 0) {
            s_mode = HZ_MODE_OFF;
            s_active_q10 = HZ_Q10_ONE;
            hz_set_dial_armed(0u);
            return;
        }
    }
    (void)hz_compute_target_q10();
    if (s_api && s_hud_handle != S5_UI_INVALID_HANDLE) {
        (void)s_api->ui_set_hud_visible(s_hud_handle, (s_hud_enable || s_dial_armed) ? 1 : 0);
    }
}

/* ========================= 按下切换调倍态 + 一键归 1.00x + 自定义快捷键 ========================= */

static void hz_reset_to_1x(void) {
    if (s_rec_lock && hz_rd8(VA_OSD_MOVIE_REC_U8) != 0u) return;
    s_target_pct = HZ_PCT_MIN;
    (void)hz_compute_target_q10();
    hz_set_dial_armed(0u);
    if (s_api) {
        if (s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
        if (s_hud_handle != S5_UI_INVALID_HANDLE) {
            (void)s_api->ui_set_hud_visible(s_hud_handle, (s_hud_enable && s_mode != HZ_MODE_OFF) ? 1 : 0);
        }
    }
}

static int hz_on_toggle_armed_action(void *ctx, const S5KeyEvent *ev) {
    (void)ctx;
    if (s_deinited || s_mode == HZ_MODE_OFF) return S5_KEY_PASS;
    if (s_api && s_api->ui_is_open && s_api->ui_is_open()) return S5_KEY_PASS;

    /* 通道 A：长按快捷键 (>=500ms) 直接一键归 1.00x 并退出调倍态 */
    if (ev && (ev->ev_flags & S5_KEY_EV_LONG_PRESS) != 0u) {
        hz_reset_to_1x();
        return S5_KEY_CONSUME;
    }
    if (ev && (ev->ev_flags & S5_KEY_EV_PRESS) == 0u) return S5_KEY_CONSUME;

    hz_set_dial_armed(s_dial_armed ? 0u : 1u);
    if (s_api && s_hud_handle != S5_UI_INVALID_HANDLE) {
        (void)s_api->ui_set_hud_visible(s_hud_handle, (s_hud_enable || s_dial_armed) ? 1 : 0);
    }
    return S5_KEY_CONSUME;
}

static int hz_on_toggle_fallback_key(void *ctx, const S5KeyEvent *ev) {
    if (!ev || s_deinited || s_mode == HZ_MODE_OFF) return S5_KEY_PASS;
    uint32_t want = hz_preset_to_key_id(s_hotkey_preset);
    if (want == 0u || ev->key_id != want) return S5_KEY_PASS;
    return hz_on_toggle_armed_action(ctx, ev);
}

static int hz_key_reset_center(void *ctx, const S5KeyEvent *ev) {
    (void)ctx; (void)ev;
    if (s_deinited || !s_dial_armed || s_mode == HZ_MODE_OFF) return S5_KEY_PASS;
    if (s_api && s_api->ui_is_open && s_api->ui_is_open()) {
        hz_set_dial_armed(0u);
        return S5_KEY_PASS;
    }
    /* 通道 B：调倍态下点按 MENU/SET 中键，0.1s 秒回 1.00x 并自动归还拨轮 */
    hz_reset_to_1x();
    return S5_KEY_CONSUME;
}

static int hz_on_dial_step(int32_t delta_pct) {
    if (s_deinited || !s_dial_armed || s_mode == HZ_MODE_OFF) return S5_KEY_PASS;
    if (s_api && s_api->ui_is_open && s_api->ui_is_open()) {
        hz_set_dial_armed(0u);
        return S5_KEY_PASS;
    }
    if (s_rec_lock && hz_rd8(VA_OSD_MOVIE_REC_U8) != 0u) return S5_KEY_CONSUME;

    int32_t next = s_target_pct + delta_pct;
    if (next < HZ_PCT_MIN) next = HZ_PCT_MIN;
    if (next > HZ_PCT_MAX) next = HZ_PCT_MAX;
    if (next != s_target_pct) {
        s_target_pct = next;
        (void)hz_compute_target_q10();
        if (s_api && s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
    }
    return S5_KEY_CONSUME;
}

static int hz_key_dial_left(void *ctx, const S5KeyEvent *ev) {
    (void)ctx; (void)ev;
    return hz_on_dial_step(-HZ_PCT_STEP);
}

static int hz_key_dial_right(void *ctx, const S5KeyEvent *ev) {
    (void)ctx; (void)ev;
    return hz_on_dial_step(HZ_PCT_STEP);
}

static void hz_register_keys(void) {
    if (!s_api || !s_has_key_api || !s_api->key_register) return;

    /* 1. 接入 Luminol 全局按键动作表 (短按切换调倍态 / 长按 500ms 一键归 1.00x) */
    if (s_has_action_api && s_api->key_register_action) {
        static const S5KeyActionSpec act_spec = {
            .plugin_fourcc   = FOURCC_HZOM,
            .action_id       = 1u,
            .long_press_ms   = 500u,
            .label           = "变焦调倍切换",
            .default_key_id  = S5_KEY_ID_FN2,
            .default_hold_id = 0u,
            .scope_mask      = S5_KEY_SCOPE_LIVEVIEW,
            .ev_mask         = S5_KEY_EV_PRESS | S5_KEY_EV_LONG_PRESS,
            .priority        = 55,
            .ctx             = 0,
            .on_action       = hz_on_toggle_armed_action,
        };
        s_act_toggle_h = s_api->key_register_action(&act_spec);
    } else {
        static const S5KeyHookSpec fb_spec = {
            .plugin_fourcc = FOURCC_HZOM,
            .key_id        = S5_KEY_ID_ANY,
            .scope_mask    = S5_KEY_SCOPE_LIVEVIEW,
            .ev_mask       = S5_KEY_EV_PRESS | S5_KEY_EV_LONG_PRESS,
            .priority      = 55,
            .ctx           = 0,
            .on_key        = hz_on_toggle_fallback_key,
            .long_press_ms = 500u,
        };
        s_key_toggle_fb_h = s_api->key_register(&fb_spec);
    }

    /* 2. 后拨轮与 MENU/SET 一键归 1x 回调：平时关闭 (active=0)，仅在 s_dial_armed=1 后接管 */
    static const S5KeyHookSpec b_left = {
        .plugin_fourcc = FOURCC_HZOM,
        .key_id        = S5_KEY_ID_REAR_DIAL_L,
        .scope_mask    = S5_KEY_SCOPE_LIVEVIEW,
        .ev_mask       = S5_KEY_EV_PRESS | S5_KEY_EV_REPEAT,
        .priority      = 60,
        .ctx           = 0,
        .on_key        = hz_key_dial_left,
        .hold_key_id   = 0u,
    };
    static const S5KeyHookSpec b_right = {
        .plugin_fourcc = FOURCC_HZOM,
        .key_id        = S5_KEY_ID_REAR_DIAL_R,
        .scope_mask    = S5_KEY_SCOPE_LIVEVIEW,
        .ev_mask       = S5_KEY_EV_PRESS | S5_KEY_EV_REPEAT,
        .priority      = 60,
        .ctx           = 0,
        .on_key        = hz_key_dial_right,
        .hold_key_id   = 0u,
    };
    static const S5KeyHookSpec b_center = {
        .plugin_fourcc = FOURCC_HZOM,
        .key_id        = S5_KEY_ID_CENTER,
        .scope_mask    = S5_KEY_SCOPE_LIVEVIEW,
        .ev_mask       = S5_KEY_EV_PRESS,
        .priority      = 60,
        .ctx           = 0,
        .on_key        = hz_key_reset_center,
        .hold_key_id   = 0u,
    };
    s_key_dial_l       = s_api->key_register(&b_left);
    s_key_dial_r       = s_api->key_register(&b_right);
    s_key_reset_center = s_api->key_register(&b_center);
    hz_set_dial_armed(0u);
}

/* ========================= OpenVG LiveView HUD 渲染 ========================= */

static void hz_hud_render(void *ctx, int32_t surf_w, int32_t surf_h) {
    (void)ctx;
    if (!s_api || s_deinited || s_mode == HZ_MODE_OFF) return;
    if (s_api->ui_is_open && s_api->ui_is_open()) {
        if (s_dial_armed) hz_set_dial_armed(0u);
        return;
    }
    if (s_has_key_api && s_api->is_live_shooting_view && !s_api->is_live_shooting_view()) {
        if (s_dial_armed) hz_set_dial_armed(0u);
        return;
    }
    if (!s_hud_enable && !s_dial_armed) return;

    uint32_t q10 = hz_compute_target_q10();
    uint32_t f_x10 = (uint32_t)s_last_focal_x10;
    uint32_t eq_mm = 0u;
    if (f_x10 > 0u) {
        eq_mm = ((f_x10 * q10) + 5120u) / 10240u;
    }

    char line[48];
    uint32_t pos = 0u;
    line[0] = '\0';
    hz_append_str(line, &pos, sizeof(line), (s_mode == HZ_MODE_HYBRID) ? "HZ " : "CZ ");
    if (eq_mm > 0u) {
        hz_append_u32(line, &pos, sizeof(line), eq_mm);
        hz_append_str(line, &pos, sizeof(line), "mm ");
    }
    hz_append_q10_x(line, &pos, sizeof(line), q10);
    if (s_dial_armed) {
        hz_append_str(line, &pos, sizeof(line),
                      (s_mode == HZ_MODE_HYBRID) ? " [MAX:" : " [调倍|SET回1x]");
        if (s_mode == HZ_MODE_HYBRID) {
            hz_append_q10_x(line, &pos, sizeof(line), hz_pct_to_q10(s_target_pct));
            hz_append_str(line, &pos, sizeof(line), "|SET回1x]");
        }
    } else if (s_rec_lock && hz_rd8(VA_OSD_MOVIE_REC_U8) != 0u) {
        hz_append_str(line, &pos, sizeof(line), " [LOCK]");
    }

    int32_t tw = s_api->gfx_measure_text ? s_api->gfx_measure_text(1u, line) : 0;
    if (tw < 88) tw = 88;
    int32_t pw = tw + 26;
    int32_t ph = 30;
    int32_t px = (surf_w > pw + 24) ? (surf_w - pw - 24) : 12;
    int32_t py = (surf_h >= 200) ? 58 : 10;

    uint32_t bg_col = s_dial_armed ? RGBA_PILL_BG_ARMED : RGBA_PILL_BG;
    uint32_t bd_col = s_dial_armed ? RGBA_AMBER : RGBA_PILL_BD;
    uint32_t dot_col = (s_dial_armed || q10 > HZ_Q10_ONE) ? RGBA_AMBER : RGBA_CYAN;

    s_api->gfx_fill_rrect(px - 1, py - 1, pw + 2, ph + 2, 15, bd_col);
    s_api->gfx_fill_rrect(px, py, pw, ph, 14, bg_col);
    s_api->gfx_fill_rrect(px + 9, py + 11, 7, 7, 4, dot_col);
    s_api->gfx_draw_text(px + 20, py + 5, 1u,
                         (s_dial_armed || q10 > HZ_Q10_ONE) ? S5_UI_COL_AMBER : S5_UI_COL_WHITE,
                         line);
}

/* ========================= Luminol 中文菜单回调 ========================= */

static int32_t hz_get_i32(void *ctx) {
    return *(int32_t *)ctx;
}

static void hz_set_mode(void *ctx, int32_t v) {
    (void)ctx;
    if (v < 0) v = 0;
    if (v >= (int32_t)HZ_MODE_COUNT) v = (int32_t)(HZ_MODE_COUNT - 1u);
    s_mode = v;
    hz_set_dial_armed(0u);
    hz_sync_state();
    if (s_api && s_api->ui_is_open && s_api->ui_is_open()) s_api->ui_invalidate();
}

static void hz_set_target_pct(void *ctx, int32_t v) {
    (void)ctx;
    if (v < HZ_PCT_MIN) v = HZ_PCT_MIN;
    if (v > HZ_PCT_MAX) v = HZ_PCT_MAX;
    s_target_pct = v;
    (void)hz_compute_target_q10();
    if (s_api && s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
}

static int32_t hz_get_hotkey_preset(void *ctx) {
    (void)ctx;
    if (s_act_toggle_h != S5_KEY_INVALID_HANDLE && s_api && s_has_action_api &&
        s_api->key_action_get_binding) {
        S5KeyBindingInfo bi;
        if (s_api->key_action_get_binding(s_act_toggle_h, &bi) == 0) {
            if (bi.key_id == 0u)                 return HZ_KEY_OFF;
            if (bi.key_id == S5_KEY_ID_FN2)      return HZ_KEY_FN2;
            if (bi.key_id == S5_KEY_ID_DELETE)   return HZ_KEY_FN1_DEL;
            if (bi.key_id == S5_KEY_ID_LENS_FN)  return HZ_KEY_LENS_FN;
            if (bi.key_id == S5_KEY_ID_DISP)     return HZ_KEY_DISP;
        }
    }
    return s_hotkey_preset;
}

static void hz_set_hotkey_preset(void *ctx, int32_t v) {
    (void)ctx;
    if (v < 0) v = 0;
    if (v >= HZ_KEY_COUNT) v = HZ_KEY_OFF;
    s_hotkey_preset = v;
    if (s_hotkey_preset == HZ_KEY_OFF) hz_set_dial_armed(0u);
    if (s_act_toggle_h != S5_KEY_INVALID_HANDLE && s_api && s_has_action_api &&
        s_api->key_action_set_binding) {
        (void)s_api->key_action_set_binding(s_act_toggle_h, hz_preset_to_key_id(v), 0u);
    }
    if (s_api && s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
}

static void hz_fmt_hotkey(void *ctx, char *buf, uint32_t cap) {
    (void)ctx;
    uint32_t pos = 0u;
    if (!buf || cap == 0u) return;
    buf[0] = '\0';

    if (s_act_toggle_h != S5_KEY_INVALID_HANDLE && s_api && s_has_action_api &&
        s_api->key_action_get_binding) {
        S5KeyBindingInfo bi;
        if (s_api->key_action_get_binding(s_act_toggle_h, &bi) == 0) {
            if (bi.key_id == 0u) {
                hz_append_str(buf, &pos, cap, HZ_KEY_LABELS[HZ_KEY_OFF]);
                return;
            }
            if (bi.key_id == S5_KEY_ID_FN2)          hz_append_str(buf, &pos, cap, HZ_KEY_LABELS[HZ_KEY_FN2]);
            else if (bi.key_id == S5_KEY_ID_DELETE)  hz_append_str(buf, &pos, cap, HZ_KEY_LABELS[HZ_KEY_FN1_DEL]);
            else if (bi.key_id == S5_KEY_ID_LENS_FN) hz_append_str(buf, &pos, cap, HZ_KEY_LABELS[HZ_KEY_LENS_FN]);
            else if (bi.key_id == S5_KEY_ID_DISP)    hz_append_str(buf, &pos, cap, HZ_KEY_LABELS[HZ_KEY_DISP]);
            else if (s_api->key_get_desc) {
                const S5KeyDesc *d = s_api->key_get_desc(bi.key_id);
                const char *lbl = (d && d->label && d->label[0]) ? d->label : ((d && d->name) ? d->name : "自定义键");
                hz_append_str(buf, &pos, cap, lbl);
            } else {
                hz_append_str(buf, &pos, cap, "自定义键");
            }
            if (bi.has_conflict) hz_append_str(buf, &pos, cap, "!");
            return;
        }
    }
    uint32_t idx = (s_hotkey_preset >= 0 && s_hotkey_preset < HZ_KEY_COUNT)
        ? (uint32_t)s_hotkey_preset : (uint32_t)HZ_KEY_FN2;
    hz_append_str(buf, &pos, cap, HZ_KEY_LABELS[idx]);
}

static void hz_set_crop_style(void *ctx, int32_t v) {
    (void)ctx;
    s_crop_style = (v == HZ_CROP_RATIO_ONLY) ? HZ_CROP_RATIO_ONLY : HZ_CROP_TRUE_PIXEL;
    if (s_api && s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
}

static void hz_set_rec_lock(void *ctx, int32_t v) {
    (void)ctx;
    s_rec_lock = v ? 1 : 0;
    if (s_api && s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
}

static void hz_set_hud_enable(void *ctx, int32_t v) {
    (void)ctx;
    s_hud_enable = v ? 1 : 0;
    if (s_api) {
        if (s_api->ui_mark_cfg_dirty) s_api->ui_mark_cfg_dirty();
        if (s_hud_handle != S5_UI_INVALID_HANDLE) {
            (void)s_api->ui_set_hud_visible(s_hud_handle,
                                            ((s_hud_enable || s_dial_armed) && s_mode != HZ_MODE_OFF) ? 1 : 0);
        }
    }
}

static void hz_fmt_target_pct(void *ctx, char *buf, uint32_t cap) {
    (void)ctx;
    uint32_t pos = 0u;
    if (!buf || cap == 0u) return;
    buf[0] = '\0';
    hz_append_q10_x(buf, &pos, cap, hz_pct_to_q10(s_target_pct));
}

static void hz_fmt_telemetry(void *ctx, char *buf, uint32_t cap) {
    (void)ctx;
    uint32_t pos = 0u;
    if (!buf || cap == 0u) return;
    buf[0] = '\0';

    uint16_t f_x10 = 0u, fmin = 0u, fmax = 0u;
    hz_read_lens_telemetry(&f_x10, &fmin, &fmax);
    uint32_t q10 = hz_compute_target_q10();

    if (f_x10 > 0u) {
        hz_append_u32(buf, &pos, cap, (uint32_t)((f_x10 + 5u) / 10u));
        hz_append_str(buf, &pos, cap, "mm");
    } else {
        hz_append_str(buf, &pos, cap, "--mm");
    }
    hz_append_str(buf, &pos, cap, " [");
    hz_append_u32(buf, &pos, cap, (uint32_t)fmin);
    hz_append_str(buf, &pos, cap, "-");
    hz_append_u32(buf, &pos, cap, (uint32_t)fmax);
    hz_append_str(buf, &pos, cap, "] ");
    hz_append_q10_x(buf, &pos, cap, q10);
    if (s_last_jpeg_w > 0u) {
        hz_append_str(buf, &pos, cap, " ");
        hz_append_u32(buf, &pos, cap, (uint32_t)s_last_jpeg_w);
        hz_append_str(buf, &pos, cap, "x");
        hz_append_u32(buf, &pos, cap, (uint32_t)s_last_jpeg_h);
    }
}

/* ========================= 插件生命周期 (init / deinit) ========================= */

static void hzoom_deinit(void) {
    s_deinited = 1u;
    hz_set_dial_armed(0u);
    hz_uninstall_all_hooks();
    if (s_api && s_has_action_api && s_api->key_unregister_action &&
        s_act_toggle_h != S5_KEY_INVALID_HANDLE) {
        (void)s_api->key_unregister_action(s_act_toggle_h);
        s_act_toggle_h = S5_KEY_INVALID_HANDLE;
    }
    if (s_api && s_has_key_api && s_api->key_unregister) {
        if (s_key_toggle_fb_h != S5_KEY_INVALID_HANDLE) {
            (void)s_api->key_unregister(s_key_toggle_fb_h);
            s_key_toggle_fb_h = S5_KEY_INVALID_HANDLE;
        }
        if (s_key_dial_l != S5_KEY_INVALID_HANDLE) {
            (void)s_api->key_unregister(s_key_dial_l);
            s_key_dial_l = S5_KEY_INVALID_HANDLE;
        }
        if (s_key_dial_r != S5_KEY_INVALID_HANDLE) {
            (void)s_api->key_unregister(s_key_dial_r);
            s_key_dial_r = S5_KEY_INVALID_HANDLE;
        }
        if (s_key_reset_center != S5_KEY_INVALID_HANDLE) {
            (void)s_api->key_unregister(s_key_reset_center);
            s_key_reset_center = S5_KEY_INVALID_HANDLE;
        }
    }
    if (s_api && s_hud_handle != S5_UI_INVALID_HANDLE) {
        (void)s_api->ui_set_hud_visible(s_hud_handle, 0);
        s_hud_handle = S5_UI_INVALID_HANDLE;
    }
    s_active_q10      = HZ_Q10_ONE;
    s_last_cap_q10    = HZ_Q10_ONE;
    s_exif_a405_armed = 0u;
    s_mode            = HZ_MODE_OFF;
}

__attribute__((section(".text.s5_plugin_init")))
int s5_plugin_init(const S5CoreApi *api) {
    if (!api || api->abi_major != S5_PLUGIN_ABI_MAJOR) return -1;

    s_api             = api;
    s_deinited        = 0u;
    s_hooks_quiesce   = 0u;
    s_hooks_installed = 0u;
    s_dial_armed      = 0u;
    s_mode            = HZ_MODE_OFF; /* 开机强制安全默认关闭 */
    s_target_pct      = 150;
    s_hotkey_preset   = HZ_KEY_FN2;
    s_crop_style      = HZ_CROP_TRUE_PIXEL;
    s_rec_lock        = 1;
    s_hud_enable      = 1;
    s_active_q10       = HZ_Q10_ONE;
    s_last_cap_q10     = HZ_Q10_ONE;
    s_last_cap_fx10    = 0u;
    s_exif_a405_armed  = 0u;
    s_lv_hits          = 0u;
    s_jpeg_hits        = 0u;
    s_last_jpeg_w      = 0u;
    s_last_jpeg_h      = 0u;
    s_hud_handle       = S5_UI_INVALID_HANDLE;
    s_act_toggle_h     = S5_KEY_INVALID_HANDLE;
    s_key_toggle_fb_h  = S5_KEY_INVALID_HANDLE;
    s_key_dial_l       = S5_KEY_INVALID_HANDLE;
    s_key_dial_r       = S5_KEY_INVALID_HANDLE;
    s_key_reset_center = S5_KEY_INVALID_HANDLE;
    s_hook_exif_hdr_id = S5_HOOK_INVALID_ID;
    s_hook_exif_val_id = S5_HOOK_INVALID_ID;
    s_next_exif_hdr    = 0;
    s_next_exif_val    = 0;

    for (uint32_t i = 0u; i < HZ_EXTELE_BL_COUNT; ++i) {
        s_hook_ex_ids[i] = S5_HOOK_INVALID_ID;
        s_next_ex_fn[i]  = 0;
    }
    for (uint32_t i = 0u; i < HZ_JPEG_BL_COUNT; ++i) {
        s_hook_jpeg_ids[i] = S5_HOOK_INVALID_ID;
        s_next_jpeg_fn[i]  = 0;
    }

    s_has_key_api = (api->struct_size >=
                     (uint32_t)(offsetof(S5CoreApi, is_live_shooting_view) +
                                sizeof(api->is_live_shooting_view))) ? 1u : 0u;
    s_has_action_api = (api->struct_size >=
                        (uint32_t)(offsetof(S5CoreApi, key_action_get_binding) +
                                   sizeof(api->key_action_get_binding))) ? 1u : 0u;

    if (api->struct_size >=
        (uint32_t)(offsetof(S5CoreApi, register_deinit) + sizeof(api->register_deinit)) &&
        api->register_deinit) {
        (void)api->register_deinit(hzoom_deinit);
    }

    static const S5UiHudSpec hud_spec = {
        .plugin_fourcc = FOURCC_HZOM,
        .name          = "Hybrid Zoom HUD",
        .refresh_ms    = 200u,
        .ctx           = 0,
        .on_render     = hz_hud_render,
        .on_key        = 0,
    };
    s_hud_handle = api->ui_register_hud(&hud_spec);

    /* 单页 7 项中文菜单 (1/1 零滚动；工作模式永不持久化，安全开机 OFF) */
    S5UiHandle l1 = api->ui_add_l1_tab("混合变焦", FOURCC_HZOM);
    if (l1 < 0) return -10;

    static const S5UiItemSpec items[7] = {
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 1u, .kind = S5_UI_ENUM,
            .flags = S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "工作模式",
            .enum_labels = HZ_MODE_LABELS, .enum_count = HZ_MODE_COUNT,
            .ctx = &s_mode, .get_val = hz_get_i32, .set_val = hz_set_mode,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 2u, .kind = S5_UI_INT,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "倍率(中键/拨轮)",
            .int_min = HZ_PCT_MIN, .int_max = HZ_PCT_MAX,
            .int_step = HZ_PCT_STEP, .int_fast_step = 25,
            .ctx = &s_target_pct, .get_val = hz_get_i32, .set_val = hz_set_target_pct,
            .format_val = hz_fmt_target_pct,
        },
        {
            /* 持久化统一交由 Luminol 全局按键动作表 (s5_key_cfg_save) 管理，避免覆盖全局按键学习结果 */
            .plugin_fourcc = FOURCC_HZOM, .item_id = 8u, .kind = S5_UI_ENUM,
            .flags = S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "调倍切换快捷键",
            .enum_labels = HZ_KEY_LABELS, .enum_count = HZ_KEY_COUNT,
            .ctx = &s_hotkey_preset, .get_val = hz_get_hotkey_preset, .set_val = hz_set_hotkey_preset,
            .format_val = hz_fmt_hotkey,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 3u, .kind = S5_UI_ENUM,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "JPEG裁切输出",
            .enum_labels = HZ_CROP_LABELS, .enum_count = HZ_CROP_STYLE_COUNT,
            .ctx = &s_crop_style, .get_val = hz_get_i32, .set_val = hz_set_crop_style,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 4u, .kind = S5_UI_TOGGLE,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "录像锁倍",
            .ctx = &s_rec_lock, .get_val = hz_get_i32, .set_val = hz_set_rec_lock,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 5u, .kind = S5_UI_TOGGLE,
            .flags = S5_UI_FLAG_PERSIST | S5_UI_FLAG_HIGHLIGHT_ON,
            .label = "取景角标",
            .ctx = &s_hud_enable, .get_val = hz_get_i32, .set_val = hz_set_hud_enable,
        },
        {
            .plugin_fourcc = FOURCC_HZOM, .item_id = 6u, .kind = S5_UI_INFO,
            .flags = S5_UI_FLAG_HIGHLIGHT_ON | S5_UI_FLAG_LIVE,
            .refresh_ms = 200u,
            .label = "镜头遥测(焦距/倍率)",
            .format_val = hz_fmt_telemetry,
        },
    };

    hz_register_keys();

    for (uint32_t i = 0u; i < 7u; ++i) {
        if (api->ui_register_item(l1, &items[i]) < 0) return -11;
    }

    hz_sync_state();
    api->trace_push('Z');
    api->log_str("[hzoom] v2.4 Ex.Tele 8-BL (1:1 LV+JPEG + EXIF 0xA405 + 1x Reset) ready\n");
    return 0;
}
