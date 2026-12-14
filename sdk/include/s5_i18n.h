#ifndef S5_I18N_H
#define S5_I18N_H

#include <stdint.h>

/* ============================================================================
 * Luminol Internationalization & Bilingual UI Helpers (ZH / EN)
 *
 * Design:
 *   - 3 user-selectable policy modes (persisted in Core system KV):
 *       0 = S5_LANG_MODE_AUTO (default: follow camera OSD language @ 0x0B1C3D68;
 *                              SC=6 & TC=7 -> ZH, all other languages -> EN)
 *       1 = S5_LANG_MODE_ZH   (always Simplified Chinese)
 *       2 = S5_LANG_MODE_EN   (always English)
 *   - Layer 1 (declarative static UI): S5_TR(zh, en) packs both languages into
 *     a single standard NUL-terminated C string ("\x1E" zh "\x1F" en) so
 *     existing ABI v3 structs (S5UiItemSpec / S5UiDialogSpec / S5KeyActionSpec)
 *     switch languages live with zero ABI break, zero .bss, and zero ASan risk.
 *   - Layer 2 (dynamic formatting): S5UiSvc v2 exposes get_lang() / tr_pick()
 *     (and plugin helpers S5_UI_L / S5_API_L) for runtime string composition.
 * ============================================================================ */

/* Effective runtime language */
#define S5_LANG_ZH          0u
#define S5_LANG_EN          1u

/* User-selected language policy */
#define S5_LANG_MODE_AUTO   0u /* Follow camera system OSD language (default) */
#define S5_LANG_MODE_ZH     1u /* Force Simplified Chinese */
#define S5_LANG_MODE_EN     2u /* Force English */
#define S5_LANG_MODE_COUNT  3u

/* Panasonic DC-S5 / DC-S5D V2.90 OSD language IDs mapped to Chinese */
#define S5_OSD_LANG_ID_SC   6u /* Simplified Chinese (FDL bank 2) */
#define S5_OSD_LANG_ID_TC   7u /* Traditional Chinese (FDL bank 3) -> mapped to SC */

/* Non-printable ASCII sentinel delimiters for packed bilingual literals */
#define S5_TR_PREFIX_CH     '\x1E'
#define S5_TR_SEP_CH        '\x1F'

/* Declarative bilingual string literal (standard single NUL-terminated C string) */
#define S5_TR(zh, en)       "\x1E" zh "\x1F" en

/* Zero-copy, lock-free, thread-safe span resolver for S5_TR() or plain UTF-8 strings */
static inline void s5_tr_resolve_span(const char *s, uint8_t lang,
                                      const char **out_ptr, uint32_t *out_len) {
    if (!s) {
        if (out_ptr) *out_ptr = "";
        if (out_len) *out_len = 0u;
        return;
    }
    if ((uint8_t)s[0] != (uint8_t)S5_TR_PREFIX_CH) {
        uint32_t len = 0u;
        while (s[len]) len++;
        if (out_ptr) *out_ptr = s;
        if (out_len) *out_len = len;
        return;
    }

    const char *zh_ptr = s + 1;
    uint32_t zh_len = 0u;
    while (zh_ptr[zh_len] && (uint8_t)zh_ptr[zh_len] != (uint8_t)S5_TR_SEP_CH)
        zh_len++;

    if ((uint8_t)zh_ptr[zh_len] != (uint8_t)S5_TR_SEP_CH) {
        /* Malformed S5_TR missing separator: fail safely to payload after prefix */
        if (out_ptr) *out_ptr = zh_ptr;
        if (out_len) *out_len = zh_len;
        return;
    }

    const char *en_ptr = zh_ptr + zh_len + 1u;
    uint32_t en_len = 0u;
    while (en_ptr[en_len]) en_len++;

    if (lang == S5_LANG_EN) {
        if (en_len > 0u) {
            if (out_ptr) *out_ptr = en_ptr;
            if (out_len) *out_len = en_len;
        } else {
            if (out_ptr) *out_ptr = zh_ptr;
            if (out_len) *out_len = zh_len;
        }
    } else {
        if (zh_len > 0u) {
            if (out_ptr) *out_ptr = zh_ptr;
            if (out_len) *out_len = zh_len;
        } else {
            if (out_ptr) *out_ptr = en_ptr;
            if (out_len) *out_len = en_len;
        }
    }
}

/* Copy resolved active-language string into dst[0..cap-1] preserving UTF-8 boundaries */
static inline void s5_tr_copy(char *dst, uint32_t cap, const char *src, uint8_t lang) {
    if (!dst || cap == 0u) return;
    const char *ptr = "";
    uint32_t len = 0u;
    s5_tr_resolve_span(src, lang, &ptr, &len);
    uint32_t n = (len < cap - 1u) ? len : (cap - 1u);
    for (uint32_t i = 0u; i < n; ++i)
        dst[i] = ptr[i];
    /* If truncated mid-UTF-8 sequence, rewind to valid codepoint boundary */
    if (n < len && n > 0u && (((uint8_t)ptr[n] & 0xC0u) == 0x80u)) {
        while (n > 0u && (((uint8_t)dst[n - 1u] & 0xC0u) == 0x80u))
            n--;
        if (n > 0u && ((uint8_t)dst[n - 1u] >= 0xC0u))
            n--;
    }
    dst[n] = '\0';
}

/* Append resolved active-language string to NUL-terminated dst[0..cap-1] */
static inline void s5_tr_cat(char *dst, uint32_t cap, const char *src, uint8_t lang) {
    if (!dst || !src || cap == 0u) return;
    uint32_t cur = 0u;
    while (cur < cap && dst[cur]) cur++;
    if (cur >= cap) return;
    s5_tr_copy(dst + cur, cap - cur, src, lang);
}

/* Pick between two plain UTF-8 literals according to active language */
static inline const char *s5_tr_pick(uint8_t lang, const char *zh, const char *en) {
    if (lang == S5_LANG_EN)
        return (en && en[0]) ? en : (zh ? zh : "");
    return (zh && zh[0]) ? zh : (en ? en : "");
}

#endif /* S5_I18N_H */
