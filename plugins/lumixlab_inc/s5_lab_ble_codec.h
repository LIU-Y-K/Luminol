#ifndef S5_LAB_BLE_CODEC_H
#define S5_LAB_BLE_CODEC_H

/* ============================================================================
 * s5_lab_ble_codec.h — LUMIX Lab BLE Wire Framing & 4-Byte XOR Scramble Codec
 *
 * Kept strictly in Layer 2 (plugins/lumixlab_inc/) so sdk/include/common/s5_ble_gatt.h
 * stays 100% generic for all Luminol BLE plugins.
 * ============================================================================ */

#include <stdint.h>

/* Build exact 31-byte LUMIX Lab ADV_IND payload:
 *   Flags (3B) + 128-bit Advertised UUID 054ac620-3214-11e6-ac0d-0002a5d5c51b (18B)
 *   + Panasonic Mfg Data CID=0x003A (10B: mode 0x03=pairing / 0x00=normal + 4B pub_addr) */
static inline uint8_t s5_lumix_build_adv_ind(uint8_t out31[31], uint8_t pairing_mode,
                                             const uint8_t pub_addr4[4]) {
    static const uint8_t k_prefix[25] = {
        /* Flags: LE General Discoverable | BR/EDR Not Supported */
        0x02u, 0x01u, 0x06u,
        /* Complete 128-bit Service UUID 054ac620-3214-11e6-ac0d-0002a5d5c51b (LE) */
        0x11u, 0x07u,
        0x1Bu, 0xC5u, 0xD5u, 0xA5u, 0x02u, 0x00u, 0x0Du, 0xACu,
        0xE6u, 0x11u, 0x14u, 0x32u, 0x20u, 0xC6u, 0x4Au, 0x05u,
        /* Panasonic Manufacturer Specific Data: len=9, type=0xFF, CID=0x003A LE */
        0x09u, 0xFFu, 0x3Au, 0x00u,
    };
    for (uint32_t i = 0u; i < 25u; ++i) out31[i] = k_prefix[i];
    out31[25] = pairing_mode ? 0x03u : 0x00u;
    out31[26] = 0x00u;
    out31[27] = pub_addr4[0];
    out31[28] = pub_addr4[1];
    out31[29] = pub_addr4[2];
    out31[30] = pub_addr4[3];
    return 31u;
}

/* Build LUMIX Lab ScanRsp payload: Complete Local Name "<model>\x0A<model_id>"
 * e.g. "DC-S9" + model_id=0x01 (MC8259) -> 9 bytes: 08 09 44 43 2D 53 39 0A 01 */
static inline uint8_t s5_lumix_build_scan_rsp(uint8_t out31[31], const char *model_ascii,
                                              uint8_t model_id) {
    uint32_t mlen = 0u;
    while (model_ascii && model_ascii[mlen] && mlen < 27u) mlen++;
    out31[0] = (uint8_t)(1u + mlen + 2u); /* AD type + model + 0x0A + model_id */
    out31[1] = 0x09u;                     /* Complete Local Name */
    for (uint32_t i = 0u; i < mlen; ++i)
        out31[2u + i] = (uint8_t)model_ascii[i];
    out31[2u + mlen] = 0x0Au;
    out31[3u + mlen] = model_id;
    return (uint8_t)(4u + mlen);
}

/* LUMIX Lab 4-byte block reverse + XOR scramble (safe for in-place in == out) */
static inline void s5_lumix_ble_scramble(const uint8_t key4[4], const uint8_t *in,
                                         uint8_t *out, uint32_t len) {
    for (uint32_t k = 0u; k + 3u < len; k += 4u) {
        uint8_t b0 = in[k + 0u], b1 = in[k + 1u], b2 = in[k + 2u], b3 = in[k + 3u];
        out[k + 0u] = (uint8_t)(b3 ^ key4[0]);
        out[k + 1u] = (uint8_t)(b2 ^ key4[1]);
        out[k + 2u] = (uint8_t)(b1 ^ key4[2]);
        out[k + 3u] = (uint8_t)(b0 ^ key4[3]);
    }
}

/* Exact inverse of s5_lumix_ble_scramble (safe for in-place in == out) */
static inline void s5_lumix_ble_descramble(const uint8_t key4[4], const uint8_t *in,
                                           uint8_t *out, uint32_t len) {
    for (uint32_t k = 0u; k + 3u < len; k += 4u) {
        uint8_t b0 = in[k + 0u], b1 = in[k + 1u], b2 = in[k + 2u], b3 = in[k + 3u];
        out[k + 0u] = (uint8_t)(b3 ^ key4[3]);
        out[k + 1u] = (uint8_t)(b2 ^ key4[2]);
        out[k + 2u] = (uint8_t)(b1 ^ key4[1]);
        out[k + 3u] = (uint8_t)(b0 ^ key4[0]);
    }
}

#endif /* S5_LAB_BLE_CODEC_H */
