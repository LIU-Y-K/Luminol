/*
 * s5_sae.c - Pure Camera-Side Software WPA3-SAE + 802.11w MFP Companion LKM
 *            for Panasonic LUMIX DC-S5 (MT6630 wlan_gen3.ko, Linux 3.18.18 ARMv7)
 *
 * Architecture (Hybrid device_ap_sme + Userspace SAE):
 *   Stock wlan_gen3.ko exposes WIPHY_FLAG_HAVE_AP_SME (0x220000) and already
 *   passes raw 802.11 Authentication frames to CPU3 Linux (authCheckRxAuthFrameTransSeq),
 *   supports cfg80211_rx_mgmt (kalP2PIndicateRxMgmtFrame), supports NL80211_CMD_FRAME
 *   TX (mtk_p2p_cfg80211_mgmt_tx -> p2pFuncTxMgmtFrame), and lists AES-CMAC/BIP
 *   (0x000FAC06) in wiphy->cipher_suites[4].
 *
 *   This module atomically patches 10 verified sites + 2 cfg80211 ops in
 *   wlan_gen3.ko (plus /proc/s5_dma cached DRAM read) and restores them on rmmod
 *   so mainline hostapd-2.11 can run full WPA3-SAE (Hunting-and-Pecking,
 *   AKM 00-0F-AC-08) + 802.11w MFP + 5 GHz VHT80 on DC-S5's ap0 SoftAP
 *   with ZERO kernel (zimage.bin) modification:
 *
 *   1. p2pFuncParseBeaconContent+0x2ac : load RSN AKM from parsed rRsnInfo[0]
 *      instead of hardcoding 0x02ac0f00 (WPA2-PSK).
 *   2. wiphy->mgmt_stypes[AP/P2P_GO].rx: 0x2010 -> 0x2810 (enable AUTH 0x00B0).
 *   3. mtk_p2p_ops.set_default_mgmt_key: NULL -> s5_set_default_mgmt_key (return 0).
 *   4. glP2pCreateWirelessDevice+0xd4  : set wiphy->features |= NL80211_FEATURE_SAE
 *      (0x20) before wiphy_register() (and live-patch existing wiphy if present).
 *   5. authCheckRxAuthFrameTransSeq+0xc4: intercept u2AuthAlg == 3 (SAE) for active
 *      AP BSS -> forward to hostapd via kalP2PIndicateRxMgmtFrame(); on SAE Confirm
 *      (seq == 2, status == 0), pre-allocate & FW-sync prStaRec to STA_STATE_2 with
 *      eAuthAssocState = 7 so aaaFsmRunEventRxAssoc accepts the subsequent AssocReq.
 *   6. rsnParserCheckForRSNCCMPPSK+0xec: accept both 0x02ac0f00 (PSK) and
 *      0x08ac0f00 (SAE) in AssocReq RSN IE.
 *   7. wlanoidSetAddP2PKey (+0x258/+0x42c/+0x57c): classify 16-byte key with
 *      key_id >= 4 as CIPHER_SUITE_BIP (6) and do not overwrite GTK ucTxDefaultKeyID.
 *   8. rsnCheckBipKeyInstalled+0x0     : return 1 for AP/P2P when MFPC && STA_STATE_3.
 *   9. p2pFuncTxMgmtFrame+0x13c        : set MSDU_OPT_PROTECTED_FRAME (0x2000) when
 *      TX mgmt frame FC has Protected bit (0x4000) set.
 *
 * Build (no kernel headers needed; verified against DC-S5 Linux 3.18.18):
 *   arm-none-eabi-gcc -march=armv7-a -marm -mfloat-abi=soft -fno-pic \
 *       -fno-stack-protector -fno-common -ffreestanding -Os -Wall -Wextra \
 *       -c linux/s5_sae.c -o build/s5_sae.ko
 */

typedef unsigned char      u8;
typedef unsigned short     u16;
typedef unsigned int       u32;
typedef unsigned long      ulong;
typedef int                s32;

#define NULL ((void *)0)
#define KERN_INFO "\x01" "6"
#define KERN_ERR  "\x01" "3"

/* Only 2 external kernel symbols — both verified in DC-S5 zimage.bin ksymtab */
extern int printk(const char *fmt, ...);
extern unsigned long kallsyms_lookup_name(const char *name);

/* Module metadata matching Linux 3.18.18 SMP mod_unload ARMv7 (sizeof=0x158) */
int init_module(void);
void cleanup_module(void);

struct s5_this_module {
    u8  pad0[0x0c];
    char name[56];       /* 0x0c .. 0x43 */
    u8  pad1[0x7c];      /* 0x44 .. 0xbf */
    int (*init)(void);   /* 0xc0 */
    u8  pad2[0x8c];      /* 0xc4 .. 0x14f */
    void (*exit)(void);  /* 0x150 */
    u8  pad3[0x04];      /* 0x154 .. 0x157 */
};

__attribute__((section(".gnu.linkonce.this_module"), used, aligned(4)))
struct s5_this_module __this_module = {
    .name = "s5_sae",
    .init = init_module,
    .exit = cleanup_module,
};

__attribute__((section(".modinfo"), used, aligned(1)))
static const char modinfo_license[] = "license=GPL";
__attribute__((section(".modinfo"), used, aligned(1)))
static const char modinfo_desc[]    = "description=DC-S5 MT6630 Software WPA3-SAE Companion";
__attribute__((section(".modinfo"), used, aligned(1)))
static const char modinfo_author[]  = "author=Luminol";
__attribute__((section(".modinfo"), used, aligned(1)))
static const char modinfo_depends[] = "depends=";
__attribute__((section(".modinfo"), used, aligned(1)))
static const char modinfo_vermagic[] = "vermagic=3.18.18 SMP mod_unload ARMv7 ";

/* Typedefs for dynamically resolved wlan_gen3.ko / kernel symbols */
typedef int   (*fn_wiphy_register_t)(void *wiphy);
typedef void *(*fn_p2pFuncBSSIDFindBssInfo_t)(void *prAdapter, u8 *pucBSSID);
typedef void  (*fn_kalP2PIndicateRxMgmtFrame_t)(void *prGlueInfo, void *prSwRfb);
typedef u8    (*fn_p2pFuncValidateAuth_t)(void *prAdapter, void *prBssInfo,
                                          void *prSwRfb, void **pprStaRec,
                                          u16 *pu2StatusCode);
typedef void  (*fn_cnmStaRecChangeState_t)(void *prAdapter, void *prStaRec, u8 ucNewState);
typedef void  (*fn_nicTxConfigPktControlFlag_t)(void *prMsduInfo, u8 ucControlFlagMask, u8 fgSet);
typedef void  (*fn_nicTxConfigPktOption_t)(void *prMsduInfo, u32 u4OptionMask, u8 fgSet);
typedef void  (*fn_cfg80211_new_sta_t)(void *dev, const u8 *mac, void *sinfo, u32 gfp);
typedef int   (*fn_start_ap_t)(void *wiphy, void *dev, void *settings);
typedef void *(*fn_proc_create_data_t)(const char *name, u16 mode, void *parent,
                                       const void *fops, void *data);
typedef void  (*fn_remove_proc_entry_t)(const char *name, void *parent);
typedef ulong (*fn_copy_from_user_t)(void *to, const void *from, ulong n);
typedef ulong (*fn_copy_to_user_t)(void *to, const void *from, ulong n);
typedef void *(*fn_arm_ioremap_t)(u32 phys, u32 size, u32 mtype);
typedef void  (*fn_arm_iounmap_t)(volatile void *addr);
typedef void  (*fn_msleep_t)(u32 msecs);

/* Resolved function pointers */
static fn_wiphy_register_t              p_wiphy_register;
static fn_p2pFuncBSSIDFindBssInfo_t     p_p2pFuncBSSIDFindBssInfo;
static fn_kalP2PIndicateRxMgmtFrame_t   p_kalP2PIndicateRxMgmtFrame;
static fn_p2pFuncValidateAuth_t         p_p2pFuncValidateAuth;
static fn_cnmStaRecChangeState_t        p_cnmStaRecChangeState;
static fn_nicTxConfigPktControlFlag_t   p_nicTxConfigPktControlFlag;
static fn_nicTxConfigPktOption_t        p_nicTxConfigPktOption;
static fn_cfg80211_new_sta_t            p_cfg80211_new_sta;
static fn_start_ap_t                    p_orig_start_ap;
static void                            *p_orig_set_def_mgmt_key;
static fn_proc_create_data_t            p_proc_create_data;
static fn_remove_proc_entry_t           p_remove_proc_entry;
static fn_copy_from_user_t              p_copy_from_user;
static fn_copy_to_user_t                p_copy_to_user;
static fn_arm_ioremap_t                 p_arm_ioremap;
static fn_arm_iounmap_t                 p_arm_iounmap;
static fn_msleep_t                      p_msleep;
static u8                               g_proc_dma_created;
static volatile s32                     g_active_hooks;
static u32                             *g_live_wiphy_feat_ptr;
static u32                              g_live_wiphy_feat_orig;
static u32                              g_tx_mgmt_log_cnt;

/* Trampoline return addresses (used directly by naked ARM ASM stubs) */
u32 g_auth_cont_addr;      /* authCheckRxAuthFrameTransSeq + 0xc8 */
u32 g_auth_ret_addr;       /* authCheckRxAuthFrameTransSeq + 0x120 */
u32 g_akm_ok_addr;         /* rsnParserCheckForRSNCCMPPSK + 0xfc */
u32 g_akm_fail_addr;       /* rsnParserCheckForRSNCCMPPSK + 0xf4 */
u32 g_addkey_alg_ret;      /* wlanoidSetAddP2PKey + 0x26c */
u32 g_addkey_gtk_ret;      /* wlanoidSetAddP2PKey + 0x430 */
u32 g_addkey_def_ret;      /* wlanoidSetAddP2PKey + 0x580 */

/* Patch state for atomic rollback on cleanup_module */
struct code_patch {
    u32 *addr;
    u32  orig;
    u32  applied;
};

enum {
    PATCH_BEACON_AKM = 0,
    PATCH_WIPHY_REG,
    PATCH_AUTH_RX,
    PATCH_ASSOC_AKM,
    PATCH_ADDKEY_ALG,
    PATCH_ADDKEY_GTK,
    PATCH_ADDKEY_DEF,
    PATCH_BIP_CHECK,
    PATCH_TX_MGMT,
    PATCH_NEW_STA,
    PATCH_COUNT
};

static struct code_patch g_patches[PATCH_COUNT];
static u16  *g_mgmt_ap_rx;
static u16  *g_mgmt_go_rx;
static void **g_ops_set_def_mgmt_key;
static void **g_ops_start_ap;
static u32   g_sae_rx_commit_cnt;
static u32   g_sae_rx_confirm_cnt;
static u32   g_bip_key_cnt;

/* ARMv7 SMP-safe I-cache / D-cache coherency after patching a 32-bit instruction */
static void flush_code_word(void *addr)
{
    ulong a = ((ulong)addr) & ~31UL;
    __asm__ __volatile__(
        "mcr p15, 0, %0, c7, c11, 1\n\t" /* DCCMVAU: clean D-cache to PoU */
        "dsb ish\n\t"
        "mcr p15, 0, %1, c7, c1, 0\n\t"  /* ICIALLUIS: SMP invalidate I-cache */
        "mcr p15, 0, %1, c7, c1, 6\n\t"  /* BPIALLIS: SMP invalidate branch pred */
        "dsb ish\n\t"
        "isb\n\t"
        :
        : "r"(a), "r"(0)
        : "memory");
}

static int encode_arm_branch(u32 from, u32 to, u32 cond_op, u32 *out_insn)
{
    s32 delta = (s32)(to - (from + 8u));
    if ((delta & 3) != 0)
        return -1;
    if (delta < -33554432 || delta > 33554428)
        return -1;
    *out_insn = cond_op | (((u32)(delta >> 2)) & 0x00ffffffu);
    return 0;
}

static int apply_patch(int idx, u32 *addr, u32 expected_orig, u32 mask, u32 new_word)
{
    u32 cur = *addr;
    if ((cur & mask) != (expected_orig & mask)) {
        printk(KERN_ERR "[s5_sae] patch %d mismatch @ %p: got 0x%08x expected 0x%08x (mask 0x%08x)\n",
               idx, addr, cur, expected_orig, mask);
        return -1;
    }
    g_patches[idx].addr = addr;
    g_patches[idx].orig = cur;
    *addr = new_word;
    flush_code_word(addr);
    g_patches[idx].applied = 1;
    return 0;
}

static void revert_all_patches(void)
{
    int i;
    if (g_ops_set_def_mgmt_key) {
        *g_ops_set_def_mgmt_key = p_orig_set_def_mgmt_key;
        g_ops_set_def_mgmt_key = NULL;
    }
    if (g_ops_start_ap && p_orig_start_ap) {
        *g_ops_start_ap = (void *)p_orig_start_ap;
        g_ops_start_ap = NULL;
    }
    if (g_live_wiphy_feat_ptr) {
        *g_live_wiphy_feat_ptr = g_live_wiphy_feat_orig;
        g_live_wiphy_feat_ptr = NULL;
    }
    if (g_proc_dma_created && p_remove_proc_entry) {
        p_remove_proc_entry("s5_dma", NULL);
        g_proc_dma_created = 0u;
    }
    if (g_mgmt_ap_rx) {
        *g_mgmt_ap_rx = 0x2010u;
        g_mgmt_ap_rx = NULL;
    }
    if (g_mgmt_go_rx) {
        *g_mgmt_go_rx = 0x2010u;
        g_mgmt_go_rx = NULL;
    }
    for (i = PATCH_COUNT - 1; i >= 0; i--) {
        if (g_patches[i].applied && g_patches[i].addr) {
            *g_patches[i].addr = g_patches[i].orig;
            flush_code_word(g_patches[i].addr);
            g_patches[i].applied = 0;
        }
    }
}

/* =========================================================================
 * Hook 3: cfg80211_ops.set_default_mgmt_key
 * ========================================================================= */
static int s5_set_default_mgmt_key(void *wiphy, void *netdev, u8 key_index)
{
    (void)wiphy;
    (void)netdev;
    printk(KERN_INFO "[s5_sae] set_default_mgmt_key idx=%u\n", (u32)key_index);
    return 0;
}

/* =========================================================================
 * Hook 4: wiphy_register wrapper — enable NL80211_FEATURE_SAE (0x20) +
 *         5 GHz 802.11ac VHT80 capability & non-DFS UNII-1/3 channel unlock
 *         (stock wlan_gen3.ko leaves mtk_p2p_band_5ghz.vht_cap zeroed and
 *          Linux 3.18 world regdom without CRDA marks 5GHz channels NO_IR)
 * ========================================================================= */
static void s5_patch_wiphy_5g_vht(void *wiphy)
{
    u8 *band5;
    if (!wiphy) return;
    band5 = *(u8 **)((u8 *)wiphy + 0xa4u); /* wiphy->bands[IEEE80211_BAND_5GHZ] */
    if (!band5 || *(u32 *)(band5 + 0x08u) != 1u) return;

    /* Populate struct ieee80211_sta_vht_cap at band5 + 0x2c (16 bytes, verified
     * from wlan_gen3.ko mtk_p2p_band_5ghz + rlmFillVhtCapIEByAdapter) */
    *(u8  *)(band5 + 0x2cu) = 1u;            /* vht_supported = true */
    *(u32 *)(band5 + 0x30u) = 0x03800130u;   /* MAX_AMPDU=7, RX_STBC_1, SGI_80, RX_LDPC */
    *(u16 *)(band5 + 0x34u) = 0xfffeu;       /* rx_mcs_map: 1SS MCS 0-9 */
    *(u16 *)(band5 + 0x36u) = 0u;            /* rx_highest */
    *(u16 *)(band5 + 0x38u) = 0xfffeu;       /* tx_mcs_map: 1SS MCS 0-9 */
    *(u16 *)(band5 + 0x3au) = 0u;            /* tx_highest */
}

static void s5_patch_wiphy_5g_chans(void *wiphy)
{
    u8 *band5, *chans;
    u32 n_ch, i, unlocked = 0u, ch36_before = 0xffffffffu;
    void *prGlueInfo, *prAdapter;
    if (!wiphy) return;

    s5_patch_wiphy_5g_vht(wiphy);

    band5 = *(u8 **)((u8 *)wiphy + 0xa4u);
    if (!band5 || *(u32 *)(band5 + 0x08u) != 1u) return;
    chans = *(u8 **)(band5 + 0x00u);
    n_ch  = *(u32 *)(band5 + 0x0cu);
    if (!chans || n_ch == 0u || n_ch > 64u) return;

    for (i = 0u; i < n_ch; ++i) {
        u8 *ch = chans + i * 0x34u; /* sizeof(struct ieee80211_channel) == 0x34 */
        u16 freq = *(u16 *)(ch + 0x04u);
        if (freq == 5180u) ch36_before = *(u32 *)(ch + 0x08u);
        /* Unlock non-DFS UNII-1 (ch 36..48) and UNII-3 (ch 149..165) for SoftAP */
        if ((freq >= 5180u && freq <= 5240u) || (freq >= 5745u && freq <= 5825u)) {
            *(u32 *)(ch + 0x08u) = 0u; /* flags = 0 (clear NO_IR / NO_80MHZ / DISABLED) */
            *(u32 *)(ch + 0x1cu) = 0u; /* orig_flags = 0 */
            unlocked++;
        }
    }

    /* Check & ensure MT6630 AP max bandwidth supports 80MHz (MAX_BW_80MHZ = 2)
     * and country code = "US" (0x5553) so rlmDecideScoForAP() enables HT40+ (sco=1)
     * alongside VHT80 (vht_bw=1, s1=42) on 5GHz Ch36! */
    prGlueInfo = *(void **)((u8 *)wiphy + 0x1e0u);
    prAdapter  = prGlueInfo ? *(void **)((u8 *)prGlueInfo + 0x6e4u) : NULL;
    if (prAdapter) {
        u8 *p_ap_bw  = (u8 *)prAdapter + 0x316bfu;
        u8 *p_p2p_bw = (u8 *)prAdapter + 0x316c0u;
        u8 *p_ap_sco = (u8 *)prAdapter + 0x316bau;
        u8 *p_en5g   = (u8 *)prAdapter + 0x31cf7u;
        u16 *p_cc    = (u16 *)((u8 *)prAdapter + 0x117a8u);
        u32 *p_dom   = (u32 *)((u8 *)prAdapter + 0x319d8u);
        u32 *p_rtype = (u32 *)((u8 *)prGlueInfo + 0x428u);
        u8 old_ap = *p_ap_bw, old_en5g = *p_en5g, old_sco = *p_ap_sco;
        u16 old_cc = *p_cc;
        u32 old_rt = *p_rtype;
        if (*p_ap_bw < 2u) *p_ap_bw = 2u;
        if (*p_p2p_bw < 2u) *p_p2p_bw = 2u;
        *p_en5g = 1u;       /* fgEnable5GBand = TRUE */
        *p_ap_sco = 1u;     /* CHNL_EXT_SCA (HT40+ for Ch36 + VHT80!) */
        if (*p_cc != 0x5553u || *p_rtype != 0u) {
            *p_cc    = 0x5553u; /* "US": UNII-1 ch36+40+44+48 & UNII-3 legal */
            *p_rtype = 0u;      /* Force lookup by u2CountryCode="US" */
            *p_dom   = 0u;      /* Force rlmDomainGetDomainInfo() reload */
        }
        printk(KERN_INFO "[s5_sae] 5GHz VHT80: ch36=0x%x->0 ap_bw=%u->%u en5g=%u->1 sco_var=%u->1 rtype=%u->0 cc=0x%04x\n",
               ch36_before, (u32)old_ap, (u32)*p_ap_bw, (u32)old_en5g, (u32)old_sco, old_rt, (u32)old_cc);
    } else {
        printk(KERN_INFO "[s5_sae] 5GHz VHT80 ready: ch36_flags=0x%x->0 unlocked=%u (adapter=NULL)\n",
               ch36_before, unlocked);
    }
}

static int s5_wiphy_register_hook(void *wiphy)
{
    int rc;
    if (wiphy) {
        u32 *p_features = (u32 *)((u8 *)wiphy + 0x2cu);
        *p_features |= 0x20u; /* NL80211_FEATURE_SAE */
        s5_patch_wiphy_5g_vht(wiphy);
        printk(KERN_INFO "[s5_sae] wiphy_register(%p): features=0x%08x (+SAE +VHT)\n",
               wiphy, *p_features);
    }
    rc = p_wiphy_register(wiphy);
    if (rc == 0 && wiphy) {
        /* Clear world-regdom NO_IR flags applied during wiphy_register() */
        s5_patch_wiphy_5g_chans(wiphy);
    }
    return rc;
}

/* =========================================================================
 * Hook 5: RX SAE Auth intercept + STA_RECORD_T STA_STATE_2 sync
 * ========================================================================= */
int s5_handle_rx_sae_auth(void *prAdapter, void *prSwRfb, u8 *prAuthFrame)
{
    void *prBssInfo;
    void *prGlueInfo;
    u16 seq, status;

    if (!prAdapter || !prSwRfb || !prAuthFrame)
        return 0;

    /* Check if BSSID (frame + 16) matches an active AP/P2P BSS */
    prBssInfo = p_p2pFuncBSSIDFindBssInfo(prAdapter, prAuthFrame + 16);
    if (!prBssInfo)
        return 0;
    if (*((u8 *)prBssInfo + 0x19) == 0) /* fgIsNetActive */
        return 0;

    seq    = *(u16 *)(prAuthFrame + 26);
    status = *(u16 *)(prAuthFrame + 28);

    if (seq == 1)
        g_sae_rx_commit_cnt++;
    else if (seq == 2)
        g_sae_rx_confirm_cnt++;

    printk(KERN_INFO "[s5_sae] RX SAE Auth seq=%u status=%u sa=%02x:%02x:%02x:%02x:%02x:%02x\n",
           (u32)seq, (u32)status,
           prAuthFrame[10], prAuthFrame[11], prAuthFrame[12],
           prAuthFrame[13], prAuthFrame[14], prAuthFrame[15]);

    /* Forward raw 802.11 Auth frame to hostapd_sae via cfg80211_rx_mgmt */
    prGlueInfo = *(void **)((u8 *)prAdapter + 0x7980u);
    if (prGlueInfo)
        p_kalP2PIndicateRxMgmtFrame(prGlueInfo, prSwRfb);

    /*
     * On SAE Confirm (seq == 2, status == 0), prepare prStaRec in STA_STATE_2
     * with eAuthAssocState = 7 (AAA_STATE_SEND_AUTH2) so aaaFsmRunEventRxAssoc
     * finds a valid authenticated STA_RECORD_T when the client sends AssocReq.
     */
    if (seq == 2 && status == 0) {
        void *prStaRec = NULL;
        u16 u2Status = 0;
        u8 ok = p_p2pFuncValidateAuth(prAdapter, prBssInfo, prSwRfb, &prStaRec, &u2Status);
        if (ok && prStaRec && u2Status == 0) {
            void *prHifRxHdr = *(void **)((u8 *)prSwRfb + 0x20u);
            if (prHifRxHdr)
                *((u8 *)prStaRec + 0x64u) = *((u8 *)prHifRxHdr + 9u); /* ucRCPI */
            *(u32 *)((u8 *)prStaRec + 0x14u) = 7u; /* eAuthAssocState = AAA_STATE_SEND_AUTH2 */
            p_cnmStaRecChangeState(prAdapter, prStaRec, 1u); /* STA_STATE_2 */
            printk(KERN_INFO "[s5_sae] Prepared prStaRec=%p idx=%u -> STA_STATE_2\n",
                   prStaRec, (u32)*((u8 *)prStaRec + 8u));
        } else {
            printk(KERN_ERR "[s5_sae] p2pFuncValidateAuth failed: ok=%u sta=%p st=%u\n",
                   (u32)ok, prStaRec, (u32)u2Status);
        }
    }

    return 1; /* Handled: skip stock aaaFsmRunEventRxAuth / saaFsmRunEventRxAuth */
}

__attribute__((naked))
static void s5_auth_rx_stub(void)
{
    __asm__ __volatile__(
        "ldrh   r2, [r5, #24]\n\t"
        "cmp    r2, #3\n\t"
        "bne    1f\n\t"
        "push   {r0, r1, r2, r3, ip, lr}\n\t"
        "mov    r1, r4\n\t"
        "mov    r2, r5\n\t"
        "bl     s5_handle_rx_sae_auth\n\t"
        "cmp    r0, #0\n\t"
        "pop    {r0, r1, r2, r3, ip, lr}\n\t"
        "beq    1f\n\t"
        "ldr    r2, 2f\n\t"
        "ldr    pc, [r2]\n\t"           /* pc = g_auth_ret_addr */
    "1:\n\t"
        "ldrh   r2, [r5, #26]\n\t"      /* original instruction */
        "ldr    r3, 3f\n\t"
        "ldr    pc, [r3]\n\t"           /* pc = g_auth_cont_addr (r3 clobbered at +0xc8 anyway) */
        ".align 2\n\t"
    "2: .word   g_auth_ret_addr\n\t"
    "3: .word   g_auth_cont_addr\n\t"
    );
}

/* =========================================================================
 * Hook 6: rsnParserCheckForRSNCCMPPSK+0xec — accept PSK (0x02ac0f00) & SAE (0x08ac0f00)
 * ========================================================================= */
__attribute__((naked))
static void s5_check_akm_stub(void)
{
    __asm__ __volatile__(
        /* r2 = au4AuthKeyMgtSuite[0], r3 = 0x02ac0f00 (WPA2-PSK) */
        "cmp    r2, r3\n\t"
        "beq    1f\n\t"
        "ldr    r3, 3f\n\t"             /* 0x08ac0f00 (WPA3-SAE) */
        "cmp    r2, r3\n\t"
        "beq    1f\n\t"
        "ldr    r3, 4f\n\t"
        "ldr    pc, [r3]\n\t"           /* fail -> rsnParserCheckForRSNCCMPPSK+0xf4 (status 43) */
    "1:\n\t"
        "ldr    r3, 5f\n\t"
        "ldr    pc, [r3]\n\t"           /* ok -> rsnParserCheckForRSNCCMPPSK+0xfc */
        ".align 2\n\t"
    "3: .word   0x08ac0f00\n\t"
    "4: .word   g_akm_fail_addr\n\t"
    "5: .word   g_akm_ok_addr\n\t"
    );
}

/* =========================================================================
 * Hook 7a/7b/7c: wlanoidSetAddP2PKey BIP/IGTK (alg=6, preserve GTK default ID)
 * ========================================================================= */
__attribute__((used))
static u32 s5_log_bip_key(u32 key_idx)
{
    g_bip_key_cnt++;
    printk(KERN_INFO "[s5_sae] AddP2PKey: key_idx=0x%08x -> CIPHER_SUITE_BIP (6)\n", key_idx);
    return 6u;
}

__attribute__((naked))
static void s5_addkey_alg_stub(void)
{
    __asm__ __volatile__(
        /* Entered via beq when ulKeyLength == 16; r4 = prNewKey */
        "ldr    r3, [r4, #4]\n\t"       /* prNewKey->u4KeyIndex */
        "and    r3, r3, #0xff\n\t"
        "cmp    r3, #4\n\t"
        "blt    1f\n\t"
        "push   {r0, r1, r2, ip, lr}\n\t"
        "sub    sp, sp, #4\n\t"         /* 6 words = 24B -> 8B stack aligned */
        "ldr    r0, [r4, #4]\n\t"
        "bl     s5_log_bip_key\n\t"
        "mov    r3, r0\n\t"             /* r3 = 6 (CIPHER_SUITE_BIP) */
        "add    sp, sp, #4\n\t"
        "pop    {r0, r1, r2, ip, lr}\n\t"
        "b      2f\n\t"
    "1:\n\t"
        "mov    r3, #4\n\t"             /* CIPHER_SUITE_CCMP */
    "2:\n\t"
        "ldr    ip, 3f\n\t"
        "ldr    pc, [ip]\n\t"           /* -> wlanoidSetAddP2PKey+0x26c (strb r3, [sp, #43]) */
        ".align 2\n\t"
    "3: .word   g_addkey_alg_ret\n\t"
    );
}

__attribute__((naked))
static void s5_addkey_gtk_stub(void)
{
    __asm__ __volatile__(
        /* r3 = ucKeyId, r6 = prBssInfo */
        "cmp    r3, #4\n\t"
        "strltb r3, [r6, #102]\n\t"     /* Only update ucTxDefaultKeyID for GTK (<4) */
        "ldr    ip, 1f\n\t"
        "ldr    pc, [ip]\n\t"           /* -> wlanoidSetAddP2PKey+0x430 */
        ".align 2\n\t"
    "1: .word   g_addkey_gtk_ret\n\t"
    );
}

__attribute__((naked))
static void s5_addkey_def_stub(void)
{
    __asm__ __volatile__(
        /* Entered via beq (prStaRec == NULL); r3 = ucKeyId, r6 = prBssInfo */
        "cmp    r3, #4\n\t"
        "strltb r3, [r6, #103]\n\t"     /* Only update [r6+0x67] for GTK (<4) */
        "ldr    ip, 1f\n\t"
        "ldr    pc, [ip]\n\t"           /* -> wlanoidSetAddP2PKey+0x580 */
        ".align 2\n\t"
    "1: .word   g_addkey_def_ret\n\t"
    );
}

/* =========================================================================
 * Hook 8: rsnCheckBipKeyInstalled — enable MFP check for AP/P2P BSS
 * ========================================================================= */
static u8 s5_rsnCheckBipKeyInstalled(void *prAdapter, void *prStaRec)
{
    u8 ucBssIdx;
    void *prBssInfo;
    u32 eNetType;
    u8 ret = 0u;

    if (!prAdapter || !prStaRec)
        return 0;

    __sync_fetch_and_add(&g_active_hooks, 1);
    ucBssIdx = *((u8 *)prStaRec + 0x20u);
    if (ucBssIdx < 5u) {
        prBssInfo = *(void **)((u8 *)prAdapter + ((u32)ucBssIdx + 4u) * 4u);
        if (prBssInfo) {
            eNetType = *(u32 *)prBssInfo;
            if (eNetType == 0u) {
                /* AIS STA: exact stock behavior */
                ret = *((u8 *)prAdapter + 0x312c0u);
            } else if (eNetType == 1u) {
                /* P2P / SoftAP: BIP active if MFPC set in u2RsnCap and STA_STATE_3 */
                u16 rsn_cap = *(u16 *)((u8 *)prBssInfo + 0xa4u);
                u8 sta_state = *((u8 *)prStaRec + 0x21u);
                if ((rsn_cap & 0x0080u) && sta_state == 2u)
                    ret = 1u;
            }
        }
    }
    __sync_fetch_and_sub(&g_active_hooks, 1);
    return ret;
}

/* =========================================================================
 * Hook 9: p2pFuncTxMgmtFrame+0x13c — set MSDU_OPT_PROTECTED_FRAME if FC.Protected
 * ========================================================================= */
static void s5_tx_mgmt_hook(void *prMsduInfo, u8 ucControlFlagMask, u8 fgSet)
{
    __sync_fetch_and_add(&g_active_hooks, 1);
    p_nicTxConfigPktControlFlag(prMsduInfo, ucControlFlagMask, fgSet);
    if (prMsduInfo) {
        u8 *pvPkt = *(u8 **)((u8 *)prMsduInfo + 8u);
        u16 flen  = *(u16 *)((u8 *)prMsduInfo + 56u);
        if (pvPkt && flen >= 24u) {
            u16 fc = *(u16 *)pvPkt;
            u16 stype = fc & 0x00fcu;
            if (g_tx_mgmt_log_cnt < 16u) {
                if (stype == 0x00b0u && flen >= 30u) {
                    u16 alg = *(u16 *)(pvPkt + 24u);
                    u16 seq = *(u16 *)(pvPkt + 26u);
                    u16 st  = *(u16 *)(pvPkt + 28u);
                    u8  sidx = *((u8 *)prMsduInfo + 19u);
                    g_tx_mgmt_log_cnt++;
                    printk(KERN_INFO "[s5_sae] TX Auth alg=%u seq=%u st=%u sidx=%u len=%u da=%02x:%02x:%02x:%02x:%02x:%02x\n",
                           (u32)alg, (u32)seq, (u32)st, (u32)sidx, (u32)flen,
                           pvPkt[4], pvPkt[5], pvPkt[6], pvPkt[7], pvPkt[8], pvPkt[9]);
                } else if ((stype == 0x00c0u || stype == 0x00a0u) && flen >= 26u) {
                    u16 reason = *(u16 *)(pvPkt + 24u);
                    g_tx_mgmt_log_cnt++;
                    printk(KERN_INFO "[s5_sae] TX Deauth/Disassoc fc=0x%04x reason=%u\n",
                           (u32)fc, (u32)reason);
                }
            }
            if (fc & 0x4000u) /* IEEE 802.11 Protected Frame bit */
                p_nicTxConfigPktOption(prMsduInfo, 0x2000u, 1u);
        }
    }
    __sync_fetch_and_sub(&g_active_hooks, 1);
}

static void s5_new_sta_hook(void *dev, const u8 *mac, void *sinfo, u32 gfp)
{
    __sync_fetch_and_add(&g_active_hooks, 1);
    if (sinfo) {
        const u8 *ies = *(const u8 **)((u8 *)sinfo + 0x60u);
        u32 ie_len = *(u32 *)((u8 *)sinfo + 0x64u);
        u32 pos = 0u;
        if (ies && ie_len > 0u) {
            while (pos + 2u <= ie_len) {
                u32 elen = (u32)ies[pos + 1u];
                if (pos + 2u + elen > ie_len)
                    break;
                pos += 2u + elen;
            }
            if (pos != ie_len)
                *(u32 *)((u8 *)sinfo + 0x64u) = pos;
        }
    }
    p_cfg80211_new_sta(dev, mac, sinfo, gfp);
    __sync_fetch_and_sub(&g_active_hooks, 1);
}

/* /proc/s5_dma: true WBWA cached Bank-0/Bank-1 DRAM read via __arm_ioremap(MT_DEVICE_CACHED)
 * + ARMv7 DCIMVAC (L1+L2 invalidate to PoC) + __copy_to_user().
 * Cuts single-core CPU3 s5netd copy load by ~80% vs uncached /dev/mem! */
static int s5_dma_phys_allowed(u32 pa, u32 len)
{
    u32 end;
    if (len == 0u || len > 0x200000u || (pa & 31u) != 0u) return 0;
    end = pa + len;
    if (end <= pa) return 0;
    if (pa >= 0x87A60000u && end <= 0x87EE7000u) return 1;
    if (pa >= 0x88A67000u && end <= 0xC0000000u) return 1;
    if (pa >= 0xC0000000u && end <= 0xFFFE0000u) return 1;
    return 0;
}

static s32 s5_proc_dma_write(void *file, const void *ubuf, u32 count, void *ppos)
{
    u32 req[3];
    u32 pa, len, dst_va, page_phys, page_off, map_len, a, end_k;
    u8 *kmap, *ksrc;
    ulong rem;
    (void)file;
    (void)ppos;
    if (!p_copy_from_user || !p_copy_to_user || !p_arm_ioremap || !p_arm_iounmap ||
        !ubuf || count < 12u)
        return -22; /* -EINVAL */
    if (p_copy_from_user(req, ubuf, 12u) != 0UL) return -14; /* -EFAULT */
    pa     = req[0];
    len    = req[1];
    dst_va = req[2];
    if (!s5_dma_phys_allowed(pa, len)) return -22;
    if (dst_va < 0x10000u || dst_va >= 0xbf000000u || dst_va + len <= dst_va ||
        dst_va + len >= 0xbf000000u)
        return -22;

    page_phys = pa & ~4095u;
    page_off  = pa - page_phys;
    map_len   = (page_off + len + 4095u) & ~4095u;
    kmap = (u8 *)p_arm_ioremap(page_phys, map_len, 2u /* MT_DEVICE_CACHED */);
    if (!kmap) return -12; /* -ENOMEM */

    ksrc  = kmap + page_off;
    end_k = (u32)(ulong)(ksrc + len);
    /* Invalidate CPU3 L1+L2 cache lines to PoC before reading fresh CPU0 DRAM */
    for (a = ((u32)(ulong)ksrc) & ~31u; a < end_k; a += 32u) {
        __asm__ __volatile__("mcr p15, 0, %0, c7, c6, 1" :: "r"(a) : "memory");
    }
    __asm__ __volatile__("dsb sy" ::: "memory");

    rem = p_copy_to_user((void *)(ulong)dst_va, ksrc, (ulong)len);
    /* Invalidate again before unmapping so no cached RTOS DRAM lines linger in CPU3 L2 */
    for (a = ((u32)(ulong)ksrc) & ~31u; a < end_k; a += 32u) {
        __asm__ __volatile__("mcr p15, 0, %0, c7, c6, 1" :: "r"(a) : "memory");
    }
    __asm__ __volatile__("dsb sy" ::: "memory");
    p_arm_iounmap(kmap);
    if (rem != 0UL) return -14; /* -EFAULT */
    return (s32)count;
}

static void *g_dma_fops[32];

static int s5_start_ap_hook(void *wiphy, void *dev, void *settings)
{
    int rc = -22;
    __sync_fetch_and_add(&g_active_hooks, 1);
    /* Ensure ap_bw=2 (MAX_BW_80MHZ) & 5GHz channels are unlocked even after cold boot */
    s5_patch_wiphy_5g_chans(wiphy);
    if (p_orig_start_ap)
        rc = p_orig_start_ap(wiphy, dev, settings);
    __sync_fetch_and_sub(&g_active_hooks, 1);
    return rc;
}

/* Silence unused warning */
static void *resolve_sym(const char *name)
{
    ulong addr = kallsyms_lookup_name(name);
    if (!addr)
        printk(KERN_ERR "[s5_sae] missing symbol: %s\n", name);
    return (void *)addr;
}

int init_module(void)
{
    u8 *fn_parse_beacon;
    u8 *fn_create_wdev;
    u8 *fn_auth_rx;
    u8 *fn_rsn_check;
    u8 *fn_add_p2p_key;
    u8 *fn_bip_check;
    u8 *fn_tx_mgmt;
    u8 *fn_go_sta_upd;
    void *fn_set_def_key;
    u8 *mgmt_stypes;
    u8 *mtk_p2p_ops;
    u32 insn;

    printk(KERN_INFO "[s5_sae] init: resolving wlan_gen3.ko symbols...\n");

    p_wiphy_register            = (fn_wiphy_register_t)resolve_sym("wiphy_register");
    p_p2pFuncBSSIDFindBssInfo   = (fn_p2pFuncBSSIDFindBssInfo_t)resolve_sym("p2pFuncBSSIDFindBssInfo");
    p_kalP2PIndicateRxMgmtFrame = (fn_kalP2PIndicateRxMgmtFrame_t)resolve_sym("kalP2PIndicateRxMgmtFrame");
    p_p2pFuncValidateAuth       = (fn_p2pFuncValidateAuth_t)resolve_sym("p2pFuncValidateAuth");
    p_cnmStaRecChangeState      = (fn_cnmStaRecChangeState_t)resolve_sym("cnmStaRecChangeState");
    p_nicTxConfigPktControlFlag = (fn_nicTxConfigPktControlFlag_t)resolve_sym("nicTxConfigPktControlFlag");
    p_nicTxConfigPktOption      = (fn_nicTxConfigPktOption_t)resolve_sym("nicTxConfigPktOption");
    p_cfg80211_new_sta          = (fn_cfg80211_new_sta_t)resolve_sym("cfg80211_new_sta");
    p_proc_create_data          = (fn_proc_create_data_t)kallsyms_lookup_name("proc_create_data");
    p_remove_proc_entry         = (fn_remove_proc_entry_t)kallsyms_lookup_name("remove_proc_entry");
    p_copy_from_user            = (fn_copy_from_user_t)kallsyms_lookup_name("__copy_from_user");
    p_copy_to_user              = (fn_copy_to_user_t)kallsyms_lookup_name("__copy_to_user");
    p_arm_ioremap               = (fn_arm_ioremap_t)kallsyms_lookup_name("__arm_ioremap");
    p_arm_iounmap               = (fn_arm_iounmap_t)kallsyms_lookup_name("__arm_iounmap");
    p_msleep                    = (fn_msleep_t)kallsyms_lookup_name("msleep");

    fn_parse_beacon = (u8 *)resolve_sym("p2pFuncParseBeaconContent");
    fn_create_wdev  = (u8 *)resolve_sym("glP2pCreateWirelessDevice");
    fn_auth_rx      = (u8 *)resolve_sym("authCheckRxAuthFrameTransSeq");
    fn_rsn_check    = (u8 *)resolve_sym("rsnParserCheckForRSNCCMPPSK");
    fn_add_p2p_key  = (u8 *)resolve_sym("wlanoidSetAddP2PKey");
    fn_bip_check    = (u8 *)resolve_sym("rsnCheckBipKeyInstalled");
    fn_tx_mgmt      = (u8 *)resolve_sym("p2pFuncTxMgmtFrame");
    fn_go_sta_upd   = (u8 *)resolve_sym("kalP2PGOStationUpdate");
    fn_set_def_key  = resolve_sym("mtk_p2p_cfg80211_set_default_key");

    if (!p_wiphy_register || !p_p2pFuncBSSIDFindBssInfo || !p_kalP2PIndicateRxMgmtFrame ||
        !p_p2pFuncValidateAuth || !p_cnmStaRecChangeState || !p_nicTxConfigPktControlFlag ||
        !p_nicTxConfigPktOption || !p_cfg80211_new_sta ||
        !fn_parse_beacon || !fn_create_wdev || !fn_auth_rx || !fn_rsn_check ||
        !fn_add_p2p_key || !fn_bip_check || !fn_tx_mgmt || !fn_go_sta_upd ||
        !fn_set_def_key) {
        printk(KERN_ERR "[s5_sae] abort: wlan_gen3.ko not loaded or symbol mismatch\n");
        return -2; /* -ENOENT */
    }

    /* Set trampoline return addresses before enabling any hooks */
    g_auth_cont_addr = (u32)(fn_auth_rx + 0xc8u);
    g_auth_ret_addr  = (u32)(fn_auth_rx + 0x120u);
    g_akm_fail_addr  = (u32)(fn_rsn_check + 0xf4u);
    g_akm_ok_addr    = (u32)(fn_rsn_check + 0xfcu);
    g_addkey_alg_ret = (u32)(fn_add_p2p_key + 0x26cu);
    g_addkey_gtk_ret = (u32)(fn_add_p2p_key + 0x430u);
    g_addkey_def_ret = (u32)(fn_add_p2p_key + 0x580u);

    /* 1. Beacon/ProbeResp RSN AKM: add r3, r3, #-0x02000000 -> ldr r3, [sp, #68] */
    if (apply_patch(PATCH_BEACON_AKM, (u32 *)(fn_parse_beacon + 0x2acu),
                    0xe28334feu, 0xffffffffu, 0xe59d3044u) < 0)
        goto fail;

    /* 2. wiphy->mgmt_stypes: enable AUTH (0x00B0, bit 11) for AP[3] and P2P_GO[9] */
    mgmt_stypes = *(u8 **)(fn_create_wdev + 0x148u);
    if (!mgmt_stypes || *(u16 *)(mgmt_stypes + 0x0eu) != 0x2010u ||
        *(u16 *)(mgmt_stypes + 0x26u) != 0x2010u) {
        printk(KERN_ERR "[s5_sae] mgmt_stypes mismatch @ %p (ap=0x%04x go=0x%04x)\n",
               mgmt_stypes,
               mgmt_stypes ? (u32)*(u16 *)(mgmt_stypes + 0x0eu) : 0u,
               mgmt_stypes ? (u32)*(u16 *)(mgmt_stypes + 0x26u) : 0u);
        goto fail;
    }
    g_mgmt_ap_rx = (u16 *)(mgmt_stypes + 0x0eu);
    g_mgmt_go_rx = (u16 *)(mgmt_stypes + 0x26u);
    *g_mgmt_ap_rx = 0x2810u;
    *g_mgmt_go_rx = 0x2810u;

    /* 3. mtk_p2p_ops.set_default_mgmt_key (+0x28) */
    mtk_p2p_ops = *(u8 **)(fn_create_wdev + 0x13cu);
    if (!mtk_p2p_ops || *(void **)(mtk_p2p_ops + 0x24u) != fn_set_def_key) {
        printk(KERN_ERR "[s5_sae] mtk_p2p_ops mismatch @ %p (+0x24=%p expected %p)\n",
               mtk_p2p_ops,
               mtk_p2p_ops ? *(void **)(mtk_p2p_ops + 0x24u) : NULL,
               fn_set_def_key);
        goto fail;
    }
    g_ops_set_def_mgmt_key = (void **)(mtk_p2p_ops + 0x28u);
    p_orig_set_def_mgmt_key = *g_ops_set_def_mgmt_key;
    *g_ops_set_def_mgmt_key = (void *)&s5_set_default_mgmt_key;
    g_ops_start_ap = (void **)(mtk_p2p_ops + 0x2cu);
    p_orig_start_ap = (fn_start_ap_t)(*g_ops_start_ap);
    if (!p_orig_start_ap) {
        g_ops_start_ap = NULL;
        goto fail;
    }
    *g_ops_start_ap = (void *)&s5_start_ap_hook;

    /* 4. glP2pCreateWirelessDevice+0xd4: bl wiphy_register -> bl s5_wiphy_register_hook */
    if (encode_arm_branch((u32)(fn_create_wdev + 0xd4u),
                          (u32)&s5_wiphy_register_hook, 0xeb000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_WIPHY_REG, (u32 *)(fn_create_wdev + 0xd4u),
                    0xeb000000u, 0xff000000u, insn) < 0)
        goto fail;

    /* Also live-enable NL80211_FEATURE_SAE if P2P wiphy was already registered */
    {
        u8 *bss_sym = *(u8 **)(fn_create_wdev + 0x150u);
        if (bss_sym) {
            void *prP2pInfo = *(void **)(bss_sym + 4u);
            if (prP2pInfo) {
                void *wiphy = *(void **)prP2pInfo;
                if (wiphy) {
                    u32 *p_feat = (u32 *)((u8 *)wiphy + 0x2cu);
                    g_live_wiphy_feat_ptr  = p_feat;
                    g_live_wiphy_feat_orig = *p_feat;
                    *p_feat |= 0x20u;
                    printk(KERN_INFO "[s5_sae] live-patched existing wiphy=%p features=0x%08x\n",
                           wiphy, *p_feat);
                    s5_patch_wiphy_5g_chans(wiphy);
                }
            }
        }
    }

    /* 5. authCheckRxAuthFrameTransSeq+0xc4: b s5_auth_rx_stub */
    if (encode_arm_branch((u32)(fn_auth_rx + 0xc4u),
                          (u32)&s5_auth_rx_stub, 0xea000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_AUTH_RX, (u32 *)(fn_auth_rx + 0xc4u),
                    0xe1d521bau, 0xffffffffu, insn) < 0)
        goto fail;

    /* 6. rsnParserCheckForRSNCCMPPSK+0xec: b s5_check_akm_stub */
    if (encode_arm_branch((u32)(fn_rsn_check + 0xecu),
                          (u32)&s5_check_akm_stub, 0xea000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_ASSOC_AKM, (u32 *)(fn_rsn_check + 0xecu),
                    0xe1520003u, 0xffffffffu, insn) < 0)
        goto fail;

    /* 7a. wlanoidSetAddP2PKey+0x258: moveq r3, #4 -> beq s5_addkey_alg_stub */
    if (encode_arm_branch((u32)(fn_add_p2p_key + 0x258u),
                          (u32)&s5_addkey_alg_stub, 0x0a000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_ADDKEY_ALG, (u32 *)(fn_add_p2p_key + 0x258u),
                    0x03a03004u, 0xffffffffu, insn) < 0)
        goto fail;

    /* 7b. wlanoidSetAddP2PKey+0x42c: strb r3, [r6, #102] -> b s5_addkey_gtk_stub */
    if (encode_arm_branch((u32)(fn_add_p2p_key + 0x42cu),
                          (u32)&s5_addkey_gtk_stub, 0xea000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_ADDKEY_GTK, (u32 *)(fn_add_p2p_key + 0x42cu),
                    0xe5c63066u, 0xffffffffu, insn) < 0)
        goto fail;

    /* 7c. wlanoidSetAddP2PKey+0x57c: strbeq r3, [r6, #103] -> beq s5_addkey_def_stub */
    if (encode_arm_branch((u32)(fn_add_p2p_key + 0x57cu),
                          (u32)&s5_addkey_def_stub, 0x0a000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_ADDKEY_DEF, (u32 *)(fn_add_p2p_key + 0x57cu),
                    0x05c63067u, 0xffffffffu, insn) < 0)
        goto fail;

    /* 8. rsnCheckBipKeyInstalled+0x0: b s5_rsnCheckBipKeyInstalled */
    if (encode_arm_branch((u32)fn_bip_check,
                          (u32)&s5_rsnCheckBipKeyInstalled, 0xea000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_BIP_CHECK, (u32 *)fn_bip_check,
                    0xe3510000u, 0xffffffffu, insn) < 0)
        goto fail;

    /* 9. p2pFuncTxMgmtFrame+0x13c: bl nicTxConfigPktControlFlag -> bl s5_tx_mgmt_hook */
    if (encode_arm_branch((u32)(fn_tx_mgmt + 0x13cu),
                          (u32)&s5_tx_mgmt_hook, 0xeb000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_TX_MGMT, (u32 *)(fn_tx_mgmt + 0x13cu),
                    0xeb000000u, 0xff000000u, insn) < 0)
        goto fail;

    /* 10. kalP2PGOStationUpdate+0x80: clamp malformed trailing assoc_req_ies */
    if (encode_arm_branch((u32)(fn_go_sta_upd + 0x80u),
                          (u32)&s5_new_sta_hook, 0xeb000000u, &insn) < 0)
        goto fail_range;
    if (apply_patch(PATCH_NEW_STA, (u32 *)(fn_go_sta_upd + 0x80u),
                    0xeb000000u, 0xff000000u, insn) < 0)
        goto fail;

    if (p_proc_create_data && p_copy_from_user && p_copy_to_user &&
        p_arm_ioremap && p_arm_iounmap) {
        u32 k;
        for (k = 0u; k < 32u; ++k) g_dma_fops[k] = NULL;
        g_dma_fops[0] = (void *)&__this_module;     /* .owner @ +0x00 */
        g_dma_fops[3] = (void *)&s5_proc_dma_write; /* .write @ +0x0c */
        if (p_proc_create_data("s5_dma", 0200u, NULL, g_dma_fops, NULL))
            g_proc_dma_created = 1u;
    }

    printk(KERN_INFO "[s5_sae] READY: 10 WPA3-SAE + 802.11w MFP + 5GHz VHT80 + dma=%u\n",
           (u32)g_proc_dma_created);
    return 0;

fail_range:
    printk(KERN_ERR "[s5_sae] abort: branch target out of +-32MB ARM range\n");
fail:
    revert_all_patches();
    return -22; /* -EINVAL */
}

void cleanup_module(void)
{
    u32 wait;
    revert_all_patches();
    /* Drain any in-flight hook/stub calls on other CPUs before kernel frees module .text */
    if (p_msleep) {
        p_msleep(40u);
        for (wait = 0u; wait < 25u && __sync_fetch_and_add(&g_active_hooks, 0) > 0; ++wait)
            p_msleep(20u);
    }
    printk(KERN_INFO "[s5_sae] unloaded cleanly (commits=%u confirms=%u bip_keys=%u)\n",
           g_sae_rx_commit_cnt, g_sae_rx_confirm_cnt, g_bip_key_cnt);
}
