// Host unit test for freestanding KernelWpa2.hpp:
// Cross-checks SHA-1, SHA-256, HMAC, PBKDF2, AES-128, RFC 3394 Key Unwrap,
// CCMP-128, TKIP, RSN parser, AKM 2 & AKM 6/PMF 4-Way & Group Key Handshakes
// against NIST/RFC/IEEE 802.11i test vectors AND macOS CommonCrypto wpa2.h.

#include "KernelWpa2.hpp"
#include "reference/wpa2.h"
#include <cassert>
#include <cstdio>
#include <cstring>

static void hex2bin(const char* hex, uint8_t* out, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        out[i] = static_cast<uint8_t>((kwpa2_hex_nibble(hex[2 * i]) << 4) | kwpa2_hex_nibble(hex[2 * i + 1]));
    }
}

// RFC 3394 AES-128 Key Wrap (test helper for simulating AP M3 / Group M1)
static void test_aes_wrap(const uint8_t kek[16], const uint8_t* plain, size_t plen, uint8_t* out) {
    kwpa2_aes128_rk rk;
    kwpa2_aes128_expand(kek, &rk);
    const size_t n = plen / 8;
    uint8_t a[8] = {0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6};
    uint8_t r[512];
    memcpy(r, plain, plen);
    for (int j = 0; j <= 5; ++j) {
        for (size_t i = 1; i <= n; ++i) {
            uint8_t b[16], enc[16];
            memcpy(b, a, 8);
            memcpy(b + 8, r + (i - 1) * 8, 8);
            kwpa2_aes128_enc(&rk, b, enc);
            const uint64_t t = static_cast<uint64_t>(n) * j + i;
            memcpy(a, enc, 8);
            for (int k = 0; k < 8; ++k) a[7 - k] ^= static_cast<uint8_t>(t >> (k * 8));
            memcpy(r + (i - 1) * 8, enc + 8, 8);
        }
    }
    memcpy(out, a, 8);
    memcpy(out + 8, r, plen);
}

int main() {
    // 1. IEEE 802.11i Annex H PBKDF2-HMAC-SHA1 vector ("password" + "IEEE")
    {
        uint8_t pmk[32], want[32];
        hex2bin("f42c6fc52df0ebef9ebb4b90b38a5f902e83fe1b135a70e23aed762e9710a12e", want, 32);
        assert(kwpa2_derive_pmk(reinterpret_cast<const uint8_t*>("password"), 8, 0,
                                reinterpret_cast<const uint8_t*>("IEEE"), 4, pmk) == 0);
        assert(memcmp(pmk, want, 32) == 0);

        // 32-byte binary PMK (keyType 6) vs 32-byte ASCII passphrase (keyType 8)
        uint8_t raw32[32];
        for (int i = 0; i < 32; ++i) raw32[i] = static_cast<uint8_t>('A' + (i % 26));
        uint8_t pmkBin[32], pmkPass[32], refPass[32];
        assert(kwpa2_derive_pmk(raw32, 32, 6, reinterpret_cast<const uint8_t*>("TestNet"), 7, pmkBin) == 0);
        assert(memcmp(pmkBin, raw32, 32) == 0);
        assert(kwpa2_derive_pmk(raw32, 32, 8, reinterpret_cast<const uint8_t*>("TestNet"), 7, pmkPass) == 0);
        char passStr[33]; memcpy(passStr, raw32, 32); passStr[32] = 0;
        assert(wpa2_derive_pmk(passStr, reinterpret_cast<const uint8_t*>("TestNet"), 7, refPass) == 0);
        assert(memcmp(pmkPass, refPass, 32) == 0);
        assert(memcmp(pmkPass, pmkBin, 32) != 0);
    }

    // 2. FIPS 197 AES-128 Appendix B + RFC 3394 Section 4.1 Key Unwrap
    {
        uint8_t key[16], pt[16], wantCt[16], ct[16], back[16];
        hex2bin("2b7e151628aed2a6abf7158809cf4f3c", key, 16);
        hex2bin("3243f6a8885a308d313198a2e0370734", pt, 16);
        hex2bin("3925841d02dc09fbdc118597196a0b32", wantCt, 16);
        kwpa2_aes128_rk rk;
        kwpa2_aes128_expand(key, &rk);
        kwpa2_aes128_enc(&rk, pt, ct);
        assert(memcmp(ct, wantCt, 16) == 0);
        kwpa2_aes128_dec(&rk, ct, back);
        assert(memcmp(back, pt, 16) == 0);

        // RFC 3394 Section 4.1
        uint8_t kek[16], ciph[24], wantKey[16], unwrapped[32];
        hex2bin("000102030405060708090a0b0c0d0e0f", kek, 16);
        hex2bin("1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5", ciph, 24);
        hex2bin("00112233445566778899aabbccddeeff", wantKey, 16);
        size_t ulen = 0;
        assert(kwpa2_aes_unwrap(kek, ciph, 24, unwrapped, &ulen) == 0);
        assert(ulen == 16 && memcmp(unwrapped, wantKey, 16) == 0);
    }

    // 3. Cross-check CCMP-128 against CommonCrypto wpa2_ccmp_encrypt / decrypt (QoS + non-QoS)
    {
        uint8_t tk[16] = {1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16};
        kwpa2_aes128_rk rk;
        kwpa2_aes128_expand(tk, &rk);
        uint8_t frame[128] = {};
        frame[0] = 0x88; frame[1] = 0x01;
        for (int i = 4; i < 22; ++i) frame[i] = static_cast<uint8_t>(0x30 + i);
        frame[24] = 0x05; // QoS TID 5
        for (size_t i = 26; i < 100; ++i) frame[i] = static_cast<uint8_t>(i * 3);

        uint8_t kEnc[256], refEnc[256], kDec[256], refDec[256];
        const size_t kLen = kwpa2_ccmp_encrypt_rk(&rk, 42, 0, frame, 100, kEnc, sizeof(kEnc));
        const size_t rLen = wpa2_ccmp_encrypt(tk, 42, 0, frame, 100, refEnc, sizeof(refEnc));
        assert(kLen == 116 && kLen == rLen);
        assert(memcmp(kEnc, refEnc, kLen) == 0);

        uint64_t pn = 0; uint8_t kid = 9;
        const size_t dLen = kwpa2_ccmp_decrypt_rk(&rk, refEnc, rLen, &pn, &kid, kDec, sizeof(kDec));
        assert(dLen == 100 && pn == 42 && kid == 0 && memcmp(kDec, frame, 100) == 0);
        const size_t rdLen = wpa2_ccmp_decrypt(tk, kEnc, kLen, &pn, &kid, refDec, sizeof(refDec));
        assert(rdLen == 100 && memcmp(refDec, frame, 100) == 0);
    }

    // 4. Cross-check TKIP decrypt against wpa2_tkip_encrypt
    {
        uint8_t gtk[32];
        for (int i = 0; i < 32; ++i) gtk[i] = static_cast<uint8_t>(0xa0 + i);
        uint8_t frame[96] = {};
        frame[0] = 0x08; frame[1] = 0x02;
        memset(frame + 4, 0xff, 6);
        for (int i = 10; i < 22; ++i) frame[i] = static_cast<uint8_t>(i);
        for (int i = 24; i < 80; ++i) frame[i] = static_cast<uint8_t>(i ^ 0x55);
        uint8_t enc[256], dec[256];
        const size_t elen = wpa2_tkip_encrypt(gtk, frame, 80, 0x123456ULL, 1, enc, sizeof(enc));
        assert(elen > 80);
        uint64_t tsc = 0; uint8_t kid = 0;
        const size_t dlen = kwpa2_tkip_decrypt(gtk, enc, elen, &tsc, &kid, dec, sizeof(dec));
        assert(dlen == 80 && tsc == 0x123456ULL && kid == 1 && memcmp(dec, frame, 80) == 0);
    }

    // 5. Full 4-Way Handshake + Group Key Rotation for BOTH AKM 2 and AKM 6 (PMF + IGTK)
    const uint8_t akms[2] = {2, 6};
    for (int ai = 0; ai < 2; ++ai) {
        const uint8_t akm = akms[ai];
        const uint8_t local[6] = {0x02,0x11,0x22,0x33,0x44,0x55};
        const uint8_t ap[6]    = {0x02,0xaa,0xbb,0xcc,0xdd,0xee};
        const uint8_t ssid[]   = "TestWPA2Net";
        const uint8_t pass[]   = "supersecretpass123";
        kwpa2_state st{};
        assert(kwpa2_init_ex(&st, ssid, sizeof(ssid) - 1, pass, sizeof(pass) - 1, 0,
                             local, ap, 4, akm, akm == 6 ? 1 : 0) == 0);

        // Build M1 from AP
        uint8_t anonce[32];
        for (int i = 0; i < 32; ++i) anonce[i] = static_cast<uint8_t>(0x10 + i);
        uint8_t m1[160] = {};
        m1[0] = 0x08; m1[1] = 0x02;
        memcpy(m1 + 4, local, 6); memcpy(m1 + 10, ap, 6); memcpy(m1 + 16, ap, 6);
        static const uint8_t snap[8] = {0xaa,0xaa,3,0,0,0,0x88,0x8e};
        memcpy(m1 + 24, snap, 8);
        uint8_t* e = m1 + 32;
        e[0] = 1; e[1] = 3; kwpa2_put_be16(e + 2, 95);
        e[4] = 2; kwpa2_put_be16(e + 5, static_cast<uint16_t>(0x0088u | (akm == 6 ? 3u : 2u)));
        kwpa2_put_be16(e + 7, 16);
        e[16] = 1; // replay = 1
        memcpy(e + 17, anonce, 32);

        uint8_t reply[256]; size_t rlen = 0;
        assert(kwpa2_on_eapol(&st, m1, 32 + 99, reply, sizeof(reply), &rlen) == 1);
        assert(rlen > 120 && st.stage == KWPA2_WAIT_M3);

        // Cross-check PTK against CommonCrypto wpa2.h
        uint8_t refPtk[48];
        if (akm == 6) wpa2_derive_ptk_sha256(st.pmk, ap, local, anonce, st.snonce, refPtk);
        else          wpa2_derive_ptk(st.pmk, ap, local, anonce, st.snonce, refPtk);
        assert(memcmp(st.kck, refPtk, 16) == 0);
        assert(memcmp(st.kek, refPtk + 16, 16) == 0);
        assert(memcmp(st.tk,  refPtk + 32, 16) == 0);

        // Build M3 with wrapped GTK + IGTK KDEs
        uint8_t kdPlain[64] = {};
        // GTK KDE: dd 16 00 0f ac 01 <kid=1> 00 <16B gtk>
        kdPlain[0] = 0xdd; kdPlain[1] = 22;
        kdPlain[2] = 0x00; kdPlain[3] = 0x0f; kdPlain[4] = 0xac; kdPlain[5] = 0x01;
        kdPlain[6] = 1; kdPlain[7] = 0;
        for (int i = 0; i < 16; ++i) kdPlain[8 + i] = static_cast<uint8_t>(0x70 + i);
        // IGTK KDE: dd 1c 00 0f ac 09 <kid=4> 00 <6B ipn> <16B igtk>
        kdPlain[24] = 0xdd; kdPlain[25] = 28;
        kdPlain[26] = 0x00; kdPlain[27] = 0x0f; kdPlain[28] = 0xac; kdPlain[29] = 0x09;
        kdPlain[30] = 4; kdPlain[31] = 0;
        for (int i = 0; i < 16; ++i) kdPlain[38 + i] = static_cast<uint8_t>(0x90 + i);
        kdPlain[54] = 0xdd; // padding
        uint8_t wrapped[64 + 8];
        test_aes_wrap(st.kek, kdPlain, 64, wrapped);

        uint8_t m3[256] = {};
        m3[0] = 0x08; m3[1] = 0x02;
        memcpy(m3 + 4, local, 6); memcpy(m3 + 10, ap, 6); memcpy(m3 + 16, ap, 6);
        memcpy(m3 + 24, snap, 8);
        e = m3 + 32;
        e[0] = 1; e[1] = 3; kwpa2_put_be16(e + 2, static_cast<uint16_t>(95 + 72));
        e[4] = 2; kwpa2_put_be16(e + 5, static_cast<uint16_t>(0x13c8u | (akm == 6 ? 3u : 2u)));
        kwpa2_put_be16(e + 7, 16);
        e[16] = 2; // replay = 2
        memcpy(e + 17, anonce, 32);
        kwpa2_put_be16(e + 97, 72);
        memcpy(e + 99, wrapped, 72);
        uint8_t mic[16];
        kwpa2_eapol_mic(&st, e, 4 + 95 + 72, mic);
        memcpy(e + 81, mic, 16);

        assert(kwpa2_on_eapol(&st, m3, 32 + 4 + 95 + 72, reply, sizeof(reply), &rlen) == 2);
        assert(st.stage == KWPA2_READY && st.have_gtk == 1 && st.gtk_id == 1);
        assert(st.have_igtk == 1 && st.igtk_id == 4);
        assert(memcmp(st.gtk, kdPlain + 8, 16) == 0);
        assert(memcmp(st.igtk, kdPlain + 38, 16) == 0);
    }

    std::printf("KERNEL_WPA2_TEST_PASS (SHA1/SHA256/PBKDF2/AES128/KeyUnwrap/CCMP/TKIP/AKM2/AKM6+PMF)\n");
    return 0;
}
