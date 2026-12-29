#ifndef MTK_WPA2_H
#define MTK_WPA2_H
#include <CommonCrypto/CommonCrypto.h>
#include <CommonCrypto/CommonHMAC.h>
#include <CommonCrypto/CommonKeyDerivation.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "mtk_review.h"

/* IEEE 802.11i WPA2-Personal (PSK + CCMP-128, with TKIP GTK mixed-mode) software crypto & 4-Way Handshake. */

enum wpa2_stage { WPA2_OFF, WPA2_WAIT_M1, WPA2_WAIT_M3, WPA2_READY, WPA2_FAILED };
enum wpa2_key_kind { WPA2_KEY_NONE, WPA2_KEY_M1, WPA2_KEY_M3, WPA2_KEY_GROUP };

struct wpa2_state {
    enum wpa2_stage stage;
    uint8_t pmk[32], kck[16], kek[16], tk[16], gtk[32], igtk[16];
    uint8_t anonce[32], snonce[32], replay[8];
    uint8_t local[6], ap[6];
    uint8_t rsn_ie[22];
    uint8_t group_cipher, gtk_id, gtk_len, have_gtk;
    uint8_t akm, pmf, key_ver, igtk_id, have_igtk;
    uint64_t replay_counter;
    uint8_t last_key_kind;
    uint64_t tx_pn, rx_pn_ucast[16], rx_pn_bcast;
    unsigned m1_count, m3_count, g1_count, decrypt_ok, decrypt_err, replay_drop;
};

static int wpa2_ct_eq(const uint8_t *a,const uint8_t *b,size_t n){
    uint8_t diff=0;
    for(size_t i=0;i<n;i++)diff|=(uint8_t)(a[i]^b[i]);
    return diff==0;
}

static uint16_t wpa2_be16(const uint8_t *p){return (uint16_t)(((unsigned)p[0]<<8)|p[1]);}
static void wpa2_put_be16(uint8_t *p,uint16_t v){p[0]=(uint8_t)(v>>8);p[1]=(uint8_t)v;}
static uint64_t wpa2_be64(const uint8_t *p){
    uint64_t value=0;
    for(int i=0;i<8;i++)value=(value<<8)|p[i];
    return value;
}
static unsigned wpa2_tid(const uint8_t *frame){
    return frame[0]==0x88?(unsigned)(frame[24]&0x0f):0;
}
static int wpa2_unicast_replay_accept(struct wpa2_state *w,unsigned tid,uint64_t pn){
    if(tid>=16 || !pn || pn<=w->rx_pn_ucast[tid])return 0;
    w->rx_pn_ucast[tid]=pn;
    return 1;
}

static int wpa2_hex_nibble(char c){
    if(c>='0' && c<='9')return c-'0';
    if(c>='a' && c<='f')return c-'a'+10;
    if(c>='A' && c<='F')return c-'A'+10;
    return -1;
}

/* Derive 32-byte PMK from ASCII passphrase (8..63) or 64-hex raw PSK. */
static int wpa2_derive_pmk(const char *pass,const uint8_t *ssid,size_t ssid_len,uint8_t pmk[32]){
    if(!pass || !ssid || !ssid_len || ssid_len>32)return -1;
    size_t plen=strlen(pass);
    if(plen==64){
        int all_hex=1;
        for(size_t i=0;i<64;i++)if(wpa2_hex_nibble(pass[i])<0){all_hex=0;break;}
        if(all_hex){
            for(size_t i=0;i<32;i++)
                pmk[i]=(uint8_t)((wpa2_hex_nibble(pass[2*i])<<4)|wpa2_hex_nibble(pass[2*i+1]));
            return 0;
        }
    }
    if(plen<8 || plen>63)return -1;
    return CCKeyDerivationPBKDF(kCCPBKDF2,pass,plen,ssid,ssid_len,
                                kCCPRFHmacAlgSHA1,4096,pmk,32)==kCCSuccess?0:-1;
}

static void wpa2_hmac_sha1(const uint8_t *key,size_t klen,const uint8_t *data,size_t dlen,uint8_t out[20]){
    CCHmac(kCCHmacAlgSHA1,key,klen,data,dlen,out);
}

static void wpa2_hmac_sha256(const uint8_t *key,size_t klen,const uint8_t *data,size_t dlen,uint8_t out[32]){
    CCHmac(kCCHmacAlgSHA256,key,klen,data,dlen,out);
}

/* IEEE 802.11i PRF-384 for PTK (AKM 2: HMAC-SHA1). */
static void wpa2_derive_ptk(const uint8_t pmk[32],const uint8_t aa[6],const uint8_t spa[6],
                            const uint8_t anonce[32],const uint8_t snonce[32],uint8_t ptk[48]){
    static const char label[]="Pairwise key expansion";
    uint8_t buf[sizeof label+76+1];
    size_t pos=0;
    memcpy(buf+pos,label,sizeof label); pos+=sizeof label; /* includes NUL */
    if(memcmp(aa,spa,6)<0){memcpy(buf+pos,aa,6);memcpy(buf+pos+6,spa,6);}
    else{memcpy(buf+pos,spa,6);memcpy(buf+pos+6,aa,6);}
    pos+=12;
    if(memcmp(anonce,snonce,32)<0){memcpy(buf+pos,anonce,32);memcpy(buf+pos+32,snonce,32);}
    else{memcpy(buf+pos,snonce,32);memcpy(buf+pos+32,anonce,32);}
    pos+=64;
    uint8_t out[60];
    for(uint8_t i=0;i<3;i++){
        buf[pos]=i;
        wpa2_hmac_sha1(pmk,32,buf,pos+1,out+i*20);
    }
    memcpy(ptk,out,48);
    memset(out,0,sizeof out);
}

/* IEEE 802.11w KDF-SHA256-384 for PTK (AKM 6: PSK-SHA256). */
static void wpa2_derive_ptk_sha256(const uint8_t pmk[32],const uint8_t aa[6],const uint8_t spa[6],
                                   const uint8_t anonce[32],const uint8_t snonce[32],uint8_t ptk[48]){
    static const char label[22]={'P','a','i','r','w','i','s','e',' ','k','e','y',' ',
                                 'e','x','p','a','n','s','i','o','n'};
    uint8_t buf[2+22+76+2];
    size_t pos=2;
    memcpy(buf+pos,label,22); pos+=22; /* KDF-SHA256 omits NUL */
    if(memcmp(aa,spa,6)<0){memcpy(buf+pos,aa,6);memcpy(buf+pos+6,spa,6);}
    else{memcpy(buf+pos,spa,6);memcpy(buf+pos+6,aa,6);}
    pos+=12;
    if(memcmp(anonce,snonce,32)<0){memcpy(buf+pos,anonce,32);memcpy(buf+pos+32,snonce,32);}
    else{memcpy(buf+pos,snonce,32);memcpy(buf+pos+32,anonce,32);}
    pos+=64;
    buf[pos++]=0x80; buf[pos++]=0x01; /* Length = 384 bits (LE16) */
    uint8_t out[64];
    for(uint16_t i=1;i<=2;i++){
        buf[0]=(uint8_t)(i&0xffu);
        buf[1]=(uint8_t)(i>>8);
        wpa2_hmac_sha256(pmk,32,buf,pos,out+(i-1)*32);
    }
    memcpy(ptk,out,48);
    memset(out,0,sizeof out);
}

static void wpa2_eapol_mic(const struct wpa2_state *w,const uint8_t *msg,size_t len,uint8_t mic16[16]){
    if(w->akm==6){
        uint8_t d[32];
        wpa2_hmac_sha256(w->kck,16,msg,len,d);
        memcpy(mic16,d,16);
        memset(d,0,sizeof d);
    }else{
        uint8_t d[20];
        wpa2_hmac_sha1(w->kck,16,msg,len,d);
        memcpy(mic16,d,16);
        memset(d,0,sizeof d);
    }
}

static int wpa2_aes_ecb(const uint8_t key[16],int encrypt,const uint8_t in[16],uint8_t out[16]){
    size_t moved=0;
    return CCCrypt(encrypt?kCCEncrypt:kCCDecrypt,kCCAlgorithmAES128,kCCOptionECBMode,
                   key,16,NULL,in,16,out,16,&moved)==kCCSuccess && moved==16 ? 0 : -1;
}

/* RFC 3394 AES-128 Key Unwrap. */
static int wpa2_aes_unwrap(const uint8_t kek[16],const uint8_t *cipher,size_t clen,
                           uint8_t *plain,size_t *plen){
    if(clen<24 || (clen%8)!=0 || clen>520)return -1;
    size_t n=(clen/8)-1;
    uint8_t a[8], r[512], b[16], dec[16];
    memcpy(a,cipher,8);
    memcpy(r,cipher+8,n*8);
    for(int j=5;j>=0;j--){
        for(size_t i=n;i>=1;i--){
            uint64_t t=(uint64_t)n*(uint64_t)j+(uint64_t)i;
            memcpy(b,a,8);
            for(int k=0;k<8;k++)b[7-k]^=(uint8_t)(t>>(k*8));
            memcpy(b+8,r+(i-1)*8,8);
            if(wpa2_aes_ecb(kek,0,b,dec))return -1;
            memcpy(a,dec,8);
            memcpy(r+(i-1)*8,dec+8,8);
        }
    }
    static const uint8_t iv[8]={0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6,0xa6};
    if(!wpa2_ct_eq(a,iv,8)){memset(r,0,sizeof r);return -1;}
    memcpy(plain,r,n*8);
    *plen=n*8;
    memset(r,0,sizeof r);
    return 0;
}

/* Build CCMP-128 AAD (22B for non-QoS, 24B for QoS) and 13B Nonce per IEEE 802.11-2012 11.4.3.3. */
static size_t wpa2_ccmp_aad_nonce(const uint8_t *hdr,size_t hlen,uint64_t pn,
                                  uint8_t aad[30],uint8_t nonce[13]){
    int qos=(hdr[0]&0x8c)==0x88;
    aad[0]=(uint8_t)(hdr[0]&0x8f);
    aad[1]=(uint8_t)((hdr[1]&0xc7)|0x40);
    memcpy(aad+2,hdr+4,18);
    aad[20]=(uint8_t)(hdr[22]&0x0f);
    aad[21]=0;
    size_t alen=22;
    uint8_t prio=0;
    if(qos && hlen>=26){
        prio=(uint8_t)(hdr[24]&0x0f);
        aad[22]=prio;
        aad[23]=0;
        alen=24;
    }
    nonce[0]=prio;
    memcpy(nonce+1,hdr+10,6);
    for(int i=0;i<6;i++)nonce[7+i]=(uint8_t)(pn>>((5-i)*8));
    return alen;
}

static int wpa2_ccm_mic(const uint8_t key[16],const uint8_t nonce[13],
                        const uint8_t *aad,size_t alen,const uint8_t *msg,size_t mlen,
                        uint8_t mic[8]){
    uint8_t x[16]={0}, b[16];
    /* B_0: Flags = 0x59 (Adata=1, M'=3 (8B MIC), L'=1 (2B len)) */
    b[0]=0x59;
    memcpy(b+1,nonce,13);
    b[14]=(uint8_t)(mlen>>8);
    b[15]=(uint8_t)mlen;
    if(wpa2_aes_ecb(key,1,b,x))return -1;
    /* AAD blocks: 2-byte length prefix + aad padded to 16B */
    uint8_t abuf[32]={0};
    abuf[0]=(uint8_t)(alen>>8);
    abuf[1]=(uint8_t)alen;
    memcpy(abuf+2,aad,alen);
    size_t atot=((2+alen+15)/16)*16;
    for(size_t off=0;off<atot;off+=16){
        for(int i=0;i<16;i++)b[i]=x[i]^abuf[off+i];
        if(wpa2_aes_ecb(key,1,b,x))return -1;
    }
    /* Message blocks */
    for(size_t off=0;off<mlen;off+=16){
        memset(b,0,16);
        size_t chunk=mlen-off<16?mlen-off:16;
        memcpy(b,msg+off,chunk);
        for(int i=0;i<16;i++)b[i]^=x[i];
        if(wpa2_aes_ecb(key,1,b,x))return -1;
    }
    memcpy(mic,x,8);
    return 0;
}

static int wpa2_ccm_ctr(const uint8_t key[16],const uint8_t nonce[13],
                        const uint8_t *in,uint8_t *out,size_t len,
                        const uint8_t mic_in[8],uint8_t mic_out[8]){
    uint8_t ctr[16]={0}, s[16];
    ctr[0]=0x01; /* L'=1 */
    memcpy(ctr+1,nonce,13);
    /* S_0 masks MIC */
    if(wpa2_aes_ecb(key,1,ctr,s))return -1;
    for(int i=0;i<8;i++)mic_out[i]=mic_in[i]^s[i];
    /* S_1..S_m encrypts/decrypts payload */
    uint16_t blk=1;
    for(size_t off=0;off<len;off+=16,blk++){
        ctr[14]=(uint8_t)(blk>>8);
        ctr[15]=(uint8_t)blk;
        if(wpa2_aes_ecb(key,1,ctr,s))return -1;
        size_t chunk=len-off<16?len-off:16;
        for(size_t i=0;i<chunk;i++)out[off+i]=in[off+i]^s[i];
    }
    return 0;
}

static size_t wpa2_ccmp_encrypt(const uint8_t key[16],uint64_t pn,uint8_t key_id,
                                const uint8_t *plain,size_t plen,uint8_t *out,size_t cap){
    if(plen<24 || (plain[0]!=0x08 && plain[0]!=0x88))return 0;
    size_t hlen=plain[0]==0x88?26:24;
    if(plen<=hlen || plen+16>cap || pn==0 || pn>0xffffffffffffULL)return 0;
    size_t mlen=plen-hlen;
    memcpy(out,plain,hlen);
    out[1]|=0x40; /* Protected */
    uint8_t *ccmp=out+hlen;
    ccmp[0]=(uint8_t)(pn&0xff);
    ccmp[1]=(uint8_t)((pn>>8)&0xff);
    ccmp[2]=0;
    ccmp[3]=(uint8_t)(((key_id&3u)<<6)|0x20u); /* ExtIV */
    ccmp[4]=(uint8_t)((pn>>16)&0xff);
    ccmp[5]=(uint8_t)((pn>>24)&0xff);
    ccmp[6]=(uint8_t)((pn>>32)&0xff);
    ccmp[7]=(uint8_t)((pn>>40)&0xff);
    uint8_t aad[30], nonce[13], mic[8], enc_mic[8];
    size_t alen=wpa2_ccmp_aad_nonce(out,hlen,pn,aad,nonce);
    if(wpa2_ccm_mic(key,nonce,aad,alen,plain+hlen,mlen,mic))return 0;
    if(wpa2_ccm_ctr(key,nonce,plain+hlen,out+hlen+8,mlen,mic,enc_mic))return 0;
    memcpy(out+hlen+8+mlen,enc_mic,8);
    return hlen+8+mlen+8;
}

static size_t wpa2_ccmp_decrypt(const uint8_t key[16],const uint8_t *enc,size_t elen,
                                uint64_t *pn_out,uint8_t *key_id_out,
                                uint8_t *out,size_t cap){
    if(elen<41 || (enc[0]!=0x08 && enc[0]!=0x88) || !(enc[1]&0x40))return 0;
    size_t hlen=enc[0]==0x88?26:24;
    if(elen<=hlen+16 || elen-16>cap)return 0;
    const uint8_t *ccmp=enc+hlen;
    if(!(ccmp[3]&0x20) || ccmp[2])return 0;
    uint64_t pn=((uint64_t)ccmp[0]) | ((uint64_t)ccmp[1]<<8) |
                ((uint64_t)ccmp[4]<<16) | ((uint64_t)ccmp[5]<<24) |
                ((uint64_t)ccmp[6]<<32) | ((uint64_t)ccmp[7]<<40);
    uint8_t key_id=(uint8_t)((ccmp[3]>>6)&3);
    size_t mlen=elen-hlen-16;
    uint8_t aad[30], nonce[13], dec_mic[8], calc_mic[8];
    size_t alen=wpa2_ccmp_aad_nonce(enc,hlen,pn,aad,nonce);
    if(wpa2_ccm_ctr(key,nonce,enc+hlen+8,out+hlen,mlen,enc+hlen+8+mlen,dec_mic))return 0;
    if(wpa2_ccm_mic(key,nonce,aad,alen,out+hlen,mlen,calc_mic))return 0;
    if(!wpa2_ct_eq(dec_mic,calc_mic,8))return 0;
    memcpy(out,enc,hlen);
    out[1]&=(uint8_t)~0x40;
    if(pn_out)*pn_out=pn;
    if(key_id_out)*key_id_out=key_id;
    return hlen+mlen;
}

/* IEEE 802.11i TKIP S-Box (for WPA2 mixed-mode TKIP GTK decryption). */
static uint16_t wpa2_tkip_sbox(uint16_t v){
    static const uint16_t sbox1[256]={
        0xC6A5,0xF884,0xEE99,0xF68D,0xFF0D,0xD6BD,0xDEB1,0x9154,0x6050,0x0203,0xCEA9,0x567D,0xE719,0xB562,0x4DE6,0xEC9A,
        0x8F45,0x1F9D,0x8940,0xFA87,0xEF15,0xB2EB,0x8EC9,0xFB0B,0x41EC,0xB367,0x5FFD,0x45EA,0x23BF,0x53F7,0xE496,0x9B5B,
        0x75C2,0xE11C,0x3DAE,0x4C6A,0x6C5A,0x7E41,0xF502,0x834F,0x685C,0x51F4,0xD134,0xF908,0xE293,0xAB73,0x6253,0x2A3F,
        0x080C,0x9552,0x4665,0x9D5E,0x3028,0x37A1,0x0A0F,0x2FB5,0x0E09,0x2436,0x1B9B,0xDF3D,0xCD26,0x4E69,0x7FCD,0xEA9F,
        0x121B,0x1D9E,0x5874,0x342E,0x362D,0xDCB2,0xB4EE,0x5BFB,0xA4F6,0x764D,0xB761,0x7DCE,0x527B,0xDD3E,0x5E71,0x1397,
        0xA6F5,0xB968,0x0000,0xC12C,0x4060,0xE31F,0x79C8,0xB6ED,0xD4BE,0x8D46,0x67D9,0x724B,0x94DE,0x98D4,0xB0E8,0x854A,
        0xBB6B,0xC52A,0x4FE5,0xED16,0x86C5,0x9AD7,0x6655,0x1194,0x8ACF,0xE910,0x0406,0xFE81,0xA0F0,0x7844,0x25BA,0x4BE3,
        0xA2F3,0x5DFE,0x80C0,0x058A,0x3FAD,0x21BC,0x7048,0xF104,0x63DF,0x77C1,0xAF75,0x4263,0x2030,0xE51A,0xFD0E,0xBF6D,
        0x814C,0x1814,0x2635,0xC32F,0xBEE1,0x35A2,0x88CC,0x2E39,0x9357,0x55F2,0xFC82,0x7A47,0xC8AC,0xBAE7,0x322B,0xE695,
        0xC0A0,0x1998,0x9ED1,0xA37F,0x4466,0x547E,0x3BAB,0x0B83,0x8CCA,0xC729,0x6BD3,0x283C,0xA779,0xBCE2,0x161D,0xAD76,
        0xDB3B,0x6456,0x744E,0x141E,0x92DB,0x0C0A,0x486C,0xB8E4,0x9F5D,0xBD6E,0x43EF,0xC4A6,0x39A8,0x31A4,0xD337,0xF28B,
        0xD532,0x8B43,0x6E59,0xDAB7,0x018C,0xB164,0x9CD2,0x49E0,0xD8B4,0xACFA,0xF307,0xCF25,0xCAAF,0xF48E,0x47E9,0x1018,
        0x6FD5,0xF088,0x4A6F,0x5C72,0x3824,0x57F1,0x73C7,0x9751,0xCB23,0xA17C,0xE89C,0x3E21,0x96DD,0x61DC,0x0D86,0x0F85,
        0xE090,0x7C42,0x71C4,0xCCAA,0x90D8,0x0605,0xF701,0x1C12,0xC2A3,0x6A5F,0xAEF9,0x69D0,0x1791,0x9958,0x3A27,0x27B9,
        0xD938,0xEB13,0x2BB3,0x2233,0xD2BB,0xA970,0x0789,0x33A7,0x2DB6,0x3C22,0x1592,0xC920,0x8749,0xAAFF,0x5078,0xA57A,
        0x038F,0x59F8,0x0980,0x1A17,0x65DA,0xD731,0x84C6,0xD0B8,0x82C3,0x29B0,0x5A77,0x1E11,0x7BCB,0xA8FC,0x6DD6,0x2C3A
    };
    static const uint16_t sbox2[256]={
        0xA5C6,0x84F8,0x99EE,0x8DF6,0x0DFF,0xBDD6,0xB1DE,0x5491,0x5060,0x0302,0xA9CE,0x7D56,0x19E7,0x62B5,0xE64D,0x9AEC,
        0x458F,0x9D1F,0x4089,0x87FA,0x15EF,0xEBB2,0xC98E,0x0BFB,0xEC41,0x67B3,0xFD5F,0xEA45,0xBF23,0xF753,0x96E4,0x5B9B,
        0xC275,0x1CE1,0xAE3D,0x6A4C,0x5A6C,0x417E,0x02F5,0x4F83,0x5C68,0xF451,0x34D1,0x08F9,0x93E2,0x73AB,0x5362,0x3F2A,
        0x0C08,0x5295,0x6546,0x5E9D,0x2830,0xA137,0x0F0A,0xB52F,0x090E,0x3624,0x9B1B,0x3DDF,0x26CD,0x694E,0xCD7F,0x9FEA,
        0x1B12,0x9E1D,0x7458,0x2E34,0x2D36,0xB2DC,0xEEB4,0xFB5B,0xF6A4,0x4D76,0x61B7,0xCE7D,0x7B52,0x3EDD,0x715E,0x9713,
        0xF5A6,0x68B9,0x0000,0x2CC1,0x6040,0x1FE3,0xC879,0xEDB6,0xBED4,0x468D,0xD967,0x4B72,0xDE94,0xD498,0xE8B0,0x4A85,
        0x6BBB,0x2AC5,0xE54F,0x16ED,0xC586,0xD79A,0x5566,0x9411,0xCF8A,0x10E9,0x0604,0x81FE,0xF0A0,0x4478,0xBA25,0xE34B,
        0xF3A2,0xFE5D,0xC080,0x8A05,0xAD3F,0xBC21,0x4870,0x04F1,0xDF63,0xC177,0x75AF,0x6342,0x3020,0x1AE5,0x0EFD,0x6DBF,
        0x4C81,0x1418,0x3526,0x2FC3,0xE1BE,0xA235,0xCC88,0x392E,0x5793,0xF255,0x82FC,0x477A,0xACC8,0xE7BA,0x2B32,0x95E6,
        0xA0C0,0x9819,0xD19E,0x7FA3,0x6644,0x7E54,0xAB3B,0x830B,0xCA8C,0x29C7,0xD36B,0x3C28,0x79A7,0xE2BC,0x1D16,0x76AD,
        0x3BDB,0x5664,0x4E74,0x1E14,0xDB92,0x0A0C,0x6C48,0xE4B8,0x5D9F,0x6EBD,0xEF43,0xA6C4,0xA839,0xA431,0x37D3,0x8BF2,
        0x32D5,0x438B,0x596E,0xB7DA,0x8C01,0x64B1,0xD29C,0xE049,0xB4D8,0xFAAC,0x07F3,0x25CF,0xAFCA,0x8EF4,0xE947,0x1810,
        0xD56F,0x88F0,0x6F4A,0x725C,0x2438,0xF157,0xC773,0x5197,0x23CB,0x7CA1,0x9CE8,0x213E,0xDD96,0xDC61,0x860D,0x850F,
        0x90E0,0x427C,0xC471,0xAACC,0xD890,0x0506,0x01F7,0x121C,0xA3C2,0x5F6A,0xF9AE,0xD069,0x9117,0x5899,0x273A,0xB927,
        0x38D9,0x13EB,0xB32B,0x3322,0xBBD2,0x70A9,0x8907,0xA733,0xB62D,0x223C,0x9215,0x20C9,0x4987,0xFFAA,0x7850,0x7AA5,
        0x8F03,0xF859,0x8009,0x171A,0xDA65,0x31D7,0xC684,0xB8D0,0xC382,0xB029,0x775A,0x111E,0xCB7B,0xFCA8,0xD66D,0x3A2C
    };
    return (uint16_t)(sbox1[v&0xffu]^sbox2[(v>>8)&0xffu]);
}

static uint16_t wpa2_tkip_rotr1(uint16_t v){return (uint16_t)((v>>1)|((v&1u)<<15));}
static uint16_t wpa2_tkip_mk16(uint8_t hi,uint8_t lo){return (uint16_t)(((uint16_t)hi<<8)|lo);}

static void wpa2_tkip_mix(const uint8_t tk[16],const uint8_t ta[6],uint32_t iv32,uint16_t iv16,uint8_t rc4key[16]){
    uint16_t ttak[5];
    ttak[0]=(uint16_t)(iv32&0xffffu);
    ttak[1]=(uint16_t)(iv32>>16);
    ttak[2]=wpa2_tkip_mk16(ta[1],ta[0]);
    ttak[3]=wpa2_tkip_mk16(ta[3],ta[2]);
    ttak[4]=wpa2_tkip_mk16(ta[5],ta[4]);
    for(uint16_t i=0;i<8;i++){
        size_t j=2u*(i&1u);
        ttak[0]=(uint16_t)(ttak[0]+wpa2_tkip_sbox((uint16_t)(ttak[4]^wpa2_tkip_mk16(tk[1+j],tk[0+j]))));
        ttak[1]=(uint16_t)(ttak[1]+wpa2_tkip_sbox((uint16_t)(ttak[0]^wpa2_tkip_mk16(tk[5+j],tk[4+j]))));
        ttak[2]=(uint16_t)(ttak[2]+wpa2_tkip_sbox((uint16_t)(ttak[1]^wpa2_tkip_mk16(tk[9+j],tk[8+j]))));
        ttak[3]=(uint16_t)(ttak[3]+wpa2_tkip_sbox((uint16_t)(ttak[2]^wpa2_tkip_mk16(tk[13+j],tk[12+j]))));
        ttak[4]=(uint16_t)(ttak[4]+wpa2_tkip_sbox((uint16_t)(ttak[3]^wpa2_tkip_mk16(tk[1+j],tk[0+j])))+i);
    }
    uint16_t ppk[6];
    for(int i=0;i<5;i++)ppk[i]=ttak[i];
    ppk[5]=(uint16_t)(ttak[4]+iv16);
    ppk[0]=(uint16_t)(ppk[0]+wpa2_tkip_sbox((uint16_t)(ppk[5]^wpa2_tkip_mk16(tk[1],tk[0]))));
    ppk[1]=(uint16_t)(ppk[1]+wpa2_tkip_sbox((uint16_t)(ppk[0]^wpa2_tkip_mk16(tk[3],tk[2]))));
    ppk[2]=(uint16_t)(ppk[2]+wpa2_tkip_sbox((uint16_t)(ppk[1]^wpa2_tkip_mk16(tk[5],tk[4]))));
    ppk[3]=(uint16_t)(ppk[3]+wpa2_tkip_sbox((uint16_t)(ppk[2]^wpa2_tkip_mk16(tk[7],tk[6]))));
    ppk[4]=(uint16_t)(ppk[4]+wpa2_tkip_sbox((uint16_t)(ppk[3]^wpa2_tkip_mk16(tk[9],tk[8]))));
    ppk[5]=(uint16_t)(ppk[5]+wpa2_tkip_sbox((uint16_t)(ppk[4]^wpa2_tkip_mk16(tk[11],tk[10]))));
    ppk[0]=(uint16_t)(ppk[0]+wpa2_tkip_rotr1((uint16_t)(ppk[5]^wpa2_tkip_mk16(tk[13],tk[12]))));
    ppk[1]=(uint16_t)(ppk[1]+wpa2_tkip_rotr1((uint16_t)(ppk[0]^wpa2_tkip_mk16(tk[15],tk[14]))));
    ppk[2]=(uint16_t)(ppk[2]+wpa2_tkip_rotr1(ppk[1]));
    ppk[3]=(uint16_t)(ppk[3]+wpa2_tkip_rotr1(ppk[2]));
    ppk[4]=(uint16_t)(ppk[4]+wpa2_tkip_rotr1(ppk[3]));
    ppk[5]=(uint16_t)(ppk[5]+wpa2_tkip_rotr1(ppk[4]));
    rc4key[0]=(uint8_t)(iv16>>8);
    rc4key[1]=(uint8_t)(((iv16>>8)|0x20u)&0x7fu);
    rc4key[2]=(uint8_t)(iv16&0xffu);
    rc4key[3]=(uint8_t)(((ppk[5]^wpa2_tkip_mk16(tk[1],tk[0]))>>1)&0xffu);
    for(int i=0;i<6;i++){
        rc4key[4+i*2]=(uint8_t)(ppk[i]&0xffu);
        rc4key[5+i*2]=(uint8_t)(ppk[i]>>8);
    }
}

static void wpa2_rc4_crypt(const uint8_t key[16],const uint8_t *in,uint8_t *out,size_t len){
    uint8_t s[256];
    for(int i=0;i<256;i++)s[i]=(uint8_t)i;
    uint8_t j=0;
    for(int i=0;i<256;i++){
        j=(uint8_t)(j+s[i]+key[i&15]);
        uint8_t t=s[i]; s[i]=s[j]; s[j]=t;
    }
    uint8_t a=0,b=0;
    for(size_t k=0;k<len;k++){
        a=(uint8_t)(a+1);
        b=(uint8_t)(b+s[a]);
        uint8_t t=s[a]; s[a]=s[b]; s[b]=t;
        out[k]=(uint8_t)(in[k]^s[(uint8_t)(s[a]+s[b])]);
    }
}

static uint32_t wpa2_crc32(const uint8_t *p,size_t len){
    uint32_t c=0xffffffffu;
    for(size_t i=0;i<len;i++){
        c^=p[i];
        for(int b=0;b<8;b++)c=(c>>1)^(0xedb88320u&(-(int32_t)(c&1u)));
    }
    return ~c;
}

static uint32_t wpa2_le32r(const uint8_t *p){
    return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)|((uint32_t)p[3]<<24);
}
static void wpa2_le32w(uint8_t *p,uint32_t v){
    p[0]=(uint8_t)v; p[1]=(uint8_t)(v>>8); p[2]=(uint8_t)(v>>16); p[3]=(uint8_t)(v>>24);
}
static void wpa2_michael_block(uint32_t *lp,uint32_t *rp){
    uint32_t l=*lp, r=*rp;
    r^=(l<<17)|(l>>15); l+=r;
    r^=((l&0xff00ff00u)>>8)|((l&0x00ff00ffu)<<8); l+=r;
    r^=(l<<3)|(l>>29); l+=r;
    r^=(l>>2)|(l<<30); l+=r;
    *lp=l; *rp=r;
}
static void wpa2_michael_mic(const uint8_t key[8],const uint8_t da[6],const uint8_t sa[6],
                             uint8_t prio,const uint8_t *data,size_t len,uint8_t mic[8]){
    uint32_t l=wpa2_le32r(key), r=wpa2_le32r(key+4);
    uint8_t hdr[16];
    memcpy(hdr,da,6); memcpy(hdr+6,sa,6);
    hdr[12]=prio; hdr[13]=0; hdr[14]=0; hdr[15]=0;
    for(size_t i=0;i<16;i+=4){l^=wpa2_le32r(hdr+i); wpa2_michael_block(&l,&r);}
    size_t pos=0;
    while(pos+4<=len){l^=wpa2_le32r(data+pos); wpa2_michael_block(&l,&r); pos+=4;}
    uint32_t tail=0x5au;
    size_t rem=len-pos;
    if(rem==1)tail=data[pos]|(0x5au<<8);
    else if(rem==2)tail=data[pos]|((uint32_t)data[pos+1]<<8)|(0x5au<<16);
    else if(rem==3)tail=data[pos]|((uint32_t)data[pos+1]<<8)|((uint32_t)data[pos+2]<<16)|(0x5au<<24);
    l^=tail; wpa2_michael_block(&l,&r);
    wpa2_michael_block(&l,&r);
    wpa2_le32w(mic,l); wpa2_le32w(mic+4,r);
}

/* Encrypt an 802.11 data frame with TKIP (used for unit tests). Returns output length or 0. */
static size_t wpa2_tkip_encrypt(const uint8_t gtk[32],const uint8_t *plain,size_t plen,
                                uint64_t tsc,uint8_t key_id,uint8_t *out,size_t cap){
    if(plen<24 || (plain[0]!=0x08 && plain[0]!=0x88))return 0;
    size_t hlen=plain[0]==0x88?26:24;
    if(plen<hlen)return 0;
    size_t mlen=plen-hlen;
    if(hlen+8+mlen+8+4>cap)return 0;
    memcpy(out,plain,hlen);
    out[1]|=0x40;
    uint16_t iv16=(uint16_t)(tsc&0xffffu);
    uint32_t iv32=(uint32_t)((tsc>>16)&0xffffffffu);
    uint8_t *iv=out+hlen;
    iv[0]=(uint8_t)(iv16>>8);
    iv[1]=(uint8_t)(((iv16>>8)|0x20u)&0x7fu);
    iv[2]=(uint8_t)(iv16&0xffu);
    iv[3]=(uint8_t)(((key_id&3u)<<6)|0x20u);
    iv[4]=(uint8_t)(iv32&0xffu);
    iv[5]=(uint8_t)((iv32>>8)&0xffu);
    iv[6]=(uint8_t)((iv32>>16)&0xffu);
    iv[7]=(uint8_t)((iv32>>24)&0xffu);
    uint8_t *body=out+hlen+8;
    memcpy(body,plain+hlen,mlen);
    uint8_t prio=(plain[0]==0x88)?(uint8_t)(plain[24]&0x0fu):0;
    const uint8_t *da=plain+4, *sa=(plain[1]&0x02u)?(plain+16):(plain+10);
    wpa2_michael_mic(gtk+16,da,sa,prio,plain+hlen,mlen,body+mlen);
    uint32_t icv=wpa2_crc32(body,mlen+8);
    wpa2_le32w(body+mlen+8,icv);
    uint8_t rc4key[16];
    wpa2_tkip_mix(gtk,plain+10,iv32,iv16,rc4key);
    wpa2_rc4_crypt(rc4key,body,body,mlen+12);
    return hlen+8+mlen+12;
}

/* Decrypt an 802.11 TKIP-protected group frame (FromDS=1). Returns plaintext length or 0. */
static size_t wpa2_tkip_decrypt(const uint8_t gtk[32],const uint8_t *enc,size_t elen,
                                uint64_t *pn_out,uint8_t *key_id_out,uint8_t *out,size_t cap){
    if(elen<44 || (enc[0]!=0x08 && enc[0]!=0x88) || !(enc[1]&0x40u))return 0;
    size_t hlen=enc[0]==0x88?26:24;
    if(elen<hlen+8+8+4)return 0;
    const uint8_t *iv=enc+hlen;
    if(!(iv[3]&0x20u))return 0; /* ExtIV must be set for TKIP */
    uint8_t key_id=(uint8_t)(iv[3]>>6);
    uint16_t iv16=(uint16_t)(((uint16_t)iv[0]<<8)|iv[2]);
    uint32_t iv32=(uint32_t)iv[4]|((uint32_t)iv[5]<<8)|((uint32_t)iv[6]<<16)|((uint32_t)iv[7]<<24);
    uint64_t tsc=((uint64_t)iv32<<16)|iv16;
    size_t clen=elen-hlen-8; /* plaintext + 8B Michael MIC + 4B ICV */
    if(clen<12 || hlen+clen>cap)return 0;
    size_t mlen=clen-12;
    uint8_t rc4key[16];
    wpa2_tkip_mix(gtk,enc+10,iv32,iv16,rc4key);
    wpa2_rc4_crypt(rc4key,enc+hlen+8,out+hlen,clen);
    uint32_t calc_icv=wpa2_crc32(out+hlen,mlen+8);
    uint8_t icv_bytes[4];
    wpa2_le32w(icv_bytes,calc_icv);
    if(!wpa2_ct_eq(icv_bytes,out+hlen+mlen+8,4))return 0;
    uint8_t prio=(enc[0]==0x88)?(uint8_t)(enc[24]&0x0fu):0;
    const uint8_t *da=enc+4, *sa=(enc[1]&0x02u)?(enc+16):(enc+10);
    uint8_t calc_mic[8];
    wpa2_michael_mic(gtk+16,da,sa,prio,out+hlen,mlen,calc_mic);
    if(!wpa2_ct_eq(calc_mic,out+hlen+mlen,8))return 0;
    memcpy(out,enc,hlen);
    out[1]&=(uint8_t)~0x40u;
    if(pn_out)*pn_out=tsc;
    if(key_id_out)*key_id_out=key_id;
    return hlen+mlen;
}

/* Parse beacon/probe-resp RSN IE (tag 48). Supports WPA2-PSK (AKM 2) and WPA2-PSK-SHA256 (AKM 6)
 * with CCMP-128 pairwise, CCMP/TKIP group cipher, and 802.11w PMF (MFPC/MFPR). */
static int wpa2_parse_rsn_ex(const uint8_t *f,size_t n,uint8_t *group_cipher,
                             uint8_t *akm_out,uint8_t *pmf_out){
    if(n<36)return 0;
    static const uint8_t oui[3]={0x00,0x0f,0xac};
    for(size_t i=36;i+2<=n;){
        uint8_t id=f[i], len=f[i+1];
        i+=2;
        if(len>n-i)break;
        if(id==48 && len>=20 && le16r(f+i)==1){
            const uint8_t *p=f+i;
            if(memcmp(p+2,oui,3))return 0;
            uint8_t grp=p[5];
            if(grp!=4 && grp!=2)return 0; /* CCMP-128 (4) or TKIP (2) group cipher */
            size_t pos=6;
            if(pos+2>len)return 0;
            unsigned pc=le16r(p+pos); pos+=2;
            if(pos+pc*4>len)return 0;
            int has_ccmp=0;
            for(unsigned k=0;k<pc;k++){
                if(!memcmp(p+pos+k*4,oui,3) && p[pos+k*4+3]==4)has_ccmp=1;
            }
            pos+=pc*4;
            if(!has_ccmp || pos+2>len)return 0;
            unsigned ac=le16r(p+pos); pos+=2;
            if(pos+ac*4>len)return 0;
            int has_psk=0, has_psk256=0;
            for(unsigned k=0;k<ac;k++){
                if(!memcmp(p+pos+k*4,oui,3)){
                    if(p[pos+k*4+3]==2)has_psk=1;
                    else if(p[pos+k*4+3]==6)has_psk256=1;
                }
            }
            pos+=ac*4;
            uint16_t rsn_caps=(pos+2<=len)?le16r(p+pos):0;
            int mfpr=(rsn_caps&0x0040u)!=0;
            int mfpc=(rsn_caps&0x0080u)!=0;
            if(!has_psk && !has_psk256)return 0;
            uint8_t chosen_akm=2;
            uint8_t use_pmf=0;
            if(mfpr){
                chosen_akm=has_psk256?6:2;
                use_pmf=1;
            }else if(!has_psk && has_psk256){
                chosen_akm=6;
                use_pmf=mfpc?1:0;
            }
            if(group_cipher)*group_cipher=grp;
            if(akm_out)*akm_out=chosen_akm;
            if(pmf_out)*pmf_out=use_pmf;
            return 1;
        }
        i+=len;
    }
    return 0;
}

static int wpa2_parse_rsn(const uint8_t *f,size_t n,uint8_t *group_cipher){
    return wpa2_parse_rsn_ex(f,n,group_cipher,NULL,NULL);
}

static void wpa2_build_rsn_ie_ex(uint8_t ie[22],uint8_t group_cipher,uint8_t akm,uint8_t pmf){
    static const uint8_t tpl[22]={
        48,20, 0x01,0x00,
        0x00,0x0f,0xac,0x04, /* group cipher */
        0x01,0x00, 0x00,0x0f,0xac,0x04, /* 1 pairwise: CCMP */
        0x01,0x00, 0x00,0x0f,0xac,0x02, /* 1 AKM: PSK (2) or PSK-SHA256 (6) */
        0x00,0x00 /* RSN caps */
    };
    memcpy(ie,tpl,22);
    ie[7]=group_cipher?group_cipher:4;
    ie[19]=(akm==6)?6:2;
    ie[20]=pmf?0x80u:0x00u; /* MFPC (bit 7) when PMF negotiated */
}

static void wpa2_build_rsn_ie(uint8_t ie[22],uint8_t group_cipher){
    wpa2_build_rsn_ie_ex(ie,group_cipher,2,0);
}

static int wpa2_init_ex(struct wpa2_state *w,const uint8_t *ssid,size_t ssid_len,const char *pass,
                        const uint8_t local[6],const uint8_t ap[6],uint8_t group_cipher,
                        uint8_t akm,uint8_t pmf){
    memset(w,0,sizeof *w);
    if(group_cipher && group_cipher!=4 && group_cipher!=2)return -1;
    if(akm && akm!=2 && akm!=6)return -1;
    if(wpa2_derive_pmk(pass,ssid,ssid_len,w->pmk))return -1;
    memcpy(w->local,local,6);
    memcpy(w->ap,ap,6);
    w->group_cipher=group_cipher?group_cipher:4;
    w->akm=(akm==6)?6:2;
    w->pmf=pmf?1:0;
    w->key_ver=(w->akm==6)?3:2;
    wpa2_build_rsn_ie_ex(w->rsn_ie,w->group_cipher,w->akm,w->pmf);
    arc4random_buf(w->snonce,sizeof w->snonce);
    w->stage=WPA2_WAIT_M1;
    return 0;
}

static int wpa2_init(struct wpa2_state *w,const uint8_t *ssid,size_t ssid_len,const char *pass,
                     const uint8_t local[6],const uint8_t ap[6],uint8_t group_cipher){
    return wpa2_init_ex(w,ssid,ssid_len,pass,local,ap,group_cipher,2,0);
}

static size_t wpa2_build_eapol(const struct wpa2_state *w,uint16_t key_info,
                               const uint8_t *nonce,const uint8_t *key_data,size_t kd_len,
                               uint8_t *out,size_t cap){
    size_t eapol_len=4+95+kd_len;
    size_t total=32+eapol_len;
    if(total>cap)return 0;
    memset(out,0,total);
    out[0]=0x08; out[1]=0x01; /* Data, ToDS=1 */
    memcpy(out+4,w->ap,6);
    memcpy(out+10,w->local,6);
    memcpy(out+16,w->ap,6);
    static const uint8_t eapol_snap[8]={0xaa,0xaa,3,0,0,0,0x88,0x8e};
    memcpy(out+24,eapol_snap,8);
    uint8_t *e=out+32;
    e[0]=1; /* EAPOL v1 */
    e[1]=3; /* EAPOL-Key */
    wpa2_put_be16(e+2,(uint16_t)(95+kd_len));
    e[4]=2; /* RSN Key Descriptor */
    wpa2_put_be16(e+5,key_info);
    wpa2_put_be16(e+7,16); /* Key Length: 16 (CCMP) */
    memcpy(e+9,w->replay,8);
    if(nonce)memcpy(e+17,nonce,32);
    wpa2_put_be16(e+97,(uint16_t)kd_len);
    if(kd_len && key_data)memcpy(e+99,key_data,kd_len);
    uint8_t mic[16];
    wpa2_eapol_mic(w,e,eapol_len,mic);
    memcpy(e+81,mic,16);
    return total;
}

static int wpa2_extract_igtk(const uint8_t *kd,size_t len,uint8_t igtk[16],uint8_t *igtk_id){
    static const uint8_t igtk_oui[4]={0x00,0x0f,0xac,0x09};
    for(size_t i=0;i+2<=len;){
        uint8_t tag=kd[i], l=kd[i+1];
        if(tag==0xdd && l==0)break;
        i+=2;
        if(l>len-i)break;
        if(tag==0xdd && l>=28 && !memcmp(kd+i,igtk_oui,4)){
            *igtk_id=(uint8_t)(kd[i+4]&7);
            memcpy(igtk,kd+i+12,16);
            return 1;
        }
        i+=l;
    }
    return 0;
}

static int wpa2_extract_gtk(const uint8_t *kd,size_t len,uint8_t group_cipher,
                            uint8_t gtk[32],uint8_t *gtk_id,uint8_t *gtk_len){
    static const uint8_t gtk_oui[4]={0x00,0x0f,0xac,0x01};
    const size_t want=(group_cipher==2)?32u:16u;
    for(size_t i=0;i+2<=len;){
        uint8_t tag=kd[i], l=kd[i+1];
        if(tag==0xdd && l==0)break; /* padding */
        i+=2;
        if(l>len-i)break;
        if(tag==0xdd && l>=6+want && !memcmp(kd+i,gtk_oui,4)){
            *gtk_id=(uint8_t)(kd[i+4]&3);
            memcpy(gtk,kd+i+6,want);
            if(gtk_len)*gtk_len=(uint8_t)want;
            return 1;
        }
        i+=l;
    }
    return 0;
}

/* Process incoming EAPOL-Key frame. Returns:
 * 0 = not EAPOL or ignored, 1 = send M2, 2 = send M4 (ready!), 3 = send Group M2 (GTK updated). */
static int wpa2_on_eapol(struct wpa2_state *w,const uint8_t *f,size_t n,
                         uint8_t *reply,size_t cap,size_t *reply_len){
    *reply_len=0;
    if(w->stage==WPA2_OFF || w->stage==WPA2_FAILED)return 0;
    if(n<32+99 || (f[0]!=0x08 && f[0]!=0x88) || (f[1]&0x87)!=2)return 0;
    if(memcmp(f+4,w->local,6) || memcmp(f+10,w->ap,6))return 0;
    size_t off=f[0]==0x88?26:24;
    static const uint8_t eapol_snap[8]={0xaa,0xaa,3,0,0,0,0x88,0x8e};
    if(n<off+8+99 || memcmp(f+off,eapol_snap,8))return 0;
    const uint8_t *e=f+off+8;
    size_t elen=n-off-8;
    if(e[1]!=3)return 0; /* EAPOL-Key */
    size_t body_len=wpa2_be16(e+2);
    if(body_len<95 || 4+body_len>elen)return 0;
    size_t msg_len=4+body_len;
    if(e[4]!=2)return 0; /* RSN descriptor */
    uint16_t ki=wpa2_be16(e+5);
    uint64_t replay=wpa2_be64(e+9);
    size_t kd_len=wpa2_be16(e+97);
    if(99+kd_len>msg_len)return 0;
    int pairwise=(ki&0x0008)!=0;
    int install=(ki&0x0040)!=0;
    int ack=(ki&0x0080)!=0;
    int has_mic=(ki&0x0100)!=0;
    int secure=(ki&0x0200)!=0;
    int enc_kd=(ki&0x1000)!=0;

    /* M1: Pairwise + Ack, no MIC, no Install */
    if(pairwise && ack && !has_mic && !install && (w->stage==WPA2_WAIT_M1 || w->stage==WPA2_WAIT_M3)){
        int same_m1=w->last_key_kind==WPA2_KEY_M1 && replay==w->replay_counter &&
                    !memcmp(w->anonce,e+17,32);
        int fresh_m1=w->last_key_kind==WPA2_KEY_NONE || replay>w->replay_counter;
        if(replay<w->replay_counter ||
           (w->last_key_kind!=WPA2_KEY_NONE && replay==w->replay_counter && !same_m1))return 0;
        if(fresh_m1){
            memcpy(w->replay,e+9,8);
            memcpy(w->anonce,e+17,32);
            if(w->akm==6){
                uint8_t v=(uint8_t)(ki&7u);
                w->key_ver=(v==0u || v==3u)?v:3u;
            }else{
                w->key_ver=2u;
            }
            uint8_t ptk[48];
            if(w->akm==6)
                wpa2_derive_ptk_sha256(w->pmk,w->ap,w->local,w->anonce,w->snonce,ptk);
            else
                wpa2_derive_ptk(w->pmk,w->ap,w->local,w->anonce,w->snonce,ptk);
            memcpy(w->kck,ptk,16);
            memcpy(w->kek,ptk+16,16);
            memcpy(w->tk,ptk+32,16);
            memset(ptk,0,sizeof ptk);
        }
        /* M2 Key Info: key_ver | Pairwise | MIC */
        *reply_len=wpa2_build_eapol(w,(uint16_t)(0x0108u|w->key_ver),w->snonce,w->rsn_ie,sizeof w->rsn_ie,reply,cap);
        if(!*reply_len)return 0;
        if(fresh_m1){
            w->replay_counter=replay;
            w->last_key_kind=WPA2_KEY_M1;
        }
        w->stage=WPA2_WAIT_M3;
        w->m1_count++;
        return 1;
    }

    /* Verify MIC for M3 and Group M1 */
    if(!has_mic || !ack)return 0;
    if(msg_len>1024)return 0;
    uint8_t tmp[1024], calc[16];
    memcpy(tmp,e,msg_len);
    memset(tmp+81,0,16);
    wpa2_eapol_mic(w,tmp,msg_len,calc);
    if(!wpa2_ct_eq(calc,e+81,16))return 0;

    /* M3: Pairwise + Ack + MIC + Secure */
    if(pairwise && secure && (w->stage==WPA2_WAIT_M3 || w->stage==WPA2_READY)){
        if(memcmp(w->anonce,e+17,32))return 0;
        int same_m3=w->last_key_kind==WPA2_KEY_M3 && replay==w->replay_counter;
        if(w->stage==WPA2_READY){
            if(!same_m3)return 0;
            *reply_len=wpa2_build_eapol(w,(uint16_t)(0x0308u|w->key_ver),NULL,NULL,0,reply,cap);
            if(!*reply_len)return 0;
            w->m3_count++;
            return 2;
        }
        if(w->last_key_kind!=WPA2_KEY_M1 || replay<=w->replay_counter)return 0;
        memcpy(w->replay,e+9,8);
        if(enc_kd && kd_len>=24){
            uint8_t plain[512]; size_t plen=0;
            if(wpa2_aes_unwrap(w->kek,e+99,kd_len,plain,&plen))return 0;
            if(wpa2_extract_gtk(plain,plen,w->group_cipher,w->gtk,&w->gtk_id,&w->gtk_len))w->have_gtk=1;
            if(wpa2_extract_igtk(plain,plen,w->igtk,&w->igtk_id))w->have_igtk=1;
            memset(plain,0,sizeof plain);
        }
        /* M4 Key Info: key_ver | Pairwise | MIC | Secure */
        *reply_len=wpa2_build_eapol(w,(uint16_t)(0x0308u|w->key_ver),NULL,NULL,0,reply,cap);
        if(!*reply_len)return 0;
        w->replay_counter=replay;
        w->last_key_kind=WPA2_KEY_M3;
        w->tx_pn=1;
        memset(w->rx_pn_ucast,0,sizeof w->rx_pn_ucast);
        w->rx_pn_bcast=0;
        w->stage=WPA2_READY;
        w->m3_count++;
        return 2;
    }

    /* Group Key M1 (GTK rotation): !Pairwise + Ack + MIC + Secure + EncryptedKeyData */
    if(!pairwise && secure && enc_kd && w->stage==WPA2_READY && kd_len>=24){
        int same_group=w->last_key_kind==WPA2_KEY_GROUP && replay==w->replay_counter;
        if(replay<w->replay_counter ||
           (replay==w->replay_counter && !same_group))return 0;
        if(!same_group){
            uint8_t plain[512]; size_t plen=0;
            if(wpa2_aes_unwrap(w->kek,e+99,kd_len,plain,&plen))return 0;
            if(!wpa2_extract_gtk(plain,plen,w->group_cipher,w->gtk,&w->gtk_id,&w->gtk_len)){memset(plain,0,sizeof plain);return 0;}
            memset(plain,0,sizeof plain);
            memcpy(w->replay,e+9,8);
        }
        /* Group M2 Key Info: key_ver | MIC | Secure */
        *reply_len=wpa2_build_eapol(w,(uint16_t)(0x0300u|w->key_ver),NULL,NULL,0,reply,cap);
        if(!*reply_len)return 0;
        if(!same_group){
            w->have_gtk=1;
            w->rx_pn_bcast=0;
            w->replay_counter=replay;
            w->last_key_kind=WPA2_KEY_GROUP;
        }
        w->g1_count++;
        return 3;
    }
    return 0;
}
#endif
