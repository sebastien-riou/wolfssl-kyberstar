// Host replica of firmware part 5: verifies the d=0 reject-path anchor calibration + recovery logic end to end,
// using #zeros (via the uzeros hook) as the stand-in for the device's decap timing. Must recover s[0][j] for the
// target recorded in kat_s0.h. This is the exact logic the firmware runs, minus the (M3-specific) timing.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wolfssl/options.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include "../kat.h"
#include "../kat_s0.h"      /* kat_s[], kat_demo_target -- written by validate.c, copied to the repo root */

#define Q 3329
#define QH 1664
#define C1SZ WC_ML_KEM_512_POLY_VEC_COMPRESSED_SZ
#define CTSZ WC_ML_KEM_512_CIPHER_TEXT_SIZE
static int g_uzeros; static int16_t g_s[512];
void poc_host_hook_msg(const unsigned char* m){ (void)m; }
void poc_host_hook_uzeros(const int16_t* v, unsigned int k){ int z=0; for(unsigned i=0;i<k*256;i++) if(v[i]==0) z++; g_uzeros=z; }
void poc_host_hook_s(const int16_t* s, int k){ memcpy(g_s, s, (size_t)k*256*2); }
static int dec10(int d){ return (((d&0x3ff)*Q)+512)>>10; }
static int dec4(int e){ return (((e&0xf)*Q)+8)>>4; }
static int msgbit(int w){ w=((w%Q)+Q)%Q; return ((((w)<<1)+QH)/Q)&1; }
static int predict_bit(int d,int e,int s){ return msgbit(dec4(e)-dec10(d)*s); }
static void craft(unsigned char* ct,int d,int j,int e){ memset(ct,0,CTSZ); ct[0]=d&0xff; ct[1]=(d>>8)&3;
  unsigned char* c2=ct+C1SZ; if(j&1) c2[j>>1]=(e&0xf)<<4; else c2[j>>1]=e&0xf; }
static int oracle(MlKemKey* k, unsigned char* ct,int d,int j,int e){ unsigned char ss[32]; craft(ct,d,j,e);
  wc_MlKemKey_Decapsulate(k,ss,ct,CTSZ); return g_uzeros; }  /* device: baseline - decap_time */
int main(void){
  MlKemKey key; unsigned char ct[CTSZ];
  wc_MlKemKey_Init(&key,WC_ML_KEM_512,NULL,INVALID_DEVID);
  wc_MlKemKey_MakeKeyWithRandom(&key,kat_keygen_seed,sizeof kat_keygen_seed);
  int j=kat_demo_target, ELEVELS[]={2,3,4,5,6}, DMAX=48;
  int z0=oracle(&key,ct,0,j,2), z1=oracle(&key,ct,0,j,5);  /* reject-path anchors (device: T0,T1) */
  printf("anchors (as #zeros): z0=%d z1=%d  (device decap times differ by %d cycle)\n", z0, z1, z0-z1);
  int score[7]={0}, npts=0;
  for(int ei=0;ei<5;ei++) for(int d=0;d<=DMAX;d+=4){
    int z=oracle(&key,ct,d,j,ELEVELS[ei]);
    int bit = (abs(z-z1) < abs(z-z0)) ? 1 : 0;          /* nearest-anchor, exactly like the firmware on times */
    npts++;
    for(int s=-3;s<=3;s++) if(predict_bit(d,ELEVELS[ei],s)==bit) score[s+3]++;
  }
  int reco=-3,snd=-1000; for(int s=-3;s<=3;s++) if(score[s+3]>score[reco+3]) reco=s;
  for(int s=-3;s<=3;s++) if(s!=reco&&score[s+3]>snd) snd=score[s+3];
  printf("scores:"); for(int s=-3;s<=3;s++) printf(" %+d:%d",s,score[s+3]);
  printf("\nrecovered s[0][%d]=%+d (margin %d)  true=%+d  -> %s\n", j, reco, score[reco+3]-snd, g_s[j],
    (reco==g_s[j] && score[reco+3]>snd) ? "PASS" : "FAIL");
  wc_MlKemKey_Free(&key); return (reco==g_s[j])?0:2;
}
