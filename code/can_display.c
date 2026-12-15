/*
 * can_display.c — Live CAN traffic dashboard on the Variscite LCD (/dev/fb0)
 *
 * Reads all frames on vcan0 (no filter), categorizes by CAN ID:
 *   - 0x100        Pubkey  (blue bar)
 *   - 0x101        Ciphertext (green bar)
 *   - 0x300..3FF   Noise   (red bar)
 * Displays total frame count, frame rate, byte count, and category bars
 * directly on /dev/fb0. 800x480, 32 bpp. Updates ~10 Hz.
 *
 * Build:
 *   gcc -O2 -o can_display can_display.c
 *
 * Run (the Weston compositor must be stopped first, otherwise it redraws
 * over our output):
 *   sudo systemctl stop weston
 *   ./can_display &
 *   ./handshake_eve ML-KEM-768 100   # generates traffic to visualize
 *   killall can_display
 *   sudo systemctl start weston      # restore the Variscite logo
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <linux/fb.h>
#include <linux/can.h>
#include <linux/can/raw.h>
#include <net/if.h>
#include <time.h>

#define W 800
#define H 480
#define BG    0xff101820u
#define FG    0xffe8e8e8u
#define DIM   0xff707080u
#define PKC   0xff4f81bdu
#define CTC   0xff9bbb59u
#define NSC   0xffc05050u
#define ACC   0xfff0b040u

static uint32_t *fb;

static void px(int x, int y, uint32_t c) {
    if (x<0||x>=W||y<0||y>=H) return;
    fb[y*W+x] = c;
}
static void rect(int x, int y, int w, int h, uint32_t c) {
    for (int i=0;i<h;i++) for(int j=0;j<w;j++) px(x+j,y+i,c);
}
static void clear(uint32_t c) {
    for (long i=0;i<(long)W*H;i++) fb[i]=c;
}

/* Compact 5x7 font, columns LSB-first.
   Order: space, 0..9, A..Z, :, ., /, -, %  */
static const uint8_t font[][5] = {
{0,0,0,0,0},
{0x3e,0x51,0x49,0x45,0x3e},{0x00,0x42,0x7f,0x40,0x00},{0x42,0x61,0x51,0x49,0x46},
{0x21,0x41,0x45,0x4b,0x31},{0x18,0x14,0x12,0x7f,0x10},{0x27,0x45,0x45,0x45,0x39},
{0x3c,0x4a,0x49,0x49,0x30},{0x01,0x71,0x09,0x05,0x03},{0x36,0x49,0x49,0x49,0x36},
{0x06,0x49,0x49,0x29,0x1e},
{0x7e,0x11,0x11,0x11,0x7e},{0x7f,0x49,0x49,0x49,0x36},{0x3e,0x41,0x41,0x41,0x22},
{0x7f,0x41,0x41,0x22,0x1c},{0x7f,0x49,0x49,0x49,0x41},{0x7f,0x09,0x09,0x09,0x01},
{0x3e,0x41,0x49,0x49,0x7a},{0x7f,0x08,0x08,0x08,0x7f},{0x00,0x41,0x7f,0x41,0x00},
{0x20,0x40,0x41,0x3f,0x01},{0x7f,0x08,0x14,0x22,0x41},{0x7f,0x40,0x40,0x40,0x40},
{0x7f,0x02,0x04,0x02,0x7f},{0x7f,0x04,0x08,0x10,0x7f},{0x3e,0x41,0x41,0x41,0x3e},
{0x7f,0x09,0x09,0x09,0x06},{0x3e,0x41,0x51,0x21,0x5e},{0x7f,0x09,0x19,0x29,0x46},
{0x46,0x49,0x49,0x49,0x31},{0x01,0x01,0x7f,0x01,0x01},{0x3f,0x40,0x40,0x40,0x3f},
{0x1f,0x20,0x40,0x20,0x1f},{0x3f,0x40,0x38,0x40,0x3f},{0x63,0x14,0x08,0x14,0x63},
{0x07,0x08,0x70,0x08,0x07},{0x61,0x51,0x49,0x45,0x43},
{0,0x36,0x36,0,0},{0,0x60,0x60,0,0},{0x20,0x10,0x08,0x04,0x02},
{0x08,0x08,0x08,0x08,0x08},{0x23,0x13,0x08,0x64,0x62},
};
static int fi(char c){
    if(c==' ')return 0;
    if(c>='0'&&c<='9')return c-'0'+1;
    if(c>='A'&&c<='Z')return c-'A'+11;
    if(c>='a'&&c<='z')return c-'a'+11;
    if(c==':')return 37; if(c=='.')return 38; if(c=='/')return 39;
    if(c=='-')return 40; if(c=='%')return 41;
    return 0;
}
static void chr(int x,int y,char c,int s,uint32_t col){
    int idx=fi(c);
    for(int cc=0;cc<5;cc++){uint8_t b=font[idx][cc];
        for(int r=0;r<7;r++) if(b&(1<<r)) rect(x+cc*s,y+r*s,s,s,col);}
}
static void text(int x,int y,const char *str,int s,uint32_t col){
    int xp=x; while(*str){chr(xp,y,*str,s,col); xp+=6*s; str++;}
}

static double mono_sec(void){
    struct timespec t; clock_gettime(CLOCK_MONOTONIC,&t);
    return t.tv_sec + t.tv_nsec/1e9;
}

int main(int argc, char **argv){
    const char *ifname = argc > 1 ? argv[1] : "vcan0";   /* 29/11/2026: ex. can1 no barramento físico */
    int fbfd = open("/dev/fb0", O_RDWR);
    if(fbfd<0){perror("/dev/fb0"); return 1;}
    fb = mmap(NULL, (long)W*H*4, PROT_READ|PROT_WRITE, MAP_SHARED, fbfd, 0);
    if(fb==MAP_FAILED){perror("mmap"); return 1;}

    int s = socket(PF_CAN, SOCK_RAW, CAN_RAW);
    int en = 1;
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_FD_FRAMES, &en, sizeof(en));
    #ifdef CAN_RAW_XL_FRAMES
    setsockopt(s, SOL_CAN_RAW, CAN_RAW_XL_FRAMES, &en, sizeof(en));
    #endif
    struct ifreq ifr; memset(&ifr,0,sizeof(ifr)); strncpy(ifr.ifr_name,ifname,IFNAMSIZ-1);
    ioctl(s, SIOCGIFINDEX, &ifr);
    struct sockaddr_can addr={0}; addr.can_family=AF_CAN; addr.can_ifindex=ifr.ifr_ifindex;
    bind(s,(struct sockaddr*)&addr,sizeof(addr));
    int fl=fcntl(s,F_GETFL,0); fcntl(s,F_SETFL,fl|O_NONBLOCK);

    long total=0, pk=0, ct=0, sig=0, noise=0, bytes=0;
    long last_total=0;
    double last_t = mono_sec();
    double fps = 0;

    while(1){
        struct canfd_frame fr;
        ssize_t r;
        while((r=read(s,&fr,sizeof(fr)))>0){
            total++; bytes += r;
            uint32_t id = fr.can_id & CAN_SFF_MASK;
            if(id==0x100) pk++;
            else if(id==0x101) ct++;
            else if(id==0x102) sig++;
            else if(id>=0x300 && id<0x400) noise++;
        }
        double now = mono_sec();
        if(now - last_t >= 0.1){
            fps = 0.7*fps + 0.3*((total-last_total)/(now-last_t));
            last_total = total; last_t = now;

            clear(BG);
            /* Title */
            text(20, 20, "POST QUANTUM CAN  LIVE", 3, FG);
            rect(20, 60, W-40, 2, ACC);

            /* Big total frames */
            text(20, 80, "TOTAL FRAMES", 2, DIM);
            char buf[32];
            snprintf(buf,sizeof(buf),"%ld",total);
            text(20, 110, buf, 6, FG);

            /* Frame rate */
            text(20, 220, "RATE FRAMES PER SEC", 2, DIM);
            snprintf(buf,sizeof(buf),"%ld", (long)fps);
            text(20, 250, buf, 4, ACC);

            /* Right column: category bars */
            int bx = 440, bw = 320;
            int by = 90, bh = 28;
            long maxv = pk>ct?pk:ct; if(sig>maxv) maxv=sig; if(noise>maxv) maxv=noise; if(maxv<1) maxv=1;
            text(bx, by-20, "PUBKEY  FRAMES", 1, DIM);
            rect(bx, by, (int)(bw*pk/maxv), bh, PKC);
            snprintf(buf,sizeof(buf),"%ld",pk);
            text(bx+5, by+8, buf, 2, FG);
            by += 50;
            text(bx, by-20, "CIPHERTEXT FRAMES", 1, DIM);
            rect(bx, by, (int)(bw*ct/maxv), bh, CTC);
            snprintf(buf,sizeof(buf),"%ld",ct);
            text(bx+5, by+8, buf, 2, FG);
            by += 50;
            text(bx, by-20, "SIGNATURE FRAMES", 1, DIM);
            rect(bx, by, (int)(bw*sig/maxv), bh, ACC);
            snprintf(buf,sizeof(buf),"%ld",sig);
            text(bx+5, by+8, buf, 2, FG);
            by += 50;
            text(bx, by-20, "NOISE  FRAMES", 1, DIM);
            rect(bx, by, (int)(bw*noise/maxv), bh, NSC);
            snprintf(buf,sizeof(buf),"%ld",noise);
            text(bx+5, by+8, buf, 2, FG);

            /* Bottom stats */
            int yy = 360;
            snprintf(buf,sizeof(buf),"BYTES SEEN  %ld",bytes);
            text(20, yy, buf, 2, FG); yy+=30;
            snprintf(buf,sizeof(buf),"KB SEEN     %ld", bytes/1024);
            text(20, yy, buf, 2, FG); yy+=30;

            /* Foot */
            char foot[96];
            snprintf(foot,sizeof(foot),"PQC HANDSHAKE OVER %s  EDUARDA PISSOLATTO  UOTTAWA", ifname);
            for(char *q=foot;*q;q++) if(*q>='a'&&*q<='z') *q-=32;
            text(20, 450, foot, 1, DIM);
        }
        usleep(10000);
    }
    return 0;
}