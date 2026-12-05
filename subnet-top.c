#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <getopt.h>
#include <ifaddrs.h>
#include <linux/if_packet.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>
#define N (1u<<17)
#define MAXRULE 4096
struct rule {uint32_t net,mask; int bits;};
struct entry {uint32_t net; int bits,used; uint32_t route; uint64_t tx,rx;};
static struct rule rules[MAXRULE]; static int nr,custom=1,bits=24,sortmode=0;
static struct entry tab[N], rows[N]; static unsigned used[N],nu; static uint64_t tx,rx,overflow;
static volatile sig_atomic_t stop; static struct termios old; static int raw;
static void finish(int x){(void)x;stop=1;}
static void restore(void){if(raw){tcsetattr(0,TCSANOW,&old);printf("\033[?25h\033[0m\n");}}
static uint32_t mask(int b){return b?UINT32_MAX<<(32-b):0;}
static double now(void){struct timespec t;clock_gettime(CLOCK_MONOTONIC,&t);return t.tv_sec+t.tv_nsec/1e9;}
static int number(const char*s,int lo,int hi){char *e;long v=strtol(s,&e,10);if(!*s||*e||v<lo||v>hi){fprintf(stderr,"Invalid number: %s\n",s);exit(2);}return (int)v;}
static void load(const char *path,int required){FILE*f=fopen(path,"r");if(!f){if(required||errno!=ENOENT){perror(path);exit(2);}return;}char line[512];int ln=0;while(fgets(line,sizeof line,f)){ln++;char *s=line+strspn(line," \t");if(*s=='#'||*s=='\n'||!*s)continue;char a[64],tail;int b;struct in_addr ip; if(sscanf(s,"%63[^/]/%d %c",a,&b,&tail)<2||inet_pton(AF_INET,a,&ip)!=1||b<0||b>32||nr==MAXRULE){fprintf(stderr,"Invalid CIDR at %s:%d\n",path,ln);exit(2);}rules[nr++]=(struct rule){ntohl(ip.s_addr)&mask(b),mask(b),b};}fclose(f);}
static int rulecmp(const void*a,const void*b){return ((const struct rule*)b)->bits-((const struct rule*)a)->bits;}
/* Local BGP longest-prefix matching; no per-packet network calls. */
struct bgpnode {uint32_t child[2], asn, nameid, peers;};
static struct bgpnode *bgp; static uint32_t bn=1,bc;
static char **names; static uint32_t nn=1,nc;
static const char *bgp_path="/var/lib/subnet-top/bgp.tsv";
static int bgp_on=1, as_mode=1, hide_unknown=0;
static void *grow(void *p,size_t n){void *q=realloc(p,n);if(!q){perror("realloc");exit(1);}return q;}
static uint32_t node(void){if(bn>=bc){uint32_t old=bc;bc=bc?bc*2:65536;bgp=grow(bgp,(size_t)bc*sizeof *bgp);memset(bgp+old,0,(bc-old)*sizeof *bgp);}return bn++;}
static uint32_t nameid(const char *s){if(nn>=nc){nc=nc?nc*2:65536;names=grow(names,(size_t)nc*sizeof *names);}names[nn]=strdup(s);if(!names[nn])exit(1);return nn++;}
static void bgpload(void){FILE *f=fopen(bgp_path,"r");if(!f)f=fopen("/usr/share/subnet-top/turkmenistan.tsv","r");if(!f){fprintf(stderr,"BGP database missing: run sudo subnet-top-update-bgp; using fixed fallback.\n");return;}node();char *line=NULL;size_t cap=0;unsigned count=0;while(getline(&line,&cap,f)>0){char *save=NULL,*cidr=strtok_r(line,"\t",&save),*as=strtok_r(NULL,"\t",&save),*peers=strtok_r(NULL,"\t",&save),*name=strtok_r(NULL,"\r\n",&save);if(!cidr||!as||!peers)continue;char *slash=strchr(cidr,'/');if(!slash)continue;*slash++=0;char *end;long b=strtol(slash,&end,10);struct in_addr ip;if(*end||b<0||b>32||inet_pton(AF_INET,cidr,&ip)!=1)continue;unsigned long a=strtoul(as,&end,10);if(*end||!a||a>UINT32_MAX)continue;unsigned long p=strtoul(peers,&end,10);if(*end||p>UINT32_MAX)continue;uint32_t addr=ntohl(ip.s_addr),j=1;for(int i=0;i<b;i++){unsigned k=(addr>>(31-i))&1;uint32_t next=bgp[j].child[k];if(!next){next=node();bgp[j].child[k]=next;}j=next;}if(!bgp[j].asn||p>bgp[j].peers||(p==bgp[j].peers&&a<bgp[j].asn)){bgp[j].asn=(uint32_t)a;bgp[j].peers=(uint32_t)p;bgp[j].nameid=nameid(name?name:"Unknown");}count++;}free(line);fclose(f);fprintf(stderr,"Loaded %u BGP records\n",count);}
static uint32_t bgplook(uint32_t ip,int *prefix){if(!bgp)return 0;uint32_t j=1,best=0;for(int i=0;j&&i<=32;i++){if(bgp[j].asn){best=j;*prefix=i;}if(i==32)break;j=bgp[j].child[(ip>>(31-i))&1];}return best;}

static const char *provider(uint32_t route){if(!route)return "Other / unknown";switch(bgp[route].asn){case 20661:return "TurkmenTelecom";case 51495:case 205471:return "AGTS";case 219194:return "TurkmenDomain";case 201558:return "TFEB Bank";case 59974:return "TMCell";case 204579:return "Turkmen Hemrasi";default:return names[bgp[route].nameid];}}
static void add(uint32_t ip,int out,unsigned len){int b=bits;uint32_t net=ip&mask(b), route=0;if(bgp_on&&(route=bgplook(ip,&b)))net=ip&mask(b);else if(custom)for(int i=0;i<nr;i++)if((ip&rules[i].mask)==rules[i].net){net=rules[i].net;b=rules[i].bits;break;}if(bgp_on&&as_mode){net=route?bgp[route].asn:0;if(net==205471)net=51495;b=-1;}unsigned j=(unsigned)(((uint64_t)net*2654435761u)^((uint32_t)b*2246822519u));j=(j^(j>>16))&(N-1);while(tab[j].used&&(tab[j].net!=net||tab[j].bits!=b))j=(j+1)&(N-1);if(!tab[j].used){if(nu>=N-1){overflow+=len;return;}tab[j]=(struct entry){.net=net,.bits=b,.used=1,.route=route};used[nu++]=j;}if(out)tab[j].tx+=len;else tab[j].rx+=len;}
static void packet(const unsigned char*p,unsigned cap,unsigned len,int out){if(cap<14)return;unsigned off=14;unsigned proto=p[12]*256u+p[13];while(proto==0x8100||proto==0x88a8||proto==0x9100){if(cap<off+4)return;proto=p[off+2]*256u+p[off+3];off+=4;}if(proto!=0x0800||cap<off+20||(p[off]>>4)!=4||(p[off]&15)<5)return;uint32_t ip;memcpy(&ip,p+off+(out?16:12),4);if(out)tx+=len;else rx+=len;add(ntohl(ip),out,len);}
/* TPACKET_V3: bounded block processing, acquire/release ownership. */
#define BLOCK_SIZE (1u<<20)
static unsigned char *ring;
static unsigned ring_blocks,ring_index;
static size_t ring_length;
static unsigned captured_packets;
static int ring_open(int fd){
    int version=TPACKET_V3;
    if(setsockopt(fd,SOL_PACKET,PACKET_VERSION,&version,sizeof version)<0)return -1;
    for(unsigned n=128;n>=64;n/=2){
        struct tpacket_req3 req={.tp_block_size=BLOCK_SIZE,.tp_block_nr=n,.tp_frame_size=2048,.tp_frame_nr=n*BLOCK_SIZE/2048,.tp_retire_blk_tov=32};
        if(setsockopt(fd,SOL_PACKET,PACKET_RX_RING,&req,sizeof req)<0)continue;
        size_t length=(size_t)n*BLOCK_SIZE;
        void *p=mmap(NULL,length,PROT_READ|PROT_WRITE,MAP_SHARED,fd,0);
        if(p!=MAP_FAILED){ring=p;ring_blocks=n;ring_length=length;return 0;}
        memset(&req,0,sizeof req);setsockopt(fd,SOL_PACKET,PACKET_RX_RING,&req,sizeof req);
    }
    return -1;
}
static void ring_drain(void){
    for(unsigned b=0;b<16&&!stop;b++){
        unsigned char *base=ring+(size_t)ring_index*BLOCK_SIZE;
        struct tpacket_block_desc *block=(void*)base;
        if(!(__atomic_load_n(&block->hdr.bh1.block_status,__ATOMIC_ACQUIRE)&TP_STATUS_USER))break;
        unsigned off=block->hdr.bh1.offset_to_first_pkt;
        unsigned count=block->hdr.bh1.num_pkts;
        for(unsigned i=0;i<count;i++){
            if(off>BLOCK_SIZE-sizeof(struct tpacket3_hdr))break;
            struct tpacket3_hdr *h=(void*)(base+off);
            unsigned ll=TPACKET_ALIGN(sizeof(*h));
            if(ll<=BLOCK_SIZE-off && sizeof(struct sockaddr_ll)<=BLOCK_SIZE-off-ll &&
               h->tp_mac<=BLOCK_SIZE-off && h->tp_snaplen<=BLOCK_SIZE-off-h->tp_mac){
                struct sockaddr_ll *a=(void*)(base+off+ll);
                if(a->sll_pkttype!=PACKET_OTHERHOST)packet(base+off+h->tp_mac,h->tp_snaplen,h->tp_len,a->sll_pkttype==PACKET_OUTGOING);
            }
            unsigned next=h->tp_next_offset;
            if(!next||next>BLOCK_SIZE-off)break;
            off+=next;
        }
        __atomic_store_n(&block->hdr.bh1.block_status,TP_STATUS_KERNEL,__ATOMIC_RELEASE);
        ring_index=(ring_index+1)%ring_blocks;
    }
}
static double drop_rate(unsigned drops){return captured_packets?100.0*drops/captured_packets:0;}

static int cmp(const void*a,const void*b){const struct entry*x=a,*y=b;if(sortmode==3){int c=strcmp(provider(x->route),provider(y->route));if(c)return c;}uint64_t p=sortmode==1?x->tx:sortmode==2?x->rx:x->tx+x->rx,q=sortmode==1?y->tx:sortmode==2?y->rx:y->tx+y->rx;return p<q?1:p>q?-1:0;}
static void clear(void){for(unsigned i=0;i<nu;i++)tab[used[i]].used=0;nu=0;tx=rx=overflow=0;}
#define HIST 1024
struct sample {double end,dt,rate[2][2];};
static struct sample hist[HIST]; static unsigned hp,hn;
static int graph_mode=0,window_sec=60,scale_mode=0;
static int graph_last_rows,graph_last_cols,graph_visible;
static double shared_scale(void){static const double fixed[]={0,100,200,500,1000};if(scale_mode)return fixed[scale_mode];double p=1,end=hist[(hp+HIST-1)%HIST].end;for(unsigned i=0;i<hn;i++){struct sample *v=&hist[(hp+HIST-1-i)%HIST];if(v->end<=end-window_sec)break;for(int g=0;g<2;g++)for(int d=0;d<2;d++)if(v->rate[g][d]>p)p=v->rate[g][d];}double q=1;while(p>q*10)q*=10;q/=2;return (unsigned)(p/q+0.999999)*q;}
static void record_graph(double dt){
    struct sample *p=&hist[hp]; memset(p,0,sizeof *p);p->end=now();p->dt=dt;
    for(unsigned i=0;i<nu;i++){struct entry *e=&tab[used[i]];if(!e->route)continue;
        uint32_t a=bgp[e->route].asn;int g=a==20661?0:(a==51495||a==205471)?1:-1;
        if(g>=0){p->rate[g][0]+=e->tx*8.0/1e6/dt;p->rate[g][1]+=e->rx*8.0/1e6/dt;}
    }
    hp=(hp+1)%HIST;if(hn<HIST)hn++;
}
static void graph_panel(int g,int y,int h,int w,double scale){
    const char *label=g?"AGTS (AS51495 + AS205471)":"TurkmenTelecom (AS20661)";
    double v[2][240]={{0}},weight[240]={0},sum[2]={0},peak[2]={0},duration=0;
    double end=hist[(hp+HIST-1)%HIST].end,start=end-window_sec,step=(double)window_sec/w;
    for(unsigned i=0;i<hn;i++){
        struct sample *p=&hist[(hp+HIST-1-i)%HIST];double left=p->end-p->dt,right=p->end;
        if(right<=start)break;
        double a=left>start?left:start,b=right<end?right:end;if(b<=a)continue;
        duration+=b-a;
        for(int d=0;d<2;d++){sum[d]+=p->rate[g][d]*(b-a);if(p->rate[g][d]>peak[d])peak[d]=p->rate[g][d];}
        int first=(int)((a-start)/step),last=(int)((b-start)/step);if(first<0)first=0;if(last>=w)last=w-1;
        for(int j=first;j<=last;j++){double l=start+j*step,rr=l+step;double aa=a>l?a:l,bb=b<rr?b:rr;if(bb<=aa)continue;double t=bb-aa;weight[j]+=t;for(int d=0;d<2;d++)v[d][j]+=p->rate[g][d]*t;}
    }
    for(int j=0;j<w;j++)if(weight[j]>0)for(int d=0;d<2;d++){v[d][j]/=weight[j];}
    
    struct sample *latest=&hist[(hp+HIST-1)%HIST];
    printf("\033[%d;1H\033[2K%s | Mbps | last %.0fs",y,label,duration);
    printf("\033[%d;1H\033[2K\033[92mTX %.1f avg %.1f max %.1f\033[0m",y+1,latest->rate[g][0],duration?sum[0]/duration:0,peak[0]);
    printf("\033[%d;1H\033[2K\033[96mRX %.1f avg %.1f max %.1f\033[0m",y+2,latest->rate[g][1],duration?sum[1]/duration:0,peak[1]);
    /* Four vertical dots per character and two horizontal subpixels. */
    unsigned char dots[96][480]={{0}};
    int pixels=h*4;
    for(int d=0;d<2;d++){
        int prev=-1;
        for(int x=0;x<w*2;x++){
            int j=x/2;
            if(weight[j]<=0){prev=-1;continue;}
            double f=v[d][j]/scale;if(f>1)f=1;
            int pos=(int)(f*(pixels-1)+0.5);
            int lo=prev<0||prev>pos?pos:prev,hi=prev<0||prev<pos?pos:prev;
            for(int p=lo;p<=hi;p++)dots[pixels-1-p][x]|=(unsigned char)(1u<<d);
            prev=pos;
        }
    }
    static const unsigned braille[4][2]={{1,8},{2,16},{4,32},{64,128}};
    for(int row=0;row<h;row++){
        int grid=row==0||row==h-1||row==(h-1)/2||row==(h-1)/4||row==3*(h-1)/4;
        printf("\033[%d;1H\033[2K",y+3+row);
        if(grid)printf("%8.1f ",scale*(h-1-row)/(h-1));else printf("         ");
        printf("\033[90m|");
        int last=90;
        for(int j=0;j<w;j++){
            unsigned mask=0,flags=0;
            for(int dy=0;dy<4;dy++)for(int dx=0;dx<2;dx++){
                unsigned f=dots[row*4+dy][j*2+dx];
                if(f){mask|=braille[dy][dx];flags|=f;}
            }
            int c=flags==3?93:flags==1?92:flags==2?96:90;
            if(c!=last){printf("\033[%dm",c);last=c;}
            if(mask){unsigned u=0x2800+mask;putchar((int)(0xe0|(u>>12)));putchar((int)(0x80|((u>>6)&63)));putchar((int)(0x80|(u&63)));}
            else fputs(grid?"─":" ",stdout);
        }
        printf("\033[0m");
    }
    printf("\033[%d;1H\033[2K          -%ds",y+3+h,window_sec);if(w>12)printf("\033[%d;%dHnow",y+3+h,w+7);
}
static int draw_graph(const char *iface,struct winsize ws,double dt,unsigned drops){
    if(!graph_mode||!raw){graph_visible=0;return 0;}
    if(ws.ws_row<22||ws.ws_col<55){printf("\033[H\033[2JGraph requires at least 55x22. Press A for table, Q to quit.");return 1;}
    int w=ws.ws_col-12;if(w>240)w=240;int h=(ws.ws_row-16)/2;if(h>24)h=24;double scale=shared_scale();
    if(!graph_visible||graph_last_rows!=ws.ws_row||graph_last_cols!=ws.ws_col){printf("\033[2J");graph_visible=1;graph_last_rows=ws.ws_row;graph_last_cols=ws.ws_col;}printf("\033[H\033[2KSUBNET-TOP 1.4.0 | %s | GRAPH | %ds | scale %.0f Mbps (%s)",iface,window_sec,scale,scale_mode?"fixed":"auto");
    if(!bgp_on||!bgp)printf("\033[2;1HNo BGP classification; press A to enable BGP.");
    graph_panel(0,3,h,w,scale);graph_panel(1,7+h,h,w,scale);
    printf("\033[%d;1H\033[2KTOTAL IPv4 TX %.1f RX %.1f Mbps | drops %u (%.2f%%)",ws.ws_row-2,tx*8.0/1e6/dt,rx*8.0/1e6/dt,drops,drop_rate(drops));
    printf("\033[%d;1H\033[2K[G] Table [T] Time [S] Scale [Q] Quit",ws.ws_row-1);
    return 1;
}

static void display(const char*iface,double dt,int limit,unsigned drops){for(unsigned i=0;i<nu;i++)rows[i]=tab[used[i]];qsort(rows,nu,sizeof(*rows),cmp);struct winsize ws={0};if(raw&&ioctl(1,TIOCGWINSZ,&ws)==0&&ws.ws_row>7&&limit>ws.ws_row-7)limit=ws.ws_row-7;record_graph(dt);if(draw_graph(iface,ws,dt,drops)){fflush(stdout);clear();return;}if(raw)printf("\033[H\033[2J");double k=8.0/1e6/dt;printf("SUBNET-TOP 1.4.0 | %s | %s /%d | sort: %s | %.2fs\n",iface,bgp_on&&bgp?(as_mode?"ASN":"BGP + fallback"):custom?"CIDR + fallback":"fixed",bits,sortmode==1?"TX":sortmode==2?"RX":sortmode==3?"PROVIDER":"TOTAL",dt);printf("%-20s %-18s %-32s %12s %12s %12s\n","REMOTE NETWORK","ASN","PROVIDER / AS HOLDER","TX Mbps","RX Mbps","TOTAL Mbps");unsigned shown=0;for(unsigned i=0;i<nu&&shown<(unsigned)limit;i++){if(hide_unknown&&!rows[i].route)continue;shown++;char a[INET_ADDRSTRLEN],cidr[32];struct in_addr ip={htonl(rows[i].net)};inet_ntop(AF_INET,&ip,a,sizeof a);if(rows[i].bits<0)snprintf(cidr,sizeof cidr,"%s",rows[i].route?"All prefixes":"Other networks");else snprintf(cidr,sizeof cidr,"%s/%d",a,rows[i].bits);uint32_t route=rows[i].route;char as[32]="-";const char *name=provider(route);if(route){if(rows[i].bits<0&&rows[i].net==51495)snprintf(as,sizeof as,"AS51495/AS205471");else snprintf(as,sizeof as,"AS%u",bgp[route].asn);name=provider(route);}printf("%-20s %-18s %-32.32s %12.3f %12.3f %12.3f\n",cidr,as,name,rows[i].tx*k,rows[i].rx*k,(rows[i].tx+rows[i].rx)*k);}if(raw&&ws.ws_row>=8)printf("\033[%d;1H\033[2K",ws.ws_row-2);printf("TOTAL IPv4: TX %.3f | RX %.3f | SUM %.3f Mbps | networks %u | drops %u (%.2f%%)\n",tx*k,rx*k,(tx+rx)*k,nu,drops,drop_rate(drops));if(overflow)fprintf(stdout," | overflow %llu",(unsigned long long)overflow);if(raw&&ws.ws_row>=8)printf("\033[%d;1H\033[2K",ws.ws_row-1);printf("[1] Total [2] TX [3] RX [P] Provider [A] ASN [B] BGP [U] Unknown [G] Graph [Q] Quit\n");fflush(stdout);clear();}
static char *choose(int list){struct if_nameindex *all=if_nameindex();if(!all){perror("if_nameindex");exit(1);}unsigned n=0;for(struct if_nameindex *p=all;p->if_index;p++)printf("%u) %s\n",++n,p->if_name);if(list){if_freenameindex(all);exit(0);}if(!isatty(0)){fprintf(stderr,"Use -i INTERFACE\n");exit(2);}printf("Select interface [1-%u]: ",n);fflush(stdout);char s[64];if(!fgets(s,sizeof s,stdin))exit(2);s[strcspn(s,"\r\n")]=0;int i=number(s,1,n);char *name=strdup(all[i-1].if_name);if_freenameindex(all);return name;}
static void help(void){puts("Usage: subnet-top [-i IFACE] [-p 0..32] [-c FILE] [-f] [-t SECONDS] [-n ROWS] [-l]\nNo -i: interactive interface selection. -f: fixed prefix only. -l: list interfaces.\nDefault: ASN aggregation, bundled Turkmenistan database, 1 second, 30 rows. A: ASN, B: BGP, P: provider sort, U: hide unknown. G: graph, T: history window, S: scale.\nIPv4 Ethernet interfaces only; TX/RX relative to interface, not LAN/WAN.");}
int main(int argc,char **argv){char *iface=NULL,*path="/etc/subnet-top/networks.conf";int req=0,interval=1,limit=30,opt;while((opt=getopt(argc,argv,"i:p:c:ft:n:lh"))!=-1)switch(opt){case 'i':iface=optarg;break;case 'p':bits=number(optarg,0,32);break;case 'c':path=optarg;req=1;break;case 'f':custom=0;bgp_on=0;as_mode=0;break;case 't':interval=number(optarg,1,60);break;case 'n':limit=number(optarg,1,10000);break;case 'l':choose(1);return 0;case 'h':help();return 0;default:help();return 2;}if(!iface)iface=choose(0);load(path,req);qsort(rules,nr,sizeof(*rules),rulecmp);if(bgp_on)bgpload();unsigned idx=if_nametoindex(iface);if(!idx){perror("interface");return 1;}int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK,0);if(fd<0){perror("socket (run with sudo)");return 1;}struct ifreq ifr={0};snprintf(ifr.ifr_name,sizeof ifr.ifr_name,"%s",iface);if(ioctl(fd,SIOCGIFHWADDR,&ifr)<0|| (ifr.ifr_hwaddr.sa_family!=1&&ifr.ifr_hwaddr.sa_family!=772)){fprintf(stderr,"Unsupported link type: Ethernet required\n");return 1;}if(ring_open(fd)<0){fprintf(stderr,"Cannot allocate TPACKET_V3 ring (64–128 MiB): %s\n",strerror(errno));close(fd);return 1;}struct sockaddr_ll bindaddr={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_ALL),.sll_ifindex=idx};if(bind(fd,(void*)&bindaddr,sizeof bindaddr)<0){perror("bind");return 1;}signal(SIGINT,finish);signal(SIGTERM,finish);if(isatty(0)&&isatty(1)&&tcgetattr(0,&old)==0){struct termios t=old;t.c_lflag&=~(ICANON|ECHO);t.c_cc[VMIN]=0;t.c_cc[VTIME]=0;if(tcsetattr(0,TCSANOW,&t)==0){raw=1;atexit(restore);printf("\033[?25l");}}double start=now();while(!stop){struct pollfd p[2]={{fd,POLLIN,0},{0,POLLIN,0}};poll(p,raw?2:1,100);ring_drain();if(raw&&(p[1].revents&POLLIN)){char ch;while(read(0,&ch,1)==1){if(ch=='q'||ch=='Q')stop=1;else if(ch=='g'||ch=='G')graph_mode=!graph_mode;else if(ch=='s'||ch=='S')scale_mode=(scale_mode+1)%5;else if(ch=='t'||ch=='T')window_sec=window_sec==60?300:window_sec==300?900:60;else if(ch>='1'&&ch<='3')sortmode=ch-'1';else if(ch=='p'||ch=='P')sortmode=3;else if(ch=='u'||ch=='U')hide_unknown=!hide_unknown;else if(ch=='+'||ch=='-'||ch=='c'||ch=='b'||ch=='B'||ch=='a'||ch=='A'){if(ch=='+')bits=bits<32?bits+1:32;else if(ch=='-')bits=bits>0?bits-1:0;else if(ch=='c')custom=!custom;else {graph_mode=0;bgp_on=1;as_mode=(ch=='a'||ch=='A');if(!bgp)bgpload();}clear();start=now();}}}double end=now();if(end-start>=interval){struct tpacket_stats_v3 st={0};socklen_t sl=sizeof st;getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&st,&sl);captured_packets=st.tp_packets;display(iface,end-start,limit,st.tp_drops);start=end;}}munmap(ring,ring_length);close(fd);return 0;}
