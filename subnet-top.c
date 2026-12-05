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
static int bgp_on=1;
static void *grow(void *p,size_t n){void *q=realloc(p,n);if(!q){perror("realloc");exit(1);}return q;}
static uint32_t node(void){if(bn>=bc){uint32_t old=bc;bc=bc?bc*2:65536;bgp=grow(bgp,(size_t)bc*sizeof *bgp);memset(bgp+old,0,(bc-old)*sizeof *bgp);}return bn++;}
static uint32_t nameid(const char *s){if(nn>=nc){nc=nc?nc*2:65536;names=grow(names,(size_t)nc*sizeof *names);}names[nn]=strdup(s);if(!names[nn])exit(1);return nn++;}
static void bgpload(void){FILE *f=fopen(bgp_path,"r");if(!f){fprintf(stderr,"BGP database missing: run sudo subnet-top-update-bgp; using fixed fallback.\n");return;}node();char *line=NULL;size_t cap=0;unsigned count=0;while(getline(&line,&cap,f)>0){char *save=NULL,*cidr=strtok_r(line,"\t",&save),*as=strtok_r(NULL,"\t",&save),*peers=strtok_r(NULL,"\t",&save),*name=strtok_r(NULL,"\r\n",&save);if(!cidr||!as||!peers)continue;char *slash=strchr(cidr,'/');if(!slash)continue;*slash++=0;char *end;long b=strtol(slash,&end,10);struct in_addr ip;if(*end||b<0||b>32||inet_pton(AF_INET,cidr,&ip)!=1)continue;unsigned long a=strtoul(as,&end,10);if(*end||!a||a>UINT32_MAX)continue;unsigned long p=strtoul(peers,&end,10);if(*end||p>UINT32_MAX)continue;uint32_t addr=ntohl(ip.s_addr),j=1;for(int i=0;i<b;i++){unsigned k=(addr>>(31-i))&1;uint32_t next=bgp[j].child[k];if(!next){next=node();bgp[j].child[k]=next;}j=next;}if(!bgp[j].asn||p>bgp[j].peers||(p==bgp[j].peers&&a<bgp[j].asn)){bgp[j].asn=(uint32_t)a;bgp[j].peers=(uint32_t)p;bgp[j].nameid=nameid(name?name:"Unknown");}count++;}free(line);fclose(f);fprintf(stderr,"Loaded %u BGP records\n",count);}
static uint32_t bgplook(uint32_t ip,int *prefix){if(!bgp)return 0;uint32_t j=1,best=0;for(int i=0;j&&i<=32;i++){if(bgp[j].asn){best=j;*prefix=i;}if(i==32)break;j=bgp[j].child[(ip>>(31-i))&1];}return best;}

static void add(uint32_t ip,int out,unsigned len){int b=bits;uint32_t net=ip&mask(b), route=0;if(bgp_on&&(route=bgplook(ip,&b)))net=ip&mask(b);else if(custom)for(int i=0;i<nr;i++)if((ip&rules[i].mask)==rules[i].net){net=rules[i].net;b=rules[i].bits;break;}unsigned j=(unsigned)(((uint64_t)net*2654435761u)^(b*2246822519u));j=(j^(j>>16))&(N-1);while(tab[j].used&&(tab[j].net!=net||tab[j].bits!=b))j=(j+1)&(N-1);if(!tab[j].used){if(nu>=N-1){overflow+=len;return;}tab[j]=(struct entry){.net=net,.bits=b,.used=1,.route=route};used[nu++]=j;}if(out)tab[j].tx+=len;else tab[j].rx+=len;}
static void packet(const unsigned char*p,unsigned cap,unsigned len,int out){if(cap<14)return;unsigned off=14;unsigned proto=p[12]*256u+p[13];while(proto==0x8100||proto==0x88a8||proto==0x9100){if(cap<off+4)return;proto=p[off+2]*256u+p[off+3];off+=4;}if(proto!=0x0800||cap<off+20||(p[off]>>4)!=4||(p[off]&15)<5)return;uint32_t ip;memcpy(&ip,p+off+(out?16:12),4);if(out)tx+=len;else rx+=len;add(ntohl(ip),out,len);}
static int cmp(const void*a,const void*b){const struct entry*x=a,*y=b;uint64_t p=sortmode==1?x->tx:sortmode==2?x->rx:x->tx+x->rx,q=sortmode==1?y->tx:sortmode==2?y->rx:y->tx+y->rx;return p<q?1:p>q?-1:0;}
static void clear(void){for(unsigned i=0;i<nu;i++)tab[used[i]].used=0;nu=0;tx=rx=overflow=0;}
static void display(const char*iface,double dt,int limit,unsigned drops){for(unsigned i=0;i<nu;i++)rows[i]=tab[used[i]];qsort(rows,nu,sizeof(*rows),cmp);struct winsize ws={0};if(raw&&ioctl(1,TIOCGWINSZ,&ws)==0&&ws.ws_row>7&&limit>ws.ws_row-7)limit=ws.ws_row-7;if(raw)printf("\033[H\033[2J");double k=8.0/1e6/dt;printf("SUBNET-TOP 1.1.1 | %s | %s /%d | sort: %s | %.2fs\n",iface,bgp_on&&bgp?"BGP + fallback":custom?"CIDR + fallback":"fixed",bits,sortmode==1?"TX":sortmode==2?"RX":"TOTAL",dt);printf("%-20s %-12s %-32s %12s %12s %12s\n","REMOTE NETWORK","ASN","PROVIDER / AS HOLDER","TX Mbps","RX Mbps","TOTAL Mbps");for(unsigned i=0;i<nu&&i<(unsigned)limit;i++){char a[INET_ADDRSTRLEN],cidr[32];struct in_addr ip={htonl(rows[i].net)};inet_ntop(AF_INET,&ip,a,sizeof a);snprintf(cidr,sizeof cidr,"%s/%d",a,rows[i].bits);uint32_t route=rows[i].route;char as[20]="-";const char *name="Unknown / fallback";if(route){snprintf(as,sizeof as,"AS%u",bgp[route].asn);name=names[bgp[route].nameid];}printf("%-20s %-12s %-32.32s %12.3f %12.3f %12.3f\n",cidr,as,name,rows[i].tx*k,rows[i].rx*k,(rows[i].tx+rows[i].rx)*k);}if(raw&&ws.ws_row>=8)printf("\033[%d;1H\033[2K",ws.ws_row-2);printf("TOTAL IPv4: TX %.3f | RX %.3f | SUM %.3f Mbps | networks %u | drops %u\n",tx*k,rx*k,(tx+rx)*k,nu,drops);if(overflow)fprintf(stdout," | overflow %llu",(unsigned long long)overflow);if(raw&&ws.ws_row>=8)printf("\033[%d;1H\033[2K",ws.ws_row-1);printf("[1] Total [2] TX [3] RX [+/-] Prefix [c] CIDR toggle [b] BGP toggle [q] Quit\n");fflush(stdout);clear();}
static char *choose(int list){struct if_nameindex *all=if_nameindex();if(!all){perror("if_nameindex");exit(1);}unsigned n=0;for(struct if_nameindex *p=all;p->if_index;p++)printf("%u) %s\n",++n,p->if_name);if(list){if_freenameindex(all);exit(0);}if(!isatty(0)){fprintf(stderr,"Use -i INTERFACE\n");exit(2);}printf("Select interface [1-%u]: ",n);fflush(stdout);char s[64];if(!fgets(s,sizeof s,stdin))exit(2);s[strcspn(s,"\r\n")]=0;int i=number(s,1,n);char *name=strdup(all[i-1].if_name);if_freenameindex(all);return name;}
static void help(void){puts("Usage: subnet-top [-i IFACE] [-p 0..32] [-c FILE] [-f] [-t SECONDS] [-n ROWS] [-l]\nNo -i: interactive interface selection. -f: fixed prefix only. -l: list interfaces.\nDefault: BGP longest prefix, /24 fallback, 1 second, 30 rows. Run sudo subnet-top-update-bgp first.\nIPv4 Ethernet interfaces only; TX/RX relative to interface, not LAN/WAN.");}
int main(int argc,char **argv){char *iface=NULL,*path="/etc/subnet-top/networks.conf";int req=0,interval=1,limit=30,opt;while((opt=getopt(argc,argv,"i:p:c:ft:n:lh"))!=-1)switch(opt){case 'i':iface=optarg;break;case 'p':bits=number(optarg,0,32);break;case 'c':path=optarg;req=1;break;case 'f':custom=0;bgp_on=0;break;case 't':interval=number(optarg,1,60);break;case 'n':limit=number(optarg,1,10000);break;case 'l':choose(1);return 0;case 'h':help();return 0;default:help();return 2;}if(!iface)iface=choose(0);load(path,req);qsort(rules,nr,sizeof(*rules),rulecmp);if(bgp_on)bgpload();unsigned idx=if_nametoindex(iface);if(!idx){perror("interface");return 1;}int fd=socket(AF_PACKET,SOCK_RAW|SOCK_NONBLOCK,htons(ETH_P_ALL));if(fd<0){perror("socket (run with sudo)");return 1;}struct ifreq ifr={0};snprintf(ifr.ifr_name,sizeof ifr.ifr_name,"%s",iface);if(ioctl(fd,SIOCGIFHWADDR,&ifr)<0|| (ifr.ifr_hwaddr.sa_family!=1&&ifr.ifr_hwaddr.sa_family!=772)){fprintf(stderr,"Unsupported link type: Ethernet required\n");return 1;}int size=16*1024*1024;setsockopt(fd,SOL_SOCKET,SO_RCVBUF,&size,sizeof size);struct sockaddr_ll bindaddr={.sll_family=AF_PACKET,.sll_protocol=htons(ETH_P_ALL),.sll_ifindex=idx};if(bind(fd,(void*)&bindaddr,sizeof bindaddr)<0){perror("bind");return 1;}signal(SIGINT,finish);signal(SIGTERM,finish);if(isatty(0)&&isatty(1)&&tcgetattr(0,&old)==0){struct termios t=old;t.c_lflag&=~(ICANON|ECHO);t.c_cc[VMIN]=0;t.c_cc[VTIME]=0;if(tcsetattr(0,TCSANOW,&t)==0){raw=1;atexit(restore);printf("\033[?25l");}}double start=now();while(!stop){struct pollfd p[2]={{fd,POLLIN,0},{0,POLLIN,0}};poll(p,raw?2:1,100);if(p[0].revents&POLLIN)for(int i=0;i<4096;i++){unsigned char buf[128];struct sockaddr_ll a;socklen_t al=sizeof a;ssize_t n=recvfrom(fd,buf,sizeof buf,MSG_TRUNC,(void*)&a,&al);if(n<0){if(errno!=EAGAIN&&errno!=EINTR){perror("recvfrom");stop=1;}break;}if(a.sll_pkttype==PACKET_OTHERHOST)continue;packet(buf,n>(ssize_t)sizeof buf?sizeof buf:(unsigned)n,(unsigned)n,a.sll_pkttype==PACKET_OUTGOING);}if(raw&&(p[1].revents&POLLIN)){char ch;while(read(0,&ch,1)==1){if(ch=='q'||ch=='Q')stop=1;else if(ch>='1'&&ch<='3')sortmode=ch-'1';else if(ch=='+'||ch=='-'||ch=='c'||ch=='b'){if(ch=='+')bits=bits<32?bits+1:32;else if(ch=='-')bits=bits>0?bits-1:0;else if(ch=='c')custom=!custom;else {bgp_on=!bgp_on;if(bgp_on&&!bgp)bgpload();}clear();start=now();}}}double end=now();if(end-start>=interval){struct tpacket_stats st={0};socklen_t sl=sizeof st;getsockopt(fd,SOL_PACKET,PACKET_STATISTICS,&st,&sl);display(iface,end-start,limit,st.tp_drops);start=end;}}close(fd);return 0;}
