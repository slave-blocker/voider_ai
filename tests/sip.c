#include "voider_sip.h"
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>

static struct sip_routes r;
static unsigned char in[65536],out[65536];
static unsigned read16(unsigned char *p){return 256*p[0]+p[1];}
static void write16(unsigned char *p,int n){p[0]=n>>8;p[1]=n;}
static unsigned checksum(unsigned s,unsigned char *p,int n){
    for(int i=0;i<n;++i)s+=p[i]<<(i%2?0:8);
    while(s>>16)s=(s>>16)+(s&65535);
    return s;
}
static void check(enum sip_path path,const char *src,const char *dst,const char *from,const char *to,int compact,int response){
    char body[100],header[80];
    int n=snprintf(body,sizeof body,"v=0\r\nc=IN IP4 %s\r\n",src);
    snprintf(header,sizeof header,"Call-ID: 123@%s\r\n",src);
    const char* field=compact?"l: ":"Content-Length: ";
    int size=28+snprintf((char*)in+28,sizeof in-28,
        "%s\r\nVia: SIP/2.0/UDP %s:5060\r\n%sContent-Type: application/sdp\r\n%s%d\r\n\r\n%s",
        response?"SIP/2.0 200 OK":"INVITE sip:person@example.org SIP/2.0",src,header,field,n,body);
    in[0]=0x45;in[9]=17;
    inet_pton(AF_INET,src,in+12);inet_pton(AF_INET,dst,in+16);
    write16(in+2,size);write16(in+20,response?5060:5080);write16(in+22,response?5080:5060);
    write16(in+24,size-20);
    int m=sip_packet(&r,path,in,size,out);
    assert(m>28&&read16(out+2)==(unsigned)m&&read16(out+24)==(unsigned)m-20);
    assert(checksum(0,out,20)==65535);
    assert(checksum(checksum(17+m-20,out+12,8),out+20,m-20)==65535);
    char ip[16];
    assert(!strcmp(inet_ntop(AF_INET,out+12,ip,16),from));
    assert(!strcmp(inet_ntop(AF_INET,out+16,ip,16),to));
    out[m]=0;
    char *text=(char*)out+28,*end=strstr(text,"\r\n\r\n");
    assert(end&&strstr(text,header)&&strstr(end,from));
    snprintf(header,sizeof header,"%s%zu\r\n",field,strlen(end+4));
    assert(strstr(text,header));
    for(int i=0;i<size;++i)assert(sip_packet(&r,path,in,i,out)<0);
    in[6]=0x20;assert(sip_packet(&r,path,in,size,out)<0);in[6]=0;
    write16(in+24,65535);assert(sip_packet(&r,path,in,size,out)<0);
}
int main(void){
    r.slot=7;r.certificate=19;r.client[7]=0xac10280a;r.server[7]=0xac100a0a;
    for(int c=0;c<2;c++)for(int reply=0;reply<2;reply++){
        check(FROM_CLIENT,"172.29.7.1","172.29.1.1","172.16.40.10","172.16.19.85",c,reply);
        check(FROM_PHONE,"172.16.19.85","172.16.40.10","172.29.1.1","172.29.7.1",c,reply);
        check(IMPORTED,"172.16.19.85","10.7.1.1","172.29.19.1","172.29.1.1",c,reply);
        check(IMPORTED,"172.29.1.1","172.29.19.1","172.16.10.10","172.16.19.85",c,reply);
    }
    puts("PASS SIP requests, responses, compact lengths, Call-ID, checksums, truncation and slot separation");
}
