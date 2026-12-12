/* Exercise the Linux message boundary without root or a live queue. */
#define main worker_main
#include "../src/voider_nfqd.c"
#undef main
#include <assert.h>

static struct {
    struct nlmsghdr nl;
    struct nfgenmsg nf;
    struct nlattr header;
    struct nfqnl_msg_packet_hdr pkt;
    uint8_t pad;
    struct nlattr data;
    uint8_t bytes[128];
} msg;

int main(void){
    msg.nl.nlmsg_type=QUEUE_MSG(NFQNL_MSG_PACKET);
    msg.nf=(struct nfgenmsg){AF_INET,NFNETLINK_V0,htons(PHONE_QUEUE)};
    msg.header=(struct nlattr){NLA_HDRLEN+sizeof msg.pkt,NFQA_PACKET_HDR};
    msg.pkt.packet_id=htonl(0x12345678);
    msg.data.nla_type=NFQA_PAYLOAD;
    uint8_t *p=msg.bytes;
    p[0]=0x45; p[9]=17;
    p[12]=172; p[13]=16; p[14]=19; p[15]=85;
    p[16]=172; p[17]=16; p[18]=40; p[19]=10;
    routes.client[2]=0xac10280a;
    p[22]=0x13; p[23]=0xc4;
    for(int i=0;i<4;i++){
        unsigned len=28+snprintf((char *)p+28,100,"SIP/2.0 200 OK\r\nCall-ID: %.*s\r\nl: 0\r\n\r\n",i,"abc");
        p[3]=len; p[25]=len-20;
        msg.data.nla_len=NLA_HDRLEN+len;
        unsigned full=(unsigned)(p-(uint8_t *)&msg)+len;
        for(int padded=0;padded<=1;padded++){
            msg.nl.nlmsg_len=padded?NLMSG_ALIGN(full):full;
            assert(packet(&msg.nl) && reply.verdict.id==msg.pkt.packet_id);
            assert(reply.verdict.verdict==htonl(NF_ACCEPT) && reply.data.nla_len==NLA_HDRLEN+len);
            assert(reply.nl.nlmsg_len==offsetof(struct verdict,bytes)+NLA_ALIGN(len));
            assert(!memcmp(reply.bytes+12,"\xac\x1d\x01\x01\xac\x1d\x02\x01",8));
            for(unsigned j=len;j<NLA_ALIGN(len);j++)assert(!reply.bytes[j]);
        }
        msg.nl.nlmsg_len=full-1;
        assert(!packet(&msg.nl));
        msg.nl.nlmsg_len=full;
        p[3]++;
        assert(packet(&msg.nl) && reply.verdict.verdict==htonl(NF_DROP));
        p[3]--;
        p[23]++;
        assert(packet(&msg.nl) && reply.verdict.verdict==htonl(NF_ACCEPT));
        assert(reply.nl.nlmsg_len==offsetof(struct verdict,data));
        p[23]--;
    }
    msg.nf.res_id=htons(1007);
    assert(!packet(&msg.nl));
    routes.slot=7; routes.certificate=19;
    assert(packet(&msg.nl) && reply.verdict.verdict==htonl(NF_DROP));
    msg.data.nla_type=NFQA_PACKET_HDR;
    assert(!packet(&msg.nl));
    msg.header.nla_len=0;
    assert(!packet(&msg.nl));
    assert(!slot("-1") && !slot("2x") && !slot("255") && slot("254")==254);
    puts("PASS Netlink framing, verdicts, unpadded tails, malformed lengths and queue isolation");
}
