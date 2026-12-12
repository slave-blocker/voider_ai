// The supervisor owns configuration, queues and liveness. All packet work is C.
#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <linux/capability.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <sys/syscall.h>
#include <poll.h>
#include <grp.h>
#include <pwd.h>
#include <cstring>
#include "voider_addresses.hpp"
#include "voider_runtime.hpp"
#include "voider_sip.h"

static sip_routes routes;
static uint8_t output[65535];
static volatile sig_atomic_t running=1;

static int receive(nfq_q_handle* q,nfgenmsg*,nfq_data* msg,void* context){
    auto* h=nfq_get_msg_packet_hdr(msg);
    if(!h)return -1;
    unsigned char* bytes=nullptr;
    int len=nfq_get_payload(msg,&bytes);
    int size=len>0?sip_packet(&routes,*static_cast<sip_path*>(context),bytes,len,output):-1;
    return nfq_set_verdict(q,ntohl(h->packet_id),size<0?NF_DROP:NF_ACCEPT,
                           size>0?size:0,size>0?output:nullptr);
}

// NFQUEUE verdicts require NET_ADMIN in this network namespace. The translator
// needs no filesystem privileges, shell helpers or access to pairing material.
static bool restrict_worker(){
    auto* user=getpwnam("nobody");
    if(!user||!user->pw_uid||!user->pw_gid)return false;
    pid_t parent=getppid();
    __user_cap_header_struct h{_LINUX_CAPABILITY_VERSION_3,0};
    __user_cap_data_struct caps[2]{};
    caps[0].permitted=caps[0].effective=1u<<CAP_NET_ADMIN;
    return !prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)&&!prctl(PR_SET_KEEPCAPS,1,0,0,0)&&
        !setgroups(0,nullptr)&&!setgid(user->pw_gid)&&!setuid(user->pw_uid)&&
        !syscall(SYS_capset,&h,caps)&&!prctl(PR_SET_DUMPABLE,0,0,0,0)&&
        vr::guard_parent()&&getppid()==parent;
}

int main(int argc,char** argv)try{
    if(argc==2&&!strcmp(argv[1],"--healthcheck"))return vr::fresh("/run/voider/nfqd.status",5000)?0:1;
    if(argc==2&&!strcmp(argv[1],"--self-test")){
        uint8_t truncated[20]={};
        return sip_packet(&routes,FROM_PHONE,truncated,sizeof truncated,output)==-1?0:1;
    }
    bool imported=argc==4&&!strcmp(argv[1],"--netns-server");
    if(!vr::guard_parent()||(!imported&&argc!=1))return 1;
    auto c=cfg();
    auto seed=boot_seed(c);
    std::string base="/run/voider/nfqd";
    for(int i=2;i<=254;i++){
        routes.client[i]=alias_ip(c,seed,false,i);
        routes.server[i]=alias_ip(c,seed,true,i);
    }
    if(imported){
        routes.slot=toi(argv[2],0);routes.certificate=toi(argv[3],0);
        for(int i:{routes.slot,routes.certificate})if(i<2||i>254)return 2;
        base+="-server-"+std::to_string(routes.slot);
    }
    vr::Lock owner(base+".lock");
    if(!owner.held()||!c.config_valid)return 1;
    int status=open((base+".status").c_str(),O_WRONLY|O_CREAT|O_TRUNC|O_CLOEXEC|O_NOFOLLOW,0600);
    if(status<0)return 1;
    signal(SIGTERM,[](int){running=0;});signal(SIGINT,[](int){running=0;});
    auto* h=nfq_open();
    if(!h||nfq_bind_pf(h,AF_INET)<0)return 1;
    sip_path client=FROM_CLIENT,phone=FROM_PHONE,server=IMPORTED;
    auto setup=[&](int number,sip_path& path){
        auto* q=nfq_create_queue(h,number,receive,&path);
        return q&&nfq_set_mode(q,NFQNL_COPY_PACKET,0xffff)==0;
    };
    if(imported?!setup(1000+routes.slot,server):(!setup(c.qc,client)||!setup(c.qp,phone)))return 2;
    if(!restrict_worker())return 3;
    int fd=nfq_fd(h);
    static char buffer[65536+8192]; // include netlink attributes
    long long next=0;
    while(running){
        auto now=vr::monotonic_ms();
        if(now>=next){
            auto stamp=vr::stamp();
            if(pwrite(status,stamp.data(),stamp.size(),0)!=(ssize_t)stamp.size())break;
            next=now+1000;
        }
        pollfd input{fd,POLLIN,0};
        int ready=poll(&input,1,1000);
        if(ready<0&&errno==EINTR)continue;
        if(ready<0||(input.revents&(POLLERR|POLLHUP|POLLNVAL)))break;
        if(!ready)continue;
        int n=recv(fd,buffer,sizeof buffer,MSG_TRUNC);
        if(n<0&&errno==EINTR)continue;
        if(n<=0||n>(int)sizeof buffer||nfq_handle_packet(h,buffer,n)<0)break;
    }
    if(ftruncate(status,0))return 1;
    close(status);nfq_close(h);
    return running?1:0;
}catch(const std::exception&){return 1;}
