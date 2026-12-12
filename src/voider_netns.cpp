#include "voider_nft.hpp"
#include <arpa/inet.h>

static Cfg C;
static void check(const std::string& command){
    if(vu::run("timeout 10 "+command,false))throw std::runtime_error(command);
}
static std::string pconf(const std::string&role,int id){
    return (role=="client"?C.pc:C.ps)+"/"+std::to_string(id)+".conf";
}
static std::string ip_without_cidr(std::string s){
    auto p=s.find('/');
    if(p!=std::string::npos)s=s.substr(0,p);
    return trim(s);
}
static int ip4_last_octet(const std::string&ip,int fallback){
    unsigned a,b,c,d;
    if(sscanf(ip.c_str(),"%u.%u.%u.%u",&a,&b,&c,&d)==4&&d>=1&&d<=254)return (int)d;
    return fallback;
}
static std::string server_wg_ip(int x){
    // Imported-server slots keep the master addressing split:
    //   X selects the local namespace/dial slot.
    //   s comes from the imported WireGuard cert address 172.31.0.s.
    // The NAT/call-plane identity derived from s is 172.29.s.1, but that is
    // NOT the WireGuard interface address.
    std::string a=ip_without_cidr(val(pconf("server",x),"LOCAL_ADDR"));
    if(a.rfind("172.31.0.",0)==0)return a;
    a=ip_without_cidr(val(pconf("server",x),"ADDRESS"));
    if(a.rfind("172.31.0.",0)==0)return a;
    return "172.31.0."+std::to_string(x);
}
static std::string server_nat_identity(int x){
    int s=ip4_last_octet(server_wg_ip(x),x);
    return "172.29."+std::to_string(s)+".1";
}
static int server_wg_port(int x){
    int fallback=51820+x;
    int port=atoi(val(pconf("server",x),"PORT").c_str());
    return port>=1024&&port<=65535?port:fallback;
}

// A single transaction adds or removes both directions of one pairing.
// Keep X (this box's slot) distinct from s (the imported certificate index).
static void media(int x,bool server,bool up){
    auto id=std::to_string(x);
    auto seed=boot_seed();
    if(!seed)throw std::runtime_error("invalid boot seed");
    in_addr addr{htonl(alias_ip(seed,server,x))};
    std::string fake=inet_ntoa(addr),real=(server?"10."+id+".1.1":"172.29."+id+".1");
    std::string identity=server?"172.30."+id+".1":"172.29.1.1",rules;
    auto element=[&](std::string map,std::string key,std::string value=""){
        rules+=(up?"add":"destroy")+std::string(" element ip voider_media ")+map+" { "+key+
            (up&&!value.empty()?" : "+value:"")+" }\n";
    };
    element("destination",fake,real);
    element("identity",real,identity);
    element("caller",real,fake);
    if(server)element("bridges","\"br"+id+"\" . "+real+" . "+identity);
    else element("clients",real);
    if(nft(rules))throw std::runtime_error("media mapping");
}

static void ensure_link(const std::string& link,const std::string& kind){
    if(vu::run("ip link show dev "+link+" >/dev/null 2>&1",false))
        check("ip link add "+link+" type "+kind);
}

static void server_up(int x){
    std::string id=std::to_string(x),ns="netns"+id,br="br"+id,va="veth"+id+"a",vb="veth"+id+"b",wg="wg"+id;
    std::string inside="ip -n "+ns+" ",exec="ip netns exec "+ns+" ";
    std::string bridge="172.30."+id+".1",hop="172.30."+id+".2",handoff="10."+id+".1.1";
    std::string address=server_wg_ip(x),natid=server_nat_identity(x);
    int slot=ip4_last_octet(address,0);
    if(slot<2||slot>254||address!="172.31.0."+std::to_string(slot))throw std::runtime_error("invalid peer address");
    if(!std::filesystem::exists("/run/netns/"+ns))check("ip netns add "+ns);
    ensure_link(br,"bridge");
    check("ip addr replace "+bridge+"/30 dev "+br);
    check("ip link set "+br+" up");
    if(vu::run(inside+"link show "+vb+" >/dev/null 2>&1",false)){
        if(!std::filesystem::exists("/sys/class/net/"+va))check("ip link add "+va+" type veth peer name "+vb);
        check("ip link set "+vb+" netns "+ns);
    }
    check("ip link set "+va+" master "+br+" up");
    check(inside+"addr replace "+hop+"/30 dev "+vb);
    check(inside+"link set "+vb+" up");
    check(inside+"link set lo up");
    // WireGuard's UDP socket stays in its birth namespace.
    if(vu::run(inside+"link show "+wg+" >/dev/null 2>&1",false)){
        ensure_link(wg,"wireguard");
        check("ip link set "+wg+" netns "+ns);
    }
    check(inside+"addr replace "+address+"/24 dev "+wg);
    check(exec+"wg set "+wg+" listen-port "+std::to_string(server_wg_port(x)));
    check(inside+"link set "+wg+" up");
    std::string q=std::to_string(SERVER_QUEUE_BASE+x);
    // SIP is untracked on either port. The translator alone edits SIP/SDP.
    std::string rules="add table ip slot\ndelete table ip slot\ntable ip slot {\n"
        " chain sip { type filter hook prerouting priority raw; policy accept;\n"
        "  iifname "+vb+" ip saddr 172.16.19.85 ip daddr "+handoff+" jump signal\n"
        "  iifname "+wg+" ip saddr 172.29.1.1 ip daddr "+natid+" jump signal\n"
        "  iifname \"tds*\" ip saddr 172.29.1.1 ip daddr "+natid+" jump signal\n }\n"
        " chain signal {\n  udp dport 5060 notrack queue num "+q+"\n  udp sport 5060 notrack queue num "+q+"\n }\n"
        " chain incoming { type nat hook prerouting priority dstnat; policy accept;\n"
        "  iifname "+vb+" ip daddr "+handoff+" udp dport != 5060 dnat to 172.29.1.1\n"
        "  iifname "+wg+" ip daddr "+natid+" udp sport != 5060 dnat to "+bridge+"\n"
        "  iifname \"tds*\" ip daddr "+natid+" udp sport != 5060 dnat to "+bridge+"\n }\n"
        " chain outgoing { type nat hook postrouting priority srcnat; policy accept;\n"
        "  oifname "+wg+" ip daddr 172.29.1.1 udp dport != 5060 snat to "+natid+"\n"
        "  oifname \"tds*\" ip daddr 172.29.1.1 udp dport != 5060 snat to "+natid+"\n"
        "  oifname "+vb+" ip saddr 172.29.1.1 ip daddr "+bridge+" udp sport != 5060 snat to "+handoff+"\n }\n}";
    if(nft(rules,ns))throw std::runtime_error("slot firewall");
    check(exec+"sh -ec 'echo 1 >/proc/sys/net/ipv4/ip_forward; echo 0 0 >/proc/sys/net/ipv4/ping_group_range; for d in /proc/sys/net/ipv4/conf/*; do "
               "echo 0 >\"$d/rp_filter\"; echo 1 >\"$d/accept_local\"; done'");
    check(inside+"route replace default via "+bridge);
    check(inside+"route replace "+C.tor_netns_socks_ip+"/32 via "+bridge+" dev "+vb);
    check(inside+"route replace 172.29.1.1/32 via 172.31.0.1 dev "+wg);
    check("ip route replace "+handoff+"/32 via "+hop);
}

int main(int argc,char** argv)try{
    C=cfg();
    if(!network_config(C))return 2;
    if(argc==2&&std::string(argv[1])=="reset"){
        for(int i=2;i<=254;i++){
            std::string id=std::to_string(i);
            if(std::filesystem::exists("/run/netns/netns"+id))check("ip netns del netns"+id);
            if(std::filesystem::exists("/sys/class/net/br"+id))check("ip link del br"+id);
        }
        if(std::filesystem::exists("/sys/class/net/wg0"))check("ip link del wg0");
        return nft("flush map ip voider_media destination\nflush map ip voider_media caller\n"
                   "flush map ip voider_media identity\nflush set ip voider_media bridges\nflush set ip voider_media clients");
    }
    if(argc<3)return 2;
    std::string cmd=argv[1],id=argv[2],ns="netns"+id;
    int x=toi(id,0);
    if(x<2||x>254||id!=std::to_string(x))return 3;
    if(cmd=="dialable")cmd=argc>3&&std::string(argv[3])=="client"?"client-up":"server-up";
    if(cmd=="client-up"){
        ensure_link("wg0","wireguard");
        check("ip addr replace 172.31.0.1/24 dev wg0");
        check("ip link set wg0 up");
        check("ip route replace 172.29."+id+".1/32 via 172.31.0."+id+" dev wg0");
        media(x,false,true);
    }else if(cmd=="server-up"){
        server_up(x);
        media(x,true,true);
    }else{
        bool both=cmd=="down"||cmd=="undialable";
        if(!both&&cmd!="client-down"&&cmd!="server-down")return 2;
        if(both||cmd=="client-down"){
            media(x,false,false);
            check("ip route flush exact 172.29."+id+".1/32");
        }
        if(both||cmd=="server-down"){
            media(x,true,false);
            if(std::filesystem::exists("/run/netns/"+ns))check("ip netns del "+ns);
            for(auto link:{"wg"+id,"br"+id,"veth"+id+"a"})
                if(std::filesystem::exists("/sys/class/net/"+link))check("ip link del "+link);
        }
    }
    return 0;
}catch(const std::exception& e){std::cerr<<"network setup: "<<e.what()<<'\n';return 1;}
