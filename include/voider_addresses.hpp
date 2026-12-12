#pragma once
#include "voider_config.hpp"
#include <sys/random.h>
#include <unistd.h>
#include <stdexcept>

// All namespaces must see the same immutable boot seed, even during concurrent startup.
inline uint32_t boot_seed(const Cfg& c){
    uint32_t seed;
    if(!std::filesystem::exists(c.fake_seed)){
        if(getrandom(&seed,sizeof seed,0)!=sizeof seed||!seed)throw std::runtime_error("boot randomness");
        std::string tmp=c.fake_seed+".XXXXXX";
        int fd=mkstemp(tmp.data());
        if(fd<0)throw std::runtime_error("seed staging");
        auto text=std::to_string(seed)+"\n";
        bool ok=write(fd,text.data(),text.size())==(ssize_t)text.size();
        if(close(fd))ok=false;
        if(ok)ok=link(tmp.c_str(),c.fake_seed.c_str())==0||errno==EEXIST;
        unlink(tmp.c_str());
        if(!ok)throw std::runtime_error("seed publish");
    }
    if(!(std::ifstream(c.fake_seed)>>seed)||!seed)throw std::runtime_error("invalid boot seed");
    return seed;
}

// 253 = 11 * 23. Enumerate the 220 units modulo 253, all invertible.
inline int multiplier(unsigned n){
    n%=220;
    for(int a=1;;++a)if(a%11 && a%23 && n--==0)return a;
}
inline uint32_t alias_ip(const Cfg& c,uint32_t seed,bool server,int slot){
    if(c.fake_width!=10||c.fake_host_base!=10||c.fake_client_base3!=40||
       c.fake_server_base3!=10||slot<2||slot>254)throw std::runtime_error("alias range");
    unsigned s=seed^(server?0x9e3779b9u:0x51f15eedu);
    int index=(multiplier(s)*(slot-2)+s/220%253)%253;
    int base=server?c.fake_server_base3:c.fake_client_base3;
    return 0xac100000u+((base+index/10)<<8)+10+index%10;
}
