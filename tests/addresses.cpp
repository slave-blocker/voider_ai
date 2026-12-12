#include "voider_addresses.hpp"
#include <cassert>
#include <numeric>
int main(){
    Cfg c;
    std::set<int> units;
    for(int n=0;n<220;n++){
        assert(std::gcd(multiplier(n),253)==1);
        units.insert(multiplier(n));
        std::set<uint32_t> all;
        for(bool server:{false,true})for(int slot=2;slot<=254;++slot){
            auto ip=alias_ip(c,n^(server?0x9e3779b9u:0x51f15eedu),server,slot);
            assert(all.insert(ip).second);
        }
    }
    assert(units.size()==220);
}
