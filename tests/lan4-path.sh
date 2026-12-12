#!/bin/sh
# A reflected Direct4 flow may learn the router's LAN address. An asymmetric
# reflection can instead roam onto the peer's authenticated LAN address.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/probe" <<'PROBE'
#!/bin/sh
case "$(basename "$0") $*" in
    "ip netns exec netns42 "*) shift 3; exec "$@" ;;
    "wg show "*" latest-handshakes") echo 'key 12345' ;;
    "wg show "*" endpoints") echo "key $LEARNED" ;;
    "wg set "*" peer key endpoint "*" persistent-keepalive 5") echo "$6" > "$RETRY" ;;
    "conntrack -L -f ipv4 "*) test "${LOOKUP:-ok}" = ok ;;
    *) exit 1 ;;
esac
PROBE
chmod +x "$tmp/probe"
for tool in wg ip conntrack; do ln -s probe "$tmp/$tool"; done
cat > "$tmp/test.cpp" <<'CPP'
#include "voider_ping.hpp"
static bool fake_ping(const std::string& ns,const std::string& iface,const std::string&,int){
    const char* status=getenv("PING");
    return (!status||std::string(status)=="up")&&
           ((iface=="wg42"&&ns=="/run/netns/netns42")||(iface=="wg0"&&ns.empty()));
}
#define echo_probe fake_ping
#define main daemon_main
#include "voider_peerd.cpp"
#undef main
#include <cassert>

int main(){
    C.wan_if="lo";LanDiscovery discovery;
    for(const std::string role:{"server","client"}){
        Peer p;
        p.role=role;p.id=role=="server"?42:22;p.cert_slot=22;p.peer_key="key";p.secret="secret";
        std::string port=role=="server"?"51820":"51862";
        p.lan_endpoint=(role=="server"?"10.77.0.2:":"10.77.0.3:")+port;
        auto learned=[&](const std::string& value){setenv("LEARNED",value.c_str(),1);};
        learned(p.lan_endpoint);
        paths=path_mask("lan4");
        assert(wireguard_alive(p,Method::Lan4));
        learned(p.lan_endpoint.substr(0,p.lan_endpoint.find(':'))+":39985");
        assert(wireguard_alive(p,Method::Lan4));
        learned(p.lan_endpoint);
        paths=path_mask("direct4");
        assert(!wireguard_alive(p,Method::Direct4));
        assert(!recover_wireguard(p)); // Blind recovery before a CAP2 record.
        p.remote.fields["PUB4"]="192.0.2.1";
        p.remote.fields["WG4"]=port;
        assert(!wireguard_alive(p,Method::Direct4));
        p.candidate=Method::Direct4;p.phase=Phase::Proof;
        p.deadline=Clock::now()+std::chrono::seconds(10);
        step(p,discovery);
        assert(p.phase==Phase::Proof&&read1(getenv("RETRY"))=="192.0.2.1:"+port);
        for(const std::string ip:{"192.0.2.1","10.77.0.1"}){
            learned(ip+':'+port);
            assert(wireguard_alive(p,Method::Direct4));
            paths=path_mask("lan4");
            assert(!wireguard_alive(p,Method::Lan4));
            paths=path_mask("direct4");
        }
        p.phase=Phase::Up;
        setenv("LOOKUP","disabled",1);
        assert(wireguard_path(p,Method::Direct4)); // Healthy NAT without ongoing conntrack polling.
        learned(p.lan_endpoint);
        assert(!wireguard_path(p,Method::Direct4));
        p.remote.fields["PUB4"]=p.lan_endpoint.substr(0,p.lan_endpoint.find(':'));
        assert(wireguard_path(p,Method::Direct4));
        unsetenv("LOOKUP");
    }
}
CPP
"${CXX:-c++}" -std=c++17 -Iinclude -Isrc "$tmp/test.cpp" -o "$tmp/test" -lcrypto -pthread
RETRY="$tmp/endpoint" PATH="$tmp:$PATH" "$tmp/test"
