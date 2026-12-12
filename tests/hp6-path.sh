#!/bin/sh
# Exercise the daemon's proof/recovery checks with a live tunnel across a policy switch.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cat > "$tmp/probe" <<'PROBE'
#!/bin/sh
case "$(basename "$0") $*" in
    "ip netns exec netns42 "*) shift 3; exec "$@" ;;
    "wg show "*" latest-handshakes") echo 'key 12345' ;;
    "wg show "*" endpoints") echo "key [2001:db9::1]:$ENDPOINT_PORT" ;;
    "ip6tables -w -t nat -C PREROUTING -i eth0 -p udp --dport 20095 -j REDIRECT --to-ports 51820")
        test "$RULE" = present ;;
    "conntrack -L -f ipv6 -p udp -u ASSURED --reply-dst 2001:db9::1 --orig-port-dst 20095 --reply-port-src 51820 --reply-port-dst 39985")
        test "$FLOW" = present && echo 'udp 17 119 src=2001:db9::1 dst=2001:db8::2 sport=51915 dport=20095 src=2001:db8::2 dst=2001:db9::1 sport=51820 dport=39985 [ASSURED]' ;;
    *) exit 1 ;;
esac
PROBE
chmod +x "$tmp/probe"
for tool in ip wg ip6tables conntrack; do ln -s probe "$tmp/$tool"; done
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
    Peer peer;
    peer.id=42;peer.cert_slot=95;peer.role="server";peer.peer_key="key";peer.secret="secret";
    setenv("ENDPOINT_PORT","51820",1);
    paths=path_mask("direct6");
    assert(wireguard_alive(peer,Method::Direct6));
    paths=path_mask("hp6");
    assert(!wireguard_alive(peer,Method::Hole6));
    assert(!recover_wireguard(peer));
    setenv("ENDPOINT_PORT","20042",1);
    assert(!wireguard_alive(peer,Method::Hole6));
    setenv("ENDPOINT_PORT","20095",1);
    assert(wireguard_alive(peer,Method::Hole6));

    paths=path_mask("direct6");
    assert(!wireguard_alive(peer,Method::Direct6));
    assert(!recover_wireguard(peer));
    paths=path_mask("hp6");
    peer.role="client";peer.id=95;
    // The kernel remapped the original source port 51915 to 39985.
    setenv("ENDPOINT_PORT","39985",1);
    setenv("RULE","missing",1);setenv("FLOW","present",1);
    assert(!wireguard_alive(peer,Method::Hole6));
    assert(!recover_wireguard(peer));
    setenv("RULE","present",1);setenv("FLOW","missing",1);
    assert(!wireguard_alive(peer,Method::Hole6));
    setenv("FLOW","present",1);
    assert(wireguard_alive(peer,Method::Hole6));

    paths=path_mask("direct6");
    setenv("RULE","missing",1);setenv("FLOW","missing",1);
    assert(wireguard_alive(peer,Method::Direct6));
    setenv("PING","down",1);
    assert(!wireguard_alive(peer,Method::Direct6));
    setenv("PING","up",1);
    peer.remote.fields["PUB6"]="2001:db9::2";
    assert(!wireguard_alive(peer,Method::Direct6));
}
CPP
"${CXX:-c++}" -std=c++17 -Iinclude -Isrc "$tmp/test.cpp" -o "$tmp/test" -lcrypto -pthread
PATH="$tmp:$PATH" "$tmp/test"
