#!/bin/sh
# One router-facing IPv4 address, two working WG paths. Exercise blind recovery
# and cleanup without requiring root, live keys, or the appliance binaries.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
export HP4_FIXTURE="$tmp"
cat > "$tmp/probe" <<'PROBE'
#!/bin/sh
case "$(basename "$0") $*" in
    "ip netns exec netns42 "*) shift 3; exec "$@" ;;
    "wg show "*" latest-handshakes") echo 'key 12345' ;;
    "wg show "*" endpoints") echo "key 192.0.2.1:$PORT" ;;
    "ping -I wg42 "*|"ping -I wg0 "*) exit 0 ;;
    "iptables -w -t nat -C PREROUTING -i lo -p udp --dport 20022 -j REDIRECT --to-ports 51820") test -f "$HP4_FIXTURE/rule" ;;
    "iptables -w -t nat -D PREROUTING -i lo -p udp --dport 20022 -j REDIRECT --to-ports 51820") rm "$HP4_FIXTURE/rule" ;;
    "conntrack -L -f ipv4 -p udp -u ASSURED --reply-dst 192.0.2.1 --orig-port-dst 20022 --reply-port-src 51820 --reply-port-dst 39985")
        if [ -f "$HP4_FIXTURE/flow" ]; then
            echo 'udp 17 119 src=192.0.2.1 dst=127.0.0.1 sport=51842 dport=20022 src=127.0.0.1 dst=192.0.2.1 sport=51820 dport=39985 [ASSURED]'
        fi ;;
    "conntrack -D -p udp --orig-dst 127.0.0.1 --orig-port-dst 20022 --reply-port-src 51820") rm -f "$HP4_FIXTURE/flow" ;;
    *) exit 1 ;;
esac
PROBE
chmod +x "$tmp/probe"
for tool in wg ip ping iptables ip6tables conntrack; do ln -s probe "$tmp/$tool"; done
export PATH="$tmp:$PATH"
cat > "$tmp/test.cpp" <<'CPP'
#define main daemon_main
#include "voider_peerd.cpp"
#undef main
#include <cassert>

int main(){
    C.wan_if="lo";
    Peer p;
    p.id=42;p.cert_slot=22;p.role="server";p.peer_key="key";p.secret="secret";
    paths=path_mask("direct4,hp4");
    setenv("PORT","51820",1);
    assert(wireguard_alive(p,Method::Direct4));
    assert(!wireguard_alive(p,Method::Hole4));
    paths=path_mask("hp4");
    assert(!recover_wireguard(p));
    paths=path_mask("direct4,hp4");
    setenv("PORT","20022",1);
    assert(wireguard_alive(p,Method::Hole4));
    assert(!wireguard_alive(p,Method::Direct4));
    setenv("PORT","39985",1);
    assert(!wireguard_alive(p,Method::Hole4));
    p.remote.fields["PLAN"]="hp4";
    assert(!wireguard_alive(p,Method::Hole4));
    p.remote_attempted=true;p.proven_method=Method::Hole4;
    p.remote.fields["PUB4"]="192.0.2.1";
    assert(wireguard_alive(p,Method::Hole4));
    setenv("PORT","51820",1);
    assert(!wireguard_alive(p,Method::Hole4));
    setenv("PORT","20022",1);
    p.remote.fields["PLAN"]="direct4";p.proven_method=Method::Direct4;
    assert(!wireguard_alive(p,Method::Direct4));
    setenv("PORT","39985",1);
    assert(wireguard_alive(p,Method::Direct4));

    p.role="client";p.id=22;
    assert(!wireguard_alive(p,Method::Hole4));
    std::string tmp=getenv("HP4_FIXTURE");
    std::ofstream(tmp+"/rule").put('\n');
    assert(!wireguard_alive(p,Method::Hole4));
    std::ofstream(tmp+"/flow").put('\n');
    assert(wireguard_alive(p,Method::Hole4));
    std::filesystem::remove(tmp+"/rule");
    assert(!wireguard_alive(p,Method::Direct4));
    std::filesystem::remove(tmp+"/flow");
    assert(wireguard_alive(p,Method::Direct4));
}
CPP
"${CXX:-c++}" -std=c++17 -Iinclude -Isrc "$tmp/test.cpp" -o "$tmp/test" -lcrypto -pthread
"$tmp/test"
cat > "$tmp/cleanup.cpp" <<'CPP'
#define main holepunch_main
#include "voider_holepunch.cpp"
#undef main

int main(){
    C.pstate=getenv("HP4_FIXTURE");C.wan_if="lo";C.transports_available="direct4";
    cleanup_wg0_redirect("client","22");
}
CPP
"${CXX:-c++}" -std=c++17 -Iinclude -Isrc "$tmp/cleanup.cpp" -o "$tmp/cleanup"
for marker in recorded missing; do
    if [ "$marker" = recorded ]; then echo '4 20022 51820' > "$tmp/client-22.wg0_redirect"; fi
    touch "$tmp/rule" "$tmp/flow"
    "$tmp/cleanup" >/dev/null
    test ! -e "$tmp/rule"
    test ! -e "$tmp/flow"
    test ! -e "$tmp/client-22.wg0_redirect"
done
