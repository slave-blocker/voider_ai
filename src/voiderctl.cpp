#include "voider_nft.hpp"

static const char* closed = R"(
add table inet voider
delete table inet voider
table inet voider {
 chain input {
  type filter hook input priority filter; policy drop;
  iifname lo accept
  iifname eth0 ct state established,related accept
 }
 chain forward { type filter hook forward priority filter; policy drop; }
}
)";

static const char* policy = R"(
add table inet voider
delete table inet voider
table inet voider {
 chain sip {
  type filter hook prerouting priority raw; policy accept;
  iifname eth1 ip saddr 0.0.0.0 udp sport 68 udp dport 67 accept
  iifname eth1 ip saddr != 172.16.19.85 drop
  iifname eth1 ip saddr 172.16.19.85 udp dport 5060 notrack queue num 12
  iifname eth1 ip saddr 172.16.19.85 udp sport 5060 notrack queue num 12
  meta nfproto ipv4 iifname "wg*" udp dport 5060 notrack queue num 10
  meta nfproto ipv4 iifname "tcs*" udp dport 5060 notrack queue num 10
  meta nfproto ipv4 iifname "wg*" udp sport 5060 notrack queue num 10
  meta nfproto ipv4 iifname "tcs*" udp sport 5060 notrack queue num 10
 }
 chain management {}
 chain input {
  type filter hook input priority filter; policy drop;
  iifname lo accept
  meta nfproto ipv6 iifname eth1 drop
  ct state established,related accept
  iifname eth0 tcp dport 22 jump management
  tcp dport 22 drop
  iifname eth0 udp dport 45820 limit rate 20/second burst 40 packets accept
  iifname eth0 udp dport { 20000-45819, 45821-60999 } accept
  meta l4proto ipv6-icmp accept
  meta nfproto ipv6 drop
  iifname eth0 udp sport 67 udp dport 68 accept
  iifname eth1 udp sport 68 udp dport 67 accept
  iifname eth1 ip saddr 172.16.19.85 udp dport { 5060, 10000-20000 } accept
  iifname eth1 ip saddr 172.16.19.85 ip daddr 172.16.19.86 ip protocol icmp accept
  iifname wg0 ip saddr 172.31.0.0/24 ip daddr 172.31.0.1 ip protocol icmp accept
  iifname "tcs*" ip protocol icmp accept
  iifname "wg*" udp dport 5060 accept
  iifname "tcs*" udp dport 5060 accept
  iifname "br*" udp dport 5060 accept
  iifname "wg*" udp sport 5060 accept
  iifname "tcs*" udp sport 5060 accept
  iifname "br*" udp sport 5060 accept
  iifname "br*" ip saddr 172.30.0.0/16 ip daddr 172.30.255.1 tcp dport 19050 accept
  limit rate 5/minute log prefix "VOIDER-INPUT-DROP "
 }
 chain forward {
  type filter hook forward priority filter; policy drop;
  meta nfproto ipv6 iifname eth1 drop
  meta nfproto ipv6 oifname eth1 drop
  ct state established,related accept
  meta nfproto ipv6 iifname "wg*" accept
  meta nfproto ipv6 oifname "wg*" accept
  meta nfproto ipv6 drop
  iifname eth1 oifname "wg*" ip saddr 172.16.19.85 ip protocol udp accept
  iifname eth1 oifname "tcs*" ip saddr 172.16.19.85 ip protocol udp accept
  iifname eth1 oifname "br*" ip saddr 172.16.19.85 ip protocol udp accept
  iifname eth1 oifname "wg*" ip saddr 172.29.1.1 udp dport 5060 accept
  iifname eth1 oifname "tcs*" ip saddr 172.29.1.1 udp dport 5060 accept
  iifname eth1 oifname "wg*" ip saddr 172.29.1.1 udp sport 5060 accept
  iifname eth1 oifname "tcs*" ip saddr 172.29.1.1 udp sport 5060 accept
  iifname "wg*" oifname eth1 ip daddr 172.16.19.85 ip protocol udp accept
  iifname "tcs*" oifname eth1 ip daddr 172.16.19.85 ip protocol udp accept
  iifname "br*" oifname eth1 ip daddr 172.16.19.85 ip protocol udp accept
  iifname "br*" oifname "wg*" accept
  iifname "br*" oifname "tcs*" accept
  iifname "wg*" oifname "br*" accept
  iifname "tcs*" oifname "br*" accept
  limit rate 5/minute log prefix "VOIDER-FWD-DROP "
 }
}
# Preserve populated maps across firewall reloads. Inbound RTP may arrive first.
add table ip voider_media
add map ip voider_media destination { type ipv4_addr : ipv4_addr; }
add map ip voider_media caller { type ipv4_addr : ipv4_addr; }
add map ip voider_media identity { type ipv4_addr : ipv4_addr; }
add set ip voider_media bridges { type ifname . ipv4_addr . ipv4_addr; }
add set ip voider_media clients { type ipv4_addr; }
add chain ip voider_media inbound { type nat hook prerouting priority dstnat - 1; policy accept; }
add chain ip voider_media outbound { type nat hook postrouting priority srcnat - 1; policy accept; }
flush chain ip voider_media inbound
flush chain ip voider_media outbound
add rule ip voider_media inbound iifname eth1 ip saddr 172.16.19.85 udp dport != 5060 dnat to ip daddr map @destination
add rule ip voider_media inbound iifname "wg0" ip saddr @clients ip daddr 172.29.1.1 udp sport != 5060 dnat to 172.16.19.85
add rule ip voider_media inbound iifname "tcs*" ip saddr @clients ip daddr 172.29.1.1 udp sport != 5060 dnat to 172.16.19.85
add rule ip voider_media inbound iifname . ip saddr . ip daddr @bridges udp sport != 5060 dnat to 172.16.19.85
add rule ip voider_media outbound ip protocol udp snat to ip daddr map @identity
add rule ip voider_media outbound oifname eth1 ip daddr 172.16.19.85 udp sport != 5060 snat to ip saddr map @caller
)";

int main(int argc, char** argv) {
    if (argc != 3 || std::string(argv[1]) != "rules") {
        return 2;
    }
    std::string action = argv[2];
    if (action == "clear") {
        return nft(closed);
    }
    Cfg C = cfg();
    if (!network_config(C)) {
        return 1;
    }
    std::string rules;
    if (action == "admin") {
        rules = "flush chain inet voider management\n";
    } else if (action == "reload" || action == "apply") {
        rules = policy;
    } else {
        return 2;
    }
    if (C.admin_ssh_lan == 1 && std::filesystem::is_regular_file(C.admin_auth_keys)) {
        rules +=
            "add rule inet voider management ip saddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept\n";
    }
    return nft(rules);
}
