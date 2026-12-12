# voider build: every binary is part of the appliance.
CXX ?= g++
CC  ?= cc
CXXFLAGS ?= -Os -std=c++17 -Wall -Wextra -Iinclude
CFLAGS   ?= -Os -Wall -Wextra
B := build

BINS := $(shell cat config/release-binaries)

all: $(addprefix $(B)/,$(BINS))

$(B):
	mkdir -p $@

$(B)/voider-nfqd: src/voider_nfqd.c src/voider_sip.c include/voider_sip.h include/voider_addresses.h | $(B)
	$(CC) $(CFLAGS) -Iinclude $(filter %.c,$^) -o $@

$(addprefix $(B)/,voider-cap2 voider-peerd voider-sync voider-netns): include/voider_peer.hpp include/voider_mailbox.hpp

$(B)/voiderctl $(B)/voider-netns: include/voider_nft.hpp include/voider_addresses.h

$(B)/voiderctl: src/voiderctl.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-peerd: src/voider_peerd.cpp include/voider_ping.hpp include/voider_mailbox.hpp include/voider_config.hpp include/voider_wan_ipv6.hpp include/voider_transport_protocol.hpp include/voider_transport_allowlist.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcrypto -pthread

$(B)/voider-netns: src/voider_netns.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-holepunch: src/voider_holepunch.cpp include/voider_config.hpp include/voider_wan_ipv6.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-sync: src/voider_sync.cpp include/voider_config.hpp include/voider_mailbox.hpp include/voider_transport_protocol.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-cap2: src/voider_cap2.cpp include/voider_config.hpp include/voider_wan_ipv6.hpp include/voider_mailbox.hpp include/voider_transport_protocol.hpp include/voider_transport_allowlist.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcrypto

$(B)/voider-usb: src/voider_usb.cpp include/voider_runtime.hpp include/voider_config.hpp include/voider_contacts.hpp include/voider_mailbox.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcrypto

$(B)/voider-peerctl: src/voider_peerctl.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(addprefix $(B)/,voider-peerd voider-ui voider-main voider-sync voider-cap2 voider-wan voider-phone voider-holepunch): include/voider_runtime.hpp

$(B)/voider-sftp-setup: src/voider_sftp_setup.cpp include/voider_config.hpp include/voider_mailbox.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-integrity: src/voider_integrity.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@ -lcrypto

$(B)/voider-ui: src/voider_ui.cpp include/voider_ui_font.hpp include/voider_ui_strings.hpp include/voider_config.hpp include/voider_contacts.hpp include/voider_transport_allowlist.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-appliance-boot: src/voider_appliance_boot.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-main: src/voider_main.cpp include/voider_config.hpp include/voider_contacts.hpp include/voider_mailbox.hpp include/voider_transport_allowlist.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-wan: src/voider_wan.cpp include/voider_wan_ipv6.hpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-phone: src/voider_phone.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

$(B)/voider-selftest: src/voider_selftest.cpp include/voider_config.hpp include/voider_transport_allowlist.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@


$(B)/voider-install: src/voider_install.cpp include/voider_config.hpp include/voider_util.hpp | $(B)
	$(CXX) $(CXXFLAGS) $< -o $@

# Wire v8: mutual pair authentication and fixed two-stream Tor duplication.
$(B)/tundup-v7-secure: src/tundup_v7_secure.c | $(B)
	$(CC) $(CFLAGS) $< -o $@ -lcrypto

install: all
	./build/voider-install

# Development entry points are built separately and never staged.
DEV := $(addprefix $(B)/dev/voider-,ui cap2 peerd sync usb integrity sftp-setup main selftest wan)
.PHONY: development
development: $(DEV)

$(B)/dev/voider-cap2 $(B)/dev/voider-integrity $(B)/dev/voider-peerd $(B)/dev/voider-usb: LDLIBS += -lcrypto
$(B)/dev/voider-peerd: LDLIBS += -pthread
$(B)/dev/voider-sftp-setup: src/voider_sftp_setup.cpp dev/sftp_setup.inc
$(filter-out $(B)/dev/voider-sftp-setup,$(DEV)): $(B)/dev/voider-%: src/voider_%.cpp dev/%.inc
$(DEV): $(wildcard include/*.hpp include/*.h)
	mkdir -p $(@D)
	$(CXX) $(CXXFLAGS) -DVOIDER_DEVELOPMENT $(filter %.cpp,$^) -o $@ $(LDLIBS)

render-ui: $(B)/dev/voider-ui
	python3 scripts/render-ui-gallery.py

clean:
	rm -rf $(B)

# Private validation is available only in the development checkout.
-include tests/Makefile

.PHONY: packet-test
packet-test: $(B)/voider-nfqd | $(B)
	$(CC) $(CFLAGS) -Iinclude tests/sip.c src/voider_sip.c -o $(B)/sip-test
	$(CXX) $(CXXFLAGS) tests/addresses.cpp -o $(B)/addresses-test
	$(CC) $(CFLAGS) -Iinclude tests/netlink.c src/voider_sip.c -o $(B)/netlink-test
	$(B)/netlink-test
	$(B)/sip-test
	$(B)/addresses-test
