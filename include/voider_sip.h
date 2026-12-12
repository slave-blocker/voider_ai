#pragma once
#include <stdint.h>
#include <stddef.h>

struct sip_routes {
    uint32_t client[255], server[255]; /* host byte order */
    int slot, certificate;
};
enum sip_path { FROM_CLIENT, FROM_PHONE, IMPORTED };
/* Output has 65535 bytes. Positive length = replace, 0 = pass, -1 = reject. */
#ifdef __cplusplus
extern "C"
#endif
int sip_packet(const struct sip_routes *,enum sip_path,const uint8_t *,size_t,uint8_t *);
