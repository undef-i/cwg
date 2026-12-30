#pragma once

#include "device.h"
#include "work.h"

void data_tun (Dev *d, const uint8_t *buf, size_t len);
void data_tun_split (Dev *d, uint8_t *in, size_t len, uint8_t *scratch);
void data_udp_batch (Dev *d, UdpPacket *pkts, unsigned n);
int data_hs_start (Dev *d);
void data_hs_drain (Dev *d);
void data_hs_free (Dev *d);
void data_tun_batch_free (Dev *d);
void data_tun_flush (Dev *d);
void data_keepalive (Dev *d, Peer *p);
void data_tick (Dev *d, uint64_t now);
uint64_t data_next_due (Dev *d, uint64_t now);
uint64_t data_now (void);
void data_work_batch (WorkJob **jobs, unsigned count);
void data_commit (WorkJob *j, unsigned n);
void data_gro_flush (Dev *d);
bool data_hs_rate_ok (Dev *d, const Ep *ep, uint64_t now);
void data_hs_rate_prune (Dev *d, uint64_t now);
