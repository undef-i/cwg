#include "data.h"

#include "aead/batch.h"
#include "awg.h"
#include "cookie.h"
#include "crypto.h"
#include "tun.h"
#include "utils.h"
#include "wire.h"

#include <arpa/inet.h>
#include <endian.h>
#include <errno.h>
#include <net/if.h>
#include <sodium.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

enum
{
  IDX_HS = 1,
  IDX_KP = 2,
  REKEY_MS = 120000,
  REJECT_MS = 180000,
  RETRY_MS = 5000,
  RETRY_JITTER_MS = 334,
  KEEPALIVE_MS = 10000,
  HANDSHAKE_INIT_MS = 1000U / 50U,
  BATCH_MIN_LEN = 512,
};

static void data_work (WorkJob *j);
static const uint64_t rekey_msg_limit = UINT64_C (1) << 60;

static uint64_t
awg_ms (const AwgRange *r, uint32_t fallback)
{
  return (uint64_t)awg_range_pick (r, fallback / 1000U) * 1000U;
}

static uint64_t
awg_lo_ms (const AwgRange *r, uint32_t fallback)
{
  return (uint64_t)(r->lo || r->hi ? r->lo : fallback / 1000U) * 1000U;
}

static uint64_t
awg_hi_ms (const AwgRange *r, uint32_t fallback)
{
  return (uint64_t)(r->lo || r->hi ? r->hi : fallback / 1000U) * 1000U;
}

static uint64_t
new_handshake_ms (const Dev *d)
{
  return awg_hi_ms (&d->awg.keepalive_timeout, KEEPALIVE_MS)
         + awg_ms (&d->awg.rekey_timeout, RETRY_MS);
}

static uint64_t
refresh_receiving_ms (const Dev *d)
{
  uint64_t reject = awg_ms (&d->awg.reject_after, REJECT_MS);
  uint64_t keepalive = awg_lo_ms (&d->awg.keepalive_timeout, KEEPALIVE_MS);
  uint64_t rekey = awg_lo_ms (&d->awg.rekey_timeout, RETRY_MS);
  return reject > keepalive + rekey ? reject - keepalive - rekey : 0;
}

static void
pka_arm (Peer *p, uint64_t now)
{
  if (p->ka.lo || p->ka.hi)
    atomic_store_explicit (&p->pka_due,
                           now + (uint64_t)awg_range_pick (&p->ka, 0) * 1000U,
                           memory_order_relaxed);
}

static void
ka_received (Dev *d, Peer *p, uint64_t now)
{
  if (atomic_load_explicit (&p->ka_due, memory_order_relaxed))
    p->ka_again = true;
  else
    atomic_store_explicit (&p->ka_due,
                           now + awg_ms (&d->awg.keepalive_timeout,
                                         KEEPALIVE_MS),
                           memory_order_relaxed);
}

uint64_t
data_now (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000U + (uint64_t)ts.tv_nsec / 1000000U;
}

static int
sock (const Dev *d, const Ep *ep)
{
  return ep->sa.ss_family == AF_INET    ? d->udp4
         : ep->sa.ss_family == AF_INET6 ? d->udp6
                                        : -1;
}

static bool
send_pkt (Dev *d, Peer *p, const void *buf, size_t len, bool auth)
{
  int fd = sock (d, &p->addr);
  ssize_t n = fd < 0 ? -1 : udp_send (fd, &p->addr, buf, len);
  if (n == (ssize_t)len)
    {
      atomic_fetch_add_explicit (&p->tx, len, memory_order_relaxed);
      if (auth)
        {
          uint64_t now = data_now ();
          atomic_store_explicit (&p->last_tx, now,
                                 memory_order_relaxed);
          atomic_store_explicit (&p->ka_due, 0, memory_order_relaxed);
          pka_arm (p, now);
        }
      return true;
    }
  return false;
}

static void
awg_handshake_preamble (Dev *d, Peer *p)
{
  uint8_t *buf = malloc (AWG_PACKET_MAX);
  if (!buf)
    return;
  for (unsigned i = 0; i < 5; i++)
    {
      size_t len;
      if (d->awg.i[i]
          && awg_i_make (&d->awg, i, buf, &len, AWG_PACKET_MAX) == 0 && len)
        send_pkt (d, p, buf, len, false);
    }
  if (d->awg.jc && d->awg.jmax)
    for (uint32_t i = 0; i < d->awg.jc; i++)
      {
        size_t len = d->awg.jmin;
        if (d->awg.jmax > d->awg.jmin)
          len += randombytes_uniform (d->awg.jmax - d->awg.jmin + 1U);
        randombytes_buf (buf, len);
        send_pkt (d, p, buf, len, false);
      }
  sodium_memzero (buf, AWG_PACKET_MAX);
  free (buf);
}

static bool
ep_eq (const Ep *a, const Ep *b)
{
  return a->len == b->len && a->src_len == b->src_len
      && a->ifindex == b->ifindex && !memcmp (&a->sa, &b->sa, a->len)
      && (!a->src_len || !memcmp (&a->src, &b->src, a->src_len));
}

static void
roam (Peer *p, const Ep *ep)
{
  if (ep_eq (&p->addr, ep))
    return;
  p->addr = *ep;
  if (ep_fmt (ep, p->ep, sizeof (p->ep)) < 0)
    p->ep[0] = '\0';
}

static void
clear_src (Peer *p)
{
  p->addr.src_len = 0;
  p->addr.ifindex = 0;
}

static uint64_t
mono (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec;
}

static void
mac_add (Peer *p, void *msg, size_t mac_off, size_t mac2_off)
{
  cookie_mac1 ((uint8_t *)msg + mac_off, p->mac1_key, msg, mac_off);
  memcpy (p->last_mac1, (uint8_t *)msg + mac_off, COOKIE_LEN);
  p->mac1_ok = true;
  if (p->cookie_ok && mono () - p->cookie_birth < COOKIE_VALID_AGE)
    cookie_mac2 ((uint8_t *)msg + mac2_off, p->cookie, msg, mac2_off);
  else
    memset ((uint8_t *)msg + mac2_off, 0, COOKIE_LEN);
}

static bool
hs_under_load (Dev *d, uint64_t now)
{
  bool busy;
  pthread_mutex_lock (&d->hs_lock);
  busy = now < d->hs_busy_until;
  pthread_mutex_unlock (&d->hs_lock);
  return busy;
}

static bool
hs_rate_key (uint8_t key[17], const Ep *ep)
{
  memset (key, 0, 17);
  if (ep->sa.ss_family == AF_INET)
    {
      key[0] = AF_INET;
      memcpy (key + 1, &((const struct sockaddr_in *)&ep->sa)->sin_addr, 4);
      return true;
    }
  if (ep->sa.ss_family == AF_INET6)
    {
      key[0] = AF_INET6;
      memcpy (key + 1, &((const struct sockaddr_in6 *)&ep->sa)->sin6_addr,
              8);
      return true;
    }
  return false;
}

bool
data_hs_rate_ok (Dev *d, const Ep *ep, uint64_t now)
{
  enum { RATE_MS = 1000U / 20U, BURST_MS = RATE_MS * 5U };
  HsRate *rate;
  uint8_t key[17];
  if (!hs_rate_key (key, ep))
    return false;
  HASH_FIND (hh, d->hs_rate, key, sizeof (key), rate);
  if (!rate)
    {
      rate = calloc (1, sizeof (*rate));
      if (!rate)
        return false;
      memcpy (rate->key, key, sizeof (key));
      rate->last = now;
      rate->tokens = BURST_MS - RATE_MS;
      HASH_ADD (hh, d->hs_rate, key, sizeof (rate->key), rate);
      return true;
    }
  rate->tokens += now - rate->last;
  rate->last = now;
  if (rate->tokens > BURST_MS)
    rate->tokens = BURST_MS;
  if (rate->tokens >= RATE_MS)
    {
      rate->tokens -= RATE_MS;
      return true;
    }
  return false;
}

void
data_hs_rate_prune (Dev *d, uint64_t now)
{
  HsRate *rate, *tmp;
  HASH_ITER (hh, d->hs_rate, rate, tmp)
    if (now - rate->last > 1000U)
      {
        HASH_DEL (d->hs_rate, rate);
        free (rate);
      }
}

static bool
cookie_make (Dev *d, const Ep *src, uint8_t out[COOKIE_LEN])
{
  uint64_t now = mono ();
  if (now - d->cookie_birth >= COOKIE_SECRET_AGE)
    {
      randombytes_buf (d->cookie_secret, sizeof (d->cookie_secret));
      d->cookie_birth = now;
    }
  return cookie_src (out, d->cookie_secret, (const struct sockaddr *)&src->sa);
}

static bool
mac_ok (Dev *d, const Ep *src, const void *msg, size_t mac_off,
        size_t mac2_off, uint32_t sender, uint64_t now)
{
  size_t cap;
  uint8_t *out;
  MsgCookie *r;
  uint8_t cookie[COOKIE_LEN];
  int fd;
  if (!d->has_sk
       || !cookie_mac1_check ((const uint8_t *)msg + mac_off, d->mac1_key, msg,
                               mac_off))
    return false;
  if (!hs_under_load (d, now))
    return true;
  if (!cookie_make (d, src, cookie))
    return false;
  if (cookie_mac2_check ((const uint8_t *)msg + mac2_off, cookie, msg,
                         mac2_off))
    {
      sodium_memzero (cookie, sizeof (cookie));
      return data_hs_rate_ok (d, src, now);
    }
  cap = sizeof (MsgCookie) + d->awg.s[AWG_COOKIE];
  out = malloc (cap);
  if (!out)
    goto out;
  r = (void *)out;
  awg_type_set (&d->awg, AWG_COOKIE, r);
  r->recv = sender;
  randombytes_buf (r->nonce, sizeof (r->nonce));
  if (cookie_reply_encrypt (r->cookie, cookie, (const uint8_t *)msg + mac_off,
                            r->nonce, d->cookie_key))
    {
      fd = sock (d, src);
      if (fd >= 0)
        {
          size_t len = sizeof (*r);
          if (awg_wrap (&d->awg, AWG_COOKIE, out, &len, cap) == 0)
            udp_send (fd, src, out, len);
        }
    }
  sodium_memzero (out, cap);
  free (out);
out:
  sodium_memzero (cookie, sizeof (cookie));
  return false;
}

static void
hs_time (Peer *p)
{
  struct timespec ts;
  clock_gettime (CLOCK_REALTIME, &ts);
  p->hs_s = (uint64_t)ts.tv_sec;
  p->hs_ns = (uint64_t)ts.tv_nsec;
}

static void
kp_drop (Dev *d, Kp *k)
{
  if (k->li)
    idx_del (&d->idx, k->li);
  sodium_memzero (k, sizeof (*k));
}

static void
kp_move (Dev *d, Kp *dst, Kp *src)
{
  Idx *e;
  kp_drop (d, dst);
  *dst = *src;
  sodium_memzero (src, sizeof (*src));
  if (dst->li && (e = idx_fnd (d->idx, dst->li)))
    e->ptr = dst;
}

static bool
kp_promote (Dev *d, Peer *p, Kp *k)
{
  if (k != &p->pending)
    return false;
  kp_move (d, &p->prev, &p->kp);
  kp_move (d, &p->kp, &p->pending);
  return true;
}

static bool
kp_set (Dev *d, Peer *p, bool initiator)
{
  Idx *e;
  Kp k = { 0 };
  Kp *dst = initiator ? &p->kp : &p->pending;
  k.li = p->hs.li;
  k.ri = p->hs.ri;
  if (!k.li || !(e = idx_fnd (d->idx, k.li))
      || !noise_keys (&p->hs, k.tx, k.rx))
    return false;
  k.born = data_now ();
  k.peer = p;
  k.initiator = initiator;
  k.ok = true;
  if (initiator)
    {
      if (p->pending.ok)
        {
          kp_move (d, &p->prev, &p->pending);
          kp_drop (d, &p->kp);
        }
      else
        kp_move (d, &p->prev, &p->kp);
    }
  kp_drop (d, dst);
  *dst = k;
  e->ptr = dst;
  e->type = IDX_KP;
  p->hs.li = 0;
  p->rekey_due = initiator
                     ? k.born + awg_ms (&d->awg.rekey_after, REKEY_MS)
                     : 0;
  atomic_store_explicit (&p->zero_due,
                         k.born + awg_ms (&d->awg.reject_after, REJECT_MS) * 3U,
                         memory_order_relaxed);
  return true;
}

static bool
kp_live (const Dev *d, const Kp *k, uint64_t now)
{
  return k->ok && now - k->born < awg_hi_ms (&d->awg.reject_after, REJECT_MS)
         && atomic_load_explicit (&k->cnt, memory_order_relaxed)
                < REPLAY_LIMIT;
}

static void init_send (Dev *, Peer *, bool);
static void purge (Peer *);

static void
key_clear (Dev *d, Peer *p)
{
  uint8_t last[sizeof (p->hs.last)];
  memcpy (last, p->hs.last, sizeof (last));
  if (p->hs.li)
    idx_del (&d->idx, p->hs.li);
  kp_drop (d, &p->kp);
  kp_drop (d, &p->prev);
  kp_drop (d, &p->pending);
  noise_init (&p->hs, d->sk, p->pk, p->psk);
  memcpy (p->hs.last, last, sizeof (last));
  sodium_memzero (last, sizeof (last));
  p->hs_pending = false;
  p->hs_start = 0;
  p->hs_next = 0;
  p->rekey_due = 0;
  p->hs_attempts = 0;
  p->hs_max_attempts = 0;
  p->rekey_sent = false;
  purge (p);
}

static bool
data_send (Dev *d, Peer *p, const uint8_t *in, size_t len)
{
  uint8_t *out;
  MsgData *m;
  size_t pad = len + awg_content_pad (&d->awg, len, d->mtu), n;
  uint8_t key[KEY_LEN];
  Ep ep;
  uint64_t cnt;
  uint32_t ri;
  int fd;
  if (sizeof (*m) + pad + TAG_LEN + d->awg.s[AWG_DATA] > PKT_MAX
      || !(out = malloc (sizeof (*m) + pad + TAG_LEN + d->awg.s[AWG_DATA])))
    return false;
  m = (void *)out;
  pthread_mutex_lock (&d->data_lock);
  if (!kp_live (d, &p->kp, data_now ()))
    {
      pthread_mutex_unlock (&d->data_lock);
      free (out);
      return false;
    }
  cnt = atomic_fetch_add_explicit (&p->kp.cnt, 1, memory_order_relaxed);
  if (cnt >= REPLAY_LIMIT)
    {
      pthread_mutex_unlock (&d->data_lock);
      free (out);
      return false;
    }
  ri = p->kp.ri;
  memcpy (key, p->kp.tx, sizeof (key));
  ep = p->addr;
  fd = sock (d, &ep);
  pthread_mutex_unlock (&d->data_lock);
  awg_type_set (&d->awg, AWG_DATA, m);
  m->recv = htole32 (ri);
  m->cnt = htole64 (cnt);
  memcpy (out + sizeof (*m), in, len);
  memset (out + sizeof (*m) + len, 0, pad - len);
  if (!aead_enc (out + sizeof (*m), &n, out + sizeof (*m), pad, NULL, 0, cnt,
                 key))
    {
      free (out);
      return false;
    }
  sodium_memzero (key, sizeof (key));
  size_t outlen = sizeof (*m) + n;
  if (awg_wrap (&d->awg, AWG_DATA, out, &outlen,
                sizeof (*m) + pad + TAG_LEN + d->awg.s[AWG_DATA]) < 0)
    {
      sodium_memzero (out, sizeof (*m) + n);
      free (out);
      return false;
    }
  bool sent = fd >= 0 && udp_send (fd, &ep, out, outlen) == (ssize_t)outlen;
  sodium_memzero (out, outlen);
  free (out);
  if (!sent)
    return false;
  atomic_fetch_add_explicit (&p->tx, outlen, memory_order_relaxed);
  uint64_t now = data_now ();
  atomic_store_explicit (&p->last_tx, now, memory_order_relaxed);
  atomic_store_explicit (&p->ka_due, 0, memory_order_relaxed);
  if (len && !atomic_load_explicit (&p->hs_due, memory_order_relaxed))
    atomic_store_explicit (&p->hs_due,
                           now + new_handshake_ms (d)
                               + randombytes_uniform (RETRY_JITTER_MS),
                           memory_order_relaxed);
  if (p->kp.initiator && p->rekey_due && now >= p->rekey_due)
    atomic_store_explicit (&p->hs_due, now, memory_order_relaxed);
  pka_arm (p, now);
  if (cnt >= rekey_msg_limit)
    init_send (d, p, false);
  return true;
}

static unsigned
gro_flush_locked (Dev *d, bool *keep)
{
  unsigned flushed = 0;
  while (d->gro_head >= 0)
    {
      size_t selected = (size_t)d->gro_head;
      flushed++;
      if (keep)
        keep[selected] = true;
      if (tun_write_gso (d->tun, d->tun_vnet, d->gro[selected].buf,
                         d->gro[selected].len,
                         d->gro[selected].merged ? d->gro[selected].gso_size
                                                  : 0)
          != (ssize_t)d->gro[selected].len)
        err ("(%s) tun write: %s", d->name, strerror (errno));
      d->gro[selected].len = 0;
      d->gro[selected].gso_size = 0;
      d->gro[selected].merged = 0;
      d->gro_head = d->gro[selected].next;
      if (d->gro_head >= 0)
        d->gro[d->gro_head].prev = -1;
      else
        d->gro_tail = -1;
      d->gro[selected].next = d->gro[selected].prev = -1;
      d->gro[selected].coalesce = false;
    }
  return flushed;
}

void
data_gro_flush (Dev *d)
{
  if (atomic_load_explicit (&d->gro_defer, memory_order_relaxed))
    return;
  pthread_mutex_lock (&d->gro_lock);
  gro_flush_locked (d, NULL);
  pthread_mutex_unlock (&d->gro_lock);
}

static bool
gro_candidate (const uint8_t *buf, size_t len)
{
  if (len < 28 || ((buf[0] >> 4) != 4 && (buf[0] >> 4) != 6))
    return false;
  if ((buf[0] >> 4) == 4)
    return (buf[0] & 15U) == 5U
           && ((buf[9] == IPPROTO_TCP && len >= 40U)
               || (buf[9] == IPPROTO_UDP && len >= 28U));
  return (buf[6] == IPPROTO_TCP && len >= 60U)
         || (buf[6] == IPPROTO_UDP && len >= 48U);
}

static bool
gro_reserve (Dev *d, size_t i, size_t need)
{
  size_t cap;
  uint8_t *buf;
  if (d->gro[i].cap >= need)
    return true;
  cap = d->gro[i].cap ? d->gro[i].cap : 2048;
  while (cap < need)
    cap *= 2;
  buf = realloc (d->gro[i].buf, cap);
  if (!buf)
    return false;
  d->gro[i].buf = buf;
  d->gro[i].cap = cap;
  return true;
}

static void
gro_write_locked (Dev *d, const uint8_t *buf, size_t len)
{
  size_t empty = sizeof (d->gro) / sizeof (d->gro[0]);
  bool candidate = gro_candidate (buf, len);
  bool udp = candidate
             && buf[(buf[0] >> 4) == 6 ? 6 : 9] == IPPROTO_UDP;
  bool coalesce = candidate && (!udp || d->tun_udp_gso);
  if (!d->tun_vnet)
    {
      gro_flush_locked (d, NULL);
      if (tun_write (d->tun, d->tun_vnet, (uint8_t *)buf, len) != (ssize_t)len)
        err ("(%s) tun write: %s", d->name, strerror (errno));
      return;
    }
  for (size_t k = 0; k < sizeof (d->gro) / sizeof (d->gro[0]); k++)
    {
      size_t i = (d->gro_hint + k) % (sizeof (d->gro) / sizeof (d->gro[0]));
      if (!d->gro[i].len)
        {
          empty = i;
          break;
        }
    }
  for (int16_t at = d->gro_tail; coalesce && at >= 0;
       at = d->gro[at].prev)
    {
      size_t i = (size_t)at;
      int gso_size;
      if (udp)
        {
          if (!tun_gro_udp_flow (d->gro[i].buf, d->gro[i].len, buf, len))
            continue;
          if (!d->gro[i].coalesce)
            break;
        }
      else if (!d->gro[i].coalesce)
        continue;
      if (d->gro[i].merged >= GRO_BATCH_SIZE - 1U)
        {
          if (udp)
            break;
          continue;
        }
      if (!gro_reserve (d, i, d->gro[i].len + len))
        continue;
      gso_size = d->gro[i].buf[(d->gro[i].buf[0] >> 4) == 6 ? 6 : 9]
                         == IPPROTO_TCP
                     ? tun_gro_tcp (d->gro[i].buf, &d->gro[i].len,
                                     &d->gro[i].gso_size, &d->gro[i].merged,
                                     buf, len)
                     : tun_gro_udp (d->gro[i].buf, &d->gro[i].len,
                                     &d->gro[i].gso_size, &d->gro[i].merged,
                                     buf, len);
      if (gso_size > 0)
        return;
      if (gso_size == -1)
        {
          d->gro[i].coalesce = false;
        }
      else if (gso_size == -2)
        {
          coalesce = false;
          break;
        }
      if (udp)
        break;
    }
  if (empty == sizeof (d->gro) / sizeof (d->gro[0]))
    {
      /* The flow table is full. Flush this batch before accepting another flow. */
      gro_flush_locked (d, NULL);
      empty = 0;
    }
  if (!gro_reserve (d, empty, len))
    {
      err ("(%s) GRO allocation: %s", d->name, strerror (errno));
      return;
    }
  memcpy (d->gro[empty].buf, buf, len);
  d->gro_hint = empty + 1;
  d->gro[empty].len = len;
  d->gro[empty].gso_size = 0;
  d->gro[empty].merged = 0;
  d->gro[empty].prev = d->gro_tail;
  d->gro[empty].next = -1;
  if (d->gro_tail >= 0)
    d->gro[d->gro_tail].next = (int16_t)empty;
  else
    d->gro_head = (int16_t)empty;
  d->gro_tail = (int16_t)empty;
  d->gro[empty].coalesce = coalesce;
}

static void
gro_write (Dev *d, const uint8_t *buf, size_t len)
{
  pthread_mutex_lock (&d->gro_lock);
  gro_write_locked (d, buf, len);
  pthread_mutex_unlock (&d->gro_lock);
}

static bool
out_job (Dev *d, Peer *p, const uint8_t *buf, size_t len, WorkJob *j)
{
  uint64_t cnt;
  size_t pad = len + awg_content_pad (&d->awg, len, d->mtu);
  if (sizeof (MsgData) + pad + TAG_LEN + d->awg.s[AWG_DATA]
      > sizeof (j->buf))
    return false;
  j->ok = false;
  j->pre = false;
  j->wire_len = 0;
  j->src = NULL;
  pthread_mutex_lock (&d->data_lock);
  if (!kp_live (d, &p->kp, data_now ()))
    {
      pthread_mutex_unlock (&d->data_lock);
      return false;
    }
  cnt = atomic_fetch_add_explicit (&p->kp.cnt, 1, memory_order_relaxed);
  if (cnt >= REPLAY_LIMIT)
    {
      pthread_mutex_unlock (&d->data_lock);
      return false;
    }
  j->dev = d;
  j->type = WORK_OUT;
  j->awg = d->awg;
  memset (j->awg.i, 0, sizeof (j->awg.i));
  j->ep = p->addr;
  memcpy (j->peer, p->pk, sizeof (j->peer));
  memcpy (j->key, p->kp.tx, sizeof (j->key));
  j->cnt = cnt;
  j->index = p->kp.li;
  j->receiver = p->kp.ri;
  j->data_sent = len != 0;
  j->len = pad;
  if (len)
    memcpy (j->buf + sizeof (MsgData), buf, len);
  memset (j->buf + sizeof (MsgData) + len, 0, pad - len);
  pthread_mutex_unlock (&d->data_lock);
  return true;
}

static void
stage (Peer *p, const uint8_t *buf, size_t len)
{
  Pkt *q;
  if (len > PKT_MAX || !(q = malloc (sizeof (*q) + len)))
    return;
  q->len = len;
  if (len)
    memcpy (q->buf, buf, len);
  if (p->qn == STAGE_MAX)
    {
      sodium_memzero (p->q[0], sizeof (*p->q[0]) + p->q[0]->len);
      free (p->q[0]);
      memmove (p->q, p->q + 1, (STAGE_MAX - 1U) * sizeof (*p->q));
      p->qn--;
    }
  p->q[p->qn++] = q;
}

static void
purge (Peer *p)
{
  for (size_t i = 0; i < p->qn; i++)
    {
      sodium_memzero (p->q[i], sizeof (*p->q[i]) + p->q[i]->len);
      free (p->q[i]);
    }
  p->qn = 0;
}

static void
flush (Dev *d, Peer *p)
{
  size_t n = p->qn;
  p->qn = 0;
  for (size_t i = 0; i < n; i++)
    {
      data_send (d, p, p->q[i]->buf, p->q[i]->len);
      sodium_memzero (p->q[i], sizeof (*p->q[i]) + p->q[i]->len);
      free (p->q[i]);
    }
}

static void
init_send (Dev *d, Peer *p, bool retry)
{
  size_t cap = sizeof (MsgInit) + d->awg.s[AWG_INIT];
  uint8_t *buf = malloc (cap);
  MsgInit *m = (void *)buf;
  uint8_t last[sizeof (p->hs.last)];
  uint32_t li;
  uint64_t now = data_now ();
  if (!buf || !d->has_sk || !p->addr.len)
    goto out;
  if (p->hs_pending && !retry)
    goto out;
  if (p->hs_last_sent
      && now - p->hs_last_sent
             < awg_lo_ms (&d->awg.rekey_timeout, RETRY_MS))
    goto out;
  if (p->hs.li)
    idx_del (&d->idx, p->hs.li);
  memcpy (last, p->hs.last, sizeof (last));
  noise_init (&p->hs, d->sk, p->pk, p->psk);
  memcpy (p->hs.last, last, sizeof (last));
  sodium_memzero (last, sizeof (last));
  li = idx_add (&d->idx, p, IDX_HS);
  if (!li || !noise_init_make (&p->hs, m, li))
    {
      idx_del (&d->idx, li);
      p->hs.li = 0;
      goto out;
    }
  awg_type_set (&d->awg, AWG_INIT, m);
  mac_add (p, m, offsetof (MsgInit, mac1), offsetof (MsgInit, mac2));
  size_t len = sizeof (*m);
  awg_handshake_preamble (d, p);
  if (awg_wrap (&d->awg, AWG_INIT, buf, &len, cap) == 0)
    send_pkt (d, p, buf, len, true);
  p->hs_last_sent = now;
  if (!p->hs_pending)
    {
      p->hs_start = now;
      p->hs_attempts = 0;
      p->hs_max_attempts
          = awg_range_pick (&d->awg.max_handshake_attempts, 18);
    }
  p->hs_pending = true;
  p->hs_next = now + awg_ms (&d->awg.rekey_timeout, RETRY_MS)
               + randombytes_uniform (RETRY_JITTER_MS);
out:
  if (buf)
    {
      sodium_memzero (buf, cap);
      free (buf);
    }
}

void
data_tun (Dev *d, const uint8_t *buf, size_t len)
{
  const uint8_t *dst;
  int af;
  Peer *p;
  WorkJob j;
  WorkJob *job;
  if (len >= 20 && (buf[0] >> 4) == 4)
    af = AF_INET, dst = buf + 16;
  else if (len >= 40 && (buf[0] >> 4) == 6)
    af = AF_INET6, dst = buf + 24;
  else
    return;
  if (!d->up)
    return;
  pthread_rwlock_rdlock (&d->lock);
  p = aip_fnd (d, af, dst);
  if (!p)
    {
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  job = work_reserve (WORK_OUT);
  if (job && out_job (d, p, buf, len, job))
    {
      job->owner = p;
      atomic_fetch_add_explicit (&p->work_ref, 1, memory_order_relaxed);
      work_submit (job);
      pthread_rwlock_unlock (&d->lock);
      return;
  }
  work_release (job, WORK_OUT);
  if (out_job (d, p, buf, len, &j))
    {
      pthread_rwlock_unlock (&d->lock);
      data_work (&j);
      data_commit (&j, 1);
      return;
    }
  pthread_rwlock_unlock (&d->lock);
  pthread_rwlock_wrlock (&d->lock);
  p = aip_fnd (d, af, dst);
  if (!p)
    {
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  if (p->kp.ok && data_send (d, p, buf, len))
    {
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  stage (p, buf, len);
  init_send (d, p, false);
  pthread_rwlock_unlock (&d->lock);
}

typedef struct TunBatch TunBatch;

struct TunBatch
{
  Dev *dev;
  Peer *peer;
  Peer *blocked;
  WorkJob *jobs[UDP_BATCH_MAX];
  unsigned cap;
  unsigned n;
  uint64_t base;
  uint64_t limit;
  uint8_t key[KEY_LEN];
  uint8_t pk[KEY_LEN];
  Ep ep;
  Awg awg;
  int mtu;
  uint32_t index;
  uint32_t receiver;
  struct
  {
    uint8_t *buf;
    size_t len;
  } *defer;
  unsigned defer_n;
  unsigned defer_cap;
};

static void
tun_batch_flush (TunBatch *b)
{
  unsigned n = b->n;
  if (!n)
    return;
  atomic_fetch_add_explicit (&b->peer->work_ref, n, memory_order_relaxed);
  unsigned i = 0;
  while (i < n)
    {
      unsigned k = i + 1;
      while (k < n && b->jobs[k]->pre == b->jobs[i]->pre)
        k++;
      if (b->jobs[i]->pre)
        work_commit_run (b->jobs + i, k - i);
      else
        work_try_inline (b->jobs + i, k - i);
      i = k;
    }
  if (b->cap > n)
    memmove (b->jobs, b->jobs + n, (b->cap - n) * sizeof (b->jobs[0]));
  b->cap -= n;
  b->base += n;
  b->limit -= n;
  b->n = 0;
}

static void
tun_batch_retire (TunBatch *b)
{
  tun_batch_flush (b);
  if (b->cap)
    work_release_run (b->jobs, b->cap, WORK_OUT);
  if (b->peer)
    atomic_fetch_sub_explicit (&b->peer->work_ref, 1, memory_order_relaxed);
  b->peer = NULL;
  b->blocked = NULL;
  b->cap = 0;
}

static bool
tun_batch_start (TunBatch *b, Peer *p)
{
  Dev *d = b->dev;
  unsigned got = work_reserve_run (WORK_OUT, b->jobs, UDP_BATCH_MAX);
  if (!got)
    return false;
  pthread_mutex_lock (&d->data_lock);
  if (!kp_live (d, &p->kp, data_now ()))
    {
      pthread_mutex_unlock (&d->data_lock);
      work_release_run (b->jobs, got, WORK_OUT);
      b->blocked = p;
      return false;
    }
  b->base = atomic_fetch_add_explicit (&p->kp.cnt, got,
                                       memory_order_relaxed);
  b->limit = b->base < REPLAY_LIMIT ? REPLAY_LIMIT - b->base : 0;
  if (b->limit > got)
    b->limit = got;
  if (!b->limit)
    {
      pthread_mutex_unlock (&d->data_lock);
      work_release_run (b->jobs, got, WORK_OUT);
      b->blocked = p;
      return false;
    }
  memcpy (b->key, p->kp.tx, sizeof (b->key));
  memcpy (b->pk, p->pk, sizeof (b->pk));
  b->ep = p->addr;
  b->awg = d->awg;
  memset (b->awg.i, 0, sizeof (b->awg.i));
  b->mtu = d->mtu;
  b->index = p->kp.li;
  b->receiver = p->kp.ri;
  pthread_mutex_unlock (&d->data_lock);
  b->peer = p;
  b->cap = got;
  b->n = 0;
  atomic_fetch_add_explicit (&p->work_ref, 1, memory_order_relaxed);
  return true;
}

static bool
tun_batch_defer (TunBatch *b, const uint8_t *hdr, size_t hdr_len,
                 const uint8_t *payload, size_t payload_len)
{
  uint8_t *copy;
  if (b->defer_n == b->defer_cap)
    {
      unsigned cap = b->defer_cap ? b->defer_cap * 2U : 8U;
      void *grown = realloc (b->defer, cap * sizeof (*b->defer));
      if (!grown)
        return true;
      b->defer = grown;
      b->defer_cap = cap;
    }
  size_t len = hdr_len + payload_len;
  copy = malloc (len ? len : 1U);
  if (!copy)
    return true;
  memcpy (copy, hdr, hdr_len);
  if (payload_len)
    memcpy (copy + hdr_len, payload, payload_len);
  b->defer[b->defer_n].buf = copy;
  b->defer[b->defer_n].len = len;
  b->defer_n++;
  return true;
}

static bool
tun_batch_emit (void *arg, const uint8_t *buf, size_t hdr_len,
                const uint8_t *payload, size_t payload_len)
{
  TunBatch *b = arg;
  Dev *d = b->dev;
  size_t len = hdr_len + payload_len;
  const uint8_t *dst;
  int af;
  Peer *p;
  WorkJob *j;
  if (len >= 20 && (buf[0] >> 4) == 4)
    af = AF_INET, dst = buf + 16;
  else if (len >= 40 && (buf[0] >> 4) == 6)
    af = AF_INET6, dst = buf + 24;
  else
    return true;
  p = aip_fnd (d, af, dst);
  if (!p)
    return true;
  if (p != b->peer)
    {
      tun_batch_retire (b);
      if (p == b->blocked || !tun_batch_start (b, p))
        return tun_batch_defer (b, buf, hdr_len, payload, payload_len);
    }
  if (b->n >= b->cap || b->n >= b->limit)
    {
      tun_batch_retire (b);
      if (!tun_batch_start (b, p))
        return tun_batch_defer (b, buf, hdr_len, payload, payload_len);
    }
  size_t pad = awg_content_pad (&b->awg, len, b->mtu);
  if (sizeof (MsgData) + len + pad + TAG_LEN + b->awg.s[AWG_DATA]
      > sizeof (b->jobs[0]->buf))
    return tun_batch_defer (b, buf, hdr_len, payload, payload_len);
  j = b->jobs[b->n];
  j->ok = false;
  j->pre = false;
  j->wire_len = 0;
  j->src = NULL;
  j->dev = d;
  j->owner = p;
  j->type = WORK_OUT;
  j->awg = b->awg;
  j->ep = b->ep;
  memcpy (j->peer, b->pk, sizeof (j->peer));
  memcpy (j->key, b->key, sizeof (j->key));
  j->cnt = b->base + b->n;
  j->index = b->index;
  j->receiver = b->receiver;
  j->data_sent = len != 0;
  j->len = len + pad;
  if (len)
    {
      memcpy (j->buf + sizeof (MsgData), buf, hdr_len);
      if (payload_len)
        memcpy (j->buf + sizeof (MsgData) + hdr_len, payload, payload_len);
    }
  if (pad)
    memset (j->buf + sizeof (MsgData) + len, 0, pad);
  else if (len && (len < BATCH_MIN_LEN || !batch_available ()))
    {
      data_work (j);
      j->pre = true;
    }
  b->n++;
  return true;
}

static bool
tun_batch_slow (void *arg, const uint8_t *hdr, size_t hdr_len,
                const uint8_t *payload, size_t payload_len)
{
  if (!payload_len)
    {
      data_tun (arg, hdr, hdr_len);
      return true;
    }
  uint8_t *buf = malloc (hdr_len + payload_len);
  if (!buf)
    return true;
  memcpy (buf, hdr, hdr_len);
  memcpy (buf + hdr_len, payload, payload_len);
  data_tun (arg, buf, hdr_len + payload_len);
  free (buf);
  return true;
}

void
data_tun_batch_free (Dev *d)
{
  TunBatch *b = d->tb;
  if (!b)
    return;
  if (b->cap)
    work_release_run (b->jobs, b->cap, WORK_OUT);
  if (b->peer)
    atomic_fetch_sub_explicit (&b->peer->work_ref, 1, memory_order_relaxed);
  for (unsigned i = 0; i < b->defer_n; i++)
    free (b->defer[i].buf);
  free (b->defer);
  free (b);
  d->tb = NULL;
}

void
data_tun_split (Dev *d, uint8_t *in, size_t len, uint8_t *scratch)
{
  TunBatch *b;
  if (!d->up)
    return;
  if (!work_count ())
    {
      (void)tun_gso_split (in, len, scratch, PKT_MAX, tun_batch_slow, d);
      return;
    }
  if (!d->tb)
    {
      d->tb = calloc (1, sizeof (*d->tb));
      if (!d->tb)
        {
          (void)tun_gso_split (in, len, scratch, PKT_MAX, tun_batch_slow, d);
          return;
        }
      d->tb->dev = d;
    }
  b = d->tb;
  if (b->blocked && b->blocked != b->peer)
    b->blocked = NULL;
  if (b->peer)
    {
      bool stale;
      pthread_mutex_lock (&d->data_lock);
      stale = b->peer->retired || b->peer->kp.li != b->index
              || data_now () - b->peer->kp.born
                     >= awg_hi_ms (&d->awg.reject_after, REJECT_MS);
      pthread_mutex_unlock (&d->data_lock);
      if (stale)
        tun_batch_retire (b);
    }
  pthread_rwlock_rdlock (&d->lock);
  (void)tun_gso_split (in, len, scratch, PKT_MAX, tun_batch_emit, b);
  pthread_rwlock_unlock (&d->lock);
}

void
data_tun_flush (Dev *d)
{
  TunBatch *b = d->tb;
  if (!b)
    return;
  tun_batch_flush (b);
  for (unsigned i = 0; i < b->defer_n; i++)
    {
      data_tun (d, b->defer[i].buf, b->defer[i].len);
      free (b->defer[i].buf);
    }
  b->defer_n = 0;
  work_hnd ();
}

static void
init_get (Dev *d, const Ep *src, MsgInit *m)
{
  Peer *p, *tmp;
  uint64_t now = data_now ();
  uint8_t found_pk[KEY_LEN];
  Noise orig, computed;
  bool have = false;
  size_t cap;
  uint8_t *buf;
  MsgResp *r;
  uint32_t li;
  bool ok;

  pthread_rwlock_wrlock (&d->lock);
  ok = mac_ok (d, src, m, offsetof (MsgInit, mac1), offsetof (MsgInit, mac2),
               m->sender, now);
  pthread_rwlock_unlock (&d->lock);
  if (!ok)
    return;
  awg_type_normalize (m, AWG_INIT);

  pthread_rwlock_rdlock (&d->lock);
  HASH_ITER (hh, d->peer, p, tmp)
    {
      Noise n;
      if (p->last_init_ms && now - p->last_init_ms <= HANDSHAKE_INIT_MS)
        continue;
      orig = p->hs;
      n = orig;
      if (!noise_init_get (&n, m))
        continue;
      memcpy (found_pk, p->pk, sizeof (found_pk));
      computed = n;
      have = true;
      break;
    }
  pthread_rwlock_unlock (&d->lock);
  if (!have)
    return;

  cap = sizeof (MsgResp) + d->awg.s[AWG_RESP];
  buf = malloc (cap);
  if (!buf)
    return;
  r = (void *)buf;

  pthread_rwlock_wrlock (&d->lock);
  HASH_FIND (hh, d->peer, found_pk, KEY_LEN, p);
  if (!p || memcmp (&p->hs, &orig, sizeof (orig)))
    {
      pthread_rwlock_unlock (&d->lock);
      free (buf);
      return;
    }
  if (p->hs.li)
    idx_del (&d->idx, p->hs.li);
  p->hs = computed;
  p->last_init_ms = now;
  li = idx_add (&d->idx, p, IDX_HS);
  if (!li || !noise_resp_make (&p->hs, r, li))
    {
      idx_del (&d->idx, li);
      p->hs.li = 0;
      sodium_memzero (buf, cap);
      free (buf);
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  roam (p, src);
  atomic_fetch_add_explicit (&p->rx, sizeof (*m), memory_order_relaxed);
  atomic_store_explicit (&p->last_rx, now, memory_order_relaxed);
  atomic_store_explicit (&p->hs_due, 0, memory_order_relaxed);
  pka_arm (p, now);
  awg_type_set (&d->awg, AWG_RESP, r);
  mac_add (p, r, offsetof (MsgResp, mac1), offsetof (MsgResp, mac2));
  if (!idx_fnd (d->idx, li) || !kp_set (d, p, false))
    {
      idx_del (&d->idx, li);
      sodium_memzero (buf, cap);
      free (buf);
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  size_t len = sizeof (*r);
  if (awg_wrap (&d->awg, AWG_RESP, buf, &len, cap) == 0)
    send_pkt (d, p, buf, len, true);
  sodium_memzero (buf, cap);
  free (buf);
  pthread_rwlock_unlock (&d->lock);
}

static void
resp_get (Dev *d, const Ep *src, MsgResp *m)
{
  Idx *e;
  Peer *p;
  uint32_t li = le32toh (m->recv);
  pthread_rwlock_wrlock (&d->lock);
  if (!mac_ok (d, src, m, offsetof (MsgResp, mac1), offsetof (MsgResp, mac2),
               m->sender, data_now ())
      || !(e = idx_fnd (d->idx, li)) || e->type != IDX_HS)
    goto out;
  awg_type_normalize (m, AWG_RESP);
  p = e->ptr;
  if (!noise_resp_get (&p->hs, m) || !kp_set (d, p, true))
    goto out;
  roam (p, src);
  atomic_fetch_add_explicit (&p->rx, sizeof (*m), memory_order_relaxed);
  atomic_store_explicit (&p->last_rx, data_now (), memory_order_relaxed);
  atomic_store_explicit (&p->hs_due, 0, memory_order_relaxed);
  pka_arm (p, data_now ());
  hs_time (p);
  p->hs_pending = false;
  p->hs_start = 0;
  p->hs_next = 0;
  p->hs_attempts = 0;
  p->hs_max_attempts = 0;
  p->rekey_sent = false;
  if (!p->qn)
    data_send (d, p, NULL, 0);
  flush (d, p);
out:
  pthread_rwlock_unlock (&d->lock);
}

static Peer *
idx_peer (Dev *d, Idx *e)
{
  (void)d;
  if (e->type == IDX_HS)
    return e->ptr;
  return e->type == IDX_KP ? ((Kp *)e->ptr)->peer : NULL;
}

static void
cookie_get (Dev *d, const MsgCookie *m)
{
  uint8_t cookie[COOKIE_LEN];
  Idx *e;
  Peer *p;
  pthread_rwlock_wrlock (&d->lock);
  e = idx_fnd (d->idx, le32toh (m->recv));
  if (!e || !(p = idx_peer (d, e)) || !p->mac1_ok
      || !cookie_reply_decrypt (cookie, m->cookie, p->last_mac1, m->nonce,
                                p->cookie_key))
    goto out;
  memcpy (p->cookie, cookie, sizeof (p->cookie));
  p->cookie_birth = mono ();
  p->cookie_ok = true;
  p->mac1_ok = false;
out:
  pthread_rwlock_unlock (&d->lock);
  sodium_memzero (cookie, sizeof (cookie));
}

static bool
data_get_r (Dev *d, const Ep *src, const uint8_t *buf, size_t len)
{
  const MsgData *m = (const void *)buf;
  uint8_t plain[PKT_MAX];
  uint64_t cnt = le64toh (m->cnt);
  size_t n, iplen;
  const uint8_t *sip;
  int af;
  uint32_t li = le32toh (m->recv);
  Idx *e;
  Kp *k;
  Peer *p;
  uint8_t key[KEY_LEN];
  uint64_t now = data_now ();
  if (len < sizeof (*m) + TAG_LEN)
    return false;
  pthread_mutex_lock (&d->data_lock);
  e = idx_fnd (d->idx, li);
  if (!e || e->type != IDX_KP)
    {
      pthread_mutex_unlock (&d->data_lock);
      return false;
    }
  k = e->ptr;
  if (!k->ok || now - k->born
                    >= awg_hi_ms (&d->awg.reject_after, REJECT_MS)
      || cnt >= REPLAY_LIMIT)
    {
      pthread_mutex_unlock (&d->data_lock);
      return false;
    }
  memcpy (key, k->rx, sizeof (key));
  pthread_mutex_unlock (&d->data_lock);
  if (!aead_dec (plain, &n, buf + sizeof (*m), len - sizeof (*m), NULL, 0, cnt,
                 key))
    {
      sodium_memzero (key, sizeof (key));
      return false;
    }
  sodium_memzero (key, sizeof (key));
  pthread_mutex_lock (&d->data_lock);
  e = idx_fnd (d->idx, li);
  if (!e || e->type != IDX_KP || !(k = e->ptr) || !k->ok
      || !replay_update (&k->replay, cnt))
    {
      pthread_mutex_unlock (&d->data_lock);
      return true;
    }
  p = k->peer;
  if (!p)
    {
      pthread_mutex_unlock (&d->data_lock);
      return true;
    }
  bool promoted = kp_promote (d, p, k);
  roam (p, src);
  atomic_fetch_add_explicit (&p->rx, len, memory_order_relaxed);
  atomic_store_explicit (&p->last_rx, now, memory_order_relaxed);
  atomic_store_explicit (&p->hs_due, 0, memory_order_relaxed);
  pka_arm (p, now);
  p->hs_pending = false;
  p->hs_start = 0;
  p->hs_next = 0;
  p->hs_attempts = 0;
  p->hs_max_attempts = 0;
  if (promoted)
    {
      hs_time (p);
      p->rekey_sent = false;
    }
  if (p->kp.initiator && !p->rekey_sent
       && now - p->kp.born >= refresh_receiving_ms (d))
    {
      p->rekey_sent = true;
      init_send (d, p, false);
    }
  pthread_mutex_unlock (&d->data_lock);
  if (!n)
    return true;
  if (plain[0])
    ka_received (d, p, now);
  if (n >= 20 && (plain[0] >> 4) == 4)
    {
      size_t ihl = (size_t)(plain[0] & 15U) * 4U;
      af = AF_INET;
      iplen = ((size_t)plain[2] << 8) | plain[3];
      sip = plain + 12;
      if (ihl < 20 || ihl > iplen)
        return true;
    }
  else if (n >= 40 && (plain[0] >> 4) == 6)
    {
      af = AF_INET6;
      iplen = 40U + (((size_t)plain[4] << 8) | plain[5]);
      sip = plain + 8;
    }
  else
    return true;
  if (iplen > n || aip_fnd (d, af, sip) != p)
    return true;
  gro_write (d, plain, iplen);
  data_gro_flush (d);
  return true;
}

static void
data_get (Dev *d, const Ep *src, const uint8_t *buf, size_t len)
{
  data_get_r (d, src, buf, len);
}

void
data_keepalive (Dev *d, Peer *p)
{
  if (data_send (d, p, NULL, 0))
    return;
  if (!p->qn)
    stage (p, NULL, 0);
  init_send (d, p, false);
}

void
data_tick (Dev *d, uint64_t now)
{
  Peer *p, *tmp;
  data_hs_rate_prune (d, now);
  HASH_ITER (hh, d->peer, p, tmp)
  {
    uint64_t reject = awg_hi_ms (&d->awg.reject_after, REJECT_MS);
    if (p->prev.ok && now - p->prev.born >= reject)
      kp_drop (d, &p->prev);
    if (p->pending.ok && now - p->pending.born >= reject)
      kp_drop (d, &p->pending);
    if (p->kp.ok && now - p->kp.born >= reject)
      kp_drop (d, &p->kp);
    if (p->hs_pending && p->hs_attempts > p->hs_max_attempts)
      {
        if (p->hs.li)
          idx_del (&d->idx, p->hs.li);
        p->hs.li = 0;
        p->hs_pending = false;
        p->hs_start = 0;
        p->hs_next = 0;
        p->hs_attempts = 0;
        p->hs_max_attempts = 0;
        uint8_t last[sizeof (p->hs.last)];
        memcpy (last, p->hs.last, sizeof (last));
        noise_init (&p->hs, d->sk, p->pk, p->psk);
        memcpy (p->hs.last, last, sizeof (last));
        sodium_memzero (last, sizeof (last));
        purge (p);
        if (!atomic_load_explicit (&p->zero_due, memory_order_relaxed))
          atomic_store_explicit (
              &p->zero_due,
              now + awg_ms (&d->awg.reject_after, REJECT_MS) * 3U,
              memory_order_relaxed);
      }
    else if (p->hs_pending && now >= p->hs_next)
      {
        p->hs_attempts++;
        clear_src (p);
        init_send (d, p, true);
      }
    uint64_t due = atomic_load_explicit (&p->ka_due, memory_order_relaxed);
    if (due && now >= due)
      {
        atomic_store_explicit (&p->ka_due, 0, memory_order_relaxed);
        data_keepalive (d, p);
        if (p->ka_again)
          {
            p->ka_again = false;
            atomic_store_explicit (&p->ka_due,
                                   now + awg_ms (&d->awg.keepalive_timeout,
                                                 KEEPALIVE_MS),
                                   memory_order_relaxed);
          }
      }
    uint64_t handshake_due
        = atomic_load_explicit (&p->hs_due, memory_order_relaxed);
    if (handshake_due && now >= handshake_due && !p->hs_pending)
      {
        atomic_store_explicit (&p->hs_due, 0, memory_order_relaxed);
        clear_src (p);
        init_send (d, p, false);
      }
    uint64_t pka = atomic_load_explicit (&p->pka_due, memory_order_relaxed);
    if (pka && now >= pka)
      {
        atomic_store_explicit (&p->pka_due, 0, memory_order_relaxed);
        data_keepalive (d, p);
      }
    uint64_t zero = atomic_load_explicit (&p->zero_due, memory_order_relaxed);
    if (zero && now >= zero)
      {
        atomic_store_explicit (&p->zero_due, 0, memory_order_relaxed);
        key_clear (d, p);
      }
  }
}

static uint64_t
due_min (uint64_t due, uint64_t next)
{
  return due && (!next || due < next) ? due : next;
}

uint64_t
data_next_due (Dev *d, uint64_t unused)
{
  Peer *p, *tmp;
  uint64_t next = 0;
  (void)unused;
  HASH_ITER (hh, d->peer, p, tmp)
    {
      next = due_min (p->hs_pending ? p->hs_next : 0, next);
      next = due_min (atomic_load_explicit (&p->ka_due, memory_order_relaxed),
                      next);
      next = due_min (atomic_load_explicit (&p->pka_due, memory_order_relaxed),
                      next);
      next = due_min (atomic_load_explicit (&p->hs_due, memory_order_relaxed),
                      next);
      next = due_min (atomic_load_explicit (&p->zero_due, memory_order_relaxed),
                      next);
      if (p->prev.ok)
        next = due_min (p->prev.born
                            + awg_hi_ms (&d->awg.reject_after, REJECT_MS),
                        next);
      if (p->pending.ok)
        next = due_min (p->pending.born
                            + awg_hi_ms (&d->awg.reject_after, REJECT_MS),
                        next);
      if (p->kp.ok)
        next = due_min (p->kp.born
                            + awg_hi_ms (&d->awg.reject_after, REJECT_MS),
                        next);
    }
  return next;
}

static void
data_udp_hs (Dev *d, const Ep *src, uint8_t *buf, size_t len, unsigned type)
{
  if ((type == AWG_INIT && len != sizeof (MsgInit))
      || (type == AWG_RESP && len != sizeof (MsgResp))
      || (type == AWG_COOKIE && len != sizeof (MsgCookie)))
    return;
  pthread_mutex_lock (&d->hs_lock);
  if (d->hs_n < HS_QUEUE_CAP)
    {
      HsJob *job = &d->hs[(d->hs_head + d->hs_n) % HS_QUEUE_CAP];
      job->ep = *src;
      job->len = len;
      job->type = type;
      memcpy (job->buf, buf, len);
      d->hs_n++;
      if (d->hs_n >= HS_QUEUE_CAP / 8U)
        d->hs_busy_until = data_now () + 1000U;
      pthread_cond_signal (&d->hs_ready);
    }
  pthread_mutex_unlock (&d->hs_lock);
}

static void
data_udp_inline (Dev *d, const Ep *src, uint8_t *buf, size_t len,
                 uint64_t cnt, uint32_t index)
{
  WorkJob j;
  Idx *e;
  Kp *k;
  memset (&j, 0, offsetof (WorkJob, buf));
  j.dev = d;
  j.type = WORK_IN;
  j.ep = *src;
  j.cnt = cnt;
  j.index = index;
  j.wire_len = len;
  pthread_rwlock_rdlock (&d->lock);
  pthread_mutex_lock (&d->data_lock);
  e = idx_fnd (d->idx, j.index);
  if (!e || e->type != IDX_KP || !(k = e->ptr) || !k->ok
      || data_now () - k->born
             >= awg_hi_ms (&d->awg.reject_after, REJECT_MS)
      || j.cnt >= REPLAY_LIMIT)
    {
      pthread_mutex_unlock (&d->data_lock);
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  j.receiver = k->li;
  j.owner = k->peer;
  memcpy (j.key, k->rx, sizeof (j.key));
  memcpy (j.peer, k->peer->pk, sizeof (j.peer));
  memcpy (j.buf, buf, len);
  j.len = len;
  pthread_mutex_unlock (&d->data_lock);
  pthread_rwlock_unlock (&d->lock);
  data_work (&j);
  data_commit (&j, 1);
  if (!j.ok)
    data_get (d, src, buf, len);
  data_gro_flush (d);
}

typedef struct
{
  const Ep *src;
  uint8_t *buf;
  size_t len;
  uint64_t cnt;
  uint32_t index;
  WorkJob *job;
  bool ok;
} UdpItem;

void
data_udp_batch (Dev *d, UdpPacket *pkts, unsigned n)
{
  UdpItem items[UDP_BATCH_MAX];
  WorkJob *jobs[UDP_BATCH_MAX];
  unsigned m = 0, got, i;
  Awg awg;
  pthread_rwlock_rdlock (&d->lock);
  awg = d->awg;
  memset (awg.i, 0, sizeof (awg.i));
  pthread_rwlock_unlock (&d->lock);
  for (i = 0; i < n; i++)
    {
      uint8_t *buf = pkts[i].ptr;
      size_t len = pkts[i].len;
      unsigned type;
      const MsgData *mm;
      if (!len)
        continue;
      if (awg_unwrap (&awg, buf, &len, &type) < 0)
        continue;
      if (type != AWG_DATA)
        {
          data_udp_hs (d, &pkts[i].ep, buf, len, type);
          continue;
        }
      if (len < sizeof (MsgData) + TAG_LEN)
        continue;
      if (len > sizeof (((WorkJob *)0)->buf))
        {
          pthread_rwlock_rdlock (&d->lock);
          data_get (d, &pkts[i].ep, buf, len);
          pthread_rwlock_unlock (&d->lock);
          continue;
        }
      mm = (const void *)buf;
      items[m].src = &pkts[i].ep;
      items[m].buf = buf;
      items[m].len = len;
      items[m].cnt = le64toh (mm->cnt);
      items[m].index = le32toh (mm->recv);
      items[m].job = NULL;
      items[m].ok = false;
      m++;
    }
  if (!m)
    return;
  if (!work_count ())
    {
      for (i = 0; i < m; i++)
        data_udp_inline (d, items[i].src, items[i].buf, items[i].len,
                         items[i].cnt, items[i].index);
      return;
    }
  got = work_reserve_run (WORK_IN, jobs, m);
  if (!got)
    return;
  if (got < m)
    m = got;
  uint64_t now = data_now ();
  pthread_rwlock_rdlock (&d->lock);
  pthread_mutex_lock (&d->data_lock);
  for (i = 0; i < m; i++)
    {
      WorkJob *job = jobs[i];
      Idx *e;
      Kp *k;
      items[i].job = job;
      job->ok = false;
      job->pre = false;
      job->data_sent = false;
      job->src = NULL;
      job->dev = d;
      job->type = WORK_IN;
      job->ep = *items[i].src;
      job->cnt = items[i].cnt;
      job->index = items[i].index;
      job->wire_len = items[i].len;
      e = idx_fnd (d->idx, job->index);
      if (!e || e->type != IDX_KP || !(k = e->ptr) || !k->ok
          || now - k->born >= awg_hi_ms (&d->awg.reject_after, REJECT_MS)
          || job->cnt >= REPLAY_LIMIT)
        continue;
      job->receiver = k->li;
      job->owner = k->peer;
      atomic_fetch_add_explicit (&job->owner->work_ref, 1,
                                 memory_order_relaxed);
      memcpy (job->key, k->rx, sizeof (job->key));
      memcpy (job->peer, k->peer->pk, sizeof (job->peer));
      job->len = items[i].len;
      items[i].ok = true;
    }
  pthread_mutex_unlock (&d->data_lock);
  pthread_rwlock_unlock (&d->lock);
  i = 0;
  while (i < m)
    {
      WorkJob *run[UDP_BATCH_MAX];
      unsigned rn = 0;
      Peer *owner;
      if (!items[i].ok)
        {
          work_release (items[i].job, WORK_IN);
          i++;
          continue;
        }
      owner = items[i].job->owner;
      while (i < m && items[i].ok && items[i].job->owner == owner)
        {
          items[i].job->src = items[i].buf;
          run[rn++] = items[i].job;
          i++;
        }
      work_try_inline (run, rn);
    }
  work_hnd ();
}

static void
hs_handle (Dev *d, HsJob *job)
{
  switch (job->type)
    {
    case AWG_INIT:
      init_get (d, &job->ep, (void *)job->buf);
      break;
    case AWG_RESP:
      resp_get (d, &job->ep, (void *)job->buf);
      break;
    case AWG_COOKIE:
      awg_type_normalize (job->buf, AWG_COOKIE);
      cookie_get (d, (const void *)job->buf);
      break;
    }
}

static void *
hs_worker (void *arg)
{
  Dev *d = arg;
  for (;;)
    {
      HsJob job;
      pthread_mutex_lock (&d->hs_lock);
      while (!d->hs_n && !d->hs_stop)
        pthread_cond_wait (&d->hs_ready, &d->hs_lock);
      if (!d->hs_n && d->hs_stop)
        {
          pthread_mutex_unlock (&d->hs_lock);
          return NULL;
        }
      job = d->hs[d->hs_head];
      d->hs_head = (d->hs_head + 1U) % HS_QUEUE_CAP;
      d->hs_n--;
      d->hs_active++;
      pthread_mutex_unlock (&d->hs_lock);
      hs_handle (d, &job);
      pthread_mutex_lock (&d->hs_lock);
      d->hs_active--;
      if (!d->hs_n && !d->hs_active)
        {
          static long page;
          uintptr_t lo, hi;
          pthread_cond_broadcast (&d->hs_idle);
          if (!page)
            page = sysconf (_SC_PAGESIZE);
          lo = (uintptr_t)d->hs;
          hi = lo + HS_QUEUE_CAP * sizeof (*d->hs);
          if (page > 0)
            {
              lo = (lo + (uintptr_t)page - 1) & ~((uintptr_t)page - 1);
              hi &= ~((uintptr_t)page - 1);
              if (hi > lo)
                madvise ((void *)lo, hi - lo, MADV_DONTNEED);
            }
        }
      pthread_mutex_unlock (&d->hs_lock);
    }
}

int
data_hs_start (Dev *d)
{
  return thread_create (&d->hs_thread, hs_worker, d);
}

void
data_hs_drain (Dev *d)
{
  pthread_mutex_lock (&d->hs_lock);
  while (d->hs_n || d->hs_active)
    pthread_cond_wait (&d->hs_idle, &d->hs_lock);
  pthread_mutex_unlock (&d->hs_lock);
}

void
data_hs_free (Dev *d)
{
  pthread_mutex_lock (&d->hs_lock);
  d->hs_stop = true;
  pthread_cond_signal (&d->hs_ready);
  pthread_mutex_unlock (&d->hs_lock);
  pthread_join (d->hs_thread, NULL);
  data_hs_rate_prune (d, UINT64_MAX);
}

static void
seal_header (WorkJob *j)
{
  MsgData m = {
    .type = 0,
    .recv = htole32 (j->receiver),
    .cnt = htole64 (j->cnt),
  };
  awg_type_set (&j->awg, AWG_DATA, &m);
  memcpy (j->buf, &m, sizeof (m));
}

static void
seal_finish (WorkJob *j, size_t sealed)
{
  j->len = j->ok ? sizeof (MsgData) + sealed : 0;
  if (j->ok
      && awg_wrap (&j->awg, AWG_DATA, j->buf, &j->len, sizeof (j->buf)) < 0)
    j->ok = false;
}

void
data_work (WorkJob *j)
{
  if (j->pre)
    return;
  if (j->type == WORK_IN)
    {
      size_t n;
      const uint8_t *in = j->buf;
      if (j->src)
        in = j->src + sizeof (MsgData);
      else
        memmove (j->buf, j->buf + sizeof (MsgData),
                 j->len - sizeof (MsgData));
      j->ok = aead_dec (j->buf, &n, in, j->len - sizeof (MsgData), NULL, 0,
                        j->cnt, j->key);
      j->len = j->ok ? n : 0;
    }
  else
    {
      size_t sealed = 0;
      uint8_t *body = j->buf + sizeof (MsgData);
      seal_header (j);
      j->ok = aead_enc (body, &sealed, j->src ? j->src : body, j->len, NULL,
                        0, j->cnt, j->key);
      seal_finish (j, sealed);
    }
  sodium_memzero (j->key, sizeof (j->key));
}

#if defined(__x86_64__)
static bool
work_batch (WorkJob **jobs, unsigned lanes)
{
  WorkJob *first = jobs[0];
  bool seal = first->type == WORK_OUT;
  size_t overhead = sizeof (MsgData) + TAG_LEN;
  if (first->pre || first->len < BATCH_MIN_LEN + (seal ? 0 : overhead)
      || first->len > sizeof (first->buf) - (seal ? overhead : 0))
    return false;
  size_t len = seal ? first->len : first->len - overhead;
  for (unsigned lane = 1; lane < lanes; ++lane)
    {
      WorkJob *job = jobs[lane];
      if (job->type != first->type || job->pre || job->len != first->len
          || job->owner != first->owner || job->receiver != first->receiver
          || (seal && job->index != first->index)
          || sodium_memcmp (job->key, first->key, sizeof (job->key)))
        return false;
    }
  Batch8 batch = { 0 };
  for (unsigned lane = 0; lane < lanes; ++lane)
    {
      WorkJob *job = jobs[lane];
      uint64_t counter = htole64 (job->cnt);
      memcpy (batch.nonce[lane] + 4, &counter, sizeof (counter));
      if (seal)
        {
          seal_header (job);
          batch.out[lane] = job->buf + sizeof (MsgData);
          batch.in[lane] = job->src ? job->src : batch.out[lane];
        }
      else
        {
          batch.in[lane] = (job->src ? job->src : job->buf) + sizeof (MsgData);
          batch.out[lane] = job->buf;
        }
    }
  uint8_t valid;
  if (lanes == 8)
    valid = seal ? batch_seal8 (&batch, len, 0, first->key)
                 : batch_open8 (&batch, len, 0, first->key);
  else
    {
      Batch4 b4 = { 0 };
      for (unsigned lane = 0; lane < 4; ++lane)
        {
          b4.in[lane] = batch.in[lane];
          b4.out[lane] = batch.out[lane];
          memcpy (b4.nonce[lane], batch.nonce[lane], sizeof (b4.nonce[lane]));
        }
      valid = seal ? batch_seal4 (&b4, len, 0, first->key)
                   : batch_open4 (&b4, len, 0, first->key);
    }
  for (unsigned lane = 0; lane < lanes; ++lane)
    {
      WorkJob *job = jobs[lane];
      job->ok = (valid >> lane) & 1U;
      if (seal)
        seal_finish (job, len + TAG_LEN);
      else
        job->len = job->ok ? len : 0;
      sodium_memzero (job->key, sizeof (job->key));
    }
  return true;
}
#endif

void
data_work_batch (WorkJob **jobs, unsigned count)
{
  unsigned pos = 0;
  while (pos < count)
    {
#if defined(__x86_64__)
      if (count - pos >= 8 && batch8_available ()
          && work_batch (jobs + pos, 8))
        {
          pos += 8;
          continue;
        }
      if (count - pos >= 4 && batch_available ()
          && work_batch (jobs + pos, 4))
        {
          pos += 4;
          continue;
        }
#endif
      data_work (jobs[pos++]);
    }
}

static void
data_out_account (Dev *d, Peer *p, WorkJob *j, uint64_t now)
{
  atomic_fetch_add_explicit (&p->tx, j->len, memory_order_relaxed);
  atomic_store_explicit (&p->last_tx, now, memory_order_relaxed);
  atomic_store_explicit (&p->ka_due, 0, memory_order_relaxed);
  if (j->data_sent)
    if (!atomic_load_explicit (&p->hs_due, memory_order_relaxed))
      atomic_store_explicit (&p->hs_due,
                             now + new_handshake_ms (d)
                                 + randombytes_uniform (RETRY_JITTER_MS),
                             memory_order_relaxed);
  if (p->kp.initiator && p->rekey_due && now >= p->rekey_due)
    atomic_store_explicit (&p->hs_due, now, memory_order_relaxed);
  pka_arm (p, now);
  if (j->cnt >= rekey_msg_limit)
    atomic_store_explicit (&p->hs_due, now, memory_order_relaxed);
}

static void
commit_in_deliver (Dev *d, Peer *p, WorkJob *j, uint64_t now)
{
  const uint8_t *sip;
  const uint8_t *plain = j->buf;
  size_t iplen;
  int af;
  if (!j->len)
    return;
  if (plain[0])
    ka_received (d, p, now);
  if (j->len >= 20 && (plain[0] >> 4) == 4)
    {
      size_t ihl = (size_t)(plain[0] & 15U) * 4U;
      af = AF_INET;
      iplen = ((size_t)plain[2] << 8) | plain[3];
      sip = plain + 12;
      if (ihl < 20 || ihl > iplen)
        return;
    }
  else if (j->len >= 40 && (plain[0] >> 4) == 6)
    {
      af = AF_INET6;
      iplen = 40U + (((size_t)plain[4] << 8) | plain[5]);
      sip = plain + 8;
    }
  else
    return;
  if (iplen <= j->len && aip_fnd (d, af, sip) == p)
    {
      pka_arm (p, now);
      gro_write (d, plain, iplen);
    }
}

static void
data_commit_one (WorkJob *j)
{
  Dev *d = j->dev;
  Peer *p;
  const uint8_t *rbuf = NULL;
  size_t rlen = 0;
  Ep rep;
  pthread_rwlock_rdlock (&d->lock);
  p = dev_peer_fnd (d, j->peer);
  if (j->type == WORK_IN && !j->ok && j->src)
    {
      rbuf = j->src;
      rlen = j->wire_len;
      rep = j->ep;
    }
  if (!j->ok || !p)
    goto out;
  if (j->type == WORK_OUT)
    {
      Ep ep;
      pthread_mutex_lock (&d->data_lock);
      ep = p->addr;
      pthread_mutex_unlock (&d->data_lock);
      int fd = sock (d, &ep);
      if (fd >= 0 && udp_send (fd, &ep, j->buf, j->len) == (ssize_t)j->len)
        data_out_account (d, p, j, data_now ());
      goto out;
    }

  pthread_mutex_lock (&d->data_lock);
  Idx *e = idx_fnd (d->idx, j->receiver);
  Kp *k;
  if (!e || e->type != IDX_KP || !(k = e->ptr) || !k->ok || k->peer != p
      || !replay_update (&k->replay, j->cnt))
    {
      pthread_mutex_unlock (&d->data_lock);
      goto out;
    }
  uint64_t now = data_now ();
  bool promoted = kp_promote (d, p, k);
  roam (p, &j->ep);
  atomic_fetch_add_explicit (&p->rx, j->wire_len, memory_order_relaxed);
  atomic_store_explicit (&p->last_rx, now, memory_order_relaxed);
  atomic_store_explicit (&p->hs_due, 0, memory_order_relaxed);
  pka_arm (p, now);
  p->hs_pending = false;
  p->hs_start = 0;
  p->hs_next = 0;
  p->hs_attempts = 0;
  p->hs_max_attempts = 0;
  if (promoted)
    {
      hs_time (p);
      p->rekey_sent = false;
    }
  if (p->kp.initiator && !p->rekey_sent
       && now - p->kp.born >= refresh_receiving_ms (d))
    {
      p->rekey_sent = true;
      init_send (d, p, false);
    }
  pthread_mutex_unlock (&d->data_lock);
  commit_in_deliver (d, p, j, now);
out:
  pthread_rwlock_unlock (&d->lock);
  if (rbuf)
    data_get (d, &rep, rbuf, rlen);
}

static void
data_commit_in_batch (WorkJob *j, unsigned n)
{
  Dev *d = j->dev;
  Peer *p;
  WorkJob *it;
  bool pass[UDP_BATCH_MAX];
  const uint8_t *rbuf[UDP_BATCH_MAX];
  size_t rlen[UDP_BATCH_MAX];
  Ep rep[UDP_BATCH_MAX];
  unsigned rn = 0;
  unsigned i = 0;
  uint64_t now = data_now ();
  pthread_rwlock_rdlock (&d->lock);
  p = dev_peer_fnd (d, j->peer);
  if (!p)
    {
      pthread_rwlock_unlock (&d->lock);
      return;
    }
  pthread_mutex_lock (&d->data_lock);
  {
    const Ep *last_ep = NULL;
    uint64_t rx = 0;
    bool promoted = false;
    for (it = j; it && i < n; it = it->next, i++)
      {
        Idx *e;
        Kp *k;
        pass[i] = false;
        if (!it->ok)
          {
            if (it->src)
              {
                rbuf[rn] = it->src;
                rlen[rn] = it->wire_len;
                rep[rn] = it->ep;
                rn++;
              }
            continue;
          }
        e = idx_fnd (d->idx, it->receiver);
        if (!e || e->type != IDX_KP || !(k = e->ptr) || !k->ok || k->peer != p
            || !replay_update (&k->replay, it->cnt))
          continue;
        if (kp_promote (d, p, k))
          promoted = true;
        last_ep = &it->ep;
        rx += it->wire_len;
        pass[i] = true;
      }
    if (last_ep)
      {
        roam (p, last_ep);
        atomic_fetch_add_explicit (&p->rx, rx, memory_order_relaxed);
        atomic_store_explicit (&p->last_rx, now, memory_order_relaxed);
        atomic_store_explicit (&p->hs_due, 0, memory_order_relaxed);
        pka_arm (p, now);
        p->hs_pending = false;
        p->hs_start = 0;
        p->hs_next = 0;
        p->hs_attempts = 0;
        p->hs_max_attempts = 0;
        if (promoted)
          {
            hs_time (p);
            p->rekey_sent = false;
          }
        if (p->kp.initiator && !p->rekey_sent
            && now - p->kp.born >= refresh_receiving_ms (d))
          {
            p->rekey_sent = true;
            init_send (d, p, false);
          }
      }
  }
  pthread_mutex_unlock (&d->data_lock);
  i = 0;
  for (it = j; it && i < n; it = it->next, i++)
    if (pass[i])
      commit_in_deliver (d, p, it, now);
  pthread_rwlock_unlock (&d->lock);
  for (i = 0; i < rn; i++)
    data_get (d, &rep[i], rbuf[i], rlen[i]);
}

void
data_commit (WorkJob *j, unsigned n)
{
  Dev *cd = j ? j->dev : NULL;
  bool cin = cd && j->type == WORK_IN;
  if (j && j->type == WORK_IN && n <= UDP_BATCH_MAX)
    {
      WorkJob *it = j;
      unsigned cnt = 0;
      bool same = true;
      while (it && cnt < n)
        {
          if (it->type != WORK_IN || it->dev != j->dev
              || !it->owner || it->owner != j->owner)
            {
              same = false;
              break;
            }
          it = it->next;
          cnt++;
        }
      if (same && cnt == n)
        {
          data_commit_in_batch (j, n);
          data_gro_flush (cd);
          return;
        }
    }
  if (j && n > 1 && j->type == WORK_OUT)
    {
      Dev *d = j->dev;
      Peer *p;
      Ep ep;
      WorkJob *it = j;
      bool batch_ok = true;
      for (unsigned i = 0; i < n; i++)
        {
          if (!it || !it->ok || it->dev != d
              || memcmp (it->peer, j->peer, KEY_LEN))
            {
              batch_ok = false;
              break;
            }
          it = it->next;
        }
      if (batch_ok)
        {
          pthread_rwlock_rdlock (&d->lock);
          p = dev_peer_fnd (d, j->peer);
          if (p)
            {
              pthread_mutex_lock (&d->data_lock);
              ep = p->addr;
              pthread_mutex_unlock (&d->data_lock);
              int fd = sock (d, &ep);
              int sent = fd >= 0 ? udp_send_batch (fd, &ep, j, n) : -1;
              it = j;
              if (sent > 0)
                {
                  uint64_t now = data_now ();
                  for (int i = 0; i < sent; i++, it = it->next)
                    data_out_account (d, p, it, now);
                }
              pthread_rwlock_unlock (&d->lock);
              for (unsigned i = sent > 0 ? (unsigned)sent : 0; i < n; i++)
                {
                  WorkJob *next = it->next;
                  data_commit_one (it);
                  it = next;
                }
              return;
            }
          pthread_rwlock_unlock (&d->lock);
        }
    }
  while (j && n--)
    {
      WorkJob *next = j->next;
      data_commit_one (j);
      j = next;
    }
  if (cin)
    data_gro_flush (cd);
}
