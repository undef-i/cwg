#include "awg.h"

#include "wire.h"
#include "utils.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <sodium.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const size_t msg_size[] = {
  sizeof (MsgInit), sizeof (MsgResp), sizeof (MsgCookie),
  sizeof (MsgData) + 16U,
};

static uint32_t
rand_u32 (void)
{
  uint32_t n;
  randombytes_buf (&n, sizeof (n));
  return n;
}

static uint32_t
range_pick (const AwgRange *r)
{
  uint64_t span;
  if (r->lo == r->hi)
    return r->lo;
  span = (uint64_t)r->hi - r->lo + 1U;
  return r->lo + (uint32_t)((uint64_t)rand_u32 () % span);
}

uint32_t
awg_range_pick (const AwgRange *r, uint32_t fallback)
{
  return r->lo || r->hi ? range_pick (r) : fallback;
}

void
awg_init (Awg *a)
{
  memset (a, 0, sizeof (*a));
  for (unsigned i = 0; i < AWG_TYPE_N; i++)
    a->h[i].lo = a->h[i].hi = i + 1U;
}

void
awg_free (Awg *a)
{
  for (unsigned i = 0; i < 5; i++)
    {
      free (a->i[i]);
      a->i[i] = NULL;
    }
}

int
awg_clone (Awg *dst, const Awg *src)
{
  memset (dst, 0, sizeof (*dst));
  memcpy (dst, src, sizeof (*dst));
  memset (dst->i, 0, sizeof (dst->i));
  for (unsigned i = 0; i < 5; i++)
    {
      if (src->i[i])
        {
          dst->i[i] = strdup (src->i[i]);
          if (!dst->i[i])
            {
              awg_free (dst);
              return -ENOMEM;
            }
        }
    }
  return 0;
}

int
awg_range_set (AwgRange *r, const char *value)
{
  uint64_t lo, hi;
  if (!value || !*value)
    return -EINVAL;
  const char *end = value;
  while (*end && *end != '-')
    end++;
  char first[11];
  size_t n = (size_t)(end - value);
  if (!n || n >= sizeof (first))
    return -EINVAL;
  memcpy (first, value, n);
  first[n] = '\0';
  if (!u64_get (first, UINT32_MAX, &lo))
    return -EINVAL;
  hi = lo;
  if (*end == '-')
    {
      const char *s = end + 1;
      if (!u64_get (s, UINT32_MAX, &hi))
        return -EINVAL;
    }
  if (hi < lo)
    return -EINVAL;
  r->lo = (uint32_t)lo;
  r->hi = (uint32_t)hi;
  return 0;
}

int
awg_hex_set (uint8_t *out, size_t *out_len, const char *value)
{
  static const char hex[] = "0123456789abcdef";
  size_t n;
  if (!value)
    return -EINVAL;
  n = strlen (value);
  if ((n & 1U) || n / 2U > AWG_PACKET_MAX)
    return -EINVAL;
  for (size_t i = 0; i < n / 2U; i++)
    {
      const char *hi = strchr (hex, tolower ((unsigned char)value[i * 2U]));
      const char *lo
          = strchr (hex, tolower ((unsigned char)value[i * 2U + 1U]));
      if (!hi || !lo)
        return -EINVAL;
      out[i] = (uint8_t)(((hi - hex) << 4) | (lo - hex));
    }
  *out_len = n / 2U;
  return 0;
}

int
awg_set (Awg *a, const char *key, const char *value)
{
  unsigned n;
  if (!strcmp (key, "h1") || !strcmp (key, "h2") || !strcmp (key, "h3")
      || !strcmp (key, "h4"))
    return awg_range_set (&a->h[key[1] - '1'], value);
  if (!strcmp (key, "s1") || !strcmp (key, "s2") || !strcmp (key, "s3")
      || !strcmp (key, "s4"))
    {
       uint64_t v;
       n = key[1] - '1';
       if (!u64_get (value, UINT16_MAX, &v))
        return -EINVAL;
      a->s[n] = (uint32_t)v;
      return 0;
    }
  if (!strcmp (key, "jc") || !strcmp (key, "jmin") || !strcmp (key, "jmax"))
    {
       uint64_t v;
      if (!u64_get (value, UINT16_MAX, &v))
        return -EINVAL;
      if (!strcmp (key, "jc"))
        {
          a->jc = (uint32_t)v;
        }
      else if (!strcmp (key, "jmin"))
        {
          a->jmin = (uint32_t)v;
        }
      else
        {
          a->jmax = (uint32_t)v;
        }
      return 0;
    }
  if (!strcmp (key, "header_protection_key"))
    {
      size_t len;
      if (strlen (value) != KEY_LEN * 2U
          || awg_hex_set (a->hp_key, &len, value) < 0 || len != KEY_LEN)
        return -EINVAL;
      a->hp = sodium_is_zero (a->hp_key, sizeof (a->hp_key)) == 0;
      return 0;
    }
  if (!strcmp (key, "content_padding_addition"))
    {
      int rc = awg_range_set (&a->content_pad, value);
      return rc;
    }
  if (!strcmp (key, "rekey_after_time"))
    return awg_range_set (&a->rekey_after, value);
  if (!strcmp (key, "rekey_timeout"))
    return awg_range_set (&a->rekey_timeout, value);
  if (!strcmp (key, "reject_after_time"))
    return awg_range_set (&a->reject_after, value);
  if (!strcmp (key, "keepalive_timeout"))
    return awg_range_set (&a->keepalive_timeout, value);
  if (!strcmp (key, "max_handshake_attempts"))
    return awg_range_set (&a->max_handshake_attempts, value);
  if (key[0] == 'i' && key[1] >= '1' && key[1] <= '5' && !key[2])
    {
      uint8_t *check;
      size_t len;
      char *spec;
      if (strlen (value) > AWG_PACKET_MAX)
        return -EINVAL;
      spec = strdup (value);
      if (!spec)
        return -ENOMEM;
      check = malloc (AWG_PACKET_MAX);
      if (!check)
        {
          free (spec);
          return -ENOMEM;
        }
       Awg copy = *a;
      copy.i[key[1] - '1'] = spec;
      if (awg_i_make (&copy, key[1] - '1', check, &len, AWG_PACKET_MAX) < 0)
        {
          free (check);
          free (spec);
          return -EINVAL;
        }
      free (check);
      free (a->i[key[1] - '1']);
      a->i[key[1] - '1'] = spec;
      return 0;
    }
  return -ENOENT;
}

size_t
awg_content_pad (const Awg *a, size_t len, size_t mtu)
{
  size_t unit = len, pad;
  if (mtu && unit > mtu)
    unit %= mtu;
  if (a->content_pad.lo || a->content_pad.hi)
    {
      pad = range_pick (&a->content_pad);
      return mtu && pad > mtu - unit ? mtu - unit : pad;
    }
  pad = (unit + 15U) & ~15U;
  if (mtu && pad > mtu)
    pad = mtu;
  return pad - unit;
}

int
awg_validate (const Awg *a)
{
  for (unsigned i = 0; i < AWG_TYPE_N; i++)
    for (unsigned j = i + 1; j < AWG_TYPE_N; j++)
      if (a->h[i].lo <= a->h[j].hi && a->h[j].lo <= a->h[i].hi)
        return -EINVAL;
  if (a->hp)
    for (unsigned i = 0; i < AWG_TYPE_N; i++)
      if (a->s[i] < 12U)
        return -EINVAL;
  if ((a->jc && (!a->jmin || !a->jmax || a->jc > 128U
                 || a->jmin >= a->jmax || a->jmax > 1280U)))
    return -EINVAL;
  return 0;
}

const char *
awg_range_get (const AwgRange *r, char buf[32])
{
  if (r->lo == r->hi)
    snprintf (buf, 32, "%u", r->lo);
  else
    snprintf (buf, 32, "%u-%u", r->lo, r->hi);
  return buf;
}

void
awg_type_set (const Awg *a, unsigned type, void *msg)
{
  uint32_t magic = htole32 (range_pick (&a->h[type]));
  memcpy (msg, &magic, sizeof (magic));
}

void
awg_type_normalize (void *msg, unsigned type)
{
  uint32_t magic = htole32 (type + 1U);
  memcpy (msg, &magic, sizeof (magic));
}

static void
protect (const Awg *a, uint8_t *buf, size_t len, const uint8_t *prefix)
{
  uint8_t nonce[12];
  if (!a->hp)
    return;
  memcpy (nonce, prefix, sizeof (nonce));
  crypto_stream_chacha20_ietf_xor (buf, buf, len, nonce, a->hp_key);
  sodium_memzero (nonce, sizeof (nonce));
}

int
awg_wrap (const Awg *a, unsigned type, uint8_t *buf, size_t *len, size_t cap)
{
  size_t old, pad;
  if (!a || !buf || !len || type >= AWG_TYPE_N || *len < 4U)
    return -EINVAL;
  pad = a->s[type];
  old = *len;
  if (old + pad > cap)
    return -EMSGSIZE;
  if (!pad && !a->hp)
    return 0;
  memmove (buf + pad, buf, old);
  randombytes_buf (buf, pad);
  protect (a, buf + pad, type == AWG_DATA ? 16U : old, buf);
  *len = old + pad;
  return 0;
}

int
awg_unwrap (const Awg *a, uint8_t *buf, size_t *len, unsigned *type)
{
  uint8_t mask[4] = { 0 };
  uint8_t nonce[12];
  uint32_t wire, mask32, got;
  size_t pad = 0;
  unsigned found = AWG_TYPE_N;
  if (!a || !buf || !len || !type || *len < 4U)
    return -EINVAL;
  for (unsigned i = 0; i < AWG_TYPE_N; i++)
    {
      size_t need = msg_size[i];
      if (i == AWG_DATA ? *len < a->s[i] + need : *len != a->s[i] + need)
        continue;
      memset (mask, 0, sizeof (mask));
      if (a->hp)
        {
          if (a->s[i] < sizeof (nonce))
            continue;
          memcpy (nonce, buf, sizeof (nonce));
          crypto_stream_chacha20_ietf_xor (mask, mask, sizeof (mask), nonce,
                                           a->hp_key);
        }
      memcpy (&wire, buf + a->s[i], sizeof (wire));
      memcpy (&mask32, mask, sizeof (mask32));
      got = le32toh (wire) ^ le32toh (mask32);
      if (a->h[i].lo <= got && got <= a->h[i].hi)
        {
          found = i;
          pad = a->s[i];
          break;
        }
    }
  if (found == AWG_TYPE_N)
    return -EPROTO;
  if (a->hp)
    {
      memcpy (nonce, buf, sizeof (nonce));
      crypto_stream_chacha20_ietf_xor (buf + pad, buf + pad,
                                       found == AWG_DATA ? 16U : msg_size[found],
                                       nonce, a->hp_key);
    }
  memmove (buf, buf + pad, *len - pad);
  *len -= pad;
  *type = found;
  return 0;
}

static int
arg_get (const char *s, unsigned *value)
{
  uint64_t n;
  if (!u64_get (s, AWG_PACKET_MAX, &n))
    return -EINVAL;
  *value = (unsigned)n;
  return 0;
}

static int
tag_get (const char *tag, char name[4], char *value, size_t cap)
{
  const char *p = tag;
  size_t n = 0;
  while (*p && isspace ((unsigned char)*p))
    p++;
  while (*p && !isspace ((unsigned char)*p))
    {
      if (n + 1U >= 4U)
        return -EINVAL;
      name[n++] = *p++;
    }
  if (!n)
    return -EINVAL;
  name[n] = '\0';
  while (*p && isspace ((unsigned char)*p))
    p++;
  n = 0;
  while (*p && !isspace ((unsigned char)*p))
    {
      if (n + 1U >= cap)
        return -EINVAL;
      value[n++] = *p++;
    }
  value[n] = '\0';
  return 0;
}

int
awg_i_make (const Awg *a, unsigned index, uint8_t *out, size_t *len,
            size_t cap)
{
  const char *p;
  size_t used = 0;
  if (!a || !out || !len || index >= 5U)
    return -EINVAL;
  p = a->i[index];
  if (!p)
    {
      *len = 0;
      return 0;
    }
  while (*p)
    {
      char tag[4] = { 0 };
      const char *end;
      size_t n;
      unsigned count;
      while (*p && *p != '<')
        p++;
      if (!*p)
        break;
      end = strchr (++p, '>');
      if (!end || !(n = (size_t)(end - p)))
        return -EINVAL;
      char *arg = malloc (n + 1U);
      char *value = malloc (n + 1U);
      if (!arg || !value)
        {
          free (value);
          free (arg);
          return -ENOMEM;
        }
      memcpy (arg, p, n);
      arg[n] = '\0';
      p = end + 1;
      if (tag_get (arg, tag, value, n + 1U) < 0)
        {
          free (value);
          free (arg);
          return -EINVAL;
        }
      const char *v = value;
      int rc = 0;
      if (!strcmp (tag, "b"))
        {
          size_t wrote;
          if (!strncmp (v, "0x", 2))
            v += 2;
          size_t chars = strlen (v);
          if (!chars || (chars & 1U) || used + chars / 2U > cap
              || awg_hex_set (out + used, &wrote, v) < 0)
            rc = -EINVAL;
          else
            used += wrote;
        }
      else if (!strcmp (tag, "r") || !strcmp (tag, "rc")
               || !strcmp (tag, "rd"))
        {
          if (arg_get (v, &count) < 0 || used + count > cap)
            rc = -EINVAL;
          else
            {
              randombytes_buf (out + used, count);
              for (unsigned i = 0; i < count; i++)
                {
                  if (!strcmp (tag, "rc"))
                    out[used + i]
                        = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                          [out[used + i] % 52U];
                  else if (!strcmp (tag, "rd"))
                    out[used + i] = "0123456789"[out[used + i] % 10U];
                }
              used += count;
            }
        }
      else if (!strcmp (tag, "t"))
        {
          uint32_t now = htonl ((uint32_t)time (NULL));
          if (used + sizeof (now) > cap)
            rc = -EMSGSIZE;
          else
            {
              memcpy (out + used, &now, sizeof (now));
              used += sizeof (now);
            }
        }
      else if (!strcmp (tag, "dz"))
        {
          if (arg_get (v, &count) < 0 || used + count > cap)
            rc = -EINVAL;
          else
            {
              size_t src_len = 0;
              for (unsigned i = count; i-- > 0;)
                {
                  out[used + i] = (uint8_t)src_len;
                  src_len >>= 8;
                }
              used += count;
            }
        }
      else if (strcmp (tag, "d") && strcmp (tag, "ds"))
        rc = -EINVAL;
      free (value);
      free (arg);
      if (rc)
        return rc;
    }
  *len = used;
  return 0;
}
