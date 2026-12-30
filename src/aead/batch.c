#include "batch.h"

#if defined(__x86_64__)
#include <immintrin.h>
#include <sodium.h>
#include <string.h>

#define TARGET __attribute__ ((target ("avx2")))
#define INLINE static inline TARGET __attribute__ ((always_inline))
typedef __m256i Vec;
typedef struct { Vec word[16]; } State;
typedef struct { Vec limb[5]; } Acc;
typedef struct { Vec factor[9], pad_lo, pad_hi; } PolyKey;

INLINE uint32_t
read32 (const uint8_t *ptr)
{
  uint32_t word;
  memcpy (&word, ptr, sizeof (word));
  return word;
}

INLINE State
initial (const Batch4 *batch, const uint8_t key[32])
{
  State state;
  state.word[0] = _mm256_set1_epi32 (0x61707865);
  state.word[1] = _mm256_set1_epi32 (0x3320646e);
  state.word[2] = _mm256_set1_epi32 (0x79622d32);
  state.word[3] = _mm256_set1_epi32 (0x6b206574);
  for (unsigned idx = 0; idx < 8; ++idx)
    state.word[4 + idx] = _mm256_set1_epi32 (read32 (key + 4 * idx));
  state.word[12] = _mm256_setzero_si256 ();
  for (unsigned idx = 0; idx < 3; ++idx)
    {
      uint32_t words[4];
      for (unsigned lane = 0; lane < 4; ++lane)
        words[lane] = read32 (batch->nonce[lane] + 4 * idx);
      state.word[13 + idx] = _mm256_broadcastsi128_si256 (
          _mm_loadu_si128 ((const __m128i *)words));
    }
  return state;
}

INLINE void
quarter (Vec *first, Vec *second, Vec *third, Vec *fourth)
{
  *first = _mm256_add_epi32 (*first, *second);
  *fourth = _mm256_shuffle_epi8 (*fourth ^ *first, _mm256_set1_epi32 (0x01000302)
      + _mm256_setr_epi32 (0, 0x04040404, 0x08080808, 0x0c0c0c0c,
                           0, 0x04040404, 0x08080808, 0x0c0c0c0c));
  *third = _mm256_add_epi32 (*third, *fourth);
  *second ^= *third;
  *second = _mm256_slli_epi32 (*second, 12) | _mm256_srli_epi32 (*second, 20);
  *first = _mm256_add_epi32 (*first, *second);
  *fourth = _mm256_shuffle_epi8 (*fourth ^ *first, _mm256_set1_epi32 (0x02010003)
      + _mm256_setr_epi32 (0, 0x04040404, 0x08080808, 0x0c0c0c0c,
                           0, 0x04040404, 0x08080808, 0x0c0c0c0c));
  *third = _mm256_add_epi32 (*third, *fourth);
  *second ^= *third;
  *second = _mm256_slli_epi32 (*second, 7) | _mm256_srli_epi32 (*second, 25);
}

INLINE void
columns (Vec *words)
{
  quarter (words, words + 4, words + 8, words + 12);
  quarter (words + 1, words + 5, words + 9, words + 13);
  quarter (words + 2, words + 6, words + 10, words + 14);
  quarter (words + 3, words + 7, words + 11, words + 15);
}

INLINE void
diagonals (Vec *words)
{
  quarter (words, words + 5, words + 10, words + 15);
  quarter (words + 1, words + 6, words + 11, words + 12);
  quarter (words + 2, words + 7, words + 8, words + 13);
  quarter (words + 3, words + 4, words + 9, words + 14);
}

INLINE Vec
widen (Vec value)
{
  return _mm256_cvtepu32_epi64 (_mm256_castsi256_si128 (value));
}

INLINE Vec
mask26 (Vec value)
{
  return value & _mm256_set1_epi64x (0x3ffffff);
}

INLINE PolyKey
derive (const State *base)
{
  State work = *base;
  for (unsigned round = 0; round < 10; ++round)
    {
      columns (work.word);
      diagonals (work.word);
    }
  Vec words[8];
  for (unsigned idx = 0; idx < 8; ++idx)
    words[idx] = widen (_mm256_add_epi32 (base->word[idx], work.word[idx]));
  Vec low = (words[0] | _mm256_slli_epi64 (words[1], 32))
            & _mm256_set1_epi64x (0x0ffffffc0fffffffULL);
  Vec high = (words[2] | _mm256_slli_epi64 (words[3], 32))
             & _mm256_set1_epi64x (0x0ffffffc0ffffffcULL);
  PolyKey poly;
  poly.factor[0] = mask26 (low);
  poly.factor[1] = mask26 (_mm256_srli_epi64 (low, 26));
  poly.factor[2] = mask26 (_mm256_srli_epi64 (low, 52)
                           | _mm256_slli_epi64 (high, 12));
  poly.factor[3] = mask26 (_mm256_srli_epi64 (high, 14));
  poly.factor[4] = _mm256_srli_epi64 (high, 40);
  for (unsigned idx = 1; idx < 5; ++idx)
    poly.factor[4 + idx] = _mm256_add_epi64 (
        poly.factor[idx], _mm256_slli_epi64 (poly.factor[idx], 2));
  poly.pad_lo = words[4] | _mm256_slli_epi64 (words[5], 32);
  poly.pad_hi = words[6] | _mm256_slli_epi64 (words[7], 32);
  return poly;
}

INLINE Vec
load_pair (const uint8_t *const *ptr, size_t offset)
{
  Vec result = _mm256_castsi128_si256 (
      _mm_loadu_si128 ((const __m128i *)(ptr[0] + offset)));
  return _mm256_inserti128_si256 (result, _mm_loadu_si128 (
      (const __m128i *)(ptr[2] + offset)), 1);
}

INLINE Acc
absorb (Acc acc, Vec low, Vec high)
{
  acc.limb[0] = _mm256_add_epi64 (acc.limb[0], mask26 (low));
  acc.limb[1] = _mm256_add_epi64 (acc.limb[1], mask26 (_mm256_srli_epi64 (low, 26)));
  acc.limb[2] = _mm256_add_epi64 (acc.limb[2], mask26 (
      _mm256_srli_epi64 (low, 52) | _mm256_slli_epi64 (high, 12)));
  acc.limb[3] = _mm256_add_epi64 (acc.limb[3], mask26 (_mm256_srli_epi64 (high, 14)));
  acc.limb[4] = _mm256_add_epi64 (acc.limb[4], _mm256_srli_epi64 (high, 40)
                                              | _mm256_set1_epi64x (1 << 24));
  return acc;
}

INLINE void
transpose (Vec *words)
{
  for (unsigned row = 0; row < 16; row += 4)
    {
      Vec low01 = _mm256_unpacklo_epi32 (words[row], words[row + 1]);
      Vec high01 = _mm256_unpackhi_epi32 (words[row], words[row + 1]);
      Vec low23 = _mm256_unpacklo_epi32 (words[row + 2], words[row + 3]);
      Vec high23 = _mm256_unpackhi_epi32 (words[row + 2], words[row + 3]);
      words[row] = _mm256_unpacklo_epi64 (low01, low23);
      words[row + 1] = _mm256_unpackhi_epi64 (low01, low23);
      words[row + 2] = _mm256_unpacklo_epi64 (high01, high23);
      words[row + 3] = _mm256_unpackhi_epi64 (high01, high23);
    }
  for (unsigned col = 0; col < 4; ++col)
    {
      Vec low = _mm256_permute2x128_si256 (words[col], words[col + 4], 0x20);
      Vec high = _mm256_permute2x128_si256 (words[col], words[col + 4], 0x31);
      words[col] = low;
      words[col + 4] = _mm256_permute2x128_si256 (words[col + 8], words[col + 12], 0x20);
      words[col + 12] = _mm256_permute2x128_si256 (words[col + 8], words[col + 12], 0x31);
      words[col + 8] = high;
    }
}

INLINE Acc
load_block (Acc acc, const uint8_t *const *ptr, size_t offset)
{
  Vec even = load_pair (ptr, offset), odd = load_pair (ptr + 1, offset);
  return absorb (acc, _mm256_unpacklo_epi64 (even, odd),
                 _mm256_unpackhi_epi64 (even, odd));
}

INLINE Vec
product (Acc acc, const PolyKey *poly, unsigned idx)
{
  Vec sum = _mm256_mul_epu32 (acc.limb[0], poly->factor[idx]);
  for (unsigned limb = 1; limb < 5; ++limb)
    {
      unsigned pos = idx >= limb ? idx - limb : idx + 9 - limb;
      sum = _mm256_add_epi64 (sum, _mm256_mul_epu32 (acc.limb[limb],
                                                      poly->factor[pos]));
    }
  return sum;
}

INLINE Acc
carry (Acc acc)
{
  for (unsigned idx = 0; idx < 4; ++idx)
    {
      acc.limb[idx + 1] = _mm256_add_epi64 (acc.limb[idx + 1],
                                            _mm256_srli_epi64 (acc.limb[idx], 26));
      acc.limb[idx] = mask26 (acc.limb[idx]);
    }
  Vec top = _mm256_srli_epi64 (acc.limb[4], 26);
  acc.limb[4] = mask26 (acc.limb[4]);
  acc.limb[0] = _mm256_add_epi64 (acc.limb[0], _mm256_add_epi64 (
      top, _mm256_slli_epi64 (top, 2)));
  acc.limb[1] = _mm256_add_epi64 (acc.limb[1], _mm256_srli_epi64 (acc.limb[0], 26));
  acc.limb[0] = mask26 (acc.limb[0]);
  return acc;
}

INLINE Acc
multiply (Acc acc, const PolyKey *poly)
{
  Acc next;
  for (unsigned idx = 0; idx < 5; ++idx)
    next.limb[idx] = product (acc, poly, idx);
  return carry (next);
}

INLINE PolyKey
next_key (const PolyKey *prev, const PolyKey *poly)
{
  Acc mult;
  for (unsigned idx = 0; idx < 5; ++idx)
    mult.limb[idx] = prev->factor[idx];
  mult = multiply (mult, poly);
  PolyKey power = { 0 };
  for (unsigned idx = 0; idx < 5; ++idx)
    power.factor[idx] = mult.limb[idx];
  for (unsigned idx = 1; idx < 5; ++idx)
    power.factor[idx + 4] = _mm256_add_epi64 (
        mult.limb[idx], _mm256_slli_epi64 (mult.limb[idx], 2));
  return power;
}

INLINE Acc
fold_four (Acc acc, const uint8_t *const *cipher, size_t offset, State *work,
           const PolyKey *fourth, const PolyKey *cube, const PolyKey *square,
           const PolyKey *poly)
{
  acc = load_block (acc, cipher, offset);
  if (work)
    columns (work->word);
  Acc next;
  for (unsigned idx = 0; idx < 5; ++idx)
    next.limb[idx] = product (acc, fourth, idx);
  if (work)
    diagonals (work->word);
  for (unsigned step = 1; step < 4; ++step)
    {
      Acc fresh = { 0 };
      fresh = load_block (fresh, cipher, offset + 16 * step);
      if (work)
        columns (work->word);
      const PolyKey *power = step == 1 ? cube : step == 2 ? square : poly;
      for (unsigned idx = 0; idx < 5; ++idx)
        next.limb[idx] = _mm256_add_epi64 (next.limb[idx], product (fresh, power, idx));
      if (work)
        diagonals (work->word);
    }
  return carry (next);
}

static TARGET Acc
padded (Acc acc, const PolyKey *poly, const uint8_t *const *ptr,
        size_t offset, size_t len)
{
  while (len >= 16)
    {
      acc = multiply (load_block (acc, ptr, offset), poly);
      offset += 16;
      len -= 16;
    }
  if (len)
    {
      uint8_t tail[4][16] = { 0 };
      const uint8_t *rows[4];
      for (unsigned lane = 0; lane < 4; ++lane)
        {
          memcpy (tail[lane], ptr[lane] + offset, len);
          rows[lane] = tail[lane];
        }
      acc = multiply (load_block (acc, rows, 0), poly);
    }
  return acc;
}

INLINE void
xor_window (const Batch4 *batch, State work, const State *base,
            size_t offset, size_t bytes)
{
  for (unsigned idx = 0; idx < 16; ++idx)
    work.word[idx] = _mm256_add_epi32 (work.word[idx], base->word[idx]);
  transpose (work.word);
  if (bytes == 128)
    {
      for (unsigned lane = 0; lane < 4; ++lane)
        for (unsigned part = 0; part < 4; ++part)
          {
            size_t pos = offset + part * 32;
            Vec data = _mm256_loadu_si256 ((const Vec *)(batch->in[lane] + pos));
            _mm256_storeu_si256 ((Vec *)(batch->out[lane] + pos),
                                 data ^ work.word[4 * part + lane]);
          }
      return;
    }
  for (unsigned part = 0; part < 4 && bytes; ++part)
    {
      unsigned count = bytes < 32 ? bytes : 32;
      for (unsigned lane = 0; lane < 4; ++lane)
        {
          Vec data = _mm256_setzero_si256 ();
          if (count == 32)
            {
              data = _mm256_loadu_si256 ((const Vec *)(batch->in[lane] + offset));
              _mm256_storeu_si256 ((Vec *)(batch->out[lane] + offset),
                                   data ^ work.word[4 * part + lane]);
            }
          else
            {
              memcpy (&data, batch->in[lane] + offset, count);
              data ^= work.word[4 * part + lane];
              memcpy (batch->out[lane] + offset, &data, count);
            }
        }
      offset += count;
      bytes -= count;
    }
}

INLINE uint8_t
finish (const Batch4 *batch, size_t len, size_t ad_len, Acc acc,
        const PolyKey *poly, bool seal)
{
  acc = absorb (acc, _mm256_set1_epi64x (ad_len), _mm256_set1_epi64x (len));
  acc = carry (multiply (acc, poly));
  Vec sum = _mm256_add_epi64 (acc.limb[0], _mm256_set1_epi64x (5));
  for (unsigned idx = 1; idx < 5; ++idx)
    sum = _mm256_add_epi64 (acc.limb[idx], _mm256_srli_epi64 (sum, 26));
  Vec low = _mm256_add_epi64 (acc.limb[0], _mm256_slli_epi64 (acc.limb[1], 26));
  low = _mm256_add_epi64 (low, _mm256_slli_epi64 (acc.limb[2], 52));
  Vec high = _mm256_srli_epi64 (acc.limb[2], 12)
             | _mm256_slli_epi64 (acc.limb[3], 14)
             | _mm256_slli_epi64 (acc.limb[4], 40);
  Vec adjust = _mm256_srli_epi64 (sum, 26);
  adjust = _mm256_add_epi64 (adjust, _mm256_slli_epi64 (adjust, 2));
  Vec reduced = _mm256_add_epi64 (low, adjust);
  Vec sign = _mm256_set1_epi64x (INT64_MIN);
  high = _mm256_sub_epi64 (high, _mm256_cmpgt_epi64 (low ^ sign, reduced ^ sign));
  low = _mm256_add_epi64 (reduced, poly->pad_lo);
  high = _mm256_add_epi64 (high, poly->pad_hi);
  high = _mm256_sub_epi64 (high, _mm256_cmpgt_epi64 (reduced ^ sign, low ^ sign));
  if (seal)
    {
      uint64_t bottom[4], top[4];
      memcpy (bottom, &low, sizeof (low));
      memcpy (top, &high, sizeof (high));
      for (unsigned lane = 0; lane < 4; ++lane)
        {
          memcpy (batch->out[lane] + len, &bottom[lane], 8);
          memcpy (batch->out[lane] + len + 8, &top[lane], 8);
        }
      return 15;
    }
  Vec even = load_pair (batch->in, len), odd = load_pair (batch->in + 1, len);
  Vec diff = (low ^ _mm256_unpacklo_epi64 (even, odd))
             | (high ^ _mm256_unpackhi_epi64 (even, odd));
  uint8_t valid = _mm256_movemask_pd (_mm256_castsi256_pd (
      _mm256_cmpeq_epi64 (diff, _mm256_setzero_si256 ())));
  if (valid != 15)
    for (unsigned lane = 0; lane < 4; ++lane)
      if (!(valid & (1U << lane)))
        sodium_memzero (batch->out[lane], len);
  return valid;
}

INLINE uint8_t
process (const Batch4 *batch, size_t len, size_t ad_len,
         const uint8_t key[32], bool seal)
{
  if (len > (uint64_t)UINT32_MAX * 64)
    return 0;
  State base = initial (batch, key);
  PolyKey poly = derive (&base);
  PolyKey square = next_key (&poly, &poly);
  PolyKey cube = next_key (&square, &poly);
  PolyKey fourth = next_key (&cube, &poly);
  Acc acc = { 0 };
  if (ad_len)
    acc = padded (acc, &poly, batch->ad, 0, ad_len);
  const uint8_t *cipher[4];
  for (unsigned lane = 0; lane < 4; ++lane)
    cipher[lane] = seal ? batch->out[lane] : batch->in[lane];
  base.word[12] = _mm256_setr_epi32 (1, 1, 1, 1, 2, 2, 2, 2);
  size_t offset = 0, authenticated = 0;
  if (seal && len)
    {
      State work = base;
      for (unsigned round = 0; round < 10; ++round)
        {
          columns (work.word);
          diagonals (work.word);
        }
      offset = len < 128 ? len : 128;
      xor_window (batch, work, &base, 0, offset);
      base.word[12] = _mm256_add_epi32 (base.word[12], _mm256_set1_epi32 (2));
    }
  while (offset < len && len - authenticated >= 128)
    {
      State work = base;
      for (unsigned round = 0; round < 8; round += 4)
        acc = fold_four (acc, cipher, authenticated + 16 * round, &work,
                         &fourth, &cube, &square, &poly);
      for (unsigned round = 0; round < 2; ++round)
        {
          columns (work.word);
          diagonals (work.word);
        }
      size_t bytes = len - offset < 128 ? len - offset : 128;
      xor_window (batch, work, &base, offset, bytes);
      base.word[12] = _mm256_add_epi32 (base.word[12], _mm256_set1_epi32 (2));
      offset += bytes;
      authenticated += 128;
    }
  if (authenticated < len)
    acc = padded (acc, &poly, cipher, authenticated, len - authenticated);
  if (!seal && offset < len)
    {
      State work = base;
      for (unsigned round = 0; round < 10; ++round)
        {
          columns (work.word);
          diagonals (work.word);
        }
      xor_window (batch, work, &base, offset, len - offset);
    }
  return finish (batch, len, ad_len, acc, &poly, seal);
}

TARGET uint8_t
batch_open4 (const Batch4 *batch, size_t len, size_t ad_len,
             const uint8_t key[32])
{
  return process (batch, len, ad_len, key, false);
}

TARGET uint8_t
batch_seal4 (const Batch4 *batch, size_t len, size_t ad_len,
             const uint8_t key[32])
{
  return process (batch, len, ad_len, key, true);
}
#endif


#if defined(__x86_64__)
#include <immintrin.h>
#include <sodium.h>
#include <string.h>

#define TARGET512 __attribute__ ((target ("avx512f,avx512bw")))
#define INLINE512 static inline TARGET512 __attribute__ ((always_inline))
typedef __m512i Vec512;
typedef struct { Vec512 word[16]; } State512;
typedef struct { Vec512 limb[5]; } Acc512;
typedef struct { Vec512 factor[9], pad_lo, pad_hi; } PolyKey512;

INLINE512 uint32_t
read32_512512 (const uint8_t *ptr)
{
  uint32_t word;
  memcpy (&word, ptr, sizeof (word));
  return word;
}

INLINE512 State512
initial512512 (const Batch8 *batch, const uint8_t key[32])
{
  State512 state;
  state.word[0] = _mm512_set1_epi32 (0x61707865);
  state.word[1] = _mm512_set1_epi32 (0x3320646e);
  state.word[2] = _mm512_set1_epi32 (0x79622d32);
  state.word[3] = _mm512_set1_epi32 (0x6b206574);
  for (unsigned idx = 0; idx < 8; ++idx)
    state.word[4 + idx] = _mm512_set1_epi32 (read32_512512 (key + 4 * idx));
  state.word[12] = _mm512_setzero_si512 ();
  for (unsigned idx = 0; idx < 3; ++idx)
    {
      uint32_t words[8];
      for (unsigned lane = 0; lane < 8; ++lane)
        words[lane] = read32_512512 (batch->nonce[lane] + 4 * idx);
      state.word[13 + idx] = _mm512_broadcast_i64x4 (
          _mm256_loadu_si256 ((const __m256i *)words));
    }
  return state;
}

INLINE512 void
quarter512 (Vec512 *first, Vec512 *second, Vec512 *third, Vec512 *fourth)
{
  *first = _mm512_add_epi32 (*first, *second);
  *fourth = _mm512_rol_epi32 (*fourth ^ *first, 16);
  *third = _mm512_add_epi32 (*third, *fourth);
  *second = _mm512_rol_epi32 (*second ^ *third, 12);
  *first = _mm512_add_epi32 (*first, *second);
  *fourth = _mm512_rol_epi32 (*fourth ^ *first, 8);
  *third = _mm512_add_epi32 (*third, *fourth);
  *second = _mm512_rol_epi32 (*second ^ *third, 7);
}

INLINE512 void
columns512 (Vec512 *words)
{
  quarter512 (words, words + 4, words + 8, words + 12);
  quarter512 (words + 1, words + 5, words + 9, words + 13);
  quarter512 (words + 2, words + 6, words + 10, words + 14);
  quarter512 (words + 3, words + 7, words + 11, words + 15);
}

INLINE512 void
diagonals512 (Vec512 *words)
{
  quarter512 (words, words + 5, words + 10, words + 15);
  quarter512 (words + 1, words + 6, words + 11, words + 12);
  quarter512 (words + 2, words + 7, words + 8, words + 13);
  quarter512 (words + 3, words + 4, words + 9, words + 14);
}

INLINE512 Vec512
widen512 (Vec512 value)
{
  return _mm512_cvtepu32_epi64 (_mm512_castsi512_si256 (value));
}

INLINE512 Vec512
mask26512 (Vec512 value)
{
  return value & _mm512_set1_epi64 (0x3ffffff);
}

INLINE512 PolyKey512
derive512 (const State512 *base)
{
  State512 work = *base;
  for (unsigned round = 0; round < 10; ++round)
    {
      columns512 (work.word);
      diagonals512 (work.word);
    }
  Vec512 words[8];
  for (unsigned idx = 0; idx < 8; ++idx)
    words[idx] = widen512 (_mm512_add_epi32 (base->word[idx], work.word[idx]));
  Vec512 low = (words[0] | _mm512_slli_epi64 (words[1], 32))
            & _mm512_set1_epi64 (0x0ffffffc0fffffffULL);
  Vec512 high = (words[2] | _mm512_slli_epi64 (words[3], 32))
             & _mm512_set1_epi64 (0x0ffffffc0ffffffcULL);
  PolyKey512 poly;
  poly.factor[0] = mask26512 (low);
  poly.factor[1] = mask26512 (_mm512_srli_epi64 (low, 26));
  poly.factor[2] = mask26512 (_mm512_srli_epi64 (low, 52)
                           | _mm512_slli_epi64 (high, 12));
  poly.factor[3] = mask26512 (_mm512_srli_epi64 (high, 14));
  poly.factor[4] = _mm512_srli_epi64 (high, 40);
  for (unsigned idx = 1; idx < 5; ++idx)
    poly.factor[4 + idx] = _mm512_add_epi64 (
        poly.factor[idx], _mm512_slli_epi64 (poly.factor[idx], 2));
  poly.pad_lo = words[4] | _mm512_slli_epi64 (words[5], 32);
  poly.pad_hi = words[6] | _mm512_slli_epi64 (words[7], 32);
  return poly;
}

INLINE512 Vec512
load_four512 (const uint8_t *const *ptr, size_t offset)
{
  Vec512 result = _mm512_castsi128_si512 (
      _mm_loadu_si128 ((const __m128i *)(ptr[0] + offset)));
  result = _mm512_inserti32x4 (result, _mm_loadu_si128 (
      (const __m128i *)(ptr[2] + offset)), 1);
  result = _mm512_inserti32x4 (result, _mm_loadu_si128 (
      (const __m128i *)(ptr[4] + offset)), 2);
  return _mm512_inserti32x4 (result, _mm_loadu_si128 (
      (const __m128i *)(ptr[6] + offset)), 3);
}

INLINE512 Acc512
absorb512 (Acc512 acc, Vec512 low, Vec512 high)
{
  acc.limb[0] = _mm512_add_epi64 (acc.limb[0], mask26512 (low));
  acc.limb[1] = _mm512_add_epi64 (acc.limb[1], mask26512 (_mm512_srli_epi64 (low, 26)));
  acc.limb[2] = _mm512_add_epi64 (acc.limb[2], mask26512 (
      _mm512_srli_epi64 (low, 52) | _mm512_slli_epi64 (high, 12)));
  acc.limb[3] = _mm512_add_epi64 (acc.limb[3], mask26512 (_mm512_srli_epi64 (high, 14)));
  acc.limb[4] = _mm512_add_epi64 (acc.limb[4], _mm512_srli_epi64 (high, 40)
                                              | _mm512_set1_epi64 (1 << 24));
  return acc;
}

INLINE512 void
transpose512 (Vec512 *words)
{
  for (unsigned row = 0; row < 16; row += 4)
    {
      Vec512 low01 = _mm512_unpacklo_epi32 (words[row], words[row + 1]);
      Vec512 high01 = _mm512_unpackhi_epi32 (words[row], words[row + 1]);
      Vec512 low23 = _mm512_unpacklo_epi32 (words[row + 2], words[row + 3]);
      Vec512 high23 = _mm512_unpackhi_epi32 (words[row + 2], words[row + 3]);
      words[row] = _mm512_unpacklo_epi64 (low01, low23);
      words[row + 1] = _mm512_unpackhi_epi64 (low01, low23);
      words[row + 2] = _mm512_unpacklo_epi64 (high01, high23);
      words[row + 3] = _mm512_unpackhi_epi64 (high01, high23);
    }
  for (unsigned col = 0; col < 4; ++col)
    {
      Vec512 even01 = _mm512_shuffle_i32x4 (words[col], words[col + 4], 0x88);
      Vec512 odd01 = _mm512_shuffle_i32x4 (words[col], words[col + 4], 0xdd);
      Vec512 even23 = _mm512_shuffle_i32x4 (words[col + 8], words[col + 12], 0x88);
      Vec512 odd23 = _mm512_shuffle_i32x4 (words[col + 8], words[col + 12], 0xdd);
      words[col] = _mm512_shuffle_i32x4 (even01, even23, 0x88);
      words[col + 4] = _mm512_shuffle_i32x4 (odd01, odd23, 0x88);
      words[col + 8] = _mm512_shuffle_i32x4 (even01, even23, 0xdd);
      words[col + 12] = _mm512_shuffle_i32x4 (odd01, odd23, 0xdd);
    }
}

INLINE512 Acc512
load_block512 (Acc512 acc, const uint8_t *const *ptr, size_t offset)
{
  Vec512 even = load_four512 (ptr, offset), odd = load_four512 (ptr + 1, offset);
  return absorb512 (acc, _mm512_unpacklo_epi64 (even, odd),
                 _mm512_unpackhi_epi64 (even, odd));
}

INLINE512 Vec512
product512 (Acc512 acc, const PolyKey512 *poly, unsigned idx)
{
  Vec512 sum = _mm512_mul_epu32 (acc.limb[0], poly->factor[idx]);
  for (unsigned limb = 1; limb < 5; ++limb)
    {
      unsigned pos = idx >= limb ? idx - limb : idx + 9 - limb;
      sum = _mm512_add_epi64 (sum, _mm512_mul_epu32 (acc.limb[limb],
                                                      poly->factor[pos]));
    }
  return sum;
}

INLINE512 Acc512
carry512 (Acc512 acc)
{
  for (unsigned idx = 0; idx < 4; ++idx)
    {
      acc.limb[idx + 1] = _mm512_add_epi64 (acc.limb[idx + 1],
                                            _mm512_srli_epi64 (acc.limb[idx], 26));
      acc.limb[idx] = mask26512 (acc.limb[idx]);
    }
  Vec512 top = _mm512_srli_epi64 (acc.limb[4], 26);
  acc.limb[4] = mask26512 (acc.limb[4]);
  acc.limb[0] = _mm512_add_epi64 (acc.limb[0], _mm512_add_epi64 (
      top, _mm512_slli_epi64 (top, 2)));
  acc.limb[1] = _mm512_add_epi64 (acc.limb[1], _mm512_srli_epi64 (acc.limb[0], 26));
  acc.limb[0] = mask26512 (acc.limb[0]);
  return acc;
}

INLINE512 Acc512
multiply512 (Acc512 acc, const PolyKey512 *poly)
{
  Acc512 next;
  for (unsigned idx = 0; idx < 5; ++idx)
    next.limb[idx] = product512 (acc, poly, idx);
  return carry512 (next);
}

static TARGET512 Acc512
padded512 (Acc512 acc, const PolyKey512 *poly, const uint8_t *const *ptr,
        size_t offset, size_t len)
{
  while (len >= 16)
    {
      acc = multiply512 (load_block512 (acc, ptr, offset), poly);
      offset += 16;
      len -= 16;
    }
  if (len)
    {
      uint8_t tail[8][16] = { 0 };
      const uint8_t *rows[8];
      for (unsigned lane = 0; lane < 8; ++lane)
        {
          memcpy (tail[lane], ptr[lane] + offset, len);
          rows[lane] = tail[lane];
        }
      acc = multiply512 (load_block512 (acc, rows, 0), poly);
    }
  return acc;
}

INLINE512 void
xor_window512 (const Batch8 *batch, State512 work, const State512 *base,
            size_t offset, size_t bytes)
{
  for (unsigned idx = 0; idx < 16; ++idx)
    work.word[idx] = _mm512_add_epi32 (work.word[idx], base->word[idx]);
  transpose512 (work.word);
  for (unsigned part = 0; part < 2 && bytes; ++part)
    {
      unsigned count = bytes < 64 ? bytes : 64;
      __mmask64 mask = UINT64_MAX >> (64 - count);
      for (unsigned lane = 0; lane < 8; ++lane)
        {
          Vec512 data = _mm512_maskz_loadu_epi8 (mask, batch->in[lane] + offset);
          _mm512_mask_storeu_epi8 (batch->out[lane] + offset, mask,
                                   data ^ work.word[8 * part + lane]);
        }
      offset += count;
      bytes -= count;
    }
}

INLINE512 uint8_t
finish512 (const Batch8 *batch, size_t len, size_t ad_len, Acc512 acc,
        const PolyKey512 *poly, bool seal)
{
  acc = absorb512 (acc, _mm512_set1_epi64 (ad_len), _mm512_set1_epi64 (len));
  acc = carry512 (multiply512 (acc, poly));
  Vec512 sum = _mm512_add_epi64 (acc.limb[0], _mm512_set1_epi64 (5));
  for (unsigned idx = 1; idx < 5; ++idx)
    sum = _mm512_add_epi64 (acc.limb[idx], _mm512_srli_epi64 (sum, 26));
  Vec512 low = _mm512_add_epi64 (acc.limb[0], _mm512_slli_epi64 (acc.limb[1], 26));
  low = _mm512_add_epi64 (low, _mm512_slli_epi64 (acc.limb[2], 52));
  Vec512 high = _mm512_srli_epi64 (acc.limb[2], 12)
             | _mm512_slli_epi64 (acc.limb[3], 14)
             | _mm512_slli_epi64 (acc.limb[4], 40);
  Vec512 adjust = _mm512_srli_epi64 (sum, 26);
  adjust = _mm512_add_epi64 (adjust, _mm512_slli_epi64 (adjust, 2));
  Vec512 reduced = _mm512_add_epi64 (low, adjust);
  high = _mm512_mask_add_epi64 (high, _mm512_cmplt_epu64_mask (reduced, low),
                                high, _mm512_set1_epi64 (1));
  low = _mm512_add_epi64 (reduced, poly->pad_lo);
  high = _mm512_add_epi64 (high, poly->pad_hi);
  high = _mm512_mask_add_epi64 (high, _mm512_cmplt_epu64_mask (low, reduced),
                                high, _mm512_set1_epi64 (1));
  if (seal)
    {
      uint64_t bottom[8], top[8];
      _mm512_storeu_si512 (bottom, low);
      _mm512_storeu_si512 (top, high);
      for (unsigned lane = 0; lane < 8; ++lane)
        {
          memcpy (batch->out[lane] + len, &bottom[lane], 8);
          memcpy (batch->out[lane] + len + 8, &top[lane], 8);
        }
      return 255;
    }
  Vec512 even = load_four512 (batch->in, len), odd = load_four512 (batch->in + 1, len);
  Vec512 diff = (low ^ _mm512_unpacklo_epi64 (even, odd))
             | (high ^ _mm512_unpackhi_epi64 (even, odd));
  uint8_t valid = _mm512_cmpeq_epi64_mask (diff, _mm512_setzero_si512 ());
  if (valid != 255)
    for (unsigned lane = 0; lane < 8; ++lane)
      if (!(valid & (1U << lane)))
        sodium_memzero (batch->out[lane], len);
  return valid;
}

INLINE512 uint8_t
process512 (const Batch8 *batch, size_t len, size_t ad_len,
         const uint8_t key[32], bool seal)
{
  if (len > (uint64_t)UINT32_MAX * 64)
    return 0;
  State512 base = initial512512 (batch, key);
  PolyKey512 poly = derive512 (&base);
  Acc512 acc = { 0 };
  if (ad_len)
    acc = padded512 (acc, &poly, batch->ad, 0, ad_len);
  const uint8_t *cipher[8];
  for (unsigned lane = 0; lane < 8; ++lane)
    cipher[lane] = seal ? batch->out[lane] : batch->in[lane];
  base.word[12] = _mm512_mask_set1_epi32 (_mm512_set1_epi32 (1), 0xff00, 2);
  size_t offset = 0, authenticated = 0;
  if (seal && len)
    {
      State512 work = base;
      for (unsigned round = 0; round < 10; ++round)
        {
          columns512 (work.word);
          diagonals512 (work.word);
        }
      offset = len < 128 ? len : 128;
      xor_window512 (batch, work, &base, 0, offset);
      base.word[12] = _mm512_add_epi32 (base.word[12], _mm512_set1_epi32 (2));
    }
  while (offset < len && len - authenticated >= 128)
    {
      State512 work = base;
      for (unsigned round = 0; round < 8; ++round)
        {
          acc = load_block512 (acc, cipher, authenticated + 16 * round);
          columns512 (work.word);
          Acc512 next;
          next.limb[0] = product512 (acc, &poly, 0);
          next.limb[1] = product512 (acc, &poly, 1);
          next.limb[2] = product512 (acc, &poly, 2);
          diagonals512 (work.word);
          next.limb[3] = product512 (acc, &poly, 3);
          next.limb[4] = product512 (acc, &poly, 4);
          acc = carry512 (next);
        }
      for (unsigned round = 0; round < 2; ++round)
        {
          columns512 (work.word);
          diagonals512 (work.word);
        }
      size_t bytes = len - offset < 128 ? len - offset : 128;
      xor_window512 (batch, work, &base, offset, bytes);
      base.word[12] = _mm512_add_epi32 (base.word[12], _mm512_set1_epi32 (2));
      offset += bytes;
      authenticated += 128;
    }
  if (authenticated < len)
    acc = padded512 (acc, &poly, cipher, authenticated, len - authenticated);
  if (!seal && offset < len)
    {
      State512 work = base;
      for (unsigned round = 0; round < 10; ++round)
        {
          columns512 (work.word);
          diagonals512 (work.word);
        }
      xor_window512 (batch, work, &base, offset, len - offset);
    }
  return finish512 (batch, len, ad_len, acc, &poly, seal);
}

TARGET512 uint8_t
batch_open8 (const Batch8 *batch, size_t len, size_t ad_len,
             const uint8_t key[32])
{
  return process512 (batch, len, ad_len, key, false);
}

TARGET512 uint8_t
batch_seal8 (const Batch8 *batch, size_t len, size_t ad_len,
             const uint8_t key[32])
{
  return process512 (batch, len, ad_len, key, true);
}
#endif
