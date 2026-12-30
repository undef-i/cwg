#ifndef CWG_BATCH_H
#define CWG_BATCH_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline bool
batch_available (void)
{
#if defined(__x86_64__)
  return __builtin_cpu_supports ("avx2");
#else
  return false;
#endif
}

typedef struct
{
  const uint8_t *in[4];
  uint8_t *out[4];
  const uint8_t *ad[4];
  uint8_t nonce[4][12];
} Batch4;

uint8_t batch_open4 (const Batch4 *batch, size_t len, size_t ad_len,
                     const uint8_t key[32]);
uint8_t batch_seal4 (const Batch4 *batch, size_t len, size_t ad_len,
                     const uint8_t key[32]);

static inline bool
batch8_available (void)
{
#if defined(__x86_64__)
  return __builtin_cpu_supports ("avx512f")
         && __builtin_cpu_supports ("avx512bw");
#else
  return false;
#endif
}

typedef struct
{
  const uint8_t *in[8];
  uint8_t *out[8];
  const uint8_t *ad[8];
  uint8_t nonce[8][12];
} Batch8;

uint8_t batch_open8 (const Batch8 *batch, size_t len, size_t ad_len,
                     const uint8_t key[32]);
uint8_t batch_seal8 (const Batch8 *batch, size_t len, size_t ad_len,
                     const uint8_t key[32]);

#endif
