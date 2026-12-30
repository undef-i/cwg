#pragma once

#include "awg.h"
#include "common.h"
#include "udp.h"

#include <stdatomic.h>

typedef struct Dev Dev;
typedef struct Peer Peer;
typedef struct WorkJob WorkJob;

enum
{
  WORK_OUT,
  WORK_IN,
};

struct WorkJob
{
  Dev *dev;
  Peer *owner;
  Ep ep;
  uint8_t peer[KEY_LEN];
  uint8_t key[KEY_LEN];
  uint64_t cnt;
  uint32_t index;
  uint32_t receiver;
  Awg awg;
  size_t len;
  size_t wire_len;
  unsigned type;
  bool data_sent;
  bool ok;
  bool pre;
  atomic_uint state;
  struct WorkJob *next;
  const uint8_t *src;
  uint8_t buf[2048];
};

int work_start (void (*run) (WorkJob **, unsigned),
                void (*commit) (WorkJob *, unsigned));
unsigned work_shards (void);
int work_hnd (void);
WorkJob *work_reserve (unsigned type);
unsigned work_reserve_run (unsigned type, WorkJob **out, unsigned want);
void work_release (WorkJob *job, unsigned type);
void work_release_run (WorkJob **jobs, unsigned n, unsigned type);
void work_submit (WorkJob *job);
void work_submit_run (WorkJob **jobs, unsigned n);
void work_try_inline (WorkJob **jobs, unsigned n);
void work_commit_run (WorkJob **jobs, unsigned n);
void work_drain (void);
void work_stop (void);
void work_maybe_trim (void);
unsigned work_count (void);
