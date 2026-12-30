#include "wire.h"
#include "work.h"
#include "device.h"
#include "utils.h"

#include <errno.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/mman.h>
#include <poll.h>
#include <sched.h>
#include <unistd.h>

enum
{
  SLOT_N = 512,
  BATCH_N = UDP_BATCH_MAX,
  SLOT_RESERVED,
  SLOT_READY,
  SLOT_DONE,
  SLOT_FREE,
};

#if defined(__x86_64__) || defined(__i386__)
#define WORK_PAUSE __builtin_ia32_pause ()
#elif defined(__aarch64__)
#define WORK_PAUSE __asm__ volatile ("yield")
#else
#define WORK_PAUSE atomic_signal_fence (memory_order_seq_cst)
#endif
#define WORK_SPIN 512
#define WORK_FLOW_NS 100000

static uint64_t
work_now (void)
{
  struct timespec ts;
  clock_gettime (CLOCK_MONOTONIC, &ts);
  return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

typedef struct Shard Shard;

struct Shard
{
  pthread_mutex_t lock;
  pthread_cond_t ready;
  pthread_t thread;
  unsigned lo, n;
  unsigned type_n[2];
  unsigned *freeq[2];
  unsigned *readyq;
  unsigned free_n[2];
  unsigned ready_head;
  _Atomic unsigned ready_n;
  _Atomic unsigned ready_sig;
  uint64_t last_pop;
  unsigned done_head, done_tail, done_n;
  unsigned active;
  bool lock_ok, cond_ok;
};

static struct
{
  WorkJob slot[SLOT_N];
  unsigned done_prev[SLOT_N], done_next[SLOT_N];
  bool done_queued[SLOT_N];
  Shard *shard;
  unsigned nshard;
  int event;
  atomic_uint rr;
  atomic_uint done_sig;
  unsigned hnd_seen;
  atomic_bool stopping;
  atomic_uint active_n;
  atomic_uint trim_pending;
  bool started;
  bool inline_always;
  bool single_cpu;
  pthread_t commit_thread;
  bool commit_ok;
  void (*run) (WorkJob **, unsigned);
  void (*commit) (WorkJob *, unsigned);
} g;

static pthread_mutex_t hnd_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t chain_lock = PTHREAD_MUTEX_INITIALIZER;

static void *commit_main (void *);
static bool work_trim (void);
static unsigned active_total (void);

static Shard *
shard_get (unsigned idx)
{
  for (unsigned i = 0; i < g.nshard; i++)
    {
      Shard *s = &g.shard[i];
      if (idx >= s->lo && idx < s->lo + s->n)
        return s;
    }
  return &g.shard[0];
}

static void
done_remove (Shard *s, unsigned idx)
{
  unsigned prev = g.done_prev[idx], next = g.done_next[idx];
  if (!g.done_queued[idx])
    return;
  if (prev < SLOT_N)
    g.done_next[prev] = next;
  else
    s->done_head = next;
  if (next < SLOT_N)
    g.done_prev[next] = prev;
  else
    s->done_tail = prev;
  g.done_queued[idx] = false;
  g.done_prev[idx] = g.done_next[idx] = SLOT_N;
  s->done_n--;
}

static void
done_push (Shard *s, unsigned idx)
{
  if (g.done_queued[idx])
    return;
  g.done_prev[idx] = s->done_tail;
  g.done_next[idx] = SLOT_N;
  if (s->done_tail < SLOT_N)
    g.done_next[s->done_tail] = idx;
  else
    s->done_head = idx;
  s->done_tail = idx;
  g.done_queued[idx] = true;
  s->done_n++;
  atomic_fetch_add_explicit (&g.done_sig, 1, memory_order_relaxed);
}

static unsigned
workers_get (void)
{
  const char *s = getenv ("WG_WORKERS");
  long n = sysconf (_SC_NPROCESSORS_ONLN);
  char *end;
  unsigned long v;

  if (s && *s)
    {
      errno = 0;
      v = strtoul (s, &end, 10);
      if (!errno && !*end && v > 0 && v <= SLOT_N)
        return (unsigned)v;
    }
  if (n < 1)
    n = 1;
  if ((unsigned long)n > SLOT_N)
    n = SLOT_N;
  return (unsigned)n;
}

static void *
worker (void *arg)
{
  Shard *s = arg;
  unsigned idx[BATCH_N];
  for (;;)
    {
      unsigned n = 0;
      pthread_mutex_lock (&s->lock);
      if (!s->ready_n && s->last_pop
          && work_now () - s->last_pop < WORK_FLOW_NS
          && !atomic_load_explicit (&g.stopping, memory_order_relaxed))
        {
          pthread_mutex_unlock (&s->lock);
          for (unsigned spin = 0; spin < WORK_SPIN; spin++)
            {
              if (atomic_load_explicit (&s->ready_sig, memory_order_relaxed)
                  || atomic_load_explicit (&g.stopping,
                                            memory_order_relaxed))
                break;
              WORK_PAUSE;
            }
          pthread_mutex_lock (&s->lock);
        }
      while (!s->ready_n
             && !atomic_load_explicit (&g.stopping, memory_order_relaxed))
        pthread_cond_wait (&s->ready, &s->lock);
      if (!s->ready_n)
        {
          pthread_mutex_unlock (&s->lock);
          return NULL;
        }
      while (n < BATCH_N && s->ready_n)
        {
          idx[n++] = s->readyq[s->ready_head];
          s->ready_head = (s->ready_head + 1U) % s->n;
          atomic_fetch_sub_explicit (&s->ready_n, 1, memory_order_relaxed);
        }
      if (n)
        {
          atomic_fetch_sub_explicit (&s->ready_sig, n, memory_order_relaxed);
          s->last_pop = work_now ();
        }
      pthread_mutex_unlock (&s->lock);

      WorkJob *jobs[BATCH_N];
      for (unsigned i = 0; i < n; i++)
        jobs[i] = &g.slot[idx[i]];
      g.run (jobs, n);

      pthread_mutex_lock (&s->lock);
      for (unsigned i = 0; i < n; i++)
        {
          unsigned slot = idx[i];
          atomic_store_explicit (&g.slot[slot].state, SLOT_DONE,
                                 memory_order_release);
          done_push (s, slot);
        }
      pthread_mutex_unlock (&s->lock);
      uint64_t one = 1;
      write (g.event, &one, sizeof (one));
    }
}

static void
shards_free (void)
{
  if (g.shard)
    for (unsigned i = 0; i < g.nshard; i++)
      {
        Shard *s = &g.shard[i];
        free (s->freeq[0]);
        free (s->freeq[1]);
        free (s->readyq);
        if (s->cond_ok)
          pthread_cond_destroy (&s->ready);
        if (s->lock_ok)
          pthread_mutex_destroy (&s->lock);
      }
  free (g.shard);
  g.shard = NULL;
  g.nshard = 0;
}

unsigned
work_shards (void)
{
  return g.nshard;
}

int
work_start (void (*run) (WorkJob **, unsigned),
            void (*commit) (WorkJob *, unsigned))
{
  unsigned nw, made = 0, lo = 0, base, rem;
  memset (g.done_prev, 0, sizeof (g) - (size_t) ((char *) g.done_prev - (char *) &g));
  g.event = -1;
  for (unsigned i = 0; i < SLOT_N; i++)
    g.done_prev[i] = g.done_next[i] = SLOT_N;
  g.run = run;
  g.commit = commit;
  g.event = eventfd (0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (g.event < 0)
    goto fail;
  nw = workers_get ();
  g.inline_always = nw == 1;
  {
    cpu_set_t set;
    g.single_cpu = sched_getaffinity (0, sizeof (set), &set) == 0
                   && CPU_COUNT (&set) == 1;
  }
  if (nw > SLOT_N / 2)
    nw = SLOT_N / 2;
  g.shard = calloc (nw, sizeof (*g.shard));
  if (!g.shard)
    goto fail;
  g.nshard = nw;
  base = SLOT_N / nw;
  rem = SLOT_N % nw;
  for (unsigned i = 0; i < nw; i++)
    {
      Shard *s = &g.shard[i];
      s->lo = lo;
      s->n = base + (i < rem ? 1U : 0U);
      lo += s->n;
      s->type_n[WORK_OUT] = s->n / 2;
      s->type_n[WORK_IN] = s->n - s->type_n[WORK_OUT];
      s->done_head = s->done_tail = SLOT_N;
      for (unsigned t = 0; t < 2; t++)
        {
          unsigned start
              = s->lo + (t == WORK_IN ? s->type_n[WORK_OUT] : 0U);
          s->freeq[t] = malloc (s->type_n[t] * sizeof (*s->freeq[t]));
          if (!s->freeq[t])
            goto fail;
          for (unsigned k = 0; k < s->type_n[t]; k++)
            s->freeq[t][k] = start + k;
          s->free_n[t] = s->type_n[t];
        }
      s->readyq = malloc (s->n * sizeof (*s->readyq));
      if (!s->readyq)
        goto fail;
      if (pthread_mutex_init (&s->lock, NULL))
        goto fail;
      s->lock_ok = true;
      if (pthread_cond_init (&s->ready, NULL))
        goto fail;
      s->cond_ok = true;
    }
  for (; made < nw; made++)
    if (thread_create (&g.shard[made].thread, worker, &g.shard[made]))
      break;
  if (made == nw && !thread_create (&g.commit_thread, commit_main, NULL))
    g.commit_ok = true;
  if (!g.commit_ok)
    {
      atomic_store_explicit (&g.stopping, true, memory_order_relaxed);
      for (unsigned i = 0; i < nw; i++)
        if (g.shard[i].lock_ok)
          {
            pthread_mutex_lock (&g.shard[i].lock);
            if (g.shard[i].cond_ok)
              pthread_cond_broadcast (&g.shard[i].ready);
            pthread_mutex_unlock (&g.shard[i].lock);
          }
      while (made)
        pthread_join (g.shard[--made].thread, NULL);
      goto fail;
    }
  g.started = true;
  return 0;

fail:
  shards_free ();
  if (g.event >= 0)
    close (g.event);
  memset (g.done_prev, 0, sizeof (g) - (size_t) ((char *) g.done_prev - (char *) &g));
  g.event = -1;
  return -1;
}

WorkJob *
work_reserve (unsigned type)
{
  unsigned start;
  if (!g.nshard || type > WORK_IN
      || atomic_load_explicit (&g.stopping, memory_order_relaxed))
    return NULL;
  start = atomic_fetch_add_explicit (&g.rr, 1, memory_order_relaxed)
          % g.nshard;
  for (unsigned t = 0; t < g.nshard; t++)
    {
      Shard *s = &g.shard[(start + t) % g.nshard];
      WorkJob *j = NULL;
      pthread_mutex_lock (&s->lock);
      if (s->free_n[type])
        {
          unsigned idx = s->freeq[type][--s->free_n[type]];
          j = &g.slot[idx];
          atomic_store_explicit (&j->state, SLOT_RESERVED,
                                 memory_order_relaxed);
        }
      pthread_mutex_unlock (&s->lock);
      if (j)
        return j;
    }
  return NULL;
}

unsigned
work_reserve_run (unsigned type, WorkJob **out, unsigned want)
{
  unsigned start;
  if (!g.nshard || type > WORK_IN || !want
      || atomic_load_explicit (&g.stopping, memory_order_relaxed))
    return 0;
  start = atomic_fetch_add_explicit (&g.rr, 1, memory_order_relaxed)
          % g.nshard;
  for (unsigned t = 0; t < g.nshard; t++)
    {
      Shard *s = &g.shard[(start + t) % g.nshard];
      unsigned m = 0;
      pthread_mutex_lock (&s->lock);
      while (m < want && s->free_n[type])
        {
          unsigned idx = s->freeq[type][--s->free_n[type]];
          out[m] = &g.slot[idx];
          atomic_store_explicit (&out[m]->state, SLOT_RESERVED,
                                 memory_order_relaxed);
          m++;
        }
      pthread_mutex_unlock (&s->lock);
      if (m)
        return m;
    }
  return 0;
}

void
work_release (WorkJob *j, unsigned type)
{
  unsigned idx;
  Shard *s;
  if (!j || type > WORK_IN)
    return;
  idx = (unsigned)(j - g.slot);
  s = shard_get (idx);
  pthread_mutex_lock (&s->lock);
  atomic_store_explicit (&j->state, SLOT_FREE, memory_order_release);
  s->freeq[type][s->free_n[type]++] = idx;
  pthread_mutex_unlock (&s->lock);
}

void
work_release_run (WorkJob **jobs, unsigned n, unsigned type)
{
  Shard *s;
  if (!n || type > WORK_IN)
    return;
  s = shard_get ((unsigned)(jobs[0] - g.slot));
  pthread_mutex_lock (&s->lock);
  for (unsigned i = 0; i < n; i++)
    {
      unsigned idx = (unsigned)(jobs[i] - g.slot);
      atomic_store_explicit (&jobs[i]->state, SLOT_FREE,
                             memory_order_release);
      s->freeq[type][s->free_n[type]++] = idx;
    }
  pthread_mutex_unlock (&s->lock);
}

void
work_submit (WorkJob *j)
{
  unsigned idx, tail;
  Shard *s;
  if (!j || j->type > WORK_IN || j->len > sizeof (j->buf))
    return;
  idx = (unsigned)(j - g.slot);
  s = shard_get (idx);
  j->next = NULL;
  pthread_mutex_lock (&chain_lock);
  if (j->owner->work_tail[j->type])
    j->owner->work_tail[j->type]->next = j;
  else
    j->owner->work_head[j->type] = j;
  j->owner->work_tail[j->type] = j;
  pthread_mutex_unlock (&chain_lock);
  pthread_mutex_lock (&s->lock);
  atomic_store_explicit (&j->state, SLOT_READY, memory_order_release);
  tail = (s->ready_head + s->ready_n) % s->n;
  s->readyq[tail] = idx;
  atomic_fetch_add_explicit (&s->ready_n, 1, memory_order_relaxed);
  s->active++;
  atomic_fetch_add_explicit (&g.active_n, 1, memory_order_relaxed);
  atomic_fetch_add_explicit (&s->ready_sig, 1, memory_order_relaxed);
  pthread_cond_signal (&s->ready);
  pthread_mutex_unlock (&s->lock);
}

void
work_submit_run (WorkJob **jobs, unsigned n)
{
  Shard *s;
  if (!n || jobs[0]->type > WORK_IN)
    return;
  for (unsigned i = 0; i + 1 < n; i++)
    jobs[i]->next = jobs[i + 1];
  jobs[n - 1]->next = NULL;
  pthread_mutex_lock (&chain_lock);
  if (jobs[0]->owner->work_tail[jobs[0]->type])
    jobs[0]->owner->work_tail[jobs[0]->type]->next = jobs[0];
  else
    jobs[0]->owner->work_head[jobs[0]->type] = jobs[0];
  jobs[0]->owner->work_tail[jobs[0]->type] = jobs[n - 1];
  pthread_mutex_unlock (&chain_lock);
  s = shard_get ((unsigned)(jobs[0] - g.slot));
  pthread_mutex_lock (&s->lock);
  for (unsigned i = 0; i < n; i++)
    {
      unsigned idx = (unsigned)(jobs[i] - g.slot);
      unsigned tail;
      atomic_store_explicit (&jobs[i]->state, SLOT_READY,
                             memory_order_release);
      tail = (s->ready_head + s->ready_n) % s->n;
      s->readyq[tail] = idx;
      atomic_fetch_add_explicit (&s->ready_n, 1, memory_order_relaxed);
    }
  s->active += n;
  atomic_fetch_add_explicit (&g.active_n, n, memory_order_relaxed);
  atomic_fetch_add_explicit (&s->ready_sig, n, memory_order_relaxed);
  pthread_cond_signal (&s->ready);
  pthread_mutex_unlock (&s->lock);
}

static void
commit_batch_release (WorkJob *first, Peer *p, unsigned type)
{
  while (first)
    {
      Shard *s = shard_get ((unsigned)(first - g.slot));
      unsigned run = 0;
      pthread_mutex_lock (&s->lock);
      while (first && shard_get ((unsigned)(first - g.slot)) == s)
        {
          WorkJob *j = first;
          unsigned idx;
          first = j->next;
          atomic_fetch_sub_explicit (&p->work_ref, 1,
                                     memory_order_release);
          idx = (unsigned)(j - g.slot);
          s->active--;
          run++;
          atomic_store_explicit (&j->state, SLOT_FREE,
                                 memory_order_release);
          s->freeq[type][s->free_n[type]++] = idx;
        }
      atomic_fetch_sub_explicit (&g.active_n, run, memory_order_relaxed);
      pthread_mutex_unlock (&s->lock);
    }
}

static unsigned
hnd_run (void)
{
  uint64_t value;
  unsigned committed = 0;
  while (read (g.event, &value, sizeof (value)) > 0)
    ;
  for (;;)
    {
      bool progress = false;
      for (unsigned si = 0; si < g.nshard; si++)
        {
          Shard *s = &g.shard[si];
          WorkJob *first = NULL, *j;
          Peer *p = NULL;
          unsigned type = 0, bn = 0;
          unsigned defer[BATCH_N], defer_n = 0;
          pthread_mutex_lock (&chain_lock);
          pthread_mutex_lock (&s->lock);
          unsigned cur = s->done_head;
          for (unsigned scanned = 0; scanned < s->done_n && !first;
               scanned++)
            {
              if (cur >= SLOT_N)
                break;
              unsigned nxt = g.done_next[cur];
              j = &g.slot[cur];
              Peer *owner = j->owner;
              unsigned t = j->type;
              if (owner && j == owner->work_head[t]
                  && atomic_load_explicit (&j->state, memory_order_acquire)
                         == SLOT_DONE)
                {
                  WorkJob *last = NULL;
                  while (bn < BATCH_N && (j = owner->work_head[t])
                         && atomic_load_explicit (&j->state,
                                                  memory_order_acquire)
                                == SLOT_DONE)
                    {
                      unsigned idx = (unsigned)(j - g.slot);
                      if (idx >= s->lo && idx < s->lo + s->n)
                        done_remove (s, idx);
                      else if (defer_n < BATCH_N)
                        defer[defer_n++] = idx;
                      owner->work_head[t] = j->next;
                      if (!first)
                        first = j;
                      last = j;
                      bn++;
                    }
                  if (!owner->work_head[t])
                    owner->work_tail[t] = NULL;
                  if (last)
                    last->next = NULL;
                  p = owner;
                  type = t;
                }
              cur = nxt;
            }
          pthread_mutex_unlock (&s->lock);
          pthread_mutex_unlock (&chain_lock);
          while (defer_n)
            {
              unsigned idx = defer[--defer_n];
              Shard *os = shard_get (idx);
              pthread_mutex_lock (&os->lock);
              done_remove (os, idx);
              pthread_mutex_unlock (&os->lock);
            }
          if (!first)
            continue;
          progress = true;
          committed += bn;
          g.commit (first, bn);
          commit_batch_release (first, p, type);
        }
      if (!progress)
        break;
    }
  return committed;
}


static bool
commit_direct (WorkJob **jobs, unsigned n, Shard *s)
{
  Peer *owner = jobs[0]->owner;
  unsigned type = jobs[0]->type;
  pthread_mutex_lock (&chain_lock);
  if (owner->work_head[type] != jobs[0]
      || owner->work_tail[type] != jobs[n - 1])
    {
      pthread_mutex_unlock (&chain_lock);
      return false;
    }
  owner->work_head[type] = NULL;
  owner->work_tail[type] = NULL;
  pthread_mutex_unlock (&chain_lock);
  pthread_mutex_lock (&s->lock);
  s->active += n;
  atomic_fetch_add_explicit (&g.active_n, n, memory_order_relaxed);
  pthread_mutex_unlock (&s->lock);
  g.commit (jobs[0], n);
  atomic_fetch_add_explicit (&g.trim_pending, n, memory_order_relaxed);
  commit_batch_release (jobs[0], owner, type);
  return true;
}

void
work_commit_run (WorkJob **jobs, unsigned n)
{
  Shard *s;
  if (!n || jobs[0]->type > WORK_IN)
    return;
  s = shard_get ((unsigned)(jobs[0] - g.slot));
  for (unsigned i = 0; i + 1 < n; i++)
    jobs[i]->next = jobs[i + 1];
  jobs[n - 1]->next = NULL;
  pthread_mutex_lock (&chain_lock);
  if (jobs[0]->owner->work_tail[jobs[0]->type])
    jobs[0]->owner->work_tail[jobs[0]->type]->next = jobs[0];
  else
    jobs[0]->owner->work_head[jobs[0]->type] = jobs[0];
  jobs[0]->owner->work_tail[jobs[0]->type] = jobs[n - 1];
  pthread_mutex_unlock (&chain_lock);
  if (commit_direct (jobs, n, s))
    return;
  pthread_mutex_lock (&s->lock);
  for (unsigned i = 0; i < n; i++)
    {
      unsigned idx = (unsigned)(jobs[i] - g.slot);
      atomic_store_explicit (&jobs[i]->state, SLOT_DONE,
                             memory_order_release);
      done_push (s, idx);
    }
  s->active += n;
  atomic_fetch_add_explicit (&g.active_n, n, memory_order_relaxed);
  pthread_mutex_unlock (&s->lock);
  uint64_t one = 1;
  write (g.event, &one, sizeof (one));
}

void
work_try_inline (WorkJob **jobs, unsigned n)
{
  Shard *s;
  if (!n || jobs[0]->type > WORK_IN)
    return;
  s = shard_get ((unsigned)(jobs[0] - g.slot));
  bool idle = g.inline_always
              || !atomic_load_explicit (&s->ready_n, memory_order_relaxed);
  if (!idle)
    {
      for (unsigned i = 0; i < n; i++)
        if (jobs[i]->src)
          {
            if (jobs[i]->type == WORK_OUT)
              memcpy (jobs[i]->buf + sizeof (MsgData), jobs[i]->src,
                      jobs[i]->len);
            else
              memcpy (jobs[i]->buf, jobs[i]->src, jobs[i]->len);
            jobs[i]->src = NULL;
          }
      work_submit_run (jobs, n);
      return;
    }
  for (unsigned i = 0; i + 1 < n; i++)
    jobs[i]->next = jobs[i + 1];
  jobs[n - 1]->next = NULL;
  pthread_mutex_lock (&chain_lock);
  if (jobs[0]->owner->work_tail[jobs[0]->type])
    jobs[0]->owner->work_tail[jobs[0]->type]->next = jobs[0];
  else
    jobs[0]->owner->work_head[jobs[0]->type] = jobs[0];
  jobs[0]->owner->work_tail[jobs[0]->type] = jobs[n - 1];
  pthread_mutex_unlock (&chain_lock);
  g.run (jobs, n);
  if (commit_direct (jobs, n, s))
    return;
  pthread_mutex_lock (&s->lock);
  for (unsigned i = 0; i < n; i++)
    {
      unsigned idx = (unsigned)(jobs[i] - g.slot);
      atomic_store_explicit (&jobs[i]->state, SLOT_DONE,
                             memory_order_release);
      done_push (s, idx);
    }
  s->active += n;
  atomic_fetch_add_explicit (&g.active_n, n, memory_order_relaxed);
  pthread_mutex_unlock (&s->lock);
  uint64_t one = 1;
  write (g.event, &one, sizeof (one));
}
int
work_hnd (void)
{
  unsigned sig;
  pthread_mutex_lock (&hnd_lock);
  sig = atomic_load_explicit (&g.done_sig, memory_order_relaxed);
  if (sig == g.hnd_seen)
    {
      pthread_mutex_unlock (&hnd_lock);
      return 0;
    }
  g.hnd_seen = sig;
  atomic_fetch_add_explicit (&g.trim_pending, hnd_run (),
                             memory_order_relaxed);
  pthread_mutex_unlock (&hnd_lock);
  return 0;
}

static unsigned
active_total (void)
{
  unsigned total = 0;
  for (unsigned i = 0; i < g.nshard; i++)
    {
      Shard *s = &g.shard[i];
      pthread_mutex_lock (&s->lock);
      total += s->active;
      pthread_mutex_unlock (&s->lock);
    }
  return total;
}

static void *
commit_main (void *arg)
{
  struct pollfd pfd = { 0 };
  (void)arg;
  pfd.fd = g.event;
  pfd.events = POLLIN;
  for (;;)
    {
      if (atomic_load_explicit (&g.stopping, memory_order_relaxed)
          && !active_total ())
        return NULL;
      poll (&pfd, 1, -1);
      work_hnd ();
    }
}

void
work_drain (void)
{
  struct pollfd pfd = { 0 };
  if (!g.nshard)
    return;
  pfd.fd = g.event;
  pfd.events = POLLIN;
  while (active_total ())
    {
      work_hnd ();
      if (!active_total ())
        break;
      poll (&pfd, 1, 10);
    }
}

void
work_stop (void)
{
  if (!g.started)
    return;
  work_drain ();
  atomic_store_explicit (&g.stopping, true, memory_order_relaxed);
  if (g.commit_ok)
    {
      uint64_t one = 1;
      write (g.event, &one, sizeof (one));
      pthread_join (g.commit_thread, NULL);
    }
  for (unsigned i = 0; i < g.nshard; i++)
    {
      Shard *s = &g.shard[i];
      pthread_mutex_lock (&s->lock);
      pthread_cond_broadcast (&s->ready);
      pthread_mutex_unlock (&s->lock);
    }
  for (unsigned i = 0; i < g.nshard; i++)
    pthread_join (g.shard[i].thread, NULL);
  shards_free ();
  if (g.event >= 0)
    close (g.event);
  memset (g.done_prev, 0, sizeof (g) - (size_t) ((char *) g.done_prev - (char *) &g));
  g.event = -1;
}

unsigned
work_count (void)
{
  return g.nshard;
}

static bool
page_free (const bool *free_slot, uintptr_t base, uintptr_t end)
{
  uintptr_t lo = (uintptr_t)g.slot;
  unsigned first, last;
  if (base < lo)
    return false;
  first = (unsigned)((base - lo) / sizeof (WorkJob));
  last = (unsigned)((end - 1 - lo) / sizeof (WorkJob));
  if (last >= SLOT_N)
    return false;
  for (unsigned i = first; i <= last; i++)
    if (!free_slot[i])
      return false;
  return true;
}

static bool
work_trim (void)
{
  bool free_slot[SLOT_N] = { 0 };
  uintptr_t base, end, run;
  long page;

  if (!g.started || !g.nshard)
    return false;
  page = sysconf (_SC_PAGESIZE);
  if (page <= 0)
    return false;
  for (unsigned i = 0; i < g.nshard; i++)
    pthread_mutex_lock (&g.shard[i].lock);
  for (unsigned i = 0; i < g.nshard; i++)
    for (unsigned t = 0; t < 2; t++)
      for (unsigned k = 0; k < g.shard[i].free_n[t]; k++)
        free_slot[g.shard[i].freeq[t][k]] = true;
  base = (uintptr_t)g.slot;
  end = base + sizeof (g.slot);
  base = (base + (uintptr_t)page - 1) & ~((uintptr_t)page - 1);
  end &= ~((uintptr_t)page - 1);
  run = 0;
  for (uintptr_t p = base; p < end; p += (uintptr_t)page)
    {
      if (page_free (free_slot, p, p + (uintptr_t)page))
        {
          if (!run)
            run = p;
        }
      else if (run)
        {
          madvise ((void *)run, p - run, MADV_DONTNEED);
          run = 0;
        }
    }
  if (run)
    madvise ((void *)run, end - run, MADV_DONTNEED);
  for (unsigned i = 0; i < g.nshard; i++)
    pthread_mutex_unlock (&g.shard[i].lock);
  return true;
}

void
work_maybe_trim (void)
{
  if (atomic_load_explicit (&g.trim_pending, memory_order_relaxed) >= SLOT_N
      && !atomic_load_explicit (&g.active_n, memory_order_relaxed)
      && work_trim ())
    atomic_store_explicit (&g.trim_pending, 0, memory_order_relaxed);
}
