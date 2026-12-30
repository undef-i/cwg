#include "loop.h"
#include "ctl.h"
#include "data.h"
#include "tun.h"
#include "uapi.h"
#include "utils.h"
#include "work.h"

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdlib.h>
#include <string.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/inotify.h>
#include <sys/stat.h>
#include <sys/timerfd.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop;

static bool
socket_alive (const Dev *d)
{
  struct stat st;
  return d->sock[0] && !lstat (d->sock, &st) && S_ISSOCK (st.st_mode);
}

void
loop_stop (void)
{
  g_stop = 1;
}

enum
{
  FD_NONE,
  FD_TUN,
  FD_UAPI,
  FD_UDP,
  FD_LOOP_EVENT,
  FD_INOTIFY,
  FD_LINK,
  FD_TIMER,
  FD_IO_ERR,
};

static Dev *
dev_fd (Dev *head, int fd, int *kind)
{
  for (Dev *d = head; d; d = d->next)
    {
      if (d->tun == fd)
        {
          *kind = FD_TUN;
          return d;
        }
      if (d->uapi == fd)
        {
          *kind = FD_UAPI;
          return d;
        }
      if (d->udp4 == fd || d->udp6 == fd)
        {
          *kind = FD_UDP;
          return d;
        }
      if (d->loop_event == fd)
        {
          *kind = FD_LOOP_EVENT;
          return d;
        }
    }
  return NULL;
}

static void
dev_del (Dev **head, Dev *d, int ep)
{
  Dev **pp = head;
  io_list_lock ();
  while (*pp && *pp != d)
    pp = &(*pp)->next;
  if (!*pp)
    {
      io_list_unlock ();
      return;
    }
  *pp = d->next;
  io_list_unlock ();
  atomic_store_explicit (&d->io_dead, true, memory_order_release);
  io_notify ();
  while (atomic_load_explicit (&d->io_active, memory_order_acquire))
    sched_yield ();
  work_drain ();
  epoll_ctl (ep, EPOLL_CTL_DEL, d->tun, NULL);
  epoll_ctl (ep, EPOLL_CTL_DEL, d->uapi, NULL);
  epoll_ctl (ep, EPOLL_CTL_DEL, d->udp4, NULL);
  epoll_ctl (ep, EPOLL_CTL_DEL, d->udp6, NULL);
  epoll_ctl (ep, EPOLL_CTL_DEL, d->udp_old4, NULL);
  epoll_ctl (ep, EPOLL_CTL_DEL, d->udp_old6, NULL);
  epoll_ctl (ep, EPOLL_CTL_DEL, d->loop_event, NULL);
  uapi_close (d);
  close (d->tun);
  dbg ("(%s) del", d->name);
  dev_free (d);
}

static int
udp_sync (Dev *d, int ep, struct epoll_event *ev)
{
  int rc = 0;
  pthread_rwlock_wrlock (&d->lock);
  if (d->udp_seen == d->udp_gen)
    goto out;
  if (ep >= 0)
    {
      epoll_ctl (ep, EPOLL_CTL_DEL, d->udp_old4, NULL);
      epoll_ctl (ep, EPOLL_CTL_DEL, d->udp_old6, NULL);
    }
  udp_close (d->udp_old4, d->udp_old6);
  d->udp_old4 = d->udp_old6 = -1;
  if (ep >= 0 && d->udp4 >= 0)
    {
      ev->data.fd = d->udp4;
      if (epoll_ctl (ep, EPOLL_CTL_ADD, d->udp4, ev) < 0)
        {
          rc = -1;
          goto out;
        }
    }
  if (ep >= 0 && d->udp6 >= 0)
    {
      ev->data.fd = d->udp6;
      if (epoll_ctl (ep, EPOLL_CTL_ADD, d->udp6, ev) < 0)
        {
          rc = -1;
          goto out;
        }
    }
  d->udp_seen = d->udp_gen;
out:
  pthread_rwlock_unlock (&d->lock);
  return rc;
}

static void
dev_all_del (Dev **head, int ep)
{
  while (*head)
    dev_del (head, *head, ep);
}


typedef struct
{
  Dev *d;
  int fd;
} IoEnt;

typedef struct
{
  pthread_t th;
  int ep;
  int wake;
  bool udp;
  bool started;
  IoEnt *ent;
  size_t ent_n;
  uint8_t *buf;
  uint8_t *gso;
  UdpPacket *pkt;
  Dev **headp;
} IoThread;

static IoThread io_th[2];
static pthread_mutex_t io_lock = PTHREAD_MUTEX_INITIALIZER;
static atomic_uint io_gen;
static atomic_bool io_halt;
static atomic_int io_err_slot;
static int io_errfd = -1;
static bool io_up;

bool
io_mode (void)
{
  return io_up;
}

void
io_list_lock (void)
{
  pthread_mutex_lock (&io_lock);
}

void
io_list_unlock (void)
{
  pthread_mutex_unlock (&io_lock);
}

void
io_notify (void)
{
  if (!io_up)
    return;
  atomic_fetch_add_explicit (&io_gen, 1, memory_order_release);
  for (unsigned i = 0; i < 2; i++)
    if (io_th[i].started)
      {
        uint64_t one = 1;
        ssize_t w = write (io_th[i].wake, &one, sizeof (one));
        (void)w;
      }
}

static void
io_rebuild (IoThread *t)
{
  struct epoll_event ev;
  Dev *head = *t->headp;
  size_t n = 0, k = 0;
  IoEnt *ent;
  for (unsigned i = 0; i < t->ent_n; i++)
    epoll_ctl (t->ep, EPOLL_CTL_DEL, t->ent[i].fd, NULL);
  free (t->ent);
  t->ent = NULL;
  t->ent_n = 0;
  io_list_lock ();
  for (Dev *d = head; d; d = d->next)
    n += t->udp ? (d->udp4 >= 0) + (d->udp6 >= 0) : 1;
  ent = calloc (n ? n : 1, sizeof (*ent));
  if (!ent)
    {
      io_list_unlock ();
      return;
    }
  for (Dev *d = head; d; d = d->next)
    {
      if (t->udp)
        {
          if (d->udp4 >= 0)
            ent[k++] = (IoEnt){ d, d->udp4 };
          if (d->udp6 >= 0)
            ent[k++] = (IoEnt){ d, d->udp6 };
        }
      else
        ent[k++] = (IoEnt){ d, d->tun };
    }
  io_list_unlock ();
  ev.events = EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLET;
  for (size_t i = 0; i < k; i++)
    {
      ev.data.fd = ent[i].fd;
      epoll_ctl (t->ep, EPOLL_CTL_ADD, ent[i].fd, &ev);
    }
  t->ent = ent;
  t->ent_n = k;
}

static Dev *
io_find (IoThread *t, int fd)
{
  for (size_t i = 0; i < t->ent_n; i++)
    if (t->ent[i].fd == fd)
      return t->ent[i].d;
  return NULL;
}

static void *
io_main (void *arg)
{
  IoThread *t = arg;
  struct epoll_event arr[64];
  unsigned gen = atomic_load_explicit (&io_gen, memory_order_acquire);
  io_rebuild (t);
  while (!atomic_load_explicit (&io_halt, memory_order_acquire))
    {
      int n = epoll_wait (t->ep, arr, 64, -1);
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          break;
        }
      for (int i = 0; i < n; i++)
        {
          int fd = arr[i].data.fd;
          Dev *d;
          if (fd == t->wake)
            {
              uint64_t v;
              while (read (t->wake, &v, sizeof (v)) > 0)
                ;
              continue;
            }
          d = io_find (t, fd);
          if (!d || atomic_load_explicit (&d->io_dead, memory_order_acquire))
            continue;
          atomic_fetch_add_explicit (&d->io_active, 1, memory_order_acq_rel);
          if (atomic_load_explicit (&d->io_dead, memory_order_acquire))
            {
              atomic_fetch_sub_explicit (&d->io_active, 1,
                                         memory_order_acq_rel);
              continue;
            }
          if (arr[i].events & (EPOLLERR | EPOLLHUP) && !t->udp)
            {
              atomic_store_explicit (&io_err_slot, fd, memory_order_release);
              if (io_errfd >= 0)
                {
                  uint64_t one = 1;
                  ssize_t w = write (io_errfd, &one, sizeof (one));
                  (void)w;
                }
              atomic_fetch_sub_explicit (&d->io_active, 1,
                                         memory_order_acq_rel);
              continue;
            }
          if (t->udp)
            {
              atomic_store_explicit (&d->gro_defer, true,
                                     memory_order_relaxed);
              for (;;)
                {
                  int nr = udp_recv_batch (fd, t->pkt, UDP_BATCH_MAX);
                  if (nr > 0)
                    {
                      data_udp_batch (d, t->pkt, (unsigned)nr);
                      continue;
                    }
                  break;
                }
              atomic_store_explicit (&d->gro_defer, false,
                                     memory_order_relaxed);
              data_gro_flush (d);
            }
          else
            {
              for (;;)
                {
                  ssize_t nr = tun_read (d->tun, t->buf,
                                         PKT_MAX + TUN_VNET_HDR_LEN);
                  if (nr > 0)
                    {
                      if (d->tun_vnet)
                        data_tun_split (d, t->buf, (size_t)nr, t->gso);
                      else
                        data_tun (d, t->buf, (size_t)nr);
                      continue;
                    }
                  if (nr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                    {
                      if (d->tun_vnet)
                        data_tun_flush (d);
                      break;
                    }
                  break;
                }
            }
          atomic_fetch_sub_explicit (&d->io_active, 1, memory_order_acq_rel);
        }
      work_hnd ();
      if (atomic_load_explicit (&io_gen, memory_order_acquire) != gen)
        {
          gen = atomic_load_explicit (&io_gen, memory_order_acquire);
          io_rebuild (t);
        }
    }
  return NULL;
}

static int
io_start (Dev **headp)
{
  for (unsigned i = 0; i < 2; i++)
    {
      IoThread *t = &io_th[i];
      memset (t, 0, sizeof (*t));
      t->udp = i == 1;
      t->headp = headp;
      t->ep = epoll_create1 (EPOLL_CLOEXEC);
      t->wake = eventfd (0, EFD_CLOEXEC | EFD_NONBLOCK);
      if (t->ep < 0 || t->wake < 0)
        goto fail;
      struct epoll_event ev;
      ev.events = EPOLLIN;
      ev.data.fd = t->wake;
      if (epoll_ctl (t->ep, EPOLL_CTL_ADD, t->wake, &ev) < 0)
        goto fail;
      if (t->udp)
        t->pkt = calloc (UDP_BATCH_MAX, sizeof (*t->pkt));
      else
        {
          t->buf = malloc (PKT_MAX + TUN_VNET_HDR_LEN);
          t->gso = malloc (PKT_MAX);
        }
      if ((t->udp && !t->pkt) || (!t->udp && (!t->buf || !t->gso)))
        goto fail;
      if (thread_create (&t->th, io_main, t))
        goto fail;
      t->started = true;
    }
  io_up = true;
  io_notify ();
  return 0;
fail:
  atomic_store_explicit (&io_halt, true, memory_order_release);
  for (unsigned i = 0; i < 2; i++)
    if (io_th[i].started)
      {
        uint64_t one = 1;
        ssize_t w = write (io_th[i].wake, &one, sizeof (one));
        (void)w;
        pthread_join (io_th[i].th, NULL);
        io_th[i].started = false;
      }
  return -1;
}

static void
io_join (void)
{
  if (!io_up)
    return;
  atomic_store_explicit (&io_halt, true, memory_order_release);
  io_notify ();
  for (unsigned i = 0; i < 2; i++)
    if (io_th[i].started)
      {
        pthread_join (io_th[i].th, NULL);
        io_th[i].started = false;
        for (unsigned k = 0; k < io_th[i].ent_n; k++)
          ;
        free (io_th[i].ent);
        free (io_th[i].buf);
        free (io_th[i].gso);
        free (io_th[i].pkt);
        close (io_th[i].ep);
        close (io_th[i].wake);
      }
  io_up = false;
  atomic_store_explicit (&io_halt, false, memory_order_release);
}

static int
udp_sync_io (Dev *d, int ep, struct epoll_event *ev)
{
  uint64_t seen = d->udp_seen;
  int rc = udp_sync (d, io_up ? -1 : ep, ev);
  if (d->udp_seen != seen)
    io_notify ();
  return rc;
}

int
loop_run (Dev *head, int ctl)
{
  struct epoll_event ev, arr[64];
  uint8_t *buf = malloc (PKT_MAX + TUN_VNET_HDR_LEN);
  uint8_t *gso = malloc (PKT_MAX);
  UdpPacket *pkt = calloc (UDP_BATCH_MAX, sizeof (*pkt));
  int ep = epoll_create1 (EPOLL_CLOEXEC);
  int ino = inotify_init1 (IN_CLOEXEC | IN_NONBLOCK);
  int link = tun_watch_open ();
  int timer = timerfd_create (CLOCK_MONOTONIC, TFD_CLOEXEC | TFD_NONBLOCK);
  int wg_watch = -1, awg_watch = -1;
  io_errfd = eventfd (0, EFD_CLOEXEC | EFD_NONBLOCK);
  if (ep < 0 || ino < 0 || link < 0 || timer < 0 || io_errfd < 0 || !buf || !gso
      || !pkt)
    {
      free (pkt);
      free (buf);
      free (gso);
      if (ep >= 0)
        close (ep);
      if (ino >= 0)
        close (ino);
      if (link >= 0)
        close (link);
      if (timer >= 0)
        close (timer);
      if (io_errfd >= 0)
        {
          close (io_errfd);
          io_errfd = -1;
        }
      return -1;
    }
  if (work_start (data_work_batch, data_commit) < 0)
    {
      close (ep);
      close (ino);
      close (link);
      close (timer);
      free (pkt);
      free (buf);
      free (gso);
      return -1;
    }

  ev.events = EPOLLIN | EPOLLERR | EPOLLHUP;
  ev.data.fd = ctl;
  if (ctl >= 0 && epoll_ctl (ep, EPOLL_CTL_ADD, ctl, &ev) < 0)
    goto fail;
  if ((mkdir (WG_SOCKET_DIR, 0755) < 0 && errno != EEXIST)
      || (mkdir (AWG_SOCKET_DIR, 0755) < 0 && errno != EEXIST)
      || (wg_watch = inotify_add_watch (ino, WG_SOCKET_DIR, IN_DELETE)) < 0
      || (awg_watch = inotify_add_watch (ino, AWG_SOCKET_DIR, IN_DELETE)) < 0)
    goto fail;
  ev.data.fd = ino;
  if (epoll_ctl (ep, EPOLL_CTL_ADD, ino, &ev) < 0)
    goto fail;
  ev.data.fd = link;
  if (epoll_ctl (ep, EPOLL_CTL_ADD, link, &ev) < 0)
    goto fail;
  ev.data.fd = timer;
  if (epoll_ctl (ep, EPOLL_CTL_ADD, timer, &ev) < 0)
    goto fail;
  ev.data.fd = io_errfd;
  if (epoll_ctl (ep, EPOLL_CTL_ADD, io_errfd, &ev) < 0)
    goto fail;
  for (Dev *d = head; d; d = d->next)
    if (!socket_alive (d))
      goto fail;
  bool io = work_shards () >= 2;
  for (Dev *d = head; d; d = d->next)
    {
      ev.events = EPOLLIN | EPOLLERR | EPOLLHUP | EPOLLET;
      if (!io)
        {
          ev.data.fd = d->tun;
          if (epoll_ctl (ep, EPOLL_CTL_ADD, d->tun, &ev) < 0)
            goto fail;
        }
      ev.data.fd = d->uapi;
      if (epoll_ctl (ep, EPOLL_CTL_ADD, d->uapi, &ev) < 0)
        goto fail;
      if (!io && d->udp4 >= 0)
        {
          ev.data.fd = d->udp4;
          if (epoll_ctl (ep, EPOLL_CTL_ADD, d->udp4, &ev) < 0)
            goto fail;
        }
      if (!io && d->udp6 >= 0)
        {
          ev.data.fd = d->udp6;
          if (epoll_ctl (ep, EPOLL_CTL_ADD, d->udp6, &ev) < 0)
            goto fail;
        }
      ev.data.fd = d->loop_event;
      if (epoll_ctl (ep, EPOLL_CTL_ADD, d->loop_event, &ev) < 0)
        goto fail;
      d->udp_seen = d->udp_gen;
    }
  if (io && io_start (&head) < 0)
    goto fail;

  uint64_t armed = UINT64_MAX;
  while (!g_stop && head)
    {
      uint64_t now = data_now (), next = 0;
      for (Dev *d = head; d; d = d->next)
        {
          pthread_rwlock_rdlock (&d->lock);
          uint64_t due = data_next_due (d, now);
          pthread_rwlock_unlock (&d->lock);
          if (due && (!next || due < next))
            next = due;
        }
      if ((next && (next < armed || armed <= now)) || (!next && armed))
        {
          struct itimerspec its = { 0 };
          if (next)
            {
              its.it_value.tv_sec = (time_t)(next / 1000U);
              its.it_value.tv_nsec = (long)(next % 1000U) * 1000000L;
            }
          if (timerfd_settime (timer, TFD_TIMER_ABSTIME, &its, NULL) < 0)
            goto fail;
          armed = next;
        }
      int n = epoll_wait (ep, arr, 64, -1);
      work_hnd ();
      if (n < 0)
        {
          if (errno == EINTR)
            continue;
          goto fail;
        }
      bool timer_only = n > 0;
      for (int i = 0; i < n; i++)
        {
          int kind = FD_NONE;
          if (arr[i].data.fd != timer)
            timer_only = false;
          if (ctl >= 0 && arr[i].data.fd == ctl)
            {
              if (ctl_hnd (ctl, &head, ep) < 0)
                goto fail;
              continue;
            }
          if (arr[i].data.fd == ino)
            {
              char ibuf[sizeof (struct inotify_event) + 256];
              ssize_t nr;
              while ((nr = read (ino, ibuf, sizeof (ibuf))) > 0)
                for (size_t off = 0; off < (size_t)nr;)
                  {
                    struct inotify_event *ie
                        = (struct inotify_event *)(ibuf + off);
                    Dev *d;
                    if (ie->mask & IN_Q_OVERFLOW)
                      {
                        for (d = head; d;)
                          {
                            Dev *next = d->next;
                            if (!socket_alive (d))
                              dev_del (&head, d, ep);
                            d = next;
                          }
                        off += sizeof (*ie) + ie->len;
                        continue;
                      }
                    for (d = head; d; d = d->next)
                        {
                          const char *base = strrchr (d->sock, '/');
                          bool same_dir
                              = (ie->wd == wg_watch
                                 && !strcmp (d->socket_dir, WG_SOCKET_DIR))
                                || (ie->wd == awg_watch
                                    && !strcmp (d->socket_dir,
                                                AWG_SOCKET_DIR));
                          if ((ie->mask & IN_DELETE) && ie->len && base
                              && same_dir && !strcmp (ie->name, base + 1))
                            {
                              dev_del (&head, d, ep);
                              break;
                            }
                        }
                    off += sizeof (*ie) + ie->len;
                  }
              if (nr < 0 && errno != EAGAIN && errno != EWOULDBLOCK)
                goto fail;
              continue;
            }
          if (arr[i].data.fd == link)
            {
              if (tun_watch_drain (link) < 0)
                goto fail;
              for (Dev *d = head; d;)
                {
                  Dev *next = d->next;
                   d->mtu = tun_mtu (d->name);
                   if (dev_up (d, tun_up (d->name)) < 0)
                    err ("(%s) interface state update failed: %s", d->name,
                         strerror (errno));
                  d = next;
                }
              continue;
            }
          if (arr[i].data.fd == timer)
            {
              uint64_t expirations;
              while (read (timer, &expirations, sizeof (expirations)) > 0)
                ;
              continue;
            }
          if (arr[i].data.fd == io_errfd)
            {
              uint64_t v;
              while (read (io_errfd, &v, sizeof (v)) > 0)
                ;
              int efd = atomic_exchange_explicit (&io_err_slot, -1,
                                                  memory_order_acq_rel);
              if (efd >= 0)
                {
                  int kind = FD_NONE;
                  Dev *d = dev_fd (head, efd, &kind);
                  if (d && kind == FD_TUN)
                    dev_del (&head, d, ep);
                }
              continue;
            }
          Dev *d = dev_fd (head, arr[i].data.fd, &kind);
          if (!d)
            continue;
          if (kind == FD_UAPI)
            {
              if (uapi_hnd (d) < 0)
                dev_del (&head, d, ep);
              else if (udp_sync_io (d, ep, &ev) < 0)
                goto fail;
              continue;
            }
          if (kind == FD_UDP)
            {
              atomic_store_explicit (&d->gro_defer, true,
                                     memory_order_relaxed);
              for (;;)
                {
                  int nr = udp_recv_batch (arr[i].data.fd, pkt, UDP_BATCH_MAX);
                  if (nr > 0)
                    {
                      data_udp_batch (d, pkt, (unsigned)nr);
                      continue;
                    }
                  if (!nr)
                    break;
                  if (errno == EAGAIN || errno == EWOULDBLOCK)
                    break;
                  if (errno == EINTR)
                    continue;
                  break;
                }
              atomic_store_explicit (&d->gro_defer, false,
                                     memory_order_relaxed);
              data_gro_flush (d);
              continue;
            }
          if (kind == FD_LOOP_EVENT)
            {
              uint64_t value;
              while (read (d->loop_event, &value, sizeof (value)) > 0)
                ;
              if (udp_sync_io (d, ep, &ev) < 0)
                goto fail;
              continue;
            }
          if (arr[i].events & (EPOLLERR | EPOLLHUP))
            {
              dev_del (&head, d, ep);
              continue;
            }
          for (;;)
            {
              ssize_t nr = tun_read (d->tun, buf, PKT_MAX + TUN_VNET_HDR_LEN);
              if (nr > 0)
                {
                  if (d->tun_vnet)
                    data_tun_split (d, buf, (size_t)nr, gso);
                  else
                    data_tun (d, buf, (size_t)nr);
                  continue;
                }
              if (nr < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
                {
                  if (d->tun_vnet)
                    data_tun_flush (d);
                  break;
                }
              if (nr < 0 && errno == EINTR)
                continue;
              dev_del (&head, d, ep);
              break;
            }
        }
      work_hnd ();
      now = data_now ();
      if (next && now < next && !timer_only)
        continue;
      for (Dev *d = head; d;)
        {
          Dev *next = d->next;
          if (!socket_alive (d))
            dev_del (&head, d, ep);
          else
            {
              if (udp_sync_io (d, ep, &ev) < 0)
                goto fail;
              pthread_rwlock_wrlock (&d->lock);
              data_tick (d, now);
              dev_reap (d);
              pthread_rwlock_unlock (&d->lock);
            }
          d = next;
        }
      if (timer_only)
        work_maybe_trim ();
    }
  io_join ();
  dev_all_del (&head, ep);
  work_stop ();
  close (ino);
  close (link);
  close (timer);
  close (ep);
  close (io_errfd);
  io_errfd = -1;
  free (pkt);
  free (buf);
  free (gso);
  return 0;

fail:
  io_join ();
  dev_all_del (&head, ep);
  work_stop ();
  close (ino);
  close (link);
  close (timer);
  close (ep);
  close (io_errfd);
  io_errfd = -1;
  free (pkt);
  free (buf);
  free (gso);
  return -1;
}
