// SPDX-License-Identifier: BSD-2-Clause
/* K2 multi-CPU test: a root task for the bare-metal kernels. It runs threads pinned to every CPU
 * and checks timed blocks, preemption, IPC across CPUs, FP state, suspend/resume of a running
 * thread, domain kill while a thread runs elsewhere, and a page fault resolved from another CPU.
 * Halts with 0, or the number of the failed check. Run it with tests/smp/run.sh.
 *
 * Priorities matter: the root thread (31) may run on any CPU and busy-waits, so the spinners sit
 * above it (60), and the workers above the spinners (80) so that their wakeups must preempt. */
#include <quark/abi.h>
#include <quark/syscall.h>

typedef quark_sys_ret_t R;
#define SYS(n, a, b, c, d) quark_syscall6(n, (uint64_t)(a), (uint64_t)(b), (uint64_t)(c), (uint64_t)(d), 0, 0)
#define PAGE 4096u
#define NCPU 8

static volatile uint64_t g_count[NCPU];
static uint8_t g_stack[NCPU][16384] __attribute__((aligned(16)));

static __attribute__((noreturn)) void halt(uint64_t code) {
  SYS(QUARK_SYS_DEBUG_OP, 1, code, 0, 0);
  for (;;) {}
}
#define CHECK(cond, step) do { if (!(cond)) halt(step); } while (0)

#if defined(__x86_64__)
__attribute__((force_align_arg_pointer))
#endif
static void spinner(uint64_t cpu) {
  for (;;) g_count[cpu]++;
}

/* Position-independent: copied into the child domain. */
__attribute__((naked, aligned(64))) static void child_spin(void) {
#if defined(__aarch64__)
  __asm__("1: ldr x1, [x0]\n add x1, x1, #1\n str x1, [x0]\n b 1b\n");
#elif defined(__x86_64__)
  __asm__("1: incq (%rdi)\n jmp 1b\n");
#else
  __asm__("1: ld a1, 0(a0)\n addi a1, a1, 1\n sd a1, 0(a0)\n j 1b\n");
#endif
}

static uint64_t now(void) { return SYS(QUARK_SYS_TIME_NOW, 0, 0, 0, 0).r0; }

#define ROUNDS 20u
static volatile uint64_t g_ep_srv, g_ep_never;
static uint8_t g_wstack[NCPU][16384] __attribute__((aligned(16)));
static quark_msg_block_t g_msg[NCPU];

static void fp_set(uint64_t v) {
#if defined(__aarch64__)
  __asm__ volatile(".arch_extension fp\n fmov d8, %0" ::"r"(v));
#elif defined(__x86_64__)
  __asm__ volatile("movq %0, %%xmm7" ::"r"(v));
#else
  __asm__ volatile(".option push\n .option arch, +d\n fmv.d.x fs2, %0\n .option pop" ::"r"(v));
#endif
}
static uint64_t fp_get(void) {
  uint64_t v;
#if defined(__aarch64__)
  __asm__ volatile(".arch_extension fp\n fmov %0, d8" : "=r"(v));
#elif defined(__x86_64__)
  __asm__ volatile("movq %%xmm7, %0" : "=r"(v));
#else
  __asm__ volatile(".option push\n .option arch, +d\n fmv.x.d %0, fs2\n .option pop" : "=r"(v));
#endif
  return v;
}

/* On a secondary CPU: timed blocks, user-memory syscalls, IPC across CPUs and FP state. */
#if defined(__x86_64__)
__attribute__((force_align_arg_pointer))
#endif
static void worker(uint64_t cpu) {
  quark_msg_block_t* m = &g_msg[cpu];
  for (uint64_t i = 0; i < ROUNDS; ++i) {
    const uint64_t mark = 0x1234567800000000ull | cpu << 16 | i;
    fp_set(mark);
    const uint64_t deadline = now() + 1000000ull;
    CHECK(SYS(QUARK_SYS_IPC_RECV, g_ep_never, m, deadline, 0).status == QUARK_STATUS_TIMED_OUT, 60);
    CHECK(now() >= deadline, 61);
    CHECK(fp_get() == mark, 62);
    m->tag = mark;
    m->data_len = 0;
    m->cap_count = 0;
    CHECK(SYS(QUARK_SYS_IPC_CALL, g_ep_srv, m, ~0ull, 0).status == 0, 63);
    CHECK(m->tag == mark + 1, 64);
    CHECK(fp_get() == mark, 65);
  }
  SYS(QUARK_SYS_THREAD_EXIT, 0, 0, 0, 0);
  for (;;) {}
}

static uint64_t new_sched(uint64_t root) {
  R s = SYS(QUARK_SYS_SCHED_CREATE, root, 0, 0, 2);
  CHECK(s.status == 0, 70);
  CHECK(SYS(QUARK_SYS_SCHED_CONFIGURE, s.r0, 0, 80, 0).status == 0, 71);
  return s.r0;
}
static int moves(volatile uint64_t* c) {
  uint64_t v = *c, end = now() + 2000000000ull;
  while (*c == v) if (now() > end) return 0;
  return 1;
}
static int still(volatile uint64_t* c) {
  uint64_t v = *c, end = now() + 20000000ull;
  while (now() < end) {}
  return *c == v;
}

static void close_handle(uint64_t h) {
  quark_close_item_t it = {0, 0, h};
  CHECK(SYS(QUARK_SYS_CAP_CLOSE, &it, 1, 0, 0).status == 0, 90);
}

static void map(uint64_t region, uint64_t mem, uint8_t prot, uint64_t va_page) {
  quark_map_item_t m = {0};
  m.prot = prot;
  m.backing_h = mem;
  m.pages = 1;
  m.va_page = va_page;
  R r = SYS(QUARK_SYS_REGION_MAP, region, &m, 1, 0);
  CHECK(r.status == 0 && r.r0 == 1 && m.status == 0, 91);
}

#if defined(__x86_64__)
__attribute__((force_align_arg_pointer))
#endif
void _start(quark_boot_info_t* bi) {
  const uint32_t cpus = bi->cpus;
  const uint64_t self = bi->self_domain;

  uint64_t sc[NCPU], th[NCPU];
  for (uint32_t c = 1; c < NCPU; ++c) {
    R s = SYS(QUARK_SYS_SCHED_CREATE, bi->root_sched, 0, 0, 2);
    CHECK(s.status == 0, 10);
    sc[c] = s.r0;
    CHECK(SYS(QUARK_SYS_SCHED_CONFIGURE, sc[c], 0, 60, 0).status == 0, 11);
    R t = SYS(QUARK_SYS_THREAD_CREATE, self, (uintptr_t)spinner, (uintptr_t)(g_stack[c] + sizeof g_stack[c]), c);
    CHECK(t.status == 0, 12);
    th[c] = t.r0;
    R st = SYS(QUARK_SYS_THREAD_START, th[c], sc[c], c + 1, 0);
    if (c < cpus) {
      CHECK(st.status == 0, 13);
    } else {
      CHECK(st.status != 0, 14);  /* no such CPU */
      break;
    }
  }
  for (uint32_t c = 1; c < cpus; ++c) CHECK(moves(&g_count[c]), 20);

  /* A worker on every secondary CPU at once. */
  {
    R a = SYS(QUARK_SYS_ENDPOINT_CREATE, 0, 0, 0, 0), b = SYS(QUARK_SYS_ENDPOINT_CREATE, 0, 0, 0, 0);
    CHECK(a.status == 0 && b.status == 0, 78);
    g_ep_srv = a.r0;
    g_ep_never = b.r0;
    for (uint32_t c = 1; c < cpus; ++c) {
      R t = SYS(QUARK_SYS_THREAD_CREATE, self, (uintptr_t)worker, (uintptr_t)(g_wstack[c] + sizeof g_wstack[c]), c);
      CHECK(t.status == 0, 79);
      CHECK(SYS(QUARK_SYS_THREAD_START, t.r0, new_sched(bi->root_sched), c + 1, 0).status == 0, 80);
    }
    for (uint32_t i = 0; i < (cpus - 1) * ROUNDS; ++i) {
      quark_msg_block_t* m = &g_msg[0];
      R r = SYS(QUARK_SYS_IPC_RECV, g_ep_srv, m, now() + 5000000000ull, 0);
      CHECK(r.status == 0, 81);
      m->tag += 1;
      quark_reply_item_t it = {0, 0, r.r0, (uintptr_t)m};
      CHECK(SYS(QUARK_SYS_IPC_REPLY, &it, 1, 0, 0).status == 0, 82);
    }
  }

  /* Suspend a thread while it runs elsewhere: the call returns once that CPU has stopped it. */
  for (uint32_t round = 0; round < 20; ++round) {
    for (uint32_t c = 1; c < cpus; ++c) {
      R sus = SYS(QUARK_SYS_THREAD_SUSPEND, th[c], 0, 0, 0);
      CHECK(sus.status == 0, 30);
      CHECK(still(&g_count[c]), 31);
      close_handle(sus.r0);  /* resumes it */
      CHECK(moves(&g_count[c]), 32);
    }
  }

  /* Kill a domain while its thread runs on the last CPU: its page tables are freed and reused. */
  const uint64_t lo = bi->user_lo;
  const uint64_t base_page = 0x20000;  /* 512 MiB above the user base */
  R code = SYS(QUARK_SYS_MEM_CREATE, 1, QUARK_PROT_READ_WRITE, 0, 0);
  R data = SYS(QUARK_SYS_MEM_CREATE, 1, QUARK_PROT_READ_WRITE, 0, 0);
  CHECK(code.status == 0 && data.status == 0, 40);
  map(bi->root_region, code.r0, QUARK_PROT_READ_WRITE, base_page);
  map(bi->root_region, data.r0, QUARK_PROT_READ_WRITE, base_page + 1);
  uint8_t* dst = (uint8_t*)(uintptr_t)(lo + base_page * PAGE);
  const uint8_t* src = (const uint8_t*)(uintptr_t)child_spin;
  for (int i = 0; i < 32; ++i) dst[i] = src[i];
  R exec = SYS(QUARK_SYS_MEM_CLONE_COW, code.r0, QUARK_PROT_READ_EXEC, 0, 0);
  CHECK(exec.status == 0, 41);
  volatile uint64_t* shared = (volatile uint64_t*)(uintptr_t)(lo + (base_page + 1) * PAGE);

  R csc = SYS(QUARK_SYS_SCHED_CREATE, bi->root_sched, 0, 0, 2);
  CHECK(csc.status == 0, 42);
  CHECK(SYS(QUARK_SYS_SCHED_CONFIGURE, csc.r0, 0, 60, 0).status == 0, 43);
  /* The last CPU's spinner makes way. */
  if (cpus > 1) CHECK(SYS(QUARK_SYS_THREAD_SUSPEND, th[cpus - 1], 0, 0, 0).status == 0, 44);
  for (uint32_t round = 0; cpus > 1 && round < 10; ++round) {
    R d = SYS(QUARK_SYS_DOMAIN_CREATE, 64, 32, 0, 0);
    CHECK(d.status == 0, 50);
    R rg = SYS(QUARK_SYS_DOMAIN_ROOT_REGION, d.r0, 0, 0, 0);
    CHECK(rg.status == 0, 51);
    map(rg.r0, exec.r0, QUARK_PROT_READ_EXEC, base_page);
    map(rg.r0, data.r0, QUARK_PROT_READ_WRITE, base_page + 1);
    R t = SYS(QUARK_SYS_THREAD_CREATE, d.r0, lo + base_page * PAGE, lo + base_page * PAGE,
              (uintptr_t)(lo + (base_page + 1) * PAGE));
    CHECK(t.status == 0, 52);
    CHECK(SYS(QUARK_SYS_THREAD_START, t.r0, csc.r0, cpus, 0).status == 0, 53);
    CHECK(moves(shared), 54);
    CHECK(SYS(QUARK_SYS_DOMAIN_KILL, d.r0, 0, 0, 0).status == 0, 55);
    uint64_t end = now() + 20000000ull;
    while (now() < end) SYS(QUARK_SYS_THREAD_YIELD, 0, 0, 0, 0);
    CHECK(still(shared), 56);
    close_handle(d.r0);
  }

  /* A page fault on the last CPU, resolved from this one. */
  for (uint32_t round = 0; cpus > 1 && round < 5; ++round) {
    R d = SYS(QUARK_SYS_DOMAIN_CREATE, 64, 32, 0, 0);
    CHECK(d.status == 0, 100);
    R rg = SYS(QUARK_SYS_DOMAIN_ROOT_REGION, d.r0, 0, 0, 0);
    CHECK(rg.status == 0, 101);
    R fep = SYS(QUARK_SYS_ENDPOINT_CREATE, 0, 0, 0, 0);
    CHECK(fep.status == 0, 102);
    CHECK(SYS(QUARK_SYS_FAULT_BIND, d.r0, fep.r0, 0, 0).status == 0, 103);
    map(rg.r0, exec.r0, QUARK_PROT_READ_EXEC, base_page);
    const uint64_t va = lo + (base_page + 1) * PAGE;
    R t = SYS(QUARK_SYS_THREAD_CREATE, d.r0, lo + base_page * PAGE, lo + base_page * PAGE, va);
    CHECK(t.status == 0, 104);
    *shared = 0;
    CHECK(SYS(QUARK_SYS_THREAD_START, t.r0, csc.r0, cpus, 0).status == 0, 105);
    quark_msg_block_t* m = &g_msg[0];
    R f = SYS(QUARK_SYS_IPC_RECV, fep.r0, m, now() + 2000000000ull, 0);
    CHECK(f.status == 0, 106);
    CHECK(((const quark_fault_info_t*)m->data)->address == va, 107);
    map(rg.r0, data.r0, QUARK_PROT_READ_WRITE, base_page + 1);
    CHECK(SYS(QUARK_SYS_FAULT_RESOLVE, f.r0, 0, 0, 0).status == 0, 108);
    CHECK(moves(shared), 109);
    CHECK(SYS(QUARK_SYS_DOMAIN_KILL, d.r0, 0, 0, 0).status == 0, 110);
    close_handle(d.r0);
  }
  halt(0);
}
