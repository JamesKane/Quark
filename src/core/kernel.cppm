// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :frames;
import :range_tree;
import :run_queue;
import :records;
export import :kernel_state;
import :kernel_mem;
import :kernel_ipc;
import :kernel_lifecycle;
export import :kernel_invariants;

export namespace quark::core {

// ---------------------------------------------------------------------------
// Quark Micro-Kernel Core (thin facade over subsystem partitions)
// ---------------------------------------------------------------------------
class Kernel : protected KernelInvariantsBase {
 public:
  struct BootResult;

  using KernelStateBase::arenas;
  using KernelStateBase::config;
  using KernelStateBase::state_bucket;
  using KernelStateBase::current_thread;
  using KernelStateBase::last_completion;
  using KernelInvariantsBase::check_invariants;
  using KernelInvariantsBase::for_each_io_translation;
  using KernelInvariantsBase::for_each_translation;
  using KernelMemBase::MemStep;
  using KernelMemBase::RegionStep;
  using KernelMemBase::RegionStepDone;
  using KernelMemBase::help_mem_op;
  using KernelMemBase::help_region_op;
  using KernelMemBase::start_mem_break_op;
  using KernelMemBase::start_mem_clone_op;
  using KernelMemBase::start_region_install_op;
  using KernelMemBase::step_mem_op;
  using KernelMemBase::step_region_op;

  Kernel(const Kernel&) = delete("Kernel owns live arenas and cannot be copied");
  Kernel& operator=(const Kernel&) = delete("Kernel owns live arenas and cannot be copied");
  Kernel(Kernel&&) noexcept = default;
  Kernel& operator=(Kernel&&) noexcept = default;

  /// Swift `SimMachine.clone`'s kernel half: this kernel over `arenas`, which hold copies of
  /// this kernel's slots (host model checker).
  /// Model-checker state equality. A running thread's completion has been delivered and is not
  /// state; `state_equals_with` lets a harness that tracks delivery say which others are not.
  bool state_equals(const Kernel& o) const noexcept {
    return state_equals_impl(o, [&](usize i) noexcept {
      for (const auto& c : current_) {
        if (c && c->idx.index() == i) return true;
      }
      return false;
    });
  }
  template <typename IgnoreCompletion>
  bool state_equals_with(const Kernel& o, IgnoreCompletion ignore_completion) const noexcept {
    return state_equals_impl(o, ignore_completion);
  }

  Kernel clone_onto(KernelArenas&& arenas) const noexcept {
    Kernel k{config_, qstd::move(arenas)};
    k.copy_scalars_from(*this);
    return k;
  }

  template <HwDevice H>
  static qstd::Expected<BootResult, SyscallError> boot(
      H& hw, BootConfig config, KernelArenas&& arenas) noexcept;

  // -------------------------------------------------------------------------
  // Single-entry Kernel dispatch
  // -------------------------------------------------------------------------
  template <HwDevice H>
  Exit entry(H& hw, CpuId cpu, Entry event) noexcept {
    // A halt (DEBUG_OP 1) is sticky: every later entry reports it again (Swift `Kernel.entry`).
    if (halted_) return ExitHalt{*halted_};
    if (cpu.index() >= config_.cpus) {
      return ExitIdle{};
    }
    stats_cpu_ = cpu;
    CpuStats& stats = cpu_stats_[cpu.index()];
    ++stats.entries;
    now_ = hw.now();
    account_running(cpu);
    replenish_budgets();
    sweep_draining_frames(hw);
    sweep_draining_loans(hw);
    const auto entry_tid = current_[cpu.index()];
    qstd::Array<u64, kAllocFailIds> fail_before{};
    if (trace_started_ != 0) alloc_fail_counts(fail_before);

    qstd::visit(
        qstd::Overloaded{
            [&](const EntrySyscall& sc) noexcept {
              ++stats.syscalls;
              handle_syscall(hw, cpu, sc.number, sc.args);
            },
            [&](const EntryTimer&) noexcept {
              ++stats.timer_irqs;
              trace_emit(trace_event::kIrqTimer, qstd::nullopt, 0u, now_.ns);
              process_expired_deadlines(hw);
              expire_lease_grace_deadlines(hw);
              advance_severing_leases(hw);
            },
            [&](const EntryCrossCpu&) noexcept {
              ++stats.ipis_received;
              settle_stop(cpu, entry_tid);
            },
            [&](const EntryFault& f) noexcept {
              ++stats.faults;
              if (auto cur = current_[cpu.index()]) {
                handle_thread_fault(hw, cpu, *cur, f.info);
              }
            },
            [&](const EntryLine& l) noexcept {
              ++stats.line_irqs;
              handle_line_entry(hw, l.line);
            },
            [&](const EntryIoFault&) noexcept { handle_io_fault_entry(hw, cpu); },
        },
        event);

    // A halt raised by this entry returns before teardown or stop settlement (Swift order).
    if (halted_) {
      hw.set_timer(cpu, qstd::nullopt);
      return ExitHalt{*halted_};
    }

    if (lease_rights_lost_) react_to_lost_lease_rights(hw);
    if (unreachable_check_) reap_unreachable_waitables(hw);
    advance_dying_domains(hw);
    tc_sweep();
    if (trace_started_ != 0) {
      qstd::Array<u64, kAllocFailIds> fail_after{};
      alloc_fail_counts(fail_after);
      for (u32 id = 0; id < kAllocFailIds; ++id) {
        for (u64 n = fail_before[id]; n < fail_after[id]; ++n) {
          // The arena id (KSTATS numbering, 26 = the frame table) and the domain it was charged to.
          const auto cur = current_[cpu.index()] ? current_[cpu.index()] : entry_tid;
          const auto* ct = cur ? arenas_.threads.get_idx(cur->idx) : nullptr;
          trace_emit(trace_event::kAllocFail, ct ? qstd::Optional<SlotIdx<DomainTag>>{ct->domain.idx} : qstd::nullopt,
                     cur ? cur->object_id() : 0u, id, ct ? ct->domain.object_id() : 0u);
        }
      }
    }
    flush_trace_notifications(hw);
    settle_stop(cpu, entry_tid);
    park_unbound(cpu);
    settle_suspend_waiters();
    // After the settles (Swift 339fd33): a suspend waiter they just woke may be on a spent
    // budget, and must be throttled before schedule_cpu can pick it.
    throttle_exhausted(cpu);

    Exit ex = schedule_cpu(hw, cpu);
    // Events emitted since the flush above (a dispatch, an allocation failure) are announced now;
    // a waiter that wakes may take this CPU.
    if (flush_trace_notifications(hw)) ex = schedule_cpu(hw, cpu);
    // This entry answers any kick to this CPU; a thread that must stop here kicks it again.
    kick_[cpu.index()] = false;
    if (auto cur = current_[cpu.index()]) {
      if (auto t = arenas_.threads.get(*cur)) {
        if (const auto* act = (*t)->lifecycle.get_if<ThreadActive>(); act && act->stop.holds<StopStopping>()) {
          kick_cpu(hw, cpu);
        }
      }
    }
    kick_others(hw, cpu);
    arm_cpu_timer(hw, cpu);
    return ex;
  }



 private:
  /// C++ deviation: a lease handle moved with a narrower mask counts as closing what it lost.
  template <HwDevice H>
  void react_to_lost_lease_rights(H& hw) noexcept {
    lease_rights_lost_ = false;
    for (usize i = 0; i < arenas_.leases.high_water(); ++i) {
      const auto idx = *SlotIdx<LeaseTag>::from_raw(static_cast<u32>(i));
      auto* l = arenas_.leases.get_idx_mut(idx);
      if (l == nullptr || l->rights_lost == LeaseRights::empty()) continue;
      const LeaseRights lost = l->rights_lost;
      l->rights_lost = LeaseRights::empty();
      if (auto lid = arenas_.leases.gen_id(idx)) on_lease_handle_closed(hw, *lid, lost);
    }
  }

  explicit Kernel(BootConfig cfg, KernelArenas&& arenas) noexcept
      : KernelInvariantsBase(cfg, qstd::move(arenas)) {}

  // -------------------------------------------------------------------------
  // Syscall Dispatcher
  // -------------------------------------------------------------------------
  // DomainPolicy enforcement around one syscall: `DenyAndKill` rules (flagged by policy_denies)
  // and `bad_handle == Kill` (any BAD_HANDLE syscall or batch-item status) tear down the
  // calling domain once the call has completed. `bad_handle` uses the policy in force when the
  // call started.
  template <HwDevice H>
  void handle_syscall(H& hw, CpuId cpu, u32 number, const qstd::Array<u64, 6>& args) noexcept {
    policy_kill_.reset();
    bad_handle_seen_ = false;
    qstd::Optional<SlotIdx<DomainTag>> caller{};
    bool kill_on_bad_handle = false;
    if (auto cur = current_[cpu.index()]) {
      if (auto t = arenas_.threads.get(*cur)) {
        caller = (*t)->domain.idx;
        if (const auto* d = arenas_.domains.get_idx((*t)->domain.idx)) {
          kill_on_bad_handle = d->policy.bad_handle == BadHandleAction::Kill;
        }
      }
    }

    const auto sc_tid = current_[cpu.index()];
    if (sc_tid) trace_emit_thread(trace_event::kSyscallEnter, *sc_tid, number, args[0], args[1]);
    dispatch_syscall(hw, cpu, number, args);
    // EXIT is recorded when the call completed in this entry; one that blocked is complete later.
    if (sc_tid && current_[cpu.index()] == sc_tid) {
      if (const auto* t = arenas_.threads.get_idx(sc_tid->idx)) {
        trace_emit_thread(trace_event::kSyscallExit, *sc_tid, number,
                          static_cast<u64>(t->last_completion.status), t->last_completion.r0);
      }
    }

    if (caller && bad_handle_seen_) {
      if (auto* d = arenas_.domains.get_idx_mut(*caller)) ++d->stats.bad_handle_events;
    }
    if (caller && bad_handle_seen_ && kill_on_bad_handle) {
      begin_domain_teardown(hw, *caller, make_death(DeathCause::BadHandleKill));
    }
    if (policy_kill_) {
      begin_domain_teardown(hw, *policy_kill_, make_death(DeathCause::PolicyKill, policy_kill_byte_));
    }
    policy_kill_.reset();
    bad_handle_seen_ = false;
  }

  template <HwDevice H>
  void dispatch_syscall(H& hw, CpuId cpu, u32 number, const qstd::Array<u64, 6>& args) noexcept {
    auto cur_opt = current_[cpu.index()];
    if (!cur_opt) return;
    const GenId<ThreadTag> tid = *cur_opt;
    auto t_res = arenas_.threads.get(tid);
    if (!t_res) return;
    const GenId<DomainTag> dom = (*t_res)->domain;

    auto set_comp = [&](Completion c) noexcept {
      note_status(c.status);
      if (auto* t = arenas_.threads.get_idx_mut(tid.idx)) {
        t->last_completion = c;
      }
    };

    auto decoded = abi::decode(number, args);
    if (!decoded) {
      set_comp(Completion{decoded.error().status(), 0, 0, 0});
      return;
    }

    auto ok = [&](u64 r0 = 0, u64 r1 = 0, u64 r2 = 0) noexcept {
      set_comp(Completion{Status::Ok, r0, r1, r2});
    };
    auto err = [&](SyscallError e) noexcept {
      set_comp(Completion{e.status(), 0, 0, 0});
    };

    if (decoded->holds<req::TimeNow>()) {
      ok(now_.ns);
      return;
    }
    if (const auto* r = decoded->get_if<req::DebugOp>()) {
      if (r->op == 0) {
        trace_emit(trace_event::kMarkMark, dom.idx, tid.object_id(), r->a, r->b);
        hw.debug_mark(r->a, r->b);
        ok();
      } else if (r->op == 1) {
        if (dom != root_domain_) {
          err(ValidationError::Unsupported);
          return;
        }
        halted_ = static_cast<u8>(r->a & 0xFFu);
        ok();
      } else {
        err(ValidationError::InvalidOpcode);
      }
      return;
    }
    if (dispatch_mem_syscall(hw, dom, set_comp, *decoded)) return;
    if (dispatch_ipc_syscall(hw, cpu, tid, dom, set_comp, *decoded)) return;
    if (dispatch_hw_syscall(hw, dom, set_comp, *decoded)) return;
    if (dispatch_lifecycle_syscall(hw, cpu, tid, dom, set_comp, *decoded)) return;
    err(ValidationError::Unsupported);
  }
};

static_assert(sizeof(Kernel) == sizeof(KernelStateBase),
              "Subsystem partition bases must add zero memory overhead");

struct Kernel::BootResult {
  Kernel kernel;
  BootHandles handles;
};

template <HwDevice H>
qstd::Expected<Kernel::BootResult, SyscallError> Kernel::boot(
    H& hw, BootConfig config, KernelArenas&& arenas) noexcept {
  // BootConfig validation, in the reference kernel's order (Swift `BootConfig.validate`):
  // address zero (the first granule) is never user-mappable, the range stays below the limit,
  // is granule-aligned, holds the first thread's pc and sp, and the CPU count is in range.
  const u64 gran = granule_bytes(config.granule);
  const u64 ubase = config.user.base.raw;
  const u64 uend = config.user.end().raw;
  if (config.user_va_limit == 0 || config.user_va_limit > kUserVaLimit || ubase < gran ||
      uend > config.user_va_limit) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  if (ubase % gran != 0 || uend % gran != 0) {
    return qstd::Unexpected{SyscallError{ValidationError::UnalignedAddress}};
  }
  const auto in_user = [&](u64 a) noexcept { return a >= ubase && a < uend; };
  if (!in_user(config.init_pc.raw()) || !in_user(config.init_sp.raw())) {
    return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
  }
  if (config.cpus == 0 || config.cpus > kMaxCpus) {
    return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
  }
  Kernel k(config, qstd::move(arenas));
  k.now_ = hw.now();
  for (auto& rs : k.run_since_) rs = k.now_;

  // 1. Root domain (unlimited quota, root policy)
  auto root_dom_res = k.arenas_.domains.alloc(DomainRecord{});
  if (!root_dom_res) return qstd::Unexpected{SyscallError{root_dom_res.error()}};
  const GenId<DomainTag> root_dom = *root_dom_res;
  k.root_domain_ = root_dom;

  if (auto sp = hw.space_create(root_dom.idx); !sp) {
    return qstd::Unexpected{SyscallError{sp.error()}};
  }

  // Slot 0 = SELF handle
  auto self_h = k.cap_insert(root_dom.idx, DomainCap{root_dom, DomainRights::all()});
  if (!self_h) return qstd::Unexpected{self_h.error()};

  // 2. Root virtual region covering config.user
  auto root_reg_res = k.arenas_.regions.alloc(RegionRecord{
      .owner = root_dom,
      .parent = qstd::nullopt,
      .range = config.user,
      .ceiling = ProtSet::all(),
      .entries = qstd::nullopt,
      .link = RangeLink::empty(),
      .depth = 0u,
  });
  if (!root_reg_res) return qstd::Unexpected{SyscallError{root_reg_res.error()}};
  if (auto* d = k.arenas_.domains.get_idx_mut(root_dom.idx)) {
    d->root_region = root_reg_res->idx;
  }
  // Like the Swift reference, init cannot destroy its root region or root SchedContext.
  auto root_reg_h = k.cap_insert(
      root_dom.idx, RegionCap{*root_reg_res, RegionRights::all().without(RegionRight::Destroy)});
  if (!root_reg_h) return qstd::Unexpected{root_reg_h.error()};

  // 3. Root SchedContext (default fixed priority 31, unlimited)
  auto root_sched_res = k.arenas_.scheds.alloc(SchedRecord{
      .owner = root_dom,
      .priority = FixedPriority::default_priority(),
  });
  if (!root_sched_res) return qstd::Unexpected{SyscallError{root_sched_res.error()}};
  k.link_owned(k.arenas_.scheds, &OwnedHeads::scheds, root_dom.idx, root_sched_res->idx);
  auto root_sched_h = k.cap_insert(
      root_dom.idx, SchedCap{*root_sched_res, SchedRights::all().without(SchedRight::Destroy)});
  if (!root_sched_h) return qstd::Unexpected{root_sched_h.error()};

  // 4. Init thread on CPU 0 (with its preallocated fault slots) and its handle, before the boot
  //    lease handles (Swift root table order: self, region, sched, init thread, lease manage, hold).
  auto root_slots = k.alloc_thread_fault_slots(root_dom);
  if (!root_slots) return qstd::Unexpected{SyscallError{root_slots.error()}};
  auto thr_res = k.arenas_.threads.alloc(ThreadRecord{
      .domain = root_dom,
      .placement = PlacementFloating{CpuId::boot()},
      .lifecycle = ThreadActive{
          .sched = root_sched_res->idx,
          .exec = ExecRunning{CpuId::boot(), true},
          .arrival = k.now_,
      },
      .rq = RqLink::none(),
      .last_completion = Completion{},
      .fault_slot = root_slots->fault,
      .fault_call_slot = root_slots->call,
      .stats = ThreadStats{0, k.now_.ns, 1},  // the boot thread starts running at boot
  });
  if (!thr_res) return qstd::Unexpected{SyscallError{thr_res.error()}};
  k.link_owned(k.arenas_.threads, &OwnedHeads::threads, root_dom.idx, thr_res->idx);
  if (auto* d = k.arenas_.domains.get_idx_mut(root_dom.idx)) {
    ++d->live_threads;
  }
  auto init_thread_h = k.cap_insert(root_dom.idx, ThreadCap{*thr_res, ThreadRights::all()});
  if (!init_thread_h) return qstd::Unexpected{init_thread_h.error()};

  // 5. Boot hardware lease (Swift `createBootLease`): held, with a manage handle
  //    (copy|manage|watch) and a hold handle (every right but manage).
  LeaseRecord root_lease_rec{
      .parent = qstd::nullopt,
      .owner = root_dom,
      .state = LeaseState::Held,
  };
  root_lease_rec.mmio_ranges[0] =
      config.pci_mmio0.value_or(*PhysRange::create(PhysAddr{0x1000'0000ull}, 0x0100'0000ull));
  if (config.pci_mmio1) root_lease_rec.mmio_ranges[1] = *config.pci_mmio1;
  root_lease_rec.rid_range = RidRange{0u, 0xFFFFu};
  root_lease_rec.sid_range = SidRange{kAnySmmu, 0u, 0xFFFFu};
  root_lease_rec.bus_range = BusRange{0u, 0xFFu};
  root_lease_rec.port_ranges[0] = PortRange{0x0100u, 0x03FFu};
  root_lease_rec.wire_range = config.pci_wire_range.value_or(WireRange{0u, 63u});
  root_lease_rec.msi_budget = 32u;
  root_lease_rec.object_quota = 64u;
  root_lease_rec.grantable = LeaseRights::all();
  auto root_lease_res = k.arenas_.leases.alloc(root_lease_rec);
  if (!root_lease_res) return qstd::Unexpected{SyscallError{root_lease_res.error()}};
  auto root_lease_h = k.cap_insert(
      root_dom.idx, LeaseCap{*root_lease_res, LeaseRights(LeaseRight::Copy) |
                                                  LeaseRights(LeaseRight::Manage) |
                                                  LeaseRights(LeaseRight::Watch)});
  if (!root_lease_h) return qstd::Unexpected{root_lease_h.error()};
  auto lease_hold_h = k.cap_insert(
      root_dom.idx, LeaseCap{*root_lease_res, LeaseRights::all().without(LeaseRight::Manage)});
  if (!lease_hold_h) return qstd::Unexpected{lease_hold_h.error()};

  // 5b. Optional K8 board hardware lease (non-overlapping platform MMIO, e.g. early UART)
  qstd::Optional<HandleId> board_manage_h{};
  qstd::Optional<HandleId> board_hold_h{};
  if (config.board_mmio0 || config.board_mmio1) {
    LeaseRecord board_lease_rec{
        .parent = qstd::nullopt,
        .owner = root_dom,
        .state = LeaseState::Held,
    };
    if (config.board_mmio0) board_lease_rec.mmio_ranges[0] = *config.board_mmio0;
    if (config.board_mmio1) board_lease_rec.mmio_ranges[1] = *config.board_mmio1;
    if (config.board_mmio1 && config.board_mmio1_read_only) board_lease_rec.mmio_ro = 1u << 1u;
    board_lease_rec.object_quota = 16u;
    board_lease_rec.grantable = LeaseRights::all();
    auto board_lease_res = k.arenas_.leases.alloc(board_lease_rec);
    if (!board_lease_res) return qstd::Unexpected{SyscallError{board_lease_res.error()}};
    auto bm = k.cap_insert(
        root_dom.idx, LeaseCap{*board_lease_res, LeaseRights(LeaseRight::Copy) |
                                                     LeaseRights(LeaseRight::Manage) |
                                                     LeaseRights(LeaseRight::Watch)});
    if (!bm) return qstd::Unexpected{bm.error()};
    auto bh = k.cap_insert(
        root_dom.idx, LeaseCap{*board_lease_res, LeaseRights::all().without(LeaseRight::Manage)});
    if (!bh) return qstd::Unexpected{bh.error()};
    board_manage_h = *bm;
    board_hold_h = *bh;
  }

  // 6. Install read-only BootInfo page
  BootInfo info = BootInfo::empty();
  info.granule = static_cast<u32>(granule_bytes(config.granule));
  info.cpus = config.cpus;
  info.user_lo = config.user.base.raw;
  info.user_hi = config.user.end().raw;
  info.self_domain = self_h->raw();
  info.root_region = root_reg_h->raw();
  info.root_sched = root_sched_h->raw();
  // Swift `BootInfo`: the boot lease's handles, MMIO ranges, RID and bus ranges and flags.
  info.pci.manage = root_lease_h->raw();
  info.pci.hold = lease_hold_h->raw();
  for (usize i = 0; i < 4; ++i) {
    if (const auto& r = root_lease_rec.mmio_ranges[i]) {
      info.pci.mmio_base[i] = r->base.raw;
      info.pci.mmio_len[i] = r->len();
    }
  }
  if ((config.board_mmio0 || config.board_mmio1) && board_manage_h && board_hold_h) {
    info.board.manage = board_manage_h->raw();
    info.board.hold = board_hold_h->raw();
    if (config.board_mmio0) {
      info.board.mmio_base[0] = config.board_mmio0->base.raw;
      info.board.mmio_len[0] = config.board_mmio0->len();
    }
    if (config.board_mmio1) {
      info.board.mmio_base[1] = config.board_mmio1->base.raw;
      info.board.mmio_len[1] = config.board_mmio1->len();
    }
  }
  info.root_image = config.root_image_va;
  info.root_image_len = config.root_image_len;
  info.pci_rid_lo = root_lease_rec.rid_range->lo;
  info.pci_rid_hi = root_lease_rec.rid_range->hi;
  info.pci_bus_lo = static_cast<u8>(root_lease_rec.bus_range->lo);
  info.pci_bus_hi = static_cast<u8>(root_lease_rec.bus_range->hi);
  if (root_lease_rec.msi_budget > 0u) info.pci_flags |= BootInfo::kPciMsi;
  if (hw.io_caps().confines) info.pci_flags |= BootInfo::kPciMastersConfined;
  if (root_lease_rec.wire_range) info.pci_flags |= BootInfo::kPciWired;

  auto boot_mem_h = k.sys_mem_create(hw, root_dom, kNonZeroU32Min, PageProt::ReadWrite,
                                     CoherenceClass::Cached, qstd::nullopt);
  if (!boot_mem_h) return qstd::Unexpected{boot_mem_h.error()};

  auto boot_va = k.sys_region_map_one(hw, root_dom, *root_reg_h, *boot_mem_h, MemPage{0},
                                      qstd::nullopt, kNonZeroU32Min, PageProt::ReadWrite);
  if (!boot_va) return qstd::Unexpected{boot_va.error()};
  auto boot_ptr = UserPtr::from_raw(boot_va->raw);
  if (!boot_ptr) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};

  const auto info_bytes = info.to_bytes();
  if (auto w = hw.write_user(root_dom.idx, *boot_ptr, info_bytes); !w) {
    return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
  }
  if (auto p = k.sys_region_protect_one(hw, root_dom, *root_reg_h, *boot_va, kNonZeroU32Min,
                                        PageProt::ReadOnly);
      !p) {
    return qstd::Unexpected{p.error()};
  }
  // Lock BootInfo memory ceiling to ReadOnly and close handle
  if (auto cap = k.cap_lookup(root_dom.idx, *boot_mem_h); cap && cap->template holds<MemoryCap>()) {
    const auto mid = cap->template get<MemoryCap>().id;
    if (auto* m = k.arenas_.memories.get_idx_mut(mid.idx)) {
      m->max_prot = PageProt::ReadOnly;
    }
    for (usize i = 0; i < k.arenas_.mappings.high_water(); ++i) {
      auto idx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      if (auto* mr = k.arenas_.mappings.get_idx_mut(idx); mr != nullptr) {
        if (const auto* mb = mr->backing.get_if<MapBackingMemory>(); mb != nullptr && mb->memory == mid.idx) {
          mr->max_ceiling = ProtSet::read();
        }
      }
    }
  }
  if (auto cl = k.sys_cap_close_one(hw, root_dom.idx, *boot_mem_h); !cl) {
    return qstd::Unexpected{cl.error()};
  }

  hw.thread_init(thr_res->idx, config.init_pc, config.init_sp, boot_ptr->raw());
  k.current_[0] = *thr_res;

  BootHandles handles{
      .self_domain = *self_h,
      .root_region = *root_reg_h,
      .root_sched = *root_sched_h,
      .init_thread = *init_thread_h,
      .root_lease = *root_lease_h,
      .lease_hold = *lease_hold_h,
      .boot_info_va = *boot_ptr,
      .root_thread = *thr_res,
  };
  return BootResult{qstd::move(k), handles};
}

}  // namespace quark::core

