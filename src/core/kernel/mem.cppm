// SPDX-License-Identifier: BSD-2-Clause
export module quark.core:kernel_mem;

import quark.std;
import quark.abi;
import :arena;
import :hw;
import :cap;
import :frames;
import :range_tree;
import :records;
import :kernel_state;

export namespace quark::core {

class KernelMemBase : protected KernelStateBase {
 protected:
  using KernelStateBase::KernelStateBase;

  // -------------------------------------------------------------------------
  // Memory page table helpers
  // -------------------------------------------------------------------------
  qstd::Optional<SlotIdx<FrameTag>> mem_get_frame(SlotIdx<MemoryTag> mem_idx, u32 page) const noexcept {
    auto e = mem_get_entry(mem_idx, page);
    return e ? e->frame : qstd::nullopt;
  }

  qstd::Optional<PageEntry> mem_get_entry(SlotIdx<MemoryTag> mem_idx, u32 page) const noexcept {
    const auto* m = arenas_.memories.get_idx(mem_idx);
    if (m == nullptr || page >= m->page_count.raw()) return qstd::nullopt;
    auto cur = m->pages_head;
    u32 chunk_num = page / static_cast<u32>(kPageChunkEntries);
    const usize offset = static_cast<usize>(page % static_cast<u32>(kPageChunkEntries));
    while (chunk_num > 0 && cur) {
      const auto* c = arenas_.page_chunks.get_idx(*cur);
      if (c == nullptr) return qstd::nullopt;
      cur = c->next;
      --chunk_num;
    }
    if (!cur) return qstd::nullopt;
    const auto* c = arenas_.page_chunks.get_idx(*cur);
    if (c == nullptr) return qstd::nullopt;
    return c->entries[offset];
  }

  PageEntry* mem_entry_mut(SlotIdx<MemoryTag> mem_idx, u32 page) noexcept {
    const auto* m = arenas_.memories.get_idx(mem_idx);
    if (m == nullptr || page >= m->page_count.raw()) return nullptr;
    auto cur = m->pages_head;
    for (u32 n = page / static_cast<u32>(kPageChunkEntries); n > 0 && cur; --n) {
      const auto* c = arenas_.page_chunks.get_idx(*cur);
      if (c == nullptr) return nullptr;
      cur = c->next;
    }
    if (!cur) return nullptr;
    auto* c = arenas_.page_chunks.get_idx_mut(*cur);
    return c == nullptr ? nullptr : &c->entries[page % static_cast<u32>(kPageChunkEntries)];
  }

  // Swift `tryHandleCowWriteFault` / `DMA_ATTACH`'s break: a CoW page gets a private copy (no
  // charge: the clone paid for every page). Every mapping of the page moves to the copy, and the
  // old frame's share is dropped only after their shootdown (Swift bd9095f `reinstallPage`).
  // False if the page is not CoW or no frame is free.
  template <HwDevice H>
  bool break_cow_page(H& hw, SlotIdx<MemoryTag> mem_idx, u32 page) noexcept {
    auto* entry = mem_entry_mut(mem_idx, page);
    if (entry == nullptr || !entry->cow || !entry->frame) return false;
    const auto* mem = arenas_.memories.get_idx(mem_idx);
    if (mem == nullptr) return false;
    const CoherenceClass coh = mem->coherence;
    const SlotIdx<FrameTag> old_frame = *entry->frame;
    auto new_frame = arenas_.frames.alloc();
    if (!new_frame) return false;
    hw.copy(arenas_.frames.phys_of(old_frame), arenas_.frames.phys_of(*new_frame));
    *entry = PageEntry{*new_frame, false};

    const u64 gran = granule_bytes(config_.granule);
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      auto midx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      const auto* mr = arenas_.mappings.get_idx(midx);
      if (mr == nullptr) continue;
      const auto* mb = mr->backing.template get_if<MapBackingMemory>();
      if (mb == nullptr || mb->memory != mem_idx) continue;
      const u32 n = static_cast<u32>(mr->va_range.len() / gran);
      if (page < mb->page_offset.raw || page >= mb->page_offset.raw + n) continue;
      const auto* reg = arenas_.regions.get_idx(mr->region);
      if (reg == nullptr) continue;
      const SlotIdx<DomainTag> space = reg->owner.idx;
      const Va va{mr->va_range.base.raw + static_cast<u64>(page - mb->page_offset.raw) * gran};
      if (mr->prot != PageProt::None) {
        hw.unmap(space, va);
        (void)hw.map(space, va, arenas_.frames.phys_of(*new_frame), mr->prot, coh);
      }
      const FlushEpoch ep = flush_counted(hw, space);
      note_frame_flush(hw, old_frame, ep);
      arenas_.frames.dec_map_ref(old_frame, flush_done_fn(hw));
      (void)arenas_.frames.inc_map_ref(*new_frame);
    }
    arenas_.frames.dec_sharer(old_frame, flush_done_fn(hw));
    return true;
  }

  // Swift `handleThreadFault`'s CoW check: a write to a read-write memory mapping of a CoW page.
  template <HwDevice H>
  bool try_handle_cow_write_fault(H& hw, SlotIdx<DomainTag> dom_idx, u64 addr) noexcept {
    const u64 gran = granule_bytes(config_.granule);
    const u64 page_va = addr & ~(gran - 1u);
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      auto midx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      const auto* mr = arenas_.mappings.get_idx(midx);
      if (mr == nullptr) continue;
      const auto* reg = arenas_.regions.get_idx(mr->region);
      if (reg == nullptr || reg->owner.idx != dom_idx) continue;
      if (page_va < mr->va_range.base.raw || page_va >= mr->va_range.base.raw + mr->va_range.len()) continue;
      const auto* mb = mr->backing.template get_if<MapBackingMemory>();
      if (mb == nullptr || mr->prot != PageProt::ReadWrite) continue;
      const u32 page = mb->page_offset.raw + static_cast<u32>((page_va - mr->va_range.base.raw) / gran);
      const bool broke = break_cow_page(hw, mb->memory, page);
      if (broke) trace_emit_current(trace_event::kMemoryCowBreak, page_va);
      return broke;
    }
    return false;
  }

  template <HwDevice H>
  void release_memory_if_unreferenced(
      const H& hw, SlotIdx<MemoryTag> mem_idx) noexcept {
    const auto* m = arenas_.memories.get_idx(mem_idx);
    if (m == nullptr || m->handle_refs > 0 || m->map_refs > 0 || m->dma_loans > 0) return;
    free_memory_record(hw, mem_idx);
  }

  /// Frees a memory's frames, chunks and record and refunds its owner (Swift `freeMemoryFrames`
  /// + release + refunds). The caller has checked it is unreferenced, or that its remaining
  /// handles are revoked (domain teardown).
  template <HwDevice H>
  void free_memory_record(const H& hw, SlotIdx<MemoryTag> mem_idx) noexcept {
    auto* m = arenas_.memories.get_idx_mut(mem_idx);
    if (m == nullptr) return;
    const SlotIdx<DomainTag> owner = m->owner;
    const u32 pages = m->page_count.raw();
    auto cur = m->pages_head;
    while (cur) {
      const SlotIdx<PageChunkTag> cid = *cur;
      qstd::Optional<SlotIdx<PageChunkTag>> next{};
      if (const auto* chunk = arenas_.page_chunks.get_idx(cid)) {
        next = chunk->next;
        for (usize i = 0; i < kPageChunkEntries; ++i) {
          if (chunk->entries[i].frame) {
            arenas_.frames.dec_sharer(*chunk->entries[i].frame, flush_done_fn(hw));
          }
        }
      }
      arenas_.page_chunks.release(cid);
      cur = next;
    }
    unlink_owned(arenas_.memories, &OwnedHeads::memories, owner, mem_idx);
    arenas_.memories.release(mem_idx);
    refund_frames(owner, pages);
    refund_objects(owner, 1u);
    try_reap_dead_domain(owner);
  }

  void release_window_if_unreferenced(SlotIdx<WindowTag> widx) noexcept {
    const auto* w = arenas_.windows.get_idx(widx);
    if (w == nullptr || w->handle_refs > 0 || w->map_refs > 0) return;
    const SlotIdx<LeaseTag> lease = w->lease;
    arenas_.windows.release(widx);
    // L3: a window charges its lease, not the domain.
    if (auto* l = arenas_.leases.get_idx_mut(lease); l && l->objects_used > 0) --l->objects_used;
  }



  template <HwDevice H>
  qstd::Expected<HandleId, SyscallError> sys_mem_create(
      H& hw,
      GenId<DomainTag> dom,
      NonZeroU32 pages,
      PageProt prot,
      CoherenceClass coh,
      qstd::Optional<HandleId> target) noexcept {
    GenId<DomainTag> owner_dom = dom;
    if (target) {
      auto resolved = resolve_domain(dom.idx, *target, DomainRights(DomainRight::Install));
      if (!resolved) return qstd::Unexpected{resolved.error()};
      owner_dom = resolved->id;
    }
    sweep_draining_frames(hw);
    if (auto f = charge_frames(owner_dom.idx, pages.raw()); !f) return qstd::Unexpected{f.error()};
    if (auto c = charge_objects(owner_dom.idx, 1u); !c) {
      refund_frames(owner_dom.idx, pages.raw());
      return qstd::Unexpected{c.error()};
    }

    const u64 num_chunks =
        (static_cast<u64>(pages.raw()) + static_cast<u64>(kPageChunkEntries) - 1u) /
        static_cast<u64>(kPageChunkEntries);
    const usize avail_chunks = arenas_.page_chunks.capacity() - arenas_.page_chunks.live_count();
    if (pages.raw() > arenas_.frames.free_count() || num_chunks > static_cast<u64>(avail_chunks)) {
      refund_frames(owner_dom.idx, pages.raw());
      refund_objects(owner_dom.idx, 1u);
      return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
    }

    qstd::Optional<SlotIdx<PageChunkTag>> head{};
    qstd::Optional<SlotIdx<PageChunkTag>> tail{};
    u32 remaining = pages.raw();

    auto rollback_chunks = [&]() noexcept {
      auto cur = head;
      while (cur) {
        const SlotIdx<PageChunkTag> cid = *cur;
        qstd::Optional<SlotIdx<PageChunkTag>> next{};
        if (const auto* chunk = arenas_.page_chunks.get_idx(cid)) {
          next = chunk->next;
          for (usize i = 0; i < kPageChunkEntries; ++i) {
            if (chunk->entries[i].frame) {
              arenas_.frames.dec_sharer(*chunk->entries[i].frame);
            }
          }
        }
        arenas_.page_chunks.release(cid);
        cur = next;
      }
      refund_frames(owner_dom.idx, pages.raw());
      refund_objects(owner_dom.idx, 1u);
    };

    for (u64 ci = 0; ci < num_chunks; ++ci) {
      PageChunkRecord chunk{};
      const u32 take = qstd::min_val(remaining, static_cast<u32>(kPageChunkEntries));
      for (u32 pi = 0; pi < take; ++pi) {
        auto frame = arenas_.frames.alloc();
        if (!frame) {
          for (u32 k = 0; k < pi; ++k) {
            if (chunk.entries[k].frame) arenas_.frames.dec_sharer(*chunk.entries[k].frame);
          }
          rollback_chunks();
          return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
        }
        hw.zero(arenas_.frames.phys_of(*frame));
        chunk.entries[pi] = PageEntry{*frame, false};
      }
      auto cid = arenas_.page_chunks.alloc(chunk);
      if (!cid) {
        for (u32 k = 0; k < take; ++k) {
          if (chunk.entries[k].frame) arenas_.frames.dec_sharer(*chunk.entries[k].frame);
        }
        rollback_chunks();
        return qstd::Unexpected{SyscallError{cid.error()}};
      }
      if (tail) {
        if (auto* t = arenas_.page_chunks.get_idx_mut(*tail)) t->next = cid->idx;
      } else {
        head = cid->idx;
      }
      tail = cid->idx;
      remaining -= take;
    }

    auto mid = arenas_.memories.alloc(MemoryRecord{
        .owner = owner_dom.idx,
        .page_count = pages,
        .max_prot = prot,
        .coherence = coh,
        .pages_head = head,
        .handle_refs = 0,
        .map_refs = 0,
        .dma_loans = 0,
    });
    if (!mid) {
      rollback_chunks();
      return qstd::Unexpected{SyscallError{mid.error()}};
    }
    link_owned(arenas_.memories, &OwnedHeads::memories, owner_dom.idx, mid->idx);
    auto h = cap_insert(dom.idx, MemoryCap{*mid, memory_rights_for(prot)});
    if (!h) {
      unlink_owned(arenas_.memories, &OwnedHeads::memories, owner_dom.idx, mid->idx);
      arenas_.memories.release(mid->idx);
      rollback_chunks();
      return qstd::Unexpected{h.error()};
    }
    return *h;
  }

  template <HwDevice H>
  qstd::Expected<HandleId, SyscallError> sys_mem_clone_cow(
      H& hw,
      GenId<DomainTag> dom,
      HandleId src_h,
      qstd::Optional<PageProt> req_prot,
      qstd::Optional<HandleId> target) noexcept {
    auto resolved = resolve_memory(dom.idx, src_h, MemoryRights(MemoryRight::Clone));
    if (!resolved) return qstd::Unexpected{resolved.error()};
    // C++ deviation: every clone needs Read, as the clone's handle can be mapped and read.
    if (!resolved->rights.contains(MemoryRight::Read)) {
      return qstd::Unexpected{SyscallError{CapError::InsufficientRights}};
    }
    GenId<DomainTag> owner_dom = dom;
    if (target) {
      auto td = resolve_domain(dom.idx, *target, DomainRights(DomainRight::Install));
      if (!td) return qstd::Unexpected{td.error()};
      owner_dom = td->id;
    }
    auto src_mem_res = arenas_.memories.get(resolved->id);
    if (!src_mem_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const MemoryRecord src = **src_mem_res;
    const PageProt out_prot = req_prot.value_or(src.max_prot);

    // W^X exec minting also requires DomainPolicy::exec_mint == Allow
    if (out_prot == PageProt::ReadExec && src.max_prot != PageProt::ReadExec) {
      const auto* d = arenas_.domains.get_idx(dom.idx);
      if (d == nullptr || policy_denies(dom.idx, d->policy.exec_mint, 0u)) {
        return qstd::Unexpected{SyscallError{PolicyError::Denied}};
      }
    }

    // Swift `sysMemCloneCow`: frames and the object are charged for every page up front; pages
    // are shared copy-on-write, except loaned pages and exec mints, which are copied.
    const bool minting_exec = out_prot == PageProt::ReadExec && src.max_prot != PageProt::ReadExec;
    if (!minting_exec && !page_prot_permitted_by(out_prot, src.max_prot)) {
      return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
    }
    const u32 npages = src.page_count.raw();
    if (auto f = charge_frames(owner_dom.idx, npages); !f) return qstd::Unexpected{f.error()};
    if (auto c = charge_objects(owner_dom.idx, 1u); !c) {
      refund_frames(owner_dom.idx, npages);
      return qstd::Unexpected{c.error()};
    }
    // Empty page chunks, then the record.
    qstd::Optional<SlotIdx<PageChunkTag>> head{};
    qstd::Optional<SlotIdx<PageChunkTag>> tail{};
    auto free_chunks = [&]() noexcept {
      auto cur = head;
      while (cur) {
        const SlotIdx<PageChunkTag> cid = *cur;
        qstd::Optional<SlotIdx<PageChunkTag>> next{};
        if (const auto* chunk = arenas_.page_chunks.get_idx(cid)) {
          next = chunk->next;
          for (usize k = 0; k < kPageChunkEntries; ++k) {
            if (chunk->entries[k].frame) arenas_.frames.dec_sharer(*chunk->entries[k].frame, flush_done_fn(hw));
          }
        }
        arenas_.page_chunks.release(cid);
        cur = next;
      }
    };
    auto fail = [&](SyscallError e) noexcept -> qstd::Expected<HandleId, SyscallError> {
      refund_frames(owner_dom.idx, npages);
      refund_objects(owner_dom.idx, 1u);
      return qstd::Unexpected{e};
    };
    const u32 nchunks = (npages + static_cast<u32>(kPageChunkEntries) - 1u) / static_cast<u32>(kPageChunkEntries);
    for (u32 ci = 0; ci < nchunks; ++ci) {
      auto cid = arenas_.page_chunks.alloc(PageChunkRecord{});
      if (!cid) { free_chunks(); return fail(SyscallError{cid.error()}); }
      if (tail) {
        if (auto* t = arenas_.page_chunks.get_idx_mut(*tail)) t->next = cid->idx;
      } else {
        head = cid->idx;
      }
      tail = cid->idx;
    }
    auto dst = arenas_.memories.alloc(MemoryRecord{
        .owner = owner_dom.idx,
        .page_count = src.page_count,
        .max_prot = out_prot,
        .coherence = src.coherence,
        .pages_head = head,
        .handle_refs = 0,
        .map_refs = 0,
        .dma_loans = 0,
    });
    if (!dst) { free_chunks(); return fail(SyscallError{dst.error()}); }
    link_owned(arenas_.memories, &OwnedHeads::memories, owner_dom.idx, dst->idx);
    auto undo = [&]() noexcept -> qstd::Expected<HandleId, SyscallError> {
      free_chunks();
      unlink_owned(arenas_.memories, &OwnedHeads::memories, owner_dom.idx, dst->idx);
      arenas_.memories.release(dst->idx);
      return fail(SyscallError{ResourceError::ArenaExhausted});
    };
    const SlotIdx<MemoryTag> src_idx = resolved->id.idx;
    for (u32 p = 0; p < npages; ++p) {
      auto* se = mem_entry_mut(src_idx, p);
      auto* de = mem_entry_mut(dst->idx, p);
      if (se == nullptr || de == nullptr || !se->frame) {
        if (minting_exec) return undo();
        continue;
      }
      const SlotIdx<FrameTag> sf = *se->frame;
      bool loaned = false;
      if (auto view = arenas_.frames.get(sf)) {
        if (const auto* fa = view->template get_if<FrameAllocated>()) loaned = fa->dma_loans > 0;
      }
      if (minting_exec || loaned) {
        auto df = arenas_.frames.alloc();
        if (!df) return undo();
        hw.copy(arenas_.frames.phys_of(sf), arenas_.frames.phys_of(*df));
        if (minting_exec) hw.sync_instructions(arenas_.frames.phys_of(*df));
        *de = PageEntry{*df, false};
        continue;
      }
      if (!arenas_.frames.inc_sharer(sf)) return undo();
      se->cow = true;
      *de = PageEntry{sf, true};
    }
    if (!minting_exec) {
      // Write-protect the source's read-write mappings and flush: only its CoW pages; a loaned
      // page was copied for the clone and stays writable (Swift bd9095f).
      const u64 gran = granule_bytes(config_.granule);
      for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
        auto midx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
        const auto* mr = arenas_.mappings.get_idx(midx);
        if (mr == nullptr || mr->prot != PageProt::ReadWrite) continue;
        const auto* mb = mr->backing.template get_if<MapBackingMemory>();
        if (mb == nullptr || mb->memory != src_idx) continue;
        const auto* reg = arenas_.regions.get_idx(mr->region);
        if (reg == nullptr) continue;
        const SlotIdx<DomainTag> space = reg->owner.idx;
        const u32 n = static_cast<u32>(mr->va_range.len() / gran);
        for (u32 k = 0; k < n; ++k) {
          auto e = mem_get_entry(src_idx, mb->page_offset.raw + k);
          if (!e || !e->cow) continue;
          hw.protect(space, Va{mr->va_range.base.raw + static_cast<u64>(k) * gran}, PageProt::ReadOnly);
        }
        (void)flush_counted(hw, space);
      }
    }
    auto h = cap_insert(dom.idx, MemoryCap{*dst, memory_rights_for(out_prot)});
    if (!h) {
      // Drops the clone's shares; the source keeps its pages marked CoW (a later write breaks
      // them as the sole sharer), as in Swift.
      release_memory_if_unreferenced(hw, dst->idx);
      return qstd::Unexpected{h.error()};
    }
    return *h;
  }

  template <HwDevice H>
  qstd::Expected<Va, SyscallError> sys_region_map_one(
      H& hw,
      GenId<DomainTag> dom,
      HandleId reg_h,
      HandleId mem_h,
      MemPage backing_page,
      qstd::Optional<RegionPage> va_page,
      NonZeroU32 pages,
      PageProt prot) noexcept {
    auto rres = resolve_region(dom.idx, reg_h, region_right_for_prot(prot));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto reg_res = arenas_.regions.get(rres->id);
    if (!reg_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const RegionRecord reg_copy = **reg_res;

    // Support MMIO device mapping when backing handle is a WindowCap
    // Swift tries the Window path first and falls back to Memory when the window does not
    // resolve with the map right `prot` needs: such a handle then fails as KIND_MISMATCH. The
    // exec check comes after the rights check.
    const WindowRights wreq = page_prot_is_writable(prot) ? WindowRights(WindowRight::MapRw)
                                                          : WindowRights(WindowRight::MapRo);
    if (auto wres = resolve_window(dom.idx, mem_h, wreq)) {
      if (page_prot_is_executable(prot)) {
        return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
      }
      auto w_ptr = arenas_.windows.get(wres->id);
      if (!w_ptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
      const WindowRecord win = **w_ptr;
      const u64 gran = granule_bytes(config_.granule);
      u64 byte_off = 0, byte_len = 0;
      if (qstd::mul_overflow(static_cast<u64>(backing_page.raw), gran, byte_off) ||
          qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      if (byte_off + byte_len > win.range.len() || byte_off + byte_len < byte_off) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      if (!reg_copy.ceiling.allows(prot)) {
        return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
      }
      KernelRangeStore rstore{&arenas_, config_.granule};
      qstd::Optional<VaRange> target_range{};
      if (va_page) {
        u64 va_off = 0;
        if (qstd::mul_overflow(va_page->raw, gran, va_off)) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        }
        auto start = reg_copy.range.base.checked_add(va_off);
        if (!start) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        target_range = VaRange::create(*start, byte_len);
        if (!target_range || !reg_copy.range.contains(*target_range)) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        }
        if (range_has_overlap(rstore, rres->id.idx, *target_range)) {
          return qstd::Unexpected{SyscallError{ValidationError::Conflict}};
        }
      } else {
        target_range = range_find_gap(rstore, rres->id.idx, byte_len);
        if (!target_range) return qstd::Unexpected{SyscallError{ValidationError::Conflict}};
      }
      if (auto c = charge_objects(reg_copy.owner.idx, 1u); !c) {
        return qstd::Unexpected{c.error()};
      }
      const DeviceAccess max_acc =
          wres->rights.contains(WindowRight::MapRw) ? DeviceAccess::ReadWrite : DeviceAccess::ReadOnly;
      const ProtSet win_ceiling =
          reg_copy.ceiling.intersect(max_acc == DeviceAccess::ReadWrite
                                         ? (ProtSet::read() | ProtSet::write())
                                         : ProtSet::read());
      auto mid_rec = arenas_.mappings.alloc(MappingRecord{
          .region = rres->id.idx,
          .va_range = *target_range,
          .link = RangeLink::empty(),
          .backing = MapBackingWindow{wres->id.idx, byte_off, max_acc},
          .prot = prot,
          .max_ceiling = win_ceiling,
      });
      if (!mid_rec) {
        refund_objects(reg_copy.owner.idx, 1u);
        return qstd::Unexpected{SyscallError{mid_rec.error()}};
      }
      const DeviceAccess dacc = page_prot_is_writable(prot) ? DeviceAccess::ReadWrite : DeviceAccess::ReadOnly;
      // `None` installs no PTE (Swift): REGION_PROTECT re-installs the pages from the window.
      for (u32 i = 0; prot != PageProt::None && i < pages.raw(); ++i) {
        const Va page_va{target_range->base.raw + static_cast<u64>(i) * gran};
        const PhysFrame pframe{PhysAddr{win.range.base.raw + byte_off + static_cast<u64>(i) * gran}};
        if (auto mr = hw.map_device(reg_copy.owner.idx, page_va, pframe, dacc); !mr) {
          for (u32 j = 0; j < i; ++j) {
            hw.unmap(reg_copy.owner.idx, Va{target_range->base.raw + static_cast<u64>(j) * gran});
          }
          if (i > 0) (void)flush_counted(hw, reg_copy.owner.idx);  // Device MMIO: no pool frames to drain
          arenas_.mappings.release(mid_rec->idx);
          refund_objects(reg_copy.owner.idx, 1u);
          return qstd::Unexpected{SyscallError{mr.error()}};
        }
      }
      range_insert_entry(rstore, rres->id.idx, RangeEntryMapping{mid_rec->idx});
      if (auto* wm = arenas_.windows.get_idx_mut(wres->id.idx)) ++wm->map_refs;
      return target_range->base;
    }

    MemoryRights req_mem = MemoryRights(MemoryRight::Read);
    if (page_prot_is_writable(prot)) req_mem = req_mem | MemoryRights(MemoryRight::Write);
    if (page_prot_is_executable(prot)) req_mem = req_mem | MemoryRights(MemoryRight::Exec);
    auto mres = resolve_memory(dom.idx, mem_h, req_mem);
    if (!mres) return qstd::Unexpected{mres.error()};
    auto mem_res = arenas_.memories.get(mres->id);
    if (!mem_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const MemoryRecord mem_copy = **mem_res;

    u32 end_pg = 0;
    if (qstd::add_overflow(backing_page.raw, pages.raw(), end_pg) ||
        end_pg > mem_copy.page_count.raw()) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    ProtSet handle_set = ProtSet::empty();
    if (mres->rights.contains(MemoryRight::Read)) handle_set = handle_set | ProtSet::read();
    if (mres->rights.contains(MemoryRight::Write)) handle_set = handle_set | ProtSet::write();
    if (mres->rights.contains(MemoryRight::Exec)) handle_set = handle_set | ProtSet::exec();
    const ProtSet max_ceiling =
        reg_copy.ceiling.intersect(handle_set).intersect(ProtSet::ceiling_of(mem_copy.max_prot));
    if (!max_ceiling.allows(prot)) {
      return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
    }

    const u64 gran = granule_bytes(config_.granule);
    u64 byte_len = 0;
    if (qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    KernelRangeStore rstore{&arenas_, config_.granule};
    qstd::Optional<VaRange> target_range{};
    if (va_page) {
      u64 byte_off = 0;
      if (qstd::mul_overflow(va_page->raw, gran, byte_off)) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      auto start = reg_copy.range.base.checked_add(byte_off);
      if (!start) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      target_range = VaRange::create(*start, byte_len);
      if (!target_range || !reg_copy.range.contains(*target_range)) {
        return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
      }
      if (range_has_overlap(rstore, rres->id.idx, *target_range)) {
        return qstd::Unexpected{SyscallError{ValidationError::Conflict}};
      }
    } else {
      target_range = range_find_gap(rstore, rres->id.idx, byte_len);
      if (!target_range) {
        return qstd::Unexpected{SyscallError{ValidationError::Conflict}};
      }
    }

    if (auto c = charge_objects(reg_copy.owner.idx, 1u); !c) {
      return qstd::Unexpected{c.error()};
    }

    auto mid_rec = arenas_.mappings.alloc(MappingRecord{
        .region = rres->id.idx,
        .va_range = *target_range,
        .link = RangeLink::empty(),
        .backing = MapBackingMemory{mres->id.idx, backing_page},
        .prot = prot,
        .max_ceiling = max_ceiling,
    });
    if (!mid_rec) {
      refund_objects(reg_copy.owner.idx, 1u);
      return qstd::Unexpected{SyscallError{mid_rec.error()}};
    }

    // Undo the first `installed` PTEs. They were live, so another CPU may already cache them:
    // flush and record the epoch on each frame before dropping its map ref.
    auto rollback_installed = [&](u32 installed) noexcept {
      if (installed == 0) return;
      for (u32 j = 0; j < installed; ++j) {
        hw.unmap(reg_copy.owner.idx, Va{target_range->base.raw + static_cast<u64>(j) * gran});
      }
      const FlushEpoch rb_ep = flush_counted(hw, reg_copy.owner.idx);
      for (u32 j = 0; j < installed; ++j) {
        if (auto pf = mem_get_frame(mres->id.idx, backing_page.raw + j)) {
          note_frame_flush(hw, *pf, rb_ep);
          arenas_.frames.dec_map_ref(*pf, flush_done_fn(hw));
        }
      }
    };

    // Install PTEs in hardware. `None` installs none (Swift), but the frames still count the
    // mapping. A CoW page is read-only in hardware so its first write faults and breaks the share.
    for (u32 i = 0; i < pages.raw(); ++i) {
      auto entry = mem_get_entry(mres->id.idx, backing_page.raw + i);
      auto frame = entry ? entry->frame : qstd::nullopt;
      if (!frame) {
        rollback_installed(i);
        arenas_.mappings.release(mid_rec->idx);
        refund_objects(reg_copy.owner.idx, 1u);
        return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
      }
      const Va page_va{target_range->base.raw + static_cast<u64>(i) * gran};
      const PageProt hw_prot = (entry->cow && prot == PageProt::ReadWrite) ? PageProt::ReadOnly : prot;
      if (auto mr = prot == PageProt::None
                        ? qstd::Expected<void, ResourceError>{}
                        : hw.map(reg_copy.owner.idx, page_va, arenas_.frames.phys_of(*frame), hw_prot,
                                 mem_copy.coherence);
          !mr) {
        rollback_installed(i);
        arenas_.mappings.release(mid_rec->idx);
        refund_objects(reg_copy.owner.idx, 1u);
        return qstd::Unexpected{SyscallError{mr.error()}};
      }
      (void)arenas_.frames.inc_map_ref(*frame);
    }

    range_insert_entry(rstore, rres->id.idx, RangeEntryMapping{mid_rec->idx});
    if (auto* m = arenas_.memories.get_idx_mut(mres->id.idx)) {
      ++m->map_refs;
    }
    return target_range->base;
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_region_protect_one(
      H& hw,
      GenId<DomainTag> dom,
      HandleId reg_h,
      Va va,
      NonZeroU32 pages,
      PageProt prot) noexcept {
    auto rres = resolve_region(dom.idx, reg_h, region_right_for_prot(prot));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto reg_res = arenas_.regions.get(rres->id);
    if (!reg_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const RegionRecord reg_copy = **reg_res;

    const u64 gran = granule_bytes(config_.granule);
    if ((va.raw & (gran - 1u)) != 0) {
      return qstd::Unexpected{SyscallError{ValidationError::UnalignedAddress}};
    }
    u64 byte_len = 0;
    if (qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    auto req_range = VaRange::create(va, byte_len);
    if (!req_range || !reg_copy.range.contains(*req_range)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    // Pass 1 (Swift `sysRegionProtectOne`): the range must be covered by mappings without holes
    // (OUT_OF_RANGE), may not overlap a subregion (INVALID), and every mapping must allow `prot`.
    KernelRangeStore rstore{&arenas_, config_.granule};
    Va covered_end = req_range->base;
    for (auto e = range_first_ending_after(rstore, rres->id.idx, va); e;
         e = range_entry_next(rstore, *e)) {
      if (auto er = rstore.entry_range(*e); er && er->base.raw >= req_range->end().raw) break;
      if (const auto* sub = e->get_if<RangeEntryRegion>()) {
        if (const auto* sr = arenas_.regions.get_idx(sub->id); sr && sr->range.overlaps(*req_range)) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        }
        continue;
      }
      const auto* mr = arenas_.mappings.get_idx(e->get<RangeEntryMapping>().id);
      if (mr == nullptr || !mr->va_range.overlaps(*req_range)) continue;
      if (mr->va_range.base.raw > covered_end.raw) {
        return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
      }
      if (!mr->max_ceiling.allows(prot)) {
        return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
      }
      if (const auto* wb = mr->backing.get_if<MapBackingWindow>()) {
        if (page_prot_is_executable(prot) ||
            (page_prot_is_writable(prot) && wb->max_access == DeviceAccess::ReadOnly) ||
            !arenas_.windows.get_idx(wb->window)) {
          return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
        }
      } else if (const auto* mb = mr->backing.get_if<MapBackingMemory>()) {
        const auto* mem = arenas_.memories.get_idx(mb->memory);
        if (mem == nullptr || !page_prot_permitted_by(prot, mem->max_prot)) {
          return qstd::Unexpected{SyscallError{ValidationError::WxViolation}};
        }
      }
      if (mr->va_range.end().raw > covered_end.raw) covered_end = mr->va_range.end();
    }
    if (covered_end.raw < req_range->end().raw) {
      return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
    }

    // A mapping records one prot for all its pages: split any mapping that straddles an edge of
    // the range so the part outside keeps its prot (Swift b017234). Each new record is one
    // object charged to the region's owner.
    qstd::Optional<SlotIdx<MapRecTag>> straddle_base{};
    qstd::Optional<SlotIdx<MapRecTag>> straddle_end{};
    for (auto e = range_first_ending_after(rstore, rres->id.idx, va); e;
         e = range_entry_next(rstore, *e)) {
      if (auto er = rstore.entry_range(*e); er && er->base.raw >= req_range->end().raw) break;
      const auto* me = e->get_if<RangeEntryMapping>();
      if (me == nullptr) continue;
      const auto* mr = arenas_.mappings.get_idx(me->id);
      if (mr == nullptr || !mr->va_range.overlaps(*req_range)) continue;
      if (mr->va_range.base.raw < req_range->base.raw) straddle_base = me->id;
      if (mr->va_range.end().raw > req_range->end().raw) straddle_end = me->id;
    }
    const u32 splits = (straddle_base ? 1u : 0u) + (straddle_end ? 1u : 0u);
    if (splits > 0) {
      if (auto c = charge_objects(reg_copy.owner.idx, splits); !c) return qstd::Unexpected{c.error()};
      u32 done = 0;
      // The end first: when one mapping straddles both edges, its head keeps the same index.
      if (straddle_end) {
        if (auto r = split_mapping(rstore, *straddle_end, req_range->end()); !r) {
          refund_objects(reg_copy.owner.idx, splits - done);
          return qstd::Unexpected{r.error()};
        }
        ++done;
      }
      if (straddle_base) {
        if (auto r = split_mapping(rstore, *straddle_base, req_range->base); !r) {
          refund_objects(reg_copy.owner.idx, splits - done);
          return qstd::Unexpected{r.error()};
        }
      }
    }

    // Pass 2: every mapping now lies inside the range. `None` means no PTE (as REGION_MAP
    // installs none); otherwise each page is re-installed from its backing, which makes
    // None -> R/RW reachable and keeps a CoW page read-only in hardware.
    for (auto e = range_first_ending_after(rstore, rres->id.idx, va); e;
         e = range_entry_next(rstore, *e)) {
      if (auto er = rstore.entry_range(*e); er && er->base.raw >= req_range->end().raw) break;
      const auto* me = e->get_if<RangeEntryMapping>();
      if (me == nullptr) continue;
      auto* mr = arenas_.mappings.get_idx_mut(me->id);
      if (mr == nullptr || !mr->va_range.overlaps(*req_range)) continue;
      mr->prot = prot;
      const MappingBacking backing = mr->backing;
      const VaRange mrange = mr->va_range;
      qstd::Optional<ResourceError> failed{};
      for (u64 pva = mrange.base.raw; pva < mrange.end().raw && !failed; pva += gran) {
        hw.unmap(reg_copy.owner.idx, Va{pva});
        if (prot == PageProt::None) continue;
        const u32 pg = static_cast<u32>((pva - mrange.base.raw) / gran);
        if (const auto* mb = backing.get_if<MapBackingMemory>()) {
          auto entry = mem_get_entry(mb->memory, mb->page_offset.raw + pg);
          const auto* mem = arenas_.memories.get_idx(mb->memory);
          if (!entry || !entry->frame || mem == nullptr) continue;
          const PageProt hw_prot = (entry->cow && prot == PageProt::ReadWrite) ? PageProt::ReadOnly : prot;
          if (auto r = hw.map(reg_copy.owner.idx, Va{pva}, arenas_.frames.phys_of(*entry->frame), hw_prot,
                              mem->coherence);
              !r) {
            failed = r.error();
          }
        } else if (const auto* wb = backing.get_if<MapBackingWindow>()) {
          const auto* win = arenas_.windows.get_idx(wb->window);
          if (win == nullptr) continue;
          const PhysFrame pframe{PhysAddr{win->range.base.raw + wb->byte_offset + static_cast<u64>(pg) * gran}};
          const DeviceAccess dacc = page_prot_is_writable(prot) ? DeviceAccess::ReadWrite : DeviceAccess::ReadOnly;
          if (auto r = hw.map_device(reg_copy.owner.idx, Va{pva}, pframe, dacc); !r) failed = r.error();
        }
      }
      // Another CPU may still cache the old (possibly more permissive) PTEs until this epoch
      // completes. Record it on the frames so a Failed shootdown keeps them out of reuse. A
      // failed re-install still flushes: pages already narrowed or removed must not stay cached.
      const FlushEpoch ep = flush_counted(hw, reg_copy.owner.idx);
      if (const auto* mb = backing.get_if<MapBackingMemory>()) {
        const u32 n = static_cast<u32>(mrange.len() / gran);
        for (u32 pg = 0; pg < n; ++pg) {
          if (auto pf = mem_get_frame(mb->memory, mb->page_offset.raw + pg)) note_frame_flush(hw, *pf, ep);
        }
      }
      if (failed) return qstd::Unexpected{SyscallError{*failed}};
    }
    return {};
  }

  /// Swift `splitMapping`: mapping `midx` keeps the part below `at` (a granule boundary strictly
  /// inside it) and a new record in the same region takes the rest, with the same prot and
  /// ceiling. The caller has charged the new record's object. PTEs and frame refs are unchanged.
  template <typename Store>
  qstd::Expected<void, SyscallError> split_mapping(Store& rstore, SlotIdx<MapRecTag> midx, Va at) noexcept {
    const auto* m = arenas_.mappings.get_idx(midx);
    if (m == nullptr || !(m->va_range.base.raw < at.raw && at.raw < m->va_range.end().raw)) return {};
    const MappingRecord rec = *m;
    const u64 head_len = at.raw - rec.va_range.base.raw;
    auto head = VaRange::create(rec.va_range.base, head_len);
    auto tail = VaRange::create(at, rec.va_range.end().raw - at.raw);
    if (!head || !tail) return {};
    const u32 head_pages = static_cast<u32>(head_len / granule_bytes(config_.granule));
    MappingBacking tail_backing = rec.backing;
    if (auto* mb = tail_backing.get_if<MapBackingMemory>()) {
      mb->page_offset = MemPage{mb->page_offset.raw + head_pages};
    } else if (auto* wb = tail_backing.get_if<MapBackingWindow>()) {
      wb->byte_offset += head_len;
    }
    auto t = arenas_.mappings.alloc(MappingRecord{
        .region = rec.region,
        .va_range = *tail,
        .link = RangeLink::empty(),
        .backing = tail_backing,
        .prot = rec.prot,
        .max_ceiling = rec.max_ceiling,
    });
    if (!t) return qstd::Unexpected{SyscallError{t.error()}};
    // The head's base is unchanged, so its tree position still holds.
    if (auto* hm = arenas_.mappings.get_idx_mut(midx)) hm->va_range = *head;
    if (const auto* mb = rec.backing.get_if<MapBackingMemory>()) {
      if (auto* mm = arenas_.memories.get_idx_mut(mb->memory)) ++mm->map_refs;
    } else if (const auto* wb = rec.backing.get_if<MapBackingWindow>()) {
      if (auto* wm = arenas_.windows.get_idx_mut(wb->window)) ++wm->map_refs;
    }
    range_insert_entry(rstore, rec.region, RangeEntryMapping{t->idx});
    return {};
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> sys_region_unmap_one(
      H& hw, GenId<DomainTag> dom, HandleId reg_h, Va va, NonZeroU32 pages) noexcept {
    auto rres = resolve_region(dom.idx, reg_h, RegionRights(RegionRight::MapRo));
    if (!rres) return qstd::Unexpected{rres.error()};
    auto reg_res = arenas_.regions.get(rres->id);
    if (!reg_res) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const RegionRecord reg_copy = **reg_res;

    const u64 gran = granule_bytes(config_.granule);
    if ((va.raw & (gran - 1u)) != 0) {
      return qstd::Unexpected{SyscallError{ValidationError::UnalignedAddress}};
    }
    u64 byte_len = 0;
    if (qstd::mul_overflow(static_cast<u64>(pages.raw()), gran, byte_len)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }
    auto req_range = VaRange::create(va, byte_len);
    if (!req_range || !reg_copy.range.contains(*req_range)) {
      return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    }

    // Swift `sysRegionUnmapOne`: INVALID if a subregion overlaps the range; otherwise every
    // mapping wholly inside the range is removed (partially covered ones stay); an empty range
    // is OK.
    KernelRangeStore rstore{&arenas_, config_.granule};
    for (auto e = range_first_ending_after(rstore, rres->id.idx, va); e;
         e = range_entry_next(rstore, *e)) {
      if (auto er = rstore.entry_range(*e); er && er->base.raw >= req_range->end().raw) break;
      if (const auto* sub = e->get_if<RangeEntryRegion>()) {
        if (const auto* sr = arenas_.regions.get_idx(sub->id); sr && sr->range.overlaps(*req_range)) {
          return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
        }
      }
    }
    auto e = range_first_ending_after(rstore, rres->id.idx, va);
    while (e) {
      if (auto er = rstore.entry_range(*e); er && er->base.raw >= req_range->end().raw) break;
      const auto next = range_entry_next(rstore, *e);
      if (const auto* me = e->get_if<RangeEntryMapping>()) {
        if (const auto* mr = arenas_.mappings.get_idx(me->id);
            mr != nullptr && req_range->contains(mr->va_range)) {
          range_remove_entry(rstore, rres->id.idx, *e);
          unmap_and_free_mapping(hw, reg_copy.owner.idx, me->id);
        }
      }
      e = next;
    }
    return {};
  }



  template <HwDevice H>
  void unmap_and_free_mapping(H& hw, SlotIdx<DomainTag> space, SlotIdx<MapRecTag> map_idx) noexcept {
    const auto* mr = arenas_.mappings.get_idx(map_idx);
    if (mr == nullptr) return;
    const VaRange vr = mr->va_range;
    const MappingBacking backing = mr->backing;
    const u64 gran = granule_bytes(config_.granule);
    const u32 pages = static_cast<u32>(vr.len() / gran);

    for (u32 i = 0; i < pages; ++i) {
      hw.unmap(space, Va{vr.base.raw + static_cast<u64>(i) * gran});
    }
    const FlushEpoch ep = flush_counted(hw, space);
    if (const auto* mb = backing.get_if<MapBackingMemory>()) {
      for (u32 i = 0; i < pages; ++i) {
        if (auto pf = mem_get_frame(mb->memory, mb->page_offset.raw + i)) {
          note_frame_flush(hw, *pf, ep);
          arenas_.frames.dec_map_ref(*pf, flush_done_fn(hw));
        }
      }
    }
    arenas_.mappings.release(map_idx);
    refund_objects(space, 1u);
    if (const auto* wb = backing.get_if<MapBackingWindow>()) {
      if (auto* wm = arenas_.windows.get_idx_mut(wb->window); wm && wm->map_refs > 0) --wm->map_refs;
      release_window_if_unreferenced(wb->window);
    } else if (const auto* mb = backing.get_if<MapBackingMemory>()) {
      if (auto* m = arenas_.memories.get_idx_mut(mb->memory)) {
        if (m->map_refs > 0) --m->map_refs;
      }
      release_memory_if_unreferenced(hw, mb->memory);
    }
  }

  template <HwDevice H>
  void destroy_region_contents(H& hw, SlotIdx<RegionTag> reg_idx) noexcept {
    const auto* r = arenas_.regions.get_idx(reg_idx);
    if (r == nullptr) return;
    const SlotIdx<DomainTag> owner_idx = r->owner.idx;
    KernelRangeStore rstore{&arenas_, config_.granule};
    while (auto entry = arenas_.regions.get_idx(reg_idx)
                            ? arenas_.regions.get_idx(reg_idx)->entries
                            : qstd::nullopt) {
      range_remove_entry(rstore, reg_idx, *entry);
      if (const auto* cr = entry->get_if<RangeEntryRegion>()) {
        destroy_region_contents(hw, cr->id);
        arenas_.regions.release(cr->id);
        refund_objects(owner_idx, 1u);
      } else if (const auto* mp = entry->get_if<RangeEntryMapping>()) {
        unmap_and_free_mapping(hw, owner_idx, mp->id);
      }
    }
  }

  template <HwDevice H>
  qstd::Expected<void, SyscallError> destroy_region_tree(
      H& hw, SlotIdx<RegionTag> reg_idx) noexcept {
    const auto* reg = arenas_.regions.get_idx(reg_idx);
    if (reg == nullptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    if (!reg->parent) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};
    const SlotIdx<RegionTag> parent_idx = *reg->parent;
    const SlotIdx<DomainTag> owner_idx = reg->owner.idx;
    destroy_region_contents(hw, reg_idx);
    KernelRangeStore rstore{&arenas_, config_.granule};
    range_remove_entry(rstore, parent_idx, RangeEntryRegion{reg_idx});
    arenas_.regions.release(reg_idx);
    refund_objects(owner_idx, 1u);
    (void)flush_counted(hw, owner_idx);
    return {};
  }

  template <HwDevice H>
  void destroy_memory(const H& hw, SlotIdx<MemoryTag> mem_idx) noexcept {
    arenas_.memories.revoke_handles(mem_idx);
    release_memory_if_unreferenced(hw, mem_idx);
  }


  template <HwDevice H, typename SetComp>
  bool dispatch_mem_syscall(H& hw, GenId<DomainTag> dom, SetComp&& set_comp, const Request& decoded) noexcept {
    auto ok = [&](u64 r0 = 0, u64 r1 = 0, u64 r2 = 0) noexcept {
      set_comp(Completion{Status::Ok, r0, r1, r2});
    };
    auto err = [&](SyscallError e) noexcept {
      set_comp(Completion{e.status(), 0, 0, 0});
    };
    bool handled = true;
    qstd::visit(
        qstd::Overloaded{
            [&](const req::MemCreate& r) noexcept {
              auto h = sys_mem_create(hw, dom, r.pages, r.prot, r.coherence, r.target);
              if (!h) { err(h.error()); return; }
              ok(h->raw());
            },

            [&](const req::MemCloneCow& r) noexcept {
              auto h = sys_mem_clone_cow(hw, dom, r.mem, r.prot, r.target);
              if (!h) { err(h.error()); return; }
              ok(h->raw());
            },

            [&](const req::RegionCreate& r) noexcept {
              auto rres = resolve_region(dom.idx, r.parent, RegionRights(RegionRight::Subregion));
              if (!rres) { err(rres.error()); return; }
              auto preg = arenas_.regions.get(rres->id);
              if (!preg) { err(CapError::Revoked); return; }
              const RegionRecord pcopy = **preg;
              if (pcopy.depth >= kMaxRegionDepth) {
                err(ValidationError::InvalidRange); return;
              }
              if (!r.ceiling.subset_of(pcopy.ceiling)) {
                err(ValidationError::WxViolation); return;
              }
              const u64 gran = granule_bytes(config_.granule);
              u64 byte_len = 0;
              if (qstd::mul_overflow(static_cast<u64>(r.pages.raw()), gran, byte_len)) {
                err(ValidationError::InvalidRange); return;
              }
              KernelRangeStore rstore{&arenas_, config_.granule};
              qstd::Optional<VaRange> sub_range{};
              if (r.offset) {
                u64 byte_off = 0;
                if (qstd::mul_overflow(r.offset->raw, gran, byte_off)) {
                  err(ValidationError::InvalidRange); return;
                }
                auto start = pcopy.range.base.checked_add(byte_off);
                if (!start) { err(ValidationError::InvalidRange); return; }
                sub_range = VaRange::create(*start, byte_len);
                if (!sub_range || !pcopy.range.contains(*sub_range)) {
                  err(ValidationError::InvalidRange); return;
                }
                if (range_has_overlap(rstore, rres->id.idx, *sub_range)) {
                  err(ValidationError::Conflict); return;
                }
              } else {
                sub_range = range_find_gap(rstore, rres->id.idx, byte_len);
                if (!sub_range) { err(ValidationError::Conflict); return; }
              }
              if (auto c = charge_objects(pcopy.owner.idx, 1u); !c) { err(c.error()); return; }
              auto rid = arenas_.regions.alloc(RegionRecord{
                  .owner = pcopy.owner,
                  .parent = rres->id.idx,
                  .range = *sub_range,
                  .ceiling = r.ceiling,
                  .entries = qstd::nullopt,
                  .link = RangeLink::empty(),
                  .depth = static_cast<u8>(pcopy.depth + 1u),
              });
              if (!rid) { refund_objects(pcopy.owner.idx, 1u); err(rid.error()); return; }
              range_insert_entry(rstore, rres->id.idx, RangeEntryRegion{rid->idx});
              // C++ deviation: map and copy rights come from the parent handle too, not from the
              // requested ceiling alone. Destroy stays: the boot root handle lacks it.
              const RegionRights inherited = RegionRights(RegionRight::Copy) | RegionRights(RegionRight::MapRo) |
                                             RegionRights(RegionRight::MapRw) | RegionRights(RegionRight::MapRx);
              const RegionRights child_rights = region_rights_for(r.ceiling).without(inherited.without(rres->rights));
              auto h = cap_insert(dom.idx, RegionCap{*rid, child_rights});
              if (!h) {
                range_remove_entry(rstore, rres->id.idx, RangeEntryRegion{rid->idx});
                arenas_.regions.release(rid->idx);
                refund_objects(pcopy.owner.idx, 1u);
                err(h.error());
                return;
              }
              ok(h->raw(), sub_range->base.raw, 0u);
            },

            [&](const req::RegionDestroy& r) noexcept {
              auto rres = resolve_region(dom.idx, r.region, RegionRights(RegionRight::Destroy));
              if (!rres) { err(rres.error()); return; }
              if (auto dr = destroy_region_tree(hw, rres->id.idx); !dr) {
                err(dr.error()); return;
              }
              ok();
            },

            [&](const req::RegionMap& r) noexcept {
              // The region handle is resolved before any item (Swift `runBatch`).
              if (auto pre = resolve_region(dom.idx, r.region, RegionRights::empty()); !pre) {
                err(pre.error());
                return;
              }
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * MapItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, MapItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchRegionMap{r.region}, buf);
                Status st = Status::Ok;
                u64 mapped_va = 0;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& mi = item->get<ItemMap>();
                  auto mres = sys_region_map_one(hw, dom, r.region, mi.backing, mi.backing_page,
                                                 mi.va_page, mi.pages, mi.prot);
                  if (!mres) {
                    st = mres.error().status();
                  } else {
                    mapped_va = mres->raw;
                    trace_emit_current(trace_event::kMemoryMap, mapped_va, mi.pages.raw(), static_cast<u64>(mi.prot));
                  }
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc, 0x20, mapped_va, 8)) { set_comp(bc.partial()); return; }
                if (st != Status::Ok) break;
              }
              set_comp(bc.done());
            },

            [&](const req::RegionUnmap& r) noexcept {
              // The region handle is resolved before any item (Swift `runBatch`).
              if (auto pre = resolve_region(dom.idx, r.region, RegionRights::empty()); !pre) {
                err(pre.error());
                return;
              }
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * RangeItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, RangeItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchRegionUnmap{r.region}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& ui = item->get<ItemUnmap>();
                  auto ures = sys_region_unmap_one(hw, dom, r.region, ui.va, ui.pages);
                  st = ures ? Status::Ok : ures.error().status();
                  if (ures) trace_emit_current(trace_event::kMemoryUnmap, ui.va.raw, ui.pages.raw());
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
            },

            [&](const req::RegionProtect& r) noexcept {
              // The region handle is resolved before any item (Swift `runBatch`).
              if (auto pre = resolve_region(dom.idx, r.region, RegionRights::empty()); !pre) {
                err(pre.error());
                return;
              }
              BatchCursor bc{};
              for (u8 i = 0; i < r.batch.count.raw(); ++i) {
                auto ptr = r.batch.items.checked_add(static_cast<u64>(i) * RangeItem::kSize);
                if (!ptr) { set_comp(bc.partial()); return; }
                qstd::Array<u8, RangeItem::kSize> buf{};
                if (!hw.read_user(dom.idx, *ptr, buf)) { set_comp(bc.partial()); return; }
                ++bc.processed;
                auto item = decode_item(BatchRegionProtect{r.region}, buf);
                Status st = Status::Ok;
                if (!item) {
                  st = item.error().status();
                } else {
                  const auto& pi = item->get<ItemProtect>();
                  auto pres = sys_region_protect_one(hw, dom, r.region, pi.va, pi.pages, pi.prot);
                  st = pres ? Status::Ok : pres.error().status();
                }
                if (!batch_finish_item(hw, dom.idx, *ptr, st, bc)) { set_comp(bc.partial()); return; }
              }
              set_comp(bc.done());
            },

            // DEBUG_PEEK (docs/05 §8.1): read another domain's memory through its mappings.
            [&](const req::DebugPeek& r) noexcept {
              auto res = sys_debug_peek(hw, dom, r);
              if (!res) { err(res.error()); return; }
              ok(*res);
            },

            // DEBUG_POKE (docs/05 §8.2): write into another domain's memory through its mappings.
            [&](const req::DebugPoke& r) noexcept {
              auto res = sys_debug_poke(hw, dom, r);
              if (!res) { err(res.error()); return; }
              ok(*res);
            },

            [&](const auto&) noexcept { handled = false; },
        },
        decoded);
    return handled;
  }

  /// The mapping that holds `page_va` in `space`'s address space, if any.
  qstd::Optional<SlotIdx<MapRecTag>> mapping_at(SlotIdx<DomainTag> space, u64 page_va) const noexcept {
    for (usize i = 0; i < arenas_.mappings.high_water(); ++i) {
      auto midx = *SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i));
      const auto* mr = arenas_.mappings.get_idx(midx);
      if (mr == nullptr) continue;
      const auto* reg = arenas_.regions.get_idx(mr->region);
      if (reg == nullptr || reg->owner.idx != space) continue;
      if (page_va >= mr->va_range.base.raw && page_va < mr->va_range.end().raw) return midx;
    }
    return qstd::nullopt;
  }

  /// The private text patch of DEBUG_POKE (docs/05 §8.2): `bytes` go into a frame that only this
  /// one page of the target's address space maps, so the executable mapping is never writable and
  /// no other mapper of the original `Memory` sees the change. The first patch of a page builds a
  /// single-page `ReadExec` `Memory` owned by the target, splits the mapping around the page and
  /// points the page at the new `Memory`; later patches write the same frame.
  template <HwDevice H>
  qstd::Expected<void, SyscallError> debug_patch_text(
      H& hw, SlotIdx<DomainTag> space, SlotIdx<MapRecTag> midx, u64 va, qstd::Span<const u8> bytes) noexcept {
    const u64 gran = granule_bytes(config_.granule);
    const u64 page_va = va & ~(gran - 1u);
    const usize off = static_cast<usize>(va - page_va);
    const MappingRecord m0 = *arenas_.mappings.get_idx(midx);
    const auto* mb0 = m0.backing.template get_if<MapBackingMemory>();
    if (mb0 == nullptr) return qstd::Unexpected{SyscallError{PolicyError::Denied}};

    if (m0.debug_patched) {
      auto pf = mem_get_frame(mb0->memory, mb0->page_offset.raw);
      if (!pf) return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
      hw.write_frame(arenas_.frames.phys_of(*pf), off, bytes);
      hw.sync_instructions(arenas_.frames.phys_of(*pf));
      return {};
    }

    const u32 old_page = mb0->page_offset.raw + static_cast<u32>((page_va - m0.va_range.base.raw) / gran);
    auto old_frame = mem_get_frame(mb0->memory, old_page);
    if (!old_frame) return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
    const auto* old_mem = arenas_.memories.get_idx(mb0->memory);
    if (old_mem == nullptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    const CoherenceClass coh = old_mem->coherence;
    const u32 splits = (m0.va_range.base.raw < page_va ? 1u : 0u) + (m0.va_range.end().raw > page_va + gran ? 1u : 0u);

    // Everything the patch needs is checked or charged before anything changes, so a refusal
    // leaves no trace: one frame, the Memory object, and an object for each split.
    sweep_draining_frames(hw);
    if (arenas_.frames.free_count() < 1u ||
        arenas_.memories.capacity() - arenas_.memories.live_count() < 1u ||
        arenas_.page_chunks.capacity() - arenas_.page_chunks.live_count() < 1u ||
        arenas_.mappings.capacity() - arenas_.mappings.live_count() < splits) {
      return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
    }
    if (auto f = charge_frames(space, 1u); !f) return qstd::Unexpected{f.error()};
    if (auto c = charge_objects(space, 1u + splits); !c) {
      refund_frames(space, 1u);
      return qstd::Unexpected{c.error()};
    }

    // The new Memory: one private frame holding the original page with the patch applied. The
    // frame is not mapped anywhere yet, so the kernel writes it directly.
    auto chunk = arenas_.page_chunks.alloc(PageChunkRecord{});
    auto frame = arenas_.frames.alloc();
    auto gid = arenas_.domains.gen_id(space);
    if (!chunk || !frame || !gid) {
      if (chunk) arenas_.page_chunks.release(chunk->idx);
      if (frame) arenas_.frames.dec_sharer(*frame);
      refund_frames(space, 1u);
      refund_objects(space, 1u + splits);
      return qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}};
    }
    const PhysFrame new_phys = arenas_.frames.phys_of(*frame);
    hw.copy(arenas_.frames.phys_of(*old_frame), new_phys);
    hw.write_frame(new_phys, off, bytes);
    hw.sync_instructions(new_phys);
    auto mem = arenas_.memories.alloc(MemoryRecord{
        .owner = space,
        .page_count = NonZeroU32::const_unchecked(1u),
        .max_prot = PageProt::ReadExec,
        .coherence = coh,
        .pages_head = chunk->idx,
        .handle_refs = 0,
        .map_refs = 0,
        .dma_loans = 0,
    });
    if (!mem) {
      arenas_.page_chunks.release(chunk->idx);
      arenas_.frames.dec_sharer(*frame);
      refund_frames(space, 1u);
      refund_objects(space, 1u + splits);
      return qstd::Unexpected{SyscallError{mem.error()}};
    }
    if (auto* c = arenas_.page_chunks.get_idx_mut(chunk->idx)) c->entries[0] = PageEntry{*frame, false};
    link_owned(arenas_.memories, &OwnedHeads::memories, space, mem->idx);

    // Cut the page out of its mapping, then retarget that single-page mapping in place.
    KernelRangeStore rstore{&arenas_, config_.granule};
    if (m0.va_range.end().raw > page_va + gran) (void)split_mapping(rstore, midx, Va{page_va + gran});
    if (m0.va_range.base.raw < page_va) (void)split_mapping(rstore, midx, Va{page_va});
    auto one = mapping_at(space, page_va);
    auto* mm = one ? arenas_.mappings.get_idx_mut(*one) : nullptr;
    if (mm == nullptr || mm->va_range.len() != gran) return qstd::Unexpected{SyscallError{StateError::Busy}};
    hw.unmap(space, Va{page_va});
    const FlushEpoch ep = flush_counted(hw, space);
    note_frame_flush(hw, *old_frame, ep);
    arenas_.frames.dec_map_ref(*old_frame, flush_done_fn(hw));
    const SlotIdx<MemoryTag> old_mem_idx = mb0->memory;
    if (auto* om = arenas_.memories.get_idx_mut(old_mem_idx); om && om->map_refs > 0) --om->map_refs;
    mm->backing = MapBackingMemory{mem->idx, MemPage{0u}};
    mm->debug_patched = true;
    if (auto* nm = arenas_.memories.get_idx_mut(mem->idx)) nm->map_refs = 1;
    (void)hw.map(space, Va{page_va}, new_phys, PageProt::ReadExec, coh);
    (void)arenas_.frames.inc_map_ref(*frame);
    release_memory_if_unreferenced(hw, old_mem_idx);
    return {};
  }

  /// DEBUG_PEEK. Needs `DomainRight::Debug` on the handle and `policy.debug == Allow` on the target.
  /// Reads through the target's mappings a page at a time without changing anything: a page that
  /// has no frame yet reads as zeros and stays unmaterialized, and a copy-on-write page is not
  /// broken. The first page decides the status; a later page that cannot be read ends the call
  /// with the bytes copied so far.
  template <HwDevice H>
  qstd::Expected<u64, SyscallError> sys_debug_peek(H& hw, GenId<DomainTag> dom, const req::DebugPeek& r) noexcept {
    auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Debug));
    if (!dres) return qstd::Unexpected{dres.error()};
    const auto* target = arenas_.domains.get_idx(dres->id.idx);
    if (target == nullptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    if (target->policy.debug != PolicyRule::Allow) return qstd::Unexpected{SyscallError{PolicyError::Denied}};
    const SlotIdx<DomainTag> space = dres->id.idx;
    const u64 gran = granule_bytes(config_.granule);
    const u64 len = r.len;
    if (r.va.raw() > ~u64{0} - len) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};

    u64 done = 0;
    qstd::Array<u8, 256> buf{};
    while (done < len) {
      const u64 va = r.va.raw() + done;
      const u64 page_va = va & ~(gran - 1u);
      const u64 in_page = gran - (va - page_va);
      const u64 want = len - done < in_page ? len - done : in_page;
      const bool first = done == 0;
      auto stop = [&](SyscallError e) noexcept -> qstd::Expected<u64, SyscallError> {
        if (first) return qstd::Unexpected{e};
        return done;
      };
      auto midx = mapping_at(space, page_va);
      if (!midx) return stop(SyscallError{ValidationError::OutOfRange});
      const auto* mr = arenas_.mappings.get_idx(*midx);
      const auto* mb = mr == nullptr ? nullptr : mr->backing.template get_if<MapBackingMemory>();
      if (mb == nullptr) return stop(SyscallError{PolicyError::Denied});  // a device window: reads can have side effects
      if (mr->prot != PageProt::ReadOnly && mr->prot != PageProt::ReadWrite && mr->prot != PageProt::ReadExec) {
        return stop(SyscallError{PolicyError::Denied});
      }
      const u32 page = mb->page_offset.raw + static_cast<u32>((page_va - mr->va_range.base.raw) / gran);
      const auto frame = mem_get_frame(mb->memory, page);  // none: never touched, reads as zeros
      u64 off = 0;
      while (off < want) {
        const u64 n = want - off < buf.size() ? want - off : buf.size();
        const qstd::Span<u8> chunk(buf.data(), static_cast<usize>(n));
        if (frame) {
          hw.read_frame(arenas_.frames.phys_of(*frame), static_cast<usize>(va - page_va + off), chunk);
        } else {
          for (usize i = 0; i < chunk.size(); ++i) chunk[i] = 0u;
        }
        auto dp = UserPtr::from_raw(r.dst.raw() + done + off);
        if (!dp || !hw.write_user(dom.idx, *dp, qstd::Span<const u8>(buf.data(), static_cast<usize>(n)))) break;
        off += n;
      }
      done += off;
      if (off < want) {
        if (done == 0) return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
        break;
      }
    }
    return done;
  }

  /// DEBUG_POKE. Needs `DomainRight::Debug` on the handle and `policy.debug == Allow` on the target.
  /// Pages are written one at a time through the target's mappings; the first page decides the
  /// status, and a later page that cannot be written ends the call with the bytes done so far.
  template <HwDevice H>
  qstd::Expected<u64, SyscallError> sys_debug_poke(H& hw, GenId<DomainTag> dom, const req::DebugPoke& r) noexcept {
    auto dres = resolve_domain(dom.idx, r.dom, DomainRights(DomainRight::Debug));
    if (!dres) return qstd::Unexpected{dres.error()};
    const auto* target = arenas_.domains.get_idx(dres->id.idx);
    if (target == nullptr) return qstd::Unexpected{SyscallError{CapError::Revoked}};
    if (target->policy.debug != PolicyRule::Allow) return qstd::Unexpected{SyscallError{PolicyError::Denied}};
    const SlotIdx<DomainTag> space = dres->id.idx;
    const u64 gran = granule_bytes(config_.granule);
    const u64 len = r.len;
    if (r.va.raw() > ~u64{0} - len) return qstd::Unexpected{SyscallError{ValidationError::InvalidRange}};

    u64 done = 0;
    qstd::Array<u8, 256> buf{};
    while (done < len) {
      const u64 va = r.va.raw() + done;
      const u64 page_va = va & ~(gran - 1u);
      const u64 in_page = gran - (va - page_va);
      const u64 want = len - done < in_page ? len - done : in_page;
      const bool first = done == 0;
      auto stop = [&](SyscallError e) noexcept -> qstd::Expected<u64, SyscallError> {
        if (first) return qstd::Unexpected{e};
        return done;
      };
      auto midx = mapping_at(space, page_va);
      if (!midx) return stop(SyscallError{ValidationError::OutOfRange});
      const auto* mr = arenas_.mappings.get_idx(*midx);
      if (mr == nullptr || !mr->backing.template holds<MapBackingMemory>()) {
        return stop(SyscallError{PolicyError::Denied});  // a device window: writes can have side effects
      }
      if (mr->prot == PageProt::ReadExec) {
        // Executable text is patched privately: a short poke inside one page, never mixed into a
        // larger write (§8.2).
        if (!first || len > 16u || want != len) return stop(SyscallError{ValidationError::InvalidRange});
        const auto* caller = arenas_.domains.get_idx(dom.idx);
        if (caller == nullptr || policy_denies(dom.idx, caller->policy.exec_mint, 0u)) {
          return stop(SyscallError{PolicyError::Denied});
        }
        auto sp = UserPtr::from_raw(r.src.raw());
        if (!sp || !hw.read_user(dom.idx, *sp, qstd::Span<u8>(buf.data(), static_cast<usize>(len)))) {
          return stop(SyscallError{ValidationError::OutOfRange});
        }
        if (auto pr = debug_patch_text(hw, space, *midx, va, qstd::Span<const u8>(buf.data(), static_cast<usize>(len))); !pr) {
          return stop(pr.error());
        }
        done = len;
        break;
      }
      if (mr->prot != PageProt::ReadWrite) {
        return stop(SyscallError{PolicyError::Denied});
      }
      // A page still shared copy-on-write is made private first: the write must not reach clones.
      (void)try_handle_cow_write_fault(hw, space, page_va);
      u64 off = 0;
      while (off < want) {
        const u64 n = want - off < buf.size() ? want - off : buf.size();
        auto sp = UserPtr::from_raw(r.src.raw() + done + off);
        auto dp = UserPtr::from_raw(va + off);
        if (!sp || !dp || !hw.read_user(dom.idx, *sp, qstd::Span<u8>(buf.data(), static_cast<usize>(n)))) break;
        if (!hw.write_user(space, *dp, qstd::Span<const u8>(buf.data(), static_cast<usize>(n)))) break;
        off += n;
      }
      done += off;
      if (off < want) {
        if (done == 0) return qstd::Unexpected{SyscallError{ValidationError::OutOfRange}};
        break;
      }
    }
    trace_emit(trace_event::kMemoryPoke, space, dres->id.object_id(), r.va.raw(), done, 0u);
    return done;
  }

  // -------------------------------------------------------------------------
  // K-bounded step machines (Swift `StepOps.swift`). Library API: no syscall starts one, so the
  // thread restarts Swift steps on timer entries are unreachable and not modelled.
  // -------------------------------------------------------------------------
 public:
  using MemStep = StepResult<MemOp, qstd::Expected<void, SyscallError>>;
  struct RegionStepDone {
    Status status{Status::Ok};
    u64 out{0};
    qstd::Optional<FlushEpoch> epoch{};
  };
  using RegionStep = StepResult<RegionOpKind, RegionStepDone>;

  void start_mem_clone_op(SlotIdx<MemoryTag> src_idx, SlotIdx<MemoryTag> dst_idx) noexcept {
    const auto* s = arenas_.memories.get_idx(src_idx);
    const auto* d = arenas_.memories.get_idx(dst_idx);
    const bool minting_exec =
        s && d && d->max_prot == PageProt::ReadExec && s->max_prot != PageProt::ReadExec;
    if (auto* dm = arenas_.memories.get_idx_mut(dst_idx)) dm->building = true;
    ClonePhase phase = minting_exec ? ClonePhase{CloneCopy{MemPage{0}}}
                                    : ClonePhase{CloneShare{MemPage{0}, next_mapping_of(src_idx, 0), {}}};
    if (auto* sm = arenas_.memories.get_idx_mut(src_idx)) sm->op = MemOp{MemOpClone{dst_idx, phase}};
  }

  void start_mem_break_op(SlotIdx<MemoryTag> mem_idx, MemPage page) noexcept {
    if (auto* m = arenas_.memories.get_idx_mut(mem_idx)) {
      m->op = MemOp{MemOpBreak{page, BreakPhase{BreakUnmap{next_mapping_of(mem_idx, 0), {}}}}};
    }
  }

  template <HwDevice H>
  MemStep step_mem_op(H& hw, SlotIdx<MemoryTag> mem_idx, u32 budget) noexcept {
    auto set_op = [&](qstd::Optional<MemOp> op) noexcept {
      if (auto* m = arenas_.memories.get_idx_mut(mem_idx)) m->op = op;
    };
    while (budget > 0) {
      const auto* m = arenas_.memories.get_idx(mem_idx);
      if (m == nullptr || !m->op) return MemStep{StepKind::Done, qstd::nullopt, qstd::Expected<void, SyscallError>{}};
      const MemOp op = *m->op;
      if (const auto* c = op.get_if<MemOpClone>()) {
        auto r = step_clone_unit(hw, mem_idx, c->dst, c->phase);
        if (r.kind == StepKind::Done) {
          set_op(qstd::nullopt);
          if (r.result->has_value()) {
            if (auto* dm = arenas_.memories.get_idx_mut(c->dst)) dm->building = false;
          }
          return MemStep{StepKind::Done, qstd::nullopt, *r.result};
        }
        const MemOp next{MemOpClone{c->dst, *r.state}};
        set_op(next);
        if (r.kind == StepKind::PendingHw) return MemStep{StepKind::PendingHw, next, qstd::nullopt};
        --budget;
      } else {
        const auto& bk = op.get<MemOpBreak>();
        auto r = step_break_unit(hw, mem_idx, bk.page, bk.phase);
        if (r.kind == StepKind::Done) {
          set_op(qstd::nullopt);
          return MemStep{StepKind::Done, qstd::nullopt, *r.result};
        }
        const MemOp next{MemOpBreak{bk.page, *r.state}};
        set_op(next);
        if (r.kind == StepKind::PendingHw) return MemStep{StepKind::PendingHw, next, qstd::nullopt};
        --budget;
      }
    }
    if (const auto* m = arenas_.memories.get_idx(mem_idx); m && m->op) {
      return MemStep{StepKind::Yield, *m->op, qstd::nullopt};
    }
    return MemStep{StepKind::Done, qstd::nullopt, qstd::Expected<void, SyscallError>{}};
  }

  template <HwDevice H>
  MemStep help_mem_op(H& hw, SlotIdx<MemoryTag> mem_idx) noexcept {
    return step_mem_op(hw, mem_idx, kWorkK);
  }

  void start_region_install_op(SlotIdx<RegionTag> reg_idx, GenId<ThreadTag> initiator,
                               SlotIdx<MapRecTag> mapping) noexcept {
    if (auto* r = arenas_.regions.get_idx_mut(reg_idx)) {
      r->op = RegionOp{initiator, RegionOpKind{RegionInstall{mapping, 0}}};
    }
  }

  template <HwDevice H>
  RegionStep step_region_op(H& hw, SlotIdx<RegionTag> reg_idx, u32 budget) noexcept {
    const u64 gran = granule_bytes(config_.granule);
    auto set_kind = [&](GenId<ThreadTag> init, RegionOpKind k) noexcept {
      if (auto* r = arenas_.regions.get_idx_mut(reg_idx)) r->op = RegionOp{init, k};
    };
    auto set_live = [&]() noexcept {
      if (auto* r = arenas_.regions.get_idx_mut(reg_idx)) r->op.reset();
    };
    auto done = [](Status st, u64 out, qstd::Optional<FlushEpoch> ep) noexcept {
      return RegionStep{StepKind::Done, qstd::nullopt, RegionStepDone{st, out, ep}};
    };
    while (budget > 0) {
      const auto* r = arenas_.regions.get_idx(reg_idx);
      if (r == nullptr) return done(Status::Revoked, 0, qstd::nullopt);
      if (!r->op) return done(Status::Ok, 0, qstd::nullopt);
      const RegionOp op = *r->op;
      const SlotIdx<DomainTag> owner = r->owner.idx;
      if (const auto* in = op.kind.get_if<RegionInstall>()) {
        const auto* m = arenas_.mappings.get_idx(in->mapping);
        if (m == nullptr) {
          set_live();
          return done(Status::Invalid, 0, qstd::nullopt);
        }
        const u32 total = static_cast<u32>(m->va_range.len() / gran);
        if (in->next_page >= total) {
          set_live();
          return done(Status::Ok, m->va_range.base.raw, qstd::nullopt);
        }
        const Va va{m->va_range.base.raw + static_cast<u64>(in->next_page) * gran};
        qstd::Optional<ResourceError> map_err{};
        if (const auto* mb = m->backing.get_if<MapBackingMemory>()) {
          if (m->prot != PageProt::None) {
            const auto* mem = arenas_.memories.get_idx(mb->memory);
            auto e = mem_get_entry(mb->memory, mb->page_offset.raw + in->next_page);
            if (mem != nullptr && e && e->frame) {
              const PageProt hw_prot = (e->cow && m->prot == PageProt::ReadWrite) ? PageProt::ReadOnly : m->prot;
              if (auto mr = hw.map(owner, va, arenas_.frames.phys_of(*e->frame), hw_prot, mem->coherence); !mr) {
                map_err = mr.error();
              }
            } else {
              map_err = ResourceError::ArenaExhausted;
            }
          }
        } else if (const auto* wb = m->backing.get_if<MapBackingWindow>()) {
          if (const auto* w = arenas_.windows.get_idx(wb->window)) {
            const PhysFrame pf{PhysAddr{w->range.base.raw + wb->byte_offset + static_cast<u64>(in->next_page) * gran}};
            if (auto mr = hw.map_device(owner, va, pf, wb->max_access); !mr) map_err = mr.error();
          } else {
            map_err = ResourceError::ArenaExhausted;
          }
        }
        if (map_err) {
          set_kind(op.initiator, RegionOpKind{RegionRollBack{in->mapping, in->next_page, SyscallError{*map_err}.status()}});
          --budget;
          continue;
        }
        const u32 next = in->next_page + 1u;
        if (next >= total) {
          set_live();
          return done(Status::Ok, m->va_range.base.raw, qstd::nullopt);
        }
        set_kind(op.initiator, RegionOpKind{RegionInstall{in->mapping, next}});
        --budget;
      } else {
        const auto& rb = op.kind.get<RegionRollBack>();
        if (rb.next_page == 0) {
          KernelRangeStore rstore{&arenas_, config_.granule};
          range_remove_entry(rstore, reg_idx, RangeEntryMapping{rb.mapping});
          unmap_and_free_mapping(hw, owner, rb.mapping);
          const FlushEpoch ep = flush_counted(hw, owner);
          set_live();
          return done(rb.status, 0, ep);
        }
        const u32 prev = rb.next_page - 1u;
        if (const auto* m = arenas_.mappings.get_idx(rb.mapping)) {
          hw.unmap(owner, Va{m->va_range.base.raw + static_cast<u64>(prev) * gran});
        }
        set_kind(op.initiator, RegionOpKind{RegionRollBack{rb.mapping, prev, rb.status}});
        --budget;
      }
    }
    if (const auto* r = arenas_.regions.get_idx(reg_idx); r && r->op) {
      return RegionStep{StepKind::Yield, r->op->kind, qstd::nullopt};
    }
    return done(Status::Ok, 0, qstd::nullopt);
  }

  template <HwDevice H>
  RegionStep help_region_op(H& hw, SlotIdx<RegionTag> reg_idx) noexcept {
    return step_region_op(hw, reg_idx, kWorkK);
  }

 protected:
  using CloneStep = StepResult<ClonePhase, qstd::Expected<void, SyscallError>>;
  using BreakStep = StepResult<BreakPhase, qstd::Expected<void, SyscallError>>;

  qstd::Optional<u32> next_mapping_of(SlotIdx<MemoryTag> mem_idx, u32 from) const noexcept {
    for (usize i = from; i < arenas_.mappings.high_water(); ++i) {
      const auto* mr = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(static_cast<u32>(i)));
      if (mr == nullptr) continue;
      if (const auto* mb = mr->backing.get_if<MapBackingMemory>(); mb && mb->memory == mem_idx) {
        return static_cast<u32>(i);
      }
    }
    return qstd::nullopt;
  }

  template <HwDevice H>
  FlushEpoch flush_touched(H& hw, const TouchedSpaces& t) noexcept {
    FlushEpoch last{0};
    for (const auto& d : t.doms) {
      if (d) last = flush_counted(hw, *d);
    }
    return last;
  }

  template <HwDevice H>
  CloneStep step_clone_unit(H& hw, SlotIdx<MemoryTag> src_idx, SlotIdx<MemoryTag> dst_idx,
                            const ClonePhase& phase) noexcept {
    using R = qstd::Expected<void, SyscallError>;
    auto yield = [](ClonePhase p) noexcept { return CloneStep{StepKind::Yield, p, qstd::nullopt}; };
    auto fin = [](R r) noexcept { return CloneStep{StepKind::Done, qstd::nullopt, r}; };
    const auto* src = arenas_.memories.get_idx(src_idx);
    const auto* dst = arenas_.memories.get_idx(dst_idx);
    if (src == nullptr || dst == nullptr) return fin(qstd::Unexpected{SyscallError{StateError::PeerDead}});
    const u32 total = src->page_count.raw();
    const u64 gran = granule_bytes(config_.granule);

    if (const auto* sh = phase.get_if<CloneShare>()) {
      TouchedSpaces touched = sh->touched;
      const u32 page = sh->page.raw;
      if (page >= total) {
        if (!touched.empty()) return yield(CloneFlush{touched, qstd::nullopt, true, MemPage{0}, qstd::nullopt});
        return yield(CloneCopy{MemPage{0}});
      }
      bool loaned = false;
      if (auto e = mem_get_entry(src_idx, page); e && e->frame) {
        if (auto view = arenas_.frames.get(*e->frame)) {
          if (const auto* fa = view->template get_if<FrameAllocated>()) loaned = fa->dma_loans > 0;
        }
      }
      if (loaned) return yield(CloneShare{MemPage{page + 1u}, next_mapping_of(src_idx, 0), touched});
      if (sh->cursor) {
        if (const auto* m = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(*sh->cursor))) {
          const auto* mb = m->backing.template get_if<MapBackingMemory>();
          const u32 n = static_cast<u32>(m->va_range.len() / gran);
          if (mb && m->prot == PageProt::ReadWrite && page >= mb->page_offset.raw && page < mb->page_offset.raw + n) {
            if (const auto* reg = arenas_.regions.get_idx(m->region)) {
              const SlotIdx<DomainTag> space = reg->owner.idx;
              if (auto t2 = touched.inserting(space)) {
                touched = *t2;
                hw.protect(space, Va{m->va_range.base.raw + static_cast<u64>(page - mb->page_offset.raw) * gran},
                           PageProt::ReadOnly);
              } else {
                return yield(CloneFlush{touched, qstd::nullopt, false, MemPage{page}, sh->cursor});
              }
            }
          }
        }
        return yield(CloneShare{MemPage{page}, next_mapping_of(src_idx, *sh->cursor + 1u), touched});
      }
      if (auto* se = mem_entry_mut(src_idx, page); se && se->frame) {
        (void)arenas_.frames.inc_sharer(*se->frame);
        se->cow = true;
        const PageEntry shared = *se;
        if (auto* de = mem_entry_mut(dst_idx, page)) *de = shared;
      }
      return yield(CloneShare{MemPage{page + 1u}, next_mapping_of(src_idx, 0), touched});
    }
    if (const auto* fl = phase.get_if<CloneFlush>()) {
      const FlushEpoch ep = fl->epoch ? FlushEpoch{*fl->epoch} : flush_touched(hw, fl->touched);
      switch (hw.flush_status(ep)) {
        case SyncStatus::Pending:
          return CloneStep{StepKind::PendingHw,
                           ClonePhase{CloneFlush{fl->touched, ep.raw, fl->then_copy, fl->then_page, fl->then_cursor}},
                           qstd::nullopt};
        case SyncStatus::Failed:
          return fin(qstd::Unexpected{SyscallError{StateError::Busy}});
        case SyncStatus::Done:
          if (fl->then_copy) return yield(CloneCopy{MemPage{0}});
          return yield(CloneShare{fl->then_page, fl->then_cursor, {}});
      }
    }
    const u32 page = phase.get<CloneCopy>().page.raw;
    if (page >= total) return fin(R{});
    if (auto de = mem_get_entry(dst_idx, page); !de || !de->frame) {
      auto se = mem_get_entry(src_idx, page);
      if (!se || !se->frame) return fin(qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}});
      auto df = arenas_.frames.alloc();
      if (!df) return fin(qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}});
      hw.copy(arenas_.frames.phys_of(*se->frame), arenas_.frames.phys_of(*df));
      if (dst->max_prot == PageProt::ReadExec) hw.sync_instructions(arenas_.frames.phys_of(*df));
      if (auto* dme = mem_entry_mut(dst_idx, page)) *dme = PageEntry{*df, false};
    }
    return yield(CloneCopy{MemPage{page + 1u}});
  }

  // Re-installs the page's PTEs in every mapping of the memory from its current entry.
  template <HwDevice H>
  void reinstall_page(H& hw, SlotIdx<MemoryTag> mem_idx, u32 page) noexcept {
    const auto* mem = arenas_.memories.get_idx(mem_idx);
    auto e = mem_get_entry(mem_idx, page);
    if (mem == nullptr || !e || !e->frame) return;
    const u64 gran = granule_bytes(config_.granule);
    for (auto c = next_mapping_of(mem_idx, 0); c; c = next_mapping_of(mem_idx, *c + 1u)) {
      const auto* m = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(*c));
      const auto& mb = m->backing.template get<MapBackingMemory>();
      const u32 n = static_cast<u32>(m->va_range.len() / gran);
      if (m->prot == PageProt::None || page < mb.page_offset.raw || page >= mb.page_offset.raw + n) continue;
      const auto* reg = arenas_.regions.get_idx(m->region);
      if (reg == nullptr) continue;
      const PageProt hw_prot = (e->cow && m->prot == PageProt::ReadWrite) ? PageProt::ReadOnly : m->prot;
      (void)hw.map(reg->owner.idx, Va{m->va_range.base.raw + static_cast<u64>(page - mb.page_offset.raw) * gran},
                   arenas_.frames.phys_of(*e->frame), hw_prot, mem->coherence);
    }
  }

  template <HwDevice H>
  BreakStep step_break_unit(H& hw, SlotIdx<MemoryTag> mem_idx, MemPage mpage, const BreakPhase& phase) noexcept {
    using R = qstd::Expected<void, SyscallError>;
    auto yield = [](BreakPhase p) noexcept { return BreakStep{StepKind::Yield, p, qstd::nullopt}; };
    auto fin = [](R r) noexcept { return BreakStep{StepKind::Done, qstd::nullopt, r}; };
    const auto* mem = arenas_.memories.get_idx(mem_idx);
    if (mem == nullptr) return fin(qstd::Unexpected{SyscallError{StateError::PeerDead}});
    const u32 page = mpage.raw;
    const u64 gran = granule_bytes(config_.granule);
    if (const auto* um = phase.get_if<BreakUnmap>()) {
      TouchedSpaces touched = um->touched;
      if (um->cursor) {
        if (const auto* m = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(*um->cursor))) {
          const auto& mb = m->backing.template get<MapBackingMemory>();
          const u32 n = static_cast<u32>(m->va_range.len() / gran);
          if (page >= mb.page_offset.raw && page < mb.page_offset.raw + n) {
            if (const auto* reg = arenas_.regions.get_idx(m->region)) {
              const SlotIdx<DomainTag> space = reg->owner.idx;
              if (auto t2 = touched.inserting(space)) {
                touched = *t2;
                hw.unmap(space, Va{m->va_range.base.raw + static_cast<u64>(page - mb.page_offset.raw) * gran});
              } else {
                return yield(BreakFlush{touched, qstd::nullopt, false, um->cursor});
              }
            }
          }
        }
        return yield(BreakUnmap{next_mapping_of(mem_idx, *um->cursor + 1u), touched});
      }
      if (!touched.empty()) return yield(BreakFlush{touched, qstd::nullopt, true, qstd::nullopt});
      return yield(BreakCopy{});
    }
    if (const auto* fl = phase.get_if<BreakFlush>()) {
      const FlushEpoch ep = fl->epoch ? FlushEpoch{*fl->epoch} : flush_touched(hw, fl->touched);
      switch (hw.flush_status(ep)) {
        case SyncStatus::Pending:
          return BreakStep{StepKind::PendingHw, BreakPhase{BreakFlush{fl->touched, ep.raw, fl->then_copy, fl->then_cursor}},
                           qstd::nullopt};
        case SyncStatus::Failed:
          // The unmapped PTEs come back, or the page faults for good (Swift bd9095f).
          reinstall_page(hw, mem_idx, page);
          return fin(qstd::Unexpected{SyscallError{StateError::Busy}});
        case SyncStatus::Done:
          if (fl->then_copy) return yield(BreakCopy{});
          return yield(BreakUnmap{fl->then_cursor, {}});
      }
    }
    // Copy: the page's PTEs are unmapped and flushed.
    auto* entry = mem_entry_mut(mem_idx, page);
    if (entry == nullptr) return fin(R{});
    if (!entry->cow || !entry->frame) {
      // Every exit re-installs the PTEs the unmap phase removed (Swift bd9095f); only a CoW
      // page with no frame fails.
      const bool cow = entry->cow;
      reinstall_page(hw, mem_idx, page);
      if (cow) return fin(qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}});
      return fin(R{});
    }
    const SlotIdx<FrameTag> old_frame = *entry->frame;
    auto new_frame = arenas_.frames.alloc();
    if (!new_frame) {
      reinstall_page(hw, mem_idx, page);  // as above
      return fin(qstd::Unexpected{SyscallError{ResourceError::ArenaExhausted}});
    }
    hw.copy(arenas_.frames.phys_of(old_frame), arenas_.frames.phys_of(*new_frame));
    *entry = PageEntry{*new_frame, false};
    // Each mapping page's map count moves to the copy (C++ bookkeeping), then the PTEs return.
    for (auto c = next_mapping_of(mem_idx, 0); c; c = next_mapping_of(mem_idx, *c + 1u)) {
      const auto* m = arenas_.mappings.get_idx(*SlotIdx<MapRecTag>::from_raw(*c));
      const auto& mb = m->backing.template get<MapBackingMemory>();
      const u32 n = static_cast<u32>(m->va_range.len() / gran);
      if (page < mb.page_offset.raw || page >= mb.page_offset.raw + n) continue;
      arenas_.frames.dec_map_ref(old_frame, flush_done_fn(hw));
      (void)arenas_.frames.inc_map_ref(*new_frame);
    }
    arenas_.frames.dec_sharer(old_frame, flush_done_fn(hw));
    reinstall_page(hw, mem_idx, page);
    return fin(R{});
  }
};

}  // namespace quark::core
