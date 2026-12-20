/* Redmi Pad 2022 (yunluo) — MediaTek MT6789/MT8781 (Helio G99), kernel 5.10.198
 * Compact waiter (10 words), C ashmem (ashmem_fops symbol present, no ashmem_misc)
 * Kernel image: OS1.0.8.0.ULYCNXM boot.img (SHA-256 58a0fb9f88758b86...)
 * Offsets extracted from kallsyms recovered from vmlinux (141303 symbols).
 * kernel_phys_load / phys_offset taken from same-SoC MT6789 reference (emerald):
 *   0x40000000 (unverified on this device; override with KPHYS env if needed).
 * No copy_splice_read, no cap_capable_active (5.10 baseline).
 * ashmem_misc_fops forced to 0: disables the UMH fops-redirect path (mode 4),
 * which always failed with pwrite EINVAL on this kernel. Path B (direct PI
 * W1/W2, same as honor-brpnx1 / motogstylus2023) is used instead.
 * (ashmem_misc+0x10 fops pointer address would be 0x028D7268.)
 * configfs uses 5.10 symbol names: configfs_read_bin_file / configfs_write_bin_file.
 */
OFFSETS_ENTRY("5.10.198-android12-9-00085-g226a9632f13d-ab11136126",
  .kernel_phys_load=0x40000000, .phys_offset=0x40000000, STRUCT_OFFSETS_5_10,
  .kimage_text_base=0xffffffc008000000ULL,
  .off_init_task=0x0278BEC0, .off_init_cred=0x027A0AE0, .off_init_uts_ns=0x0278BC68,
  .off_empty_zero_page=0x0297B000, .off_root_task_group=0x02980040,
  .off_selinux_enforcing=0x02A2FB98, .off_kptr_restrict=0x0277CDE8,
  .off_selinux_blob_sizes=0x022E70B8, .off_security_hook_heads=0x022E6A28,
  .off_kmalloc_caches=0x022E6560, .off_anon_pipe_buf_ops=0x02152CE8,
  .off_ashmem_misc_fops=0, .off_ashmem_fops=0x022A49E0,
  .off_ashmem_ioctl=0x01188E68, .off_ashmem_compat_ioctl=0x01189978,
  .off_ashmem_mmap=0x011899D8, .off_ashmem_open=0x01189C18,
  .off_ashmem_release=0x01189CB8, .off_ashmem_show_fdinfo=0x01189DDC,
  .off_configfs_read_iter=0x006844C8, .off_configfs_bin_write_iter=0x00684740,
  .off_copy_splice_read=0, .off_noop_llseek=0x00542594,
  .off_cap_capable_active=0,
  .off_slide_nfulnl_logger=0x027813A0, .off_slide_loggers_0_1=0x027812D8,
  .off_slide_boot_id=0x02A4EBB5,
  .off_system_unbound_wq=0x02779E08, .off_call_usermodehelper_exec_work=0x00165CE4,
  /* 5.10.198 tuning: mm_struct cache object 0x3c0 (order-3, 34 objs/slab);
   * 5 collisions needed for a unique candidate; reclaim spray 32 x 200
   * 64KB segments; 4 tail slabs keep the base slab at the order-3 head;
   * KASLR slide is randomized, derived from perf samples. */
  .mm_struct_sz=0x3c0, .ksnitch_collisions=5,
  .skb_reclaim_sends=200, .skb_warmup_segs=0,
  .reclaim_sockets=32, .reclaim_sndbuf=8 << 20,
  .tail_pages=4, .kaslr_perf_slide=1,
),
