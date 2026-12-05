/* Derived from the Z10 Turbo+ (PD2507) 6.6.127 Image + BTF. Do not edit. */
#ifndef TARGET_6_6_127_H
#define TARGET_6_6_127_H

#define TARGET_PROFILE "6.6.127-android15"
#define TARGET_BUILD_TAG "wacom-native-1.0"
#define TIMER_BURST 512

#define SYM_UHID_WORKER        0xffffffc080c368b8ULL
#define SYM_INJECT_EVENT       0xffffffc080adee00ULL
#define SYM_SELINUX_STATE      0xffffffc08239a170ULL
#define SYM_INIT_CRED          0xffffffc082170670ULL
#define SYM_PER_CPU_OFFSET     0xffffffc08214b468ULL
#define SYM_RUNQUEUES          0xffffffc08212a540ULL
#define SYM_INPUT_DEV_LIST     0xffffffc08229dbe0ULL
#define SYM_INIT_TASK          0xffffffc08215e080ULL
#define SYM_ROOT_USER          0xffffffc08216f108ULL
#define SYM_INIT_USER_NS       0xffffffc08216ee78ULL
#define SYM_INIT_UCOUNTS       0xffffffc082170bd8ULL
#define SYM_TP_SYS_EXIT        0xffffffc0822f3720ULL
#define SYM_PANIC_ON_WARN      0xffffffc08214ac0cULL
#define SYM_SYSCTL_BOOTID      0xffffffc0823bb178ULL

/* input_dev: sizeof 0x660, kmalloc-2k. */
#define IDEV_EVBIT              0x028U
#define IDEV_SWBIT              0x0c8U
#define IDEV_SW                 0x1d0U
#define IDEV_EVENT              0x1f0U
#define IDEV_GRAB               0x1f8U
#define IDEV_EVENT_LOCK         0x200U
#define IDEV_NUM_VALS           0x608U
#define IDEV_MAX_VALS           0x60cU
#define IDEV_VALS               0x610U
#define IDEV_ABSBIT             0x098U
#define IDEV_ABSINFO            0x158U
#define IDEV_HLIST              0x5e8U
#define IDEV_INHIBITED          0x638U
#define IH_OPEN                 0x008U
#define IH_DEV                  0x018U
#define IH_HANDLER              0x020U
#define IHANDLER_EVENT          0x008U
#define IHANDLER_EVENTS         0x010U
/* uhid_device: sizeof 0x2430; uhid_event.u @ +4, input2.data @ u+2. */
#define UHID_INPUT_BUF          0x050U
#define UHID_INPUT_DATA         0x056U
#define UHID_WAITQ              0x1170U
#define UHID_OUTQ               0x1190U
#define UHID_WORKER             0x2400U
#define UHID_DEV_REQ            9264ULL
#define UHID_DEV_ALLOC          16384ULL

/* cred: sizeof 0xb8, cred_jar object_size 0xb8, HWCACHE_ALIGN size 0xc0. */
#define CRED_UID                0x008U
#define CRED_EUID               0x018U
#define CRED_FSUID              0x020U
#define CRED_SECUREBITS         0x028U
#define CRED_CAP_PERMITTED      0x038U
#define CRED_CAP_EFFECTIVE      0x040U
#define CRED_CAP_BSET           0x048U
#define CRED_SECURITY           0x080U

/* task_struct: sizeof 0x12c0; thread_info at +0, size 0x30. */
#define TS_REAL_CRED          0x818U
#define TS_CRED               0x820U
#define TS_COMM               0x830U
#define TP_FUNCS              0x048U
#define TI_FLAGS              0x000U
#define TI_CPU                0x028U

/* input_dev is kmalloc_trace(..., 0x660): bytes_req 1632, bytes_alloc 2048.
 * The skb spray requests 2048 (1664 data + 0x168 skb_shared_info, aligned). */
#define DEV_ALLOC_REQ         1632ULL
#define DEV_ALLOC_SIZE        2048ULL
#define SPRAY_LEN             1664UL

/* SELinux: selinux_state-1 is the last padding byte of a 4-byte spinlock.
 * security_sid_to_context_core() tests initialized with tbnz bit 0, not for
 * nonzero, so the byte must be odd.  The EV_PWR chain writes
 * 16 00 01 00 00 00 00 00 at state-1:
 *   enforcing=0, initialized=1 (exact bool value), policycap zeroed as before.
 * The switch primitive's fixed word (05 00 0e ...) leaves bit 0 clear and
 * makes SELinux treat the policy as unloaded. */
#define SELINUX_WINDOW_BACK      1
#define SELINUX_WINDOW_SYN_ZERO  0
#define SELINUX_WINDOW_VIA_CHAIN 1
#define SELINUX_WINDOW_CODE      0x0001U

/* Allocation sites (link-time). */
#define TIMER_SITE_STATIC     0xffffffc080197fe4ULL
#define TIMER_SITE_LOW21      0x197fe4ULL
#define TIMER_ALLOC           0x108ULL
#define CRED_SITE_LOW21       0xe5754ULL
#define CRED_SITE_STATIC      0xffffffc0800e5754ULL
#define TASK_SITE_LOW21       0xac790ULL
/* arch_task_struct_size starts at 0x12c0; vendor size max 0x200. */
#define TASK_ALLOC_BYTES      0x12c0ULL
#define TASK_ALLOC_MAX        0x1500ULL

/* KCFI ids, read from the cf_check sites in input_pass_values(). */
#define KCFI_HANDLE_EVENTS    0xbc3223e1U   /* input_handler.filter */
#define KCFI_HANDLER_EVENT    0xc9803d90U   /* input_handler.events */
#define KCFI_INJECT_EVENT     0xf756b983U   /* input_handler.event */
#define KCFI_DEV_EVENT        0xa094c33bU   /* input_dev.event */

/* _sdata .. __bss_stop: every store target must land here. */
#define TARGET_BOUNDS
#define TARGET_BOUNDS_LO      0xffffffc082140000ULL
#define TARGET_BOUNDS_HI      0xffffffc0823db1d8ULL

#endif /* TARGET_6_6_127_H */
