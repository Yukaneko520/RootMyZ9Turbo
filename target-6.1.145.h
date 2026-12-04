/* Generated from the 6.1.145 Image + BTF. Do not edit. */
#ifndef TARGET_6_1_145_H
#define TARGET_6_1_145_H

#define TARGET_PROFILE "6.1.145"
#define TARGET_BUILD_TAG "wacom-native-1.0"
#define TIMER_BURST 512

#define SYM_UHID_WORKER        0xffffffc008c69c14ULL
#define SYM_INJECT_EVENT       0xffffffc008b0dba4ULL
#define SYM_SELINUX_STATE      0xffffffc00a5586a8ULL
#define SYM_INIT_CRED          0xffffffc00a1f24f0ULL
#define SYM_PER_CPU_OFFSET     0xffffffc00a1cb830ULL
#define SYM_RUNQUEUES          0xffffffc00a1a1e40ULL
#define SYM_INPUT_DEV_LIST     0xffffffc00a373900ULL
#define SYM_INIT_TASK          0xffffffc00a1dfc00ULL
#define SYM_ROOT_USER          0xffffffc00a1f11c8ULL
#define SYM_INIT_USER_NS       0xffffffc00a1f0f30ULL
#define SYM_INIT_UCOUNTS       0xffffffc00a1f2a78ULL
#define SYM_TP_SYS_EXIT        0xffffffc00a3cb2c0ULL
#define SYM_PANIC_ON_WARN      0xffffffc00a1cae08ULL
#define SYM_SYSCTL_BOOTID      0xffffffc00a579cc8ULL

#define IDEV_EVBIT              0x028U
#define IDEV_SWBIT              0x0c8U
#define IDEV_SW                 0x1d0U
#define IDEV_EVENT              0x1f0U
#define IDEV_GRAB               0x1f8U
#define IDEV_EVENT_LOCK         0x200U
#define IDEV_NUM_VALS           0x5f8U
#define IDEV_MAX_VALS           0x5fcU
#define IDEV_VALS               0x600U
#define IDEV_ABSBIT             0x098U
#define IDEV_ABSINFO            0x158U
#define IDEV_HLIST              0x5d8U
#define IDEV_INHIBITED          0x628U
#define IH_OPEN                 0x008U
#define IH_DEV                0x018U
#define IH_HANDLER            0x020U
#define IHANDLER_EVENT              0x008U
#define IHANDLER_EVENTS             0x010U
#define UHID_INPUT_BUF          0x050U
#define UHID_INPUT_DATA         0x056U
#define UHID_WAITQ              0x1170U
#define UHID_OUTQ               0x1190U
#define UHID_WORKER             0x2400U
#define UHID_DEV_REQ            9272ULL
#define UHID_DEV_ALLOC          16384ULL
#define CRED_UID                0x004U
#define CRED_EUID               0x014U
#define CRED_FSUID              0x01cU
#define CRED_CAP_PERMITTED      0x030U
#define CRED_CAP_EFFECTIVE      0x038U
#define CRED_CAP_BSET           0x040U
#define CRED_SECURITY           0x078U
#define TS_REAL_CRED          0x830U
#define TS_CRED               0x838U
#define TS_COMM               0x848U
#define TP_FUNCS              0x040U
#define TI_FLAGS              0x000U
#define TI_CPU                0x028U

#define TIMER_SITE_STATIC     0xffffffc0081a2c34ULL
#define TIMER_SITE_LOW21      0x1a2c34ULL
#define TIMER_ALLOC 0x108ULL
#define CRED_SITE_LOW21       0xe9a30ULL
#define CRED_SITE_STATIC      0xffffffc0080e9a30ULL
#define TASK_SITE_LOW21       0xae0b0ULL
#define TASK_ALLOC_BYTES      0x1500ULL
#define TASK_ALLOC_MAX        0x1780ULL
/* KCFI ids, read from the cf_check sites */
#define KCFI_HANDLE_EVENTS    0xbc3223e1U
#define KCFI_HANDLER_EVENT    0xc9803d90U
#define KCFI_INJECT_EVENT     0xf756b983U

/* .data .. __bss_stop: every store target must land here. */
#define TARGET_BOUNDS
#define TARGET_BOUNDS_LO      0xffffffc00a1c0000ULL
#define TARGET_BOUNDS_HI      0xffffffc00a5aaec0ULL

#endif /* TARGET_6_1_145_H */
