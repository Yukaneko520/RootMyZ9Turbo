/* Generated from the 6.1.145 Image + BTF by gen_targets.py. Do not edit. */
#ifndef TARGET_6_1_145_H
#define TARGET_6_1_145_H

#define TARGET_PROFILE "6.1.145"
#define TARGET_BUILD_TAG "histogram-native-1.0"

/* Link-time kernel symbols (Image kallsyms, _text = 0xffffffc008000000). */
#define SYM_TRACE_EVENT_REG    0xffffffc00820f108ULL
#define SYM_GLOBAL_TRACE       0xffffffc00a2787c0ULL
#define SYM_NAMED_TRIGGERS     0xffffffc00a27aa68ULL
#define SYM_TRIGGER_HIST_CMD   0xffffffc00a27af80ULL
#define SYM_INIT_TASK          0xffffffc00a1dfc00ULL
#define SYM_OK_TO_FREE         0xffffffc00a44a77cULL
#define SYM_SELINUX_STATE      0xffffffc00a5586a8ULL
#define SYM_TP_SYS_EXIT        0xffffffc00a3cb2c0ULL
#define SYM_SYSCTL_BOOTID      0xffffffc00a579cc8ULL

/* kmem trace records: return address (call + 4) of the allocation call. */
#define CRED_SITE_STATIC       0xffffffc0080e9a30ULL
#define CRED_SITE_LOW21        0xe9a30ULL
#define TASK_SITE_STATIC       0xffffffc0080ae0b0ULL
#define TASK_SITE_LOW21        0xae0b0ULL
#define TASK_ALLOC_BYTES       0x1500ULL
#define TASK_ALLOC_MAX         0x1780ULL

/* BTF struct offsets (vmlinux.btf). */
#define TS_TASKS               0x550U
#define TS_PID                 0x630U
#define TS_REAL_CRED           0x830U
#define TS_CRED                0x838U
#define TI_FLAGS               0x000U
#define TI_CPU                 0x028U
#define TP_NAME                0x000U
#define TP_SCKEY               0x018U
#define TP_ITER                0x028U
#define TP_FUNCS               0x040U
#define CRED_UID               0x004U
#define CRED_GID               0x008U
#define CRED_SUID              0x00cU
#define CRED_SGID              0x010U
#define CRED_EUID              0x014U
#define CRED_EGID              0x018U
#define CRED_FSUID             0x01cU
#define CRED_FSGID             0x020U
#define CRED_SECUREBITS        0x024U
#define CRED_CAP_INH           0x028U
#define CRED_CAP_PERM          0x030U
#define CRED_CAP_EFF           0x038U
#define CRED_CAP_BSET          0x040U
#define CRED_CAP_AMB           0x048U
#define CRED_SECURITY          0x078U
#define CRED_USER              0x080U
#define CRED_USER_NS           0x088U
#define CRED_UCOUNTS           0x090U
#define CRED_GROUP             0x098U
#define HTD_FILE               0x0e0U
#define TEF_CALL               0x010U
#define TEF_TR                 0x028U
#define TEF_TRIGGERS           0x038U
#define TEF_FLAGS              0x048U
#define TEF_SM_REF             0x050U
#define TEF_TM_REF             0x054U
#define TEC_CLASS              0x010U
#define TEC_TP                 0x018U
#define TEC_FLAGS              0x070U
#define TCL_SYSTEM             0x000U
#define TCL_PROBE              0x008U
#define TCL_REG                0x018U
#define TCL_FIELDS             0x030U
#define EVD_CMDOPS             0x018U
#define EVD_PRIV               0x030U
#define EVD_LIST               0x040U
#define EVD_NAME               0x050U
#define EVD_NAMED              0x058U
#define FEF_NAME               0x010U
#define FEF_TYPE               0x018U
#define FEF_FILTER_TYPE        0x020U
#define FEF_OFFSET             0x024U
#define FEF_SIZE               0x028U
#define FEF_SIGNED             0x02cU

/* .data .. __bss_stop: every static store target must land here. */
#define TARGET_BOUNDS
#define TARGET_BOUNDS_LO       0xffffffc00a1c0000ULL
#define TARGET_BOUNDS_HI       0xffffffc00a5aaec0ULL

#endif /* TARGET_6_1_145_H */
