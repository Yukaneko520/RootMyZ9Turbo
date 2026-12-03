"""Regenerate ksu_syms_<release>.h for every kernel profile.

The table is the union of the imports of every supported manager's
kernelsu.ko; only the addresses change per build.  Run this after an OTA, or
whenever a new manager has to be supported.

    python gen_syms.py [--kernel 6.1.145]

Requirements:
  *_kernel_<release>.bin.kallsyms.txt   (from _kallsyms.py)
  adb with the device attached          (to extract the manager modules)

The manager modules are read from the installed APKs via `pm path` plus the
APKs under ..\\RootManager.  Each is extracted on the device with
`ksud debug extract-binary`, because the ksud binaries are ARM and cannot run
on the host.
"""
import argparse
import os
import shutil
import struct
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
ADB = os.environ.get('ADB', r'H:\Android\Sdk\platform-tools\adb.exe')

# Managers installed on the device are found through pm; these are the ones
# shipped in the repository for offline use.
APK_DIR = os.path.join(ROOT, 'RootManager')


def adb(*args):
    return subprocess.run([ADB] + list(args), capture_output=True)


def read_imports(ko):
    """Undefined symbols of an ELF64 relocatable module."""
    if ko[:4] != b'\x7fELF':
        return set()
    sh = int.from_bytes(ko[0x28:0x30], 'little')
    ent = int.from_bytes(ko[0x3a:0x3c], 'little')
    num = int.from_bytes(ko[0x3c:0x3e], 'little')
    shstr = int.from_bytes(ko[0x3e:0x40], 'little')
    if not sh or not ent:
        return set()
    symtab = strtab = None
    for i in range(num):
        h = sh + i * ent
        name_off = int.from_bytes(ko[h:h + 4], 'little')
        str_off = int.from_bytes(ko[sh + shstr * ent + 24:sh + shstr * ent + 32],
                                 'little')
        end = ko.index(b'\0', str_off + name_off)
        nm = ko[str_off + name_off:end]
        if nm == b'.symtab':
            symtab = i
        elif nm == b'.strtab':
            strtab = i
    if symtab is None or strtab is None:
        return set()
    sym_off = int.from_bytes(ko[sh + symtab * ent + 24:sh + symtab * ent + 32], 'little')
    sym_sz = int.from_bytes(ko[sh + symtab * ent + 32:sh + symtab * ent + 40], 'little')
    str_off = int.from_bytes(ko[sh + strtab * ent + 24:sh + strtab * ent + 32], 'little')
    out = set()
    for x in range(0, sym_sz, 24):
        name = int.from_bytes(ko[sym_off + x:sym_off + x + 4], 'little')
        shndx = int.from_bytes(ko[sym_off + x + 6:sym_off + x + 8], 'little')
        if shndx != 0 or not name:
            continue
        end = ko.index(b'\0', str_off + name)
        out.add(ko[str_off + name:end].decode())
    return out


def module_from_apk(apk_path, label, tmp):
    """Extract kernelsu.ko from a manager APK using its own ksud."""
    if not os.path.exists(apk_path):
        print(f'  {label}: apk missing')
        return set()
    z = zipfile.ZipFile(apk_path)
    ksud = None
    for nm in z.namelist():
        if nm.endswith('.so') and '/arm64-v8a/' in nm:
            data = z.read(nm)
            if b'extract-binary' in data:
                ksud = data
                break
    if not ksud:
        print(f'  {label}: no ksud with extract-binary')
        return set()

    local = os.path.join(tmp, 'k.so')
    open(local, 'wb').write(ksud)
    adb('push', local, '/data/local/tmp/gs.so')
    adb('shell', 'chmod 755 /data/local/tmp/gs.so')
    r = adb('shell',
            '/data/local/tmp/gs.so debug extract-binary '
            'android14-6.1_kernelsu.ko /data/local/tmp/gs.ko; '
            'wc -c < /data/local/tmp/gs.ko 2>/dev/null')
    size = (r.stdout or b'').decode().strip().splitlines()
    size = size[-1] if size else '0'
    if not size.isdigit() or int(size) <= 1000:
        print(f'  {label}: module not embedded for android14-6.1')
        return set()

    dst = os.path.join(tmp, 'ko')
    adb('pull', '/data/local/tmp/gs.ko', dst)
    imp = read_imports(open(dst, 'rb').read())
    print(f'  {label}: {len(imp)} imports')
    return imp


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--kernel', action='append',
                    help='kernel release to generate (default: all found)')
    args = ap.parse_args()

    print('collecting manager modules')
    union = set()
    tmp = tempfile.mkdtemp()
    try:
        # managers installed on the device
        listing = (adb('shell', 'pm list packages').stdout or b'').decode()
        installed = [p.split(':', 1)[1].strip()
                     for p in listing.splitlines() if p.startswith('package:')]
        installed = [p for p in installed
                     if any(k in p.lower() for k in
                            ('kernelsu', 'sukisu', 'ksunext', 'bakasu',
                             'resukisu', 'yukisu', 'fina'))]
        for pkg in installed:
            path = (adb('shell', f'pm path {pkg}').stdout or b'').decode()
            if 'package:' not in path:
                continue
            apk = path.split('package:', 1)[1].splitlines()[0].strip()
            pulled = os.path.join(tmp, 'a.apk')
            adb('pull', apk, pulled)
            if os.path.exists(pulled):
                union |= module_from_apk(pulled, pkg, tmp)

        # the repository copies: try every APK and let module_from_apk decide,
        # because the file name does not always carry the ABI (KernelSU-Next's
        # release APK does not).
        if os.path.isdir(APK_DIR):
            for f in sorted(os.listdir(APK_DIR)):
                if f.endswith('.apk'):
                    union |= module_from_apk(os.path.join(APK_DIR, f), f, tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
        adb('shell', 'rm -f /data/local/tmp/gs.so /data/local/tmp/gs.ko')

    if not union:
        print('no manager modules found; nothing to do')
        return 1
    print(f'\nunion imports: {len(union)}')

    # kernel releases available in the workspace
    releases = args.kernel
    if not releases:
        releases = []
        for f in os.listdir(ROOT):
            if f.startswith('_kernel_') and f.endswith('.bin.kallsyms.txt'):
                releases.append(f[len('_kernel_'):-len('.bin.kallsyms.txt')])
        releases.sort()
    if not releases:
        print('no _kernel_*.bin.kallsyms.txt found; run _kallsyms.py first')
        return 1

    bad = 0
    for rel in releases:
        kall_path = os.path.join(ROOT, f'_kernel_{rel}.bin.kallsyms.txt')
        if not os.path.exists(kall_path):
            print(f'{rel}: missing {os.path.basename(kall_path)}')
            bad = 1
            continue
        kall = {}
        for line in open(kall_path):
            a, k, n = line.split()
            kall[n] = int(a, 16)

        missing = sorted(u for u in union if u not in kall)
        rows = sorted((u, kall[u]) for u in union if u in kall)
        out = [f'/* generated: {rel} link addresses for the manager KO imports',
               ' * union of the supported managers\' kernelsu.ko modules.',
               ' * Addresses are per build -- they differ between kernels, so',
               ' * this file is selected together with target-<release>.h by',
               ' * build.cmd.  Regenerate after an OTA with gen_syms.py. */',
               'struct ksu_sym { const char *n; unsigned long long a; };',
               'static const struct ksu_sym ksu_syms[] = {']
        for n, a in rows:
            out.append(f'    {{"{n}", {a:#x}ULL}},')
        out.append('};')
        out.append(f'#define KSU_SYM_COUNT {len(rows)}')

        dst = os.path.join(HERE, f'ksu_syms_{rel}.h')
        open(dst, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
        print(f'{rel}: {len(rows)} entries -> ksu_syms_{rel}.h')
        if missing:
            bad = 1
            print(f'{rel}: {len(missing)} import(s) absent from kallsyms:')
            for m in missing:
                print('    ', m)

    return bad


if __name__ == '__main__':
    sys.exit(main())
