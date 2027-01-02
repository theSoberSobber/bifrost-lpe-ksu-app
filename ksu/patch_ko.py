#!/usr/bin/env python3
"""Resolve non-exported symbols in a kernel .ko using a vmlinux symbol table.

Symbols the kernel exports (__ksymtab_*) are left undefined so the module
loader resolves them normally. Symbols that exist in the kernel but are not
exported are converted to SHN_ABS symbols with their kernel address, which the
4.9 arm64 module loader accepts (simplify_symbols: case SHN_ABS).
"""
import struct, subprocess, sys

def parse_vmlinux(path):
    out = subprocess.check_output(['aarch64-linux-gnu-nm', path]).decode()
    exported, allsym = set(), {}
    for line in out.splitlines():
        p = line.split()
        if len(p) != 3:
            continue
        addr, typ, name = p
        if typ in 'tTwW':  # skip local text symbols for safety? keep global only below
            pass
        if name.startswith('__ksymtab_') and typ in 'tTrRdD':
            exported.add(name[len('__ksymtab_'):])
        if typ in 'TtDdBbRrWwVv':
            if name not in allsym:
                allsym[name] = int(addr, 16)
    return exported, allsym

def patch_ko(ko_path, out_path, exported, allsym):
    data = bytearray(open(ko_path, 'rb').read())
    assert data[:4] == b'\x7fELF' and data[4] == 2, 'ELF64 expected'
    e_shoff, = struct.unpack_from('<Q', data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from('<HHH', data, 0x3a)
    shdrs = []
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        shdrs.append(struct.unpack_from('<IIQQQQIIQQ', data, off))
    symtab = None
    for sh in shdrs:
        if sh[1] == 2:  # SHT_SYMTAB
            symtab = sh
            break
    assert symtab, 'no symtab'
    sym_off, sym_size, link = symtab[4], symtab[5], symtab[6]
    strtab = shdrs[link]
    str_off = strtab[4]
    n = sym_size // 24
    resolved, left, missing = [], 0, []
    for i in range(n):
        off = sym_off + i * 24
        st_name, st_info, st_other, st_shndx, st_value, st_size = struct.unpack_from('<IBBHQQ', data, off)
        if st_shndx != 0 or st_name == 0:
            continue
        end = data.find(b'\0', str_off + st_name)
        name = data[str_off + st_name:end].decode('utf-8', 'replace')
        if name in exported:
            left += 1
            continue
        if name in allsym:
            addr = allsym[name]
            struct.pack_into('<H', data, off + 6, 0xfff1)  # SHN_ABS
            struct.pack_into('<Q', data, off + 8, addr)
            resolved.append((name, addr))
        else:
            missing.append(name)
    open(out_path, 'wb').write(data)
    print(f'resolved {len(resolved)} non-exported symbols, left {left} for kernel, missing {len(missing)}')
    for name, addr in resolved:
        print(f'  ABS {name} = 0x{addr:x}')
    if missing:
        print('MISSING:', missing)
        return 1
    return 0

if __name__ == '__main__':
    ko, vmlinux, out = sys.argv[1], sys.argv[2], sys.argv[3]
    exported, allsym = parse_vmlinux(vmlinux)
    sys.exit(patch_ko(ko, out, exported, allsym))
