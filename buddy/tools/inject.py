import struct, sys
src, dst, libpath = sys.argv[1], sys.argv[2], sys.argv[3]
b = bytearray(open(src, 'rb').read())
magic, cpu, sub, ftype, ncmds, sizeofcmds, flags, res = struct.unpack_from('<IiiIIIII', b, 0)
assert magic == 0xfeedfacf, 'not thin arm64 mach-o'
# lowest file offset of any section = end of header padding
off = 32
first_sect = len(b)
for i in range(ncmds):
    cmd, csz = struct.unpack_from('<II', b, off)
    if cmd == 0x19:  # LC_SEGMENT_64
        nsect = struct.unpack_from('<I', b, off + 64)[0]
        for s in range(nsect):
            so = off + 72 + s * 80
            fo = struct.unpack_from('<I', b, so + 48)[0]
            sz = struct.unpack_from('<Q', b, so + 40)[0]
            if fo and sz: first_sect = min(first_sect, fo)
    if cmd in (0xc, 0x80000018):
        name_off = struct.unpack_from('<I', b, off + 8)[0]
        name = bytes(b[off + name_off:off + csz]).split(b'\0')[0].decode()
        assert name != libpath, 'already injected'
    off += csz
assert off == 32 + sizeofcmds
name = libpath.encode() + b'\0'
csz = (24 + len(name) + 7) & ~7
cmd = struct.pack('<IIIIII', 0x80000018, csz, 24, 2, 0x10000, 0x10000) + name.ljust(csz - 24, b'\0')
assert off + csz <= first_sect, 'no header room'
assert not any(b[off:off + csz]), 'header padding not empty'
b[off:off + csz] = cmd
struct.pack_into('<II', b, 16, ncmds + 1, sizeofcmds + csz)
open(dst, 'wb').write(b)
print('injected', libpath, 'cmdsize', csz, 'room left', first_sect - off - csz)
