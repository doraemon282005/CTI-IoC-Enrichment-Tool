"""Minimal Compound File Binary (v3) writer + MS-OVBA literal compressor, used to fix ThisWorkbook's VB_Base."""
import struct, sys
sys.path.insert(0,'/tmp/lo')
import ovba
FREE, EOC, FATSECT, NOSTREAM = 0xFFFFFFFF, 0xFFFFFFFE, 0xFFFFFFFD, 0xFFFFFFFF
def ovba_compress(src):
    out = bytearray([1])
    for i in range(0, len(src), 4096):
        blk = src[i:i+4096]; body = bytearray()
        for j in range(0, len(blk), 8):
            body.append(0); body += blk[j:j+8]
        if len(body) + 2 <= 4098: out += struct.pack('<H', 0xB000 | (len(body) + 2 - 3)) + body
        elif len(blk) == 4096: out += struct.pack('<H', 0x3FFF) + blk
        else: raise ValueError("final chunk too large for literal encoding")
    return bytes(out)
def write_cfb(streams):
    ents = [{'name': 'Root Entry', 'type': 5, 'kids': []}]; stor = {}
    for path in streams:
        parts = path.split('/'); parent = 0
        for k, p in enumerate(parts):
            key = '/'.join(parts[:k+1])
            if k < len(parts) - 1:
                if key not in stor:
                    ents.append({'name': p, 'type': 1, 'kids': []}); stor[key] = len(ents) - 1
                    ents[parent]['kids'].append(stor[key])
                parent = stor[key]
            else:
                ents.append({'name': p, 'type': 2, 'kids': [], 'data': streams[path]}); ents[parent]['kids'].append(len(ents) - 1)
    for e in ents: e.update(left=NOSTREAM, right=NOSTREAM, child=NOSTREAM, start=EOC, size=0)
    keyf = lambda i: (len(ents[i]['name']), ents[i]['name'].upper())
    def build(ids):
        if not ids: return NOSTREAM
        ids = sorted(ids, key=keyf); m = len(ids) // 2
        ents[ids[m]]['left'] = build(ids[:m]); ents[ids[m]]['right'] = build(ids[m+1:])
        return ids[m]
    for e in ents:
        if e['kids']: e['child'] = build(e['kids'])
    sectors, fat = [], []
    def alloc(data):
        n = max(1, (len(data) + 511) // 512); start = len(sectors)
        data = data + b'\0' * (n * 512 - len(data))
        for k in range(n):
            sectors.append(data[k*512:(k+1)*512]); fat.append(start + k + 1 if k < n - 1 else EOC)
        return start
    mini, minifat = bytearray(), []
    for e in ents:
        if e['type'] != 2: continue
        d = e['data']; e['size'] = len(d)
        if len(d) == 0: e['start'] = EOC; continue
        if len(d) < 4096:
            n = (len(d) + 63) // 64; start = len(mini) // 64
            mini += d + b'\0' * (n * 64 - len(d))
            minifat += [start + k + 1 if k < n - 1 else EOC for k in range(n)]; e['start'] = start
        else: e['start'] = alloc(d)
    if mini: ents[0]['start'] = alloc(bytes(mini)); ents[0]['size'] = len(mini)
    mf = b''.join(struct.pack('<I', x) for x in minifat) + struct.pack('<I', FREE) * ((-len(minifat)) % 128)
    mf_start = alloc(mf) if minifat else EOC
    n_mf = (len(mf) // 512) if minifat else 0
    def dirent(e):
        nm = (e['name'] + '\0').encode('utf-16le'); b = nm + b'\0' * (64 - len(nm))
        b += struct.pack('<HBB', len(nm), e['type'], 1) + struct.pack('<III', e['left'], e['right'], e['child'])
        b += b'\0' * 16 + struct.pack('<I', 0) + b'\0' * 16 + struct.pack('<IQ', e['start'], e['size'])
        return b
    dd = b''.join(dirent(e) for e in ents)
    empty = b'\0' * 64 + struct.pack('<HBB', 0, 0, 0) + struct.pack('<III', NOSTREAM, NOSTREAM, NOSTREAM) + b'\0' * 36 + struct.pack('<IQ', 0, 0)
    dd += empty * ((-len(ents)) % 4)
    dir_start = alloc(dd)
    nfat = 1
    while (len(sectors) + nfat) > nfat * 128: nfat += 1
    fat_start = len(sectors); fat += [FATSECT] * nfat; sectors += [b''] * nfat
    fatbytes = b''.join(struct.pack('<I', x) for x in fat) + struct.pack('<I', FREE) * (nfat * 128 - len(fat))
    for k in range(nfat): sectors[fat_start + k] = fatbytes[k*512:(k+1)*512]
    hdr = bytes.fromhex('D0CF11E0A1B11AE1') + b'\0' * 16 + struct.pack('<HHHHH', 0x3E, 3, 0xFFFE, 9, 6) + b'\0' * 6
    hdr += struct.pack('<IIIIIIIII', 0, nfat, dir_start, 0, 4096, mf_start, n_mf, EOC, 0)
    hdr += b''.join(struct.pack('<I', x) for x in [fat_start + k for k in range(nfat)] + [FREE] * (109 - nfat))
    assert len(hdr) == 512
    return hdr + b''.join(sectors)
def fix_thisworkbook(src_bin, dst_bin):
    st = ovba.cfb(open(src_bin, 'rb').read())
    streams = {p: v for p, v in st.items() if v is not None}
    txt = ovba.decompress(streams['VBA/ThisWorkbook'])
    new = txt.replace(b'0{00020820-0000-0000-C000-000000000046}', b'0{00020819-0000-0000-C000-000000000046}', 1)
    streams['VBA/ThisWorkbook'] = ovba_compress(new)
    out = write_cfb(streams); open(dst_bin, 'wb').write(out)
    st2 = ovba.cfb(out)
    for p, v in streams.items(): assert st2[p] == v, p
    return new
if __name__ == '__main__':
    print(fix_thisworkbook(sys.argv[1], sys.argv[2]).decode()[:120])
