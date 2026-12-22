"""Minimal CFB reader + MS-OVBA decompressor to inspect vbaProject.bin."""
import struct, sys
def cfb(data):
    ss=1<<struct.unpack_from('<H',data,30)[0]; mss=1<<struct.unpack_from('<H',data,32)[0]
    nfat=struct.unpack_from('<I',data,44)[0]; dirstart=struct.unpack_from('<I',data,48)[0]
    cutoff=struct.unpack_from('<I',data,56)[0]; minifat_start=struct.unpack_from('<I',data,60)[0]
    difat=list(struct.unpack_from('<109I',data,76))
    sec=lambda i: data[512+i*ss:512+(i+1)*ss]
    fat=[]
    for s in difat[:nfat]: fat+=struct.unpack('<%dI'%(ss//4),sec(s))
    def chain(st):
        out=[]
        while st<0xFFFFFFFA: out.append(st); st=fat[st]
        return out
    dirdata=b''.join(sec(s) for s in chain(dirstart))
    ents=[]
    for i in range(len(dirdata)//128):
        e=dirdata[i*128:(i+1)*128]; nl=struct.unpack_from('<H',e,64)[0]
        name=e[:max(nl-2,0)].decode('utf-16le'); typ=e[66]
        l,r,c=struct.unpack_from('<III',e,68); st=struct.unpack_from('<I',e,116)[0]; sz=struct.unpack_from('<Q',e,120)[0]
        ents.append(dict(name=name,type=typ,left=l,right=r,child=c,start=st,size=sz))
    root=ents[0]; ministream=b''.join(sec(s) for s in chain(root['start'])) if root['start']<0xFFFFFFFA else b''
    minifat=[]
    for s in (chain(minifat_start) if minifat_start<0xFFFFFFFA else []): minifat+=struct.unpack('<%dI'%(ss//4),sec(s))
    def read(e):
        if e['size']<cutoff:
            out=b'';st=e['start']
            while st<0xFFFFFFFA: out+=ministream[st*mss:(st+1)*mss]; st=minifat[st]
            return out[:e['size']]
        return b''.join(sec(s) for s in chain(e['start']))[:e['size']]
    paths={}
    def walk(i,prefix):
        if i>=0xFFFFFFFA: return
        e=ents[i]; walk(e['left'],prefix); walk(e['right'],prefix)
        p=prefix+e['name']; paths[p]=e
        if e['type'] in (1,5): walk(e['child'],p+'/')
    walk(root['child'],'')
    return {p:(read(e) if e['type']==2 else None) for p,e in paths.items()}
def decompress(b):
    assert b[0]==1; i=1; out=bytearray()
    while i<len(b):
        hdr=struct.unpack_from('<H',b,i)[0]; size=(hdr&0x0FFF)+3; comp=hdr&0x8000; end=i+size; i+=2
        start=len(out)
        if not comp: out+=b[i:i+4096]; i+=4096; continue
        while i<end:
            flags=b[i]; i+=1
            for bit in range(8):
                if i>=end: break
                if not flags&(1<<bit): out.append(b[i]); i+=1
                else:
                    tok=struct.unpack_from('<H',b,i)[0]; i+=2
                    d=len(out)-start; bc=max((d-1).bit_length(),4)
                    lm=0xFFFF>>bc; off=(tok>>(16-bc))+1; ln=(tok&lm)+3
                    for _ in range(ln): out.append(out[-off])
    return bytes(out)
def modules(path):
    import zipfile
    data=zipfile.ZipFile(path).read('xl/vbaProject.bin') if path.endswith(('.xlsm','.xlsx')) else open(path,'rb').read()
    st=cfb(data)
    d=decompress(st['VBA/dir']); i=0; mods=[]; cur={}
    while i<len(d):
        rid,sz=struct.unpack_from('<HI',d,i); i+=6
        if rid==9: sz=6
        val=d[i:i+sz]; i+=sz
        if rid==0x19: cur={'name':val.decode('latin1')}
        elif rid==0x1A: cur['stream']=val.decode('latin1')
        elif rid==0x31: cur['offset']=struct.unpack('<I',val)[0]
        elif rid==0x21: cur['type']='std'
        elif rid==0x22: cur['type']='doc'
        elif rid==0x2B: mods.append(cur)
    out={}
    for m in mods:
        raw=st['VBA/'+m['stream']]; out[m['name']]=(m.get('type'),decompress(raw[m['offset']:]).decode('latin1'))
    return st, out
