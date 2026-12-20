import requests, zlib, sys, time

def tio_run(code, input_text='', lang='cpp-gcc', timeout=120):
    c=code.encode()
    inp=input_text.encode()
    state=b'Vlang\x001\x00'+lang.encode()+b'\x00'
    state+=b'F.code.tio\x00'+str(len(c)).encode()+b'\x00'+c
    state+=b'F.input.tio\x00'+str(len(inp)).encode()+b'\x00'+inp
    state+=b'R'
    co=zlib.compressobj(9,zlib.DEFLATED,-15); data=co.compress(state)+co.flush()
    s=requests.Session(); s.trust_env=False
    r=s.post('https://tio.run/cgi-bin/run/api/',data=data,timeout=timeout)
    return r.content.decode('utf-8','replace')

if __name__=='__main__':
    code=open(sys.argv[1]).read()
    inp=open(sys.argv[2]).read() if len(sys.argv)>2 else ''
    t=time.time(); out=tio_run(code,inp)
    print('ELAPSED',round(time.time()-t,2))
    print(out)
