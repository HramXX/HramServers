"""Exercise exported files with official CLIs, using temporary trust and local ports only."""
import json, subprocess, time, urllib.request
from pathlib import Path

def start(*args,**kwargs):
    # Retry CreateProcess sharing violations only. Never retry a running client or a traffic failure.
    for attempt in range(11):
        try:return subprocess.Popen(*args,**kwargs)
        except PermissionError as e:
            if getattr(e,'winerror',None)!=32 or attempt==10:raise
            time.sleep(.4)

def exercise(url,wire,reality,d,cert,binaries,socksport,origin,fetch):
    for fmt,binary in zip(('xray','sing-box','mihomo'),binaries,strict=True):
        if wire in ('hy2','tuic','anytls') and fmt=='xray':continue
        if wire=='xhttp' and fmt=='sing-box':continue
        with urllib.request.urlopen(url+'/'+fmt,timeout=6) as response:
            cfg=json.load(response)
        file=d/('profile.yaml' if fmt=='mihomo' else 'profile.json')
        if fmt=='xray':
            check=['run','-test','-config',str(file)]
            run=['run','-config',str(file)]
        elif fmt=='sing-box':
            check=['check','-c',str(file)]
            run=['run','-c',str(file)]
        else:
            run=['-d',str(d),'-f',str(file)]
            check=['-t',*run]
        def validate():
            file.write_text(json.dumps(cfg),encoding='utf8')
            r=subprocess.run([binary,*check],cwd=d,capture_output=True,timeout=18)
            if r.returncode:raise RuntimeError(fmt+' validation failed')
        validate()
        if fmt=='xray':
            cfg['inbounds'][0]['port']=socksport
            v=cfg['outbounds'][0]
            v['settings']['address']='127.0.0.1'
            if not reality and wire!='ss2022':v['streamSettings']['tlsSettings']['certificates']=[dict(usage='verify',certificateFile=str(cert))]
        elif fmt=='sing-box':
            cfg['inbounds'][0]['listen_port']=socksport
            v=cfg['outbounds'][1]
            v['server']='127.0.0.1'
            if not reality and wire!='ss2022':v['tls']['certificate_path']=str(cert)
        else:
            cfg['socks-port']=socksport
            cfg['proxies'][0]['server']='127.0.0.1'
            if wire in ('hy2','tuic'):
                import hashlib,ssl
                cfg['proxies'][0]['fingerprint']=hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
            if not reality and wire!='ss2022':cfg['tls']={'custom-certifactes':[cert.read_text()]}
        validate()
        with (d/'diagnostics').open('wb') as log:
            proc=start([binary,*run],cwd=d,stdout=log,stderr=log)
            try:
                time.sleep(1)
                assert proc.poll() is None,fmt
                fetch(socksport,origin)
                print('PASS',fmt,wire,'AEAD' if wire=='ss2022' else 'REALITY' if reality else 'TLS',flush=True)
            finally:
                proc.terminate();proc.wait(timeout=8)
