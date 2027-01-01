import tempfile,subprocess,sys,os,socket,time,urllib.request
from pathlib import Path
with tempfile.TemporaryDirectory() as d:
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0))
        port=str(sock.getsockname()[1])
    url='http://127.0.0.1:'+port
    proc=subprocess.Popen([sys.executable,'server.py','--db',str(Path(d)/'qa.db'),'--sample','--port',port])
    try:
        for i in range(60):
            if proc.poll()!=None:raise RuntimeError('server exited')
            try:urllib.request.urlopen(url).close();break
            except OSError:time.sleep(.15)
        subprocess.run(['node','tests/browser.cjs'],env=dict(os.environ,GRID_URL=url),check=True,timeout=100)
    finally:proc.terminate();proc.wait()
