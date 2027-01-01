"""Disposable loopback release for a dedicated Linux test VM only."""
import http.server,os,subprocess,sys,tempfile
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT))
import release

class Assets(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        data=self.server.assets.get(self.path)
        if data is None:return self.send_error(404)
        self.send_response(200)
        self.send_header('Content-Length',str(len(data)))
        self.end_headers()
        self.wfile.write(data)

def main():
    os.umask(0o077)
    with tempfile.TemporaryDirectory() as d,http.server.ThreadingHTTPServer(('127.0.0.1',0),Assets) as srv:
        w=Path(d)
        key=w/'ephemeral'
        subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True)
        release.build(ROOT,w/'out',key)
        pem=subprocess.check_output(['openssl','pkey','-in',str(key),'-pubout'])
        key.unlink()
        url='http://127.0.0.1:'+str(srv.server_port)+'/'
        srv.assets={'/'+f.name:f.read_bytes() for f in (w/'out').iterdir()}
        srv.assets['/install.sh']=release.render(ROOT,(ROOT/'VERSION').read_text().strip(),pem,url)
        print('Одноразовая VM · проверьте источник перед sudo',flush=True)
        print('curl -fsSL '+url+'install.sh | sudo env HRAM_OFFLINE=1 bash',flush=True)
        try:srv.serve_forever()
        except KeyboardInterrupt:pass

if __name__=='__main__':main()
