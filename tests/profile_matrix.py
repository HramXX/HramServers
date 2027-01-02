"""Real loopback only. Supply a local Xray binary and OpenSSL."""
import argparse,concurrent.futures,hashlib,json,os,platform,shutil,subprocess,sys
from pathlib import Path
ROOT=Path(__file__).resolve().parents[1]

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument('binary',type=Path)
    parser.add_argument('openssl')
    parser.add_argument('--jobs',type=int,choices=[1,2,3],default=1)
    args=parser.parse_args()
    binary=args.binary.resolve(strict=True)
    digest=hashlib.sha256(binary.read_bytes()).hexdigest()
    pins=json.loads((ROOT/'xray-pins.json').read_bytes())['linux-x86_64']
    expected={'Linux':pins['binary'],'Windows':'c23874c287c218c3371bb115a9e95d30fa722725899b7e1e11b3fcf3006b9a40'}
    if digest!=expected.get(platform.system()):raise SystemExit('Xray SHA-256 mismatch')
    if subprocess.check_output([str(binary),'version'],text=True).split()[1]!=pins['version']:raise SystemExit('Wrong Xray version')
    openssl=shutil.which(args.openssl)
    if not openssl:raise SystemExit('Need openssl')
    env=dict(os.environ,PATH=str(Path(openssl).parent)+os.pathsep+os.environ['PATH'])
    def run(pair):
        wire,mode=pair
        cmd=[sys.executable,'-B','-u',str(ROOT/'tests/xray_loopback.py'),str(binary),openssl,'--wire',wire]
        if mode=='reality':cmd.append('--reality')
        result=subprocess.run(cmd,capture_output=True,text=True,timeout=300,env=env)
        ok=result.returncode==0 and 'PASS fresh subscription after rotation and Xray restart' in result.stdout
        lines=[l for l in result.stdout.splitlines() if l.startswith('PASS')]
        print(wire,mode,'PASS' if ok else 'FAIL',len(lines),'checks',flush=True)
        return ok
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        results=list(pool.map(run,[(w,t) for w in ('vision','grpc','xhttp','tcp') for t in ('tls','reality')]))
    if not all(results):raise SystemExit('Loopback failure. Repeat the failed case using xray_loopback.py')

if __name__=='__main__':main()
