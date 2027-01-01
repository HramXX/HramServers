"""Independent, local-only Stripe event fixture. Never calls a provider."""
import argparse,os,sqlite3,sys,secrets,json,hashlib,urllib.request,urllib.error,contextlib
from pathlib import Path
import billing

def event(x,kind='checkout.session.completed'):
    paid=kind in ('checkout.session.completed','checkout.session.async_payment_succeeded')
    obj=dict(object='checkout.session',id=x['session'],livemode=False,mode='payment',client_reference_id=x['id'],
             currency=x['currency'],amount_total=x['amount'],payment_status='paid' if paid else 'unpaid',
             status='complete' if paid else 'expired',payment_intent='pi_'+secrets.token_hex(16),
             metadata={'customer':x['customer'],'plan':x['plan']})
    return dict(object='event',id='evt_'+secrets.token_hex(16),type=kind,livemode=False,data={'object':obj})

def signed(key,e,stamp=None):
    if stamp is None:stamp=billing.now()
    raw=json.dumps(e,sort_keys=True,separators=(',',':')).encode()
    return raw,'t='+str(stamp)+',v1='+billing.sign(key,raw,stamp)

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a):raise ValueError('Redirect refused')

def main():
    p=argparse.ArgumentParser()
    p.add_argument('action',choices=['create-key','paid','failed','expired'])
    p.add_argument('key',type=Path)
    p.add_argument('--db',type=Path)
    p.add_argument('--order')
    p.add_argument('--port',type=int,default=4286)
    a=p.parse_args()
    if a.action=='create-key':
        os.umask(0o077)
        with a.key.open('xb') as f:f.write(secrets.token_bytes(32))
        return
    if not a.db or not a.db.is_file() or not a.order or not 1<=a.port<=65535:p.error('Missing lab database or order')
    key=billing.read_key(a.key)
    with contextlib.closing(sqlite3.connect(a.db.resolve().as_uri()+'?mode=ro',uri=True)) as c:
        c.row_factory=sqlite3.Row
        if c.execute('SELECT lab FROM commerce').fetchone()[0]!=hashlib.sha256(key).hexdigest():sys.exit('Wrong laboratory')
        x=c.execute("SELECT * FROM orders WHERE id=? AND state='pending'",(a.order,)).fetchone()
        if not x:sys.exit('No pending order')
    kind={'paid':'completed','failed':'async_payment_failed','expired':'expired'}[a.action]
    raw,sig=signed(key,event(x,'checkout.session.'+kind))
    req=urllib.request.Request('http://127.0.0.1:'+str(a.port)+'/api/hooks/stripe-test',data=raw,headers={'Stripe-Signature':sig,'Content-Type':'application/json'})
    with urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect()).open(req,timeout=10) as r:print(r.read(512).decode())

if __name__=='__main__':main()
