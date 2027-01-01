# Explicit sandbox CLI. No production key or live checkout is accepted.
import json,os,sys,urllib.request,urllib.parse,urllib.error
from pathlib import Path
import server

def stripe(method,path,fields,key):
    if not key.startswith('sk_test_'):raise ValueError('Test key required')
    body=urllib.parse.urlencode(fields).encode() if method=='POST' else None
    request=urllib.request.Request('https://api.stripe.com/v1/checkout/sessions'+path,data=body,headers={'Authorization':'Bearer '+key,'Idempotency-Key':fields.get('client_reference_id','read')},method=method)
    try:
        with urllib.request.urlopen(request,timeout=15) as result:return json.load(result)
    except urllib.error.HTTPError as e:raise RuntimeError('Sandbox HTTP '+str(e.code)) from None

def checkout(store,ident,key,session=None,api=stripe):
    if not key.startswith('sk_test_'):raise ValueError('Test key required')
    with store.db() as c:
        bill=c.execute("SELECT * FROM invoices WHERE id=? AND state='open'",(ident,)).fetchone()
        if not bill:raise ValueError('Open invoice required')
    if session:
        if not session.startswith('cs_test_') or not session.replace('_','').isalnum():raise ValueError('Test session required')
        result=api('GET','/'+session,{},key)
    else:
        result=api('POST','',{'mode':'payment','client_reference_id':ident,'success_url':'http://127.0.0.1:4183/','cancel_url':'http://127.0.0.1:4183/','line_items[0][price_data][currency]':'rub','line_items[0][price_data][product_data][name]':'Control Grid test','line_items[0][price_data][unit_amount]':bill['amount'],'line_items[0][quantity]':1},key)
    if result.get('livemode') is not False or result.get('client_reference_id')!=ident or result.get('amount_total')!=bill['amount'] or result.get('currency')!='rub' or not result['id'].startswith('cs_test_'):raise ValueError('Checkout mismatch')
    if not session:return result['id'],result['url']
    if result['id']!=session or result.get('payment_status')!='paid':raise ValueError('No verified test payment')
    return store.invoice(dict(id=ident,state='test_paid'))

if __name__=='__main__':
    if not Path(sys.argv[1]).is_file():sys.exit('Database missing')
    print(checkout(server.Store(sys.argv[1]),sys.argv[2],os.environ['GRID_STRIPE_TEST'],*sys.argv[3:]))
