"""Render only entitled VLESS endpoints. No local files, DNS rules or remote providers."""
from urllib.parse import urlsplit,parse_qsl,unquote

FORMATS=('xray','sing-box','mihomo')
def supports(fmt,wire):
    return fmt in FORMATS and wire in ('tcp','vision','grpc','xhttp') and not (fmt=='sing-box' and wire=='xhttp')

def outbound(fmt,link,index):
    u=urlsplit(link)
    q=dict(parse_qsl(u.query,strict_parsing=True))
    net=q['type']
    reality=q['security']=='reality'
    label=f"HS {index} · {unquote(u.fragment)}"
    flow={'flow':q['flow']} if 'flow' in q else {}
    alpn={'alpn':['h2']} if 'alpn' in q else {}
    if fmt=='xray':
        stream=dict(network='raw' if net=='tcp' else net,security=q['security'])
        if reality:
            stream['realitySettings']=dict(serverName=q['sni'],password=q['pbk'],shortId=q['sid'],fingerprint=q['fp'])
        else:
            stream['tlsSettings']=dict(serverName=q['sni'],**alpn)
            if 'fp' in q:stream['tlsSettings']['fingerprint']=q['fp']
        if net=='grpc':stream['grpcSettings']=dict(serviceName=q['serviceName'],multiMode=False)
        if net=='xhttp':stream['xhttpSettings']=dict(path=q['path'],mode=q['mode'])
        settings=dict(address=u.hostname,port=u.port,id=u.username,encryption='none',**flow)
        return dict(tag=label,protocol='vless',settings=settings,streamSettings=stream)
    if fmt=='sing-box':
        tls=dict(enabled=True,server_name=q['sni'],**alpn)
        if 'fp' in q:tls['utls']=dict(enabled=True,fingerprint=q['fp'])
        if reality:tls['reality']=dict(enabled=True,public_key=q['pbk'],short_id=q['sid'])
        item=dict(type='vless',tag=label,server=u.hostname,server_port=u.port,uuid=u.username,tls=tls,**flow)
        if net=='grpc':item['transport']=dict(type='grpc',service_name=q['serviceName'])
        if net=='xhttp':raise ValueError('Unsupported transport')
        return item
    item=dict(name=label,type='vless',server=u.hostname,port=u.port,uuid=u.username,tls=True,servername=q['sni'],network=net,**flow,**alpn)
    if 'fp' in q:item['client-fingerprint']=q['fp']
    if reality:item['reality-opts']={'public-key':q['pbk'],'short-id':q['sid'],'support-x25519mlkem768':True}
    if net=='grpc':item['grpc-opts']={'grpc-service-name':q['serviceName']}
    if net=='xhttp':item['xhttp-opts']=dict(path=q['path'],mode=q['mode'])
    return item

def generate(data,fmt,node=None):
    items=[outbound(fmt,link,i) for i,(link,info) in enumerate(zip(data['links'],data['targets'],strict=True),1)
           if fmt in info['formats'] and (node is None or info['id']==node)]
    if not items:return None
    if fmt=='xray':
        return dict(log=dict(loglevel='warning'),inbounds=[dict(listen='127.0.0.1',port=10808,protocol='socks',settings=dict(auth='noauth'))],outbounds=items)
    if fmt=='sing-box':
        selector=dict(type='selector',tag='HramServers',outbounds=[v['tag'] for v in items])
        return dict(inbounds=[dict(type='socks',listen='127.0.0.1',listen_port=10808)],outbounds=[selector,*items],route=dict(final='HramServers'))
    return {'socks-port':10808,'allow-lan':False,'bind-address':'127.0.0.1','mode':'rule','proxies':items,
            'proxy-groups':[dict(name='HramServers',type='select',proxies=[v['name'] for v in items])],'rules':['MATCH,HramServers']}
