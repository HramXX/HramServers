"""Render only entitled endpoints. No local files, DNS rules or remote providers."""
import base64,json
from urllib.parse import urlsplit,parse_qsl,unquote,urlencode,quote

FORMATS=('xray','sing-box','mihomo')
def supports(fmt,wire):
    if wire=='pq':return fmt=='xray'
    if wire in ('hy2','tuic','anytls'):return fmt in ('sing-box','mihomo')
    return fmt in FORMATS and wire in ('tcp','vision','grpc','xhttp','trojan','vmess','ss2022') and not (fmt=='sing-box' and wire=='xhttp')

SS='2022-blake3-aes-128-gcm'
def share(node,credential,opts):
    if node['wire']=='ss2022':
        return f"ss://{SS}:{quote(credential,safe='')}@{node['host']}:{node['port']}#{quote(node['name'],safe='')}" 
    if node['wire']=='anytls' and opts['security']=='tls':
        return f"anytls://{credential}@{node['host']}:{node['port']}/?sni={node['host']}#{quote(node['name'],safe='')}"
    if node['wire']=='tuic' and opts['security']=='tls':
        ident,password=credential
        query=urlencode(dict(sni=node['host'],alpn='h3',congestion_control='cubic',udp_relay_mode='native'))
        return f"tuic://{ident}:{password}@{node['host']}:{node['port']}/?{query}#{quote(node['name'],safe='')}"
    if node['wire']=='hy2' and opts['security']=='tls':
        import hashlib
        name=hashlib.sha256(('hy2:'+credential).encode()).hexdigest()[:24]
        return f"hysteria2://{name}:{credential}@{node['host']}:{node['port']}/?sni={node['host']}#{quote(node['name'],safe='')}"
    if node['wire']=='trojan' and opts['security']=='reality':
        query=urlencode({k:v for k,v in opts.items() if k!='encryption'})
        return f"trojan://{credential}@{node['host']}:{node['port']}?{query}#{quote(node['name'],safe='')}"
    if node['wire']!='vmess' or opts['security']!='tls':raise ValueError('Invalid transport')
    obj=dict(v='2',ps=node['name'],add=node['host'],port=str(node['port']),id=credential,aid='0',scy='aes-128-gcm',
             net='tcp',type='none',host='',path='',tls='tls',sni=opts['sni'])
    return 'vmess://'+base64.b64encode(json.dumps(obj,ensure_ascii=False,separators=(',',':')).encode()).decode()

def protocol_item(fmt,link,index):
    vm=link.startswith('vmess://')
    if vm:
        x=json.loads(base64.b64decode(link[8:],validate=True))
        name,host,port,key,sni=x['ps'],x['add'],int(x['port']),x['id'],x['sni']
        if (x['tls'],x['net'],x['aid'])!=('tls','tcp','0'):raise ValueError('Invalid VMess profile')
    else:
        u=urlsplit(link)
        q=dict(parse_qsl(u.query,strict_parsing=True))
        if (q['security'],q['type'])!=('reality','tcp'):raise ValueError('Invalid Trojan profile')
        name,host,port,key,sni=unquote(u.fragment),u.hostname,u.port,u.username,q['sni']
    label=f'HS {index} · {name}'
    protocol='vmess' if vm else 'trojan'
    if fmt=='xray':
        settings=dict(address=host,port=port)
        stream=dict(network='raw')
        if vm:
            settings.update(id=key,security='aes-128-gcm')
            stream.update(security='tls',tlsSettings=dict(serverName=sni))
        else:
            settings.update(password=key)
            stream.update(security='reality',realitySettings=dict(serverName=sni,password=q['pbk'],shortId=q['sid'],fingerprint='chrome'))
        return dict(protocol=protocol,tag=label,settings=settings,streamSettings=stream)
    if fmt=='sing-box':
        tls=dict(enabled=True,server_name=sni)
        item=dict(type=protocol,tag=label,server=host,server_port=port,tls=tls)
        if vm:item.update(uuid=key,security='aes-128-gcm',alter_id=0)
        else:
            item.update(password=key)
            tls.update(utls=dict(enabled=True,fingerprint='chrome'),reality=dict(enabled=True,public_key=q['pbk'],short_id=q['sid']))
        return item
    item=dict(type=protocol,name=label,server=host,port=port,network='tcp')
    if vm:item.update(uuid=key,cipher='aes-128-gcm',alterId=0,tls=True,servername=sni)
    else:
        item.update(password=key,sni=sni)
        item['client-fingerprint']='chrome'
        item['reality-opts']={'public-key':q['pbk'],'short-id':q['sid'],'support-x25519mlkem768':True}
    return item

def outbound(fmt,link,index):
    if link.startswith('ss://'):
        u=urlsplit(link);label='SS2022-'+str(index);password=unquote(u.password)
        if fmt=='xray':return dict(tag=label,protocol='shadowsocks',settings=dict(address=u.hostname,port=u.port,method=SS,password=password))
        if fmt=='sing-box':return dict(type='shadowsocks',tag=label,server=u.hostname,server_port=u.port,method=SS,password=password)
        if fmt=='mihomo':return dict(type='ss',name=label,server=u.hostname,port=u.port,cipher=SS,password=password,udp=True)
        raise ValueError('Unsupported format')
    if link.startswith('anytls://'):
        u=urlsplit(link)
        label=f'HS {index} · {unquote(u.fragment)}'
        if fmt=='mihomo':
            return dict(type='anytls',name=label,server=u.hostname,port=u.port,password=u.username,sni=u.hostname,udp=True)
        if fmt=='sing-box':
            return dict(type='anytls',tag=label,server=u.hostname,server_port=u.port,password=u.username,tls=dict(enabled=True,server_name=u.hostname,min_version='1.3'))
        raise ValueError('Unsupported format')
    if link.startswith('tuic://'):
        u=urlsplit(link)
        label=f'HS {index} · {unquote(u.fragment)}'
        item=dict(type='tuic',uuid=u.username,password=u.password,server=u.hostname)
        if fmt=='mihomo':
            item.update(name=label,port=u.port,sni=u.hostname,alpn=['h3'],udp=True)
            item.update({'udp-relay-mode':'native','congestion-controller':'cubic','reduce-rtt':False})
        elif fmt=='sing-box':
            item.update(tag=label,server_port=u.port,congestion_control='cubic',udp_relay_mode='native',
                        zero_rtt_handshake=False,tls=dict(enabled=True,server_name=u.hostname,alpn=['h3']))
        else:raise ValueError('Unsupported format')
        return item
    if link.startswith('hysteria2://'):
        u=urlsplit(link)
        label=f'HS {index} · {unquote(u.fragment)}'
        auth=u.username+':'+u.password
        if fmt=='mihomo':
            return dict(type='hysteria2',name=label,server=u.hostname,port=u.port,password=auth,sni=u.hostname,udp=True)
        if fmt=='sing-box':
            return dict(type='hysteria2',tag=label,server=u.hostname,server_port=u.port,password=auth,tls=dict(enabled=True,server_name=u.hostname))
        raise ValueError('Unsupported format')
    if link.startswith(('trojan://','vmess://')):return protocol_item(fmt,link,index)
    u=urlsplit(link)
    q=dict(parse_qsl(u.query,strict_parsing=True))
    if q.get('encryption','none')!='none' and fmt!='xray':raise ValueError('Xray required')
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
        settings=dict(address=u.hostname,port=u.port,id=u.username,encryption=q['encryption'],**flow)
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
        return dict(log=dict(loglevel='warning'),inbounds=[dict(listen='127.0.0.1',port=10808,protocol='socks',settings=dict(auth='noauth',udp=any(v['protocol']=='shadowsocks' for v in items)))],outbounds=items)
    if fmt=='sing-box':
        selector=dict(type='selector',tag='HramServers',outbounds=[v['tag'] for v in items])
        return dict(inbounds=[dict(type='socks',listen='127.0.0.1',listen_port=10808)],outbounds=[selector,*items],route=dict(final='HramServers'))
    return {'socks-port':10808,'allow-lan':False,'bind-address':'127.0.0.1','mode':'rule','proxies':items,
            'proxy-groups':[dict(name='HramServers',type='select',proxies=[v['name'] for v in items])],'rules':['MATCH,HramServers']}
