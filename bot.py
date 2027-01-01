# Read-only Telegram operator bot. No credentials in output.
import sys,os,time,json,urllib.request,re
from pathlib import Path
import server

def dispatch(store,owner,update):
    msg=update.get('message',{})
    chat=msg.get('chat',{})
    if chat.get('type')!='private' or chat.get('id')!=owner or msg.get('from',{}).get('id')!=owner:return
    cmd=msg.get('text','')
    if cmd not in ('/status','/alerts'):return '/status · сводка, /alerts · предупреждения'
    data=store.report()
    nodes=data['nodes']
    clients=data['customers']
    if cmd=='/status':
        return 'Активны · %d из %d. Узлы онлайн · %d из %d.'%(sum(c['status']=='active' for c in clients),len(clients),sum(n['status']=='online' for n in nodes),len(nodes))
    return 'Квота исчерпана · %d. Истекают за неделю · %d. Узлы без связи или с ошибкой · %d.'%(sum(c['status']=='limited' for c in clients),sum(c['status']=='active' and c['expires']<=data['time']+604800 for c in clients),sum(n['status'] in ('offline','error') for n in nodes))

def poll(store,owner,api,offset):
    for update in api('getUpdates',dict(offset=offset,timeout=25,allowed_updates=['message'])):
        answer=dispatch(store,owner,update)
        if answer:api('sendMessage',dict(chat_id=owner,text=answer))
        offset=update['update_id']+1
    return offset

if __name__=='__main__':
    token=os.environ['GRID_BOT_TOKEN']
    owner=int(os.environ['GRID_BOT_OWNER'])
    if not re.fullmatch(r'[0-9]+:[a-zA-Z0-9_-]+',token) or not Path(sys.argv[1]).is_file():sys.exit('Invalid configuration')
    store=server.Store(sys.argv[1])
    def api(method,data):
        req=urllib.request.Request('https://api.telegram.org/bot'+token+'/'+method,data=json.dumps(data).encode(),headers={'Content-Type':'application/json'})
        with urllib.request.urlopen(req,timeout=40) as response:
            result=json.load(response)
            if not result.get('ok'):raise ValueError()
            return result['result']
    offset=0
    while True:
        try:offset=poll(store,owner,api,offset)
        except (OSError,ValueError):
            print('Telegram unavailable')
            time.sleep(10)
