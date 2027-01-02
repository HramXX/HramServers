'use strict';
const root=document.querySelector('#root'),dlg=document.querySelector('#window'),wc=document.querySelector('#window-content'),toast=document.querySelector('#toast');
const icons={grid:'<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>',users:'<circle cx="9" cy="8" r="3"/><path d="M3 20v-3a4 4 0 0 1 4-4h4a4 4 0 0 1 4 4v3M16 5a3 3 0 0 1 0 6m5 9v-3a4 4 0 0 0-3-4"/>',server:'<rect x="3" y="3" width="18" height="7" rx="2"/><rect x="3" y="14" width="18" height="7" rx="2"/><path d="M7 6.5h.01M7 17.5h.01M12 6.5h5m-5 11h5"/>',plans:'<path d="M4 10V4h6l10 10-6 6L4 10Z"/><circle cx="8" cy="8" r="1"/>',money:'<rect x="3" y="5" width="18" height="14" rx="2"/><path d="M3 10h18m-14 5h4"/>',audit:'<path d="M8 3h8v4h4v14H4V7h4V3Zm0 4h8m-8 5h8m-8 4h8"/>',settings:'<circle cx="12" cy="12" r="3"/><path d="M12 2v3m0 14v3M2 12h3m14 0h3M5 5l2 2m10 10 2 2M5 19l2-2M17 7l2-2"/><circle cx="12" cy="12" r="8"/>',logout:'<path d="M10 3H4v18h6m4-5 5-4-5-4m-6 4h11"/>',plus:'<path d="M12 5v14M5 12h14"/>',arrow:'<path d="m9 6 6 6-6 6"/>',search:'<circle cx="10.5" cy="10.5" r="6.5"/><path d="m16 16 5 5"/>',alert:'<path d="m12 3 10 18H2L12 3Zm0 6v5m0 3h.01"/>',clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',refresh:'<path d="M20 6v5h-5m5 0a8 8 0 1 0 0 5"/>',close:'<path d="m6 6 12 12M18 6 6 18"/>',copy:'<rect x="8" y="8" width="12" height="12" rx="2"/><path d="M16 8V4H4v12h4"/>'};
const ico=k=>'<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">'+(icons[k]||icons.grid)+'</svg>';
const esc=v=>String(v??'').replace(/[&<>"']/g,x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]));
const fmt=new Intl.NumberFormat('ru-RU'),currency=new Intl.NumberFormat('ru-RU',{style:'currency',currency:'RUB',maximumFractionDigits:2}),money=v=>currency.format(v/100),date=v=>new Date(v*1000).toLocaleDateString('ru-RU'),time=v=>new Date(v*1000).toLocaleString('ru-RU',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'});
const volume=v=>v<1024?fmt.format(v)+' Б':v<1048576?(v/1024).toFixed(1)+' КБ':v<1073741824?(v/1048576).toFixed(1)+' МБ':(v/1073741824).toFixed(2)+' ГБ';
const iso=v=>new Date(v*1000).toISOString().slice(0,10),day=86400;
const meta={dashboard:['grid','Обзор','Операционный центр','Состояние инфраструктуры и подписок'],customers:['users','Клиенты','Подписчики','Доступ, продление и персональные подключения'],nodes:['server','Сеть','Топология сети','Подключение и состояние ваших VPN-узлов'],plans:['plans','Тарифы','Тарифная сетка','Настройте длительность и стоимость доступа'],ledger:['money','Финансы','Журнал платежей','Ручной учёт поступлений, без списания средств'],audit:['audit','Журнал','История операций','Действия администратора в рабочей области'],settings:['settings','Параметры','Настройки панели','Имя, публичный адрес и безопасность']};
let S=null,page='dashboard',filter='all',query='',dialogSubmit=null,toastTimer,refreshTimer,secretValue='';
function notify(t){if(dlg.open&&wc.querySelector('#modal-feedback')){wc.querySelector('#modal-feedback').textContent=t;return}toast.textContent=t;toast.classList.add('show');clearTimeout(toastTimer);toastTimer=setTimeout(()=>toast.classList.remove('show'),3500)}
const stale=Symbol('stale request')
async function api(url,body){
 const generation=loginGeneration
 let o={credentials:'same-origin'};if(body!==undefined)o={...o,method:'POST',headers:{'Content-Type':'application/json','X-Hram-Request':'1'},body:JSON.stringify(body)};
 let r,j
 try{r=await fetch(url,o);j=await r.json()}
 catch(error){throw generation===loginGeneration?error:stale}
 if(generation!==loginGeneration)throw stale
 if(!r.ok){
 if(r.status===401&&S){login();throw stale}
 const e=new Error(j.error||'Ошибка запроса');e.status=r.status;throw e}return j}
let loginGeneration=0
async function load(){
 const generation=loginGeneration
 const state=await api('/api/state')
 if(generation!==loginGeneration)return false
 S=state;render();return true
}
function status(x){const m={limited:['red','Квота исчерпана'],active:['green','Активен'],expired:['red','Истёк'],paused:['orange','Приостановлен'],online:['green','В сети'],offline:['orange','Не подключён'],error:['red','Ошибка']};const [c,t]=m[x]||['','Неизвестно'];return '<span class="badge '+c+'"><i class="dot"></i>'+t+'</span>'}
function button(label,action,kind='',icon=''){if(S&&!allowedAction(action))return '';return '<button class="btn '+kind+'" data-action="'+action+'">'+(icon?ico(icon):'')+esc(label)+'</button>'}
function empty(text){return '<div class="empty">'+esc(text)+'</div>'}
function head(title,subtitle,actions=''){actions=exportLink(page)+actions;return '<div class="page-head"><div><div class="eyebrow">'+esc(meta[page][1])+'</div><h1>'+esc(title)+'</h1><p>'+esc(subtitle)+'</p></div><div class="actions">'+actions+'</div></div>'}
function block(title,sub,body,extra=''){return '<section class="block"><div class="block-head"><div><h2>'+esc(title)+'</h2><p>'+esc(sub)+'</p></div>'+extra+'</div>'+body+'</section>'}
function metric(label,value,desc,icon){return '<div class="metric"><div class="label">'+esc(label)+ico(icon)+'</div><div class="value">'+esc(value)+'</div><small>'+esc(desc)+'</small></div>'}
const roleLabels={owner:'Владелец',admin:'Администратор',operator:'Оператор',observer:'Наблюдатель'}
const scopeLabels={'customers.read':'Клиенты · просмотр','customers.write':'Клиенты · изменение','customers.secret':'Ключи и ссылки клиентов','nodes.read':'Узлы · просмотр','nodes.write':'Узлы · управление','nodes.secret':'Регистрация и ключи узлов','plans.read':'Тарифы · просмотр','plans.write':'Тарифы · изменение','finance.read':'Финансы · просмотр','finance.write':'Финансы · операции','stats.read':'Статистика трафика','export':'Экспорт JSON'}
meta.access=['settings','Доступ','Команда и доступ','Учётные записи, интеграции и активные сессии']
icons.team='<path d="M4 21v-2a5 5 0 0 1 5-5h4M15 14l4-2 3 2v4l-3 3-4-3z"/><circle cx="10" cy="7" r="4"/>';meta.access[0]='team';const can=k=>S.me.scopes.includes(k)
function sectionAllowed(k){
 if(k==='dashboard')return true
 if(['access','settings','audit'].includes(k))return S.me.role==='owner'
 return can((k==='ledger'?'finance':k)+'.read')
}
function allowedAction(action){
 const [k,e]=action.split(':')
 if(k==='nav')return sectionAllowed(e)
 if(k==='cab'||k==='acl')return S.me.role==='owner'
 if(k==='batch'||k==='renew'||k==='notice')return can('customers.write')
 if(k==='subscription')return can('customers.secret')
 if(k==='setup'||k==='probe')return can('nodes.secret')
 if(k==='invoice'||k==='bill'||e==='ledger')return can('finance.write')&&(k==='bill'||can('customers.read'))
 if(['create','edit','toggle','delete','rotate'].includes(k)){
  if(k==='rotate'&&!can(e+'.secret'))return false
  if(e==='nodes'&&['create','edit'].includes(k)&&!can('nodes.secret'))return false
  return can(e+'.write')
 }
 return true
}
function exportLink(k){
 const name=k==='ledger'?'finance':k
 return can('export')&&['customers','nodes','plans','finance','queue'].includes(name)?'<a class="btn" download href="/api/export/'+name+'">Экспорт JSON</a>':''
}
function staffHome(){
 return head('Рабочее пространство',esc(S.me.login)+' · '+roleLabels[S.me.role],historyButton())+block('Доступные разделы','Для изменения прав обратитесь к владельцу','<div class="actions">'+['customers','nodes','plans','ledger'].filter(sectionAllowed).map(k=>button(meta[k][1],'nav:'+k)).join('')+'</div>')+(can('customers.read')?renewals():'')
}
function renewals(){
 const list=S.customers.filter(c=>c.enabled&&c.expires<=S.time+7*day).sort((a,b)=>Number(!!a.handled)-Number(!!b.handled)||a.expires-b.expires)
 return block('Очередь продления','Истекшие и ближайшие 7 дней · осталось '+list.filter(c=>!c.handled).length,list.length?'<div class="grants">'+list.map(c=>'<div class="access-row"><div><strong>'+esc(c.name)+'</strong><small>'+(c.expires<=S.time?'Истекла':'До')+' · '+date(c.expires)+(c.handled?' · Обработано '+esc(time(c.handled)):'')+'</small></div><div class="actions">'+button('Карточка','detail:customers:'+c.id)+button('Напоминание','notice:customers:'+c.id)+'</div></div>').join('')+'</div>':empty('Нет подписок к продлению'),exportLink('queue'))
}
function notice(id){
 const c=get('customers',id)
 const expired=c.expires<=S.time
 const txt='Здравствуйте! Срок вашей подписки '+(expired?'истёк ':'заканчивается ')+date(c.expires)+'. Для продления обратитесь в службу поддержки.'
 showWindow('Напоминание · '+c.name,'<p class="hint">Скопируйте текст для отправки через согласованный канал. Отметка меняет только очередь. При переходе срока или новом продлении она сбросится.</p><p id="notice-text">'+esc(txt)+'</p>'+button('Скопировать текст','copy-notice'),async()=>{
  await api('/api/reminders',{id,expires:c.expires,expired,done:!c.handled})
  dlg.close();await load()
 },c.handled?'Вернуть в очередь':'Отметить обработанным')
}
function events(a){return a.length?'<div class="timeline">'+a.map(x=>'<div class="event"><i class="dot"></i><div><strong>'+esc(x.action)+'</strong><small>'+esc(x.actor)+' · '+esc(x.description)+'</small></div><time>'+time(x.created)+'</time></div>').join('')+'</div>':empty('История ещё пуста')}
function tally(){let c=S.customers,n=S.nodes;return {active:c.filter(x=>x.status==='active').length,expired:c.filter(x=>x.status==='expired').length,soon:c.filter(x=>x.status==='active'&&x.expires<S.time+7*day).length,online:n.filter(x=>x.status==='online').length,paused:c.filter(x=>x.status==='paused').length,revenue:S.ledger.reduce((a,x)=>a+x.amount,0)}}
function alerts(){if(!can('stats.read'))return ''
 const list=S.customers.filter(c=>c.status==='limited'||(c.status==='active'&&c.quota&&c.used>=.8*c.quota))
 return list.length?block('Уведомления о трафике','Использовано от 80% квоты',list.map(c=>'<div class="actions"><strong>'+esc(c.name)+'</strong><span>'+volume(c.used)+' / '+volume(c.quota)+'</span>'+(S.viewer?'':button('Карточка','detail:customers:'+c.id))+'</div>').join('')):''
}
const lists={}
function controls(key,labels,states,placeholder){
 const cfg=lists[key]??={term:'',order:'',state:''}
 const select=(field,options,title)=>'<select data-list="'+key+'" data-field="'+field+'" aria-label="'+title+'">'+options.map(([k,v])=>'<option value="'+k+'" '+(cfg[field]===k?'selected':'')+'>'+esc(v)+'</option>').join('')+'</select>'
 return '<div class="tools">'+(key==='customers'?'':'<label class="search">'+ico('search')+'<input type="search" aria-label="'+placeholder+'" placeholder="'+placeholder+'" data-list="'+key+'" data-field="term" value="'+esc(cfg.term)+'"></label>')+
 (states?select('state',[['',key==='receipts'?'Весь период':'Все статусы'],...Object.entries(states)],'Статус'):'')+
 select('order',[['','Сортировка'],...Object.entries(labels).flatMap(([k,v])=>[[k,v+' ↑'],['-'+k,v+' ↓']])],'Сортировка')+'</div>'
}
function sorted(key,items,fields){
 const {term,order,state}=lists[key]||{term:'',order:'',state:''}
 const filtered=items.filter(x=>(!state||(key==='receipts'?x.created>=S.time-Number(state)*day:x.state===state||x.status===state))&&fields(x).join(' ').toLowerCase().includes(term.toLowerCase().trim()))
 if(!order)return filtered
 const value=x=>x[order.replace(/^-/,'')]??''
 return filtered.sort((a,b)=>(order.startsWith('-')?-1:1)*String(value(a)).localeCompare(String(value(b)),'ru',{numeric:true}))
}
function table(headers,rows){
 return rows.length?'<div class="table-wrap"><table><thead><tr>'+headers.map(h=>'<th>'+h+'</th>').join('')+'</tr></thead><tbody>'+rows.map(cells=>'<tr>'+cells.map((cell,i)=>'<td data-title="'+headers[i]+'">'+cell+'</td>').join('')+'</tr>').join('')+'</tbody></table></div>':empty('Нет записей по выбранным условиям')
}
const wires={pq:'PQ · ML-KEM-768 · TCP',ss2022:'Shadowsocks 2022 · TCP + UDP',tcp:'TCP',vision:'TCP · Vision',xhttp:'XHTTP · stream-one',grpc:'gRPC · gun',trojan:'Trojan · TCP',vmess:'VMess · TCP',hy2:'Hysteria2 · UDP',tuic:'TUIC v5 · UDP',anytls:'AnyTLS · TCP'}
const wireLabel=x=>(['ss2022','trojan','vmess','hy2','tuic','anytls'].includes(x.wire)?'':'VLESS · ')+(wires[x.wire]||'TCP')
function nodeRows(){
 return table(['Узел','Состояние','Транспорт','Синхронизация','Трафик ↑ / ↓','Действия'],sorted('nodes',S.nodes,x=>[x.name,x.host,x.region,wireLabel(x),x.wire==='ss2022'?'AEAD':x.reality?'REALITY':'TLS']).map(x=>[
 '<h3>'+esc(x.name)+'</h3><small>'+esc(x.region)+' · '+esc(x.host)+':'+x.port+'</small>',
 status(x.status)+(x.error?'<small class="red">'+esc(x.error)+'</small>':''),
 wireLabel(x)+' · '+(x.wire==='ss2022'?'AEAD':x.reality?'REALITY':'TLS')+'<small>'+esc(nodeRuntime(x))+'</small>',
 (x.heartbeat?time(x.heartbeat):'Нет сигнала')+'<small>'+esc(x.revision?.slice(0,10)||(can('nodes.secret')?'Не применена':'—'))+'</small>',
 can('stats.read')?volume(x.up)+' / '+volume(x.down):'—',
 '<div class="actions">'+button('Подключение','setup:nodes:'+x.id)+button('Управление','detail:nodes:'+x.id)+button(x.enabled?'Отключить':'Включить','toggle:nodes:'+x.id)+'</div>'
 ]))
}
function accessGuide(){
 const origin=S.panel_origin
 return '<details class="access-guide" id="access-guide"><summary><span>'+ico('server')+(origin?'HTTPS настроен · '+esc(origin):'Только SSH · для узлов нужен HTTPS')+'</span><strong>Инструкция</strong></summary>'+
 '<section><b>01 / Вход с компьютера</b><p>'+(origin?'Открывайте настроенный адрес панели. Проверка сертификата выполняется с узла перед вводом токена.':'Не открывайте IP сервера в браузере. Там может быть стартовая страница nginx. Оставьте этот туннель открытым и перейдите на http://127.0.0.1:14183.')+'</p>'+
 (origin?'':'<pre>ssh -o ExitOnForwardFailure=yes -N -L 127.0.0.1:14183:127.0.0.1:4183 USER@VPS</pre>')+
 '<b>02 / Доверенный адрес</b><p>Даже для одного VPS нужен домен с верными A/AAAA, действующий сертификат и отдельный порт. Прокси должен передавать Host и X-Forwarded-Proto https на 127.0.0.1:4183. Замените пример своим адресом. В проверенной копии исходников следуйте README → HTTPS, затем запустите на сервере панели.</p>'+
 '<pre>sudo python3 -I bootstrap.py https '+esc(origin||'https://panel.example.org:8443')+'</pre>'+
 '<b>03 / Проверка с узла</b><pre>python3 -I bootstrap.py check '+esc(origin||'https://panel.example.org:8443')+'</pre>'+
 '<p>После проверки войдите по HTTPS, добавьте узел и откройте «Подключение». Токен вводите только в скрытом запросе. Для возврата к SSH используйте sudo python3 -I bootstrap.py ssh.</p>'+
 '<p>Официального релиза пока нет. <a href="https://github.com/HramXX/HramServers/releases" target="_blank" rel="noreferrer">GitHub Releases ↗</a></p></section></details>'
}
function nodes(){
 return head(meta.nodes[2],meta.nodes[3],button('Добавить узел','create:nodes','primary','plus'))+
 accessGuide()+block('Узлы сети','Всего · '+S.nodes.length,controls('nodes',{name:'Имя',region:'Регион',heartbeat:'Сигнал'},{online:'В сети',offline:'Не подключён',error:'Ошибка',paused:'Приостановлен'},'Узел, адрес или регион')+'<div id="list-nodes">'+nodeRows()+'</div>')+
 block('Подключение агента','Для выделенного сервера','<p class="hint">Подготовьте HTTPS-адрес панели. Ядро зависит от выбранного протокола. Откройте «Подключение» в строке узла для инструкции и диагностики.</p>')
}
const invoiceLabels={open:'Открыт',test_paid:'Оплачен в тесте',cancelled:'Отменён'}
const orderLabels={pending:'Ожидает',paid:'Подтверждён',failed:'Ошибка',cancelled:'Отменён',invalidated:'Условия изменились',expired:'Истёк'}
function billRows(){
 return table(['Клиент','Сумма','Дата','Статус','Операции'],sorted('manual',S.invoices,x=>[x.name,x.id,x.amount/100]).map(x=>[
 '<strong>'+esc(x.name)+'</strong><small class="bill-id">'+esc(x.id)+'</small>',money(x.amount),time(x.created),invoiceLabels[x.state]||esc(x.state),x.state==='open'?'<div class="actions">'+button('Тест оплаты','bill:test_paid:'+x.id)+button('Отменить','bill:cancelled:'+x.id)+'</div>':'—']))
}
function orderRows(){
 return table(['Клиент','Тариф','Сумма','Дата','Статус'],sorted('orders',S.orders||[],x=>[x.customer_name,x.title,x.id,x.amount/100]).map(x=>[
 '<strong>'+esc(x.customer_name)+'</strong><small class="bill-id">'+esc(x.id)+'</small>',esc(x.title),money(x.amount)+(x.discount?'<small>Скидка '+money(x.discount)+'</small>':''),time(x.created),orderLabels[x.state]||esc(x.state)]))
}
function bills(){
 const sort={amount:'Сумма',created:'Дата'}
 return promotions()+(S.orders?block('Счета кабинета','Последние 200 · тестовый режим',controls('orders',{customer_name:'Клиент',...sort},orderLabels,'Поиск по счетам кабинета')+'<div id="list-orders">'+orderRows()+'</div>'):'')+
 block('Тестовые счета','Ручная симуляция без списания и продления',controls('manual',{name:'Клиент',...sort},invoiceLabels,'Поиск по ручным счетам')+'<div id="list-manual">'+billRows()+'</div>',button('Создать счёт','invoice'))
}
function changeList(ev){
 const {list,field}=ev.target.dataset
 if(!list)return
 lists[list][field]=ev.target.value
 document.getElementById(list==='customers'?'rows':'list-'+list).innerHTML=({customers:customerRows,nodes:nodeRows,orders:orderRows,manual:billRows,receipts:receiptRows})[list]()
}
document.addEventListener('change',changeList)
document.addEventListener('input',e=>{if(e.target.tagName==='INPUT')changeList(e)})
function expiryChart(){
 const start=new Date(S.time*1000)
 start.setHours(0,0,0,0)
 const days=Array.from({length:14},(_,i)=>{
  const d=new Date(start);d.setDate(d.getDate()+i)
  const end=new Date(d);end.setDate(end.getDate()+1)
  return {label:d.toLocaleDateString('ru-RU',{day:'2-digit',month:'2-digit'}),n:S.customers.filter(c=>c.status==='active'&&c.expires>=d/1000&&c.expires<end/1000).length}
 })
 const max=Math.max(1,...days.map(x=>x.n)),total=days.reduce((a,x)=>a+x.n,0)
 return block('Окончание подписок','Ближайшие 14 дней · по местному времени','<div class="plot">'+days.map(x=>'<div title="'+x.label+' · '+x.n+'"><svg viewBox="0 0 32 110" preserveAspectRatio="none" aria-hidden="true"><rect x="3" width="26" y="'+(109-x.n*98/max)+'" height="'+(x.n*98/max+1)+'" rx="2"/></svg><strong>'+x.n+'</strong><small>'+x.label+'</small></div>').join('')+'</div>', '<b class="total">'+total+'</b>')
}
function dashboard(){
 const t=tally(),n=S.nodes
 const row=(label,count,target)=>'<button class="task" data-action="'+target+'"><span>'+label+'</span><b>'+count+'</b>'+ico('arrow')+'</button>'
 return head('Операционный центр','Сводка на '+time(S.time),historyButton()+button('Обновить','refresh','','refresh')+button('Новый клиент','create:customers','primary','plus'))+
 (!S.panel_origin&&!n.length?accessGuide():'')+
 '<div class="grid stats">'+metric('Активные подписки',t.active,'Всего клиентов · '+S.customers.length,'users')+metric('Узлы в сети',t.online+' / '+n.length,'По сигналу агента','server')+metric('Трафик',volume(n.reduce((a,x)=>a+x.up+x.down,0)),'Суммарно по узлам','grid')+metric('Поступления',money(t.revenue),'Ручной журнал · всё время','money')+'</div>'+
 '<div class="grid overview">'+expiryChart()+block('Требуют внимания','Перейти к списку',row('Истекают за 7 дней',t.soon,'clients:soon')+row('Истекли',t.expired,'clients:expired')+row('Квота исчерпана',S.customers.filter(x=>x.status==='limited').length,'clients:limited')+row('Приостановлены',t.paused,'clients:paused'))+'</div>'+
 '<div class="grid overview">'+block('События','Последние действия',events(S.audit.slice(0,5)),button('Весь журнал','nav:audit'))+
 block('Сеть','Последний сигнал агента',n.slice(0,6).map(x=>'<div class="mini"><div><strong>'+esc(x.name)+'</strong><small>'+esc(x.region)+'</small></div>'+status(x.status)+'</div>').join('')||empty('Узлов пока нет'),button('Все узлы','nav:nodes'))+'</div>'
}






function searchbox(placeholder){return '<label class="search">'+ico('search')+'<input id="search" aria-label="Поиск" placeholder="'+esc(placeholder)+'" value="'+esc(query)+'"></label>'}
function filters(){return '<div class="filters">'+[['all','Все'],['active','Активные'],['soon','Скоро истекают'],['expired','Истекли'],['paused','Пауза'],['limited','Квота']].map(([key,title])=>'<button class="filter '+(filter===key?'active':'')+'" data-action="filter:'+key+'">'+title+'</button>').join('')+'</div>'}
function customerRows(){let data=S.customers.filter(c=>(filter==='all'||(filter==='soon'?c.status==='active'&&c.expires<S.time+7*day:c.status===filter))&&[c.name,c.email,c.plan_name,c.note,c.team].some(v=>String(v||'').toLowerCase().includes(query.toLowerCase())));data=sorted("customers",data,()=>[]);return data.length?'<div class="table-wrap"><table><thead><tr><th>КЛИЕНТ</th><th>СТАТУС</th><th>ТАРИФ</th><th>ДЕЙСТВУЕТ ДО</th><th>ТРАФИК</th><th>УПРАВЛЕНИЕ</th></tr></thead><tbody>'+data.map(x=>'<tr><td data-title="Клиент"><div class="identity"><input '+(can('customers.write')?'':'hidden disabled ')+'class="pick" type="checkbox"  aria-label="Выбрать '+esc(x.name)+'" value="'+x.id+'"><span class="avatar">'+esc(x.name.slice(0,2).toUpperCase())+'</span><span><strong>'+esc(x.name)+'</strong><small>'+esc((x.team?x.team+' · ':'')+(x.email||'ID '+x.id.slice(0,8)))+'</small></span></div></td><td data-title="Состояние">'+status(x.status)+'</td><td data-title="Тариф">'+esc(can('plans.read')?x.plan_name||'Без тарифа':'—')+'</td><td data-title="Действует до">'+date(x.expires)+'</td><td data-title="Трафик">'+(can('stats.read')?volume(x.used)+(x.quota?' / '+volume(x.quota):'')+(x.cycle?'<small>Всего '+volume(x.lifetime)+'</small>':''):'—')+'</td><td data-title="Действия"><button class="rowbtn" data-action="detail:customers:'+x.id+'">Открыть '+ico('arrow').replace('<svg ','<svg width="13" height="13" ')+'</button></td></tr>').join('')+'</tbody></table></div>':empty('Клиенты не найдены')}
function customers(){return head(meta.customers[2],meta.customers[3],button('Добавить клиента','create:customers','primary','plus'))+block('Каталог клиентов',S.customers.length+' записей в базе','<div class="toolbar">'+filters()+searchbox('Имя, группа, тариф')+controls('customers',{name:'Имя',expires:'Срок',status:'Статус'},null)+button('С выбранными','batch')+'</div><div id="rows">'+customerRows()+'</div>')+renewals()}

function nodeRuntime(x){
 if(!x.heartbeat)return 'Нет отчёта'
 if(x.heartbeat<=S.time-90)return 'Данные устарели'
 if(x.error)return 'Ошибка'
 if(!x.synced)return 'Ожидает синхронизации'
 return ({idle:'Ждёт клиентов',disabled:'Остановлен',running:'Запущен',error:'Ошибка'})[x.runtime]||'Нет данных процесса'
}
function joinCommand(panel,id,ca,pin,generate=false){
 const shell='set -eu; export PATH=/usr/sbin:/usr/bin:/sbin:/bin; umask 077; f=$(mktemp /var/tmp/hram.XXXXXXXX); trap "rm -f -- $f" EXIT; cat > "$f"; echo "$1  $f" | sha256sum -c -; shift; /bin/bash "$f" "$@"'
 return "curl -qfsS --proto =https --max-filesize 1048576 --max-time 60 "+(ca?'--cacert '+ca+' ':'')+panel+"/join.sh | sudo /bin/bash -c '"+shell+"' join "+pin+" "+(generate?"generate "+id:panel+" "+id+(ca?' --ca '+ca:''))
}
const drafts=new Map()
function wizard(id){
 const x=get('nodes',id)
 if(!x){dlg.close();return notify('Узел удалён')}
 const d=drafts.get(id)||{method:S.join_sha?'auto':'expert',kind:'remote',panel:S.panel_origin||'',binary:'/opt/stage/'+({tuic:'sing-box',anytls:'sing-box',hy2:'hysteria'}[x.wire]||'xray'),meter:'/opt/stage/hysteria',cert:'/root/fullchain.pem',key:'/root/key.pem',reality:'/root/reality.json'}
 drafts.set(id,d)
 const fallback=x.heartbeat&&x.heartbeat<=S.time-90?'Нет свежего сигнала. Проверьте службу, сеть и сертификат.':!x.heartbeat?'Агент ещё не отчитался. После установки обновите статус.':!x.synced?'Проверьте порт, домен и профиль на узле.':'Отчёт получен. Проверьте доступность через VPN-клиент.'
 const line=(label,key)=>field(label,key,d[key]||'','text',false)
 const metered=['tuic','anytls'].includes(x.wire)
 const core=metered?'sing-box':x.wire==='hy2'?'Hysteria':'Xray'
 showWindow('Подключение · '+x.name,'<div class="node-guide" id="join"><section><b>01 / Размещение</b>'+
 selectField('Где запустить агент','kind',[{id:'remote',name:'Отдельный VPS'},{id:'local',name:'На сервере панели'}],d.kind)+'<p id="where"></p><p>'+esc(x.host)+':'+x.port+' · '+wireLabel(x)+' / '+(x.wire==='ss2022'?'AEAD':x.reality?'REALITY · '+esc(x.profile?.sni):'TLS')+'</p></section>'+
 '<section><b>02 / Подключение</b>'+selectField('Способ установки','method',[...(S.join_sha?[{id:'auto',name:'Одна команда · '+core+' автоматически'}]:[]),{id:'expert',name:'Вручную из исходников'}],d.method)+
 (x.wire==='pq'?'<p>Используйте Xray 26.12.31. Приватный ключ остаётся на узле. После первого успешного отчёта обновите подписку и скачайте JSON Xray. Режим требует VLESS Encryption и TLS. Подпись REALITY ML-DSA не используется.</p>':'')+
 (S.join_sha?'':'<p>В этой сборке нет подписанного комплекта. Доступен ручной способ.</p>')+
 '<div class="form-grid">'+line('HTTPS-адрес панели','panel')+line('Свой CA панели · путь при необходимости','ca')+'</div>'+
 '<div id="automatic"><p>Ubuntu 24.04 · x86_64. Debian 12 пока не проверен. Узел проверит подпись комплекта, загрузит '+(metered?'sing-box 1.14.13 и Hysteria 2.14.2, проверит SHA-256 обоих файлов. Откройте только '+(x.wire==='anytls'?'TCP ':'UDP ')+x.port+' для клиентов. Второй процесс доступен лишь на этом сервере.':x.wire==='hy2'?'Hysteria 2.14.2 из apernet/hysteria и сверит размер и SHA-256. Разрешите UDP на порту '+x.port+' в правилах вашего VPS.':'Xray из XTLS/Xray-core и сверит хеши архива и бинарника.')+'</p><p>'+(x.wire==='ss2022'?'Разрешите TCP и UDP на порту '+x.port+'. Сертификат узла не нужен. Ключи поступят через HTTPS.':x.reality?'Подготовьте на узле файл /root/reality.json из шага создания профиля.':'Используются локальные сертификаты Let’s Encrypt. Если они не найдены, укажите пути в терминале.')+'</p><p>Сверьте адрес панели перед запуском. Повторите команду после замены токена.</p></div>'+
 '<div id="expert" class="form-grid"><p class="full">Запускайте из проверенной копии исходников. Сверьте SHA-256 файла '+core+'.</p>'+line('Путь к '+core,'binary')+(metered?line('Путь к Hysteria 2.14.2','meter'):'')+line('Версия '+core+' · X.Y.Z','version')+line('SHA-256 бинарника','sha')+(x.wire==='ss2022'?'':x.reality?line('Профиль REALITY','reality'):line('Цепочка сертификатов','cert')+line('Путь к приватному ключу','key'))+'</div><p id="check" role="status"></p><pre id="command" hidden></pre><button id="copy-command" type="button" class="btn primary" disabled>Копировать команду</button><p>Токен вводится только в скрытом запросе установщика. При утрате замените его через «Управление». DNS и firewall настройте самостоятельно.</p></section>'+
 '<section><b>03 / Состояние агента</b><p>'+status(x.status)+' · '+esc(nodeRuntime(x))+' · '+core+' '+esc(x.binary||'версия неизвестна')+'</p><p>Последний сигнал · '+(x.heartbeat?time(x.heartbeat):'нет')+'<br>Подписок · '+(x.eligible??'—')+'<br>Ревизия агента · '+esc(x.revision?.slice(0,12)||'нет')+'<br>Ревизия панели · '+esc(x.expected?.slice(0,12)||'нет')+'</p><p class="'+(x.error?'error':'hint')+'">'+esc(x.error||fallback)+'</p><pre>sudo systemctl status hramnode --no-pager</pre>'+button('Проверить статус','probe:nodes:'+id,'primary')+'</section></div>')
 const box=document.querySelector('#join'),copy=box.querySelector('#copy-command'),pre=box.querySelector('#command')
 const sync=()=>{
  for(const el of box.querySelectorAll('input,select'))d[el.name]=el.value.trim()
  box.querySelector('#where').textContent=d.kind==='local'?'Работайте на сервере панели. Выберите свободный порт, отличный от HTTPS-прокси и 4183. Агенту нужен доверенный HTTPS.':'Подключитесь по SSH к серверу узла. Проверьте доступ с него к HTTPS панели.'
  const auto=d.method==='auto'
  box.querySelector('#expert').hidden=auto
  box.querySelector('#automatic').hidden=!auto
  const keys=auto?(d.ca?['ca']:[]):['binary',...(metered?['meter']:[]),...(x.wire==='ss2022'?[]:x.reality?['reality']:['cert','key']),...(d.ca?['ca']:[])]
  const valid=/^https:\/\/[a-zA-Z0-9.-]+(:[0-9]{1,5})?$/.test(d.panel)&&(()=>{try{return new URL(d.panel).port!=='0'}catch{return false}})()
  let err=''
  if(!S.panel_origin)err='Панель доступна только по SSH. Настройте HTTPS по инструкции в разделе «Сеть».'
  else if(valid&&d.panel!==S.panel_origin)err='Адрес не совпадает с HTTPS origin панели.'
  else if(!valid)err='Укажите HTTPS-адрес без пути.'
  else if(d.kind==='local'&&[4183,Number(new URL(d.panel).port||443)].includes(Number(x.port)))err='Выберите свободный порт узла, отличный от панели и HTTPS.'
  else if(keys.some(k=>!/^\/[a-zA-Z0-9._/-]+$/.test(d[k])||d[k].split('/').includes('..')))err='Нужны абсолютные пути без пробелов и переходов вверх.'
  else if(!auto&&!/^\d+\.\d+\.\d+$/.test(d.version))err='Введите версию ядра.'
  else if(!auto&&!/^[\da-f]{64}$/i.test(d.sha))err='Нужны 64 знака SHA-256.'
  else if(!/^[a-f0-9-]{36}$/.test(id)||auto&&!/^[a-f0-9]{64}$/.test(S.join_sha||''))err='Проверенный пакет недоступен.'
  box.querySelector('#check').textContent=err||'Адрес совпадает с настройками. Запустите в SSH. До ввода токена установщик проверит TLS и ответ панели.'
  copy.disabled=pre.hidden=!!err
  pre.textContent=err?'':auto?joinCommand(d.panel,id,d.ca,S.join_sha):'sudo /usr/bin/python3 -EBs node_setup.py install --panel '+d.panel+' --id '+id+' --version '+d.version+' --sha256 '+d.sha+keys.map(k=>' --'+k+' '+d[k]).join('')
 }
 box.oninput=sync;box.onchange=sync;sync()
 copy.onclick=async()=>{try{await navigator.clipboard.writeText(pre.textContent);box.querySelector('#check').textContent='Команда скопирована'}catch{box.querySelector('#check').textContent='Выделите команду и скопируйте вручную'}}
}








function plans(){return head(meta.plans[2],meta.plans[3],button('Создать тариф','create:plans','primary','plus'))+'<div class="grid cards">'+(S.plans.length?S.plans.map(x=>'<article class="entity-card"><div class="head"><span class="nodeicon">'+ico('plans')+'</span><span class="badge">'+x.days+' дн.</span></div><h3>'+esc(x.name)+'</h3><div class="big">'+money(x.price)+'</div><p class="muted">'+esc(x.description||'Без описания')+'</p><dl><div><dt>КЛИЕНТОВ</dt><dd>'+(can('customers.read')?S.customers.filter(c=>c.plan===x.id).length:'—')+'</dd></div><div><dt>СРОК</dt><dd>'+x.days+' дней</dd></div></dl><div class="actions">'+button('Редактировать','edit:plans:'+x.id)+button('Удалить','delete:plans:'+x.id,'danger')+'</div></article>').join(''):empty('Создайте первый тариф'))+'</div>'}



function receiptRows(){
 return table(['Клиент','Сумма','Дата','Примечание'],sorted('receipts',S.ledger,x=>[x.customer_name,x.note,x.amount/100]).map(x=>[esc(x.customer_name),'<strong class="lime">'+money(x.amount)+'</strong>',time(x.created),esc(x.note)]))
}
function ledger(){return head(meta.ledger[2],meta.ledger[3],button('Записать поступление','create:ledger','primary','plus'))+'<div class="grid stats">'+metric('Всего поступлений',money(tally().revenue),'Сумма ручного журнала','money')+metric('Операций',S.ledger.length,'Записи неизменяемы','audit')+'</div>'+block('Реестр','Поступления, внесённые администратором',controls('receipts',{customer_name:'Клиент',amount:'Сумма',created:'Дата'},{1:'Последние сутки',7:'За 7 дней',30:'За 30 дней'},'Клиент или примечание')+'<div id="list-receipts">'+receiptRows()+'</div>')+bills()}
function settings(){const u=S.updates,r=u.recovery;return head(meta.settings[2],meta.settings[3])+commerce()+block('Обновления · '+S.version,esc(u.channel)+' · '+(u.auto?'Автоустановка':'Вручную'),'<p>'+esc(u.state)+' '+esc(u.available||'')+'</p><p class="hint">'+(u.checked?esc(time(u.checked)):'')+'</p>'+(r?'<p>Последнее восстановление · '+esc(r.version)+' · '+esc(r.reason)+' · '+esc(time(r.at))+'</p>':'')+'<p>Проверка через SSH · <code>sudo hramctl check</code><br>Установка · <code>sudo hramctl update</code></p>')+ '<div class="grid settings-columns">'+block('Рабочая область','Параметры ссылок и отображения','<form id="settings-form" class="stack">'+field('Название','company',S.settings.company)+field('Публичный HTTPS-адрес','public_url',S.settings.public_url,'url',false)+'<p class="hint">Указывается только после настройки HTTPS на сервере. Локальный адрес используется для тестов.</p><div class="actions"><button class="btn primary" type="submit">Сохранить</button></div><div id="settings-error"></div></form>')+block('Защита','Функции этой сборки','<div class="stack"><span class="badge green">Хеширование паролей PBKDF2</span><span class="badge green">Сессии с HttpOnly и SameSite</span><span class="badge blue">Уникальные ключи подписок и узлов</span><p class="hint">Перед внешним запуском требуется HTTPS-прокси, резервное копирование базы и проверка реальных VPN-узлов.</p></div>')+'</div>'}
function accessScreen(){
 const {staff,keys,sessions}=S.access
 const permissions=a=>'<div class="perm-list">'+a.map(k=>'<span>'+esc(scopeLabels[k])+'</span>').join('')+'</div>'
 const people=staff.map(u=>'<article class="access-row"><div><strong>'+esc(u.login)+'</strong><small>'+roleLabels[u.role]+' · '+(u.enabled?'Включён':'Отключён')+'</small>'+permissions(u.scopes)+'</div><div class="actions">'+button('Права','acl:edit:'+u.uid)+button('Завершить сессии','acl:signout:'+u.uid)+button(u.enabled?'Отключить':'Включить','acl:'+(u.enabled?'disable':'enable')+':'+u.uid)+button('Удалить','acl:remove:'+u.uid,'danger')+'</div></article>').join('')
 const tokens=keys.map(x=>'<article class="access-row"><div><strong>'+esc(x.label)+'</strong><small>'+esc(x.id.slice(0,8))+' · '+(x.revoked?'Отозван':x.expires<=S.time?'Истёк':'До '+time(x.expires))+'</small>'+permissions(x.scopes)+'</div><div class="actions">'+(!x.revoked&&x.expires>S.time?button('Заменить','acl:rotate:'+x.id)+button('Отозвать','acl:revoke:'+x.id,'danger'):'')+'</div></article>').join('')
 const active=sessions.map(x=>'<div class="access-row"><div><strong>'+esc(x.login)+'</strong><small>Вход · '+time(x.created)+' · '+esc(x.id.slice(0,8))+'</small><small>Активность · '+time(x.seen)+' · до '+time(Math.min(x.seen+1800,x.expires))+'</small></div>'+(x.id===S.me.session?'<span class="badge green">Текущая</span>':button('Завершить','acl:revoke_session:'+x.id))+'</div>').join('')
 return head('Команда и доступ','Владелец · '+S.me.login,'<button type="button" class="btn" id="open-api">API</button>'+button('Обновить','refresh'))+
 block('Сотрудники','Смена прав или пароля завершает все сессии сотрудника.',people||empty('Управлять панелью пока можете только вы.'),button('Добавить сотрудника','acl:add','primary','plus'))+
 block('API-токены','Срок до 90 дней. Значение показывается один раз.',tokens||empty('Активных интеграций пока нет.'),button('Выпустить токен','acl:issue','primary','plus'))+
 block('Сессии','До 3 на аккаунт · 30 минут бездействия · максимум 12 часов',active||empty('Активных сессий нет'))
}
function accessAction(op,id){
 const {staff,keys,roles,sessions}=S.access
 const item=staff.find(u=>u.uid===id)
 const target=item?.login||keys.find(x=>x.id===id)?.label||sessions.find(x=>x.id===id)?.login||''
 const apiKey=op==='issue'
 const titles={edit:'Изменить права',add:'Новый сотрудник',issue:'Новый API-токен',disable:'Отключить сотрудника',enable:'Включить сотрудника',signout:'Завершить все сессии',remove:'Удалить сотрудника',rotate:'Заменить API-токен',revoke:'Отозвать API-токен',revoke_session:'Завершить сессию'}
 async function submit(f){
  const form=new FormData(f)
  const data={op,id,...Object.fromEntries(form)}
  if(form.has('days'))data.days=Number(data.days)
  if(f.querySelector('#perm'))data.scopes=form.getAll('scope')
  delete data.scope
  const result=await api('/api/access',data)
  if(result.token){
   showWindow('Сохраните API-токен','<p class="hint">Используйте заголовок Authorization с префиксом Bearer. После закрытия токен будет недоступен.</p><pre class="token">'+esc(result.token)+'</pre>'+button('Копировать','copy-secret','primary','copy'))
   secretValue=result.token
   await load()
  }else{dlg.close();await load();notify('Доступ обновлён')}
 }
 if(!['issue','add','edit'].includes(op)){
   return showWindow(titles[op],'<p>'+esc(target)+'</p><p class="hint">'+(op==='rotate'?'Старый токен перестанет действовать сразу. Срок и права сохранятся.':'Изменение вступит в силу сразу.')+'</p>',submit,'Подтвердить')
 }
 const controls=apiKey?field('Название интеграции','label')+field('Срок, дней','days',30,'number'):
 (item?'<strong>'+esc(item.login)+'</strong>':field('Логин','login'))+field(item?'Новый пароль · можно оставить пустым':'Пароль · от 14 символов','password','','password',!item,'new-password')+
 selectField('Роль','role',Object.keys(roles).map(k=>({id:k,name:roleLabels[k]})),item?.role||'observer')
 showWindow(titles[op],'<div class="stack">'+controls+'<p class="hint">Разрешите только нужные действия. Изменение требует чтения раздела. Ссылки открывают трафик портала. Агент узла получает ключи клиентов. Связанные права отмечаются вместе.</p><div id="perm" class="perm-grid"></div></div>',submit,apiKey?'Выпустить':'Сохранить')
 const form=wc.querySelector('form'),box=form.querySelector('#perm')
 const draw=(selected=[])=>{
  const options=roles[apiKey?'admin':form.elements.role.value]
  box.innerHTML=Object.keys(scopeLabels).filter(k=>options.includes(k)).map(k=>'<label><input name="scope" type="checkbox" value="'+k+'" '+(selected.includes(k)?'checked':'')+'>'+esc(scopeLabels[k])+'</label>').join('')
 }
 if(!apiKey)form.elements.role.onchange=()=>draw()
 else{form.elements.days.min=1;form.elements.days.max=90}
 draw(item?.scopes||[])
 box.onchange=ev=>{
  const el=ev.target,[area,kind]=el.value.split('.')
  const check=(key,on)=>{const target=box.querySelector('input[value="'+key+'"]');if(target)target.checked=on}
  if(el.checked&&kind){check(area+'.read',true);if(el.value==='nodes.secret'){for(const key of ['nodes.write','customers.read','customers.secret','stats.read'])check(key,true)}if(el.value==='customers.secret')check('stats.read',true)}
  if(!el.checked&&kind==='read'){check(area+'.write',false);check(area+'.secret',false)}
  if(!el.checked&&el.value==='stats.read')check('customers.secret',false)
  if(!el.checked&&['stats.read','customers.read','customers.secret'].includes(el.value))check('nodes.secret',false)
  if(!el.checked&&el.value==='nodes.write')check('nodes.secret',false)
 }
}
function render(){if(!S)return;if(!sectionAllowed(page))page='dashboard';document.title=meta[page][1]+' · HramServers';let views={access:accessScreen,dashboard:S.me.role==='owner'?dashboard:staffHome,customers,nodes,plans,ledger,audit:()=>head(meta.audit[2],meta.audit[3],button('Обновить','refresh','','refresh'))+block('Последние 200 операций','Действия в базе данных',events(S.audit)),settings};root.innerHTML='<div class="shell"><aside class="rail"><a class="brand" href="/" aria-label="HramServers"><img src="/icon.svg" alt=""><strong>HramServers</strong></a>'+Object.entries(meta).filter(([k])=>sectionAllowed(k)).map(([k,v])=>'<button class="'+(k===page?'active':'')+'" data-action="nav:'+k+'" aria-label="'+v[1]+'" '+(page===k?'aria-current="page"':'')+'>'+ico(v[0])+'<span>'+v[1]+'</span></button>').join('')+'<div class="space"></div><button data-action="logout" aria-label="Выход">'+ico('logout')+'<span>Выход</span></button></aside><div class="workspace"><header class="topbar"><div><div class="brandtext">'+esc(S.settings.company)+'</div><div class="edition">Control Grid / '+esc(S.version)+'</div></div><div class="topright"><span class="sync">Снимок · '+time(S.time)+'</span><strong>'+esc(S.me.login)+'</strong><button type="button" data-mfa="open" aria-label="Безопасность входа" title="Безопасность входа" class="btn icon"><svg width="19" height="19" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7"><path d="M12 2 4 5v6q0 7 8 11 8-4 8-11V5Z"/><path d="m8 11 3 3 5-5"/></svg></button></div></header><div class="content">'+(page==='dashboard'?alerts():'')+views[page]()+'</div></div></div>'
 root.querySelector('.edition').textContent='Control Grid / '+S.version+' · '+roleLabels[S.me.role]
}
function login(){loginGeneration++
 if(dlg.open)dlg.close()
 dialogSubmit=null;secretValue='';wc.replaceChildren()
 clearTimeout(toastTimer);toast.classList.remove('show');toast.textContent=''
 page='dashboard';filter='all';query='';S=null;clearInterval(refreshTimer);drafts.clear();for(const key in lists)delete lists[key];root.innerHTML='<section class="login-layout"><div class="login-card"><form id="login-form" class="login-form"><a class="brand" href="/"><img src="/icon.svg" alt="">HramServers</a><div><h2>Вход в панель</h2><p>Управление сетью и подписками</p></div>'+field('Логин','login','','text',true,'username')+field('Пароль','password','','password',true,'current-password')+'<button class="btn primary" type="submit">Войти '+ico('arrow')+'</button><div id="login-error"></div></form></div></section>'}
function field(label,name,value='',type='text',required=true,autocomplete='off'){return '<label class="field">'+esc(label)+'<input name="'+esc(name)+'" type="'+type+'" value="'+esc(value)+'" '+(required?'required ':'')+'autocomplete="'+autocomplete+'"></label>'}
function textarea(label,name,value=''){return '<label class="field full">'+esc(label)+'<textarea name="'+name+'" maxlength="1000">'+esc(value)+'</textarea></label>'}
function selectField(label,name,items,selected='',blank=''){return '<label class="field">'+esc(label)+'<select name="'+name+'">'+(blank?'<option value="">'+esc(blank)+'</option>':'')+items.map(x=>'<option value="'+esc(x.id)+'" '+(selected===x.id?'selected':'')+'>'+esc(x.name)+'</option>').join('')+'</select></label>'}
function checkbox(label,name,value){return '<label class="field check full"><input type="checkbox" name="'+name+'" '+(value?'checked':'')+'>'+esc(label)+'</label>'}
function showWindow(title,body,submit=null,submitLabel='Сохранить'){secretValue='';dialogSubmit=submit;wc.innerHTML='<div class="window-header"><h2>'+esc(title)+'</h2><button class="btn icon" type="button" data-action="close" aria-label="Закрыть">'+ico('close')+'</button></div><form id="window-form"><div class="window-body">'+body+'<div id="window-error"></div></div><div class="window-footer"><span id="modal-feedback" role="status"></span>'+button('Закрыть','close')+(submit?'<button class="btn primary" type="submit">'+esc(submitLabel)+'</button>':'')+'</div></form>';dlg.setAttribute('aria-label',title);if(!dlg.open)dlg.showModal();dlg.scrollTop=0}
function get(entity,id){return S[entity].find(x=>x.id===id)}
function edit(entity,id=''){let x=id?get(entity,id):{},fields='',title='';
if(entity==='customers'){title=id?'Редактирование клиента':'Новый клиент';fields=field('Имя','name',x.name)+field('Email (необязательно)','email',x.email,'email',false)+(can('plans.read')?selectField('Тариф','plan',S.plans,x.plan,'Без тарифа'):'')+field('Действует до (UTC)','expires',iso(x.expires||S.time+30*day),'date')+(id?'':field('Код приглашения','sponsor','','text',false))+field('Группа','team',x.team||'','text',false)+field('Лимит трафика, МиБ · 0 без лимита','quota',(x.quota||0)/1048576,'number')+checkbox('Доступ разрешён','enabled',x.enabled??true)+textarea('Примечание','note',x.note)}
if(entity==='nodes'){
 title=id?'Настройки узла':'Новый VPN-узел'
 fields=field('Название','name',x.name)+field('Локация','region',x.region)+field('DNS-имя узла','host',x.host)+field('Порт','port',x.port||443,'number')+
 selectField('Защита соединения','transport',[{id:'tls',name:'TLS'},{id:'reality',name:'REALITY'},{id:'aead',name:'AEAD 2022'}],x.wire==='ss2022'?'aead':x.reality?'reality':'tls')+
 selectField('Протокол и профиль','wire',Object.keys(wires).filter(w=>!id||(w==='pq')===(x.wire==='pq')).map(id=>({id,name:wireLabel({wire:id})})),x.wire||'tcp')+
 '<p id="wire-help" class="hint full"></p>'+field('Группа · пусто для всех','scope',x.scope||'','text',false)+
 '<div class="field full node-guide" id="reality-inputs"><p>Укажите SNI своего TLS-сервера с ALPN h2. На узле создайте /root/reality.json. Перенесите только публичные pub и sid.</p>'+
 (S.join_sha?'<label class="field">HTTPS панели для подготовки<input id="gen-host" value="'+esc(S.panel_origin||'')+'"></label><label class="field">Локальный CA панели · при необходимости<input id="gen-ca"></label><pre id="gen-cmd"></pre><button type="button" id="gen-copy" class="btn" disabled>Копировать команду подготовки</button>':'<p>Из каталога исходников на узле, заменив target.example.org своим SNI</p><pre>sudo /usr/bin/python3 -EBs node_setup.py generate /root/reality.json target.example.org</pre>')+
 field('SNI','sni',x.profile?.sni)+field('Публичный ключ · pub','pub',x.profile?.pub)+field('Short ID · sid','sid',x.profile?.sid)+'</div>'+
 checkbox('Узел включён','enabled',x.enabled??true)+'<p class="hint field full">Ключи и сертификаты остаются на узле. Изменение адреса, порта или профиля требует повторной настройки агента.</p>'
}
if(entity==='plans'){title=id?'Редактирование тарифа':'Новый тариф';fields=field('Название','name',x.name)+field('Срок, дней','days',x.days||30,'number')+field('Цена, ₽','price',x.price===undefined?199:x.price/100,'number')+textarea('Описание','description',x.description)}
if(entity==='ledger'){title='Добавить поступление';fields=selectField('Клиент','customer',S.customers,'','Выберите клиента')+field('Сумма, ₽','amount',0,'number')+textarea('Примечание','note')+'<p class="hint field full">Платёж только записывается в журнал. Деньги не списываются.</p>'}
showWindow(title,'<div class="form-grid">'+fields+'</div>',async f=>{let b=Object.fromEntries(new FormData(f));if(entity==='customers'){b.quota=Math.round(Number(b.quota)*1048576);b.expires=Math.floor(Date.parse(b.expires+'T23:59:59Z')/1000);b.enabled=f.elements.enabled.checked}else if(entity==='nodes'){b.port=Number(b.port);b.enabled=f.elements.enabled.checked}else if(entity==='plans'){b.days=Number(b.days);b.price=Math.round(Number(b.price)*100)}else b.amount=Math.round(Number(b.amount)*100);const r=await api('/api/'+entity+(id?'/'+id:''),b);await load();notify('Сохранено');if(r.token)showSecret('Токен нового узла',r.token,r.id);else dlg.close()},'Сохранить');
const f=document.querySelector('#window-form');for(const name of ['price','amount'])if(f.elements[name]){f.elements[name].step='0.01';f.elements[name].min=0}
if(f.elements.quota){f.elements.quota.min=0;f.elements.quota.step='any'};if(f.elements.days){f.elements.days.min=1;f.elements.days.max=3650}
if(f.elements.transport){
 const sync=()=>{const box=f.querySelector('#reality-inputs');box.hidden=f.elements.transport.value!=='reality';box.querySelectorAll('input').forEach(el=>el.disabled=box.hidden)}
 const help=()=>{
  const wire=f.elements.wire.value
  const forced={pq:'tls',ss2022:'aead',trojan:'reality',vmess:'tls',hy2:'tls',tuic:'tls',anytls:'tls'}[wire]
  for(const opt of f.elements.transport.options)opt.disabled=forced?opt.value!==forced:opt.value==='aead'
  if(forced)f.elements.transport.value=forced;else if(f.elements.transport.value==='aead')f.elements.transport.value='tls'
  sync()
  const desc={pq:'VLESS Encryption поверх TCP/TLS. Xray 26.12.31, ML-KEM-768, 1-RTT. Ключ создаётся на узле при первом запуске. Для другого профиля нужен отдельный узел.',ss2022:'AEAD 2022 · AES-128-GCM, без TLS на входе. Нужны свободные TCP и UDP на одном порту, точные часы и агент RC.18. Панель подключается по HTTPS.',anytls:'AnyTLS · TLS 1.3. Выберите свободный TCP-порт и укажите имя сертификата. UDP передаётся внутри туннеля. Нужен агент RC.16.',tuic:'TUIC v5 · TLS 1.3, UDP и ALPN h3. Агент RC.15 использует sing-box и отдельный локальный процесс Hysteria для учёта. Разрешите UDP в firewall.',hy2:'Hysteria2 · QUIC поверх UDP. Укажите DNS-имя сертификата и свободный UDP-порт. Нужен агент RC.14. Проверьте правила UDP в firewall.',trojan:'Trojan работает только с REALITY. Нужен агент RC.13.',vmess:'VMess AEAD с TLS и проверкой сертификата. Нужен агент RC.13.',tcp:'Стандартный TCP. Совместим с прежними агентами.',vision:'Vision поверх TCP · xtls-rprx-vision.',grpc:'HTTP/2 · сервис hram, режим gun.',xhttp:'HTTP/2 · путь /hram, режим stream-one.'}
  f.querySelector('#wire-help').textContent=desc[wire]+(forced||wire==='tcp'?'':' Нужен агент RC.11 или новее. Перед сменой обновите узел, затем обновите подписки в клиенте.')
 }
 f.elements.wire.onchange=help;help()
 f.elements.transport.onchange=sync;sync()
 const gen=f.querySelector('#gen-copy')
 if(gen){
  const out=f.querySelector('#gen-cmd')
  const update=()=>{
   const host=f.querySelector('#gen-host').value.trim(),ca=f.querySelector('#gen-ca').value.trim(),sni=f.elements.sni.value.trim()
   gen.disabled=!S.panel_origin||host!==S.panel_origin||!/^https:\/\/[a-zA-Z0-9.-]+(:[0-9]{1,5})?$/.test(host)||!(/^[a-z0-9][a-z0-9.-]{0,250}\.[a-z]{2,63}$/.test(sni))||sni.includes('..')||!!ca&&(!/^\/[a-zA-Z0-9._/-]+$/.test(ca)||ca.split('/').includes('..'))||!/^[a-f0-9]{64}$/.test(S.join_sha)
   out.textContent=!S.panel_origin?'Сначала настройте HTTPS в разделе «Сеть».':gen.disabled?'Проверьте HTTPS-адрес, путь CA и SNI.':joinCommand(host,sni,ca,S.join_sha,true)
  }
  f.addEventListener('input',update);update()
  gen.onclick=async()=>{try{await navigator.clipboard.writeText(out.textContent);notify('Команда скопирована')}catch{notify('Выделите команду и скопируйте вручную')}}
 }
}
if(f.elements.port){f.elements.port.min=1;f.elements.port.max=65535}
if(!id&&entity==='customers'&&f.elements.plan)f.elements.plan.addEventListener('change',()=>{let p=S.plans.find(x=>x.id===f.elements.plan.value);if(p)f.elements.expires.value=iso(S.time+p.days*day)})}
function detail(entity,id){const x=get(entity,id);if(!x)return;if(entity==='customers')showWindow(x.name,cabinetAccess(x)+cycleInfo(x)+'<div class="actions">'+status(x.status)+'<span class="badge">До '+date(x.expires)+'</span><span class="badge">'+esc(can('plans.read')?x.plan_name||'Без тарифа':'—')+'</span></div><p class="hint">'+esc((x.team?x.team+' · ':'')+(x.email||'Email не задан'))+'</p><p>'+(can('stats.read')?'Приглашено · '+x.invites+'<br>':'')+esc(x.note||'Примечаний нет')+'</p><div class="actions"><span class="badge">↑ '+(can('stats.read')?volume(x.up):'—')+'</span><span class="badge">↓ '+(can('stats.read')?volume(x.down):'—')+'</span></div><div class="actions">'+(x.individual?'':button('Ссылка подписки','subscription:customers:'+id,'primary','copy'))+(can('customers.secret')?deviceBtn(id,'open','Устройства'):'')+button('Продлить','renew:customers:'+id)+button('Редактировать','edit:customers:'+id)+button(x.enabled?'Приостановить':'Возобновить','toggle:customers:'+id)+button(x.individual?'Заменить все ключи':'Заменить ключи','rotate:customers:'+id)+button('Удалить','delete:customers:'+id,'danger')+'</div>');
else showWindow(x.name,'<div class="actions">'+status(x.status)+'<span class="badge">'+esc(x.region)+'</span></div><p>'+esc(x.host)+':'+x.port+'</p><p class="hint">ID: '+esc(x.id)+'<br>Сигнал: '+(x.heartbeat?time(x.heartbeat):'не получен')+'<br>Ревизия: '+esc(x.revision||'—')+'</p><div class="actions">'+button('Изменить параметры','edit:nodes:'+id)+button('Новый токен','rotate:nodes:'+id)+button(x.enabled?'Отключить':'Включить','toggle:nodes:'+id)+button('Удалить','delete:nodes:'+id,'danger')+'</div>')}
function showSecret(title,secret,id=''){showWindow(title,'<p class="hint">Сохраните токен до перехода к инструкции. После закрытия этого окна его нельзя посмотреть снова.</p>'+(id?'<p class="hint">ID узла: '+esc(id)+'</p>':'')+'<pre class="token">'+esc(secret)+'</pre><div class="actions">'+button('Копировать','copy-secret','primary','copy')+(id?button('К инструкции','setup:nodes:'+id):'')+'</div>');secretValue=secret}
function confirmAction(title,text,entity,id,action){showWindow(title,'<p>'+esc(text)+'</p>',async()=>{const r=await api('/api/'+entity+'/'+id+'/'+action,{});await load();notify('Операция выполнена');if(r.token)showSecret('Новый токен узла',r.token,id);else dlg.close()},'Подтвердить')}
async function handle(a){const [k,e,id]=a.split(':');if(!allowedAction(a))return notify('Недостаточно прав');if(k==='cab')return cabinetAction(e,id);if(k==='acl')return accessAction(e,id);if(k==='notice')return notice(id);if(k==='copy-notice'){await navigator.clipboard.writeText(document.querySelector('#notice-text').textContent);return notify('Текст скопирован')}if(k==='setup')return wizard(id);if(k==='probe'){await load();wizard(id);document.querySelector('#join section:last-child')?.scrollIntoView({block:'center'});return}if(k==='invoice'){
 showWindow('Тестовый счёт',selectField('Клиент','customer',S.customers)+field('Рубли','amount',100,'number'),async f=>{
 await api('/api/invoices',{customer:f.elements.customer.value,amount:Math.round(Number(f.elements.amount.value)*100)})
 dlg.close();await load()})
}else if(k==='bill'){
 showWindow(e==='test_paid'?'Имитировать оплату':'Отменить счёт','Изменится только тестовый счёт.',async()=>{await api('/api/invoices',{id,state:e});dlg.close();await load()},'Подтвердить')
}else if(k==='batch'){
 const ids=Array.from(document.querySelectorAll('.pick:checked'),el=>el.value)
 if(!ids.length)return notify('Отметьте клиентов в таблице')
 showWindow('Выбрано клиентов · '+ids.length,selectField('Операция','op',['Продлить','Приостановить','Возобновить','Сменить группу'].map((name,i)=>({name,id:['renew','pause','resume','team'][i]})),'renew')+field('Дней','days',30,'number')+field('Группа · пусто для сброса','team','','text',false),async f=>{
 const data=Object.fromEntries(new FormData(f))
 await api('/api/batch',{...data,ids,days:Number(data.days)})
 dlg.close();await load();notify('Обновлено · '+ids.length)
 },'Применить')
 const form=document.querySelector('#window-form').elements
 const update=()=>{for(const [el,op] of [[form.days,'renew'],[form.team,'team']]){el.disabled=form.op.value!==op;el.closest('label').hidden=el.disabled}}
 form.op.onchange=update;update()
}else if(k==='nav'){for(const key in lists)delete lists[key];page=e;filter='all';query='';render();window.scrollTo(0,0)}else if(k==='clients'){delete lists.customers;page='customers';filter=e;query='';render();window.scrollTo(0,0)}else if(k==='filter'){filter=e;render()}else if(k==='close')dlg.close();else if(k==='refresh'){if(await load())notify('Данные обновлены')}else if(k==='logout'){await api('/api/logout',{});login()}else if(k==='create')edit(e);else if(k==='edit')edit(e,id);else if(k==='detail')detail(e,id);else if(k==='copy-secret'){await navigator.clipboard.writeText(secretValue);notify('Скопировано')}else if(k==='subscription'){const v=await api('/api/customers/'+id+'/subscription');showWindow('Персональная подписка','<p class="hint">Ссылка даёт доступ к конфигурации действующей подписки. Храните её в секрете.</p><div class="token">'+esc(v.url)+'</div><div class="actions">'+button('Копировать подписку','copy-secret','primary','copy')+'</div><p class="hint">Страница клиента:</p><div class="token">'+esc(v.portal)+'</div><a class="btn" href="'+esc(v.portal)+'" target="_blank" rel="noopener noreferrer">Открыть страницу клиента</a>');secretValue=v.url;const qr=qrcode(0,'M');qr.addData(v.url);qr.make();const img=new Image();img.alt='QR подписки';img.src=qr.createDataURL(5,20);img.className='qr';dlg.querySelector('.token').after(img)}else if(k==='renew'){const x=get(e,id),p=S.plans.find(t=>t.id===x.plan);showWindow('Продлить доступ',field('Дней продления','days',p?.days||30,'number'),async f=>{await api('/api/'+e+'/'+id+'/renew',{days:Number(f.elements.days.value)});await load();dlg.close();notify('Срок продлён')},'Продлить')}else if(k==='toggle')confirmAction('Изменить доступ','Состояние изменится после следующей синхронизации агента.',e,id,k);else if(k==='rotate')confirmAction('Заменить секретные ключи',e==='customers'&&get(e,id).individual?'Сменятся все ключи устройств. Кабинет и открытый счёт будут отозваны.':e==='nodes'&&S.nodes.some(x=>x.id===id&&['pq','ss2022'].includes(x.wire))?'Сменятся токен узла, ключ сервера и ключи всех клиентов этого узла. Повторите подключение и обновите подписки.':'Старые ключи перестанут действовать. Узлы применят изменения после синхронизации.',e,id,k);else if(k==='delete')confirmAction('Удаление записи','Запись будет удалена. Связанные платежи остаются в журнале.',e,id,k)}
document.addEventListener('click',async ev=>{const b=ev.target.closest('[data-action]');if(!b)return;ev.preventDefault();try{await handle(b.dataset.action)}catch(e){if(e===stale)return;notify(e.message)}});
document.addEventListener('input',ev=>{if(ev.target.id==='search'){query=ev.target.value;document.querySelector('#rows').innerHTML=customerRows()}});
document.addEventListener('submit',async ev=>{ev.preventDefault();const f=ev.target,submit=f.querySelector('button[type=submit]');if(submit)submit.disabled=true;let errorId='window-error';try{if(f.id==='login-form'){errorId='login-error';await signIn(f)}else if(f.id==='settings-form'){errorId='settings-error';await api('/api/settings',Object.fromEntries(new FormData(f)));await load();notify('Сохранено')}else if(f.id==='window-form'&&dialogSubmit)await dialogSubmit(f)}catch(e){if(e===stale)return;const target=document.getElementById(errorId);if(target){target.innerHTML='<div class="error" role="alert">'+esc(e.message)+'</div>';target.scrollIntoView({block:'nearest'})}else notify(e.message)}finally{if(submit)submit.disabled=false}});
dlg.addEventListener('close',()=>{secretValue='';dialogSubmit=null;wc.replaceChildren()});
let lastActivity=0
function userActivity(){
 if(!S||Date.now()-lastActivity<60000)return
 lastActivity=Date.now()
 api('/api/activity',{}).catch(e=>{if(e===stale)return;if(e.status!==401)notify('Не удалось подтвердить активность')})
}
for(const event of ['pointerdown','keydown'])document.addEventListener(event,userActivity)
function startRefresh(){clearInterval(refreshTimer);refreshTimer=setInterval(async()=>{if(document.querySelector('.pick:checked')||dlg.open||document.activeElement?.tagName==='INPUT'||document.activeElement?.tagName==='TEXTAREA'||page==='settings'){try{await api('/api/session')}catch{}return}try{await load()}catch(e){if(e===stale)return;if(e.status===401)login();else notify('Связь с панелью потеряна')}},30000)}
root.innerHTML='<div class="empty" role="status">Загрузка панели…</div>';load().then(startRefresh).catch(e=>{if(e===stale)return;login();if(e.status!==401)notify('Панель недоступна')});



function cabinetAccess(x){
 if(!S.commerce)return ''
 return '<div class="actions">'+(x.cabinet_until?'Кабинет до '+time(x.cabinet_until)+button('Отозвать код','cab:revoke:'+x.id):'Кабинет не подключён')+button('Выдать код кабинета','cab:issue:'+x.id)+'</div>'
}
function commerce(){
 const c=S.commerce
 return block('Личный кабинет',c.checkout?'Тестовый стенд · без списаний':'Оплата недоступна','<p>Уведомления внутри кабинета '+(c.notifications?'разрешены':'выключены')+'</p>'+button('Настроить кабинет','cab:configure'))
}





function cabinetAction(op,customer){
 const c=S.commerce
 if(op==='configure')return showWindow('Кабинет',checkbox('Разрешить локальные уведомления по согласию','alerts',c.notifications)+(c.lab?checkbox('Включить тестовые счета без списаний','checkout',c.checkout):'<p>Платёжный провайдер не подключён.</p>')+'<p>Отключение уведомлений сбросит согласия. Отключение счетов отменит открытые заказы.</p>',async f=>{
 await api('/api/billing',{op,checkout:!!f.elements.checkout?.checked,notifications:f.elements.alerts.checked});dlg.close();await load()
 })
 showWindow(op==='issue'?'Выдать код кабинета':'Отозвать код','<p>Старый код, согласие и сессия будут отозваны. Открытый счёт будет отменён.</p>',async()=>{
 const r=await api('/api/billing',{op,customer});await load()
 if(!r.code){dlg.close();return notify('Доступ отозван')}
 showWindow('Код кабинета','<p>Сохраните код сейчас и передайте безопасным способом. Вход через /cabinet до '+time(r.expires)+'.</p><pre class="token">'+esc(r.code)+'</pre>'+button('Копировать','copy-secret','primary','copy'))
 secretValue=r.code
 },'Подтвердить')
}
document.addEventListener('click',async event=>{
 if(!event.target.closest('#open-api'))return
 showWindow('API','<div id="api-doc" class="node-guide">Загрузка…</div>')
 const box=document.querySelector('#api-doc')
 try{
  const doc=await api('/api/openapi.json')
  if(!box.isConnected||!dlg.open)return
  const rows=Object.entries(doc.paths).flatMap(([url,methods])=>Object.entries(methods).map(([verb,op])=>{
   const input=op.requestBody?.content['application/json'].schema
   const output=op.responses['200'].content['application/json'].schema
   return '<details class="access-guide"><summary><span>'+verb.toUpperCase()+' '+esc(url)+'</span><strong>'+esc(op.summary)+'</strong></summary><section><b>'+esc(op['x-scopes'].join(' + ')||'Любой активный токен')+'</b>'+(op.parameters?'id · UUID':'')+(input?'<b>Запрос JSON</b><pre>'+esc(JSON.stringify(input,null,2))+'</pre>':'')+'<b>Ответ 200</b><pre>'+esc(JSON.stringify(output,null,2))+'</pre><p>'+Object.entries(op.responses).slice(1).map(([code,v])=>code+' · '+esc(v.description)).join(' · ')+'</p></section></details>'
  }))
  box.innerHTML='<p>'+esc(doc.info.description)+'</p><pre>GET /api/customers HTTP/1.1\nHost: panel.example.invalid\nAuthorization: Bearer &lt;TOKEN&gt;</pre><a class="btn" href="/api/openapi.json" download="openapi.json">Скачать OpenAPI JSON</a><input type="search" aria-label="Поиск маршрута" placeholder="Метод, путь или право">'+rows.join('')
  box.querySelector('input').oninput=e=>box.querySelectorAll('details').forEach(d=>d.hidden=!d.textContent.toLowerCase().includes(e.target.value.trim().toLowerCase()))
 }catch(e){if(e===stale)return;box.textContent='Не удалось загрузить документацию. Проверьте права и откройте API заново.'}
})

async function signIn(f){
 const data=Object.fromEntries(new FormData(f)),challenge=f.dataset.challenge
 const result=challenge?await api('/api/login/mfa',{challenge,code:data.code}):await api('/api/login',data)
 if(!result.challenge){await load();startRefresh();return}
 f.dataset.challenge=result.challenge
 f.innerHTML='<div><h2>Подтвердите вход</h2><p>За две минуты введите новый код приложения или один резервный код.</p></div>'+field('Код входа','code','','text',true,'one-time-code')+'<button class="btn primary" type="submit">Войти</button><a href="/">Начать заново</a><div id="login-error" role="alert"></div>'
 f.elements.code.focus()
}
const securityTitle='Безопасность входа'
function factorButton(op,label,id=''){
 return '<button type="button" class="btn" data-mfa="'+op+'" data-session="'+esc(id)+'">'+label+'</button>'
}
async function securityPanel(){
 const state=await api('/api/mfa')
 if(!S)return
 const actions=state.enabled?factorButton('regenerate','Заменить коды')+factorButton('disable','Отключить TOTP'):factorButton('begin','Настроить TOTP')
 const sessions=state.sessions.map(s=>'<div class="mfa-session"><div><strong>'+(s.id===state.current?'Этот сеанс':'Другой сеанс')+'</strong><small>Вход '+new Date(s.created*1000).toLocaleString('ru-RU')+'<br>Активность '+new Date(s.seen*1000).toLocaleString('ru-RU')+'</small></div>'+(s.id===state.current?'':factorButton('revoke','Завершить',s.id))+'</div>').join('')
 showWindow(securityTitle,'<div class="stack"><strong>'+esc(S.me.login)+' · '+(state.enabled?'TOTP включён':'Только пароль')+'</strong><p class="hint">'+(state.enabled?'Осталось резервных кодов · '+state.remaining:'Добавьте второй шаг входа с приложением-аутентификатором.')+'</p><div class="actions">'+actions+'</div><h3>Активные сеансы</h3>'+sessions+'</div>')
}
function factorForm(op,setup=''){
 const titles={begin:'Настроить TOTP',confirm:'Подключить приложение',disable:'Отключить TOTP',regenerate:'Заменить коды'}
 const password=field('Текущий пароль','password','','password',true,'current-password')
 const pin=field('Новый код приложения','code','','text',true,'one-time-code').replace('<input ','<input inputmode="numeric" maxlength="6" pattern="[0-9]{6}" ')
 const note=op==='begin'?'Подтвердите пароль, чтобы получить QR-код.':(op==='disable'?'Вход останется только по паролю. ':op==='regenerate'?'Прежние резервные коды перестанут работать. ':'')+'Другие сеансы завершатся.'
 showWindow(titles[op],'<div class="stack">'+setup+'<p class="hint">'+note+'</p>'+(op==='confirm'?'':password)+(op==='begin'?'':pin)+'</div>',async f=>{
   const r=await api('/api/mfa',{op,...Object.fromEntries(new FormData(f))})
   if(!dlg.open||!f.isConnected)return
   if(op==='begin'){
     const qr=qrcode(0,'M')
     qr.addData('otpauth://totp/HramServers:'+encodeURIComponent(S.me.login)+'?secret='+r.secret+'&issuer=HramServers&algorithm=SHA1&digits=6&period=30')
     qr.make()
     factorForm('confirm','<p>Сканируйте QR в приложении или введите ключ вручную. Подтвердите за 5 минут.</p><img alt="QR TOTP" class="mfa-qr" src="'+qr.createDataURL(5,20)+'"><code class="token" id="mfa-secret">'+esc(r.secret)+'</code>')
   }else if(r.codes){
     showWindow('Резервные коды','<p>Сохраните отдельно от пароля. Каждый код действует один раз. После закрытия окна список исчезнет.</p><pre class="token" id="recovery">'+r.codes.map(esc).join('\n')+'</pre>')
   }else{await securityPanel();notify('TOTP отключён')}
 },op==='begin'?'Продолжить':'Подтвердить')
}
document.addEventListener('click',async e=>{
 const target=e.target.closest('[data-mfa]')
 if(!target)return
 const op=target.dataset.mfa
 try{
  if(op==='open')await securityPanel()
  else if(op==='revoke'){await api('/api/mfa',{op,id:target.dataset.session});await securityPanel()}
  else factorForm(op)
 }catch(error){if(error===stale)return;const el=document.getElementById('window-error');if(el)el.textContent=error.message;else notify(error.message)}
})

function historyButton(){
 return can('stats.read')&&(can('nodes.read')||can('customers.read'))?'<button type="button" id="traffic-open" class="btn">'+ico('grid')+'Трафик по периодам</button>':''
}
function trafficDialog(){
 const filter=(k,label)=>can(k+'s.read')?'<label class="field">'+label+'<select name="'+k+'"><option value="">Все</option>'+S[k+'s'].map(x=>'<option value="'+esc(x.id)+'">'+esc(x.name)+'</option>').join('')+'</select></label>':''
 showWindow('Трафик по периодам','<div class="traffic-filters"><label class="field">Период<select name="period"><option value="24h">24 часа</option><option value="7d">7 дней</option><option value="30d">30 дней</option><option value="90d">90 дней</option></select></label>'+filter('customer','Клиент')+filter('node','Узел')+'</div><p class="hint">UTC · по времени получения отчёта панелью. Последний интервал ещё идёт.</p><div id="traffic-data" aria-live="polite"></div>')
 const out=document.querySelector('#traffic-data'),filters=document.querySelector('.traffic-filters')
 let request=0
 async function refresh(){
  const id=++request,params=new URLSearchParams()
  for(const el of filters.querySelectorAll('select'))if(el.value)params.set(el.name,el.value)
  out.textContent='Загрузка…'
  try{
   const data=await api('/api/history?'+params)
   if(id!==request||!out.isConnected)return
   const {start,end,step,first,rows,up,down}=data
   const stamp=t=>new Date(t*1000).toISOString().slice(0,16).replace('T',' ')
   const label=t=>stamp(t).slice(5,step===3600?16:10)
   const values=new Map(rows.map(row=>[row.time,row]))
   const count=Math.floor((end-start)/step)+1,peak=Math.max(1,...rows.flatMap(r=>[r.up,r.down]))
   let chart='',table=''
   for(let i=0;i<count;i++){
    const t=start+i*step,r=values.get(t),x=i*600/count,w=600/count
    let bars=''
    if(r){
     for(const [j,k] of ['up','down'].entries()){
      const h=r[k]?Math.max(1,100*r[k]/peak):0
      bars+='<rect x="'+(x+w*(.08+.44*j))+'" y="'+(104-h)+'" width="'+w*.4+'" height="'+h+'" fill="'+(j?'#91abff':'#52cfb1')+'"/>'
     }
     if(!r.up&&!r.down)bars='<circle cx="'+(x+w/2)+'" cy="103" r="2" fill="#ccd4dd"/>'
    }
    chart+='<g><title>'+label(t)+' · '+(r?r.up+' / '+r.down+' Б':'нет данных')+'</title><rect x="'+x+'" width="'+(w*.96)+'" height="106" fill="'+(r?'#293441':'#192029')+'"/>'+bars+'</g>'
    table='<div class="traffic-row"><span>'+label(t)+'</span><span>'+(r?r.up.toLocaleString('ru-RU'):'—')+'</span><span>'+(r?r.down.toLocaleString('ru-RU'):'—')+'</span></div>'+table
   }
   out.innerHTML='<div class="traffic-sum"><span>↑ От клиента <b>'+volume(up)+'</b></span><span>↓ К клиенту <b>'+volume(down)+'</b></span></div>'+
    (rows.length?'<svg role="img" aria-label="Передано и получено" preserveAspectRatio="none" viewBox="0 0 600 108">'+chart+'</svg><div class="traffic-axis"><span>'+label(start)+'</span><span>'+label(end-end%step)+'</span></div><div class="traffic-row"><strong>UTC</strong><strong>↑ Исх., Б</strong><strong>↓ Вх., Б</strong></div><div class="traffic-rows">'+table+'</div>':'<p>Нет отчётов за выбранный период и фильтры.</p>')+
    '<p class="hint">'+(first?'Первый образец панели · '+stamp(first)+' UTC':'Сбор ещё не начался')+'<br>Прочерк — нет образцов. Ноль — отчёт без прироста. Прежние итоги не распределяются по часам.</p>'+
    (can('export')?'<a class="btn" download="traffic.json" href="/api/export/history?'+esc(params.toString())+'">Скачать JSON</a>':'')
   if(!rows.length)out.querySelector('.traffic-sum').remove()
  }catch(e){if(e===stale)return;if(id===request)out.textContent=e.message}
 }
 filters.onchange=refresh
 refresh()
}
document.addEventListener('click',e=>{if(e.target.closest('#traffic-open'))trafficDialog()})

function promotions(){
 if(!S.promotions)return ''
 const rows=S.promotions.map(p=>{
  const expired=p.expires<=S.time
  const action=(op,label)=>'<button class="btn" type="button" data-promo="'+op+'" data-id="'+p.id+'">'+label+'</button>'
  return ['<strong>'+(p.kind==='fixed'?money(p.value):p.value+'%')+'</strong><small>'+esc(p.id.slice(0,8))+'</small>',p.plan?esc(S.plans.find(a=>a.id===p.plan)?.name||'Тариф удалён'):'Все тарифы',
   p.used+' из '+p.total+'<small>В резерве '+p.reserved+' · На клиента '+p.personal+'</small>',
   (expired?'Истёк':p.active?'Активен':'Остановлен')+'<small>'+new Date(p.expires*1000).toLocaleString('ru-RU')+'</small>',
   expired?'—':'<div class="actions">'+action(p.active?'stop':'start',p.active?'Остановить':'Включить')+action('rotate','Заменить код')+'</div>']
 })
 return block('Промокоды','Только тестовый стенд · срок по местному времени',rows.length?table(['Скидка / ID','Тариф','Оплачено','Действует до','Управление'],rows):empty('Промокодов пока нет'),'<button type="button" class="btn" data-promo="create">Создать промокод</button>')
}
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-promo]')
 if(!el)return
 const op=el.dataset.promo,create=op==='create'
 const title={create:'Создать промокод',stop:'Остановить промокод',start:'Включить промокод',rotate:'Заменить код'}[op]
 const number=(label,name,value,max)=>'<label class="field">'+label+'<input required type="number" min="1" step="1" max="'+max+'" name="'+name+'" value="'+value+'"></label>'
 const controls=create?'<div class="form-grid"><label class="field">Скидка<select name="kind"><option value="percent">Проценты</option><option value="fixed">Копейки</option></select></label>'+number('Размер скидки','value',10,99)+'<label class="field">Тариф<select name="plan"><option value="">Все тарифы</option>'+S.plans.map(p=>'<option value="'+p.id+'">'+esc(p.name)+'</option>').join('')+'</select></label>'+number('Срок, дней','days',30,365)+number('Общий лимит','total',10,1000000)+number('На клиента','personal',1,1000000)+'</div><p class="hint">1–99% или целые копейки. Скидка и итог не меньше копейки. Код показывается один раз.</p>':'<p>ID '+esc(el.dataset.id.slice(0,8))+' · '+(op==='rotate'?'Старый код перестанет действовать. Лимиты сохранятся.':'Изменение коснётся новых заказов.')+'</p>'
 showWindow(title,controls+'<p class="hint">Открытые счета сохраняют цену и занимают лимит до оплаты, отмены или истечения.</p>',async f=>{
  const b=create?Object.fromEntries(new FormData(f)):{id:el.dataset.id}
  if(create)for(const k of ['value','days','total','personal'])b[k]=Number(b[k])
  const r=await api('/api/billing',{...b,op:'promo-'+op})
  if(r.code){showWindow('Промокод · '+r.id.slice(0,8),'<p>Сохраните код сейчас. После закрытия он больше не показывается.</p><pre class="token" id="promo-secret">'+esc(r.code)+'</pre>'+button('Копировать','copy-secret','primary','copy'));secretValue=r.code}
  else dlg.close()
  await load()
 },create?'Создать':'Подтвердить')
 if(create){
  const form=wc.querySelector('form')
  form.elements.kind.onchange=()=>{form.elements.value.max=form.elements.kind.value==='fixed'?1000000000:99}
 }
})

const quotaUTC=t=>new Date(t*1000).toISOString().slice(0,19).replace('T',' ')+' UTC'
function cycleInfo(x){
 if(!can('stats.read'))return ''
 const c=x.cycle,edit=can('customers.write')
 const control=(op,label)=>'<button type="button" class="btn" data-cycle="'+op+'" data-id="'+x.id+'">'+label+'</button>'
 return '<section class="cycle-info"><strong>'+(c?'Период · '+c.days+' сут.':'Накопительная квота')+'</strong><p>За всё время · '+volume(x.lifetime)+(c?'<br>С начала периода · '+volume(x.used):'')+'<br>Лимит · '+(x.quota?volume(x.quota):'без ограничений')+'</p>'+
 (c?'<p class="hint">Учёт с '+quotaUTC(c.since)+'<br>Следующий сброс · '+quotaUTC(c.next)+'</p>':'')+
 (edit?'<div class="actions">'+control('set',c?'Изменить период':'Задать период')+(c?control('reset','Сбросить расход')+control('lifetime','Вернуть накопительный режим'):'')+'</div>':'')+'</section>'
}
document.addEventListener('click',e=>{
 const el=e.target.closest('[data-cycle]')
 if(!el)return
 const op=el.dataset.cycle,id=el.dataset.id,x=get('customers',id)
 const start=new Date((x.cycle?.anchor??S.time)*1000).toISOString().slice(0,19)
 const fields='<div class="stack"><label class="field">Период в сутках<input name="days" type="number" min="1" max="365" required value="'+(x.cycle?.days||30)+'"></label><label class="field">Начало отсчёта UTC<input name="anchor" type="datetime-local" step="1" required max="'+new Date(S.time*1000).toISOString().slice(0,19)+'" value="'+start+'"></label></div>'
 const notes={set:'Выберите прошедший момент UTC. От него считаются границы. При включении или изменении периода расход начнётся с нуля сейчас. Сам лимит задаётся в карточке клиента.',reset:'Расход этого периода начнётся с нуля. Дата следующего сброса сохранится.',lifetime:'В лимит снова войдут все '+volume(x.lifetime)+'. При превышении лимита доступ закроется.'}
 showWindow(el.textContent,'<strong>'+esc(x.name)+'</strong><p>'+notes[op]+'</p>'+(op==='set'?fields:'')+'<p class="hint">История, срок подписки и общий трафик сохранятся.</p>',async f=>{
  const body={op}
  if(op==='set'){body.days=Number(f.elements.days.value);body.anchor=Date.parse(f.elements.anchor.value+'Z')/1000}
  await api('/api/customers/'+id+'/cycle',body)
  await load()
  detail('customers',id)
  notify('Данные квоты обновлены')
 },'Подтвердить')
})

function deviceBtn(cid,op,title,key=''){
 return '<button type="button" class="btn" data-device="'+op+'" data-client="'+cid+'" data-key="'+key+'">'+title+'</button>'
}
async function devicePanel(cid){
 const x=get('customers',cid)
 const state=await api('/api/customers/'+cid+'/devices')
 if(!S||!dlg.open)return
 const write=can('customers.write'),limit=state.limit
 const act=(op,title,key)=>write?deviceBtn(cid,op,title,key):''
 const origin=state.origin||location.origin
 const info='<p class="hint">VLESS TCP, Vision, gRPC и XHTTP с TLS или REALITY. Также VLESS PQ (Xray), Trojan REALITY, VMess TLS, Hysteria2, TUIC v5, AnyTLS и Shadowsocks 2022 (AEAD без TLS). Лимит выданных ключей. Ключ можно передать. Физическая привязка и подсчёт подключений отсутствуют.</p>'
 let body='<strong>'+esc(x.name)+'</strong> '+status(x.status)+info
 if(!limit){
  body+='<p>Сейчас используется общий ключ.</p>'+act('enable','Включить отдельные ключи')
 }else{
  body+='<p>Занято '+state.devices.length+' из '+limit+' · Общая квота клиента</p>'
  body+='<p>Управление в кабинете · '+(state.self_service?'разрешено':'запрещено')+'</p>'+act(state.self_service?'restrict':'permit',state.self_service?'Запретить управление':'Разрешить управление')
  if(!state.compatible)body+='<p class="error">Нет подходящих включённых узлов в группе клиента.</p>'
  body+='<div class="actions">'+(state.devices.length<limit?act('issue','Выдать ключ'):'')+act('limit','Изменить лимит')+act('disable','Вернуть общий доступ')+'</div>'
  body+='<p class="hint">Узлы применят изменения при синхронизации. Состояние узлов смотрите в разделе «Сеть».</p>'
  for(const d of state.devices){
   const url=origin+d.subscription
   body+='<section class="cycle-info"><strong>'+esc(d.name)+'</strong><p class="hint">'+esc(d.id.slice(0,8))+' · '+time(d.issued)+'</p><div class="actions">'+
     (state.compatible&&x.status==='active'?'<a class="btn" target="_blank" rel="noreferrer" href="'+esc(origin+d.portal)+'">QR и экспорт</a><button class="btn" type="button" data-copy-device="'+esc(url)+'">Копировать ссылку</button>':'')+
     act('rotate','Заменить',d.id)+act('revoke','Отозвать',d.id)+'</div></section>'
  }
 }
 showWindow('Устройства',body)
 wc.dataset.limit=limit
}
document.addEventListener('click',async e=>{
 const copy=e.target.closest('[data-copy-device]')
 if(copy){
  const generation=loginGeneration
  try{await navigator.clipboard.writeText(copy.dataset.copyDevice);copy.textContent='Скопировано'}
  catch{if(generation===loginGeneration&&copy.isConnected)showSecret('Ссылка подписки',copy.dataset.copyDevice)}
  return
 }
 const el=e.target.closest('[data-device]')
 if(!el)return
 const {client:cid,device:op,key}=el.dataset
 try{
  if(op==='open')return await devicePanel(cid)
  const switching=['enable','disable'].includes(op)
  let form=switching?'<p>Все прежние ссылки и ключи клиента перестанут действовать. Кабинет будет отключён, ожидающий счёт аннулирован. Выдайте новый код кабинета. Изменения на узлах вступят в силу после синхронизации.</p><label><input type="checkbox" name="confirm" required> Подтверждаю смену доступа</label>':''
  if(op==='permit')form='<p>Владелец кода кабинета сможет выдавать, переименовывать, заменять и отзывать ключи этого клиента в пределах лимита. Разрешение действует и для уже открытого кабинета.</p>'
  if(op==='restrict')form='<p>Кабинет останется доступен для просмотра. Выданные ключи сохранятся. Для завершения сеанса отзовите код кабинета.</p>'
  if(op==='enable')form+='<p>Прежний общий ключ перестанет работать на всех узлах после синхронизации. После включения выдайте первый ключ.</p>'
  if(op==='limit'||op==='enable')form+='<label class="field">Лимит ключей<input type="number" name="limit" min="1" max="32" required value="'+(Number(wc.dataset.limit)||2)+'"></label>'
  if(op==='issue')form+=field('Название устройства','name')
  if(key)form+='<p>Прежняя ссылка и ключ '+esc(key.slice(0,8))+' перестанут работать. Другие ключи сохранятся.</p>'
  showWindow(el.textContent,'<div class="stack">'+form+'</div>',async f=>{
   const b={op}
   if(op==='permit'||op==='restrict'){b.op='self_service';b.allowed=op==='permit'}
   if(switching)b.confirm=f.elements.confirm.checked
   if(key)b.id=key
   if(f.elements.limit)b.limit=Number(f.elements.limit.value)
   if(op==='issue')b.name=f.elements.namedItem('name').value
   await api('/api/customers/'+cid+'/devices',b)
   await load()
   await devicePanel(cid)
  },'Подтвердить')
 }catch(error){if(error===stale)return;notify(error.message)}
})
