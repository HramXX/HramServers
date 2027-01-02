'use strict';
const container=document.getElementById('portal'),secret=location.pathname.split('/').pop();
const el=(tag,cls,txt)=>{const x=document.createElement(tag);if(cls)x.className=cls;if(txt)x.textContent=txt;return x};
function button(txt,value){const b=el('button','btn primary',txt);b.addEventListener('click',async()=>{try{await navigator.clipboard.writeText(value);b.textContent='Скопировано'}catch{b.textContent='Не удалось. Выделите ссылку вручную.'}});return b}
function layout(data){
 const panel=el('section','portal-main block stack'),label=el('div','eyebrow','Личный профиль');
 panel.append(label,el('h1','','Ваш персональный доступ'));
 panel.append(el('p','muted','Ссылка принадлежит только вам. Не передавайте её третьим лицам.'));
 if(!data){panel.append(el('p','error','Подписка недоступна. Обратитесь к администратору.'));container.replaceChildren(container.querySelector('header'),panel);return}
 panel.append(el('div','badge green','Доступ активен до '+new Date(data.expires*1000).toLocaleDateString('ru-RU')));
 const url=location.origin+'/s/'+secret,link=el('div','token',url);
 panel.append(el('h2','','Ссылка подписки'),link,button('Копировать подписку',url));
 panel.append(el('p','hint','Вставьте ссылку в VPN-клиент, который поддерживает VLESS и обновление подписок. Доступные серверы ниже.'));
 const qr=qrcode(0,'M');qr.addData(url);qr.make()
 const image=el('img','qr');image.src=qr.createDataURL(5,20);image.alt='QR подписки'
 const mib=n=>(n/1048576).toLocaleString('ru-RU',{maximumFractionDigits:3})+' МиБ'
 panel.append(image,el('p','muted','Трафик · '+mib(data.used)+(data.quota?' из '+mib(data.quota):' без лимита')),el('h2','','Код приглашения'),el('div','token',data.invite))
 const nodes=el('section','block stack');nodes.append(el('h2','','Точки подключения'));
 if(!data.links.length)nodes.append(el('p','muted','Серверов пока нет.'));
 for (const link of data.links){const u=new URL(link);const mode=u.searchParams.get('flow')==='xtls-rprx-vision'?'Vision':({grpc:'gRPC',xhttp:'XHTTP'})[u.searchParams.get('type')]||'TCP';const card=el('article','portal-node');card.append(el('strong','',decodeURIComponent(u.hash.slice(1))),el('p','muted',u.hostname+':'+u.port+' · VLESS / '+mode+' / '+u.searchParams.get('security').toUpperCase()),el('div','token',link),button('Копировать конфигурацию',link));nodes.append(card)}
 container.replaceChildren(container.querySelector('header'),panel,nodes);
}
fetch('/api/subscription/'+encodeURIComponent(secret),{cache:'no-store'}).then(async r=>layout(r.ok?await r.json():null)).catch(()=>layout(null));
