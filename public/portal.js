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
 const base=location.origin+'/s/'+secret;
 const formats=el('select'),target=el('select'),summary=el('p','hint'),output=el('div','delivery');
 formats.id='client-format';target.id='client-node';summary.setAttribute('role','status');
 const field=(title,select)=>{const label=el('label','stack',title);label.append(select);return label};
 const choices=el('div','format-grid');
 choices.append(field('Приложение или ядро',formats),field('Сервер',target));
 const list=[['','Ссылки · Base64'],['xray','Xray · JSON'],['sing-box','sing-box · JSON'],['mihomo','mihomo · Clash Meta YAML']];
 for(const [key,title] of list){
   const o=new Option(title,key);o.disabled=!!key&&!data.targets.some(n=>n.formats.includes(key));if(o.disabled)o.text+=' · нет совместимых узлов';formats.add(o)
 }
 function update(){
   const key=formats.value, node=target.value;
   const url=base+(key?'/'+key+(node?'/'+node:''):'');
   nodes.querySelectorAll('.portal-node').forEach((card,i)=>{
     const info=data.targets[i];
     card.hidden=!!key&&(!info.formats.includes(key)||!!node&&node!==info.id);
   });
   const messages={'':'Вставьте ссылку в клиент с поддержкой выбранных протоколов или отсканируйте QR.',
     'xray':'Hysteria2, TUIC и AnyTLS исключены. Xray использует первый сервер по умолчанию. Для другого выберите его в списке.',
     'sing-box':'Профиль PQ доступен только в Xray. Включён выбор сервера через selector. XHTTP недоступен в sing-box 1.14.13.',
     'mihomo':'Профиль PQ доступен только в Xray. Выбор сервера в группе HramServers. Для ядра mihomo 1.19.36.'};
   summary.textContent=messages[key]+(key?' Локальный SOCKS · 127.0.0.1:10808.':'');
   const row=el('div','row'),link=el('div','token',url);
   row.append(button('Копировать подписку',url));
   if(key){
     const download=el('a','btn','Скачать файл');
     download.id='client-download';download.href=url;download.download='hram-'+key+(key==='mihomo'?'.yaml':'.json');row.append(download)
   }
   const qr=qrcode(0,'M');qr.addData(url);qr.make();
   const image=el('img','qr');image.src=qr.createDataURL(5,20);image.alt='QR подписки';
   output.replaceChildren(link,row,image)
 }
 function selectFormat(){
   const key=formats.value;
   const allowed=data.targets.map((n,i)=>({...n,i})).filter(n=>!key||n.formats.includes(key));
   target.replaceChildren(new Option('Все доступные · '+allowed.length,''));
   for(const n of allowed)target.add(new Option(n.name,n.id));
   target.disabled=!key;
   update()
 }
 formats.onchange=selectFormat;target.onchange=update;
 panel.append(el('h2','','Ссылка подписки'),choices,summary,output);
 if(data.links.length)formats.disabled=false;
 else {formats.disabled=true;target.disabled=true;summary.textContent='Настройки появятся после назначения сервера.'}
 const mib=n=>n<1048576?n.toLocaleString('ru-RU')+' Б':(n/1048576).toLocaleString('ru-RU',{maximumFractionDigits:3})+' МиБ'
 if(data.cycle)panel.append(el('p','muted','За всё время · '+mib(data.lifetime)+' · Следующий сброс '+new Date(data.cycle.next*1000).toISOString().slice(0,19).replace('T',' ')+' UTC'))
 panel.append(el('p','muted',(data.cycle?'За период · ':'Трафик · ' )+mib(data.used)+(data.quota?' из '+mib(data.quota):' без лимита')),el('h2','','Код приглашения'),el('div','token',data.invite))
 const nodes=el('section','block stack');nodes.append(el('h2','','Точки подключения'));
 if(!data.links.length)nodes.append(el('p','muted','Серверов пока нет.'));
 data.links.forEach((link,i)=>{
   const n=data.targets[i],proto={ss2022:'Shadowsocks 2022',trojan:'Trojan',vmess:'VMess',hy2:'Hysteria2',tuic:'TUIC v5',anytls:'AnyTLS'}[n.wire]||'VLESS';
   const mode={pq:'PQ · ML-KEM-768 · только Xray',ss2022:'TCP + UDP',vision:'Vision',grpc:'gRPC',xhttp:'XHTTP',hy2:'UDP',tuic:'UDP'}[n.wire]||'TCP';
   const card=el('article','portal-node');
   card.append(el('strong','',n.name),el('p','muted',n.host+':'+n.port+' · '+proto+' / '+mode+' / '+n.security.toUpperCase()),el('div','token',link),button('Копировать '+proto,link));
   if(n.wire==='ss2022'){
     const qr=qrcode(0,'M');qr.addData(link);qr.make()
     const img=el('img','qr');img.src=qr.createDataURL(4,16);img.alt='QR Shadowsocks 2022';card.append(img)
   }
   nodes.append(card)
 })
 if(data.links.length)selectFormat();
 container.replaceChildren(container.querySelector('header'),panel,nodes);
}
fetch('/api/subscription/'+encodeURIComponent(secret),{cache:'no-store'}).then(async r=>layout(r.ok?await r.json():null)).catch(()=>layout(null));
