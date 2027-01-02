'use strict'
const main=document.querySelector('main'),alertBox=document.querySelector('[role=alert]')
const esc=x=>String(x).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;')
const date=t=>new Date(t*1000).toLocaleString('ru-RU')
const money=x=>(x/100).toLocaleString('ru-RU',{style:'currency',currency:'RUB'})
const size=x=>x<1048576?x.toLocaleString('ru-RU')+' Б':(x/1073741824).toLocaleString('ru-RU',{maximumFractionDigits:3})+' ГиБ'
const state={pending:'Ожидает подтверждения',paid:'Оплачен на стенде',expired:'Срок истёк',cancelled:'Отменён',failed:'Ошибка оплаты',invalidated:'Условия изменились'}
const notes={paid:'Подписка обновлена на стенде',expired:'Срок подписки истёк',soon:'До окончания подписки осталось не более недели'}
let data,busy=false,generation=0
const stale=Symbol("stale request")
function login(){
 generation++
 busy=false
 alertBox.textContent=''
 document.querySelectorAll('dialog').forEach(el=>el.remove())
 data=null
 main.innerHTML='<form><section class="entry"><h1>Моя подписка</h1><p>Получите код у владельца панели. Не передавайте его другим людям.</p><label>Код кабинета<input type="password" name="code" required autocomplete="current-password"></label><button class="primary">Войти</button></section></form>'
}
async function api(path='',body){
 const start=generation
 let r,x
 try{r=await fetch('/api/cabinet'+path,body?{method:'POST',body:JSON.stringify(body),headers:{'Content-Type':'application/json','X-Hram-Request':'1'}}:{})
 x=await r.json()
 }catch(error){throw start===generation?error:stale}
 if(start!==generation)throw stale
 if(r.status===401){login();if(path!=='/login')throw stale}
 if(!r.ok)throw Error(x.error||'Не удалось выполнить запрос')
 return x
}
function deviceSection(x){
 const manage=x.self_service,ready=manage&&x.active&&x.compatible
 const action=(op,title,i='')=>'<button type="button" data-op="manage" data-action="'+op+'" data-i="'+i+'">'+title+'</button>'
 let html='<hr><h2>Устройства · '+x.devices.length+' из '+x.limit+'</h2><p>VLESS, Trojan REALITY, VMess TLS, Hysteria2, TUIC v5, AnyTLS и Shadowsocks 2022. PQ только в Xray. Расход общий. Не передавайте ключи другим людям.</p>'
 if(!x.compatible)html+='<p>Нет подходящих узлов</p>'
 if(!manage)html+='<p>За изменениями обратитесь к администратору.</p>'
 else if(!x.active)html+='<p>До восстановления доступа можно только отозвать ключ.</p>'
 else if(ready)html+=x.devices.length<x.limit?action('issue','Добавить устройство'):'<p>Все места заняты. Чтобы освободить место, отзовите ненужный ключ.</p>'
 if(!x.devices.length)html+='<p>Ключи ещё не выданы</p>'
 x.devices.forEach((d,i)=>{
  html+='<article><strong>'+esc(d.name)+'</strong><small> · '+esc(d.id.slice(0,8))+'</small>'
  if(d.portal)html+='<div class="row"><a href="'+esc(d.portal)+'">QR и экспорт</a><button data-op="device" data-i="'+i+'">Копировать ссылку</button></div>'
  if(manage)html+='<div class="row">'+(x.active?action('rename','Переименовать',i):'')+(ready?action('rotate','Заменить',i):'')+action('revoke','Отозвать',i)+'</div>'
  html+='</article>'
 })
 return html
}
function editDevice(op,d){
 const title={issue:'Добавить устройство',rename:'Переименовать',rotate:'Заменить ключ',revoke:'Отозвать ключ'}[op]
 const naming=op==='issue'||op==='rename'
 const dialog=document.createElement('dialog')
 dialog.innerHTML='<form><h2>'+title+'</h2>'+(naming?'<label>Название устройства<input name="label" required maxlength="64" autofocus></label>':'<p>'+esc(d.name)+' · '+esc(d.id.slice(0,8))+'</p><p>Старая ссылка перестанет работать сразу, ключ — после синхронизации узла. '+(op==='rotate'?'Обновите подключение по новой ссылке.':'Место освободится.')+'</p>')+'<div class="row"><button type="button">Отмена</button><button type="submit">'+(naming?'Сохранить':title)+'</button></div></form>'
 const form=dialog.querySelector('form')
 if(op==='rename')form.elements.label.value=d.name
 form.querySelector('button').onclick=()=>dialog.close()
 form.onsubmit=e=>{
  e.preventDefault()
  const body={op}
  if(d)body.id=d.id
  if(naming)body.name=form.elements.label.value.trim()
  else body.confirm=true
  dialog.close()
  run(async()=>{
   try{await api('/devices',body)}catch(err){if(err===stale)return;if(data)await refresh();throw err}
   await refresh()
   alertBox.classList.add('success')
   alertBox.textContent={issue:'Ключ выдан',rename:'Название сохранено',rotate:'Ключ заменён. Обновите подключение.',revoke:'Ключ отозван'}[op]
  })
 }
 dialog.onclose=()=>dialog.remove()
 document.body.append(dialog);dialog.showModal()
}
async function refresh(){
 const x=await api()
 if(!x)return
 data=x
 const plan=x.plans.find(p=>p.id===x.plan),pending=x.orders.some(o=>o.state==='pending')
 main.innerHTML=`<div class="row"><strong>${esc(x.name)}</strong><button data-op="refresh">Обновить</button><button data-op="logout">Выйти</button></div>
 <section class="hero"><b>${x.active?'Доступ активен':!x.enabled?'Приостановлено владельцем':x.expires<=x.stamp?'Срок истёк':'Квота исчерпана'}</b>
 <h1>${esc(plan?.name||'Без тарифа')}</h1><p>Срок действия до ${date(x.expires)}</p>
 ${x.cycle?'<p>За всё время · '+size(x.lifetime)+'<br>Следующий сброс · '+new Date(x.cycle.next*1000).toISOString().slice(0,19).replace('T',' ')+' UTC</p>':''}
 ${x.cycle?'За период ('+x.cycle.days+' сут.)':'Использовано'} ${size(x.used)} · ${x.quota?'осталось '+size(Math.max(0,x.quota-x.used)):'без лимита'}
 ${x.quota?'<progress max="'+Number(x.quota)+'" value="'+Number(x.used)+'"></progress>':''}
 ${x.limit?deviceSection(x):x.active?'<hr><div class="row"><a href="'+esc(x.portal)+'">Настроить подключение и QR</a><button data-op="copy">Копировать ссылку подписки</button></div>':''}</section>
 <section><h2>Тарифы</h2><p>${x.options.checkout?'Тестовый стенд · без списания денег. После подтверждения тариф изменится сразу, срок добавится к оставшемуся. Расход трафика сохраняется.':'Оплата недоступна. Для смены тарифа или продления обратитесь к владельцу.'}</p>
 <div class="grid">${x.plans.map((p,i)=>`<article><strong>${esc(p.name)}</strong><b>${money(p.price)} · ${p.days} дн.</b><p>${esc(p.description)}</p>${x.enabled&&x.options.checkout&&!pending&&p.price>0?'<label>Промокод<input type="password" maxlength="24" autocomplete="off" placeholder="Необязательно"></label><button data-op="estimate" data-i="'+i+'">Рассчитать</button><p><output aria-live="polite"></output></p><button class="primary" data-op="order"  data-i="'+i+'">'+(p.id===x.plan?'Продлить':plan?'Сменить тариф':'Оформить')+'</button>':''}</article>`).join('')||'Тарифов пока нет'}</div></section>
 <section><h2>История счетов · тестовый режим</h2>${x.orders.map(o=>`<hr><div class="row"><strong>${esc(o.title)} · ${money(o.amount)} · ${o.days} дн.</strong><b>${esc(state[o.state]||o.state)}</b></div>${o.discount?`<p>Цена ${money(o.amount+o.discount)} · Скидка ${money(o.discount)}</p>`:""}<small>${date(o.created)} · ${esc(o.id)}</small>
 ${o.until_ts?'<p>Продлено до '+date(o.until_ts)+'</p>':''}
 ${o.state==='pending'?'<p>Счёт действует до '+date(o.deadline)+'. Обновите страницу после подтверждения на стенде.</p><button data-op="cancel" data-id="'+esc(o.id)+'">Отменить счёт</button>':''}`).join('')||'Счетов пока нет'}</section>
 <section><h2>Уведомления</h2><p>Напоминания о сроке подписки и подтверждения тестовых платежей остаются в кабинете. Внешней отправки нет.</p>
 ${x.options.notifications||x.opt_in?'<button data-op="consent">'+(x.opt_in?'Отозвать согласие':'Разрешить уведомления')+'</button>':''}
 ${!x.options.notifications?'Уведомления отключены владельцем':''}
 ${x.chat?'<hr><p>Telegram · только локальный симулятор. Внешних сообщений нет.</p>'+(x.chat==='linked'?'Симулятор подключён':x.chat==='pairing'?'Привязка ожидает подтверждения':'<button data-op="pair">Привязать симулятор</button>')+(x.chat==='off'?'':' <button data-op="stop">Отключить симулятор</button>'):''}
 ${x.inbox.map(n=>'<hr>'+esc(notes[n.kind]||n.kind)+' · '+date(n.created)).join('')}</section>`
}
async function run(fn){
 if(busy)return
 const start=generation
 busy=true;alertBox.textContent='';alertBox.classList.remove('success')
 try{await fn()}catch(e){if(e!==stale)alertBox.textContent=e.message}finally{if(start===generation)busy=false}
}
main.onsubmit=e=>{e.preventDefault();run(async()=>{await api('/login',{code:e.target.elements.code.value.trim()});await refresh()})}
main.onclick=e=>{const b=e.target.dataset;if(!b.op)return
 if(b.op==='logout'){
  if(e.target.disabled)return
  e.target.disabled=true
  generation++
  busy=false
  return run(async()=>{try{await api('/logout',{});login()}finally{e.target.disabled=false}})
 }
 run(async()=>{
 if(b.op==='manage')return editDevice(b.action,data.devices[b.i])

 if(b.op==='device'){await navigator.clipboard.writeText(location.origin+data.devices[b.i].subscription);e.target.textContent='Скопировано';return}
 if(b.op==='copy'){await navigator.clipboard.writeText(location.origin+data.subscription);e.target.textContent='Скопировано';return}
 if(b.op==='estimate'||b.op==='order'){
 const p=data.plans[b.i],card=e.target.closest('article'),input=card.querySelector('input'),promo=input.value.trim()
 const body={plan:p.id}
 if(promo||b.op==='estimate'){
  if(!promo)throw Error('Введите промокод')
  const q=await api('/quote',{plan:p.id,promo})
  if(input.value.trim()!==promo)return
  const summary=card.querySelector('output')
  summary.textContent='Цена '+money(q.original)+' · Скидка '+money(q.discount)+' · Итого '+money(q.amount)
  if(b.op==='estimate'||!confirm(summary.textContent+' · '+q.title+' ('+q.days+' дн.). Создать тестовый счёт?'))return
  Object.assign(body,{promo,quote:q.quote})
 }else if(!confirm('Создать тестовый счёт на '+money(p.price)+' за '+p.name+' ('+p.days+' дн.)?'))return
 await api('/orders',body)}
 if(b.op==='cancel')await api('/cancel',{id:b.id})
 if(b.op==='pair'||b.op==='stop'){
 const r=await api('/chat',{op:b.op});await refresh()
 if(r.code)window.alert('Введите одноразовый код только в локальном симуляторе за 5 минут. '+r.code)
 return}
 if(b.op==='consent')await api('/consent',{opt_in:!data.opt_in})
 await refresh()
 })}
run(refresh)

main.oninput=e=>{const out=e.target.closest('article')?.querySelector('output');if(out)out.textContent=''}
