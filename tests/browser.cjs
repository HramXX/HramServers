const base=process.env.GRID_URL||'http://127.0.0.1:4183';const {chromium}=require('playwright');const assert=require('node:assert/strict');const path=require('node:path');
(async()=>{const browser=await chromium.launch({channel:process.env.GRID_BROWSER==='chromium'?undefined:'msedge',headless:true});const ctx=await browser.newContext({viewport:{width:1440,height:1000}});const page=await ctx.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));const shot=name=>page.screenshot({path:path.join(__dirname,name+'.png'),fullPage:true});
await page.goto(base+'/');await page.getByRole('heading',{name:'Вход в панель'}).waitFor();await shot('login');
await page.locator('a[href="/source.zip"]').waitFor()
const source=await ctx.request.get(base+'/source.zip');assert.equal(source.status(),200);assert.equal((await source.body()).subarray(0,2).toString(),'PK')
assert.match(await (await ctx.request.get(base+'/LICENSE')).text(),/GNU AFFERO/)

await page.locator('[name=login]').fill('qa');await page.locator('[name=password]').fill('wrong');await page.getByRole('button',{name:'Войти'}).click();await page.getByText('Неверные данные входа').waitFor();
await page.locator('[name=password]').fill(process.env.GRID_PASSWORD);await page.getByRole('button',{name:'Войти'}).click();await page.getByRole('heading',{name:'Операционный центр'}).waitFor();await shot('dashboard');
await page.getByRole('button',{name:'Клиенты',exact:true}).click();await page.getByRole('heading',{name:'Подписчики'}).waitFor();await shot('customers');
await page.getByRole('button',{name:'Добавить клиента'}).click();await page.locator('dialog input[name=name]').fill('QA '+Date.now());const name=await page.locator('dialog input[name=name]').inputValue();await page.locator('dialog select[name=plan]').selectOption({label:'Plus'});await shot('new-customer');await page.locator('dialog button[type=submit]').click();await page.getByText(name,{exact:true}).waitFor();await page.getByRole('textbox',{name:'Поиск'}).fill(name);assert.equal(await page.locator('tbody tr').count(),1);
await page.locator('.pick').check();await page.getByText('С выбранными').click();await page.locator('dialog select[name=op]').selectOption('team');await page.locator('dialog input[name=team]').fill('qa-group');await page.locator('dialog button[type=submit]').click();await page.getByText(/qa-group/).waitFor();
await page.getByRole('button',{name:'Открыть'}).click();await page.getByRole('heading',{name,exact:true}).waitFor();await shot('customer-detail');await page.getByRole('button',{name:'Ссылка подписки'}).click();await page.locator("img.qr").waitFor();let url=await page.locator('dialog .token').first().innerText();assert.ok(url.startsWith(base+'/s/'));let response=await ctx.request.get(url);assert.equal(response.status(),200);assert.ok(Buffer.from(await response.text(),'base64').toString().includes('vless://'));const portal=await page.getByRole('link',{name:'Открыть страницу клиента'}).getAttribute('href');const customerTab=await ctx.newPage();await customerTab.goto(portal);await customerTab.getByRole('heading',{name:'Ваш персональный доступ'}).waitFor();await customerTab.getByRole('button',{name:'Копировать подписку'}).waitFor();assert.equal(await customerTab.locator('.portal-node').count(),3);await customerTab.locator('img.qr').waitFor();await customerTab.getByText('Код приглашения').waitFor();await customerTab.screenshot({path:path.join(__dirname,'portal.png'),fullPage:true});await customerTab.close();await page.locator('dialog .window-footer [data-action=close]').click();
await page.getByRole('button',{name:'Открыть'}).click();await page.getByRole('button',{name:'Продлить',exact:true}).click();await page.locator('dialog input[name=days]').fill('5');await page.locator('dialog button[type=submit]').click();await page.locator('dialog').waitFor({state:'hidden'});
await page.getByRole('button',{name:'Открыть'}).click();await page.getByRole('button',{name:'Приостановить'}).click();await page.getByRole('button',{name:'Подтвердить'}).click();await page.locator('dialog').waitFor({state:'hidden'});assert.equal((await ctx.request.get(url)).status(),404);
await page.getByRole('button',{name:'Открыть'}).click();await page.getByRole('button',{name:'Удалить'}).click();await page.getByRole('button',{name:'Подтвердить'}).click();await page.getByText('Клиенты не найдены').waitFor();
await page.getByRole('button',{name:'Сеть',exact:true}).click();await shot('nodes');await page.getByRole('button',{name:'Добавить узел'}).click();await page.locator('dialog select[name=transport]').selectOption('reality')
await page.getByText('Публичный ключ · pub').waitFor()
await page.locator('dialog select[name=transport]').selectOption('tls')
await page.locator('dialog input[name=name]').fill('QA isolated');await page.locator('dialog input[name=region]').fill('Test');await page.locator('dialog input[name=host]').fill('qa-'+Date.now()+'.example.invalid');await page.locator('dialog input[name=port]').fill('8443');await page.locator('dialog button[type=submit]').click();await page.getByRole('heading',{name:'Токен нового узла'}).waitFor();assert.ok((await page.locator('dialog .token').innerText()).length>40);
await page.getByRole('button',{name:'К инструкции',exact:true}).click()
await page.getByText('Проверить статус').click()
await page.getByText(/Агент ещё не отчитался/).waitFor()
await page.setViewportSize({width:390,height:844})
assert.ok(await page.locator('dialog').evaluate(d=>d.scrollWidth<=d.clientWidth+1))
await page.setViewportSize({width:1440,height:1000})
await page.locator('dialog .window-footer [data-action=close]').click();await page.getByRole('heading',{name:'QA isolated'}).waitFor();
const node=page.locator('.entity-card').filter({has:page.getByRole('heading',{name:'QA isolated'})});await node.getByRole('button',{name:'Отключить'}).click();await page.getByRole('button',{name:'Подтвердить'}).click();await page.locator('dialog').waitFor({state:'hidden'});await node.getByRole('button',{name:'Управление'}).click();await page.getByRole('button',{name:'Удалить'}).click();await page.getByRole('button',{name:'Подтвердить'}).click();await page.locator('dialog').waitFor({state:'hidden'});
for(const [tab,title,name] of [['Тарифы','Тарифная сетка','plans'],['Финансы','Журнал платежей','ledger'],['Журнал','История операций','audit'],['Параметры','Настройки workspace','settings']]){await page.getByRole('button',{name:tab,exact:true}).click();await page.getByRole('heading',{name:title,exact:true}).waitFor();await shot(name)
if(name==='settings')await page.getByText('sudo hramctl check').waitFor()
if(name==='ledger'){
await page.getByText('Создать счёт').click()
await page.locator('dialog button[type=submit]').click()
await page.getByText('Тест оплаты').click()
await page.locator('dialog button[type=submit]').click()
await page.getByText('Оплачен в тесте').waitFor()
}
}
await page.setViewportSize({width:390,height:844});
for(const tab of ['Клиенты','Сеть','Тарифы','Финансы','Журнал','Параметры']){
 await page.getByRole('button',{name:tab,exact:true}).click()
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),tab)
}
await page.getByRole('button',{name:'Обзор',exact:true}).click();await page.getByRole('heading',{name:'Операционный центр'}).waitFor();await shot('mobile');assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await page.getByRole('button',{name:'Новый клиент'}).click();await shot('mobile-dialog');await page.locator('dialog .window-footer [data-action=close]').click();
await page.getByRole('button',{name:'Выход'}).click();await page.getByRole('heading',{name:'Вход в панель'}).waitFor();assert.deepEqual(errors,[]);await browser.close();console.log('PASS: login error and success; 7 pages; customer create, search, renew, suspend, revoke, delete; node create/token/disable/delete; mobile width and dialog; logout; zero page errors.');})().catch(e=>{console.error(e);process.exit(1)});


