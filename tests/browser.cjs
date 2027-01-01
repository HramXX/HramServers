const base=process.env.GRID_URL||'http://127.0.0.1:4183';const {chromium}=require('playwright');const assert=require('node:assert/strict');const path=require('node:path');
(async()=>{const browser=await chromium.launch({channel:process.env.GRID_BROWSER==='chromium'?undefined:'msedge',headless:true});const ctx=await browser.newContext({viewport:{width:1440,height:1000}});const page=await ctx.newPage();const errors=[];page.on('pageerror',e=>errors.push(e.message));const shot=name=>page.screenshot({path:path.join(__dirname,name+'.png'),fullPage:true});
await page.goto(base+'/');await page.getByRole('heading',{name:'Вход в панель'}).waitFor();await shot('login');
await page.locator('a[href="/source.zip"]').waitFor()
const source=await ctx.request.get(base+'/source.zip');assert.equal(source.status(),200);assert.equal((await source.body()).subarray(0,2).toString(),'PK')
assert.match(await (await ctx.request.get(base+'/LICENSE')).text(),/GNU AFFERO/)

await page.locator('[name=login]').fill('qa');await page.locator('[name=password]').fill('wrong');await page.getByRole('button',{name:'Войти'}).click();await page.getByText('Неверные данные входа').waitFor();
await page.locator('[name=password]').fill(process.env.GRID_PASSWORD);await page.getByRole('button',{name:'Войти'}).click();await page.getByRole('heading',{name:'Операционный центр'}).waitFor();await shot('dashboard');
await page.getByRole('button',{name:'Клиенты',exact:true}).click();await page.getByRole('heading',{name:'Подписчики'}).waitFor();await shot('customers')
{
const click=(p,name)=>p.getByRole('button',{name,exact:true}).click({timeout:4500})
const detail=page.locator('[data-action^="detail:customers:"]').first()
const action=await detail.getAttribute('data-action')
await detail.click()
await click(page,'Выдать код кабинета')
await click(page,'Подтвердить')
const code=await page.locator('pre.token').innerText({timeout:4500})
await page.keyboard.press('Escape')
const phone=await browser.newPage({viewport:{width:390,height:844}})
phone.setDefaultTimeout(5000)
phone.on('pageerror',e=>errors.push(e.message))
phone.on('dialog',d=>d.accept())
await phone.goto(base+'/cabinet')
await phone.locator('[name=code]').fill(code)
await click(phone,'Войти')
await phone.getByText(/Оплата недоступна/).waitFor()
await click(page,'Параметры')
await click(page,'Настроить кабинет')
await page.locator('[name=alerts]').check()
await page.locator('[name=checkout]').check()
await page.locator('#window-form button[type=submit]').click({timeout:4500})
await page.getByText(/Тестовый стенд · без списаний/).waitFor({timeout:4000})
await click(phone,'Обновить')
await click(phone,'Разрешить уведомления')
await phone.getByText('Отозвать согласие').waitFor()
await phone.locator('[data-op=order]').first().click()
await phone.getByText('Ожидает подтверждения').waitFor()
assert(await phone.evaluate(()=>document.documentElement.scrollWidth<=innerWidth))
await click(phone,'Отменить счёт')
await phone.getByText('Отменён').waitFor()
await click(page,'Клиенты')
await page.locator('[data-action="'+action+'"]').first().click()
await click(page,'Отозвать код')
await click(page,'Подтвердить')
await page.locator('dialog').waitFor({state:'hidden',timeout:4500})
await click(phone,'Обновить')
await phone.locator('[name=code]').waitFor()
await phone.close()
console.log('PASS cabinet mobile, owner permissions, opt-in, checkout, cancel, revoke')
}
await page.getByRole('button',{name:'Напоминание',exact:true}).first().click()
assert.ok(!(await page.locator('#notice-text').innerText()).includes('http'))
await page.getByRole('button',{name:'Отметить обработанным'}).click()
await page.getByText(/Обработано/).first().waitFor()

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
await page.getByRole('button',{name:'Доступ',exact:true}).click()
await page.getByRole('heading',{name:'Команда и доступ'}).waitFor()
const workerPass=require('node:crypto').randomBytes(24).toString('hex')
await page.getByRole('button',{name:'Добавить сотрудника'}).click()
await page.locator('dialog input[name=login]').fill('reviewer')
await page.locator('dialog input[name=password]').fill(workerPass)
await page.locator('dialog button[type=submit]').click()
await page.getByText('Выберите разрешённые права для этой роли').waitFor()
await page.locator('dialog input[value="customers.read"]').check()
await page.locator('dialog button[type=submit]').click()
await page.getByText('reviewer',{exact:true}).first().waitFor()
const guest=await browser.newContext({viewport:{width:390,height:844}})
const staff=await guest.newPage()
staff.on('pageerror',e=>errors.push(e.message))
await staff.goto(base+'/')
await staff.locator('[name=login]').fill('reviewer')
await staff.locator('[name=password]').fill(workerPass)
await staff.getByRole('button',{name:'Войти'}).click()
await staff.getByRole('heading',{name:'Рабочее пространство'}).waitFor()
assert.equal(await staff.locator('[data-action="nav:nodes"]').count(),0)
await staff.locator('.rail [data-action="nav:customers"]').click()
await staff.getByRole('heading',{name:'Подписчики'}).waitFor()
assert.equal(await staff.locator('[data-action="create:customers"]').count(),0)
await staff.locator('tbody tr').first().getByRole('button').click()
assert.equal(await staff.locator('dialog [data-action^="subscription"]').count(),0)
assert.equal(await staff.locator('dialog [data-action^="renew"]').count(),0)
assert.ok(!/NaN|undefined/.test(await staff.locator('body').innerText()))
await page.getByRole('button',{name:'Права',exact:true}).click()
await page.locator('dialog select[name=role]').selectOption('operator')
await page.locator('dialog input[value="customers.write"]').check()
await page.locator('dialog button[type=submit]').click()
await page.getByText('Оператор · Включён').waitFor()
assert.equal((await guest.request.get(base+'/api/state')).status(),401)
await guest.close()
await page.getByRole('button',{name:'Выпустить токен'}).click()
await page.locator('dialog input[name=label]').fill('qa-key')
await page.locator('dialog input[value="plans.read"]').check()
await page.locator('dialog button[type=submit]').click()
const firstKey=await page.locator('dialog .token').innerText()
const useKey=key=>ctx.request.get(base+'/api/plans',{headers:{Authorization:'Bearer '+key}})
assert.equal((await useKey(firstKey)).status(),200)
await page.locator('dialog .window-footer [data-action=close]').click()
await page.getByRole('button',{name:'Заменить',exact:true}).click()
await page.locator('dialog button[type=submit]').click()
const nextKey=await page.locator('dialog .token').innerText()
assert.equal((await useKey(firstKey)).status(),401)
await page.locator('dialog .window-footer [data-action=close]').click()
await page.getByRole('button',{name:'Отозвать',exact:true}).click()
await page.locator('dialog button[type=submit]').click()
await page.locator('dialog').waitFor({state:'hidden'})
assert.equal((await useKey(nextKey)).status(),401)
await page.setViewportSize({width:390,height:844});
for(const tab of ['Клиенты','Сеть','Тарифы','Финансы','Журнал','Параметры','Доступ']){
 await page.getByRole('button',{name:tab,exact:true}).click()
 assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth),tab)
}
await page.getByRole('button',{name:'Обзор',exact:true}).click();await page.getByRole('heading',{name:'Операционный центр'}).waitFor();await shot('mobile');assert.ok(await page.evaluate(()=>document.documentElement.scrollWidth<=innerWidth));await page.getByRole('button',{name:'Новый клиент'}).click();await shot('mobile-dialog');await page.locator('dialog .window-footer [data-action=close]').click();
await page.getByRole('button',{name:'Выход'}).click();await page.getByRole('heading',{name:'Вход в панель'}).waitFor();assert.deepEqual(errors,[]);await browser.close();console.log('PASS: login error and success; 8 pages, staff, access, API rotation and revocation; customer create, search, renew, suspend, revoke, delete; node create/token/disable/delete; mobile width and dialog; logout; zero page errors.');})().catch(e=>{console.error(e);process.exit(1)});


