// Offline browser regression. Use playwright-core and CHROME_BIN.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const path = require('node:path');

async function test() {
  const browser = await chromium.launch({executablePath:process.env.CHROME_BIN,chromiumSandbox:true});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = [];
    page.on('pageerror',error => errors.push(error.message));
    const grant = (i,device,status) => ({
      ID:'grant-'+i, Device:device, Status:status, Anonymous:true,
      Client:'guard', ClientName:'guard-test', App:'guard', Tenant:'test',
      Subject:'subject-'+device, Authorized:1700000000+i, Expires:1900000000+i
    });
    const sessions = Array.from({length:33},(_,i) => grant(i,'device-0',i<24?'active':'grant'));
    const devices = [sessions[0],...Array.from({length:43},(_,i) => grant(33+i,'device-'+(i+1),'disabled'))]
      .map((g,i) => ({...g,Clients:1,Tenants:1,Counts:i ? {Active:0,Total:1} : {Active:24,Total:33}}));
    const stats = {ActiveDevices:1,HistoryDevices:43,PartialDevices:1,Active:24,Total:76};
    const calls = [];
    const nodes = [{ID:'linux',Name:'Builder',Audience:'api',Online:true,Bound:1,Seen:1,Agents:1,Free:1,Slots:2}];
    const replica = {Name:'codex-main',AgentType:'codex',InstanceID:'main',Audience:'api',
      Status:{Mode:'multiplexed',Slots:2,Free:1,Queued:0,Waiting:0,Pending:1}};
    const agents = [{...replica,ID:'linux/main',NodeID:'linux',Node:'Builder'}];
    await page.route('**/*',route => {
      const request = route.request(), url = new URL(request.url());
      if (url.origin !== 'https://console.invalid') return route.abort();
      const file = url.pathname;
      if (file === '/api/status') return route.fulfill({json:{username:'operator',remaining_ms:3600000}});
      if (file === '/api/grants') {
        const {cursor,query} = request.postDataJSON();
        const {search,device,filter} = query;
        calls.push({cursor,search,device,filter});
        let items = device ? sessions.filter(g => g.Device === device) : devices;
        if (filter !== 'all') {
          if (device) items = items.filter(g => (g.Status === 'active') === (filter === 'active'));
          else items = items.filter(g => filter === 'restricted' ? !g.Counts.Active : filter !== 'active' && g.Counts.Active);
        }
        if (search) items = items.filter(g => g.Device === search || g.ID === search);
        const start = Number(cursor);
        const json = {items:items.slice(start,start+25),matched:items.length,
          cursor:start+25 < items.length ? String(start+25) : '0'};
        if (!start) json.stats = stats;
        return route.fulfill({json});
      }
      if (file === '/api/agents') return route.fulfill({json:{Configured:true,ConsumerURL:url.origin,Audiences:['api'],Audience:'api',Nodes:nodes,Agents:agents}});
      if (file === '/api/nodes') {
        const {action,name,audience,id,code} = request.postDataJSON();
        if (code !== '123456') return route.fulfill({status:403});
        if (action === 'invite') {
          const item = {ID:'new',Name:name,Audience:audience,Expires:Math.floor(Date.now()/1000)+300};
          nodes.push(item);
          return route.fulfill({json:{Node:item,Code:'mock-only'}});
        }
        if (action !== 'remove' || id !== 'new') return route.fulfill({status:400});
        nodes.pop();
        agents.shift();
        return route.fulfill({status:204});
      }
      if (file === '/api/logout') return route.fulfill({status:204});
      if (file === '/grants' || file === '/grants/sessions') return route.fulfill({path:path.join(__dirname,'../internal/admin/web/index.html')});
      if (!['/','/console.js','/console.css','/logo.svg'].includes(file)) return route.abort();
      return route.fulfill({path:path.join(__dirname,'../internal/admin/web',file === '/' ? 'index.html' : file)});
    });
    await page.goto('https://console.invalid/');
    const rows = page.locator('#records tr'), filter = page.locator('#deviceFilter');
    const metrics = () => page.locator('.grant-metrics strong').allTextContents();
    const count = async (visible,total) => {
      await page.waitForFunction(text => document.querySelector('#count').textContent.startsWith(text),'显示 '+visible+' / '+total+' ');
      assert.equal(await rows.count(),visible);
      assert.deepEqual(await metrics(),['1','43','24','52','76']);
    };
    await count(1,1);
    assert.deepEqual(await page.locator('.grant-metrics span').allTextContents(),['有效设备','历史设备','有效授权','失效或受限授权','授权总数']);
    assert.match(await page.locator('#caption').innerText(),/有效授权数不代表在线连接数或聊天会话数/);
    assert.equal(await filter.inputValue(),'valid');
    assert.match(await rows.innerText(),/24 \/ 33/);
    assert.match(await rows.innerText(),/部分有效/);
    for (const width of [320,390,901,1280]) {
      await page.setViewportSize({width,height:900});
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    await filter.selectOption('restricted');
    await count(25,43);
    await page.fill('#search','  device-43  ');
    await count(1,1);
    assert.match(await rows.innerText(),/device-43/);
    assert.deepEqual(calls.at(-1),{cursor:'0',search:'device-43',device:'',filter:'restricted'});
    await page.fill('#search','');
    await count(25,43);
    await page.click('#more');
    await count(43,43);
    await filter.selectOption('all');
    await count(25,44);
    await page.fill('#search','device-0');
    await count(1,1);
    await rows.getByRole('button',{name:'查看授权'}).click();
    await count(25,33);
    assert.equal(await page.locator('#sessionHeader h2').innerText(),'设备授权记录');
    assert.equal(page.url(),'https://console.invalid/grants/sessions');
    await page.goBack();
    await count(1,1);
    assert.equal(page.url(),'https://console.invalid/grants');
    assert.equal(await page.inputValue('#search'),'device-0');
    await page.goForward();
    await count(25,33);
    await page.fill('#search','grant-32');
    await count(1,1);
    assert.deepEqual(calls.at(-1),{cursor:'0',search:'grant-32',device:'device-0',filter:'all'});
    await page.selectOption('#filter','active');
    await count(0,0);
    await page.selectOption('#filter','restricted');
    await count(1,1);
    await page.reload();
    await count(1,1);
    assert.equal(await page.inputValue('#filter'),'restricted');
    assert.equal(await page.inputValue('#search'),'grant-32');
    assert.equal(await page.innerText('#fingerprint'),'device-0');
    await page.fill('#search','');
    await count(9,9);
    await page.selectOption('#filter','active');
    await count(24,24);
    assert.equal(await page.locator('#count').innerText(),'显示 24 / 24 条授权记录');
    await page.selectOption('#filter','all');
    await count(25,33);
    await page.click('#more');
    await count(33,33);
    await page.click('#backToDevices');
    await count(1,1);
    assert.equal(await filter.inputValue(),'all');
    assert.equal(await page.inputValue('#search'),'device-0');
    await filter.selectOption('active');
    await count(0,0);
    await filter.selectOption('partial');
    await count(1,1);
    await page.click('#agentsTab');
    const cards = page.locator('#nodeRows .consumer');
    await cards.first().locator('tbody button').waitFor();
    assert.equal(await page.innerText('#agentSlots'),'1 / 2');
    assert.equal(await cards.first().locator('.node-resource').innerText(),'绑定资源 api');
    assert.match(await cards.first().innerText(),/1 个 Agent 副本 · 槽位已用 1 \/ 2/);
    assert.equal(await cards.first().locator('meter').getAttribute('max'),'2');
    await page.click('#inviteNode');
    await page.fill('#nodeName','Mac');
    await page.fill('#nodeCode','123456');
    await page.click('#nodeSubmit');
    await page.locator('#inviteValue').waitFor();
    assert.equal(await page.inputValue('#inviteValue'),'mock-only');
    assert.equal(await page.innerText('#nodeCommand'),'agenux consumer bind --console https://console.invalid');
    await page.click('#closeNode');
    await page.waitForFunction(() => !document.querySelector('#inviteValue').value);
    await page.locator('#nodeRows .consumer').nth(1).waitFor();
    assert.match(await page.innerText('#nodeRows'),/待绑定/);
    assert.equal(await cards.nth(1).locator('table').count(),0);
    assert.equal(await cards.nth(1).locator('.node-resource').innerText(),'待绑定资源 api');
    await page.selectOption('#agentAudience','api');
    assert.equal(await cards.count(),2);
    await page.selectOption('#agentAudience','');
    assert.equal(await page.locator('#agentFilter').isVisible(),false);
    Object.assign(nodes[1],{Bound:1,Seen:1,Online:false,Agents:1,Slots:0,Free:0});
    agents.unshift({...replica,ID:'new/main',NodeID:'new',Node:'Mac',Status:null});
    agents.push({...replica,ID:'main',Status:null});
    agents.push({...agents[1],ID:'linux/main-2',Name:'codex-main-2'});
    Object.assign(nodes[0],{Agents:2,Slots:4,Free:2});
    await page.click('#refreshAgents');
    await page.waitForFunction(() => document.querySelector('#nodeCount').textContent === '1 台在线 · 2 台已绑定');
    assert.equal(await page.innerText('#agentOnline'),'2 / 4');
    assert.equal(await page.innerText('#agentSlots'),'2 / 4');
    assert.equal(await cards.first().locator('tbody tr').count(),2);
    assert.equal(await cards.nth(1).locator('tbody tr').count(),1);
    assert.equal(await cards.nth(1).locator('meter').count(),0);
    assert.equal(await page.locator('#localAgents tbody tr').count(),1);
    await cards.nth(1).locator('tbody button').click();
    assert.equal(await page.innerText('#agentTitle'),'codex-main');
    assert.equal(await page.locator('#agentFields dd').first().innerText(),'Mac');
    await page.click('#closeAgent');
    for (const width of [320,390,1280]) {
      await page.setViewportSize({width,height:900});
      assert.ok(await page.evaluate(() => document.documentElement.scrollWidth <= innerWidth));
    }
    await page.locator('#nodeRows .consumer').nth(1).getByText('解绑').click();
    await page.fill('#nodeCode','123456');
    await page.click('#nodeSubmit');
    await page.locator('#nodeRows .consumer').nth(1).waitFor({state:'detached'});
    assert.equal(nodes.length,1);
    assert.equal(nodes[0].Name,'Builder');
    await page.click('#logout');
    await page.locator('#login').waitFor();
    assert.deepEqual(await metrics(),['—','—','—','—','—']);
    assert.equal(await filter.inputValue(),'valid');
    assert.deepEqual(errors,[]);
    console.log('PASS device history, mixed grants, pagination, sessions, filters, Consumer invite, removal, logout and layout');
  } finally {
    await browser.close();
  }
}
test().catch(error => {console.error(error); process.exitCode = 1;});
