// Offline console layout regression. Use playwright-core and CHROME_BIN.
const { chromium } = require('playwright-core');
const assert = require('node:assert/strict');
const path = require('node:path');

async function test() {
  const browser = await chromium.launch({executablePath:process.env.CHROME_BIN,chromiumSandbox:true});
  try {
    const page = await browser.newPage();
    page.setDefaultTimeout(5000);
    const errors = new Set();
    page.on('pageerror',error => errors.add(error.message));
    const long = 'consumer-'+'x'.repeat(55);
    const grant = {ID:'grant-1',Device:long,Subject:'user',ClientName:long,App:'guard',Tenant:'test',Audience:'api',Status:'active',
      Clients:1,Tenants:1,Counts:{Active:1,Total:1},Authorized:1700000000,Expires:1900000000};
    const tag = 't'.repeat(63);
    const app = {client_name:long,client_id:'x'.repeat(43),anonymous:true,audience:long,agent_tags:'coding, support, '+tag,managed_revision:'1',tag_revision:'1',
      ai_service_url:'https://ai.invalid',scope:'mcp:invoke workspace:write',mcp_scopes:['workspace:write']};
    const nodes = [{Name:long,ID:'one',Audience:long,Bound:1,Seen:1,Online:true,Agents:1,Free:1,Slots:1}];
    const agents = [{Name:'codex',Node:long,NodeID:'one',ID:'one/codex',AgentType:'codex',Audience:long,InstanceID:'codex',Tags:['coding',tag],
      Status:{Instance:'codex',Mode:'multiplexed',Slots:1,Free:1,Queued:0,Waiting:0,Pending:0,Recent:[{Device:long,Seen:1}]}}];
    let signedIn = true;
    await page.route('**/*',route => {
      const req = route.request(), url = new URL(req.url());
      if (url.origin !== 'https://console.invalid') return route.abort();
      const file = url.pathname;
      if (!file.startsWith('/api/')) {
        if (['/apps','/apps/'+app.client_id,'/agents','/security','/grants'].includes(file)) return route.fulfill({path:path.join(__dirname,'../internal/admin/web/index.html')});
        if (!['/','/console.js','/console.css','/logo.svg'].includes(file)) return route.abort();
        return route.fulfill({path:path.join(__dirname,'../internal/admin/web',file === '/' ? 'index.html' : file)});
      }
      const input = req.postDataJSON() || {};
      const send = json => route.fulfill({json});
      if (file === '/api/status') return signedIn ? send({username:'administrator'.repeat(2),remaining_ms:3600000}) :
        req.method() === 'POST' ? route.fulfill({status:401}) : send({setup:false});
      if (file === '/api/grants') return send({items:[grant],cursor:'0',matched:1,stats:{ActiveDevices:1,HistoryDevices:0,Active:1,Total:1}});
      if (file === '/api/agents') return send({Configured:true,ConsumerURL:'https://console.invalid',Audiences:[long],Nodes:nodes,Agents:agents});
      if (file === '/api/nodes') {
        if (input.code !== '123456') return route.fulfill({status:403});
        const item = {Name:long,ID:'two',Audience:long,Expires:Math.floor(Date.now()/1000)+300};
        nodes.push(item);
        return send({Node:item,Code:'test-only'});
      }
      if (file === '/api/applications') return send(input.action === 'targets' ? [{tenant:'test',audience:long}] : [app]);
      if (file === '/api/sessions') return send([{device:long,current:true,started:1700000000,remaining_ms:180000}]);
      if (file === '/api/logout') { signedIn = false;return route.fulfill({status:204}); }
      return route.abort();
    });
    await page.addInitScript(() => Object.defineProperty(navigator,'clipboard',{value:{writeText:async text => window.copied = text}}));
    const widths = [320,390,768,900,901,960,1051,1280];
    const click = selector => page.click(selector);
    async function check(name,waitFor,gaps = []) {
      await page.locator(waitFor).first().waitFor();
      for (const width of widths) {
        await page.setViewportSize({width,height:width < 400 ? 620 : 850});
        const issues = await page.evaluate(gaps => {
          const issues = [];
          const root = document.querySelector('dialog[open]') || document.documentElement;
          const visible = el => el.getClientRects().length;
          const rect = selector => document.querySelector(selector).getBoundingClientRect();
          for (const el of [root,...root.querySelectorAll('.bar,.actions,.device,form,fieldset,.row,.consumer .overflow,button,.panel,pre')]) {
            if (visible(el) && el.scrollWidth > el.clientWidth+1) issues.push((el.id || el.className || el.tagName)+' overflow');
          }
          for (const [a,b,min] of gaps) {
            const gap = rect(b).top-rect(a).bottom;
            if (gap < min) issues.push(a+' to '+b+' gap '+Math.round(gap));
          }
          return issues;
        },gaps);
        for (const issue of issues) errors.add(name+' '+width+' '+issue);
      }
    }
    await page.goto('https://console.invalid/');
    await check('grants','#records button');
    assert.equal(page.url(),'https://console.invalid/grants');
    await click('#records button');
    await page.locator('#sessionHeader').waitFor();
    await click('#records button');
    await check('grant details','#detail',[['#fields','#detail > .actions',16]]);
    await click('[data-kind="grant"]');
    await check('restriction','#confirm',[['#warning','#confirm .actions',12]]);
    await click('#close');
    await click('#appsTab');
    await check('applications','#appRows button');
    await click('#createApp');
    await check('new app','#appDialog',[['#target','#confirmApp',16]]);
    await click('#cancelApp');
    const listTags = page.locator('#appRows .service-tags button');
    assert.deepEqual(await listTags.allTextContents(),['coding','support',tag]);
    nodes.push({...nodes[0],ID:'other',Audience:'different'});
    agents.push({...agents[0],ID:'other/codex',NodeID:'other',Audience:'different'});
    agents.push({...agents[0],ID:'one/fast',Name:'fast',Tags:['coding-fast',tag]});
    await listTags.first().click();
    await check('filtered agents','#nodeRows tbody button');
    assert.equal(page.url(),'https://console.invalid/agents?audience='+long+'&tag=coding');
    assert.equal(await page.innerText('#filterTag'),'coding');
    assert.equal(await page.innerText('#filterAudience'),long);
    const audience = page.locator('#agentAudience'), service = page.locator('#agentTag');
    assert.equal(await audience.inputValue(),long);
    assert.equal(await service.inputValue(),'coding');
    assert.equal(await page.locator('#nodeRows .consumer').count(),1);
    assert.equal(await page.locator('#nodeRows tbody tr').count(),1);
    assert.equal(await page.innerText('#agentSlots'),'0 / 1');
    assert.equal(await page.locator('#nodeRows [data-agent]').getAttribute('data-agent'),'one/codex');
    agents[0].Status = {...agents[0].Status,Free:0};
    await click('#refreshAgents');
    await page.waitForFunction(() => document.querySelector('#agentSlots').textContent === '1 / 1');
    assert.equal(await service.inputValue(),'coding');
    await audience.selectOption('');
    assert.equal(await page.locator('#nodeRows .consumer').count(),2);
    assert.equal(await page.innerText('#agentSlots'),'1 / 2');
    await service.selectOption('coding-fast');
    assert.equal(await page.locator('#nodeRows [data-agent]').getAttribute('data-agent'),'one/fast');
    await audience.selectOption('different');
    await page.locator('#agentEmpty').waitFor();
    await service.selectOption('');
    assert.equal(await page.locator('#nodeRows [data-agent]').getAttribute('data-agent'),'other/codex');
    await audience.selectOption(long);
    assert.equal(await page.locator('#nodeRows tbody tr').count(),2);
    await service.selectOption('coding');
    assert.equal(await page.innerText('#agentSlots'),'1 / 1');
    await click('#clearAgentFilter');
    assert.equal(page.url(),'https://console.invalid/agents');
    assert.equal(await audience.inputValue(),'');
    assert.equal(await service.inputValue(),'');
    assert.equal(await page.locator('#nodeRows .consumer').count(),2);
    assert.equal(await page.locator('#nodeRows tbody tr').count(),3);
    assert.deepEqual(await page.locator('#nodeRows .consumer').first().locator('.service-tags button').allTextContents(),['coding','coding-fast',tag]);
    nodes.pop();
    agents.splice(1);
    await page.goBack();
    await page.locator('#appRows [data-client]').waitFor();
    assert.equal(page.url(),'https://console.invalid/apps');
    await page.fill('#appSearch','consumer');
    await click('#appRows [data-client]');
    await check('app config','#appConfig');
    assert.equal(page.url(),'https://console.invalid/apps/'+app.client_id);
    await page.reload();
    await page.locator('#appConfig').waitFor();
    assert.equal(await page.innerText('#appName'),long);
    for (const id of ['editMCP','editTags','toggleApp']) {
      await click('#'+id);
      await check(id,'#appCode',[['#appMFA','#confirmApp',16]]);
      await click('#cancelApp');
    }
    await page.locator('#details .service-tags button').nth(1).click();
    await page.getByText('暂无匹配筛选条件的 Agent 副本').waitFor();
    assert.equal(await service.inputValue(),'support');
    assert.equal(await audience.inputValue(),long);
    assert.equal(await page.locator('#nodeRows .consumer').count(),0);
    await page.goBack();
    await page.locator('#appConfig').waitFor();
    await page.goBack();
    await page.locator('#appList').waitFor();
    assert.equal(await page.inputValue('#appSearch'),'consumer');
    await page.goForward();
    await page.locator('#appConfig').waitFor();
    await page.goForward();
    await page.getByText('暂无匹配筛选条件的 Agent 副本').waitFor();
    await page.reload();
    await page.getByText('暂无匹配筛选条件的 Agent 副本').waitFor();
    assert.equal(await service.inputValue(),'support');
    assert.equal(await audience.inputValue(),long);
    await click('#clearAgentFilter');
    await page.locator('#nodeRows tbody button').waitFor();
    await click('#devicesTab');
    await check('sessions','#deviceList button');
    assert.equal(page.url(),'https://console.invalid/security');
    await page.reload();
    await page.locator('#deviceList button').waitFor();
    await click('#deviceList button');
    await check('sign out','#deviceDialog',[['#deviceWarning','#confirmDevice',16]]);
    await click('#cancelDevice');
    await click('#agentsTab');
    await check('agents','#nodeRows tbody button');
    await click('#nodeHelp summary');
    await check('node instructions','#rebindCommand');
    assert.equal(await page.innerText('#rebindCommand'),'agenux consumer rebind --console https://console.invalid');
    await click('#nodeHelp summary');
    await click('#nodeRows tbody button');
    await check('agent details','#agentDialog');
    await click('#closeAgent');
    await click('#nodeRows [data-node]');
    const submitGap = [['#nodeCode','#nodeSubmit',16]];
    await check('unbind','#nodeCode',submitGap);
    await click('#closeNode');
    await click('#inviteNode');
    await page.fill('#nodeName',long);
    await page.fill('#nodeCode','000000');
    await check('invite','#nodeCode',submitGap);
    await click('#nodeSubmit');
    await check('invite error','#nodeError',[['#nodeCode','#nodeError',8],['#nodeError','#nodeSubmit',16]]);
    await page.fill('#nodeCode','123456');
    await click('#nodeSubmit');
    await check('invite result','#inviteValue');
    await click('#copyCommand');
    assert.equal(await page.evaluate(() => window.copied),'agenux consumer bind --console https://console.invalid');
    await click('#copyInvite');
    assert.equal(await page.evaluate(() => window.copied),'test-only');
    await click('#closeNode');
    await page.locator('#nodeRows .consumer').nth(1).getByText('取消接入码').click();
    await check('cancel invite','#nodeCode',submitGap);
    await click('#closeNode');
    await click('#logout');
    await check('login','#loginForm',[['#code','#loginForm button',16]]);
    await page.goBack();
    assert.equal(await page.locator('main section:visible').count(),1);
    assert.equal(await page.locator('#loginForm').isVisible(),true);
    assert.deepEqual([...errors],[]);
    console.log('PASS layout, form spacing and long text at',widths.join(', '));
  } finally {
    await browser.close();
  }
}
test().catch(error => {console.error(error); process.exitCode = 1;});
