'use strict';
const el = id => document.getElementById(id);
const statusNames = {active:'有效',grant:'已撤销',device:'设备已封禁',subject:'用户已封禁',disabled:'策略已停用',invalid:'无效'};
const actions = {
  grant:['撤销授权','此授权的访问令牌和刷新令牌将失效。应用仍可申请新授权。'],
  device:['封禁设备','此设备密钥在所有应用下的现有授权和新授权都将被拒绝。重新生成设备密钥会产生新的设备身份。'],
  subject:['封禁用户','此用户标识下的所有现有授权和新授权都将被拒绝。匿名用户标识仅在其应用和设备范围内有效。']
};
const rows = new Map();
let matched = 0, searchTimer, grantRequest;
let deviceView = null;
let agentTimer, agentGeneration = 0, agentSelection;
const agentUses = new Map();
let session = null, cursor = '0', profiles = [], selected, kind, timer, expiry, generation = 0;
const date = time => new Date(time * 1000).toLocaleString('zh-CN',{hour12:false});
const short = value => value.length <= 16 ? value : value.slice(0,8) + '…' + value.slice(-5);
function notify(message) {
  clearTimeout(timer);
  el('notice').textContent = message;
  el('notice').hidden = false;
  timer = setTimeout(() => el('notice').hidden = true, 4500);
}
// Drop the pre-cookie credential when upgrading an already open tab.
try { sessionStorage.removeItem('agenux.console.session'); } catch {}
function reset() {
  document.title = 'Agenux Console';
  deviceGeneration++;
  stopAgents();
  el('nodeDialog').close();
  clearNode();
  el('nodeRows').replaceChildren();
  el('nodeHelp').open = false;
  el('rebindCommand').textContent = '';
  el('nodesCard').hidden = el('nodeHelp').hidden = true;
  nodePool = null;
  clearTimeout(session?.activity);
  session = null;
  setAgentFilter(null);
  renderAgentFilters(null);
  el('agentDialog').close();
  el('agents').hidden = true;
  for (const id of ['localAgents','agentFields','agentTasks','agentDevices','agentTitle','agentTime']) el(id).replaceChildren();
  el('deviceDialog').close();
  el('deviceList').replaceChildren();
  el('devices').hidden = true;
  clearTimeout(expiry);
  cancelGrantQuery();
  rows.clear();
  setGrantStats(null);
  deviceView = null;
  el('fingerprint').textContent = '';
  el('deviceFilter').value = 'valid';
  profiles = [];
  currentApp = null;
  appGeneration++;
  el('appSearch').value = '';
  el('appFilter').value = 'all';
  selected = null;
  el('detail').close();
  el('appDialog').close();
  targets = [];
  el('appForm').reset();
  for (const name of ['fields','details','profile','appName','appRows','clientID','records']) el(name).replaceChildren();
  el('key').value = el('origin').value = el('search').value = '';
  el('hint').textContent = '';
  document.querySelector('header').hidden = true;
  el('operator').textContent = '';
  el('login').hidden = false;
  stage('login');
  el('grants').hidden = el('apps').hidden = el('logout').hidden = document.querySelector('nav').hidden = true;
  history.replaceState(null,'','/');
}
function scheduleExpiry(remaining) {
  if (!session || !Number.isSafeInteger(remaining) || remaining <= 0) return;
  clearTimeout(expiry);
  session.deadline = Date.now() + remaining;
  // Another tab may have moved the shared deadline. Only Redis can confirm it.
  const active = session;
  expiry = setTimeout(async () => {
    try { await api('status'); }
    catch (e) {
      if (active === session && Date.now() >= active.deadline) reset();
      if (!session) notify(e.message);
    }
  },remaining);
}
function recordActivity(event) {
  if (!event.isTrusted || !session || document.hidden) return;
  const active = session;
  active.lastInput = Date.now();
  if (active.activity) return;
  const delay = active.deadline - Date.now() < 5000 ? 0 : 1000;
  active.activity = setTimeout(async () => {
    active.activity = null;
    if (active !== session || Date.now() - active.lastInput > 5000) return;
    try { await api('status',{activity:true}); }
    catch (e) { notify(e.message); }
  },delay);
}
for (const name of ['pointerdown','click','keydown','input','wheel','touchmove']) {
  document.addEventListener(name,recordActivity,{capture:true,passive:true});
}
async function api(route, data = {}, signal) {
  const active = session;
  const started = Date.now();
  const headers = {'Content-Type':'application/json'};
  const res = await fetch('/api/' + route,{method:'POST',headers,signal,body:JSON.stringify(data),redirect:'error',credentials:'same-origin'});
  const body = res.ok && res.status !== 204 ? await res.json() : null;
  if (active !== session) throw Error('登录状态已改变');
  if (res.status === 401 && active) reset();
  const renewed = Number(res.headers.get('X-Console-Idle-Ms'));
  if (active && active === session && renewed > 0) {
    if (active.lastInput <= started) {
      clearTimeout(active.activity);
      active.activity = null;
    }
    scheduleExpiry(renewed);
  } else if (route === 'status' && res.ok) {
    scheduleExpiry(body.remaining_ms);
  }
  if (!res.ok) {
    if (route === 'nodes' && res.status === 403) throw Error('动态码无效或已使用，请输入新的动态码');
    if (route === 'nodes' && res.status === 409) throw Error('此节点名称已被使用，请换一个名称');
    if (route === 'nodes' && res.status === 400) throw Error('节点信息已变化或接入码已失效，请刷新后重试');
    if (route === 'applications' && res.status === 403) throw Error('动态码无效或已使用，请输入新的动态码');
    if (route === 'applications' && res.status === 409) throw Error('此应用名称已被使用，请换一个名称');
    if (route === 'applications' && res.status === 400) throw Error('应用、目标资源或权限无效，或配置已变更，请刷新后重试');
    if (res.status === 409) { clearSetup(); stage('login'); }
    if (res.status === 410) { clearSetup(); stage('setup'); }
    const error = route === 'setup' ? '管理员密钥无效' : route === 'confirm' ? '验证码无效，请输入新的动态码' : '用户名、密码或动态码无效，请检查后重试';
    throw Error(({401:active?'登录已过期，请重新登录':error,404:'该授权已失效，请刷新列表',409:'已完成初始化，请使用账号登录',410:'设置已过期，请重新验证密钥',422:route==='enroll'?'请检查用户名和密码格式':'请检查 HTTPS 网关地址配置',429:'请求过多，请稍后重试',503:'服务暂不可用，请稍后重试'})[res.status] || '请求失败，请刷新后重试');
  }
  return body;
}
function node(tag,text,cls) {
  const n = document.createElement(tag);
  n.textContent = text;
  if (cls) n.className = cls;
  return n;
}
function fields(target,values) {
  const box = el(target);
  box.replaceChildren();
  for (const [key,value] of Object.entries(values)) box.append(node('dt',key),node('dd',value));
}
function show(tab,title) {
  for (const dialog of document.querySelectorAll('dialog[open]')) dialog.close();
  if (tab !== 'grants') cancelGrantQuery();
  appGeneration++;
  deviceGeneration++;
  stopAgents();
  document.title = (title || el(tab+'Tab').textContent) + ' · Agenux Console';
  for (const id of ['grants','apps','agents','devices']) {
    el(id).hidden = id !== tab;
    if (id === tab) el(id+'Tab').setAttribute('aria-current','page');
    else el(id+'Tab').removeAttribute('aria-current');
  }
  window.scrollTo(0,0);
}
// Keep device fingerprints and free-text searches out of shareable URLs.
function rememberList(search,filter) {
  history.replaceState({...history.state,search:el(search).value,filter:el(filter).value},'');
}
function navigate(url,state = null) {
  if (url === location.pathname + location.search) return;
  history.pushState(state,'',url);
  restoreRoute();
}
function returnToList(path) {
  if (history.state?.fromList) return history.back();
  history.replaceState(null,'',path);
  restoreRoute();
}
function restoreRoute(passive = false) {
  if (!session) return;
  const path = location.pathname;
  const state = history.state || {};
  const app = /^\/apps\/([A-Za-z0-9_-]{43})$/.exec(path);
  if (path === '/apps' || app) {
    show('apps',app && '应用详情');
    el('appSearch').value = state.search || '';
    el('appFilter').value = state.filter || 'all';
    showApplication(null);
    renderApps();
    if (!profiles.length) el('appEmpty').textContent = '正在读取应用…';
    if (app) {
      const profile = profiles.find(p => p.client_id === app[1]);
      if (profile) showApplication(profile);
    }
    return applications(null,app?.[1],passive);
  }
  if (path === '/agents') {
    const params = new URLSearchParams(location.search);
    const tag = params.get('tag') || '', audience = params.get('audience') || '';
    show('agents');
    setAgentFilter(tag || audience ? {tag,audience} : null);
    renderAgents(null,'正在读取 Agent 状态…');
    return refreshAgents();
  }
  if (path === '/security') {
    show('devices');
    el('deviceList').replaceChildren();
    el('deviceCount').textContent = '正在读取登录会话…';
    return devices(passive);
  }
  deviceView = path === '/grants/sessions' && state.device ? {key:state.device} : null;
  if (!deviceView && path !== '/grants') history.replaceState(null,'','/grants');
  show('grants',deviceView && '设备授权记录');
  el('fingerprint').textContent = deviceView ? state.device.startsWith('unknown:') ? '未知设备' : state.device : '';
  el('search').value = state.search || '';
  if (deviceView) el('filter').value = state.filter || 'all';
  else el('deviceFilter').value = state.filter || 'valid';
  return load(true,passive);
}
document.querySelector('header').addEventListener('click',event => {
  const link = event.target.closest('a[href]');
  if (!link || event.button !== 0 || event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return;
  event.preventDefault();
  navigate(link.pathname);
});
window.addEventListener('popstate',() => restoreRoute(true));
function setGrantStats(stats) {
  el('total').textContent = stats?.Total ?? '—';
  el('active').textContent = stats?.Active ?? '—';
  el('inactive').textContent = stats ? stats.Total - stats.Active : '—';
  el('boundDevices').textContent = stats?.ActiveDevices ?? '—';
  el('historyDevices').textContent = stats?.HistoryDevices ?? '—';
}
function deviceRow(row,key,g,label) {
  const {Active,Total} = g.Counts;
  const device = row.insertCell();
  device.textContent = label || '未知设备';
  device.title = g.Device;
  const app = row.insertCell();
  if (g.Clients === 1) app.append(g.ClientName || '未注册应用',node('small',g.Tenant + ' / ' + g.App));
  else app.append(g.Clients + ' 个应用',node('small',g.Tenants + ' 个租户'));
  row.insertCell().textContent = Active + ' / ' + Total;
  const status = g.Blocked ? statusNames.device : !Active ? '无有效授权' : Active === Total ? '全部有效' : '部分有效';
  row.insertCell().append(node('span',status,!Active ? 'tag' : Active === Total ? 'tag ok' : 'tag partial'));
  row.insertCell().textContent = date(g.Authorized);
  const button = node('button','查看授权','link');
  button.onclick = () => {
    navigate('/grants/sessions',{device:key,fromList:true});
    el('backToDevices').focus();
  };
  row.insertCell().append(button);
}
function sessionRow(row,g) {
  row.insertCell().append(short(g.ID),node('small',short(g.Subject)));
  row.insertCell().append(g.ClientName || '未注册应用',node('small',g.Tenant + ' / ' + g.App));
  const usage = row.insertCell();
  usage.className = 'agent-use';
  usage.dataset.grant = g.ID;
  usage.textContent = agentUses.get(g.ID) || '读取中…';
  row.insertCell().textContent = g.Anonymous ? '匿名设备' : '账号登录';
  row.insertCell().append(node('span',statusNames[g.Status],g.Status === 'active'?'tag ok':'tag'));
  row.insertCell().append(date(g.Authorized),node('small',date(g.Expires)));
  const button = node('button','查看详情','link');
  button.onclick = () => detail(g);
  row.insertCell().append(button);
}
function render() {
  el('sessionHeader').hidden = el('sessionColumns').hidden = el('filter').hidden = !deviceView;
  el('deviceColumns').hidden = el('deviceFilter').hidden = !!deviceView;
  const table = el('records');
  table.replaceChildren();
  if (deviceView) {
    for (const g of rows.values()) sessionRow(table.insertRow(),g);
  } else {
    const labels = new Map();
    for (const g of rows.values()) {
      const label = short(g.Device);
      labels.set(label,(labels.get(label) || 0) + 1);
    }
    for (const [key,g] of rows) {
      const label = short(g.Device);
      deviceRow(table.insertRow(),key,g,labels.get(label) > 1 ? g.Device : label);
    }
  }
  const headers = el(deviceView ? 'sessionColumns' : 'deviceColumns').cells;
  for (const row of table.rows) Array.from(row.cells).forEach((cell,i) => cell.dataset.label = headers[i].textContent);
  el('empty').hidden = table.rows.length !== 0;
  const name = deviceView ? '授权记录' : el('deviceFilter').value === 'valid' ? '有效设备' : el('deviceFilter').value === 'restricted' ? '历史设备' : '设备';
  el('empty').textContent = (el('search').value.trim() ? '没有匹配的' : '暂无') + name;
  el('more').hidden = cursor === '0';
  el('count').textContent = '显示 ' + table.rows.length + ' / ' + matched + (deviceView ? ' 条授权记录' : ' 台设备');
}
function cancelGrantQuery() {
  generation++;
  clearTimeout(searchTimer);
  grantRequest?.abort();
  grantRequest = null;
}
function searchGrants() {
  cancelGrantQuery();
  el('more').disabled = true;
  searchTimer = setTimeout(() => load(true),220);
}
async function load(fresh, passive = false) {
  cancelGrantQuery();
  const current = generation;
  grantRequest = new AbortController();
  el('more').disabled = el('refresh').disabled = true;
  if (fresh) {
    if (deviceView) stopAgents();
    rows.clear();
    matched = 0;
    cursor = '0';
    render();
    el('count').textContent = '';
    el('empty').textContent = '正在读取授权…';
  }
  try {
    const query = {device:deviceView?.key || '',search:el('search').value.trim(),filter:el(deviceView ? 'filter' : 'deviceFilter').value};
    const data = await api('grants',{cursor,passive,query},grantRequest.signal);
    if (generation !== current) return;
    if (fresh) setGrantStats(data.stats);
    for (const item of data.items) rows.set(deviceView ? item.ID : item.Device || 'unknown:' + item.ID,item);
    matched = data.matched;
    cursor = data.cursor;
    render();
    if (deviceView && !el('grants').hidden) refreshAgents();
  } catch (e) {
    if (generation !== current) return;
    if (fresh) {
      setGrantStats(null);
      el('empty').textContent = '授权列表暂不可用';
    }
    notify(e.message);
  } finally {
    if (generation === current) {
      grantRequest = null;
      el('more').disabled = el('refresh').disabled = false;
    }
  }
}
function detail(g) {
  selected = g;
  fields('fields',{'状态':statusNames[g.Status],'应用名称':g.ClientName || '未注册应用','应用 ID':g.Client,'租户 / 应用':g.Tenant+' / '+g.App,'资源':g.Audience,'授权 ID':g.ID,'用户标识':g.Subject,'设备指纹':g.Device,'权限范围':g.Scope,'首次授权':date(g.Authorized),'当前到期':date(g.Expires)});
  el('fields').append(node('dt','实际使用的 Agent'),node('dd',agentUses.get(g.ID) || '读取中…'));
  document.querySelectorAll('[data-kind]').forEach(b => b.disabled = b.dataset.kind === g.Status);
  el('confirm').hidden = true;
  el('detail').showModal();
}
document.querySelectorAll('[data-kind]').forEach(b => b.onclick = () => {
  kind = b.dataset.kind;
  el('confirm').hidden = false;
  el('warning').textContent = actions[kind][1] + ' 此操作不可在后台撤销。';
  el('apply').textContent = '确认' + actions[kind][0];
});
el('close').onclick = () => el('detail').close();
el('cancel').onclick = () => el('confirm').hidden = true;
el('apply').onclick = async () => {
  const input = {id:selected.ID,kind};
  el('apply').disabled = true;
  try {
    await api('restrict',input);
    el('detail').close();
    notify(actions[input.kind][0] + '成功');
    await load(true);
  } catch (e) {
    el('detail').close();
    notify(e.message);
  } finally { el('apply').disabled = false; }
};
function appMethods(p) {
  return [p.anonymous && '匿名设备',p.redirect_uri && '授权码 + PKCE'].filter(Boolean);
}
function serviceTags(tags,audience) {
  const list = node('div','','service-tags');
  for (const tag of tags) {
    const button = node('button',tag);
    button.title = '在 Agent 管理中查看匹配「'+tag+'」的副本';
    button.onclick = () => openAgents({tag,audience});
    list.append(button);
  }
  return list;
}
function appTags(p) {
  const tags = (p.agent_tags || '').split(',').map(v => v.trim().toLowerCase()).filter(Boolean);
  return tags.length ? serviceTags(tags,p.audience) : node('small','未分配');
}
function showApplication(p) {
  currentApp = p || null;
  el('appHeading').textContent = p ? '应用详情' : '应用接入';
  el('appList').hidden = el('createApp').hidden = !!p;
  el('appConfig').hidden = el('backToApps').hidden = !p;
  if (!p) return;
  const methods = appMethods(p);
  const guard = p.client_name === 'conven-guard';
  el('appName').textContent = p.client_name;
  el('clientID').textContent = p.client_id;
  el('editMCP').hidden = !p.managed_revision;
  el('editTags').hidden = !p.tag_revision;
  fields('details',{'注册方式':p.static ? '静态应用' : '动态应用','目标资源':p.audience,'授权方式':methods.join('、')||'未启用','令牌类型':'DPoP','权限范围':p.scope,'已禁用的内置工具':p.mcp_disabled_tools?.join('、') || '无','扩展工具':extensionLines(p).join('；') || '无'});
  const tags = node('dd','');
  tags.append(appTags(p));
  el('details').append(node('dt','服务标签'),tags);
  el('origin').value = p.ai_service_url;
  el('hint').textContent = guard ? p.anonymous ? '将此地址粘贴到 Conven Guard 设置中的 AI Service URL。应用已内置 client_id 和 client_name。' : '此应用尚未开启 Guard 所需的匿名授权。' : '将服务地址、client_id 和 client_name 一起配置到 Host SDK。';
  const suspended = !!p.suspended;
  el('appState').textContent = suspended ? '已撤销' : '已激活';
  el('appState').className = suspended ? 'tag' : 'tag ok';
  el('toggleApp').textContent = suspended ? '激活应用' : '撤销应用';
  el('toggleApp').className = suspended ? 'primary' : 'revoke';
  if (suspended) el('hint').textContent = '此应用的所有设备均已暂停访问。激活后，客户端需要重新授权。';
  el('copyURL').disabled = suspended || (guard ? !p.anonymous : !methods.length);
  el('copyID').disabled = suspended;
  el('export').disabled = suspended || !methods.length;
  const {ai_service_url,client_id,client_name} = p;
  const config = {ai_service_url,client_id,client_name};
  if (p.scope.split(' ').includes('mcp:invoke')) Object.assign(config,{scope:p.scope,mcp_permissions:p.mcp_permissions,mcp_disabled_tools:p.mcp_disabled_tools});
  el('profile').textContent = JSON.stringify(config,null,2);
}
el('copyID').onclick = async () => {
  try { await navigator.clipboard.writeText(el('clientID').textContent);notify('已复制应用 ID'); }
  catch { window.getSelection().selectAllChildren(el('clientID'));notify('已选中应用 ID，请手动复制'); }
};
el('copyURL').onclick = async () => {
  try { await navigator.clipboard.writeText(el('origin').value);notify('已复制 AI Service URL'); }
  catch { el('origin').select();notify('已选中地址，请手动复制'); }
};
el('export').onclick = () => {
  const link = document.createElement('a');
  link.href = URL.createObjectURL(new Blob([el('profile').textContent+'\n'],{type:'application/json'}));
  link.download = 'agenux-client.json';
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href),1000);
};
let ticket = '', deadline;
const steps = {
  setup:['设置管理员','首次使用，请验证部署时生成的管理密钥。'],
  account:['创建管理员账号','设置登录信息，绑定身份验证器后账号生效。'],
  mfa:['绑定身份验证器','使用身份验证器扫码，再输入动态验证码。'],
  login:['管理员登录','使用账号和身份验证器登录管理后台。']
};
function clearSetup() {
  clearTimeout(deadline);
  ticket = '';
  el('secret').textContent = '';
  el('qr').width = 0;
  document.querySelector('#login details').open = false;
  document.querySelectorAll('#login form').forEach(form => form.reset());
}
function stage(name) {
  const [title,hint] = steps[name];
  el('authTitle').textContent = title;
  el('authHint').textContent = hint;
  el('authError').hidden = true;
  el('restart').hidden = !['account','mfa'].includes(name);
  el('progress').hidden = name === 'login';
  const index = Object.keys(steps).indexOf(name);
  for (const [i,item] of Array.from(el('progress').children).entries()) {
    item.classList.toggle('done',i < index);
    if (i === index) item.setAttribute('aria-current','step');
    else item.removeAttribute('aria-current');
  }
  for (const id of Object.keys(steps)) el(id+'Form').hidden = name !== id;
  el(name+'Form').querySelector('input').focus({preventScroll:true});
}
function fail(message) {
  el('authError').hidden = false;
  el('authError').textContent = message;
}
async function start() {
  clearSetup();
  try {
    const res = await fetch('/api/status',{credentials:'same-origin',redirect:'error',cache:'no-store'});
    if (!res.ok) throw Error();
    if ((await res.json()).setup) return stage('setup');
    const check = await fetch('/api/status',{
      method:'POST',headers:{'Content-Type':'application/json'},body:'{}',
      credentials:'same-origin',redirect:'error',cache:'no-store'
    });
    if (check.status === 401) return stage('login');
    if (!check.ok) throw Error();
    await enter(await check.json());
  } catch {
    el('authTitle').textContent = '无法连接管理服务';
    el('authHint').textContent = '请检查网络连接后重试。';
    el('restart').hidden = false;
  }
}
function submit(id,action) {
  const form = el(id+'Form');
  form.onsubmit = async event => {
    event.preventDefault();
    const button = form.querySelector('button');
    if (button.disabled) return;
    el('authError').hidden = true;
    el('restart').disabled = button.disabled = true;
    try { await action(); }
    catch (e) { fail(e.message); }
    finally { el('restart').disabled = button.disabled = false; }
  };
}
function drawQR(grid) {
  const canvas = el('qr'), scale = 5;
  canvas.width = canvas.height = grid.length * scale;
  const ctx = canvas.getContext('2d');
  ctx.fillStyle = '#fff';
  ctx.fillRect(0,0,canvas.width,canvas.height);
  ctx.fillStyle = '#0b1c27';
  grid.forEach((line,y) => line.forEach((dark,x) => {
    if (dark) ctx.fillRect(x*scale,y*scale,scale,scale);
  }));
}
async function enter(data) {
  clearSetup();
  if (!data.username || !Number.isSafeInteger(data.remaining_ms) || data.remaining_ms <= 0) {
    reset();
    return fail('登录已失效，请重新登录');
  }
  session = {lastInput:0};
  el('operator').textContent = data.username;
  scheduleExpiry(data.remaining_ms);
  el('login').hidden = true;
  document.querySelector('header').hidden = false;
  el('logout').hidden = document.querySelector('nav').hidden = false;
  el('filter').value = 'all';
  el('search').value = '';
  await restoreRoute(true);
}
el('restart').onclick = start;
submit('setup',async () => {
  const key = el('key').value.trim();
  el('key').value = '';
  ticket = (await api('setup',{key})).ticket;
  stage('account');
  deadline = setTimeout(() => {
    clearSetup();stage('setup');fail('设置已超时，请重新验证密钥');
  },600000);
});
submit('account',async () => {
  const password = el('newPassword').value;
  if (password !== el('repeatPassword').value) throw Error('两次输入的密码不一致');
  const username = el('newName').value.trim();
  if (!/^[A-Za-z0-9._-]{3,32}$/.test(username)) throw Error('请检查用户名格式');
  const data = await api('enroll',{ticket,username,password});
  if (!ticket) return;
  el('accountForm').reset();
  el('secret').textContent = data.secret;
  drawQR(data.qr);
  stage('mfa');
});
submit('mfa',async () => {
  const code = el('firstCode').value;
  el('firstCode').value = '';
  await enter(await api('confirm',{ticket,code}));
});
submit('login',async () => {
  const username = el('username').value.trim(), password = el('password').value, code = el('code').value;
  el('password').value = el('code').value = '';
  await enter(await api('login',{username,password,code}));
});
start();
el('logout').onclick = async () => {
  try { await api('logout');reset(); }
  catch (e) { notify(e.message); }
};
let deviceGeneration = 0;
async function devices(passive = false) {
  const current = ++deviceGeneration;
  try {
    const list = await api('sessions',{action:'list',passive});
    if (current !== deviceGeneration) return;
    list.sort((a,b) => Number(b.current)-Number(a.current) || b.started-a.started);
    el('deviceList').replaceChildren(...list.map(item => {
      const row = node('div','','device'), info = node('div','');
      info.append(node('strong',item.device));
      if (item.current) info.append(node('span','当前设备','tag ok'));
      info.append(node('small','登录于 '+date(item.started)+' · 闲置超时剩余 '+Math.ceil(item.remaining_ms/60000)+' 分钟'));
      const button = node('button',item.current ? '退出登录' : '强制下线');
      button.onclick = () => endSession(item);
      row.append(info,button);
      return row;
    }));
    el('deviceCount').textContent = list.length+' 个有效会话';
  } catch (e) {
    if (current !== deviceGeneration) return;
    el('deviceCount').textContent = '登录会话暂不可用';
    notify(e.message);
  }
}
function endSession(item) {
  const dialog = el('deviceDialog'), confirm = el('confirmDevice');
  el('deviceTitle').textContent = item ? '退出此会话' : '退出所有设备';
  el('deviceWarning').textContent = item ? item.device+' 于 '+date(item.started)+' 登录。退出后需重新验证身份。' : '包括当前浏览器在内的所有管理会话都将失效。';
  confirm.onclick = async () => {
    confirm.disabled = true;
    try {
      await api('sessions',item ? {action:'revoke',id:item.id} : {action:'all'});
      dialog.close();
      if (!item || item.current) reset();
      else { await devices();notify('设备已下线'); }
    } catch (e) { dialog.close();notify(e.message); }
    finally { confirm.disabled = false; }
  };
  dialog.showModal();
  el('cancelDevice').focus();
}
el('cancelDevice').onclick = () => el('deviceDialog').close();
el('logoutAll').onclick = () => endSession(null);
el('refreshDevices').onclick = () => devices();
document.addEventListener('visibilitychange',async () => {
  if (document.hidden || !session) return;
  try { await api('status'); }
  catch (e) { notify(e.message); }
});
let targets = [], currentApp = null, appGeneration = 0;
function renderApps() {
  const table = el('appRows'), headers = el('appColumns').cells;
  const term = el('appSearch').value.trim().toLowerCase(), filter = el('appFilter').value;
  table.replaceChildren();
  for (const p of profiles) {
    if (filter !== 'all' && !!p.suspended !== (filter === 'suspended')) continue;
    if (![p.client_name,p.client_id,p.audience].some(value => value.toLowerCase().includes(term))) continue;
    const row = table.insertRow();
    row.insertCell().append(p.client_name,node('small',short(p.client_id)));
    row.insertCell().textContent = p.static ? '静态应用' : '动态应用';
    row.insertCell().append(p.audience,appTags(p));
    row.insertCell().textContent = appMethods(p).join('、') || '未启用';
    row.insertCell().append(node('span',p.suspended ? '已撤销' : '已激活',p.suspended ? 'tag' : 'tag ok'));
    const button = node('button','查看详情','link');
    button.dataset.client = p.client_id;
    button.onclick = () => {
      navigate('/apps/'+p.client_id,{fromList:true});
      el('backToApps').focus();
    };
    row.insertCell().append(button);
    Array.from(row.cells).forEach((cell,i) => cell.dataset.label = headers[i].textContent);
  }
  el('appCount').textContent = '显示 ' + table.rows.length + ' / ' + profiles.length + ' 个应用';
  el('appEmpty').hidden = table.rows.length !== 0;
  el('appEmpty').textContent = profiles.length ? '没有匹配的应用' : targets.length ? '暂无接入应用，点击「创建应用」开始接入。' : '暂无接入应用，尚未配置可创建应用的租户和目标资源。';
}
async function applications(id,detailID = currentApp?.client_id,passive = false) {
  const current = ++appGeneration;
  el('refreshApps').disabled = el('createApp').disabled = true;
  try {
    const [list,choices] = await Promise.all([api('applications',{passive}),api('applications',{action:'targets',passive})]);
    if (current !== appGeneration) return;
    profiles = list;
    targets = choices || [];
    renderApps();
    if (detailID) {
      const profile = profiles.find(p => p.client_id === detailID);
      if (profile) showApplication(profile);
      else {
        history.replaceState(null,'','/apps');
        document.title = '应用接入 · Agenux Console';
        showApplication(null);
        notify('未找到该应用');
      }
    } else if (id && !el('apps').hidden) focusApp(id);
    return true;
  } catch (e) {
    if (current !== appGeneration) return;
    profiles = targets = [];
    showApplication(null);
    renderApps();
    el('appEmpty').textContent = '应用列表暂不可用，请刷新重试。';
    notify(id ? '操作已保存，应用列表刷新失败。' : e.message);
  } finally {
    if (current === appGeneration) {
      el('refreshApps').disabled = false;
      el('createApp').disabled = !targets.length;
    }
  }
}
function focusApp(id) {
  const button = Array.from(el('appRows').querySelectorAll('button')).find(b => b.dataset.client === id);
  (button || el('appSearch')).focus();
}
function extensionLines(p) {
  return Object.entries(p.mcp_permissions || {}).map(([server,names]) => server+': '+names.join(', '));
}
const builtins = document.querySelectorAll('#mcpFields input');
const toolGroups = new Map();
for (const item of builtins) {
  if (!item.dataset.tools) continue;
  const group = node('div','','tool-list');
  group.hidden = true;
  item.closest('label').after(group);
  for (const name of item.dataset.tools.split(' ')) {
    const label = node('label',name);
    const input = document.createElement('input');
    input.type = 'checkbox';
    input.value = 'builtin/'+name;
    input.onchange = () => {
      if (!group.querySelector(':checked')) {
        item.checked = false;
        group.hidden = true;
        item.focus();
      }
    };
    label.prepend(input);
    group.append(label);
  }
  toolGroups.set(item,group);
  item.onchange = () => {
    group.hidden = !item.checked;
    for (const input of group.querySelectorAll('input')) input.checked = item.checked;
  };
}
function setBuiltins(profile) {
  for (const item of builtins) {
    item.checked = !!profile && profile.scope.split(' ').includes(item.value);
    const group = toolGroups.get(item);
    if (!group) continue;
    group.hidden = !item.checked;
    for (const input of group.querySelectorAll('input')) input.checked = item.checked && !profile.mcp_disabled_tools?.includes(input.value);
  }
}
el('clearMCP').onclick = () => {
  setBuiltins(null);
  el('extensions').value = '';
};
function readMCP() {
  const permissions = Object.create(null);
  const valid = /^[a-zA-Z0-9_-]{1,64}$/;
  let count = 0;
  for (const line of el('extensions').value.split('\n')) {
    if (!line.trim()) continue;
    const [server,tools] = line.split(':').map(s => s.trim());
    if (!valid.test(server) || server.toLowerCase() === 'builtin' || permissions[server] || !tools || line.split(':').length !== 2) throw Error('请按示例填写，每个扩展只写一行，不能使用 builtin');
    const names = tools.split(',').map(s => s.trim());
    if (names.some(name => !valid.test(name)) || new Set(names).size !== names.length) throw Error('工具名不能重复，仅限 1 至 64 位字母、数字、下划线或连字符');
    if (names.some(name => ['app_inspect','app_wait','app_execute','app_snapshot'].includes(name))) throw Error('宿主界面工具名已保留，请在上方勾选对应权限');
    count += names.length;
    if (count > 48) throw Error('最多允许 48 个扩展工具');
    permissions[server] = names;
  }
  const disabled = [];
  for (const [item,group] of toolGroups) {
    if (!item.checked) continue;
    for (const input of group.querySelectorAll('input:not(:checked)')) disabled.push(input.value);
  }
  return {mcp_scopes:Array.from(builtins).filter(item => item.checked).map(item => item.value),mcp_permissions:permissions,mcp_disabled_tools:disabled};
}
function manageApp(create,edit = false,tags = false) {
  const p = currentApp;
  if (!create && !p) return;
  const revoke = !create && !edit && !tags && !p.suspended;
  const action = tags ? 'tags' : edit ? 'mcp' : create ? 'create' : revoke ? 'revoke' : 'activate';
  const title = tags ? '保存服务标签' : edit ? '保存 MCP 权限' : create ? '创建应用' : revoke ? '撤销应用' : '激活应用';
  const confirm = el('confirmApp'), dialog = el('appDialog');
  el('appTitle').textContent = title;
  el('mcpFields').hidden = !edit;
  el('tagFields').hidden = !tags;
  el('agentTags').value = tags ? p.agent_tags : '';
  setBuiltins(edit ? p : null);
  el('extensions').value = edit ? extensionLines(p).join('\n') : '';
  el('appDescription').textContent = edit ? '修改「'+p.client_name+'」的权限将使所有设备的原授权失效。清空并保存可撤销全部工具权限。' : create ? '自动生成应用 ID。新应用仅允许匿名文本对话，拥有独立的会话空间。' :
    revoke ? '撤销「'+p.client_name+'」后，该应用所有设备将停止访问 AI 服务，现有授权全部失效。配置和会话历史将保留。' :
    '恢复「'+p.client_name+'」的 AI 服务。原接入配置仍然有效，所有设备需重新获取授权。';
  if (edit && p.static) el('appDescription').textContent += ' 保存后以此处的 MCP 权限为准，原有身份、附件权限和应用状态保持不变。';
  if (tags) el('appDescription').textContent = '「'+p.client_name+'」可使用匹配任一标签的服务。移除标签立即收窄权限，清空将取消服务池访问。新增标签需重新授权。';
  el('appMFA').hidden = el('appCode').disabled = create;
  el('appCode').value = '';
  dialog.onclose = () => { el('appCode').value = ''; };
  el('newFields').hidden = el('newClientName').disabled = !create;
  el('newClientName').value = '';
  el('target').replaceChildren(...targets.map(t => new Option(t.tenant+' / '+t.audience)));
  el('appError').hidden = true;
  confirm.className = revoke ? 'danger' : 'primary';
  confirm.textContent = title;
  const busy = value => { confirm.disabled = el('cancelApp').disabled = value; };
  busy(false);
  dialog.oncancel = e => { if (confirm.disabled) e.preventDefault(); };
  el('appForm').onsubmit = async e => {
    e.preventDefault();
    if (confirm.disabled) return;
    const name = el('newClientName').value.trim();
    busy(true);
    try {
      if (create && !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(name)) throw Error('请按要求填写应用名称');
      const policy = edit ? {managed_revision:p.managed_revision,...readMCP()} : {};
      if (tags) {
        const raw = el('agentTags').value;
        const names = raw ? raw.split(',').map(v => v.trim()) : [];
        if (names.length > 64 || names.some(v => !/^[a-zA-Z][a-zA-Z0-9_-]{0,62}$/.test(v)) || new Set(names.map(v => v.toLowerCase())).size !== names.length) throw Error('请检查服务标签格式、数量和重复项');
        policy.agent_tags = names.join(',');
        policy.tag_revision = p.tag_revision;
      }
      const code = el('appCode').value;
      el('appCode').value = '';
      const result = await api('applications',create ? {action,client_name:name,target:targets[el('target').selectedIndex]} : {action,client_id:p.client_id,code,...policy});
      if (!dialog.open || el('apps').hidden) return;
      dialog.close();
      if (create) {
        el('appSearch').value = '';
        el('appFilter').value = 'all';
        rememberList('appSearch','appFilter');
      }
      if (!await applications(result.client_id)) return;
      notify(tags ? '服务标签已保存，新增标签需重新授权' : edit ? 'MCP 权限已保存，如有变更请重新授权' : create ? '应用已创建' : revoke ? '应用已撤销，原授权已失效' : '应用已激活，请重新授权');
    } catch (error) {
      if (!dialog.open) return notify(error.message);
      el('appError').textContent = error.message;
      el('appError').hidden = false;
      if (!create) el('appCode').focus();
    } finally { busy(false); }
  };
  dialog.showModal();
  (create ? el('newClientName') : tags ? el('agentTags') : edit ? builtins[0] : el('appCode')).focus();
}
el('cancelApp').onclick = () => el('appDialog').close();
el('createApp').onclick = () => manageApp(true);
el('editMCP').onclick = () => manageApp(false,true);
el('editTags').onclick = () => manageApp(false,false,true);
el('toggleApp').onclick = () => manageApp(false);
el('appSearch').oninput = el('appFilter').onchange = () => {
  rememberList('appSearch','appFilter');
  renderApps();
};
el('refreshApps').onclick = () => applications();
el('backToApps').onclick = () => returnToList('/apps');
el('backToDevices').onclick = () => returnToList('/grants');
el('search').oninput = () => {
  rememberList('search',deviceView ? 'filter' : 'deviceFilter');
  searchGrants();
};
el('deviceFilter').onchange = el('filter').onchange = () => {
  rememberList('search',deviceView ? 'filter' : 'deviceFilter');
  load(true);
};
el('refresh').onclick = () => load(true);
el('more').onclick = () => load(false);

function stopAgents() {
  clearTimeout(agentTimer);
  agentGeneration++;
  agentUses.clear();
}
let nodePool, nodeSelection, inviteID, inviteExpiry, nodeGeneration = 0, agentFilter;
function setAgentFilter(filter) {
  agentFilter = filter;
  if (session && location.pathname === '/agents') history.replaceState(null,'',agentRoute(filter));
  el('agentFilter').hidden = !filter;
  el('filterTag').textContent = filter?.tag || '全部';
  el('filterAudience').textContent = filter?.audience || '全部';
}
function renderAgentFilters(pool) {
  el('nodeHeading').hidden = !pool;
  el('nodeCount').hidden = el('inviteNode').hidden = !pool?.ConsumerURL;
  const agents = pool?.Agents || [];
  const audiences = [...(pool?.Audiences || []),pool?.Audience,...(pool?.Nodes || []).map(n => n.Audience),...agents.map(a => a.Audience)];
  function choices(select,label,values,current = '') {
    const names = [...new Set([...values,current].filter(Boolean))].sort();
    if (select.options.length !== names.length+1 || names.some((v,i) => select.options[i+1].value !== v)) {
      select.replaceChildren(new Option(label,''),...names.map(v => new Option(v,v)));
    }
    if (select.value !== current) select.value = current;
    select.title = current || label;
  }
  choices(el('agentAudience'),'全部目标资源',audiences,agentFilter?.audience);
  choices(el('agentTag'),'全部服务标签',agents.flatMap(a => a.Tags || []),agentFilter?.tag);
}
el('agentAudience').onchange = el('agentTag').onchange = () => {
  const audience = el('agentAudience').value, tag = el('agentTag').value;
  setAgentFilter(audience || tag ? {audience,tag} : null);
  renderAgents(nodePool);
};
function clearNode() {
  nodeGeneration++;
  clearTimeout(inviteExpiry);
  inviteID = nodeSelection = null;
  el('nodeForm').reset();
  el('nodeSubmit').disabled = false;
  el('inviteValue').value = el('nodeCommand').textContent = '';
  el('nodeResult').hidden = el('nodeError').hidden = true;
}
function editNode(item) {
  clearNode();
  nodeSelection = item;
  const title = !item ? '生成接入码' : item.Bound ? '解绑节点' : '取消接入码';
  el('nodeTitle').textContent = el('nodeSubmit').textContent = title;
  el('nodeDescription').textContent = !item ? '每台机器使用独立凭据。请仅向可信的 Consumer 提供接入码，5 分钟内有效。' :
    item.Bound ? '解绑「'+item.Name+'」将停止该节点的请求鉴权和状态上报。重新接入需要新接入码。' : '取消后，「'+item.Name+'」的接入码将无法使用。';
  el('nodeInput').hidden = !!item;
  el('nodeName').disabled = el('nodeAudience').disabled = !!item;
  el('nodeAudience').replaceChildren(...nodePool.Audiences.map(a => node('option',a)));
  el('nodeForm').hidden = false;
  el('nodeDialog').showModal();
  el(item ? 'nodeCode' : 'nodeName').focus();
}
function finishInvite(message) {
  clearTimeout(inviteExpiry);
  inviteID = null;
  el('inviteValue').value = '';
  el('nodeResult').hidden = true;
  el('nodeDescription').textContent = message;
}
el('inviteNode').onclick = () => {
  if (agentFilter) { setAgentFilter(null);renderAgents(nodePool); }
  editNode(null);
};
el('closeNode').onclick = () => el('nodeDialog').close();
el('nodeDialog').onclose = clearNode;
el('copyCommand').onclick = async () => {
  const command = el('nodeCommand');
  try { await navigator.clipboard.writeText(command.textContent);el('copyCommand').textContent = '已复制'; }
  catch { window.getSelection().selectAllChildren(command);el('copyCommand').textContent = '已选中，请手动复制'; }
};
el('copyInvite').onclick = async () => {
  try { await navigator.clipboard.writeText(el('inviteValue').value);el('copyInvite').textContent = '已复制'; }
  catch { el('inviteValue').select(); }
};
el('nodeForm').onsubmit = async event => {
  event.preventDefault();
  const item = nodeSelection, code = el('nodeCode').value;
  const generation = nodeGeneration, url = nodePool?.ConsumerURL;
  if (!url) return;
  el('nodeSubmit').disabled = true;
  el('nodeCode').value = '';
  el('nodeError').hidden = true;
  try {
    const data = await api('nodes',item ? {action:'remove',id:item.ID,code} :
      {action:'invite',name:el('nodeName').value.trim(),audience:el('nodeAudience').value,code});
    refreshAgents();
    if (!el('nodeDialog').open || generation !== nodeGeneration) return;
    if (item) {
      el('nodeDialog').close();
      notify(item.Bound ? '节点已解绑' : '接入码已取消');
      return;
    }
    inviteID = data.Node.ID;
    el('nodeForm').hidden = true;
    el('nodeTitle').textContent = '绑定 '+data.Node.Name;
    el('nodeDescription').textContent = '在目标机器执行以下命令，按提示粘贴接入码。关闭窗口后无法再次查看。';
    el('nodeCommand').textContent = 'agenux consumer bind --console '+url;
    el('inviteValue').value = data.Code;
    el('copyCommand').textContent = '复制命令';
    el('copyInvite').textContent = '复制接入码';
    el('nodeExpiry').textContent = date(data.Node.Expires)+' 到期';
    el('nodeResult').hidden = false;
    el('nodeDialog').scrollTop = 0;
    inviteExpiry = setTimeout(() => finishInvite('接入码已过期，请重新生成。'),300000);
  } catch (e) {
    if (generation !== nodeGeneration) return;
    el('nodeError').textContent = e.message;
    el('nodeError').hidden = false;
  } finally { if (generation === nodeGeneration) el('nodeSubmit').disabled = false; }
};
function capacity(agents) {
  const live = agents.filter(a => a.Status);
  const sum = key => live.reduce((n,a) => n + a.Status[key],0);
  return {online:live.length,slots:live.length ? (sum('Slots')-sum('Free'))+' / '+sum('Slots') : '—',
    queued:live.length ? sum('Queued') : '—',waiting:live.length ? sum('Waiting') : '—'};
}
function renderNodes(pool,agents) {
  nodePool = pool;
  const groups = new Map(), local = [];
  for (const a of agents) {
    if (!a.NodeID) { local.push(a); continue; }
    if (!groups.has(a.NodeID)) groups.set(a.NodeID,[]);
    groups.get(a.NodeID).push(a);
  }
  const rows = (pool?.Nodes || []).filter(n => (!agentFilter?.audience || n.Audience === agentFilter.audience) &&
    (!agentFilter?.tag || groups.has(n.ID)));
  el('nodesCard').hidden = el('nodeHelp').hidden = !pool?.ConsumerURL;
  el('rebindCommand').textContent = pool?.ConsumerURL ? 'agenux consumer rebind --console '+pool.ConsumerURL : '';
  el('nodeCount').textContent = rows.filter(n => n.Online).length+' 台在线 · '+rows.filter(n => n.Bound).length+' 台已绑定';
  el('noNodes').hidden = rows.length > 0 || !!agentFilter;
  el('nodeRows').replaceChildren();
  for (const n of rows) {
    if (n.ID === inviteID && n.Bound) finishInvite('节点已绑定。等待 Consumer 启动并上报状态。');
    const replicas = groups.get(n.ID) || [];
    const card = node('section','','card consumer'), head = node('div','','row foot');
    const info = node('div',''), title = node('div','','row node-title');
    title.append(node('h3',n.Name),node('span',!n.Bound ? '待绑定' : n.Online ? '在线' : n.Seen ? '离线' : '待上报',n.Online ? 'tag ok' : n.Seen ? 'tag' : 'tag partial'));
    const resource = node('span',n.Bound ? '绑定资源 ' : '待绑定资源 ','node-resource');
    resource.append(node('strong',n.Audience));
    title.append(resource);
    const seen = !n.Bound ? '接入码到期 '+date(n.Expires) : n.Seen ? '最近上报 '+date(n.Seen) : '等待 Consumer 首次上报';
    const meta = node('small','','node-meta'), id = node('span','节点 ID '+short(n.ID));
    id.title = n.ID;
    meta.append(id,node('span',seen));
    info.append(title,meta);
    if (n.Refreshed) info.append(node('small','凭据刷新于 '+date(n.Refreshed)));
    head.append(info);
    if (n.Seen) {
      const stats = capacity(replicas);
      const slots = stats.online ? ' · 槽位已用 '+stats.slots : '';
      head.append(node('span',replicas.length+' 个 Agent 副本'+slots,'node-capacity'));
    }
    const button = node('button',n.Bound ? '解绑' : '取消接入码','link');
    button.dataset.node = n.ID;
    button.onclick = () => editNode(n);
    head.append(button);
    card.append(head);
    if (replicas.length) appendAgents(card,replicas,n.Name,n.Audience);
    el('nodeRows').append(card);
  }
  el('localAgents').replaceChildren();
  if (local.length || pool?.LocalError) {
    const card = node('section','','card consumer'), head = node('div','','row foot');
    head.append(node('h2','本机 Consumer'),node('small',pool.LocalError ? '本机状态暂不可用' : '本机套接字 · 目标资源 '+pool.Audience));
    card.append(head);
    if (local.length) appendAgents(card,local,'本机 Consumer',pool.Audience);
    el('localAgents').append(card);
  }
  return rows.length > 0 || local.length > 0;
}
function replicaName(a) {
  return a.Name || a.Status?.Instance || a.InstanceID;
}
function agentName(a) {
  if (a.Node) return a.Node+' / '+replicaName(a);
  const name = a.Status?.Instance || a.Name || a.ID;
  if (a.ID.startsWith(name + '-')) return a.ID;
  return name === a.ID || a.ID === 'direct' ? name : name + ' / ' + a.ID;
}
function agentMode(s) {
  return !s ? '—' : s.Mode === 'exclusive' ? '独占' : '复用';
}
function agentState(a) {
  return !a.Status ? '不可用' : a.Draining || a.Status.Drain ? '排空中' : '在线';
}
function agentDetails(a) {
  agentSelection = a.ID;
  const s = a.Status;
  el('agentTitle').textContent = replicaName(a);
  fields('agentFields',{'Consumer':a.Node || '本机 Consumer',...(a.NodeID ? {'节点 ID':a.NodeID} : {}),'目标资源':a.Audience,'状态':agentState(a),'Agent 类型':a.AgentType,'实例 ID':a.InstanceID,'副本 ID':a.Node ? a.ID.slice(a.ID.indexOf('/')+1) : a.ID,'服务标签':a.Tags?.join('、') || '无','槽位模式':agentMode(s),'执行槽位':s ? '已用 ' + (s.Slots-s.Free) + ' · 空闲 ' + s.Free + ' · 共 ' + s.Slots : '—'});
  const tasks = s?.Tasks || [], devices = s?.Recent || [];
  const states = {running:'执行中',queued:'排队中',waiting:'等待工具'};
  el('taskTitle').textContent = '当前任务' + (s ? '（' + s.Pending + '）' : '');
  el('agentTasks').replaceChildren(...tasks.map(t => {
    const row = node('div','','device'), info = node('div','');
    info.append(node('strong',short(t.ID)),node('small','设备 ' + short(t.Device) + ' · ' + date(t.Started)));
    info.title = t.ID + ' / ' + t.Device;
    row.append(info,node('span',states[t.State] || '未知',t.State === 'running' ? 'tag ok' : 'tag partial'));
    return row;
  }));
  if (!tasks.length) el('agentTasks').append(node('small',s ? '暂无任务' : '状态不可用'));
  if (s?.Pending > tasks.length) el('agentTasks').append(node('small','仅显示最早的 100 个任务'));
  el('agentDevices').replaceChildren(...devices.map(d => {
    const row = node('div','','device');
    row.append(node('small',d.Device),node('small',date(d.Seen)));
    return row;
  }));
  if (!devices.length) el('agentDevices').append(node('small',s ? '暂无使用记录' : '状态不可用'));
}
function appendAgents(card,agents,name,audience) {
  const tags = [...new Set(agents.flatMap(a => a.Tags || []))].sort();
  const labels = node('div','','consumer-tags');
  labels.append(node('small','服务标签'),tags.length ? serviceTags(tags,audience) : node('small','未上报'));
  card.append(labels);
  const different = agents.some(a => (a.Tags?.length || 0) !== tags.length);
  const view = el('agentTable').content.cloneNode(true);
  const table = view.querySelector('tbody'), headers = view.querySelector('thead tr').cells;
  view.querySelector('table').setAttribute('aria-label',name+' 的 Agent 副本');
  for (const a of agents) {
    const row = table.insertRow(), s = a.Status;
    const title = row.insertCell();
    title.append(a.Node ? replicaName(a) : agentName(a),node('small',a.AgentType));
    if (different) title.append(node('small',a.Tags?.join('、') || '未上报标签'));
    row.insertCell().append(node('span',agentState(a),!s ? 'tag' : a.Draining || s.Drain ? 'tag partial' : 'tag ok'));
    row.insertCell().textContent = agentMode(s);
    const slots = row.insertCell();
    if (s) {
      const meter = node('meter','');
      meter.max = s.Slots;
      meter.value = s.Slots - s.Free;
      meter.setAttribute('aria-label','已用槽位');
      slots.append(meter.value + ' / ' + s.Slots,meter);
    } else slots.textContent = '—';
    row.insertCell().textContent = s?.Queued ?? '—';
    row.insertCell().textContent = s?.Waiting ?? '—';
    const button = node('button','查看详情','link');
    button.dataset.agent = a.ID;
    button.onclick = () => { agentDetails(a); el('agentDialog').showModal(); };
    row.insertCell().append(button);
    Array.from(row.cells).forEach((cell,i) => cell.dataset.label = headers[i].textContent);
  }
  card.append(view);
}
function renderAgents(pool,message) {
  renderAgentFilters(pool);
  const agents = (pool?.Agents || []).filter(a =>
    (!agentFilter?.audience || (a.Audience || pool.Audience) === agentFilter.audience) &&
    (!agentFilter?.tag || a.Tags?.includes(agentFilter.tag)));
  const stats = capacity(agents);
  el('agentOnline').textContent = agents.length ? stats.online + ' / ' + agents.length : '—';
  el('agentSlots').textContent = stats.slots;
  el('agentQueue').textContent = stats.queued;
  el('agentWaiting').textContent = stats.waiting;
  el('agentTime').textContent = pool ? new Date().toLocaleTimeString('zh-CN',{hour12:false}) + ' 更新 · ' : '';
  const focused = document.activeElement?.dataset;
  const hasResults = renderNodes(pool,agents);
  el('agentEmpty').hidden = hasResults || !agentFilter && !!(pool?.ConsumerURL || pool?.LocalError);
  el('agentEmpty').textContent = message || (agentFilter ? '暂无匹配筛选条件的 Agent 副本' : '暂无副本上报状态');
  if (focused?.agent || focused?.node) {
    const key = focused.agent ? 'agent' : 'node';
    const button = Array.from(el('agents').querySelectorAll('button')).find(b => b.dataset[key] === focused[key]);
    button?.focus({preventScroll:true});
  }
  if (el('agentDialog').open) {
    const a = agents.find(a => a.ID === agentSelection);
    if (a) agentDetails(a);
    else el('agentDialog').close();
  }
}
function updateUsage() {
  for (const cell of el('records').querySelectorAll('[data-grant]')) cell.textContent = agentUses.get(cell.dataset.grant) || '读取中…';
  if (el('detail').open && selected) el('fields').lastElementChild.textContent = agentUses.get(selected.ID) || '读取中…';
}
async function refreshAgents() {
  clearTimeout(agentTimer);
  const current = ++agentGeneration, dashboard = !el('agents').hidden;
  if (!session || document.hidden || !dashboard && (!deviceView || el('grants').hidden)) return;
  const grants = dashboard ? [] : Array.from(rows.values()).filter(g => (g.Device || 'unknown:' + g.ID) === deviceView.key);
  if (!dashboard && !grants.length) return;
  el('refreshAgents').disabled = true;
  try {
    for (let i = 0; i < Math.max(1,grants.length); i += 128) {
      const batch = grants.slice(i,i+128);
      const pool = await api('agents',{grants:batch.map(g => g.ID)});
      if (current !== agentGeneration) return;
      if (!pool.Configured) {
        if (dashboard) renderAgents(null,'尚未接入 Agent 状态。请启用 Consumer 节点绑定或配置本机 AgentStatusSocket。');
        else for (const g of grants) agentUses.set(g.ID,'未接入');
        return;
      }
      if (dashboard) renderAgents(pool);
      for (const g of batch) {
        const agents = pool.Agents.filter(a => (a.Audience || pool.Audience) === g.Audience);
        const partial = pool.LocalError || agents.some(a => !a.Status);
        const names = agents.filter(a => a.Status?.Used?.includes(g.ID)).map(agentName);
        const value = names.length ? names.join('、') + (partial ? '（部分副本不可用）' : '') : partial ? '记录不完整' : '暂无执行记录';
        agentUses.set(g.ID,agents.length ? value : '未接入该资源');
      }
    }
  } catch (e) {
    if (current !== agentGeneration) return;
    if (dashboard) renderAgents(null,'Agent 状态暂不可用，请检查服务和私有连接。');
    else for (const g of grants) agentUses.set(g.ID,'状态不可用');
  } finally {
    if (current === agentGeneration) {
      el('refreshAgents').disabled = false;
      if (!dashboard) updateUsage();
      agentTimer = setTimeout(refreshAgents,10000);
    }
  }
}
function agentRoute(filter) {
  const params = new URLSearchParams();
  if (filter?.audience) params.set('audience',filter.audience);
  if (filter?.tag) params.set('tag',filter.tag);
  return '/agents' + (params.size ? '?'+params : '');
}
function openAgents(filter) {
  if (el('agents').hidden) navigate(agentRoute(filter));
  else {
    setAgentFilter(filter);
    renderAgents(nodePool);
  }
  el('clearAgentFilter').focus();
}
el('clearAgentFilter').onclick = () => {
  setAgentFilter(null);
  if (nodePool) renderAgents(nodePool);
  else refreshAgents();
  (nodePool ? el('agentAudience') : el('agentsTab')).focus({preventScroll:true});
};
el('refreshAgents').onclick = refreshAgents;
el('closeAgent').onclick = () => el('agentDialog').close();
document.addEventListener('visibilitychange',refreshAgents);
