// SPDX-License-Identifier: AGPL-3.0-only
'use strict';

const $ = selector => document.querySelector(selector);
const instance = JSON.parse($('meta[name=instance]')?.content || '{"name":"pkgpod","show_name":true}');
const deployment = $('#deployment');
deployment.textContent = deployment.dataset.production === 'true'
  ? localized('Production', '운영 인스턴스') : localized('Local instance', '로컬 인스턴스');
if (instance.environment) deployment.textContent = instance.environment;
const brandLink = $('.brand');
function siteLogo() {
  const logos = document.createDocumentFragment();
  const image = (bytes,cls='') => el('img',{class:cls,src:'data:image/png;base64,'+bytes,alt:''});
  const normal = instance.logo ? image(instance.logo) : brandLink.querySelector('svg')?.cloneNode(true) || icon('box');
  if (instance.dark_logo) {
    normal.classList.add('day-logo');
    logos.append(image(instance.dark_logo,'night-logo'));
  }
  logos.append(normal);
  return logos;
}
const distributionLocation = new URL($('meta[name="pkgpod-distribution"]')?.content || location.origin,location.origin);
const main = $('#content');
const dialog = $('dialog');
const paths = {
  guide: 'M12 6C9 4 6 4 2 4v15c4 0 7 0 10 2 3-2 6-2 10-2V4c-4 0-7 0-10 2v15',
  settings: 'M3 6h5m4 0h9M3 12h11m4 0h3M3 18h4m4 0h10M12 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m6 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0m-7 6a2 2 0 1 1-4 0 2 2 0 1 1 4 0',
  layers: 'M2 7l10-5 10 5-10 5zM2 12l10 5 10-5M2 17l10 5 10-5',
  public: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M2 12h20M12 2q-8 10 0 20 8-10 0-20',
  key: 'M21 8a6 6 0 1 0-11.6 2L3 16.5V21h4v-3h3v-3l2.6-1.5A6 6 0 0 0 21 8M16 7h.5',
  tag: 'M3 3h9l10 10-9 9L3 12zM9 8a1 1 0 1 1-2 0 1 1 0 0 1 2 0',
  folder: 'M2 5h7l3 3h10v12H2z',
  branch: 'M9 5a3 3 0 1 1-6 0 3 3 0 0 1 6 0M9 19a3 3 0 1 1-6 0 3 3 0 0 1 6 0M21 6a3 3 0 1 1-6 0 3 3 0 0 1 6 0M6 8v8m12-7c0 6-12 1-12 7',
  pulse: 'M2 12h5l3-9 4 18 3-9h5',
  team: 'M13 8a4 4 0 1 1-8 0 4 4 0 1 1 8 0M2 21v-2a5 5 0 0 1 5-5h4a5 5 0 0 1 5 5v2M16 4a4 4 0 0 1 0 8m2 2q4 1 4 7',
  terminal: 'M2 4h20v16H2zM6 9l3 3-3 3m6 0h5',
  person: 'M16 7a4 4 0 1 1-8 0 4 4 0 1 1 8 0M4 21v-2a6 6 0 0 1 6-6h4a6 6 0 0 1 6 6v2z',
  box: 'M3 7l9-5 9 5v10l-9 5-9-5z M3 7l9 5 9-5m-9 5v10M7.5 4.5l9 5',
  server: 'M2 14l3-10h14l3 10v6H2z M2 14h20m-5 3h1m-5 0h1',
  plus: 'M12 5v14M5 12h14',
  close: 'M6 6l12 12M6 18L18 6',
  refresh: 'M20 10a8 8 0 1 0-2 7M20 4v6h-6',
  sun: 'M16 12a4 4 0 1 1-8 0 4 4 0 1 1 8 0 M12 2v2m0 16v2M2 12h2m16 0h2M5 5l1 1m12 12 1 1M5 19l1-1M18 6l1-1',
  monitor: 'M2 4h20v13H2z M8 21h8m-4-4v4',
  moon: 'M20 15a9 9 0 0 1-11-11A9 9 0 1 0 20 15Z',
  help: 'M22 12a10 10 0 1 1-20 0 10 10 0 1 1 20 0M9 9a3 3 0 1 1 5 2l-2 2v1m0 3v.1',
  search: 'M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0M15 15l6 6',
  download: 'M12 3v12m5-5-5 5-5-5M4 15v5h16v-5',
  upload: 'M12 15V3m5 5-5-5-5 5M4 15v5h16v-5',
  copy: 'M9 9h12v12H9zM6 15H3V3h12v3',
  rows: 'M4 5h1m4 0h11M4 12h1m4 0h11M4 19h1m4 0h11',
  grid: 'M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z',
  file: 'M5 2h9l5 5v15H5zM14 2v5h5M9 12h6m-6 4h6',
  compare: 'M4 8h16l-4-4m4 12H4l4 4',
  undo: 'M9 4 3 10l6 6M3 10h11a6 6 0 0 1 6 6v3',
  delete: 'M3 6h18m-12 0V3h6v3M5 6l1 15h12l1-15m-9 4v7m4-7v7',
};
// Original line glyphs. The adjacent format name is always the accessible label.
const symbols = {
  files:paths.file, deb:'M18 19a9 9 0 1 1 2-11c2 6-5 10-9 7s-1-8 3-6c2 1 1 4-1 3M6 17l4 5',
  rpm:'M3 7l9-5 9 5v10l-9 5-9-5zM3 7l9 5 9-5M12 12v10M7 5l10 5v4',
  oci:'M2 7h20v11H2zM6 10v5m4-5v5m4-5v5m4-5v5M4 4h16',
  apk:'M2 18l8-14 5 8 3-4 5 10zM7 10l3 2 3-2',arch:'M3 21L12 3l9 18-6-4a3 3 0 1 0-6 0z',
  ipk:'M3 14h18v6H3zM6 17h1m3 0h1M5 14V4m14 10V4M9 9q3-3 6 0m-4 2h2',
  pypi:'M7 8V4q5-3 10 0v6q0 2-2 2H9q-2 0-2 2v6q5 3 10 0v-4M11 8H4q-3 4 0 8h3m6 0h7q3-4 0-8h-3M10 5h.2M14 19h.2',
  npm:'M2 6h20v12H2zM6 14v-4h4v4m4 0v-4h4v4',cargo:'M3 5h18v14H3zM3 5l18 14M3 19 21 5M3 9h18',
  maven:'M5 8h12v6q0 5-6 5t-6-5zM17 10h3q3 5-3 5M8 5V3m5 2V3M4 22h15',
  go:'M2 7h10M5 12h4m-6 5h8m7-10a5 5 0 1 0 0 10 5 5 0 0 0 0-10',
  gems:'M2 9l5-5h10l5 5-10 12zM2 9h20M12 21 8 9l4-5 4 5-4 12',
  nuget:'M6 6h11q5 0 5 5v6q0 5-5 5H6zM3 2a1 1 0 1 0 0 2 1 1 0 0 0 0-2M10 10h.2M16 13a3 3 0 1 0 0 6 3 3 0 1 0 0-6',
  composer:'M9 17V5l11-3v13M9 9l11-3M9 17a3 3 0 1 0 0 .1M20 15a3 3 0 1 0 0 .1',
  pub:'M2 8l8-6 11 5v14L8 19zM2 8h9l10 13M11 8l-3 11',
  cran:'M8 21V5h5a5 5 0 1 1 0 10H8m5 0 6 6M4 15Q-1 4 13 2',
  conda:'M19 6A9 9 0 1 0 19 18l-3-3a5 5 0 1 1 0-6zM4 8l4 2m-4 6 4-2m4 3v4',
  helm:'M12 4a8 8 0 1 0 .1 0M12 1v22M1 12h22M4 4l16 16M4 20 20 4',
  terraform:'M2 3l6 3v7l-6-3zM10 7l6 3v6l-6-3zM10 15l6 3v5l-6-3zM18 10l4-2v6l-4 2z',
  galaxy:'M12 2l9 17-10-6-5 7H3zM11 13l1-4 3 6',
  conan:'M9 5L2 12l7 7m6-14 7 7-7 7m-4-3h4m-2-2v4',
  swift:'M2 5l12 9L8 3l10 9 1-7q5 6 2 15l-4-2Q6 22 2 14l8 2z'
};
function formatIcon(id) {
  const node = icon('box');
  node.firstChild.setAttribute('d',symbols[id] || paths.box);
  node.classList.add('format-icon');
  return node;
}
function icon(name) {
  const node = document.createElementNS('http://www.w3.org/2000/svg','svg');
  const path = document.createElementNS(node.namespaceURI,'path');
  path.setAttribute('d',paths[name]);
  node.append(path);
  const attrs = { width:17, height:17, viewBox:'0 0 24 24', fill:'none', stroke:'currentColor',
    'stroke-width':1.7, 'stroke-linecap':'round', 'stroke-linejoin':'round', 'aria-hidden':true };
  for (const [key,value] of Object.entries(attrs)) node.setAttribute(key,value);
  return node;
}
function el(tag, attrs, ...content) {
  const node = document.createElement(tag);
  for (const [key,val] of Object.entries(attrs)) {
    if (typeof val === 'function') node.addEventListener(key,val);
    else if (val != null && val !== false) node.setAttribute(key,val);
  }
  node.append(...content.flat().filter(child => child != null && child !== false));
  return node;
}
const div = (cls,...c) => el('div',{class:cls},...c);
const small = text => el('small',{},text);
const mono = text => el('code',{},text);
const badge = (text,cls='') => el('span',{class:'badge '+cls},text);
const btn = (text,click,cls='',glyph) => el('button',{type:'button',class:cls,click},glyph && icon(glyph),text);
const tool = (text,glyph,click) => el('button',{type:'button',class:'icon',title:text,'aria-label':text,click},icon(glyph));
const link = (text,href,cls='text') => el('a',{class:cls,href},text);
const title = (text,action,hint) => div('heading title',div('',el('h1',{},text),hint && div('muted',hint)),action);
const empty = (glyph,name,hint,action) => div('panel empty',icon(glyph),el('h3',{},name),small(hint),action);
const route = (repo,rest='') => '#/'+repo+rest;
const endpoint = repo => '/repos/'+repo;
const query = params => '?'+new URLSearchParams(params);
const bytes = n => n.toLocaleString(uiLocale)+' B';
const when = seconds => new Date(seconds*1000).toLocaleString(uiLocale,{timeZone:podNavigation.zone(),timeZoneName:'short'});
const table = (name,columns,body) => div('panel',el('table',{class:'table','aria-label':name},
  el('thead',{},el('tr',{},columns.map(([col,width,cls]) => el('th',{scope:'col',width,class:cls},col)))),body));
const td = (content,cls='') => el('td',{class:cls},content);
const field = (label,input) => el('label',{class:'field'},el('span',{class:'label'},label),input);

async function api(path,body,method='POST',signal) {
  const options = body instanceof Blob
    ? {method:'PUT',headers:{'Content-Type':'application/octet-stream'},body}
    : body === null ? {method:'POST'}
    : body ? {method,headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}
    : method === 'DELETE' ? {method} : {};
  const res = await fetch('/api/v1'+path,{cache:'no-store',signal,...options});
  const result = await res.json().catch(() => null);
  if (!res.ok || !result) throw requestError(path,res.status,result);
  return result;
}
function requestError(path,status,result) {
  if (status === 401 && path !== '/auth/login' && path !== '/auth/me' && !path.startsWith('/passkeys/')) {
    if (dialog.open) dialog.close();
    login();
  }
  const msg = status === 413 ? (result?.code ? tr("Request exceeds the server limit.") :
    tr("Check the request size limit on the server and reverse proxy.")) :
    status === 408 ? tr("Transfer timed out. Check the connection and retry.") :
    result?.code === 'upload_interrupted' ? tr("Transfer interrupted. Check the connection and retry.") :
    result?.code === 'invalid_check_evidence' ? tr("Cannot parse the saved check result.") :
    result?.code === 'check_read_failed' ? tr("Cannot read the check result. Check the server log.") :
    status === 507 ? tr("Insufficient server storage.") :
    result?.code === 'approval_required' ? tr("Save the plan and ask a different user to approve it.") :
    status === 403 ? tr("You do not have permission to perform this action.") :
    status === 410 ? tr("Plan expired. Review it again.") :
    status === 409 ? tr("State changed. Refresh and check again.") :
    status === 404 ? tr("Item not found.") : tr("Could not process the request.");
  const request = result?.request_id;
  const detail = result?.message && result.message !== msg ? ' '+result.message : '';
  return Object.assign(new Error(msg+detail+(request ? ' · '+localized('Request ID','요청 ID')+' '+request : '')),{status,code:result?.code});
}
const explain = err => err instanceof TypeError ? tr("Check the server connection and retry.") : err.message;
let toastTimer;
function notice(...content) {
  clearTimeout(toastTimer);
  $('#toast').replaceChildren(...content);
  window.dispatchEvent(new CustomEvent('pkgpod:notice',{detail:$('#toast').textContent}));
  toastTimer = setTimeout(() => $('#toast').replaceChildren(),8000);
}
function copy(label,value) {
  const button = tool(label,'copy',async () => {
    try {
      await navigator.clipboard.writeText(value);
      button.replaceChildren('✓');
      setTimeout(() => button.replaceChildren(icon('copy')),1800);
    } catch {
      const input = el('input',{readonly:true,value,'aria-label':label});
      button.after(input);
      input.focus();
      input.select();
      input.onblur = () => input.remove();
    }
  });
  return button;
}
let dialogOrigin;
function modal(name,...content) {
  if (!dialog.open) dialogOrigin = document.activeElement;
  const close = tool(tr("Close"),'close',() => dialog.close());
  dialog.replaceChildren(div('title',el('h2',{id:'dialog-title'},name),close),...content);
  if (!dialog.open) dialog.showModal();
  else (dialog.querySelector('[autofocus]') || close).focus({preventScroll:true});
  dialog.scrollTop = 0;
}
// Native dialogs isolate background content. Keep Tab within the current dialog even at its edges.
dialog.onkeydown = event => {
  if (event.key !== 'Tab') return;
  const nodes = [...dialog.querySelectorAll('a[href],input:enabled,button:enabled,select:enabled,textarea:enabled,summary,[tabindex]')]
    .filter(n => n.tabIndex >= 0 && n.getClientRects().length);
  if (!nodes.length) return event.preventDefault();
  const edge = event.shiftKey ? nodes[0] : nodes.at(-1);
  if (edge === document.activeElement || !nodes.includes(document.activeElement)) {
    event.preventDefault();
    (event.shiftKey ? nodes.at(-1) : nodes[0]).focus();
  }
};
dialog.addEventListener('close',() => {
  if (!dialog.open) {
    dialog.replaceChildren();
    if (dialogOrigin?.isConnected && document.activeElement === document.body) dialogOrigin.focus();
    dialogOrigin = null;
  }
});
dialog.oncancel = event => { if (dialog.hasAttribute('aria-busy')) event.preventDefault(); };
// Issuance results refresh their list on close, replacing the original
// button. Restore its counterpart only while the same view still owns focus.
function refreshAfterDialog() {
  const id = dialogOrigin?.id;
  const route = location.hash;
  dialog.addEventListener('close',async () => {
    if (dialog.open || location.hash !== route) return;
    const expected = generation+1;
    await navigate();
    if (id && generation === expected && document.activeElement === document.body && !dialog.open)
      document.getElementById(id)?.focus();
  },{once:true});
}
function busy(flag) {
  if (flag) {
    dialog.setAttribute('aria-busy','true');
    dialog.querySelectorAll(':enabled').forEach(n => {
      n.disabled = true;
      n.dataset.busy = 'true';
    });
  } else {
    dialog.removeAttribute('aria-busy');
    dialog.querySelectorAll('[data-busy]').forEach(n => {
      n.disabled = false;
      delete n.dataset.busy;
    });
  }
}
function actions(...buttons) {
  return div('dialog-actions',btn(tr("Cancel"),() => dialog.close()),...buttons);
}
function createRepo() {
  const name = el('input',{placeholder:'release-files',autocomplete:'off',required:true,
    'aria-describedby':'repo-hint repo-error',autofocus:true});
  const error = el('div',{id:'repo-error',role:'alert',class:'error'});
  const submit = el('button',{class:'primary'},tr("Create"));
  const choice = creationFields(name,submit);
  const form = el('form',{class:'stack new-repo'},choice.panel,field(tr("Repository name"),name),
    el('small',{id:'repo-hint'},tr("Start with a letter or digit. Use up to 64 ASCII letters, digits, dots, underscores and hyphens.")),
    error,el('a',{class:'text',href:templatesUrl,click:() => dialog.close()},tr("Create from template")),actions(submit));
  modal(tr("Create repository"),form);
  name.oninput = () => { error.textContent = ''; name.removeAttribute('aria-invalid'); };
  form.onsubmit = async event => {
    event.preventDefault();
    busy(true);
    try {
      if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/.test(name.value)) throw new Error(tr("Check the name. Try release-files."));
      const {mode,format} = choice.read();
      if (mode !== 'hosted') {
        dialog.close();
        location.hash = accountUrl(mode === 'group' ? 'groups' : 'sources')+'/new/'+[mode,format,name.value].join('/');
        return;
      }
      const repo = await api('/repository-profiles',{name:name.value,format,browse:false,expected_revision:null});
      dialog.close();
      location.hash = route(repo.name);
      notice(repo.name+tr(" Repository created."));
    } catch (err) {
      error.textContent = err.status === 409 ? tr("Name taken. Try another name, such as ")+name.value.slice(0,61)+'-v2' : explain(err);
      name.setAttribute('aria-invalid','true');
    } finally {
      busy(false);
      if (dialog.open) { name.focus({preventScroll:true}); error.scrollIntoView({block:'center'}); }
    }
  };
}
function search(label,render) {
  const input = el('input',{type:'search',id:'filter','aria-label':label,placeholder:label});
  input.oninput = () => render(input.value.toLowerCase());
  return el('label',{class:'search'},icon('search'),input,el('kbd',{},'/'));
}
function noMatches() {
  return empty('search',tr("No results"),tr("Try a different search."),btn(tr("Clear search"),() => {
    const input = $('#filter');
    input.value = '';
    input.oninput();
    input.focus();
  }));
}
function home(repos,session,sources) {
  const add = session.admin && btn(tr("Create repository"),createRepo,'primary','plus');
  const heading = title(tr("All repositories"),div('row',link(tr("Search all"),accountUrl('search'),'btn'),add));
  heading.querySelector('h1').append(' ',el('span',{class:'counter'},repos.length));
  if (!repos.length && !session.admin) {
    main.replaceChildren(heading,empty('box',tr("No accessible repositories"),tr("Ask your administrator for a repository role.")));
    return;
  }
  if (!repos.length) {
    main.replaceChildren(title(tr("All repositories")),!podNavigation.dismissed() ? setupChecklist(session,repos):div(''),empty('box',tr("Create your first repository"),
      localized('Upload your own packages, mirror an upstream or combine repositories into a group.','직접 패키지를 올리거나 외부 저장소를 동기화하고 여러 저장소를 그룹으로 묶으세요.'),div('row wrap',add,link(accountPages.guide,accountUrl('guide'),'btn'))));
    return;
  }
  const result = div('');
  const rows = btn(tr("Table"),() => change('rows'),'','rows');
  const cards = btn(tr("Cards"),() => change('cards'),'','grid');
  const filter = search(tr("Search repositories"),render);
  const redraw = () => render($('#filter').value.toLowerCase());
  const preferences = podNavigation.tools(filter,redraw);
  main.replaceChildren(heading,div('row spread toolbar',filter,
    div('row wrap',preferences,div('row toggle',rows,cards))),result);
  change(podNavigation.layout());
  function change(layout) {
    if (layout !== podNavigation.layout()) podNavigation.setLayout(layout);
    rows.setAttribute('aria-pressed',layout !== 'cards');
    cards.setAttribute('aria-pressed',layout === 'cards');
    render($('#filter').value.toLowerCase());
  }
  function render(value) {
    const filtered = podNavigation.filterBy(repos,value);
    if (!filtered.length && !value) {
      const order = preferences.querySelector('select');
      return result.replaceChildren(empty('box',tr("No favorites"),tr("Select the star next to a repository to add it."),
        btn(tr("Show all"),() => { order.value = 'name'; order.onchange(); })));
    }
    if (!filtered.length) return result.replaceChildren(noMatches());
    const grid = podNavigation.layout() === 'cards';
    const body = grid ? div('cards') : el('tbody',{});
    for (const {name,head,group,profile} of filtered) {
      const source = sources.get(name);
      const kind = group ? 'Group' : source ? sourceModes[source.mode] : profile?.mode === 'fork' ? tr("Fork") : session.admin ? 'Hosted' : tr("Repository");
      const url = route(name);
      const label = el('a',{class:'row',href:url,'data-entry':''},profile && div('type',formatIcon(profile.published || profile.format),formats[profile.published || profile.format]),div('flex',div('name',name),profile && small(publicStatus(profile))));
      const version = mono('v'+head);
      const controls = div('row end',podNavigation.star(name,redraw),copy(name+tr(" Copy console URL"),new URL(url,location).href),
        link(tr("Open"),url,'btn'));
      body.append(grid ? div('card',label,div('row spread',badge(kind,'subtle'),version),controls) :
        el('tr',{},td(label),td(kind,'medium'),td(version),td(controls)));
    }
    result.replaceChildren(grid ? body : table(tr("All repositories"),[
      [tr("Repository name")],[tr("Type"),'20%','medium'],[tr("Version"),'19%'],['','145']],body));
  }
}

const snapshotUrl = (repo,version) => route(repo,'/files/'+version);
const jobUrl = (repo,id) => route(repo,'/jobs/'+id);
const diffUrl = (repo,from,to) => route(repo,'/diff/'+from+'/'+to);
const downloadUrl = (repo,path,version) => '/api/v1'+endpoint(repo)+'/download'+query({path,version});
function download(repo,path,version) {
  const label = path+' v'+version+tr(" Download");
  return el('a',{class:'btn icon',href:downloadUrl(repo,path,version),download:path.split('/').at(-1),
    title:label,'aria-label':label},icon('download'));
}
function fileInfo(repo,file,version,access,inspected) {
  const {path,sha256,size} = file;
  const history = div('history');
  const more = btn(tr("More changes"),load);
  const url = downloadUrl(repo,path,version);
  modal(tr("File details"),div('stack file-detail',
    div('',mono(path),small('v'+version+' · '+bytes(size))),
    div('box',small('SHA-256'),div('row',div('flex',mono(sha256)),copy(tr("Copy SHA-256"),sha256))),
    div('row spread',small('v'+version+tr(" Pinned URL")),
      div('row',copy(tr("Copy pinned download URL"),new URL(url,location).href),download(repo,path,version))),
    btn(tr("Preview file"),() => previewFile(repo,file,version,inspected)),
    podNavigation.canInspect() && provenancePanel(repo,file,version),
    mayShare(access) && btn(tr("Create share link"),() => shareFile(repo,version,file)),
    div('',el('h3',{},tr("File history")),history),more));
  let before;
  async function load() {
    more.disabled = true;
    try {
      const params = before == null ? {path} : {path,before};
      const revisions = await api(endpoint(repo)+'/history'+query(params));
      for (const {version,entry} of revisions) {
        before = version;
        history.append(div('row spread',link('v'+version,snapshotUrl(repo,version)),entry ?
          div('row',small(bytes(entry.size)),mono(entry.sha256.slice(0,10)),download(repo,path,version)) :
          badge(tr("Delete"),'delete')));
      }
      if (revisions.length < 50) more.remove();
    } catch (err) {
      more.textContent = explain(err)+tr(" Retry");
    } finally { more.disabled = false; }
  }
  load();
}

function saved(repo,version) {
  dialog.close();
  const href = route(repo);
  if (location.hash === href) navigate();
  else location.hash = href;
  notice('v'+version.version+tr(" Published"),link(tr("Job result"),jobUrl(repo,version.request_id),''));
}
function validPath(path) {
  const encoder = new TextEncoder();
  return encoder.encode(path).length <= 4096 &&
    !/[\p{Cc}\\]/u.test(path) &&
    path.split('/').every(seg => seg && seg !== '.' && seg !== '..' && encoder.encode(seg).length <= 255);
}
function publish(repo,snapshot,rules,deletions = [],branch = null,format = null,apt = null) {
  const staged = [];
  const pending = div('');
  const existing = new Set(snapshot.files.map(f => f.path));
  const removed = new Set(deletions);
  const input = el('input',{type:'file',hidden:true,multiple:true,'aria-label':tr("Select files")});
  const folder = el('input',{type:'file',hidden:true,multiple:true,webkitdirectory:true,'aria-label':tr("Choose folder")});
  folder.onchange = () => { add(folder.files); folder.value = ''; };
  const drop = div('drop',input,folder,div('row wrap',btn(tr("Select files"),() => input.click(),'','plus'),
    'webkitdirectory' in folder && btn(tr("Choose folder"),() => folder.click(),'','plus')),
    small(tr("Drop files here.")));
  const limits = div('stack',small(tr("Checking transfer limits.")));
  let policy;
  async function loadLimits() {
    try {
      policy = await api(endpoint(repo)+'/upload-limits');
      limits.replaceChildren(...uploadLimits(policy));
    } catch (err) {
      limits.replaceChildren(div('error',explain(err)),btn(tr("Recheck limits"),loadLimits));
    }
  }
  const loading = loadLimits();
  const summary = small('');
  const totalSize = () => staged.reduce((total,item) => total+item.file.size,0);
  function countFiles() {
    summary.textContent = staged.length ? tr("Selected ")+staged.length+tr(" · ")+bytes(totalSize()) : '';
  }
  const status = el('div',{role:'status',class:'muted'});
  const error = el('div',{id:'upload-error',role:'alert',class:'error'});
  const submit = btn(tr("Publish new version"),save,'primary','upload');
  const base = snapshot.version;
  const progress = el('progress',{'aria-label':tr("File transfer progress"),class:'flex'});
  const pause = btn(tr(" Pause"),() => {
    paused = true;
    pause.disabled = true;
    status.textContent = tr("Transfer will pause after this step.");
  });
  pause.disabled = true;
  const meter = div('row',progress,pause);
  const hint = small(tr("Files of 8 MiB or more upload in chunks. To resume, select the same file in this repository."));
  hint.hidden = meter.hidden = true;
  let requestId;
  let paused = false;
  const invalidate = () => {
    requestId = null;
    for (const {target} of staged) {
      target.removeAttribute('aria-invalid');
      target.removeAttribute('aria-describedby');
    }
    error.textContent = status.textContent = '';
    meter.hidden = true;
    hint.hidden = !staged.some(item => item.file.size >= uploadChunkSize);
    submit.replaceChildren(icon('upload'),tr("Publish new version"));
  };
  const suite = apt && select(localized('Target suite','게시할 배포판'),aptSuites(apt).map(s => [s,s]));
  const component = apt && select(localized('Target component','게시할 구성 요소'),[]);
  const prefix = () => apt ? 'pool/'+component.value+'/'+(apt.additional_suites?.length ? suite.value+'/' : '') : 'pool/main/';
  const suggested = file => uploadDestination(file,format,prefix());
  const isApt = path => /\.(deb|dsc)$/.test(path);
  function refreshTargets() {
    invalidate();
    for (const row of staged) {
      if (!row.edited) row.target.value = suggested(row.file);
      row.update();
    }
  }
  if (apt) {
    suite.onchange = () => {
      const config = apt.apt_selections?.find(s => s.suite === suite.value) || apt;
      component.replaceChildren(...config.components.map(c => option(c,c)));
      refreshTargets();
    };
    component.onchange = refreshTargets;
    suite.onchange();
  }
  function add(files) {
    if (dialog.hasAttribute('aria-busy')) return;
    invalidate();
    for (const file of files) {
      const target = el('input',{'aria-label':file.name+tr(" Destination path"),value:suggested(file),required:true});
      const label = small('');
      const update = () => {
        const mismatch = apt && isApt(file.name) && !target.value.startsWith(prefix());
        target.setAttribute('aria-invalid',String(Boolean(mismatch)));
        if (mismatch) {
          label.textContent = localized('Expected path under ','권장 경로 ')+prefix();
          return;
        }
        const replace = existing.has(target.value);
        label.textContent = replace ? tr("Replace file") : tr("New file");
      };
      update();
      const item = {file,target,update,edited:false};
      target.oninput = () => { item.edited = true; invalidate(); update(); };
      const row = div('pending',div('row spread',small(file.name+' · '+bytes(file.size)),label),
        div('row',target,tool(file.name+tr(" Exclude"),'close',() => {
          staged.splice(staged.indexOf(item),1);
          row.remove();
          countFiles();
          invalidate();
          submit.disabled = !staged.length && !deletions.length;
        })));
      pending.append(row);
      staged.push(item);
      if (file.size >= uploadChunkSize) hint.hidden = false;
    }
    countFiles();
    submit.disabled = !staged.length && !deletions.length;
  }
  input.onchange = () => { add(input.files); input.value = ''; };
  drop.ondragover = event => { event.preventDefault(); drop.classList.add('over'); };
  drop.ondragleave = () => drop.classList.remove('over');
  drop.ondrop = event => {
    event.preventDefault();
    drop.classList.remove('over');
    add(event.dataTransfer.files);
  };
  async function save() {
    const put = [];
    const seen = new Set(removed);
    let invalid;
    let active;
    paused = false;
    busy(true);
    error.textContent = '';
    try {
      await loading;
      if (!policy) throw new Error(tr("Recheck the transfer limits before publishing."));
      if (staged.length + removed.size > policy.changes) {
        throw new Error(tr("Change up to ")+policy.changes.toLocaleString(uiLocale)+tr(" items at a time."));
      }
      for (const {file,target} of staged) {
        if (file.size > policy.object_bytes) throw new Error(file.name+tr(" Size ")+bytes(policy.object_bytes)+tr(" exceeds the limit."));
        if (file.size > policy.file_bytes) {
          throw new Error(file.name+tr(" Size exceeds the repository limit (")+bytes(policy.file_bytes)+tr(")."));
        }
        invalid = target;
        if (apt && isApt(file.name) && !target.value.startsWith(prefix())) {
          throw new Error(localized('Choose a matching suite and component or use ','배포판과 구성 요소를 확인하세요. 권장 경로는 ')+prefix()+file.name);
        }
        if (!validPath(target.value)) {
          throw new Error(tr("Check the destination path. Try releases/")+file.name);
        }
        if (seen.has(target.value)) throw new Error(tr("Duplicate destination. Choose a different path, such as releases/")+file.name);
        invalid = null;
        seen.add(target.value);
      }
      for (const path of rules?.required_paths || []) {
        if (removed.has(path) || (!existing.has(path) && !seen.has(path))) {
          throw new Error(tr("Required file missing. ")+path);
        }
      }
      requestId ??= crypto.randomUUID();
      // Validate the entire JSON request before sending any file bytes.
      const estimate = {request_id:requestId,base,delete:deletions,
        put:staged.map(({file,target}) => ({path:target.value,size:file.size,sha256:'0'.repeat(64)}))};
      if (new Blob([JSON.stringify(branch ? {branch,change:estimate} : estimate)]).size > policy.publish_json_bytes) {
        throw new Error(tr("Publish request exceeds ")+bytes(policy.publish_json_bytes)+tr(". Shorten paths or split the publication."));
      }
      const total = totalSize();
      let complete = 0;
      for (const item of staged) {
        active = item;
        const size = item.file.size;
        const count = (put.length+1)+' / '+staged.length;
        const report = (phase,offset,finishing=false,inflight=false) => {
          // Hashing reads local bytes. Only transfer progress advances the batch.
          const uploaded = complete + (phase === tr("Computing SHA-256") ? 0 : offset);
          progress.max = total || 1;
          progress.value = uploaded;
          meter.hidden = false;
          pause.disabled = paused || finishing;
          if (!paused) status.textContent = item.file.name+' ('+count+') · '+phase+' '+
            bytes(offset)+' / '+bytes(size)+tr(" · Total ")+bytes(uploaded)+' / '+bytes(total);
          if (paused && !inflight) throw Object.assign(new Error(tr("Transfer paused.")),{paused:true});
        };
        item.blob ??= await stageFile(repo,item,report);
        report(tr("Transfer complete"),size);
        complete += size;
        put.push({path:item.target.value,...item.blob});
      }
      active = null;
      meter.hidden = pause.disabled = true;
      status.textContent = tr("Publishing changes.");
      const change = {request_id:requestId,base,put,delete:deletions};
      if (branch) savedBranch(repo,branch,await api(endpoint(repo)+'/refs/publish',{branch,change}));
      else saved(repo,await api(endpoint(repo)+'/publish',change));
    } catch (err) {
      if (!meter.hidden) {
        pause.disabled = true;
        submit.replaceChildren(icon('upload'),err.paused ? tr("Resume transfer") : tr("Retry transfer"));
        const retry = active?.file.size >= uploadChunkSize ?
          tr("Retry to resume from the saved offset.") : tr("Retry skips completed files.");
        status.textContent = err.paused ? err.message : active.file.name+' · '+retry;
      } else status.textContent = '';
      error.textContent = err.paused ? '' : explain(err);
      if (invalid) {
        invalid.setAttribute('aria-invalid','true');
        invalid.setAttribute('aria-describedby',error.id);
      }
    } finally {
      busy(false);
      if (dialog.open) (invalid || submit).focus();
    }
  }
  submit.disabled = !deletions.length;
  modal(deletions.length ? tr("Delete selected files") : tr("Publish files"),div('stack',
    div('row wrap',badge(tr("Base v")+base),mono(repo),branch && who(tr("Branch ")+branch)),
    apt && div('dist-fields',field(localized('Target suite','게시할 배포판'),suite),
      field(localized('Target component','게시할 구성 요소'),component)),
    drop,pending,summary,hint,status,meter,error,limits,
    rules && (rules.immutable || rules.max_file_bytes || rules.required_paths.length) ? rulesSummary(rules) : null,
    deletions.length ? div('box',el('h3',{class:'danger'},tr("Delete ")+deletions.length+localized("","개")),
      deletions.map(path => div('mono',path)),small(tr("Downloads remain available in earlier versions."))) : null,
    actions(submit)));
}

async function restoreSelection(repo,base,{files,version},access) {
  const panel = div('stack',small(tr("Loading changes.")));
  modal(tr("Restore files or folders"),panel);
  let changes;
  try {
    changes = await api(endpoint(repo)+'/diff'+query({from:base,to:version}));
  } catch (err) {
    panel.replaceChildren(div('error',explain(err)));
    return;
  }
  const folders = new Set(['/']);
  for (const {path} of files) {
    for (let i = path.indexOf('/'); i >= 0; i = path.indexOf('/',i+1)) folders.add(path.slice(0,i+1));
  }
  const path = el('select',{},el('optgroup',{label:tr("Folder")},
    [...folders].sort().map(value => el('option',{value},value))),
    el('optgroup',{label:tr("File")},files.map(f => el('option',{value:f.path},f.path))));
  const exact = el('input',{type:'checkbox'});
  const match = el('label',{class:'row'},exact,tr("Delete newer files to match this version"));
  const preview = div('stack');
  const error = el('div',{role:'alert',class:'error'});
  let request;
  const submit = btn(tr("Publish selected restoration"),async () => {
    busy(true);
    try {
      saved(repo,await api(endpoint(repo)+'/restore',request));
    } catch (err) {
      error.textContent = explain(err);
    } finally { busy(false); }
  },'primary','undo');
  function render() {
    const scope = path.value;
    const folder = scope.endsWith('/');
    match.hidden = !folder || !access.maintain;
    const remove = !match.hidden && exact.checked;
    const selected = changes.filter(c => scope === '/' || (folder ? c.path.startsWith(scope) : c.path === scope));
    const applied = selected.filter(c => c.after || remove);
    const count = selected.length-applied.length;
    preview.replaceChildren(small(tr("Changes ")+applied.length+tr(" · Keep newer files ")+count+localized("","개")),changesPanel(applied));
    request = {base,target:version,path:scope,delete:remove,request_id:crypto.randomUUID()};
    error.textContent = '';
    submit.disabled = !applied.length;
  }
  path.onchange = () => { exact.checked = false; render(); };
  exact.onchange = render;
  panel.replaceChildren(small(localized(`Restore selected paths from v${version} over v${base}. Use / for the entire folder.`,
    `v${version}에서 선택한 경로만 현재 v${base}에 반영합니다. /는 전체 폴더입니다.`)),
    field(tr("Restore path"),path),match,preview,error,actions(submit));
  render();
}

// Page an already materialized inventory for local operations.
function filePager(render) {
  const size = 100;
  let offset = 0;
  let filter = '';
  const previous = btn(tr("Previous files"),() => move(-size));
  const next = btn(tr("Next files"),() => move(size));
  const range = el('small',{role:'status'});
  const view = div('row wrap end',previous,range,next);
  function move(by) {
    offset += by;
    render(filter);
    if (next.disabled) previous.focus();
    else if (previous.disabled) next.focus();
  }
  function page(items,value) {
    if (filter !== value) offset = 0;
    filter = value;
    const end = Math.min(offset+size,items.length);
    previous.disabled = offset === 0;
    next.disabled = end === items.length;
    view.hidden = items.length <= size;
    range.textContent = view.hidden ? '' : (offset+1)+'–'+end+' / '+items.length;
    return items.slice(offset,end);
  }
  return {view,page};
}

// The extra row determines whether there is another page. Keep only the
// current page and a stack of exclusive path cursors for backward navigation.
function snapshotPager(load,initial,render,pending) {
  let cursors = [];
  let rows = initial;
  let term = '';
  let generation = 0;
  let timer,controller;
  const status = el('small',{role:'status'});
  const previous = btn(tr("Previous files"),() => fetchPage(term,cursors.slice(0,-1)));
  const next = btn(tr("Next files"),() => fetchPage(term,[...cursors,rows[99].path]));
  const view = div('row wrap end',previous,status,next);
  function display() {
    previous.disabled = !cursors.length;
    next.disabled = rows.length <= 100;
    const start = cursors.length*100;
    status.textContent = rows.length ? (start+1)+'–'+(start+Math.min(100,rows.length)) : '0';
    view.hidden = previous.disabled && next.disabled;
    render(rows.slice(0,100));
  }
  function fetchPage(q,stack,delay=0) {
    clearTimeout(timer);
    const id = ++generation;
    controller?.abort();
    controller=new AbortController();
    const focus = document.activeElement;
    next.disabled = previous.disabled = true;
    view.hidden = false;
    pending();
    status.textContent = localized('Loading…','불러오는 중…');
    timer = setTimeout(async () => {
      try {
        const state = await load({limit:101,q,...(stack.length ? {after:stack.at(-1)} : {})},controller.signal);
        if (id !== generation || !view.isConnected) return;
        rows = state.files;
        cursors = stack;
        term = q;
        display();
        if ((focus === next || focus === previous) && document.activeElement === document.body) {
          (focus.disabled ? (focus === next ? previous : next) : focus).focus();
        }
      } catch (err) {
        if (id !== generation) return;
        status.replaceChildren(explain(err),' ',btn(localized('Retry','재시도'),() => fetchPage(q,stack)));
      }
    },delay);
  }
  return {view,display,search:value => fetchPage(value,[],180)};
}

function filesView(repo,head,rawVersion,container,access,settings,profile) {
  const rules = settings?.rules;
  const canDelete = rawVersion == null && access.maintain && !settings?.archived && !rules?.immutable;
  const pinned = rawVersion != null;
  const requested = pinned ? Number(rawVersion) : head;
  const load = (params,signal) => api(endpoint(repo)+'/files'+query({version:requested,...params}),undefined,undefined,signal);
  return load({limit:101}).then(snapshot => {
    const {files,version} = snapshot;
    const paged = files.length > 100;
    let current = files.slice(0,100);
    // A partial page is never a safe input to a whole-directory operation.
    const withInventory = action => async event => {
      if (!paged) return action(snapshot);
      const origin = event.currentTarget;
      origin.disabled = true;
      try {
        const full = await load({});
        if (origin.isConnected && !dialog.open) {
          origin.disabled = false;
          origin.focus();
          action(full);
        }
      } catch (err) { notice(explain(err)); }
      finally { origin.disabled = false; }
    };
    const selected = new Set();
    let selecting = canDelete;
    const pick = btn(tr("Select files"),() => {
      selecting = !selecting;
      selected.clear();
      pick.textContent = selecting ? tr("Clear selection") : tr("Select files");
      render(current);
    });
    const compare = compareFolderButton(repo,version,load);
    const inspected = inspectedPackages(repo,version);
    const archive = btn(tr("Download selection"),() => downloadSelection(repo,version,[...selected]),'','download');
    const add = access.publish && btn(tr("Publish files"),withInventory(async full => {
      const apt = profile?.published === 'deb';
      const view = generation;
      try {
        const config = apt && (await api(endpoint(repo)+'/install')).distribution.config;
        if (view === generation && !dialog.open)
          publish(repo,full,rules,[],null,apt ? 'deb' : profile?.format,config);
      } catch (err) { notice(explain(err)); }
    }),'primary','upload');
    const remove = btn(tr("Delete"),event => {
      const paths = [...selected];
      return withInventory(full => publish(repo,full,rules,paths))(event);
    },'danger','delete');
    const all = el('input',{type:'checkbox','aria-label':paged ? localized('Select this page','현재 페이지 전체 선택') : tr("Select all matching files")});
    const result = div('');
    const totals = div('row spread totals');
    let prefix = '';
    const crumb = div('row wrap directory-path');
    function folder(path) {
      prefix = path;
      const parts = prefix.split('/').filter(Boolean);
      crumb.replaceChildren(btn(localized('All paths','전체 경로'),() => folder(''),'text'));
      parts.forEach((part,i) => crumb.append('/',btn(part,() => folder(parts.slice(0,i+1).join('/')+'/'),'text')));
      crumb.hidden = !prefix;
      filter.querySelector('input').value = '';
      if (pager) pager.search('');
      else render(files.filter(file => file.path.startsWith(prefix)));
    }
    crumb.hidden = true;
    const pager = paged && snapshotPager(params => load(prefix && !params.q ? {...params,q:prefix,mode:'prefix'} : params),files,render,() => {
      current = [];
      result.replaceChildren();
      totals.replaceChildren();
    });
    const filter = search(tr("Search paths or hashes"),value => {
      if (value) {
        prefix = '';
        crumb.hidden = true;
      }
      if (pager) pager.search(value);
      else render(files.filter(file => file.path.toLowerCase().includes(value) || file.sha256.includes(value)));
    });
    const selection = div('row wrap');
    const instructions = pinned ? div('row spread wrap callout',
      div('', tr("Pinned v")+version+tr(" · Read only")),
      div('row wrap',link(tr("Current version"),route(repo),'btn'),
        access.release && access.publish && !access.approval_required && !settings?.archived &&
          version < head && files.length > 0 && btn(tr("Restore selection"),withInventory(full => restoreSelection(repo,head,full,access))),
        access.release && version !== head && link(tr("Review rollback"),diffUrl(repo,head,version),'btn'))) : null;
    if (!files.length) {
      const prompt = pinned ? link(tr("Current version"),route(repo),'btn') : add;
      container.replaceChildren(...[instructions,empty('file',tr("No files"),
        pinned || !access.publish ? tr("This version has no files.") : tr("Publish multiple files as one version."),prompt),compare].filter(Boolean));
      return;
    }
    const fold = canDelete && !access.approval_required && (paged ?
      btn(tr("Group dated files"),withInventory(full => {
        const choose = foldDates(repo,full);
        if (choose) choose();
        else notice(localized('No dated files in this version.','이 버전에 날짜가 붙은 파일이 없습니다.'));
      })) : foldDatesButton(repo,snapshot));
    const toolbar = div('row wrap spread toolbar',filter,div('row wrap',inspected.lookup,compare,!canDelete && pick,selection,fold,!pinned && add));
    container.replaceChildren(...[instructions,toolbar,crumb,pager && pager.view,result,totals].filter(Boolean));
    function render(filtered) {
      current = filtered;
      const body = el('tbody',{});
      const columns = [[tr("File path")],[tr("Size"),'22%','size'],['SHA-256',155,'wide'],['','97','actions']];
      if (selecting) columns.unshift([all,36]);
      const update = () => {
        const count = filtered.filter(file => selected.has(file.path)).length;
        all.checked = count > 0 && count === filtered.length;
        all.indeterminate = count > 0 && count < filtered.length;
        remove.textContent = selected.size+tr(" selected for deletion");
        if (fold) fold.hidden = selected.size > 0;
        const buttons = canDelete ? [archive,remove] : [archive];
        selection.replaceChildren(...(selected.size ? buttons : []));
      };
      all.onchange = () => {
        const checked = all.checked;
        for (const {path} of filtered) checked ? selected.add(path) : selected.delete(path);
        render(filtered);
        all.focus();
      };
      for (const file of filtered) {
        const {path,sha256,size} = file;
        const checkbox = el('input',{type:'checkbox','aria-label':path+tr(" Selected"),checked:selected.has(path)});
        checkbox.onchange = () => {
          checkbox.checked ? selected.add(path) : selected.delete(path);
          update();
        };
        const dir = path.slice(0,path.lastIndexOf('/')+1);
        const details = btn(path.slice(dir.length),() => fileInfo(repo,file,version,access,inspected),'text path mono');
        const parent = dir && btn(dir,() => folder(dir),'text path-parent mono');
        if (parent) parent.setAttribute('aria-label',localized('Filter by folder ','폴더로 필터 ')+dir);
        details.setAttribute('aria-label',path);
        details.dataset.entry = '';
        const controls = div('row end',copy(path+tr(" Copy pinned URL"),
          new URL(downloadUrl(repo,path,version),location).href),download(repo,path,version));
        body.append(el('tr',{},selecting && td(checkbox),td(div('',parent || null,details)),td(mono(bytes(size)),'size'),
          td(mono(sha256.slice(0,12)),'wide'),td(controls,'actions')));
      }
      update();
      result.replaceChildren(filtered.length ? table(tr("File"),columns,body) : noMatches());
      totals.replaceChildren((paged ? localized('On this page ','현재 페이지 ') : tr("Files "))+filtered.length+tr(" · ")+bytes(filtered.reduce((sum,f) => sum+f.size,0)),mono('v'+version));
    }
    if (pager) pager.display();
    else render(files);
  });
}

function versionsView(repo,head,container,access,profile) {
  const body = el('tbody',{});
  const more = btn(tr("More versions"),load);
  const grid = table(tr("Version history"),[[tr("Version"),'20%'],[tr("Jobs")],[tr("Published at"),'30%','wide'],['','112']],body);
  const layout = div('stack',grid,more);
  let before;
  async function load() {
    more.disabled = true;
    try {
      const limit = 50;
      const versions = await api(endpoint(repo)+'/versions'+query(before == null ? {limit} : {before,limit}));
      more.textContent = tr("More versions");
      for (const {version,request_id,created_at,rollback_from} of versions) {
        const label = link('v'+version,snapshotUrl(repo,version));
        label.dataset.entry = '';
        const action = rollback_from == null ? tr("Publish") : 'v'+rollback_from+tr(" restored");
        const controls = div('row end',
          link(tr("Compare"),diffUrl(repo,Math.max(version-1,0),version),'btn'),
          access.release && version < head && link(tr("Restore"),diffUrl(repo,head,version),'btn'));
        body.append(el('tr',{},td(div('row wrap',label,version === head && badge(tr("Current")),profile?.published && profile.version === version && badge(publicStatus(profile)))),
          td(div('jobs',link(action,jobUrl(repo,request_id)),el('details',{},el('summary',{},localized('Request ID','요청 ID')),mono(request_id)))),
          td(when(created_at),'wide'),td(controls)));
        before = version;
      }
      if (!body.children.length) container.replaceChildren(empty('rows',tr("No publications"),tr("Publishing files creates a version."),link(tr("View files"),route(repo),'btn')));
      if (versions.length < limit || before === 1) more.remove();
    } catch (err) {
      more.textContent = explain(err)+tr(" Try again");
    } finally { more.disabled = false; }
  }
  container.replaceChildren(layout);
  return load();
}
function changesPanel(changes) {
  if (!changes.length) return empty('compare',tr(" No differences"),tr("Both versions contain the same files."));
  return div('panel',changes.map(({path,before,after}) => {
    const state = before && after ? badge(tr("Modified"),'edit') : after ? badge(tr("Added")) : badge(tr("Delete"),'delete');
    const info = file => file ? bytes(file.size)+' · '+file.sha256.slice(0,12) : tr("None");
    return div('change',state,div('',mono(path),small(info(before)+' → '+info(after))));
  }));
}
const planUrl = (repo,id) => route(repo,'/plans/'+encodeURIComponent(id));
const planEndpoint = id => '/plans/'+encodeURIComponent(id);
const applyPlan = id => api(planEndpoint(id)+'/apply',null);

function planSummary({repo,base,target,changes}) {
  if (uiLanguage === 'en') return el('p',{},mono(repo),
    ` · ${changes.length} paths differ from v${base}. Publish v${target} as a new version and retain existing history.`);
  return el('p',{},mono(repo),tr(" base v")+base+tr(" from ")+changes.length+tr(" paths will change. Publish v")+target+
    tr(" as a new version and retain existing history."));
}

async function rollback(repo,base,target,protectedRepo) {
  const request = {repo,base,target,request_id:crypto.randomUUID()};
  const review = div('stack',small(tr("Checking changes on the server.")));
  modal(tr("Roll back entire repository"),review);
  let preview;
  try {
    preview = await api('/previews',request);
  } catch (err) {
    review.replaceChildren(div('error',explain(err)),btn(tr("Refresh comparison"),navigate));
    return;
  }
  if (!review.isConnected || !dialog.open) return;
  let plan;
  const error = el('div',{role:'alert',class:'error'});
  async function submit(apply) {
    busy(true);
    error.replaceChildren();
    try {
      // Reuse the saved plan after a transport error. Do not generate a new request ID.
      plan ??= await api('/plans',request);
      if (apply) {
        saved(repo,plan.result || await applyPlan(plan.plan_id));
      } else {
        dialog.close();
        location.hash = planUrl(repo,plan.plan_id);
        notice(tr("Rollback plan saved."));
      }
    } catch (err) {
      error.append(explain(err));
      if (plan) error.append(link(tr("View saved plan"),planUrl(repo,plan.plan_id)));
      else if (err.status === 409) error.append(btn(tr("Refresh comparison"),navigate));
    } finally { busy(false); }
  }
  review.replaceChildren(planSummary(preview),changesPanel(preview.changes),error,
    small(protectedRepo ? tr("One other reviewer must approve the saved plan.") : tr("Saving a plan leaves the current version unchanged.")),
    actions(btn(tr("Save plan"),() => submit(false),protectedRepo ? 'primary' : ''),!protectedRepo && btn(tr("Publish rollback"),() => submit(true),'primary','undo')));
}

let expiryTimer;
async function plansView(repo,head,id,container,access,session) {
  const input = el('input',{placeholder:tr("Saved plan ID"),required:true,value:id,autocomplete:'off'});
  const lookup = el('form',{class:'row controls'},div('flex',field(tr("Plan ID"),input)),el('button',{},tr("Look up")));
  lookup.onsubmit = event => {
    event.preventDefault();
    const href = planUrl(repo,input.value.trim());
    if (location.hash === href) navigate();
    else location.hash = href;
  };
  const result = div('stack');
  input.oninput = () => { result.hidden = input.value.trim() !== id; };
  container.replaceChildren(div('stack',lookup,result));
  if (!id) {
    result.append(small(access.release ? tr("Select a version to restore, review changes and save the plan.") : tr("Enter the plan ID to review changes.")),
      div('row',link(tr("View version history"),route(repo,'/versions'),'btn')));
    return;
  }
  if (!/^[a-f0-9]+$/.test(id)) {
    result.append(div('error',tr("Check the plan ID format.")));
    return;
  }
  let plan,review;
  try {
    [plan,review] = await Promise.all([api(planEndpoint(id)),api(planEndpoint(id)+'/review')]);
  } catch (err) {
    result.append(div('error',explain(err)));
    return;
  }
  if (!container.isConnected) return;
  const {preview,expires_at,plan_id} = plan;
  if (preview.repo !== repo || plan_id !== id) {
    result.append(div('error',tr("Plan belongs to a different repository.")));
    return;
  }
  const state = div('stack');
  const currentLink = new URL(planUrl(repo,id),location).href;
  result.append(div('card',
    div('row spread',el('h3',{},tr("Rollback plan")),copy(tr("Copy plan URL"),currentLink)),
    div('',small(tr("Plan ID")),mono(plan_id)),div('',small(tr("Request ID")),mono(preview.request_id)),
    small(tr("Apply by · ")+when(expires_at)),planSummary(preview),
    div('box',div('row wrap',small(tr("Requested by")),who(review.requester || tr(" Development mode"))),
      small(review.required ? tr("Reviewer · ")+(review.approvers.join(', ') || tr("Awaiting approval")) : tr("No approval required"))),
    state),changesPanel(preview.changes));
  function render() {
    if (!state.isConnected) return;
    if (plan.result) {
      state.replaceChildren(div('row wrap',badge(tr("Applied")),
        link(tr("Published v")+plan.result.version,snapshotUrl(repo,plan.result.version)),
        link(tr("Job result"),jobUrl(repo,plan.result.request_id))));
      return;
    }
    const remaining = expires_at*1000-Date.now();
    if (remaining <= 0 || head !== preview.base) {
      state.replaceChildren(div('error',remaining <= 0 ? tr("Plan expired.") :
        tr("Base version changed. Review again at v")+head+tr(".")),
        link(tr("Compare with current version"),diffUrl(repo,head,preview.target)));
      return;
    }
    const error = el('div',{role:'alert',class:'error'});
    const apply = btn(tr("Apply plan"),async () => {
      apply.disabled = true;
      error.replaceChildren();
      clearTimeout(expiryTimer);
      try {
        plan.result = await applyPlan(plan_id);
        if (result.isConnected) navigate();
        notice('v'+plan.result.version+tr(" Published"),link(tr("Job result"),jobUrl(repo,plan.result.request_id),''));
      } catch (err) {
        error.append(explain(err),btn(tr("Refresh plan"),navigate));
        if (err.status !== 409 && err.status !== 410) apply.disabled = false;
      }
    },'primary','undo');
    const pending = review.required && !review.approved;
    const self = session.dev ? !review.requester : review.requester === session.name;
    const approve = btn(tr("Approve plan"),async () => {
      approve.disabled = true;
      try {
        await api(planEndpoint(id)+'/approve',{});
        if (result.isConnected) navigate();
        notice(tr("Rollback plan approved."));
      } catch (err) {
        error.replaceChildren(explain(err),btn(tr("Refresh plan"),navigate));
        approve.disabled = false;
      }
    },'primary');
    const action = pending ? (access.approve && !self && approve) : self && access.release && apply;
    const status = pending ? tr("Pending approval") : review.required ? tr("Approved") : tr("Ready to apply");
    state.replaceChildren(div('row spread wrap',badge(status,'edit'),action),error);
    if (self && pending) state.append(small(tr("Share the plan URL with a different reviewer.")));
    if (!pending && (!self || !access.release)) state.append(small(tr("Only the requester with rollback permission can apply it.")));
    expiryTimer = setTimeout(render,Math.min(remaining,2147483647));
  }
  render();
}

async function diffView(repo,head,from,to,container,access) {
  // A non-default branch can be newer than the default head.
  const number = n => el('input',{type:'number',min:0,required:true,value:n});
  const source = number(from);
  const target = number(to);
  const form = el('form',{class:'row controls wrap'},field(tr("Base version"),source),field(tr("Compare version"),target),
    el('button',{},icon('compare'),tr("Compare")));
  form.onsubmit = event => {
    event.preventDefault();
    location.hash = diffUrl(repo,source.valueAsNumber,target.valueAsNumber);
  };
  container.replaceChildren(form);
  const changes = await api(endpoint(repo)+'/diff'+query({from,to}));
  const action = access.release && from === head && to < head && changes.length ?
    btn('v'+to+tr(" Review rollback"),() => rollback(repo,head,to,access.approval_required),'','undo') : null;
  const review = div('stack',div('row spread wrap',el('h3',{},'v'+from+' → v'+to+tr(" · Changes ")+changes.length+localized("","개")),action),
    changesPanel(changes));
  form.oninput = () => { review.hidden = source.valueAsNumber !== from || target.valueAsNumber !== to; };
  form.oninput();
  container.append(review);
}
async function checkResult(sequence) {
  const body = div('stack',small(tr("Reading results.")));
  modal(tr("Check result #")+sequence,body);
  try {
    const e = await api('/gates/results/'+sequence);
    body.replaceChildren(div('row',badge(e.outcome),mono(e.tool+' v'+e.revision)),
      small(e.channel+tr(" · Policy v")+e.policy+' · '+e.bundle),mono(e.digest),
      el('p',{},e.detail || tr("No details provided.")),small(tr("Request ID ")+e.request_id));
  } catch (err) { body.replaceChildren(div('error',explain(err))); }
}

function jobList(repo,container) {
  const labels = {publish:tr("Publish"),rollback:tr("Restore"),sync:tr("Sync"),scan:tr("Checks")};
  const states = {submitted:tr("Submitted"),committed:tr("Published"),waiting:tr("Pending approval"),queued:tr("Waiting"),
    running:tr("Running"),succeeded:tr("Completed"),failed:tr("Failed"),cancelled:tr("Cancel"),rejected:tr("Rejected"),skipped:tr(" Skipped")};
  const menu = el('select',{change:() => load(true)});
  const rows = div('stack');
  const more = btn(tr("More jobs"),() => load(false));
  const error = div('error');
  const limit = 50;
  let before;
  async function load(reset) {
    if (reset) { before = null; rows.replaceChildren(); }
    more.disabled = menu.disabled = true;
    error.hidden = true;
    const args = {limit};
    if (before != null) args.before = before;
    if (menu.value) args.kind = menu.value;
    try {
      const page = await api(endpoint(repo)+'/jobs'+query(args));
      menu.replaceChildren(...page.kinds.map(k => option(k,labels[k] ? labels[k]+' · '+k : k)));
      menu.value = page.kind;
      for (const job of page.jobs) {
        const info = [job.channel,job.bundle,job.tool,job.request_id].filter(Boolean).join(' · ');
        const action = page.kind === 'scan' ? btn(tr("View check results"),() => checkResult(job.sequence)) :
          page.kind === 'sync' ? link(tr("Sync"),route(repo,'/sync')) : link(tr("Publications"),jobUrl(repo,job.request_id));
        rows.append(div('card',div('row wrap',mono('#'+job.sequence),badge(states[job.state] || job.state),
          small('v'+job.version+' · '+when(job.created_at)),action),small(info)));
        before = job.sequence;
      }
      if (!rows.children.length) rows.append(small(tr("No jobs of this type.")));
      more.hidden = page.jobs.length < limit || before === 1;
      more.textContent = tr("More jobs");
    } catch (err) {
      error.textContent = explain(err);
      error.hidden = more.hidden = false;
      more.textContent = tr("Retry");
    } finally { more.disabled = menu.disabled = false; }
  }
  container.append(field(tr("Job type"),menu),rows,error,more);
  return load(true);
}

async function jobsView(repo,id,container,admin) {
  const input = el('input',{value:id,placeholder:tr("Enter job ID"),required:true,pattern:'[A-Za-z0-9_\\-]{1,80}'});
  const form = el('form',{class:'row'},div('flex',field(tr("Job ID"),input)),el('button',{},tr("Look up")));
  form.onsubmit = event => {
    event.preventDefault();
    location.hash = jobUrl(repo,input.value);
  };
  const result = div('stack');
  container.replaceChildren(div('stack',form,result));
  if (!id) {
    result.append(small(tr("Choose a publication in version history or enter a job ID.")));
    if (admin) await jobList(repo,result);
    return;
  }
  try {
    const job = await api(endpoint(repo)+'/jobs/'+encodeURIComponent(id));
    result.append(div('card',div('row',badge(tr("Completed")),el('h3',{},job.rollback_from == null ?
      tr("Publish files") : 'v'+job.rollback_from+tr(" restored"))),mono(job.request_id),small(when(job.created_at)),
      div('row',link(tr("Published v")+job.version,snapshotUrl(repo,job.version),'btn'),
        copy(tr("Copy job URL"),location.href))));
    if (/^ghb-[a-f0-9]{64}$/.test(job.request_id)) {
      await githubBuildInfo(repo,job,result).catch(() => result.append(small(tr("Build provenance unavailable."))));
    }
    const {files} = await api(endpoint(repo)+'/files'+query({version:job.version}));
    const list = div('panel');
    let offset = 0;
    const more = btn(tr("More files"),next);
    function next() {
      for (const item of files.slice(offset,offset+25)) {
        list.append(div('row wrap spread account-row',mono(item.path),small(bytes(item.size))));
      }
      offset += 25;
      more.hidden = offset >= files.length;
    }
    if (files.length) {
      next();
      result.append(el('h3',{},tr("Published files ")+files.length+localized("","개")),list,more);
    }
  } catch (err) {
    result.append(div('error',explain(err)));
  }
}

function repository(repo,[page='files',a,b],rights,session,source,candidates,settings) {
  const archived = Boolean(settings?.archived);
  const access = archived ? {...rights,publish:false,release:false,approve:false} : rights;
  const {name,head} = repo;
  const section = div('');
  const tabs = div('tabs');
  const pinned = (page === 'files' || page === 'oci') && a != null;
  const version = pinned ? Number(a) : head;
  const pages = {files:localized("Files","파일")};
  const profile = repo.profile;
  if (!source && ociComponent(name)) pages.oci = 'OCI';
  if (profile && !rights.paths) {
    pages.overview = localized('Overview','개요');
    if (!['files','oci'].includes(profile.format)) pages.packages = localized('Packages','패키지');
    if (session.admin && profile.published && profile.published !== 'oci') pages.published = localized('Published files','배포 파일');
  }
  pages.versions = tr("Version history");
  pages.diff = tr("Compare");
  if (settings && !source && !repo.group && head > 0) pages.refs = tr("Branches and labels");
  if (!archived && access.maintain && !access.approval_required && head > 0) pages.merge = tr("Merge fork");
  if (rights.release || rights.approve) pages.plans = tr("Plans");
  if (source) pages.sync = tr("Sync");
  if (!source || session.admin) pages.jobs = tr("Jobs");
  if (access.manage && access.publish && !source && !repo.group) pages.requests = tr("File requests");
  if (access.maintain) pages.shares = tr("Share links");
  if (session.admin || profile?.published) pages.distribution = (source || !session.admin) ? tr("Installation") : tr("Public distribution");
  pages.access = tr("Permissions");
  if (!source && access.publish) pages.github = tr("CI/CD integration");
  if (settings) pages.settings = tr("Settings");
  if (rights.paths) for (const key of Object.keys(pages)) {
    if (!['files','diff'].includes(key)) delete pages[key];
  }
  const extra = el('details',{class:'more-tabs'},el('summary',{},localized('More actions','추가 작업')),div('row wrap'));
  const primary = ['overview','packages','files','published','versions','distribution','sync','jobs','settings'];
  if (profile?.format === 'oci' || page === 'oci') primary.splice(2,0,'oci');
  for (const key of [...primary,...Object.keys(pages).filter(k => !primary.includes(k))]) {
    if (!Object.hasOwn(pages,key)) continue;
    const label = pages[key];
    const href = key === 'files' ? (pinned ? snapshotUrl(name,version) : route(name)) :
      key === 'oci' ? ociRoute(name,pinned ? version : null) : route(name,'/'+key);
    const dest = el('a',{href,'aria-current':key === page ? 'page' : null},label);
    if (primary.includes(key)) tabs.append(dest);
    else {
      extra.lastChild.append(dest);
      if (key === page) extra.open = true;
    }
  }
  if (extra.lastChild.children.length) {
    extra.querySelector('summary').append(small([...extra.lastChild.children].slice(0,4).map(a => a.textContent).join(' · ')));
  }
  const fork = session.admin && !access.approval_required && version > 0 &&
    btn(tr("Fork"),() => forkRepo(repo,version,source?.mode === 'proxy' && (source.files_mode || source.config.format)));
  const format = profile ? formats[profile.format] : page === 'oci' ? 'OCI' : tr("Repository");
  const kind = source ? formats[source.config.format]+' · '+sourceModes[source.mode]+tr(" · Read only") :
    session.admin ? format+(profile?.mode === 'fork' ? ' · Fork' : ' · Hosted') : format;
  main.replaceChildren(title(profile ? [formatIcon(profile.format),' ',name] : name,div('row wrap',archived && badge(tr("Archived · Read only"),'subtle'),badge(tr("Current v")+head),fork),profile ? kind+'   /   '+publicStatus(profile) : kind),tabs,extra.lastChild.children.length > 0 ? extra : document.createDocumentFragment(),section);
  if (page === 'packages' && pages.packages) return packageView(repo,section,access);
  if (page === 'overview' && pages.overview) return overview(repo,section,source,session.admin);
  if (page === 'published' && pages.published) return publishedView(repo,section,a);
  if (rights.paths) tabs.before(el('details',{class:'box',open:rights.paths.length <= 3},
    el('summary',{},tr("Files path permissions · ")+rights.paths.length+localized("","건")),small(grantNotice),
    rights.paths.map(g => grantSummary(name,g))));
  if (page === 'oci' && pages.oci) return ociView(repo,a,section,access,session);
  if (page === 'refs' && pages.refs) return referencesView(name,access,settings,section);
  if (page === 'merge' && pages.merge) return mergeView(repo,candidates,section);
  if (page === 'sync' && source) return syncView(name,section);
  if (page === 'files') {
    if (!head && profile && !source) section.before(startHint(repo));
    return filesView(name,head,a,section,access,settings,profile);
  }
  if (page === 'versions') return versionsView(name,head,section,access,profile);
  if (page === 'diff') return diffView(name,head,Number(a ?? Math.max(head-1,0)),Number(b ?? head),section,access);
  if (page === 'plans' && pages.plans) return plansView(name,head,decodeURIComponent(a || ''),section,access,session);
  if (page === 'requests' && pages.requests) return requestsView(name,section,a);
  if (page === 'shares' && pages.shares) return sharesView(name,section,access);
  if (page === 'distribution' && pages.distribution) return distributionView(name,head,access,section,source,archived,profile,!session.admin);
  if (page === 'github' && pages.github) return githubView(repo,section,session);
  if (page === 'settings' && settings) {
    settingsView(name,settings,rights.manage,section,session.admin && !source && !repo.group,head,rights.unprotect);
    if (profile && session.admin) section.firstChild.prepend(preferences(profile,source));
    return;
  }
  if (page === 'access') return accessView(name,rights,session,section,source);
  if (page === 'jobs') return jobsView(name,a || '',section,session.admin);
  throw new Error(tr("Check the URL."));
}

// Superseded navigation reads can stop. Mutations and transfers keep their own lifetimes.
let generation = 0, navigationReads;
let currentRoute = location.hash;
async function navigate() {
  if (main.querySelector('[data-dirty=true]') && !confirm(localized('Discard your unsaved changes?', '저장하지 않은 변경 사항을 버릴까요?'))) {
    history.replaceState(history.state,'',currentRoute || '#/');
    window.dispatchEvent(new CustomEvent('pkgpod:cancel-route'));
    return;
  }
  currentRoute = location.hash;
  if (dialog.hasAttribute('aria-busy')) {
    dialog.addEventListener('close',navigate,{once:true});
    return;
  }
  clearTimeout(expiryTimer);
  const current = ++generation;
  navigationReads?.abort();
  navigationReads = new AbortController();
  const {signal} = navigationReads;
  const read = path => api(path,undefined,undefined,signal);
  if (dialog.open) dialog.close();
  const [name,...parts] = location.hash.slice(2).split('/');
  main.setAttribute('aria-busy','true');
  main.replaceChildren(el('small',{class:'loading'},tr("Loading…")));
  document.title = (name || tr("Repository"))+' · '+instance.name;
  const page = name === '@' && Object.hasOwn(accountPages,parts[0]) ? parts[0] : null;
  $('#location').textContent = page ? accountPages[page] : name || tr("All");
  selectDestination(name,page);
  try {
    const session = await read('/auth/me');
    session.passkeys = !session.dev && await passkeysAvailable;
    if (current !== generation) return;
    podNavigation.begin(session);
    showSession(session);
    selectDestination(name,page);
    // The upstream settings endpoint is admin-only. Non-admin views rely on
    // the effective access flags for all operations.
    const repoList = read('/repos');
    const [repos,profiles,sources,account] = await Promise.all([repoList,
      name !== '@' ? read('/repository-profiles'+(session.admin ? '' : '?readable=true')) : [],
      session.admin && name !== '@' ? read('/sources') : [],
      name === '@' ? accountView(parts[0],session,repoList,parts[1]) : null]);
    if (current !== generation) return;
    if (podNavigation.refresh(repos,name)) return;
    $('#count').textContent = repos.length;

    if (account) {
      main.replaceChildren(...account);
      return;
    }
    const byName = new Map(profiles.map(p => [p.name,p]));
    for (const r of repos) r.profile = byName.get(r.name);
    const repo = repos.find(r => r.name === name);
    if (repo?.group && session.admin) {
      await groupView(repo,parts,repos);
    } else if (repo) {
      const source = sources.find(item => item.input.name === name)?.input;
      const [access,settings] = await Promise.all([read(endpoint(name)+'/access').catch(async err => {
        if (err.status !== 403 || session.admin) throw err;
        const paths = await read(endpoint(name)+'/paths');
        if (!paths.grants.length) throw err;
        return {read:true,paths:paths.grants,publish:paths.grants.some(g=>g.role!=='reader')};
      }),
        source || repo.group ? null : read(endpoint(name)+'/settings').catch(err => {
          // Only instance admins know which repositories are managed sources.
          if (!session.admin && err.status === 403) return null;
          throw err;
        })]);
      const upstream = new Set(sources.map(item => item.input.name));
      const candidates = parts[0] === 'merge' ? repos.filter(r => !upstream.has(r.name)) : [];
      if (current === generation) await repository(repo,parts,access,session,source,candidates,settings);
    } else if (name) throw new Error(tr("Repository not found."));
    else home(repos,session,new Map(sources.map(s => [s.input.name,s.input])));
  } catch (err) {
    if (current !== generation) return;
    if (err.status === 401) return login();
    main.replaceChildren(empty('help',tr("Could not load this page"),explain(err),
      div('row',btn(tr("Retry"),navigate),link(tr("All repositories"),'#/','btn'))));
  } finally {
    if (current === generation) main.removeAttribute('aria-busy');
  }
}
const media = matchMedia('(prefers-color-scheme: dark)');
function theme() {
  if ($('#shell')) return;
  const value = localStorage.getItem('theme') || 'auto';
  document.documentElement.dataset.theme = value === 'auto' ? media.matches ? 'dark' : 'light' : value;
  const next = {auto:'light',light:'dark',dark:'auto'}[value];
  const label = {auto:tr("System"),light:tr("Light"),dark:tr("Dark")};
  const button = $('#theme');
  button.replaceChildren(icon(value === 'dark' ? 'moon' : value === 'auto' ? 'monitor' : 'sun'));
  button.title = tr("Theme ")+label[value]+' → '+label[next];
  button.setAttribute('aria-label',button.title);
  button.onclick = () => { localStorage.setItem('theme',next); theme(); notice(tr("Theme · ")+label[next]); };
}
function help() {
  const shortcuts = [['Ctrl / ⌘ K',tr("Quick switcher")],['/',tr("Search list")],['↑ ↓',tr("Navigate list")],['Enter',tr("Open selection")],['Esc',tr("Close dialog or clear search")],['?',tr("Show shortcuts")]];
  modal(tr("Keyboard shortcuts"),div('stack',shortcuts.map(([key,hint]) => div('row spread',hint,el('kbd',{},key)))));
}
document.addEventListener('keydown',event => {
  if (event.altKey || event.ctrlKey || event.metaKey || event.isComposing || dialog.open) return;
  const filter = $('#filter');
  if (event.key === 'Escape' && filter && document.activeElement === filter) {
    filter.value = '';
    filter.dispatchEvent(new Event('input',{bubbles:true}));
    filter.blur();
    return;
  }
  const typing = event.target.matches('input,select,textarea,[contenteditable]');
  if (typing && event.target !== filter) return;
  if (event.key === '/' && filter && !typing) {
    event.preventDefault();
    filter.focus();
    filter.select();
  } else if (event.key === '?' && !typing) help();
  else if (['ArrowDown','ArrowUp'].includes(event.key)) {
    const entries = [...main.querySelectorAll('[data-entry]')];
    if (!entries.length) return;
    const index = entries.indexOf(document.activeElement);
    const direction = event.key === 'ArrowDown' ? 1 : -1;
    const next = index < 0 ? (direction > 0 ? 0 : entries.length-1) : index + direction;
    event.preventDefault();
    entries[Math.max(0,Math.min(next,entries.length-1))].focus();
  }
});
document.querySelectorAll('[data-icon]').forEach(n => n.replaceWith(icon(n.dataset.icon)));
$('.skip').onclick = event => { event.preventDefault(); main.focus(); };
if (instance.name !== 'pkgpod' || instance.logo || instance.dark_logo) {
  brandLink.replaceChildren(siteLogo(),...(instance.show_name ? [el('span',{class:'brand-label'},instance.name)] : []));
  brandLink.title=instance.name;
  brandLink.setAttribute('aria-label',instance.name+' · '+tr("All repositories"));
}
$('#hostname').textContent = location.host;
$('#hostname').title = location.host;
$('#add').onclick = createRepo;
$('#refresh').onclick = navigate;
$('#help').onclick = help;
media.addEventListener('change',theme);
theme();
window.addEventListener('hashchange',navigate);
window.addEventListener('DOMContentLoaded',navigate);
