// SPDX-License-Identifier: AGPL-3.0-only
// Local enhancement only. Direct package links work without scripting.
(() => {
  'use strict';
  const ko = document.documentElement.lang === 'ko';
  const toolbar = document.querySelector('form');
  const filter = toolbar.querySelector('input');
  const sort = toolbar.querySelector('select');
  const result = toolbar.querySelector('output');
  const body = document.querySelector('tbody');
  const rows = Array.from(body.querySelectorAll('tr[data-size]'));
  const collate = new Intl.Collator(undefined, {numeric: true});
  const name = row => row.querySelector('bdi').textContent;
  const compare = {
    name: (a,b) => collate.compare(name(a),name(b)),
    size: (a,b) => Number(b.dataset.size)-Number(a.dataset.size)
  };
  function refresh() {
    let count = 0;
    const needle = filter.value.trim().toLowerCase();
    for (const row of rows) {
      row.hidden = !name(row).toLowerCase().includes(needle);
      if (!row.hidden) count++;
    }
    result.textContent = count+' / '+rows.length;
  }
  toolbar.onsubmit = e => e.preventDefault();
  filter.oninput = refresh;
  sort.onchange = () => body.append(...rows.slice().sort(compare[sort.value]));
  if (navigator.clipboard?.writeText) for (const row of rows) {
    const link = row.querySelector('a');
    const code = row.querySelector('code');
    for (const [node,value,label] of [[link,link.href,'URL'],[code,code?.title,'SHA-256']]) {
      if (!node) continue;
      const button = document.createElement('button');
      const text = (ko?'복사':'Copy');
      button.textContent = text;
      button.type = 'button';
      button.title = button.ariaLabel = text+' '+label+' '+name(row);
      button.onclick = async () => {
        try {
          await navigator.clipboard.writeText(value);
          result.textContent = label+(ko?' 복사됨':' copied');
        } catch { result.textContent = ko?'복사할 수 없습니다':'Copy failed'; }
      };
      node.after(button);
    }
  }
  refresh();
  toolbar.hidden = false;
})();
