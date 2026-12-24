window.initCertificates = () => {
  const list = document.querySelector('#pki-list');
  if (!list) return;
  const rows = [...list.children];
  const control = key => document.getElementById('pki-' + key);
  function update() {
    const query = control('query').value.trim().toLowerCase();
    const order = control('sort').value;
    const rank = row => Number(row.dataset[order]) || Infinity;
    let visible = 0;
    rows.sort((a, b) => rank(a) - rank(b)).forEach(row => {
      const match = ['owner', 'ca'].every(key => !control(key).value || control(key).value === row.dataset[key]);
      row.hidden = !match || !row.textContent.toLowerCase().includes(query) ||
        (control('filter').value !== '' && !row.dataset.tags.split(' ').includes(control('filter').value));
      if (!row.hidden) visible++;
      list.append(row);
    });
    control('total').textContent = visible ? visible + ' of ' + rows.length + ' records · Expand a record for details' : 'No matching records';
  }
  document.querySelectorAll('.pki-tools > *').forEach(el => el.addEventListener('input', update));
  update();
};
window.initCertificates();
