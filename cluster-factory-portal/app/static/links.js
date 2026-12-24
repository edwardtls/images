(() => {
  const input = document.querySelector('#link-search');
  const sections = document.querySelectorAll('.directory section');
  const count = document.querySelector('#link-count');
  function filter() {
    const terms = input.value.toLowerCase().trim().split(/\s+/);
    let total = 0;
    for (const section of sections) {
      const group = section.querySelector('h2').textContent;
      let shown = 0;
      for (const link of section.querySelectorAll('a')) {
        const text = [group, link.textContent, link.href].join(' ').toLowerCase();
        link.hidden = !terms.every(term => text.includes(term));
        if (!link.hidden) shown++;
      }
      section.hidden = !shown;
      total += shown;
    }
    count.textContent = total ? total + (total === 1 ? ' link' : ' links') : 'No matches. Try another name or clear the search.';
  }
  input.parentElement.hidden = false;
  input.addEventListener('input', filter);
  filter();
})();
