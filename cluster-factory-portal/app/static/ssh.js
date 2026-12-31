(() => {
  const root = document.querySelector('#ssh');
  const search = root.querySelector('input[type=search]');
  if (!search) return;
  const rows = [...root.querySelectorAll('details')];
  const searchable = rows.map(row => row.textContent.toLowerCase());
  search.addEventListener('input', () => {
    const term = search.value.trim().toLowerCase();
    rows.forEach((row, i) => {
      row.hidden = !searchable[i].includes(term);
      if (row.hidden) row.open = false;
    });
    root.querySelector('[role=status]').textContent = rows.filter(r => !r.hidden).length + ' sessions';
  });
  rows.forEach(row => {
    const play = row.querySelector('[data-play]');
    const lines = [...row.querySelectorAll('li')];
    let timer;
    function stop() {
      clearTimeout(timer);
      timer = null;
      lines.forEach(line => { line.hidden = false; });
      if (play) play.textContent = 'Replay input';
    }
    play?.addEventListener('click', () => {
      if (timer) return stop();
      lines.forEach(line => { line.hidden = true; });
      play.textContent = 'Show all';
      function show(i) {
        lines[i].hidden = false;
        const next = lines[i+1];
        if (!next) return stop();
        timer = setTimeout(() => show(i+1),
          Math.max(100, Math.min(2000, (next.dataset.time-lines[i].dataset.time)*1000)));
      }
      show(0);
    });
    const clear = [stop];
    row.querySelectorAll('[data-attempt]').forEach(button => {
      const field = button.nextElementSibling;
      let timeout, request;
      function hide() {
        request?.abort();
        clearTimeout(timeout);
        field.textContent = '';
        button.textContent = 'Reveal password';
      }
      clear.push(hide);
      button.addEventListener('click', async () => {
        if (field.textContent) return hide();
        request = new AbortController();
        button.disabled = true;
        try {
          const response = await fetch('/security/ssh/password', {
            method:'POST', cache:'no-store', redirect:'error', signal:request.signal,
            body:new URLSearchParams({host:row.dataset.host, sid:row.dataset.sid,
              attempt:button.dataset.attempt, csrf:root.dataset.token, week:root.dataset.week})
          });
          if (!response.ok) throw new Error();
          const data = await response.json();
          if (!row.open || document.hidden || request.signal.aborted) return;
          field.textContent = data.value || '(empty password)';
          button.textContent = 'Hide';
          timeout = setTimeout(hide, 15000);
        } catch (error) {
          if (!request.signal.aborted) {
            field.textContent = 'Unavailable. Refresh and retry.';
            timeout = setTimeout(hide, 3000);
          }
        } finally { button.disabled = false; }
      });
    });
    const reset = () => clear.forEach(fn => fn());
    row.addEventListener('toggle', () => { if (!row.open) reset(); });
    document.addEventListener('visibilitychange', () => { if (document.hidden) reset(); });
    window.addEventListener('pagehide', reset);
  });
})();
