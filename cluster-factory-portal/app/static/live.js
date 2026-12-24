// EventSource carries invalidations only. Reload through the existing authorized reads.
window.watchReport = (topic, refresh, pane) => {
  const badge = pane?.querySelector("[data-live]") || document.querySelector("[data-live]");
  let source, last=0, retryAt=0, online=false, pending=false, running=false, renewing=false;
  const visible = ()=>!document.hidden && !pane?.hidden;
  function show(text, ok=false) {
    badge.textContent=text;
    badge.classList.toggle("connected",ok);
  }
  async function flush() {
    if (!pending || running || !visible() || Date.now()<retryAt) return;
    pending=false;
    running=true;
    try {
      if (await refresh()===false) {
        pending=true;
        show("Update waiting · finish editing");
      } else if (online) show("Live",true);
    } catch {
      pending=true;
      retryAt=Date.now()+15000;
      show("Refresh failed · retrying");
    } finally { running=false; }
  }
  function stop() {
    source?.close();
    source=null;
    online=false;
    renewing=false;
  }
  function connect() {
    if (!visible()) {stop();return;}
    if (source) return;
    if (!window.EventSource) {show("Periodic refresh");return;}
    show("Connecting…");
    last=Date.now();
    source=new EventSource("/api/live/"+topic);
    function received(event) {
      last=Date.now();
      online=true;
      renewing=false;
      if (event.type==="changed") pending=true;
      if (!pending && !running) show("Live",true);
      flush();
    }
    source.addEventListener("changed",received);
    source.addEventListener("heartbeat",received);
    source.addEventListener("renew",()=>{renewing=true;});
    function offline() {
      online=false;
      show("Reconnecting · periodic refresh");
    }
    source.addEventListener("offline",offline);
    source.addEventListener("busy",offline);
    source.onerror=()=>{
      if (!renewing) offline();
      if (source?.readyState===EventSource.CLOSED) stop();
      renewing=false;
    };
  }
  document.addEventListener("visibilitychange",connect);
  window.addEventListener("pagehide",stop);
  window.addEventListener("pageshow",connect);
  if (pane) new MutationObserver(connect).observe(pane,{attributes:true,attributeFilter:["hidden"]});
  setInterval(()=>{
    if (!visible()) return;
    if (online && Date.now()-last>35000) {stop();connect();}
    flush();
  },2000);
  setInterval(()=>{
    if (!visible()) return;
    if (!online) {pending=true;connect();flush();}
  },60000);
  connect();
};
