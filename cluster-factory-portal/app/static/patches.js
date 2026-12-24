(() => {
function updateTimes() {
  for (const el of document.querySelectorAll(".patches time[data-epoch]")) {
    const stamp = Number(el.dataset.epoch) * 1000;
    const minutes = (Date.now() - stamp) / 60000;
    const n = Math.abs(minutes);
    const unit = n < 120 ? "minute" : n < 2880 ? "hour" : "day";
    const count = Math.floor(n / ({minute:1, hour:60, day:1440}[unit]));
    const text = count + " " + unit + (count === 1 ? "" : "s");
    el.textContent = n < 1 ? "now" : minutes < 0 ? "in " + text : text + " ago";
    el.title = new Date(stamp).toLocaleString();
    el.dataset.age = minutes < 75 ? "fresh" : minutes < 120 ? "delayed" : minutes < 240 ? "stale" : "critical";
  }
  for (const el of document.querySelectorAll("time[data-stamp]")) {
    const date = new Date(Number(el.dataset.stamp)*1000);
    el.dateTime = date.toISOString();
    el.textContent = el.dataset.kind === "end" ? date.toLocaleTimeString() : date.toLocaleString();
    el.title = date.toLocaleString();
  }
  for (const el of document.querySelectorAll("time[data-boot]")) {
    const mins = Math.max(0, Math.floor(((Number(el.dataset.until)||Date.now()/1000)-el.dataset.boot)/60));
    el.textContent = Math.floor(mins/1440)+"d "+Math.floor(mins/60)%24+"h "+mins%60+"m";
  }
}
let view = document.querySelector("#patch-view");
const feedback = document.querySelector("#patch-feedback");
let serial = 0, saving = false, filter = "", expanded = "", clearNotice;
function notice(message, failed=false) {
  clearTimeout(clearNotice);
  feedback.textContent = message;
  feedback.dataset.failed = String(failed);
  if (!failed) clearNotice = setTimeout(()=>feedback.textContent="", 12000);
}
function applyFilter() {
  const field = view.querySelector("#host-search");
  if (!field) return;
  field.value = filter;
  for (const row of view.querySelectorAll("[data-system]")) {
    row.hidden = !row.textContent.toLowerCase().includes(filter.trim().toLowerCase());
    if (row.nextElementSibling?.classList.contains("preview")) row.nextElementSibling.hidden = row.hidden;
  }
}
document.addEventListener("input", e=>{
  if (e.target.id==="host-search") {filter=e.target.value; applyFilter();}
});
document.addEventListener("change",e=>{
  if (!e.target.closest("#policy-editor")) return;
  document.querySelector("#policy-result").hidden=true;
  if (e.target.name==="scope") {
    const form=e.target.form;
    form.elements.mode.value=e.target.selectedOptions[0].dataset.mode || "off";
    form.elements.confirm.value="";
  }
});
async function read(url) {
  const response = await fetch(url,{cache:"no-store",mode:"same-origin"});
  if (response.redirected || !response.ok) throw Error("Unable to load patch data. Check your session.");
  const pane = new DOMParser().parseFromString(await response.text(),"text/html").querySelector("#patch-view");
  if (!pane || pane.dataset.host !== (new URL(url,location.href).searchParams.get("host")||""))
    throw Error("Host data unavailable. Check your session.");
  return pane;
}
async function preview(link) {
  const id=++serial;
  view.querySelector(".preview")?.remove();
  view.querySelector('[aria-expanded="true"]')?.setAttribute("aria-expanded","false");
  const row=link.closest("tr");
  if (expanded===row.dataset.system) {expanded=""; return;}
  expanded=row.dataset.system;
  link.setAttribute("aria-expanded","true");
  const tr=document.createElement("tr");
  tr.className="preview";
  row.after(tr);
  const cell=tr.insertCell();
  cell.colSpan=row.cells.length;
  cell.innerHTML='<div class="patch-bar"><strong>Recent activity</strong><a data-page>Full host details →</a></div><div role="status">Loading…</div>';
  cell.querySelector("a").href=link.href;
  const body=cell.lastElementChild;
  try {
    const detail=await read(link.href);
    if (serial!==id) return;
    body.replaceChildren(...Array.from(detail.querySelector(".patch-history").children).slice(0,3));
    body.querySelectorAll("details").forEach(d=>d.open=false);
    updateTimes();
  } catch (e) {body.textContent=e.message;}
}
function editing() {
  return view.querySelector("#policy-editor[open],.window[open] summary:focus,form :focus,#host-search:focus") ||
    [...view.querySelectorAll("input[name=confirm],input[name=reason]")].some(input=>input.value);
}
let navigating=0;
async function render(url, mode) {
  navigating++;
  try {return await replaceView(url,mode);}
  finally {navigating--;}
}
async function replaceView(url, mode) {
  const id=++serial;
  const next=await read(url);
  if (id!==serial || (mode==="poll" && editing())) return false;
  const same=next.dataset.host===view.dataset.host;
  if (same) {
    const windows = new Map([...view.querySelectorAll(".window")].map(w=>[w.querySelector("time").dataset.stamp,w.open]));
    for (const w of next.querySelectorAll(".window")) {
      const key=w.querySelector("time").dataset.stamp;
      if (windows.has(key)) w.open=windows.get(key);
    }
    if (view.querySelector("#policy-editor[open]")) next.querySelector("#policy-editor").open=true;
  }
  if (mode==="push" && location.href!==url) history.pushState({patch:true},"",url);
  view.replaceWith(next);
  view=next;
  applyFilter();
  updateTimes();
  if (mode==="push") window.scrollTo(0,0);
  if (!view.dataset.host && expanded) {
    const row=[...view.querySelectorAll("[data-system]")].find(r=>r.dataset.system===expanded);
    expanded="";
    if (row) await preview(row.querySelector("a"));
  }
}
document.addEventListener("click",e=>{
  const link=e.target.closest("#patch-view a[data-preview],#patch-view a[data-page]");
  if (!link || e.button || e.ctrlKey || e.metaKey || e.altKey || e.shiftKey) return;
  e.preventDefault();
  if (saving) return;
  if (link.hasAttribute("data-preview")) preview(link);
  else render(link.href,"push").catch(err=>notice(err.message,true));
});
window.addEventListener("popstate",()=>{
  if (!saving) render(location.href,"back").catch(err=>notice(err.message,true));
});
document.addEventListener("submit",async e=>{
  const form=e.target;
  if (!view.contains(form)) return;
  e.preventDefault();
  if (saving) return;
  saving=true;
  ++serial;
  const url=location.href;
  const button=form.querySelector("button");
  const data=new FormData(form);
  const label=button.textContent;
  button.disabled=true;
  button.textContent="Saving…";
  let saved="";
  try {
    const response=await fetch(url,{method:"POST",mode:"same-origin",headers:{"X-Patch-View":"1"},
      body:new URLSearchParams(data),redirect:"error"});
    const result=await response.json();
    if (!response.ok || !result.message) {
      notice(result.error || "Request rejected. Check your session.",true);
      return;
    }
    saved=result.message;
    notice(saved);
    form.reset();
    await render(location.href,"saved");
    if (data.get("kind")==="policy" && url===location.href) {
      const editor=view.querySelector("#policy-editor");
      editor.querySelector('[name="scope"]').value=data.get("scope");
      editor.querySelector('[name="mode"]').value=data.get("mode");
      const result=editor.querySelector("#policy-result");
      result.textContent="✓ "+saved;
      result.hidden=false;
    }
  } catch (_) {
    notice(saved ? saved+" · Could not refresh the view." : "Save unconfirmed. Check Activity before trying again.",true);
  } finally {
    button.disabled=false;
    button.textContent=label;
    saving=false;
    if (url!==location.href) render(location.href,"back").catch(err=>notice(err.message,true));
  }
});
updateTimes();
setInterval(updateTimes,15000);
window.watchReport("patches",async ()=>{
  if (saving || navigating || editing() || view.querySelector(".preview, .patch-activity details[open]")) return false;
  return render(location.href,"poll");
});
})();
