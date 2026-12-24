(()=>{
  const receipt=document.getElementById("operation-result");
  const list=document.getElementById("cluster-list");
  const detail=document.getElementById("cluster-detail");
  if (!list && !detail) return;
  const panel=list||detail;
  let sending=false, generation=0;
  const dialog=document.getElementById("operation-confirm");
  async function review(label,question) {
    if (!dialog?.showModal) return confirm(question);
    dialog.querySelector("p").textContent=question;
    const accept=dialog.querySelector('[value="accept"]');
    accept.textContent=label;
    accept.classList.toggle("danger-solid",label.startsWith("Delete")||label.startsWith("Bulk"));
    dialog.returnValue="";
    const decision=new Promise(resolve=>dialog.addEventListener("close",
      ()=>resolve(dialog.returnValue==="accept"),{once:true}));
    dialog.showModal();
    return decision;
  }
  function message(text,job,failed=false) {
    receipt.hidden=false;
    receipt.className=failed?"warning":"notice";
    receipt.replaceChildren(document.createTextNode(text+" "));
    if (job) {
      const link=document.createElement("a");
      link.href="/jobs/"+encodeURIComponent(job);
      link.textContent="Follow job "+job+" →";
      receipt.append(link);
    }
    receipt.scrollIntoView({block:"nearest"});
  }
  function editing() {
    return sending || panel.querySelector("form :focus") ||
      [...panel.querySelectorAll("input:not([type=hidden])")].some(el=>el.value!==el.defaultValue);
  }
  async function refresh(){
    if (editing()) return false;
    const token=generation;
    const response=await fetch(list?"/api/clusters/overview":location.pathname,
      {cache:"no-store",redirect:"error",mode:"same-origin"});
    if (!response.ok && !(detail && response.status===404)) throw Error();
    const html=await response.text();
    if (editing() || token!==generation) return false;
    if (list) panel.innerHTML=html;
    else if (response.status===404) panel.innerHTML='<p class="notice">This cluster is no longer available. <a href="/clusters">Return to clusters</a></p>';
    else {
      const next=new DOMParser().parseFromString(html,"text/html").querySelector("#cluster-detail");
      if (!next) throw Error();
      panel.replaceChildren(...next.childNodes);
    }
  }
  // Keep the shared native confirmation fallback if this script fails to load.
  document.addEventListener("submit",e=>{
    if(e.target.matches("#cluster-list form[data-confirm]")) e.target.dataset.reviewed="true";
  },true);
  window.watchReport("clusters",refresh,document.getElementById("pane-list"));
  document.addEventListener("submit",async event=>{
    const form=event.target;
    if (form.closest("#operation-confirm")) return;
    if (event.defaultPrevented || !form.matches('.build-form, #cluster-list form, #cluster-detail form')) return;
    event.preventDefault();
    if (sending) return;
    const data=new FormData(form);
    const path=new URL(form.action).pathname;
    const profile=data.get("profile")||path.split("/")[2];
    const label=path==="/build"?"Build "+profile:path.endsWith("/ttl")?"Update "+profile+" lifetime to "+data.get("ttl"):path.endsWith("/delete-all")?"Bulk decommission":"Delete "+profile;
    sending=true;
    generation++;
    const question=form.dataset.confirm || (path==="/build" ?
      label+" with a lifetime of "+data.get("ttl")+"? Expiry deletes the cluster and its data." : label+" from now?");
    if (!await review(label,question)) {sending=false;return;}
    const button=form.querySelector("button[type=submit],button:not([type]),button.danger");
    if (button) button.disabled=true;
    message("Submitting · "+label);
    try {
      const response=await fetch(path,{method:"POST",body:new URLSearchParams(data),
        headers:{"X-Factory-Action":"1"},redirect:"error",mode:"same-origin"});
      if (!response.ok && response.status<500) {
        const doc=new DOMParser().parseFromString(await response.text(),"text/html");
        message(doc.querySelector("p")?.textContent || "Request rejected. Review the form.",null,true);
        return;
      }
      if (response.status!==202) throw Error();
      const result=await response.json();
      message(label+" · "+result.message,result.job);
      if (form.elements.confirm) form.elements.confirm.value="";
      if (form.elements.ttl && detail) form.elements.ttl.defaultValue=form.elements.ttl.value;
      if (button) button.blur();
    } catch {
      message("Submission unconfirmed. Check Operations before trying again.",null,true);
      return;
    } finally {
      sending=false;
      if (button) button.disabled=false;
    }
    if (list && !list.closest("[hidden]")) refresh().catch(()=>{});
  });
})();
