(()=>{
  const cert=!!document.querySelector(".pki");
  const selector=cert?".pki":".versions";
  let current=document.querySelector(selector);
  if (!current) return;
  const editing=()=>current.querySelector("details[open],input:focus,select:focus") ||
    (!cert && [...current.querySelectorAll("input,select")].some(el=>{
      if(el.tagName==="SELECT") return [...el.options].some(o=>o.selected!==o.defaultSelected);
      return el.type==="checkbox"?el.checked!==el.defaultChecked:el.value!==el.defaultValue;
    }));
  window.watchReport(cert?"certificates":"software",async()=>{
    if (editing()) return false;
    const response=await fetch(location.href,{cache:"no-store",redirect:"error",mode:"same-origin"});
    if (!response.ok) throw Error();
    const next=new DOMParser().parseFromString(await response.text(),"text/html").querySelector(selector);
    if (!next) throw Error();
    if (editing()) return false;
    if (cert) {
      for (const el of current.querySelectorAll(".pki-tools input,.pki-tools select")) {
        const replacement=next.querySelector("#"+el.id);
        if (!replacement) continue;
        replacement.value=el.value;
        if (replacement.selectedIndex===-1) replacement.selectedIndex=0;
      }
    }
    current.replaceWith(next);
    current=next;
    if (cert) window.initCertificates();
  });
})();
