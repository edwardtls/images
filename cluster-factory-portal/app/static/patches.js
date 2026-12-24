const field = document.getElementById("host-search");
field?.addEventListener("input", () => {
  for (const row of document.querySelectorAll("#fleet tbody tr")) {
    row.hidden = !row.textContent.toLowerCase().includes(field.value.trim().toLowerCase());
  }
});
function updateTimes() {
  for (const el of document.querySelectorAll(".patches time")) {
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
}
updateTimes();
setInterval(updateTimes, 30000);
setInterval(() => {
  if (!document.hidden && !document.querySelector(".patches details[open]") &&
      !field?.value && !document.querySelector(".patches input[name=reason]") &&
      !document.activeElement?.closest("form")) location.reload();
}, 60000);
