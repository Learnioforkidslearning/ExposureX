const q = new URLSearchParams(location.search);
const target = q.get("u") || "";
let reasons = [];
try { reasons = JSON.parse(q.get("r") || "[]"); } catch (e) {}
document.getElementById("url").textContent = target;
const ul = document.getElementById("why");
reasons.forEach(t => { const li = document.createElement("li"); li.textContent = t; ul.appendChild(li); });

document.getElementById("back").onclick = () => {
  if (history.length > 1) history.back(); else window.close();
};
document.getElementById("go").onclick = async () => {
  try {
    const host = new URL(target).hostname.toLowerCase();
    const { allowed = [] } = await chrome.storage.local.get("allowed");
    if (!allowed.includes(host)) allowed.push(host);
    await chrome.storage.local.set({ allowed });
    location.href = target;
  } catch (e) { window.close(); }
};
