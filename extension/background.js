importScripts("analyzer.js");

// Warn before a top-level page loads. Only http/https pages are checked, and nothing is sent anywhere.
chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || !/^https?:/i.test(d.url)) return;
  const res = analyseUrl(d.url);
  if (!res.warn) return;
  const { allowed = [] } = await chrome.storage.local.get("allowed");
  if (allowed.includes(res.host)) return;
  const page = chrome.runtime.getURL("warning.html") + "?u=" + encodeURIComponent(d.url) + "&r=" + encodeURIComponent(JSON.stringify(res.reasons));
  chrome.tabs.update(d.tabId, { url: page });
});
