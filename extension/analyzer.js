// Same pattern rules as the ExposureX URL checker. Pure function, no network access.
function analyseUrl(url) {
  const u = url.trim();
  let host = "";
  try { host = new URL(/:\/\//.test(u) ? u : "http://" + u).hostname.toLowerCase(); } catch (e) {}
  const r = [];
  let strong = false; // patterns that justify a warning on their own
  if (!u.toLowerCase().startsWith("https://")) r.push("Not using HTTPS");
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { r.push("Host is a raw IP address"); strong = true; }
  if (u.split("//").pop().split("/")[0].includes("@")) { r.push("Contains '@' which can hide the real destination"); strong = true; }
  if ((host.match(/\./g) || []).length >= 4) r.push("Unusually many subdomains");
  if (host.startsWith("xn--") || host.includes(".xn--")) { r.push("Punycode domain (possible look-alike characters)"); strong = true; }
  if ((host.match(/-/g) || []).length >= 3) r.push("Many hyphens in domain");
  if (u.length > 100) r.push("Very long URL");
  if (["login", "verify", "secure", "update", "account", "bank", "upi"].some(w => host.includes(w)) && (host.match(/\./g) || []).length >= 2) r.push("Sensitive keyword used in a subdomain");
  if (["zip", "mov", "tk", "xyz", "top", "click"].includes(host.split(".").pop())) r.push("TLD often abused in scams");
  return { host, reasons: r, warn: strong || r.length >= 2 };
}
if (typeof module !== "undefined") module.exports = { analyseUrl };
