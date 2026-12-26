// Passive-only metadata collection. Never reads page bodies, form values, cookies, headers or query strings.
function templatePath(path) {
  const keep = new Set(["api","users","user","account","accounts","products","product","items","item","search","login","logout","settings","dashboard","home","about","help","static","assets","images","docs","health","status","posts","post","comments","orders","order","cart","checkout"]);
  return "/" + path.split("/").filter(Boolean).slice(0,20).map(s => {
    if (keep.has(s.toLowerCase())) return s.toLowerCase();
    if (/^[a-z0-9_-]{1,20}\.[a-z0-9]{1,5}$/i.test(s)) return ":file";
    return ":segment";
  }).join("/");
}
chrome.webRequest.onCompleted.addListener(async d => {
  if (d.type !== "main_frame") return;
  try {
    const u = new URL(d.url);
    const state = await fetch("http://127.0.0.1:8765/status").then(r => r.json());
    if (!state.registered || !state.monitoring_enabled) return;
    await fetch("http://127.0.0.1:8765/observe", {
      method:"POST", headers:{"Content-Type":"application/json", "X-Research-Agent":"1"},
      body:JSON.stringify({host:u.hostname, path_template:templatePath(u.pathname), status:d.statusCode})
    });
  } catch (_) { /* Agent may be stopped; never interrupt browsing. */ }
}, {urls:["<all_urls>"]});
