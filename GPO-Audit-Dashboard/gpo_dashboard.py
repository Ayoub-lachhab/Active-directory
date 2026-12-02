import argparse, json
from pathlib import Path
HTML = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>GPO Audit Dashboard</title>
<style>
:root{--bg:#0b1020;--p:#151f35;--line:#2a3957;--txt:#e8eefc;--muted:#91a0bd;--a:#66d9c2}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at top right,#1a2c49,#0b1020 48%);color:var(--txt);font:14px Segoe UI,Arial,sans-serif}main{max-width:1400px;margin:auto;padding:30px 20px}
h1{margin:0 0 5px;font-size:28px}.muted{color:var(--muted)}.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin:25px 0}
.card,.panel{background:linear-gradient(145deg,#17233b,#111a2c);border:1px solid var(--line);border-radius:15px;padding:18px}.metric{font-size:30px;font-weight:750;margin-top:7px}
.label{font-size:11px;letter-spacing:1px;color:var(--muted)}.toolbar{display:flex;gap:10px;flex-wrap:wrap;margin-bottom:15px}
input,select,button{background:#0b1426;color:var(--txt);border:1px solid #344665;border-radius:8px;padding:10px}input{flex:1;min-width:220px}
button{cursor:pointer;background:#203653}table{width:100%;border-collapse:collapse}th{text-align:left;color:var(--muted);font-size:11px;text-transform:uppercase;padding:12px;border-bottom:1px solid var(--line)}
td{padding:13px 12px;border-bottom:1px solid #24324c;vertical-align:top}.name{font-weight:650}.small{font-size:12px;color:var(--muted)}
.pill{display:inline-block;padding:3px 8px;border-radius:20px;background:#283752;font-size:11px}.good{color:#8de6d3;background:#153b37}.warn{color:#f5d28a;background:#493a1d}.bad{color:#ff9aaa;background:#4b2430}
.tablewrap{overflow:auto}.footer{font-size:12px;color:var(--muted);margin-top:15px}.modal{display:none;position:fixed;inset:0;background:#000c;align-items:center;justify-content:center;padding:20px}.modal.open{display:flex}.dialog{background:#142039;border:1px solid #405171;border-radius:15px;padding:22px;max-width:760px;width:100%;max-height:85vh;overflow:auto}
.detail{background:#0b1426;padding:12px;border-radius:8px;margin:8px 0;overflow-wrap:anywhere}.grid{display:grid;grid-template-columns:1fr 1fr;gap:10px}
@media(max-width:750px){.cards{grid-template-columns:repeat(2,1fr)}}@media(max-width:450px){.cards,.grid{grid-template-columns:1fr}}
</style></head><body><main><h1>GPO Audit Dashboard</h1><div class="muted" id="domain">Active Directory · Read-only inventory</div>
<div class="cards"><div class="card"><div class="label">TOTAL GPOS</div><div class="metric" id="total">0</div></div><div class="card"><div class="label">LINKED</div><div class="metric" id="linked">0</div></div><div class="card"><div class="label">UNLINKED</div><div class="metric" id="unlinked">0</div></div><div class="card"><div class="label">FULLY DISABLED</div><div class="metric" id="disabled">0</div></div></div>
<div class="panel"><div class="toolbar"><input id="q" placeholder="Search GPO, owner, GUID, WMI filter…"><select id="filter"><option value="">All GPOs</option><option value="linked">Linked</option><option value="unlinked">Unlinked</option><option value="disabled">All settings disabled</option></select><select id="sort"><option value="name">Sort by name</option><option value="date">Sort by modification</option><option value="links">Sort by links</option></select></div>
<div class="tablewrap"><table><thead><tr><th>GPO</th><th>Status</th><th>Links</th><th>Modified</th><th>Owner</th><th>WMI filter</th><th></th></tr></thead><tbody id="rows"></tbody></table></div><div class="footer" id="meta"></div></div>
<p class="footer">Inventory only. This tool does not calculate Resultant Set of Policy, evaluate security filtering/WMI queries, inspect every policy setting, verify SYSVOL replication, or audit GPO delegation ACLs.</p></main>
<div class="modal" id="modal"><div class="dialog"><button onclick="closeDetails()" style="float:right">Close</button><div id="details"></div></div></div>
<script>const D=__DATA__,G=D.Gpos||[],E=s=>String(s??"—").replace(/[&<>"']/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c])),F=v=>v?new Date(v).toLocaleString():"—",by=id=>document.getElementById(id);
by("domain").textContent=(D.Domain||"Unknown domain")+" · Generated "+F(D.GeneratedAt);
by("total").textContent=G.length;by("linked").textContent=G.filter(x=>x.LinkCount>0).length;by("unlinked").textContent=G.filter(x=>!x.LinkCount).length;by("disabled").textContent=G.filter(x=>x.GpoStatus==="AllSettingsDisabled").length;
function render(){let q=by("q").value.toLowerCase(),f=by("filter").value,s=by("sort").value,L=G.filter(x=>[x.DisplayName,x.Owner,x.Id,x.WmiFilter,x.Description].join(" ").toLowerCase().includes(q)).filter(x=>f==="linked"?x.LinkCount>0:f==="unlinked"?x.LinkCount===0:f==="disabled"?x.GpoStatus==="AllSettingsDisabled":true);
L.sort((a,b)=>s==="date"?new Date(b.ModificationTime||0)-new Date(a.ModificationTime||0):s==="links"?b.LinkCount-a.LinkCount:String(a.DisplayName).localeCompare(String(b.DisplayName)));
by("rows").innerHTML=L.map(x=>{let c=x.GpoStatus==="AllSettingsDisabled"?"bad":x.GpoStatus==="AllSettingsEnabled"?"good":"warn";return `<tr><td><b>${E(x.DisplayName)}</b><div class="small">${E(x.Id)}</div></td><td><span class="pill ${c}">${E(x.GpoStatus)}</span></td><td>${x.LinkCount} <span class="small">(${x.EnabledLinkCount} enabled)</span></td><td>${E(F(x.ModificationTime))}</td><td>${E(x.Owner)}</td><td>${E(x.WmiFilter)}</td><td><button onclick="details('${x.Id}')">Details</button></td></tr>`}).join("")||'<tr><td colspan="7">No matching GPOs</td></tr>';by("meta").textContent=`Showing ${L.length} / ${G.length} · Domain mode: ${D.DomainMode||"—"}`}
function details(id){let x=G.find(a=>a.Id===id),ls=x.Links||[];by("details").innerHTML=`<h2>${E(x.DisplayName)}</h2><div class="grid">${[["GUID",x.Id],["Status",x.GpoStatus],["Owner",x.Owner],["Created",F(x.CreationTime)],["Modified",F(x.ModificationTime)],["WMI filter",x.WmiFilter],["Description",x.Description]].map(a=>`<div class="detail"><div class="small">${E(a[0])}</div><b>${E(a[1])}</b></div>`).join("")}</div><h3>Links (${ls.length})</h3>${ls.map(l=>`<div class="detail"><b>${E(l.DisplayName||l.Target)}</b><div class="small">${E(l.Target)}</div><span class="pill ${l.Enabled?"good":"bad"}">${l.Enabled?"Enabled":"Disabled"}</span> <span class="pill">${l.Enforced?"Enforced":"Not enforced"}</span> <span class="pill">Order ${E(l.Order)}</span></div>`).join("")||"No links found."}`;by("modal").classList.add("open")}
function closeDetails(){by("modal").classList.remove("open")}
["q","filter","sort"].forEach(i=>by(i).addEventListener("input",render));by("modal").addEventListener("click",e=>{if(e.target===by("modal"))closeDetails()});render();</script></body></html>"""
def main():
 p=argparse.ArgumentParser();p.add_argument("-i","--input",default="output/gpo-inventory.json");p.add_argument("-o","--output",default="output/gpo-dashboard.html");a=p.parse_args()
 src=Path(a.input)
 if not src.exists(): raise SystemExit(f"Missing {src}. Run the PowerShell collector first.")
 data=json.loads(src.read_text(encoding="utf-8-sig"))
 html=HTML.replace("__DATA__",json.dumps(data,ensure_ascii=False).replace("</","<\\/"))
 out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True);out.write_text(html,encoding="utf-8");print("Dashboard generated:",out.resolve())
if __name__=="__main__":main()
