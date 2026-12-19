// Build a read-only copy of the dashboard. The offline entry has no network API.
import {build} from 'vite'
import fs from 'node:fs'
const data = JSON.parse(fs.readFileSync('demo.json','utf8'))
function offline(path,body) {
  if(body) throw Error("Read-only demo")
  const [route,query]=path.split('?')
  const rows=DATA['ai/windows-replay'].alerts
  if(route==='analytics'){
    const end=Math.floor(Date.parse(rows.at(-1).timestamp)/900000)+2
    const trend=Array.from({length:97},(_,i)=>{
      const t=(end-96+i)*900000
      return [new Date(t).toISOString(),rows.filter(r=>Date.parse(r.timestamp)>=t && Date.parse(r.timestamp)<t+900000).length]
    })
    return {data:{trend,hosts:[['LAB',9]],techniques:[['T1531',8],['T1110',1]],tactics:[['Impact',8],['Credential Access',1]],groups:[['authentication_failed',9]]}}
  }
  if(route!=='alerts')return {data:DATA[route]}
  const {limit,offset,q,day,...filters}=Object.fromEntries(new URLSearchParams(query))
  const hits=rows.filter(r=>(!day||r.timestamp.startsWith(day))&&(!q||JSON.stringify(r).toLowerCase().includes(q.toLowerCase()))&&Object.entries(filters).every(([k,v])=>String(k.startsWith('technique')?r.techniques:r[k])===v)).reverse()
  return {data:hits.slice(+offset||0,(+offset||0)+Number(limit)),total:hits.length,partial:false}
}
const report=`function Analysis({a}){
return <section><h2>Saved AI assessment · Analyst summary</h2>
{a.id===windowsDemo.id ? <><p><strong style={{color:"#ffad60"}}>High priority · Possible credential guessing</strong></p>
<p>Nine failures in 5.23 seconds, one simulated source and one account. A service retrying an outdated password could produce a similar pattern.</p>
<p>Check the failure codes and account type. Compare the source with expected clients. Look for a subsequent 4624, lockout or MFA activity before escalating.</p>
<p>No successful logon appears in this sample. Compromise remains unconfirmed.</p></> : <p>Select Review Windows replay for the saved assessment. New requests are disabled offline.</p>}</section>}`
const result=await build({build:{write:false,cssCodeSplit:false,assetsInlineLimit:1000000},plugins:[{
  name:'offline',enforce:'pre',transform(code,id){
    if(!id.endsWith('/src.jsx'))return
    return code.replace(/async function api\(path, body\) \{[\s\S]*?\n\}/,()=> 'const DATA='+JSON.stringify(data)+';async '+offline.toString().replace('function offline','function api'))
    .replace(/function Analysis\([\s\S]*?\n\}/,()=>report)
    .replace('pinned || demo','pinned || windowsDemo')
    .replace('<h2>Failed-login clusters',`<h2>Separate lab controls</h2>
      <p>Windows {DATA.archive} · Successful logon decoded in the archive without an alert.</p>
      {DATA.controls.map(c=><article key={c.id}><b>{c.event_id || 'File integrity'} · {c.description}</b>
      <p>Rule {c.rule_id} · Level {c.level} · {c.techniques.join(', ')}</p></article>)}
      <h2>Failed-login clusters`)
    .replace('DB offline','Read only').replaceAll('24h live','replay')
    .replaceAll('Live window','Replay window').replace('[auto, poll] = useState(true)','[auto, poll] = useState(false)')
  }
}]})
const js=result.output.find(f=>f.type==='chunk').code
const css=result.output.find(f=>f.fileName.endsWith('.css')).source
if(js.includes('/api/')||!js.includes('Saved AI assessment')) throw Error('Check the portfolio entry')
fs.mkdirSync('../docs',{recursive:true})
fs.writeFileSync('../docs/Sentinel.html',`<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; font-src data:; img-src data:"><title>Sentinel · Offline investigation</title><style>${css}a[href^="/"],.auto{display:none!important}</style><body style="margin:0;background:#0a0e15"><div id="root"></div><script type="module">${js.replaceAll('</script','<\\/script')}</script></body></html>`)
