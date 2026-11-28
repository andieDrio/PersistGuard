// Synthetic alert snapshots and a shared indicator catalog; no provider calls.
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
export const alertID = '284cae73-3775-454b-90a8-a30ccf05e1f2';
export function createDetectionFixtures(endpoint, findings, sourceScan) {
  const scopes = new Map();
  function state(scope, home = true) {
    if (!scopes.has(scope)) scopes.set(scope, { entries: [], alerts: home ? [{ id: alertID, scan_job_id: sourceScan.id, endpoint_id: endpoint.id,
      hostname: endpoint.hostname, severity: 'high', score: 70, finding_count: findings.length, status: 'new', revision: 1,
      detected_at: sourceScan.created_at, created_at: sourceScan.created_at,
      evidence: { findings, rules: [{id:'f82ee004-ea52-4b49-8e77-badfdbbeb6be',version:2,name:'Fixture published rule'}], scan_status:'partial' } }] : [] });
    return scopes.get(scope);
  }
  function infer(raw) {
    const value = String(raw ?? '').trim();
    if (value.length > 2048 || /\s/.test(value)) throw Error('Enter a valid entity.');
    if (/^https?:\/\//i.test(value)) { const url = new URL(value); if (url.username || url.password) throw Error('Invalid URL'); return {kind:'url',value:url.href}; }
    if (/^[a-f0-9]{64}$/i.test(value)) return {kind:'sha256',value:value.toLowerCase()};
    if (isIP(value)) return {kind:'ip',value:value.toLowerCase()};
    const domain = domainToASCII(value).toLowerCase().replace(/\.$/,'');
    if (/^[0-9.]+$/.test(value) || !domain.includes('.') || domain.length>253 || !domain.split('.').every(label=>/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))) throw Error('Enter an IP address, domain, HTTP(S) URL, or 64-character SHA-256 hash.');
    return {kind:'domain',value:domain};
  }
  const counts = rows => Object.fromEntries(['new','in_progress','resolved'].map(status=>[status,rows.filter(row=>row.status===status).length]));
  function snapshot(scope,home=true) { const value=state(scope,home); return {alert_counts:counts(value.alerts),indicator_count:value.entries.length}; }
  async function handle(request,pathname,params,scope,role,home,send,readJSON) {
    const value=state(scope,home), can_manage=role!=='viewer';
    const respond=(status,data)=>{send(status,data);return true;};
    if(pathname==='/api/alerts') {
      const rows=value.alerts.filter(row=>(!params.get('status')||row.status===params.get('status'))&&(!params.get('severity')||row.severity===params.get('severity'))&&row.hostname.toLowerCase().includes((params.get('query')||'').toLowerCase()));
      const offset=Number(params.get('offset')||0);
      return respond(200,{alerts:rows.slice(offset,offset+25).map(({evidence,...row})=>row),counts:counts(value.alerts),total:rows.length,page_size:25,can_manage,last_evaluated_at:sourceScan.created_at});
    }
    const alert=/^\/api\/alerts\/([^/]+)$/.exec(pathname);
    if(alert) {
      const row=value.alerts.find(row=>row.id===alert[1]);if(!row)return respond(404,{detail:'Alert not found'});
      if(request.method==='PATCH') { if(!can_manage)return respond(403,{detail:'Access denied'});const body=await readJSON(request);if(body.revision!==row.revision)return respond(409,{detail:'Alert changed. Refresh before updating its status.'});row.status=body.status;row.revision++; }
      return respond(200,{...row,can_manage});
    }
    if(pathname==='/api/iocs/infer') { try{return respond(200,infer((await readJSON(request)).value));}catch(error){return respond(422,{detail:error.message});} }
    const blocklist=pathname.startsWith('/api/blocklist'), base=blocklist?'/api/blocklist':'/api/iocs';
    if(pathname!==base && !pathname.startsWith(base+'/'))return false;
    if(pathname===base&&request.method==='GET') { const query=(params.get('query')||'').toLowerCase();const rows=value.entries.filter(row=>(!blocklist||row.is_blocklisted)&&`${row.value} ${row.comment}`.toLowerCase().includes(query));const offset=Number(params.get('offset')||0);return respond(200,{entries:rows.slice(offset,offset+50),total:rows.length,page_size:50,can_manage}); }
    if(!can_manage)return respond(403,{detail:'Access denied'});
    const body=await readJSON(request);
    if(request.method==='POST') {
      let inferred;try{inferred=infer(body.value);}catch(error){return respond(422,{detail:error.message});}
      let row=value.entries.find(row=>row.kind===inferred.kind&&row.value===inferred.value);
      if(row&&!blocklist)return respond(409,{detail:'IOC already exists. Open its Edit action instead.'});
      if(!row){row={id:crypto.randomUUID(),...inferred,comment:body.comment||'',severity:body.severity||'medium',is_blocklisted:blocklist||Boolean(body.is_blocklisted),revision:1,created_at:new Date().toISOString(),updated_at:new Date().toISOString()};value.entries.push(row);}
      else {row.is_blocklisted=true;row.revision++;}
      return respond(blocklist?200:201,row);
    }
    const row=value.entries.find(row=>row.id===pathname.slice(base.length+1));if(!row)return respond(404,{detail:'Indicator not found'});
    if(body.revision!==row.revision)return respond(409,{detail:'IOC changed. Close the modal and refresh before editing again.'});
    if(request.method==='DELETE'){if(blocklist){row.is_blocklisted=false;row.revision++;}else value.entries.splice(value.entries.indexOf(row),1);return respond(200,{deleted:!blocklist,removed:blocklist,ioc_retained:blocklist});}
    if(request.method==='PATCH'){let inferred;try{inferred=infer(body.value);}catch(error){return respond(422,{detail:error.message});}Object.assign(row,inferred,{comment:body.comment,severity:body.severity,is_blocklisted:body.is_blocklisted,revision:row.revision+1,updated_at:new Date().toISOString()});return respond(200,row);}
    return respond(405,{detail:'Method not allowed'});
  }
  return {handle,snapshot};
}
