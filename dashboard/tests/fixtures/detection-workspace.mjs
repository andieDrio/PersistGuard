// Synthetic alert snapshots and a shared indicator catalog; no provider calls.
import { isIP } from 'node:net';
import { domainToASCII } from 'node:url';
export const alertID = '284cae73-3775-454b-90a8-a30ccf05e1f2';
export const suppressedScanID = '5b746050-eb06-414b-8cd0-2ab6bfda1b63';
export function createDetectionFixtures(endpoint, findings, sourceScan) {
  const scopes = new Map();
  function state(scope, home = true) {
    if (!scopes.has(scope)) scopes.set(scope, { entries: [], policy: { enabled: true, cooldown_hours: 24, revision: 1 }, observations: home ? Array.from({length:26}, (_,index) => ({
      scan_job_id: index === 0 ? suppressedScanID : `00000000-0000-4000-8000-${String(index).padStart(12,'0')}`,
      evaluated_at: new Date(Date.parse('2026-11-28T18:30:00Z') - index * 60000).toISOString(), finding_count: findings.length,
      evidence: {findings:structuredClone(findings),scan_status:'partial',rules:[{id:'f82ee004-ea52-4b49-8e77-badfdbbeb6be',version:7,name:'Suppressed fixture rule'}]},
    })) : [], alerts: home ? [{ id: alertID, alert_id: 'AID-01', scan_job_id: sourceScan.id, endpoint_id: endpoint.id,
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
    if(pathname==='/api/alerts/endpoints') {
      const query=(params.get('query')||'').toLowerCase();
      const candidates=[{id:endpoint.id,hostname:endpoint.hostname,ip_addresses:['192.0.2.10'],mac_addresses:['AA:BB:CC:DD:EE:FF'],os_family:'windows'}];
      return respond(200,{endpoints:candidates.filter(row=>[row.hostname,...row.ip_addresses,...row.mac_addresses].some(value=>value.toLowerCase().includes(query))).slice(0,8)});
    }
    if(pathname==='/api/alerts/suppression-settings') {
      if(request.method==='PATCH') {
        if(role!=='admin')return respond(403,{detail:'Access denied'});
        const body=await readJSON(request);
        if(!Number.isInteger(body?.cooldown_hours)||body.cooldown_hours<1||body.cooldown_hours>72||typeof body.enabled!=='boolean')return respond(422,{detail:'Invalid suppression settings'});
        if(body.revision!==value.policy.revision)return respond(409,{detail:'Settings changed. Refresh before updating.'});
        value.policy={enabled:body.enabled,cooldown_hours:body.cooldown_hours,revision:value.policy.revision+1};
      }
      return respond(200,{...value.policy,can_manage:role==='admin'});
    }
    const history=/^\/api\/alerts\/([^/]+)\/suppressed$/.exec(pathname);
    if(history) {
      if(!value.alerts.some(row=>row.id===history[1]))return respond(404,{detail:'Alert not found'});
      const offset=Number(params.get('offset')||0);
      return respond(200,{total:value.observations.length,page_size:25,observations:value.observations.slice(offset,offset+25)});
    }
    if(pathname==='/api/alerts') {
      const rows=value.alerts.filter(row=>(!params.get('alert_id')||row.alert_id===params.get('alert_id'))&&(!params.get('status')||row.status===params.get('status'))&&(!params.get('severity')||row.severity===params.get('severity'))&&row.hostname.toLowerCase().includes((params.get('query')||'').toLowerCase()));
      const offset=Number(params.get('offset')||0);
      return respond(200,{suppressed_total:value.observations.length,alerts:rows.slice(offset,offset+25).map(({evidence,...row})=>({...row,suppressed_count:value.observations.length})),counts:counts(value.alerts),total:rows.length,page_size:25,can_manage,last_evaluated_at:sourceScan.created_at});
    }
    const alert=/^\/api\/alerts\/([^/]+)$/.exec(pathname);
    if(alert) {
      const row=value.alerts.find(row=>row.id===alert[1]);if(!row)return respond(404,{detail:'Alert not found'});
      if(request.method==='PATCH') { if(!can_manage)return respond(403,{detail:'Access denied'});const body=await readJSON(request);if(body.revision!==row.revision)return respond(409,{detail:'Alert changed. Refresh before updating its status.'});if(body.status==='resolved'&&String(body.comment||'').trim().length<3)return respond(422,{detail:'A resolution comment is required.'});row.status=body.status;row.revision++;if(body.status==='resolved'){row.resolution_comment=body.comment.trim();row.resolved_by=`fixture-${role}`;row.resolved_by_name=`${role}@example.test`;row.resolved_at=new Date().toISOString();}else{row.resolution_comment=null;row.resolved_by=null;row.resolved_by_name=null;row.resolved_at=null;} }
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
