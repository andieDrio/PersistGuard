import os
import unittest
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from uuid import UUID

from fastapi.testclient import TestClient
from persistguard.alerts import process_alerts
from persistguard.api import app
from persistguard.auth import AuthenticatedUser, database_session, linked_account
from persistguard.models import (
    AlertActivityEvent,
    AlertEvaluation,
    AuditEvent,
    DetectionAlert,
    DetectionRule,
    Endpoint,
    Indicator,
    Organization,
    PublishedDetectionRule,
    ScanJob,
    TenantGroup,
    User,
)
from sqlalchemy import create_engine, delete, func, select
from sqlalchemy.orm import Session
from test_startup_folders import SHORTCUT, entry, report


@unittest.skipUnless(os.environ.get('PERSISTGUARD_TEST_DATABASE_URL'),'Requires migrated PostgreSQL')
class AlertCatalogTests(unittest.TestCase):
    def setUp(self):
        self.engine=create_engine(os.environ['PERSISTGUARD_TEST_DATABASE_URL'])
        self.addCleanup(self.engine.dispose)
        with Session(self.engine) as session:
            orgs=[Organization(name='Alert test '+str(index)) for index in range(2)]
            users=[User(organization=orgs[index],email='admin@example.test',role='admin') for index in range(2)]
            assignee=User(organization=orgs[0],email='analyst@example.test',role='analyst')
            devices=[Endpoint(organization=orgs[index],hostname='Alert device '+str(index),os_family='windows',status='approved',ip_addresses=['192.0.2.1'] if index == 0 else [],mac_addresses=['aa:bb:cc:dd:ee:ff'] if index == 0 else []) for index in range(2)]
            session.add_all(users+devices+[assignee]);session.flush()
            group=TenantGroup(organization_id=orgs[0].id,name='Incident Response')
            session.add(group);session.flush();devices[0].group_id=group.id
            self.group_name=group.name
            self.orgs=[org.id for org in orgs]
            self.users=[user.id for user in users]
            self.assignee=assignee.id
            now=datetime.now(timezone.utc)
            jobs=[ScanJob(organization_id=orgs[index].id,endpoint_id=devices[index].id,requested_by=users[index].id,
                scan_type='persistence_full_scan',status='partial' if index==0 else 'completed',finished_at=now,
                result=report([entry(shortcut=SHORTCUT)])) for index in range(2)]
            session.add_all(jobs);session.flush()
            clean=ScanJob(organization_id=orgs[0].id,endpoint_id=devices[0].id,requested_by=users[0].id,
                scan_type='persistence_full_scan',status='completed',finished_at=now,result=report([]))
            session.add(clean);session.flush();self.jobs=[job.id for job in jobs];self.clean=clean.id
            rule=DetectionRule(organization_id=orgs[0].id,name='Published path signal',source='startup_folders',field='path',pattern='fixture.lnk',score=50,
                enabled=True,published_version=1)
            session.add(rule);session.flush();self.rule_id=rule.id
            session.add(PublishedDetectionRule(rule_id=rule.id,version=1,name=rule.name,source=rule.source,field=rule.field,pattern=rule.pattern,score=rule.score))
            session.commit()
        self.addCleanup(self.cleanup_records)
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'admin',True)
        def database():
            with Session(self.engine) as session:
                yield session
        original=app.dependency_overrides.copy()
        self.addCleanup(lambda:(app.dependency_overrides.clear(),app.dependency_overrides.update(original)))
        app.dependency_overrides.update({database_session:database,linked_account:lambda:self.actor})
        self.client=TestClient(app);self.addCleanup(self.client.close)

    def cleanup_records(self):
        with Session(self.engine) as session,session.begin():
            for model in (AlertActivityEvent,DetectionAlert,AlertEvaluation,ScanJob,Indicator):
                session.execute(delete(model).where(model.organization_id.in_(self.orgs)))
            session.execute(delete(PublishedDetectionRule).where(PublishedDetectionRule.rule_id==self.rule_id))
            for model in (DetectionRule,Endpoint,User,AuditEvent):
                session.execute(delete(model).where(model.organization_id.in_(self.orgs)))
            session.execute(delete(Organization).where(Organization.id.in_(self.orgs)))

    def test_worker_is_automatic_concurrent_idempotent_and_retains_rule_evidence(self):
        self.assertEqual(self.client.get('/api/alerts').json()['total'],0)
        with ThreadPoolExecutor(max_workers=2) as pool:
            list(pool.map(lambda _:process_alerts(self.engine),range(2)))
        process_alerts(self.engine)
        with Session(self.engine) as session:
            self.assertEqual(session.scalar(select(func.count()).select_from(AlertEvaluation).where(AlertEvaluation.organization_id.in_(self.orgs))),3)
            self.assertEqual(session.scalar(select(func.count()).select_from(DetectionAlert).where(DetectionAlert.organization_id.in_(self.orgs))),2)
            self.assertEqual(session.get(AlertEvaluation,self.clean).finding_count,0)
            session.get(DetectionRule,self.rule_id).enabled=False;session.commit()
        listing=self.client.get('/api/alerts').json()
        self.assertEqual(listing['total'],1)
        self.assertEqual(listing['alerts'][0]['group_name'],self.group_name)
        detail=self.client.get('/api/alerts/'+listing['alerts'][0]['id']).json()
        self.assertEqual(detail['evidence']['scan_status'],'partial')
        self.assertEqual(detail['endpoint']['hostname'],'Alert device 0')
        self.assertEqual(detail['endpoint']['os_family'],'windows')
        self.assertEqual(detail['endpoint']['group_name'],self.group_name)
        self.assertEqual(detail['evidence']['rules'][0]['version'],1)
        self.assertIn('Rule: Published path signal',detail['evidence']['findings'][0]['reasons'])
        process_alerts(self.engine)
        self.assertEqual(self.client.get('/api/alerts/'+detail['id']).json()['evidence'],detail['evidence'])
        self.assertEqual(self.client.post('/api/alerts',json={'title':'Manual'}).status_code,405)

    def test_suppression_policy_roles_and_revision(self):
        path='/api/alerts/suppression-settings'
        self.assertEqual(self.client.get(path).json()['cooldown_hours'],24)
        body={'enabled':False,'cooldown_hours':12,'revision':1}
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'analyst',True)
        self.assertEqual(self.client.patch(path,json=body).status_code,403)
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'admin',True)
        self.assertEqual(self.client.patch(path,json=body).status_code,200)
        self.assertEqual(self.client.patch(path,json=body).status_code,409)
        self.actor=AuthenticatedUser('test',self.users[1],self.orgs[1],'admin',True)
        self.assertEqual(self.client.get(path).json()['cooldown_hours'],24)

    def test_resolved_alert_requires_comment_and_records_authenticated_resolver(self):
        process_alerts(self.engine)
        alert=self.client.get('/api/alerts').json()['alerts'][0]
        path='/api/alerts/'+alert['id']
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'analyst',True)
        missing=self.client.patch(path,json={'revision':1,'status':'resolved'})
        self.assertEqual(missing.status_code,422)
        whitespace=self.client.patch(path,json={'revision':1,'status':'resolved','comment':'   '})
        self.assertEqual(whitespace.status_code,422)
        changed=self.client.patch(path,json={'revision':1,'status':'resolved','comment':'  Verified persistence entry removed and endpoint rescanned.  '})
        self.assertEqual(changed.status_code,200,changed.text)
        self.assertEqual(changed.json()['resolution_comment'],'Verified persistence entry removed and endpoint rescanned.')
        self.assertEqual(changed.json()['resolved_by'],str(self.users[0]))
        self.assertEqual(changed.json()['resolved_by_name'],'admin@example.test')
        self.assertIsNotNone(changed.json()['resolved_at'])
        reopened=self.client.patch(path,json={'revision':2,'status':'in_progress'})
        self.assertEqual(reopened.status_code,200,reopened.text)
        self.assertIsNone(reopened.json()['resolution_comment'])
        self.assertIsNone(reopened.json()['resolved_by'])
        self.assertIsNone(reopened.json()['resolved_at'])

    def test_alert_search_matches_partial_hostname_ip_and_mac(self):
        process_alerts(self.engine)
        for query in ('Alert device','192.0.2.1','aa:bb:cc'):
            response=self.client.get('/api/alerts',params={'query':query})
            self.assertEqual(response.status_code,200)
            self.assertGreaterEqual(response.json()['total'],1)
        suggestions=self.client.get('/api/alerts/endpoints',params={'query':'AA:BB'})
        self.assertEqual(suggestions.status_code,200)
        self.assertEqual(len(suggestions.json()['endpoints']),1)
        self.assertEqual(suggestions.json()['endpoints'][0]['hostname'],'Alert device 0')
        self.assertEqual(self.client.get('/api/alerts/endpoints',params={'query':'Alert device 1'}).json()['endpoints'],[])

    def test_alert_ids_are_sequential_filterable_and_tenant_scoped(self):
        process_alerts(self.engine)
        with Session(self.engine) as session:
            source = session.get(ScanJob, self.jobs[0])
            later = ScanJob(
                organization_id=self.orgs[0],
                endpoint_id=source.endpoint_id,
                requested_by=self.users[0],
                scan_type='persistence_full_scan',
                status='completed',
                finished_at=source.finished_at + timedelta(seconds=1),
                result=report([entry(shortcut=SHORTCUT)]),
            )
            session.add(later)
            session.commit()
        process_alerts(self.engine)

        listing = self.client.get('/api/alerts').json()
        self.assertEqual(listing['total'], 2)
        self.assertEqual([row['alert_id'] for row in listing['alerts']], ['AID-02', 'AID-01'])
        first = self.client.get('/api/alerts', params={'alert_id': 'AID-01'}).json()
        self.assertEqual(first['total'], 1)
        self.assertEqual(first['alerts'][0]['alert_id'], 'AID-01')

        self.actor = AuthenticatedUser('test', self.users[1], self.orgs[1], 'admin', True)
        other_tenant = self.client.get('/api/alerts', params={'alert_id': 'AID-01'}).json()
        self.assertEqual(other_tenant['total'], 1)
        self.assertEqual(other_tenant['alerts'][0]['hostname'], 'Alert device 1')


    def test_alert_assignees_are_tenant_scoped_and_assignment_is_audited(self):
        process_alerts(self.engine)
        alert = self.client.get('/api/alerts').json()['alerts'][0]
        self.assertEqual(alert['attack_techniques'], ['T1547.001'])

        options = self.client.get('/api/alerts/assignees')
        self.assertEqual(options.status_code, 200, options.text)
        self.assertEqual(options.json()['current_user_id'], str(self.users[0]))
        user_ids = {row['id'] for row in options.json()['users']}
        self.assertIn(str(self.users[0]), user_ids)
        self.assertIn(str(self.assignee), user_ids)
        self.assertNotIn(str(self.users[1]), user_ids)

        path = f"/api/alerts/{alert['id']}/assignee"
        assigned = self.client.patch(path, json={'revision': alert['revision'], 'assignee_id': str(self.assignee)})
        self.assertEqual(assigned.status_code, 200, assigned.text)
        self.assertEqual(assigned.json()['assigned_to_id'], str(self.assignee))
        self.assertEqual(assigned.json()['revision'], alert['revision'] + 1)
        stale = self.client.patch(path, json={'revision': alert['revision'], 'assignee_id': str(self.assignee)})
        self.assertEqual(stale.status_code, 409)

        detail = self.client.get(f"/api/alerts/{alert['id']}").json()
        self.assertEqual(detail['assignee_name'], 'analyst@example.test')
        assigned_event = next(item for item in detail['timeline'] if item['event_type'] == 'assigned')
        self.assertEqual(assigned_event['assignee_name'], 'analyst@example.test')

        foreign = self.client.patch(path, json={'revision': assigned.json()['revision'], 'assignee_id': str(self.users[1])})
        self.assertEqual(foreign.status_code, 404)

        self.actor = AuthenticatedUser('test', self.users[0], self.orgs[0], 'viewer', True)
        denied = self.client.patch(path, json={'revision': assigned.json()['revision'], 'assignee_id': None})
        self.assertEqual(denied.status_code, 403)


    def test_alert_triage_permissions_tenant_ownership_and_revisions(self):
        process_alerts(self.engine)
        alert=self.client.get('/api/alerts').json()['alerts'][0]
        path='/api/alerts/'+alert['id']
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'viewer',True)
        self.assertEqual(self.client.patch(path,json={'revision':1,'status':'resolved'}).status_code,403)
        self.assertEqual(self.client.get(path).status_code,200)
        self.actor=AuthenticatedUser('test',self.users[1],self.orgs[1],'admin',True)
        self.assertEqual(self.client.get(path).status_code,404)
        self.assertEqual(self.client.patch(path,json={'revision':1,'status':'resolved'}).status_code,404)
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'analyst',True)
        changed=self.client.patch(path,json={'revision':1,'status':'resolved','comment':'Analyst confirmed remediation.'})
        self.assertEqual(changed.status_code,200,changed.text)
        self.assertEqual(self.client.patch(path,json={'revision':1,'status':'new'}).status_code,409)
        process_alerts(self.engine)
        self.assertEqual(self.client.get(path).json()['status'],'resolved')

    def test_inferred_modal_catalog_crud_metadata_boundaries_and_saved_alerts(self):
        client=self.client
        for value,kind in [('2001:db8::1','ip'),('127.0.0.1','ip'),(' HOST.EXAMPLE.TEST. ','domain'),('https://example.test/x','url'),('AB'*32,'sha256')]:
            inferred=client.post('/api/iocs/infer',json={'value':value})
            self.assertEqual(inferred.status_code,200,inferred.text);self.assertEqual(inferred.json()['kind'],kind)
        for value in ('999.999.999.999','a'*32,'bad value','file:///C:/fixture','nodot'):
            self.assertEqual(client.post('/api/iocs/infer',json={'value':value}).status_code,422)
        body={'value':'BLOCKED.EXAMPLE.TEST','comment':'Investigate <img src=x>','severity':'high','is_blocklisted':True}
        row=client.post('/api/iocs',json=body).json();path='/api/iocs/'+row['id']
        self.assertEqual(row['kind'],'domain');self.assertEqual(row['value'],'blocked.example.test')
        self.assertEqual(client.get('/api/blocklist').json()['entries'][0]['comment'],body['comment'])
        self.assertEqual(client.post('/api/iocs',json=body).status_code,409)
        self.assertEqual(client.post('/api/iocs',json={**body,'kind':'ip'}).status_code,422)
        changed=client.patch(path,json={**body,'value':'changed.example.test','revision':row['revision'],'severity':'low'})
        self.assertEqual(changed.status_code,200,changed.text)
        self.assertEqual(client.patch(path,json={**body,'revision':row['revision']}).status_code,409)
        row=changed.json()
        self.actor=AuthenticatedUser('test',self.users[1],self.orgs[1],'admin',True)
        self.assertEqual(client.patch(path,json={**body,'revision':row['revision']}).status_code,404)
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'viewer',True)
        self.assertEqual(client.request('DELETE',path,json={'revision':row['revision']}).status_code,403)
        self.actor=AuthenticatedUser('test',self.users[0],self.orgs[0],'admin',True)
        process_alerts(self.engine)
        alert=client.get('/api/alerts').json()['alerts'][0]
        evidence=client.get('/api/alerts/'+alert['id']).json()['evidence']
        self.assertEqual(client.request('DELETE','/api/blocklist/'+row['id'],json={'revision':row['revision']}).status_code,200)
        self.assertEqual(client.get('/api/iocs').json()['total'],1)
        row=client.get('/api/iocs').json()['entries'][0]
        self.assertEqual(client.request('DELETE',path,json={'revision':row['revision']}).status_code,200)
        self.assertEqual(client.get('/api/iocs').json()['total'],0)
        self.assertEqual(client.get('/api/alerts/'+alert['id']).json()['evidence'],evidence)
