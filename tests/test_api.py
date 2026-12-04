import os
from fastapi.testclient import TestClient
from voiceguard.main import app

client = TestClient(app)


def test_health():
    response = client.get('/health')
    assert response.status_code == 200
    assert response.json()['status'] == 'ok'


def test_audit_endpoint():
    payload = {"call_id":"API-TEST-1","tenant_id":"api-test","events":[
        {"event_id":"a1","sequence_no":1,"event_type":"agent_message","speaker":"agent","text":"Your account balance is INR 1000"}]}
    response = client.post('/api/v1/audits', json=payload)
    assert response.status_code == 200
    assert response.json()['status'] == 'VIOLATION'
    assert client.get('/api/v1/audits/API-TEST-1?tenant_id=api-test').status_code == 200


def test_tenant_isolation_on_read():
    response = client.get('/api/v1/audits/API-TEST-1?tenant_id=someone-else')
    assert response.status_code == 404


def test_concurrent_store_writes_are_consistent(tmp_path):
    from concurrent.futures import ThreadPoolExecutor
    from voiceguard.store import AuditStore
    from voiceguard.models import AuditRequest, ConversationEvent
    from voiceguard.engine import audit
    store = AuditStore(str(tmp_path / 'parallel.db'))
    def write(i):
        req = AuditRequest(call_id=f'PAR-{i}', tenant_id='parallel', events=[
            ConversationEvent(event_id=f'e-{i}', sequence_no=1, event_type='agent_message', text='Hello')])
        store.save(audit(req))
    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(write, range(40)))
    assert len(store.list('parallel', 100)) == 40


def test_dashboard_is_served():
    response = client.get('/')
    assert response.status_code == 200
    assert 'VOICEGUARD' in response.text


def test_dashboard_assets_are_served():
    response = client.get('/static/app.js')
    assert response.status_code == 200
    assert 'demo/seed' in response.text


def test_fresh_startup_seeds_demo_calls_once():
    from voiceguard.main import seed_initial_demo_data, store
    # The shared local test DB may already contain demo calls; verify idempotent startup.
    first = seed_initial_demo_data()
    second = seed_initial_demo_data()
    assert second == 0
    assert store.summary('demo')['total_calls'] >= 5


def test_application_lifespan_starts_with_demo_workspace():
    with TestClient(app) as live_client:
        response = live_client.get('/api/v1/metrics?tenant_id=demo')
        assert response.status_code == 200
        assert response.json()['total_calls'] >= 5
