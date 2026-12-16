import httpx
from fastapi.testclient import TestClient

from bantis_dashboard.config import Settings
from bantis_dashboard.main import create_app
from test_dashboard import EVENT, ORIGIN, TOKEN, login


def test_archive_proxy_requires_auth_and_filters_private_fields():
    requests=[]
    def handle(request):
        requests.append(request)
        if request.url.path == '/archive/events' or request.url.path.endswith('/evidence'):
            return httpx.Response(200,json={'items':[EVENT], 'total':601, 'limit':100,
                'next_cursor':'opaque-page', 'snapshot':601, 'retention':{'exported_events':2}})
        if request.url.path == '/events':
            return httpx.Response(200,json={'items':[],'total':0,'limit':500})
        return httpx.Response(200,json={'items':[],'total':0,'limit':20,'offset':0})
    app=create_app(Settings(token=TOKEN,origin=ORIGIN,poll_seconds=300),transport=httpx.MockTransport(handle))
    with TestClient(app) as client:
        assert client.get('/api/archive/events').status_code == 401
        login(client)
        response=client.get('/api/archive/events',params={'incident_id':'fixture','cursor':'opaque-page'})
        assert response.status_code == 200
        assert response.json()['total'] == 601
        assert 'private-output' not in response.text and 'private-raw-message' not in response.text
        request=next(item for item in requests if item.url.path.endswith('/evidence'))
        assert request.url.params['cursor'] == 'opaque-page'
        assert request.url.params['limit'] == '100'