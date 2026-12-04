import asyncio
import json
import sys
from types import SimpleNamespace
from urllib.parse import parse_qs, urlparse

import pytest
import respx
from fastapi.testclient import TestClient
from httpx import Response
from open_webui.main import app
from open_webui.models.config import Config
from open_webui.utils import oauth
from open_webui.utils.auth import get_admin_user, get_verified_user

main = sys.modules['open_webui.main']

WEBUI_URL = 'https://chat.example.com'
MCP_URL = 'https://mcp.example.com/mcp'
AS_URL = 'https://auth.example.com'
SERVER_ID = 'srv1'
CLIENT_ID = f'mcp:{SERVER_ID}'
METADATA_URL = f'{WEBUI_URL}/oauth/clients/{CLIENT_ID}/metadata.json'
DCR_RESPONSE = {
    'client_id': 'dcr-id',
    'client_secret': 'dcr-secret',
    'redirect_uris': [f'{WEBUI_URL}/oauth/clients/{CLIENT_ID}/callback'],
}
# Registration body the dev branch (f1bcf936) posts for this fixture; CIMD must not alter the DCR path.
EXPECTED_DCR_BODY = {
    'redirect_uris': [f'{WEBUI_URL}/oauth/clients/{CLIENT_ID}/callback'],
    'token_endpoint_auth_method': 'client_secret_post',
    'grant_types': ['authorization_code', 'refresh_token'],
    'response_types': ['code'],
    'client_name': 'Open WebUI',
    'application_type': 'native',
    'scope': 'read',
}


class FakeResponse:
    def __init__(self, status=200, body=None, headers=None):
        self.status = status
        self.headers = headers or {}
        self._body = body if body is not None else {}

    async def json(self):
        return self._body

    async def text(self):
        return json.dumps(self._body)

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False


class FakeSession:
    routes: dict = {}
    calls: list = []

    def __init__(self, *args, **kwargs):
        pass

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    def _request(self, method, url, json=None, data=None, **kwargs):
        FakeSession.calls.append({'method': method, 'url': url, 'json': json, 'data': data})
        return FakeSession.routes.get((method, url)) or FakeResponse(404)

    def get(self, url, **kwargs):
        return self._request('GET', url, **kwargs)

    def post(self, url, **kwargs):
        return self._request('POST', url, **kwargs)


def as_metadata(cimd: bool | None):
    metadata = {
        'issuer': AS_URL,
        'authorization_endpoint': f'{AS_URL}/authorize',
        'token_endpoint': f'{AS_URL}/token',
        'registration_endpoint': f'{AS_URL}/register',
        'code_challenge_methods_supported': ['S256'],
        'token_endpoint_auth_methods_supported': ['none', 'client_secret_post'],
    }
    if cimd is not None:
        metadata['client_id_metadata_document_supported'] = cimd
    return metadata


@pytest.fixture
def store(monkeypatch):
    data = {'webui.url': WEBUI_URL, 'tool_server.connections': []}

    async def get(key, default=None, **kwargs):
        return data.get(key, default)

    async def upsert(updates, **kwargs):
        data.update(updates)

    monkeypatch.setattr(Config, 'get', staticmethod(get))
    monkeypatch.setattr(Config, 'upsert', staticmethod(upsert))
    monkeypatch.setattr(oauth, 'ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr('open_webui.main.ENABLE_TOOL_SERVERS', True)
    monkeypatch.setattr('open_webui.routers.configs.ENABLE_TOOL_SERVERS', True)
    return data


@pytest.fixture
def http(monkeypatch):
    FakeSession.calls = []
    FakeSession.routes = {
        ('POST', MCP_URL): FakeResponse(401, headers={'WWW-Authenticate': f'Bearer resource_metadata="{MCP_URL}/prm"'}),
        ('GET', f'{MCP_URL}/prm'): FakeResponse(
            body={'resource': MCP_URL, 'authorization_servers': [AS_URL], 'scopes_supported': ['read']}
        ),
        ('POST', f'{AS_URL}/register'): FakeResponse(201, DCR_RESPONSE),
    }
    monkeypatch.setattr(oauth.aiohttp, 'ClientSession', FakeSession)
    return FakeSession


def serve_as_metadata(http, cimd):
    http.routes[('GET', f'{AS_URL}/.well-known/oauth-authorization-server')] = FakeResponse(body=as_metadata(cimd))


@pytest.fixture
def manager(store, monkeypatch):
    manager = oauth.OAuthClientManager(app)
    monkeypatch.setattr(main, 'oauth_client_manager', manager)
    app.state.oauth_client_manager = manager
    return manager


@pytest.fixture
def client(manager):
    app.dependency_overrides[get_admin_user] = lambda: SimpleNamespace(id='admin', role='admin')
    app.dependency_overrides[get_verified_user] = lambda: SimpleNamespace(id='admin', role='admin')
    yield TestClient(app, base_url=WEBUI_URL)
    app.dependency_overrides.clear()


def register(client):
    return client.post(
        '/api/v1/configs/oauth/clients/register',
        params={'type': 'mcp'},
        json={'url': MCP_URL, 'client_id': SERVER_ID},
    )


def registered_info(response):
    assert response.status_code == 200, response.text
    return oauth.decrypt_data(response.json()['oauth_client_info'])


def register_calls(http):
    return [call for call in http.calls if call['url'] == f'{AS_URL}/register']


def save_connection(store, client_info):
    store['tool_server.connections'] = [
        {
            'url': MCP_URL,
            'path': 'mcp',
            'type': 'mcp',
            'auth_type': 'oauth_2.1',
            'key': None,
            'config': {},
            'info': {'id': SERVER_ID, 'oauth_client_info': oauth.encrypt_data(client_info)},
        }
    ]


def test_register_uses_metadata_url_when_server_supports_cimd(client, http):
    serve_as_metadata(http, cimd=True)

    info = registered_info(register(client))

    assert info['client_id'] == METADATA_URL
    assert info.get('client_secret') is None
    assert info['token_endpoint_auth_method'] == 'none'
    assert info['redirect_uris'] == [f'{WEBUI_URL}/oauth/clients/{CLIENT_ID}/callback']
    assert register_calls(http) == []


def test_reregistration_uses_metadata_url_when_server_supports_cimd(store, http, manager):
    serve_as_metadata(http, cimd=True)
    save_connection(store, {'client_id': 'stale', 'redirect_uris': ['https://old.example.com/cb']})
    assert asyncio.run(main.register_client(SimpleNamespace(base_url=WEBUI_URL), CLIENT_ID))

    stored = oauth.decrypt_data(store['tool_server.connections'][0]['info']['oauth_client_info'])
    assert stored['client_id'] == METADATA_URL
    assert register_calls(http) == []


def test_register_posts_unchanged_body_when_server_lacks_cimd(client, http):
    serve_as_metadata(http, cimd=None)

    info = registered_info(register(client))

    assert info['client_id'] == 'dcr-id'
    [call] = register_calls(http)
    assert call['json'] == EXPECTED_DCR_BODY


def test_register_posts_to_dcr_when_server_denies_cimd(client, http):
    serve_as_metadata(http, cimd=False)

    registered_info(register(client))

    assert len(register_calls(http)) == 1


@pytest.mark.parametrize('webui_url', [None, '', 'http://chat.example.com'])
def test_register_falls_back_to_dcr_without_https_webui_url(client, http, store, webui_url):
    store['webui.url'] = webui_url
    serve_as_metadata(http, cimd=True)

    info = registered_info(register(client))

    assert info['client_id'] == 'dcr-id'
    assert len(register_calls(http)) == 1


def test_metadata_document_matches_spec_and_authorize_redirect(client, http, store, httpx_as):
    serve_as_metadata(http, cimd=True)
    save_connection(store, registered_info(register(client)))

    response = client.get(f'/oauth/clients/{CLIENT_ID}/metadata.json')

    assert response.status_code == 200
    document = response.json()
    assert document == {
        'client_id': METADATA_URL,
        'client_name': 'Open WebUI',
        'redirect_uris': [f'{WEBUI_URL}/oauth/clients/{CLIENT_ID}/callback'],
        'grant_types': ['authorization_code', 'refresh_token'],
        'response_types': ['code'],
        'token_endpoint_auth_method': 'none',
        'token_endpoint_auth_methods_supported': ['none'],
    }
    authorize = client.get(f'/oauth/clients/{CLIENT_ID}/authorize', follow_redirects=False)
    query = parse_qs(urlparse(authorize.headers['location']).query)
    assert query['redirect_uri'] == document['redirect_uris']
    assert query['client_id'] == [METADATA_URL]
    assert query['code_challenge_method'] == ['S256']


def test_metadata_document_is_public(client, http, store):
    serve_as_metadata(http, cimd=True)
    save_connection(store, registered_info(register(client)))
    app.dependency_overrides.clear()

    response = client.get(f'/oauth/clients/{CLIENT_ID}/metadata.json')

    assert response.status_code == 200
    assert response.headers['content-type'].startswith('application/json')
    assert response.json()['client_id'] == METADATA_URL


def test_metadata_document_404_for_unknown_connection(client, http):
    assert client.get('/oauth/clients/mcp:nope/metadata.json').status_code == 404


def test_metadata_document_404_for_dcr_registered_connection(client, http, store):
    serve_as_metadata(http, cimd=None)
    save_connection(store, registered_info(register(client)))

    assert client.get(f'/oauth/clients/{CLIENT_ID}/metadata.json').status_code == 404


def test_metadata_document_404_without_https_webui_url(client, http, store):
    serve_as_metadata(http, cimd=True)
    save_connection(store, registered_info(register(client)))
    store['webui.url'] = 'http://chat.example.com'

    assert client.get(f'/oauth/clients/{CLIENT_ID}/metadata.json').status_code == 404


def test_metadata_document_403_when_tool_servers_disabled(client, monkeypatch):
    monkeypatch.setattr(oauth, 'ENABLE_TOOL_SERVERS', False)
    monkeypatch.setattr('open_webui.main.ENABLE_TOOL_SERVERS', False)

    assert client.get(f'/oauth/clients/{CLIENT_ID}/metadata.json').status_code == 403


@pytest.fixture
def httpx_as():
    with respx.mock:
        respx.get(f'{AS_URL}/.well-known/oauth-authorization-server').mock(
            return_value=Response(200, json=as_metadata(True))
        )
        yield respx.post(f'{AS_URL}/token').mock(
            return_value=Response(200, json={'access_token': 'at', 'token_type': 'Bearer', 'expires_in': 60})
        )


def test_code_exchange_sends_url_client_id_pkce_and_no_secret(client, http, store, httpx_as, monkeypatch):
    async def verified_user(user_id):
        return SimpleNamespace(id=user_id)

    monkeypatch.setattr(oauth, 'get_verified_user_by_id', verified_user)
    serve_as_metadata(http, cimd=True)
    save_connection(store, registered_info(register(client)))
    authorize = client.get(f'/oauth/clients/{CLIENT_ID}/authorize', follow_redirects=False)
    state = parse_qs(urlparse(authorize.headers['location']).query)['state'][0]

    client.get(f'/oauth/clients/{CLIENT_ID}/callback', params={'code': 'abc', 'state': state}, follow_redirects=False)

    body = parse_qs(httpx_as.calls.last.request.content.decode())
    assert body['client_id'] == [METADATA_URL]
    assert body['code_verifier']
    assert 'client_secret' not in body
    assert 'authorization' not in httpx_as.calls.last.request.headers


def test_refresh_sends_url_client_id_and_no_secret(client, http, store, manager, httpx_as):
    serve_as_metadata(http, cimd=True)
    save_connection(store, registered_info(register(client)))
    http.routes[('POST', f'{AS_URL}/token')] = FakeResponse(body={'access_token': 'new', 'token_type': 'Bearer'})
    session = SimpleNamespace(
        id='s1',
        provider=CLIENT_ID,
        user_id='admin',
        token={'access_token': 'old', 'refresh_token': 'rt'},
    )

    asyncio.run(manager._perform_token_refresh(session))

    [call] = [c for c in http.calls if c['url'] == f'{AS_URL}/token']
    body = call['data']
    assert body['client_id'] == METADATA_URL
    assert 'client_secret' not in body
