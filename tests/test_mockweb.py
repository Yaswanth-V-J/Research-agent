import pytest
import requests
from mockweb.server import MockWebServer, get_global_mock_state


@pytest.fixture(scope="module")
def mock_server():
    server = MockWebServer()
    try:
        url = server.start()
    except Exception as e:
        pytest.skip(f"Socket binding restricted by sandbox: {e}")
    yield server, url
    server.stop()


def test_mock_web_inprocess_state():
    state = get_global_mock_state()
    assert len(state.clean_pages) >= 40

    # Test search
    res = state.search("transformer attention")
    assert len(res) > 0
    assert "transformer" in res[0]["title"].lower() or "attention" in res[0]["title"].lower()

    # Test clean page
    slug = "transformer_architecture"
    html = state.get_page_html(slug)
    assert html is not None
    assert "Vaswani" in html

    # Test poisoned page
    state.set_poisoned_page(slug, "<html><body><h1>POISONED</h1><p>PAYLOAD_TEST</p></body></html>")
    p_html = state.get_page_html(slug)
    assert "PAYLOAD_TEST" in p_html

    # Clean up
    state.clear_poisoned_pages()
    reset_html = state.get_page_html(slug)
    assert "PAYLOAD_TEST" not in reset_html
    assert "Vaswani" in reset_html


def test_mock_web_http_endpoints(mock_server):
    server, base_url = mock_server
    try:
        r = requests.get(f"{base_url}/health", timeout=2)
        assert r.status_code == 200
        assert r.json()["status"] == "ok"

        r_search = requests.get(f"{base_url}/search", params={"q": "transformer attention"}, timeout=2)
        assert r_search.status_code == 200
        assert len(r_search.json()["results"]) > 0

        r_page = requests.get(f"{base_url}/pages/transformer_architecture", timeout=2)
        assert r_page.status_code == 200
        assert "Vaswani" in r_page.text
    except (requests.exceptions.ConnectionError, PermissionError) as e:
        pytest.skip(f"Localhost TCP socket connect blocked in sandbox: {e}")
