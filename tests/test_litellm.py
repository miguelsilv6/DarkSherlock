"""Ollama através de um proxy LiteLLM: descoberta de modelos e parâmetros do pedido."""

import pytest
import requests

import llm
import llm_utils


@pytest.fixture
def proxy(monkeypatch):
    calls = []

    class Resp:
        def raise_for_status(self):
            pass

        def json(self):
            return {"data": [{"id": "llama3.1-8b"}]}

    def get(url, headers=None, timeout=None):
        calls.append((url, headers))
        return Resp()

    monkeypatch.setattr(llm_utils, "LITELLM_BASE_URL", "http://proxy:4000")
    monkeypatch.setattr(llm_utils, "LITELLM_API_KEY", "sk-teste")
    monkeypatch.setattr(llm_utils, "OLLAMA_NUM_CTX", 16384)
    monkeypatch.setattr(llm_utils.requests, "get", get)
    return calls


def test_models_come_from_the_proxy_with_the_key(proxy):
    assert "llama3.1-8b" in llm_utils.get_model_choices()
    assert proxy == [("http://proxy:4000/v1/models", {"Authorization": "Bearer sk-teste"})]


def test_get_llm_keeps_url_key_and_context(proxy):
    model = llm.get_llm("LLAMA3.1-8b")
    assert model.model_name == "llama3.1-8b"
    assert model.openai_api_base == "http://proxy:4000/v1"
    assert model.openai_api_key.get_secret_value() == "sk-teste"
    assert model.temperature == 0
    assert model.extra_body == {"num_ctx": 16384}
    assert llm._context_budget_chars(model, 0) > llm._context_budget_chars(object(), 0)


def test_unreachable_proxy_gives_no_models(proxy, monkeypatch):
    def fail(*a, **k):
        raise requests.ConnectionError("recusado")

    monkeypatch.setattr(llm_utils.requests, "get", fail)
    assert llm_utils.fetch_server_models() == []
