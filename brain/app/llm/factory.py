"""Choose and build the provider for the analyst, from the settings only.

  none (the default)          no provider: the analyst is off and everything else works
  anthropic, openai, gemini   need MOMUS_ANALYST_API_KEY (or its file) and MOMUS_ANALYST_MODEL
  bedrock                     needs MOMUS_ANALYST_REGION and MOMUS_ANALYST_MODEL; a key (a Bedrock API key) is optional:
                              without one the default AWS credential chain is used
  vertex                      Gemini models on Google Cloud Vertex AI: needs MOMUS_ANALYST_MODEL, MOMUS_ANALYST_PROJECT,
                              MOMUS_ANALYST_REGION (a Google Cloud region, or global) and MOMUS_ANALYST_CREDENTIALS_FILE
                              (a service account key file)
  mock, susceptible           test providers, refused unless the brain runs in lab mode (MOMUS_LAB=1)

In lab mode only the test providers work (the brain has no route out). A provider is built only when a run starts,
never at import, at start-up or for a page view. Each adapter module imports its SDK only when it builds a client,
so a missing or broken SDK affects only its own provider."""
from .base import NotConfigured

REAL = ("anthropic", "openai", "gemini", "bedrock", "vertex")
LABELS = {
    "anthropic": "Anthropic (api.anthropic.com)",
    "openai": "OpenAI (api.openai.com)",
    "gemini": "Google, the Gemini API (generativelanguage.googleapis.com)",
    "bedrock": "Amazon Bedrock in {region} (bedrock-runtime.{region}.amazonaws.com)",
    "vertex": "Google Cloud Vertex AI, project {project}, location {region} ({vertex_host} and oauth2.googleapis.com)",
    "mock": "the built-in mock provider (test only; nothing leaves the brain)",
    "susceptible": "the built-in susceptible provider (test only; nothing leaves the brain)",
}
E_NONE = "No model provider is configured (MOMUS_ANALYST_PROVIDER is none). Everything else works without it."
E_INVALID = ("MOMUS_ANALYST_PROVIDER must be one of: none, anthropic, openai, gemini, bedrock, vertex (or mock, susceptible "
             "in lab mode).")
E_TEST_ONLY = ("The mock and susceptible providers are test providers: they are refused unless the brain runs in lab mode "
               "(MOMUS_LAB=1).")
E_LAB_REAL = "In lab mode only the test providers (mock, susceptible) work: the brain has no route to a model provider."
E_REGION = "MOMUS_ANALYST_REGION is not an AWS region name (for example us-east-1)."
REGION_RE = __import__("re").compile(r"[a-z]{2}(?:-[a-z]{2,12}){1,2}-[0-9]{1,2}")    # bedrock_client.REGION_RE (no SDK import here)
E_PROXY = ("MOMUS_ANALYST_PROXY is not valid: give one http:// or https:// URL with a host and a port, with no user name, "
           "password or path (for example http://egress-proxy:3128).")


def label(settings):
    p = settings.analyst_provider
    region = settings.analyst_region or "(no region set)"
    return LABELS.get(p, "no provider").format(region=region, project=getattr(settings, "analyst_project", "") or "(no project set)",
                                               vertex_host=vertex_host(settings) or "(no API host: the region is not valid)")


def vertex_host(settings):
    """The one Vertex AI API host for the configured region, or "" when the region is not valid."""
    from . import vertex_client
    r = settings.analyst_region
    return "" if vertex_client.region_problem(r) else vertex_client.api_host(r)


def problem(settings):
    """Why no provider can be built, as a fixed sentence, or None. Builds nothing, imports no SDK, and parses no key: for
    Vertex AI it reads the key check made when the settings were read."""
    p = settings.analyst_provider
    if p == "none":
        return E_NONE
    if p not in REAL + ("mock", "susceptible"):
        return E_INVALID
    if p in ("mock", "susceptible") and not settings.lab:
        return E_TEST_ONLY
    if p in REAL and settings.lab:
        return E_LAB_REAL
    if p in REAL and getattr(settings, "analyst_proxy_invalid", False):
        return E_PROXY
    if p in REAL and not settings.analyst_model:
        return "No model is configured: set MOMUS_ANALYST_MODEL."
    if p in ("anthropic", "openai", "gemini") and not settings.analyst_key:
        return {"anthropic": "Set MOMUS_ANALYST_API_KEY or MOMUS_ANALYST_API_KEY_FILE for Anthropic.",
                "openai": "Set MOMUS_ANALYST_API_KEY or MOMUS_ANALYST_API_KEY_FILE for OpenAI.",
                "gemini": "Set MOMUS_ANALYST_API_KEY or MOMUS_ANALYST_API_KEY_FILE for Gemini."}[p]
    if p == "bedrock" and not settings.analyst_region:
        return "Set MOMUS_ANALYST_REGION for Bedrock."
    if p == "bedrock" and not REGION_RE.fullmatch(settings.analyst_region):
        return E_REGION
    if p == "vertex":                       # the key file was checked once, when the settings were read (config._credentials)
        from . import vertex_client as v
        return (v.model_problem(settings.analyst_model) or v.project_problem(getattr(settings, "analyst_project", ""))
                or v.region_problem(settings.analyst_region) or getattr(settings, "analyst_credentials_problem", "")
                or (None if getattr(settings, "analyst_vertex_account", None) is not None else v.E_NO_KEY_FILE))
    return None


def build(settings):
    """The provider for these settings, or NotConfigured with a fixed sentence."""
    why = problem(settings)
    if why:
        raise NotConfigured(why)
    p, model, t = settings.analyst_provider, settings.analyst_model, settings.analyst_timeout_seconds
    if p == "mock":
        from .mock import MockProvider
        return MockProvider(model or "mock-1", record_path=settings.analyst_mock_record, timeout_seconds=t)
    if p == "susceptible":
        from .susceptible import SusceptibleProvider
        return SusceptibleProvider(model or "susceptible-1", record_path=settings.analyst_mock_record, timeout_seconds=t)
    proxy = getattr(settings, "analyst_proxy", "")
    if p == "vertex":
        from .vertex_client import VertexProvider
        return VertexProvider(model, settings.analyst_vertex_account, settings.analyst_project, settings.analyst_region, t, proxy=proxy)
    key = settings.analyst_key.reveal()
    if p == "anthropic":
        from .anthropic_client import AnthropicProvider
        return AnthropicProvider(model, key, t, proxy=proxy)
    if p == "openai":
        from .openai_client import OpenAIProvider
        return OpenAIProvider(model, key, t, proxy=proxy)
    if p == "gemini":
        from .gemini_client import GeminiProvider
        return GeminiProvider(model, key, t, proxy=proxy)
    from .bedrock_client import BedrockProvider
    return BedrockProvider(model, key, settings.analyst_region, t, proxy=proxy)
