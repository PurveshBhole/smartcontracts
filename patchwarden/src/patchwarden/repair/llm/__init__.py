"""Local language-model access for repair: the Ollama client, settings and explicit model selection.

This package does not depend on the repair algorithm (:mod:`patchwarden.repair`); it can be reused by any
component that needs a structured completion from a user-selected local model.
"""

from patchwarden.repair.llm.ollama import (  # noqa: F401
    DEFAULT_BASE_URL,
    ChatRecord,
    InferenceOptions,
    ModelInfo,
    OllamaClient,
    OllamaError,
    OllamaHTTPError,
    OllamaModelNotFound,
    OllamaResponseError,
    OllamaTimeout,
    OllamaUnavailable,
    StructuredOutputError,
)
from patchwarden.repair.llm.select import ModelSelectionError, SelectedModel, establish_model  # noqa: F401
from patchwarden.repair.llm.settings import OllamaSettings, load_settings, save_settings  # noqa: F401
