"""AI service configuration."""
import os

# rules  — deterministic reasoning only. Always available. The guaranteed floor.
# llm    — model-assisted, still gated. Falls back to rules when grounding fails.
AI_MODE = os.getenv("AI_MODE", "rules")

MODEL_VERSION = os.getenv("AI_MODEL_VERSION", "RiskReasoner-v0.1")
RULES_ENGINE_VERSION = os.getenv("AI_RULES_VERSION", "IR-Rules-v0.1")

AZURE_OPENAI_ENDPOINT = os.getenv("AZURE_OPENAI_ENDPOINT", "")
AZURE_OPENAI_API_KEY = os.getenv("AZURE_OPENAI_API_KEY", "")
AZURE_OPENAI_DEPLOYMENT = os.getenv("AZURE_OPENAI_DEPLOYMENT", "")


def llm_available() -> bool:
    return bool(AZURE_OPENAI_ENDPOINT and AZURE_OPENAI_API_KEY and AZURE_OPENAI_DEPLOYMENT)
