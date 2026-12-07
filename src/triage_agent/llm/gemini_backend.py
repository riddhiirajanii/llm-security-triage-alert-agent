"""Google Gemini Interactions API backend with multi-turn function calling."""

from __future__ import annotations

import json
import os
from typing import Any

from tenacity import retry, stop_after_attempt, wait_exponential

from triage_agent.llm.base import (
    CLASSIFICATION_JSON_SCHEMA,
    SYSTEM_PROMPT,
    LLMBackend,
    TriageOutcome,
)
from triage_agent.models import LLMClassificationOutput, LogEvent, TokenUsage, ToolCallTrace
from triage_agent.tools.registry import ToolRegistry


class GeminiToolBackend(LLMBackend):
    """Tool-using triage backend powered by google-genai Interactions API."""

    provider_name = "gemini"

    def __init__(
        self,
        model: str = "gemini-4-hydrogen",
        api_key: str | None = None,
        max_tool_rounds: int = 4,
    ) -> None:
        super().__init__(model=model, max_tool_rounds=max_tool_rounds)
        try:
            from google import genai
        except ImportError as exc:
            raise RuntimeError(
                "google-genai>=3.5.0 is required for LLM_PROVIDER=gemini"
            ) from exc

        resolved_key = api_key or os.getenv("GEMINI_API_KEY")
        self._client = genai.Client(api_key=resolved_key) if resolved_key else genai.Client()

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=0.5, min=0.5, max=4.0))
    def _create_interaction(self, **kwargs: Any) -> Any:
        return self._client.interactions.create(**kwargs)

    def triage(self, event: LogEvent, registry: ToolRegistry) -> TriageOutcome:
        tools = registry.gemini_tools()
        tool_traces: list[ToolCallTrace] = []
        total_in = 0
        total_out = 0

        prompt_payload = event.model_dump(mode="json")
        interaction = self._create_interaction(
            model=self.model,
            system_instruction=SYSTEM_PROMPT,
            input=f"Investigate and triage this security log event:\n{json.dumps(prompt_payload)}",
            tools=tools,
        )

        if getattr(interaction, "usage", None):
            total_in += getattr(interaction.usage, "input_tokens", 0) or 0
            total_out += getattr(interaction.usage, "output_tokens", 0) or 0

        for _ in range(self.max_tool_rounds):
            steps = getattr(interaction, "steps", None) or []
            fc_steps = [s for s in steps if getattr(s, "type", None) == "function_call"]
            if not fc_steps:
                break

            function_results = []
            for fc in fc_steps:
                trace = registry.execute(fc.name, getattr(fc, "arguments", {}) or {})
                tool_traces.append(trace)
                function_results.append(
                    {
                        "type": "function_result",
                        "name": fc.name,
                        "call_id": fc.id,
                        "result": [{"type": "text", "text": json.dumps(trace.result)}],
                    }
                )

            interaction = self._create_interaction(
                model=self.model,
                system_instruction=SYSTEM_PROMPT,
                input=function_results,
                tools=tools,
                previous_interaction_id=interaction.id,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": CLASSIFICATION_JSON_SCHEMA,
                },
            )
            if getattr(interaction, "usage", None):
                total_in += getattr(interaction.usage, "input_tokens", 0) or 0
                total_out += getattr(interaction.usage, "output_tokens", 0) or 0

        raw_text = (getattr(interaction, "output_text", None) or "").strip()
        if not raw_text:
            # Force final structured JSON turn if the model ended right after tools
            interaction = self._create_interaction(
                model=self.model,
                system_instruction=SYSTEM_PROMPT,
                input="Return the final triage classification JSON now.",
                previous_interaction_id=interaction.id,
                response_format={
                    "type": "text",
                    "mime_type": "application/json",
                    "schema": CLASSIFICATION_JSON_SCHEMA,
                },
            )
            if getattr(interaction, "usage", None):
                total_in += getattr(interaction.usage, "input_tokens", 0) or 0
                total_out += getattr(interaction.usage, "output_tokens", 0) or 0
            raw_text = (getattr(interaction, "output_text", None) or "{}").strip()

        classification = LLMClassificationOutput.model_validate_json(raw_text)
        return TriageOutcome(
            classification=classification,
            tool_calls=tool_traces,
            token_usage=TokenUsage(input_tokens=total_in, output_tokens=total_out),
            provider=self.provider_name,
            model=self.model,
        )
