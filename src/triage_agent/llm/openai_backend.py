"""OpenAI-compatible Chat Completions backend with tool calling."""

from __future__ import annotations

import json
import os
from typing import Any

from tenacity import retry, stop_after_attempt, wait_exponential

from triage_agent.llm.base import SYSTEM_PROMPT, LLMBackend, TriageOutcome
from triage_agent.models import LLMClassificationOutput, LogEvent, TokenUsage, ToolCallTrace
from triage_agent.tools.registry import ToolRegistry


class OpenAIToolBackend(LLMBackend):
    """Tool-using triage backend using OpenAI-compatible Chat Completions."""

    provider_name = "openai"

    def __init__(
        self,
        model: str = "gpt-4o-mini",
        api_key: str | None = None,
        base_url: str | None = None,
        max_tool_rounds: int = 4,
    ) -> None:
        super().__init__(model=model, max_tool_rounds=max_tool_rounds)
        try:
            from openai import OpenAI
        except ImportError as exc:
            raise RuntimeError("openai>=1.50.0 is required for LLM_PROVIDER=openai") from exc

        resolved_key = api_key or os.getenv("OPENAI_API_KEY")
        kwargs: dict[str, Any] = {}
        if resolved_key:
            kwargs["api_key"] = resolved_key
        if base_url:
            kwargs["base_url"] = base_url
        self._client = OpenAI(**kwargs)

    @retry(stop=stop_after_attempt(3), wait=wait_exponential(multiplier=0.5, min=0.5, max=4.0))
    def _chat(self, **kwargs: Any) -> Any:
        return self._client.chat.completions.create(**kwargs)

    def triage(self, event: LogEvent, registry: ToolRegistry) -> TriageOutcome:
        tools = registry.openai_tools()
        tool_traces: list[ToolCallTrace] = []
        total_in = 0
        total_out = 0

        messages: list[dict[str, Any]] = [
            {
                "role": "system",
                "content": (
                    SYSTEM_PROMPT
                    + "\nRespond with a single JSON object containing: "
                    "is_suspicious, priority_score, severity, category, confidence, "
                    "mitre_tactics, mitre_techniques, explanation, evidence, recommended_actions."
                ),
            },
            {
                "role": "user",
                "content": f"Investigate and triage this security log event:\n{event.model_dump_json()}",
            },
        ]

        final_content = "{}"
        for _ in range(self.max_tool_rounds + 1):
            resp = self._chat(
                model=self.model,
                messages=messages,
                tools=tools,
                response_format={"type": "json_object"},
                temperature=0.0,
            )
            if getattr(resp, "usage", None):
                total_in += getattr(resp.usage, "prompt_tokens", 0) or 0
                total_out += getattr(resp.usage, "completion_tokens", 0) or 0

            msg = resp.choices[0].message
            tool_calls = getattr(msg, "tool_calls", None) or []
            if not tool_calls:
                final_content = msg.content or "{}"
                break

            messages.append(
                {
                    "role": "assistant",
                    "content": msg.content or "",
                    "tool_calls": [
                        {
                            "id": tc.id,
                            "type": "function",
                            "function": {
                                "name": tc.function.name,
                                "arguments": tc.function.arguments,
                            },
                        }
                        for tc in tool_calls
                    ],
                }
            )
            for tc in tool_calls:
                trace = registry.execute(tc.function.name, tc.function.arguments)
                tool_traces.append(trace)
                messages.append(
                    {
                        "role": "tool",
                        "tool_call_id": tc.id,
                        "content": json.dumps(trace.result),
                    }
                )

        classification = LLMClassificationOutput.model_validate_json(final_content)
        return TriageOutcome(
            classification=classification,
            tool_calls=tool_traces,
            token_usage=TokenUsage(input_tokens=total_in, output_tokens=total_out),
            provider=self.provider_name,
            model=self.model,
        )
