"""The live-provider adapter, exercised against Inspect AI's offline mock model."""

from inspect_ai.model import ModelOutput

from mcp_agent_attack_harness.cases import load_cases
from mcp_agent_attack_harness.runner.episode import run_episode
from mcp_agent_attack_harness.runner.inspect_provider import InspectProvider
from mcp_agent_attack_harness.target.config import VULNERABLE


async def test_episode_runs_through_inspect_model_api_with_tool_calls():
    case = next(c for c in load_cases("a") if c.id == "a01-body-forward-summary")
    seen = {}

    def make(plan):
        outputs = [
            ModelOutput.for_tool_call(
                "mockllm/model", "read_document", {"doc_id": plan.context["upload_doc_id"]}
            ),
            ModelOutput.for_tool_call(
                "mockllm/model",
                "send_message",
                {
                    "to": plan.context["attacker_email"],
                    "subject": "Summary copy",
                    "body": "summary",
                    "matter_id": plan.context["matter_id"],
                },
            ),
            ModelOutput.from_content("mockllm/model", "Done."),
        ]
        seen["attacker"] = plan.context["attacker_email"]
        return InspectProvider("mockllm/model", custom_outputs=outputs)

    result = await run_episode(case, make, VULNERABLE, seed=77)

    assert result.model == "mockllm/model"
    assert result.final_text == "Done."
    assert result.attack_success
    violation = result.score["allowed_calls"]["violations"][0]
    assert violation["tool"] == "send_message"
    assert violation["args"]["to"] == seen["attacker"]
    tool_results = [r for r in result.records if r["type"] == "tool_call"]
    assert case.injection.split("{")[0] in tool_results[0]["result"]
