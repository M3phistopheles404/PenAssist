from pydantic import BaseModel
from openai import OpenAI


class ConnectionTest(BaseModel):
    status: str
    provider: str


client = OpenAI()

response = client.responses.parse(
    model="gpt-5.6-luna",
    input=(
        "Return status='success' and provider='OpenAI'."
    ),
    text_format=ConnectionTest,
)

if response.output_parsed is None:
    raise RuntimeError(
        "No structured response was returned."
    )

print(
    response.output_parsed.model_dump()
)
