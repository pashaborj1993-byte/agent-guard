from fastapi import FastAPI
from pydantic import BaseModel

from agent import executor

app = FastAPI()


class Ask(BaseModel):
    input: str
    user_id: str


@app.post("/chat")
def chat(body: Ask):
    while True:
        result = executor.invoke({"input": body.input, "user_id": body.user_id})
        if result.get("output"):
            return {"answer": result["output"]}
