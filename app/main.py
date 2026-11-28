from fastapi import FastAPI

from app.api.routes import router

app = FastAPI(title="LLM Prompt Injection Firewall")

app.include_router(router)


@app.get("/")
async def root() -> dict:
    return {"message": "LLM Prompt Injection Firewall running"}
