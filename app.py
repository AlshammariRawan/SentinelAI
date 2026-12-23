"""SentinelAI — local FastAPI app and a Gradio share link for Colab."""
from pathlib import Path
import json
import os
from threading import Lock
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field
from starlette.middleware import Middleware
import core

# Load the dashboard and populate it from the Python engine.
folder = Path(__file__).resolve().parent
template = (folder / 'index.html').read_text(encoding='utf-8')
a = template.index('const data=') + len('const data=')
b = template.index(', icons=', a)
dataset = json.loads(template[a:b])
dataset.update(assetPolicy=core.ASSET_POLICY, assets=core.ASSETS, policy=core.CHUNKS, day=core.DATE,
               escalation=[k for k in core.ASSETS if core.assess(k)[0]])
encoded = json.dumps(dataset, ensure_ascii=False).replace('<', r'\u003c')
dashboard = template[:a] + encoded + template[b:].replace('server=false;', 'server=true;', 1)
api = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
model_lock = Lock()

class Query(BaseModel):
    question: str = Field(min_length=1, max_length=600)
    asset: str = Field(default="A001", pattern=r"^A[0-9]{3}$")

@api.get("/", response_class=HTMLResponse)
@api.get("/soc", response_class=HTMLResponse)
def home():
    return HTMLResponse(dashboard, headers={"Cache-Control":"no-store"})

# Return the decision and supporting evidence for this request.
@api.post("/soc-api/ask")
def ask(q: Query):
    with model_lock:
        return core.respond(q.question, q.asset)

@api.post("/soc-api/evaluate")
def evaluate():
    with model_lock:
        return core.evaluation_table()

# Serve the dashboard on the Gradio link and forward internal requests.
class DashboardMiddleware:
    def __init__(self, app):
        self.app = app
    async def __call__(self, scope, receive, send):
        if scope["type"] == "http" and scope["path"] in {"/", "/soc", "/soc-api/ask", "/soc-api/evaluate"}:
            if scope["method"] in {"GET", "POST"}:
                return await api(scope, receive, send)
        return await self.app(scope, receive, send)

def launch():
    import gradio as gr
    with gr.Blocks(title="SentinelAI — AI-Powered Cybersecurity Infrastructure Agent") as demo:
        gr.HTML('<a href="/soc" target="_self">Open SentinelAI</a>')
    return demo.launch(share=True, inline=False, prevent_thread_lock=True,
                       app_kwargs={"middleware":[Middleware(DashboardMiddleware)]})

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(api, host="0.0.0.0", port=int(os.getenv("PORT", "7860")))
