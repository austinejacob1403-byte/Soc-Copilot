from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

from api.routes import router
from utils.alert_manager import alert_manager


@asynccontextmanager
async def lifespan(app: FastAPI):
    # Start the background alert streaming thread on startup
    alert_manager.start()
    yield
    # Stop the thread on shutdown
    alert_manager.stop()


app = FastAPI(lifespan=lifespan)

app.include_router(router)

app.mount("/static", StaticFiles(directory="static"), name="static")

templates = Jinja2Templates(directory="templates")


import time

@app.get("/")
async def dashboard(request: Request):
    return templates.TemplateResponse(
        request=request,
        name="dashboard.html",
        context={"version": str(time.time())}
    )