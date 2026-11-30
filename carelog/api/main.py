from fastapi import FastAPI
from carelog.api.routers.health import router
from carelog.api.v1.router import router as v1_router

app = FastAPI(title="CareLog API", version="1.0.0")

app.include_router(router)
app.include_router(v1_router)
