from fastapi import FastAPI
from carelog.api.routers.health import router
from carelog.api.v1.router import router as v1_router
from carelog.api.errors import register_exception_handlers

app = FastAPI(title="CareLog API", version="1.0.0")

# Turn service exceptions into HTTP error responses
# (see carelog/api/errors.py).

register_exception_handlers(app)

app.include_router(router)
app.include_router(v1_router)
