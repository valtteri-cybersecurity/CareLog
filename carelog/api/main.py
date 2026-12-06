from contextlib import asynccontextmanager

from fastapi import FastAPI
from carelog.api.routers.health import router
from carelog.api.v1.router import router as v1_router
from carelog.api.errors import register_exception_handlers
from carelog.api.startup_gate import StartupGateMiddleware
from carelog.api.startup_gate import record_startup_check
from carelog.config.runtime_mode import is_production_mode
from carelog.config.startup import check_production_startup


@asynccontextmanager
async def lifespan(app: FastAPI):
    # The startup security gate runs here and not at import time. In
    # production it refuses to start unless every check passes. The result is
    # recorded for StartupGateMiddleware, which also guards every request.
    record_startup_check(app, False)
    mode = check_production_startup()
    # Only a passed production check is recorded, so a flag recorded in
    # development can never let a later production request through.
    if is_production_mode(mode):
        record_startup_check(app, True)
    yield
    record_startup_check(app, False)


app = FastAPI(title="CareLog API", version="1.0.0", lifespan=lifespan)

# Turn service exceptions into HTTP error responses
# (see carelog/api/errors.py).

register_exception_handlers(app)

app.add_middleware(StartupGateMiddleware)

app.include_router(router)
app.include_router(v1_router)
