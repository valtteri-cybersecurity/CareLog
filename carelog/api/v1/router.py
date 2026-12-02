from fastapi import APIRouter

from carelog.api.v1.routers.clients import router as clients_router
from carelog.api.v1.routers.services import router as services_router

router = APIRouter(prefix="/api/v1")

router.include_router(clients_router)
router.include_router(services_router)
