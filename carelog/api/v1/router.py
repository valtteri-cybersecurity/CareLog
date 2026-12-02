from fastapi import APIRouter

from carelog.api.v1.routers.clients import router as clients_router

router = APIRouter(prefix="/api/v1")

router.include_router(clients_router)
