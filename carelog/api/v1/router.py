from fastapi import APIRouter

from carelog.api.v1.routers.clients import router as clients_router
from carelog.api.v1.routers.expenses import router as expenses_router
from carelog.api.v1.routers.notes import router as notes_router
from carelog.api.v1.routers.planning import router as planning_router
from carelog.api.v1.routers.reports import router as reports_router
from carelog.api.v1.routers.services import router as services_router
from carelog.api.v1.routers.trips import router as trips_router
from carelog.api.v1.routers.users import router as users_router
from carelog.api.v1.routers.visits import router as visits_router

router = APIRouter(prefix="/api/v1")

router.include_router(clients_router)
router.include_router(services_router)
router.include_router(trips_router)
router.include_router(visits_router)
router.include_router(planning_router)
router.include_router(expenses_router)
router.include_router(reports_router)
router.include_router(notes_router)
router.include_router(users_router)
