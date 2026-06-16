from fastapi import APIRouter
from utils.alert_manager import alert_manager

router = APIRouter(prefix="/api")


@router.get("/alerts")
async def get_alerts():
    return alert_manager.get_alerts_response()
