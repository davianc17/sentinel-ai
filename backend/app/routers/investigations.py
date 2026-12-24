
from fastapi import APIRouter, Depends
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Investigation
from app.schemas import InvestigationResponse


router = APIRouter(
    prefix="/api/investigations",
    tags=["Investigations"]
)


@router.get("", response_model=list[InvestigationResponse])
def get_all_investigations(
    db: Session = Depends(get_db)
):
    query = select(Investigation).order_by(
        Investigation.id.desc()
    )

    return db.scalars(query).all()
