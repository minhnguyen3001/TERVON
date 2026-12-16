from fastapi import APIRouter, Request

router = APIRouter()


@router.get("/health")
def health(request: Request) -> dict[str, str]:
    return {
        "status": "ok",
        "service": "TERVON",
        "isolation": request.app.state.settings.isolation_mode,
    }
