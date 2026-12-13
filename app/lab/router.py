"""LAB_MODE routes: 1:N experiment on public datasets.

Mounted only when PHARMATRUST_LAB_MODE=true; the production configuration does not contain them
at all (checked by tests). The API returns ranks and dataset identities, never scores.
"""

from uuid import UUID

from fastapi import APIRouter, Depends, Request, status

from app.auth.rbac import require_roles
from app.contracts.common import Role
from app.contracts.lab import (
    LabCandidate,
    LabEvaluateRequest,
    LabEvaluationJob,
    LabIdentifyRequest,
    LabIdentifyResult,
)
from app.gateway.errors import ERROR_RESPONSES, NotFound
from app.lab.service import LabProbeNotFound

router = APIRouter(
    prefix="/lab",
    tags=["lab"],
    responses=ERROR_RESPONSES,
    dependencies=[Depends(require_roles(Role.SEC_ADMIN))],
)


@router.post("/identify", response_model=LabIdentifyResult)
def identify(body: LabIdentifyRequest, request: Request) -> LabIdentifyResult:
    """Closed-set 1:N search in a gallery built from public data. Ranks only, no scores."""
    try:
        ranked = request.app.state.services.lab.identify(
            body.modality, body.probe_ref, body.gallery_size, body.top_k
        )
    except LabProbeNotFound as exc:
        raise NotFound from exc
    return LabIdentifyResult(
        candidates=[LabCandidate(rank=r, dataset_identity=i) for r, i in ranked]
    )


@router.post("/evaluate", response_model=LabEvaluationJob, status_code=status.HTTP_202_ACCEPTED)
def evaluate(body: LabEvaluateRequest, request: Request) -> LabEvaluationJob:
    """Run an evaluation from a named config. Results go to files, not the API."""
    job_id, path = request.app.state.services.lab.evaluate(body.config_name)
    return LabEvaluationJob(job_id=UUID(job_id), status="done", results_path=path)
