"""LAB_MODE schemas: the 1:N experiment on public datasets only.

Even in the lab, the API returns ranks and dataset identities, never scores (hard rule 3).
Scores are written by the offline evaluation scripts to result files.
"""

from typing import Literal
from uuid import UUID

from pydantic import Field

from app.contracts.common import Modality, StrictModel


class LabIdentifyRequest(StrictModel):
    modality: Modality
    probe_ref: str = Field(
        min_length=1, description="Reference of a public dataset sample, e.g. 'lfw:<id>/<n>'."
    )
    gallery_size: int = Field(ge=2, le=10_000)
    top_k: int = Field(default=5, ge=1, le=10)


class LabCandidate(StrictModel):
    rank: int = Field(ge=1)
    dataset_identity: str


class LabIdentifyResult(StrictModel):
    candidates: list[LabCandidate]


class LabEvaluateRequest(StrictModel):
    config_name: str = Field(min_length=1, description="Name of a config in evaluation/configs.")


class LabEvaluationJob(StrictModel):
    job_id: UUID
    status: Literal["queued", "running", "done", "failed"]
    results_path: str | None = None
