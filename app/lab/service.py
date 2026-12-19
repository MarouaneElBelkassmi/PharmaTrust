"""LAB_MODE service: the 1:N experiment on PUBLIC datasets, in its own database.

Never built in production (settings.lab_mode is False by default): the routes, the service and
the tables do not exist there. Only identities that carry a public-dataset prefix can be loaded,
so employee data cannot enter this database. The API returns ranks and dataset identities, never
scores; scores exist only inside the offline experiment code.
"""

import json
import re
from pathlib import Path
from uuid import uuid4

import numpy as np

from app.biometric.fingerprint import match_minutiae, minutiae_from_b64
from app.contracts.common import Modality
from app.db import Database
from app.domain_errors import InvalidRequest
from app.lab.models import Base, LabTemplateRow
from evaluation import identification

PUBLIC_IDENTITY = re.compile(
    r"^(lfw|fvc|synthetic|neurotechnology|socofing|nist|celeba-spoof|rfw|livdet):[A-Za-z0-9_.\-]+$"
)
CONFIGS = {"face": Modality.FACE, "fingerprint": Modality.FINGERPRINT}


class LabProbeNotFound(LookupError):
    pass


def _decode(modality: str, payload: str):
    data = json.loads(payload)
    return np.asarray(data) if modality == Modality.FACE.value else minutiae_from_b64(data)


def _compare(modality: str):
    return (lambda a, b: float(np.dot(a, b))) if modality == Modality.FACE.value else match_minutiae


class LabService:
    def __init__(self, db: Database, results_dir: Path, *, max_gallery_size: int = 1000):
        self.db, self.results_dir = db, Path(results_dir)
        self.max_gallery_size = max_gallery_size
        Base.metadata.create_all(db.engine)

    def load(self, modality: Modality, identity: str, index: int, payload) -> None:
        """Load one public-dataset template (embedding list, or base64 minutiae string)."""
        if not PUBLIC_IDENTITY.match(identity):
            raise ValueError("only public dataset identities can be loaded into the lab")
        with self.db.session() as s:
            s.merge(
                LabTemplateRow(
                    ref=f"{identity}/{index}",
                    identity=identity,
                    modality=modality.value,
                    sample_index=index,
                    payload=json.dumps(payload),
                )
            )

    def _by_identity(self, modality: str) -> dict[str, list]:
        from sqlalchemy import select

        with self.db.session() as s:
            rows = s.scalars(
                select(LabTemplateRow)
                .where(LabTemplateRow.modality == modality)
                .order_by(LabTemplateRow.identity, LabTemplateRow.sample_index)
            ).all()
            out: dict[str, list] = {}
            for row in rows:
                out.setdefault(row.identity, []).append(_decode(modality, row.payload))
            return out

    def identify(self, modality: Modality, probe_ref: str, gallery_size: int, top_k: int):
        if gallery_size > self.max_gallery_size:  # 2.5: false matches grow with the gallery
            raise InvalidRequest(
                f"gallery larger than LAB_MAX_GALLERY_SIZE ({self.max_gallery_size})"
            )
        """Closed-set search. Returns [(rank, dataset_identity)]: no scores leave this method."""
        with self.db.session() as s:
            row = s.get(LabTemplateRow, probe_ref)
            if row is None or row.modality != modality.value:
                raise LabProbeNotFound(probe_ref)
            probe = _decode(row.modality, row.payload)
        gallery = self._by_identity(modality.value)
        identities = sorted(gallery)[:gallery_size]
        compare = _compare(modality.value)
        scored = sorted(
            ((compare(probe, gallery[i][0]), i) for i in identities), key=lambda p: -p[0]
        )
        return [(rank, ident) for rank, (_, ident) in enumerate(scored[:top_k], start=1)]

    def evaluate(self, config_name: str) -> tuple[str, str]:
        """Run the experiment on the loaded templates. Returns (job_id, results_path)."""
        if config_name not in CONFIGS:
            raise InvalidRequest("unknown lab config")
        modality = CONFIGS[config_name].value
        templates = {k: v for k, v in self._by_identity(modality).items() if len(v) >= 2}
        compare = _compare(modality)
        ids, rng = sorted(templates), np.random.default_rng(0)
        impostor = [
            compare(templates[a][1], templates[b][0])
            for a, b in (rng.choice(len(ids), 2, replace=False) for _ in range(2000))
            for a, b in [(ids[a], ids[b])]
        ]
        threshold = float(np.quantile(impostor, 0.99))  # the 1:1 threshold at FAR = 1 %
        sizes, size = [], 2
        while 2 * size <= len(ids):
            sizes.append(size)
            size *= 2
        rows = identification.run_experiment(templates, compare, sizes=sizes, threshold=threshold)
        job_id = str(uuid4())
        self.results_dir.mkdir(parents=True, exist_ok=True)
        path = self.results_dir / f"{job_id}.json"
        path.write_text(
            json.dumps(
                {
                    "config": config_name,
                    "data": "lab database contents",
                    "threshold_far_1pct": threshold,
                    "identities": len(ids),
                    "rows": rows,
                },
                indent=2,
                default=float,
            ),
            encoding="utf-8",
        )
        return job_id, str(path)
