"""Open-set 1:N identification experiment (ISO/IEC 19795-1 style).

For a gallery of N enrolled identities, mate searches (the person IS enrolled) and non-mate
searches (the person is NOT enrolled) give:
- rank-1 identification rate: the best candidate is the right person;
- false identification rate (FPIR): a non-enrolled person still gets a candidate >= threshold;
- non-identification rate: an enrolled person gets no candidate >= threshold;
- FNIR = 1 - P(best candidate is the mate AND >= threshold).
They are reported next to the 1:1 FAR/FRR at the SAME threshold, and the FPIR predicted from the
1:1 FAR: 1 - (1 - FAR)^N. That growth with N is why 1:N identification is not admissible for
this use case (and not used in production).
"""

import numpy as np


def run_experiment(templates, compare, *, sizes, threshold, seed=0):
    """templates: identity -> list of at least two templates. Returns one row per gallery size."""
    ids = sorted(templates)
    if len(ids) < 2 * max(sizes):
        raise ValueError("need at least 2 x the largest gallery size in distinct identities")
    order = [ids[k] for k in np.random.default_rng(seed).permutation(len(ids))]
    rows = []
    for size in sizes:
        gallery, outsiders = order[:size], order[size : 2 * size]
        refs = [templates[g][0] for g in gallery]
        mate_hits = non_id = correct_above = 0
        mate_scores = []
        for k, ident in enumerate(gallery):
            scores = np.array([compare(templates[ident][1], r) for r in refs])
            best = int(scores.argmax())
            mate_hits += best == k
            non_id += scores[best] < threshold
            correct_above += best == k and scores[best] >= threshold
            mate_scores.append(scores[k])
        false_id, impostor_scores = 0, []
        for ident in outsiders:
            scores = np.array([compare(templates[ident][0], r) for r in refs])
            false_id += scores.max() >= threshold
            impostor_scores.extend(scores)
        far = float(np.mean(np.array(impostor_scores) >= threshold))
        rows.append(
            {
                "gallery_size": size,
                "n_mate_searches": len(gallery),
                "n_nonmate_searches": len(outsiders),
                "rank1_identification_rate": mate_hits / len(gallery),
                "false_identification_rate": false_id / len(outsiders),
                "non_identification_rate": non_id / len(gallery),
                "correct_above_threshold_rate": correct_above / len(gallery),
                "fnir": 1 - correct_above / len(gallery),
                "far_1to1": far,
                "frr_1to1": float(np.mean(np.array(mate_scores) < threshold)),
                "expected_fpir_from_far": 1 - (1 - far) ** size,
            }
        )
    return rows
