# SPDX-License-Identifier: Apache-2.0
"""Tiny synthetic health-twin generator (placeholder for Synthea in the project)."""
import random
def synthetic_person(seed=1):
    rnd = random.Random(seed)
    return {"identifier": f"INS-{rnd.randint(10**9, 10**10-1)}",
            "records": [{"source": rnd.choice(["hospital", "lab", "watch"]),
                         "heart_rate": rnd.randint(55, 95), "day": d} for d in range(10)]}
