"""Cloud bucket candidate generation (names only — passive).

Generating candidate names touches nothing. VERIFYING a bucket (listing it) is
a separate, guarded step in recon.sources — and even then it's list-only, never
GetObject (ARGUS hard rule).
"""
from __future__ import annotations

import re

from recon.model import BucketCandidate

_SUFFIXES = ("", "-prod", "-production", "-dev", "-staging", "-stage", "-test",
             "-qa", "-backup", "-backups", "-assets", "-static", "-media",
             "-uploads", "-files", "-data", "-logs", "-public", "-private",
             "-cdn", "-images", "-img", "-archive", "-internal")


def _seeds_from(values) -> list[str]:
    seeds: set[str] = set()
    for v in values or []:
        v = (v or "").lower().strip()
        v = re.sub(r"^https?://", "", v)
        v = v.split("/")[0]                       # host only
        v = re.sub(r"^\*\.", "", v)               # drop wildcard
        host = v
        apex = ".".join(host.split(".")[-2:]) if "." in host else host
        label = apex.split(".")[0]
        for s in (host.replace(".", "-"), apex.replace(".", "-"), label):
            if s:
                seeds.add(s)
    return sorted(seeds)


def generate_bucket_candidates(values, providers=("s3", "gcs", "azure")) -> list[BucketCandidate]:
    seeds = _seeds_from(values)
    out: list[BucketCandidate] = []
    seen: set[str] = set()
    for seed in seeds:
        for suf in _SUFFIXES:
            name = f"{seed}{suf}"
            if not re.match(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$", name):
                continue
            for prov in providers:
                key = (prov, name)
                if key in seen:
                    continue
                seen.add(key)
                if prov == "s3":
                    url = f"https://{name}.s3.amazonaws.com/"
                elif prov == "gcs":
                    url = f"https://storage.googleapis.com/{name}/"
                else:  # azure
                    url = f"https://{name}.blob.core.windows.net/"
                out.append(BucketCandidate(name=name, provider=prov, url=url))
    return out
