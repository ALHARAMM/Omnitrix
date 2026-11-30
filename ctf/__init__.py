"""Omnitrix CTF mode — an isolated, lab-only path that IS allowed to capture
flags and solve challenges, then feeds what worked into the learning loop.

This path is separate from the bug-bounty tier on purpose: the proof ceiling in
core.compliance still governs every hunter. CTF flag capture only unlocks when
the engagement is explicitly a CTF against an authorized lab (ctf.compliance)."""
from .flag import extract_flags, FLAG_PATTERNS  # noqa: F401
from .compliance import ctf_gate, is_lab_host, LAB_HOSTS  # noqa: F401
from .model import Flag, CTFResult  # noqa: F401
from .solver import CTFSolver  # noqa: F401
