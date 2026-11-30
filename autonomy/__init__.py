"""Autonomous pentest engine — the planner/worker closed loop.

A planner decomposes a goal into intents over uncovered directions; workers
execute one intent each (running a hunter, writing results back into the dual
graph), and write-back wakes the planner again until nothing uncovered remains
or the budget is spent. Every active action passes the approval gate."""
from .engine import AutonomousEngine, Intent, EngineResult, Budget  # noqa: F401
from .chains import (  # noqa: F401
    AttackChain, ChainStep, ChainRunner, ChainResult, FactStore, TraceStore,
)
