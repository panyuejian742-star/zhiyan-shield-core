"""Cooperative per-request budget for the standalone core."""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
import time


class RunBudgetExceeded(RuntimeError):
    pass


class ServiceBusy(RuntimeError):
    pass


class DependencyUnavailable(RuntimeError):
    pass


@dataclass
class RunBudget:
    deadline: float
    max_calls: int
    calls: int = 0
    run_id: str | None = None

    def remaining(self):
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise RunBudgetExceeded("Task execution deadline exceeded")
        return remaining

    def consume_call(self):
        self.remaining()
        if self.calls >= self.max_calls:
            raise RunBudgetExceeded("Task model-call budget exceeded")
        self.calls += 1


current_budget: ContextVar[RunBudget | None] = ContextVar("run_budget", default=None)


def check_budget():
    budget = current_budget.get()
    if budget is not None:
        budget.remaining()


@contextmanager
def execution_budget(seconds, max_calls, run_id=None):
    budget = RunBudget(time.monotonic() + seconds, max_calls, run_id=run_id)
    token = current_budget.set(budget)
    try:
        yield budget
        budget.remaining()
    finally:
        current_budget.reset(token)
