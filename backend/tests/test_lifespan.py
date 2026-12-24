"""The API lifespan starts the optional in-process scheduler and stops it cleanly."""

from __future__ import annotations

import asyncio

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from golekthreat import main as main_module
from golekthreat.config import settings


@pytest.fixture()
def isolated_lifespan(monkeypatch: pytest.MonkeyPatch, tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'lifespan.db'}")
    session_factory = sessionmaker(bind=engine, autoflush=False, autocommit=False)
    monkeypatch.setattr(main_module, "engine", engine)
    monkeypatch.setattr(main_module, "SessionLocal", session_factory)
    monkeypatch.setattr(main_module, "drop_legacy_columns", lambda bind=None: None)
    monkeypatch.setattr(main_module, "seed_playbooks", lambda db: None)
    monkeypatch.setattr(main_module, "bootstrap_admin", lambda db: None)
    yield engine
    engine.dispose()


def test_lifespan_starts_and_stops_the_scheduler_when_enabled(
    monkeypatch: pytest.MonkeyPatch, isolated_lifespan
) -> None:
    events: list[str] = []

    async def fake_loop(stop_event: asyncio.Event) -> None:
        events.append("started")
        await stop_event.wait()
        events.append("stopped")

    monkeypatch.setattr(main_module, "scheduler_loop", fake_loop)
    monkeypatch.setattr(settings, "golek_scheduler_enabled", True)

    async def run() -> None:
        async with main_module.lifespan(main_module.app):
            await asyncio.sleep(0)
            assert events == ["started"]

    asyncio.run(run())
    assert events == ["started", "stopped"]


def test_lifespan_does_not_start_the_scheduler_when_disabled(
    monkeypatch: pytest.MonkeyPatch, isolated_lifespan
) -> None:
    started = False

    async def fake_loop(stop_event: asyncio.Event) -> None:
        nonlocal started
        started = True

    monkeypatch.setattr(main_module, "scheduler_loop", fake_loop)
    monkeypatch.setattr(settings, "golek_scheduler_enabled", False)

    async def run() -> None:
        async with main_module.lifespan(main_module.app):
            await asyncio.sleep(0)

    asyncio.run(run())
    assert started is False


def test_lifespan_cancels_a_scheduler_that_does_not_stop_in_time(
    monkeypatch: pytest.MonkeyPatch, isolated_lifespan
) -> None:
    cancelled = False

    async def stuck_loop(stop_event: asyncio.Event) -> None:
        nonlocal cancelled
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            cancelled = True
            raise

    monkeypatch.setattr(main_module, "scheduler_loop", stuck_loop)
    monkeypatch.setattr(main_module, "asyncio", _ShortWaitAsyncio())
    monkeypatch.setattr(settings, "golek_scheduler_enabled", True)

    async def run() -> None:
        async with main_module.lifespan(main_module.app):
            await asyncio.sleep(0)

    asyncio.run(run())
    assert cancelled is True


class _ShortWaitAsyncio:
    """Proxy the real asyncio module but cap the shutdown wait at 0.01s."""

    def __getattr__(self, name):
        return getattr(asyncio, name)

    @staticmethod
    async def wait_for(awaitable, timeout):
        return await asyncio.wait_for(awaitable, timeout=0.01)
