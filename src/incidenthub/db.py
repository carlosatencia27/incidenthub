"""Tablas. Las fechas se guardan como texto ISO en UTC: así entran exactas en el hash de la cadena de custodia."""
from __future__ import annotations

import os

from sqlalchemy import JSON, Boolean, Integer, String, Text, create_engine
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker


class Base(DeclarativeBase):
    def as_dict(self) -> dict:
        return {c.key: getattr(self, c.key) for c in self.__table__.columns}


class Incident(Base):
    __tablename__ = "incidents"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    code: Mapped[str] = mapped_column(String(32), index=True)
    title: Mapped[str] = mapped_column(String(300))
    severity: Mapped[str] = mapped_column(String(16))
    status: Mapped[str] = mapped_column(String(20), index=True)
    owner: Mapped[str | None] = mapped_column(String(80))
    entities: Mapped[dict] = mapped_column(JSON)
    techniques: Mapped[list] = mapped_column(JSON)
    first_seen: Mapped[str] = mapped_column(String(40))
    last_seen: Mapped[str] = mapped_column(String(40))
    personal_data: Mapped[bool] = mapped_column(Boolean, default=False)
    root_cause: Mapped[str] = mapped_column(Text, default="")
    merged_into: Mapped[int | None] = mapped_column(Integer, index=True)
    created_at: Mapped[str] = mapped_column(String(40))
    closed_at: Mapped[str | None] = mapped_column(String(40))


class Alert(Base):
    """Alerta de SentinelSOC. El JSON completo se guarda como evidencia; aquí solo lo necesario para listar."""
    __tablename__ = "alerts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    sentinel_id: Mapped[int] = mapped_column(Integer, unique=True)
    incident_id: Mapped[int] = mapped_column(Integer, index=True)
    evidence_id: Mapped[int] = mapped_column(Integer)
    rule: Mapped[str] = mapped_column(String(100))
    title: Mapped[str] = mapped_column(String(300))
    level: Mapped[str] = mapped_column(String(16))
    first_seen: Mapped[str] = mapped_column(String(40))


class Evidence(Base):
    __tablename__ = "evidence"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    incident_id: Mapped[int] = mapped_column(Integer, index=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(String(800), default="")
    source: Mapped[str] = mapped_column(String(80))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(Integer)
    collected_by: Mapped[str] = mapped_column(String(80))
    collected_at: Mapped[str] = mapped_column(String(40))
    custodian: Mapped[str] = mapped_column(String(80))


class Custody(Base):
    __tablename__ = "custody"
    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=False)
    ts: Mapped[str] = mapped_column(String(40))
    incident: Mapped[int | None] = mapped_column(Integer, index=True)
    evidence: Mapped[int | None] = mapped_column(Integer, index=True)
    action: Mapped[str] = mapped_column(String(40))
    actor: Mapped[str] = mapped_column(String(80))
    detail: Mapped[dict] = mapped_column(JSON)
    prev: Mapped[str] = mapped_column(String(64))
    hash: Mapped[str] = mapped_column(String(64))
    mac: Mapped[str] = mapped_column(String(64))


class LabRun(Base):
    __tablename__ = "lab_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[str] = mapped_column(String(40))
    label: Mapped[str] = mapped_column(String(120))
    report: Mapped[dict] = mapped_column(JSON)


def make_session_factory(url: str | None = None):
    engine = create_engine(url or os.environ.get("DATABASE_URL") or "sqlite:///incidenthub.db", pool_pre_ping=True)
    Base.metadata.create_all(engine)
    return sessionmaker(engine, expire_on_commit=False)
