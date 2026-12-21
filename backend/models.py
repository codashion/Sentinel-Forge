
from sqlalchemy import (
    Column, Integer, String, Text, DateTime,
    ForeignKey, Boolean, JSON, func, UniqueConstraint
)
from sqlalchemy.orm import relationship
from .database import Base

class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    username = Column(String(100), unique=True, nullable=False)
    email = Column(String(255), unique=True, nullable=False)
    role = Column(String(50), default="analyst")
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    incidents = relationship("Incident", back_populates="assignee")


class DataSource(Base):
    __tablename__ = "data_sources"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(150), nullable=False)
    source_type = Column(String(50), nullable=False)
    description = Column(Text)
    is_active = Column(Boolean, default=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    events = relationship("SecurityEvent", back_populates="source")

class SecurityEvent(Base):
    __tablename__ = "security_events"

    id = Column(Integer, primary_key=True, index=True)
    source_id = Column(Integer, ForeignKey("data_sources.id"))
    event_type = Column(String(100), nullable=False)
    host = Column(String(255), nullable=False)
    severity = Column(String(30), nullable=False)
    source_ip = Column(String(45))
    destination_ip = Column(String(45))
    username = Column(String(100))
    raw_log = Column(Text)
    event_metadata = Column(JSON)
    timestamp = Column(DateTime(timezone=True), server_default=func.now())

    source = relationship("DataSource", back_populates="events")
    alerts = relationship("Alert", back_populates="event")


class Alert(Base):
    __tablename__ = "alerts"
    __table_args__ = (
        UniqueConstraint(
            "event_id",
            "rule_id",
            name="uq_alert_event_rule"
        ),
    )
    id = Column(Integer, primary_key=True, index=True)
    event_id = Column(Integer, ForeignKey("security_events.id"))
    rule_id = Column(String(100), nullable=True)
    evidence = Column(JSON, default=dict)
    title = Column(String(255), nullable=False)
    description = Column(Text)
    severity = Column(String(30), default="low")
    risk_score = Column(Integer, default=0)
    status = Column(String(30), default="open")
    mitre_technique = Column(String(50))
    created_at = Column(DateTime(timezone=True), server_default=func.now())

    event = relationship("SecurityEvent", back_populates="alerts")
    incidents = relationship("Incident", back_populates="alert")


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    alert_id = Column(Integer, ForeignKey("alerts.id"))
    title = Column(String(255), nullable=False)
    description = Column(Text)
    severity = Column(String(30), default="low")
    status = Column(String(30), default="open")
    assigned_to = Column(Integer, ForeignKey("users.id"))
    created_at = Column(DateTime(timezone=True), server_default=func.now())
    resolved_at = Column(DateTime(timezone=True))

    alert = relationship("Alert", back_populates="incidents")
    assignee = relationship("User", back_populates="incidents")


class AuditLog(Base):
    __tablename__ = "audit_logs"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id"))
    action = Column(String(150), nullable=False)
    details = Column(Text)
    created_at = Column(DateTime(timezone=True), server_default=func.now())
