"""Festivos de Colombia para contar días hábiles (Ley 51 de 1983, "Ley Emiliani": varios se corren al lunes).

Calculados para el laboratorio (2026 igual que ComplianceFlow; 2027 desde la Pascua del 28 de marzo). Verifíquelos con el
calendario oficial antes de usarlos en un caso real.
"""
from datetime import date, timedelta

FESTIVOS = {date.fromisoformat(d) for d in [
    "2026-01-01", "2026-01-12", "2026-03-23", "2026-04-02", "2026-04-03", "2026-05-01", "2026-05-18", "2026-06-08",
    "2026-06-15", "2026-06-29", "2026-07-20", "2026-08-07", "2026-08-17", "2026-10-12", "2026-11-02", "2026-11-16",
    "2026-12-08", "2026-12-25",
    "2027-01-01", "2027-01-11", "2027-03-22", "2027-03-25", "2027-03-26", "2027-05-01", "2027-05-10", "2027-05-31",
    "2027-06-07", "2027-07-05", "2027-07-20", "2027-08-07", "2027-08-16", "2027-10-18", "2027-11-01", "2027-11-15",
    "2027-12-08", "2027-12-25"]}


def add_business_days(start: date, days: int) -> date:
    """Suma días hábiles (sin sábados, domingos ni festivos), empezando a contar el día siguiente."""
    d, n = start, 0
    while n < days:
        d += timedelta(days=1)
        if d.weekday() < 5 and d not in FESTIVOS:
            n += 1
    return d
