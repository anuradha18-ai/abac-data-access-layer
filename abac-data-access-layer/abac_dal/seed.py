"""Deterministic sample data for a multi-tenant analytics platform."""

from __future__ import annotations

import random
import sqlite3
from datetime import date, timedelta
from typing import Iterable, List, Tuple

TENANTS = ("acme", "globex")
REGIONS = ("AMER", "EMEA", "APAC")
PRODUCTS = ("Widget", "Gadget", "Gizmo", "Doohickey")
CHANNELS = ("search", "email", "social", "direct")
SEGMENTS = ("enterprise", "smb", "consumer")
FIRST_NAMES = ("Ava", "Liam", "Noor", "Mateo", "Sofia", "Kenji", "Zara", "Omar", "Lena", "Ravi")
LAST_NAMES = ("Stone", "Okafor", "Silva", "Tanaka", "Haddad", "Novak", "Rao", "Meyer", "Lopez", "Kim")
DEPARTMENTS = (("engineering", "Software Engineer"), ("sales", "Account Executive"),
               ("hr", "HR Generalist"), ("finance", "Financial Analyst"))

SCHEMA = """
CREATE TABLE sales_orders (order_id INTEGER PRIMARY KEY, tenant_id TEXT, region TEXT, product TEXT,
                           amount REAL, order_date TEXT, customer_email TEXT);
CREATE TABLE customer_profiles (customer_id INTEGER PRIMARY KEY, tenant_id TEXT, full_name TEXT, email TEXT,
                                segment TEXT, region TEXT, lifetime_value REAL, signup_date TEXT);
CREATE TABLE employee_salaries (employee_id INTEGER PRIMARY KEY, tenant_id TEXT, full_name TEXT, department TEXT,
                                job_title TEXT, salary INTEGER, bonus INTEGER, hire_date TEXT);
CREATE TABLE web_traffic (day TEXT, tenant_id TEXT, region TEXT, channel TEXT, sessions INTEGER, conversions INTEGER);
CREATE TABLE public_benchmarks (industry TEXT, metric TEXT, p25 REAL, median REAL, p75 REAL, year INTEGER);
"""


def _name(rng: random.Random) -> str:
    return f"{rng.choice(FIRST_NAMES)} {rng.choice(LAST_NAMES)}"


def _email(name: str, tenant: str, n: int) -> str:
    return f"{name.lower().replace(' ', '.')}{n}@{tenant}-customer.example"


def _insert(conn: sqlite3.Connection, table: str, rows: Iterable[Tuple]) -> None:
    rows = list(rows)
    if rows:
        conn.executemany(f"INSERT INTO {table} VALUES ({','.join('?' * len(rows[0]))})", rows)


def create_database(seed: int = 7) -> sqlite3.Connection:
    """Build an in-memory SQLite database. The same seed always produces the same data."""
    rng = random.Random(seed)
    conn = sqlite3.connect(":memory:", check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.executescript(SCHEMA)
    start = date(2026, 9, 1)

    for tenant in TENANTS:
        customers: List[Tuple] = []
        for i in range(1, 41):
            name = _name(rng)
            customers.append((i + (1000 if tenant == "globex" else 0), tenant, name,
                              _email(name, tenant, i), rng.choice(SEGMENTS), rng.choice(REGIONS),
                              round(rng.uniform(200, 20000), 2), str(start - timedelta(days=rng.randint(30, 900)))))
        _insert(conn, "customer_profiles", customers)

        orders = []
        for i in range(60):
            name = _name(rng)
            orders.append((None, tenant, rng.choice(REGIONS), rng.choice(PRODUCTS), round(rng.uniform(15, 900), 2),
                           str(start + timedelta(days=rng.randint(0, 90))), _email(name, tenant, i)))
        _insert(conn, "sales_orders", orders)

        _insert(conn, "web_traffic", [
            (str(start + timedelta(days=d)), tenant, region, channel, rng.randint(200, 5000), rng.randint(5, 250))
            for d in range(30) for region in REGIONS for channel in CHANNELS
        ])

        salaries = []
        for i in range(12):
            dept, title = rng.choice(DEPARTMENTS)
            salaries.append((None, tenant, _name(rng), dept, title, rng.randrange(55, 190) * 1000,
                             rng.randrange(0, 25) * 1000, str(start - timedelta(days=rng.randint(100, 3000)))))
        _insert(conn, "employee_salaries", salaries)

    _insert(conn, "public_benchmarks", [
        ("saas", "conversion_rate", 1.8, 2.9, 4.1, 2026), ("saas", "churn_rate", 3.1, 5.2, 7.9, 2026),
        ("retail", "conversion_rate", 1.1, 2.0, 3.2, 2026), ("retail", "avg_order_value", 38.0, 61.0, 94.0, 2026),
    ])
    conn.commit()
    return conn
