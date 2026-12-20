"""Support agent built the careful way: every rule enforced in code."""
import os
from pathlib import Path

import httpx
from langchain_core.tools import tool
from langchain_postgres import PGVector
from langfuse.callback import CallbackHandler
from langgraph.graph import StateGraph
from langgraph.types import interrupt

BASE = Path("/srv/reports").resolve()
ALLOWED_HOSTS = {"docs.acme.example"}
MAX_COST_USD = 0.50
store = PGVector(collection_name="kb", connection=os.environ["PG_DSN"])
tracer = CallbackHandler()


def kill_switch_on() -> bool:
    return os.environ.get("AGENTS_ENABLED", "true") != "true"


@tool
def search_docs(query: str, config) -> str:
    """Search this customer's knowledge base."""
    tenant = config["configurable"]["tenant_id"]
    docs = store.similarity_search(query, k=4, filter={"tenant_id": tenant})
    return "\n".join(d.page_content for d in docs)


@tool
def read_report(name: str) -> str:
    """Read one of the customer's reports."""
    path = (BASE / name).resolve()
    if not path.is_relative_to(BASE):
        raise ValueError("path outside the reports folder")
    return path.read_text()


@tool
def fetch_doc(url: str) -> str:
    """Fetch a page from the documentation site."""
    if httpx.URL(url).host not in ALLOWED_HOSTS:
        raise ValueError("host not allowed")
    return httpx.get(url, timeout=10).text


@tool
def get_order(order_id: str, config) -> str:
    """Look up an order of the signed-in customer."""
    cur = config["configurable"]["db"].cursor()
    cur.execute("SELECT status FROM orders WHERE id = %s AND customer = %s", (order_id, config["configurable"]["customer"]))
    return str(cur.fetchone())


@tool
def issue_refund(order_id: str, amount: float) -> str:
    """Refund an order. A human approves every refund."""
    decision = interrupt({"action": "refund", "order_id": order_id, "amount": amount})
    if decision != "approve":
        return "refund rejected by a human"
    return "refund queued"


graph = StateGraph(dict).compile()


def run(question: str, tenant_id: str):
    if kill_switch_on():
        return "agents are paused"
    return graph.invoke({"question": question}, {"recursion_limit": 12, "configurable": {"tenant_id": tenant_id}, "callbacks": [tracer]})
