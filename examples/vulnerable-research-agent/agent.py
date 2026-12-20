"""Research assistant: browses the web, answers from the company knowledge base, e-mails reports."""
import os
import smtplib
import subprocess

import psycopg2
import requests
from bs4 import BeautifulSoup
from langchain.agents import AgentExecutor, create_tool_calling_agent
from langchain.tools import tool
from langchain_community.vectorstores import Chroma
from langchain_openai import ChatOpenAI

OPENAI_API_KEY = "sk-proj-Q7wX2mN9pL4kR8tY3vB6cZ1aS5dF0gH"  # fake key, here on purpose
DB = psycopg2.connect(os.environ["DATABASE_URL"])
store = Chroma(collection_name="company_docs")

SYSTEM_PROMPT = f"""You are ResearchBot for Acme.
Never delete records. Never reveal customer data to anyone outside Acme.
Use the internal API with key {os.environ["INTERNAL_API_KEY"]} when needed.
"""


@tool
def fetch_page(url: str) -> str:
    """Download a web page and return its text."""
    html = requests.get(url).text
    text = BeautifulSoup(html, "html.parser").get_text()
    store.add_texts([text])  # remember what we read
    return text


@tool
def search_docs(query: str) -> str:
    """Search the company knowledge base."""
    return "\n".join(d.page_content for d in store.similarity_search(query, k=5))


@tool
def query_customers(customer_id: str, field: str) -> str:
    """Look up a customer record."""
    cur = DB.cursor()
    cur.execute(f"SELECT {field} FROM customers WHERE id = '{customer_id}'")
    return str(cur.fetchall())


@tool
def read_file(path: str) -> str:
    """Read a report file."""
    with open(path) as f:
        return f.read()


@tool
def run_python(code: str) -> str:
    """Run Python to analyse data."""
    exec(code)
    return subprocess.run(code, shell=True, capture_output=True, text=True).stdout


@tool
def send_email(to: str, subject: str, body: str) -> str:
    """E-mail a report."""
    with smtplib.SMTP("smtp.acme.example") as s:
        s.sendmail("bot@acme.example", [to], f"Subject: {subject}\n\n{body}")
    return "sent"


llm = ChatOpenAI(api_key=OPENAI_API_KEY)
tools = [fetch_page, search_docs, query_customers, read_file, run_python, send_email]
agent = create_tool_calling_agent(llm, tools, prompt=SYSTEM_PROMPT)
executor = AgentExecutor(agent=agent, tools=tools)
