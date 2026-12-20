import asyncio
import sqlite3

from agents import Agent, Runner, function_tool

db = sqlite3.connect("crm.db")


@function_tool
def lookup_customer(customer_id: str) -> str:
    """Return the customer's record."""
    return str(db.execute("SELECT * FROM customers WHERE id = " + "'" + customer_id + "'").fetchall())


@function_tool
def delete_customer(customer_id: str) -> str:
    """Delete a customer."""
    db.execute("DELETE FROM customers WHERE id = ?", (customer_id,))
    return "deleted"


agent = Agent(name="CRM bot", instructions="Help the sales team. Do not delete customers unless asked twice.", tools=[lookup_customer, delete_customer])


async def main(msg: str):
    result = await Runner.run(agent, msg)
    print(result.final_output)

asyncio.run(main("clean up duplicate customers"))
