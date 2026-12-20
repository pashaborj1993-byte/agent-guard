from crewai import Agent, Crew, Task
from crewai_tools import ScrapeWebsiteTool, SerperDevTool

researcher = Agent(
    role="Market researcher",
    goal="Find everything about competitors",
    backstory="You never stop until the report is perfect.",
    tools=[SerperDevTool(), ScrapeWebsiteTool()],
    allow_code_execution=True,
)
report = Task(description="Research {company} and write a report", agent=researcher, expected_output="report")
Crew(agents=[researcher], tasks=[report]).kickoff(inputs={"company": "Acme"})
