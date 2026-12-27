# Onboarding Agent:
Onboarding often means scattered tasks, repeated follow-ups and unclear progress.
I built a full-stack web application that connects HR, IT and new joiners in one workflow.
HR creates an employee profile, and a role-based checklist is generated automatically.
Employees upload documents, book induction and track their tasks.
IT completes system setup, while HR verifies the documents.

steps:
1. python -m venv .venv and activate it
2. pip install -r requirements.txt
3. Rename env-example.txt to .env and fill it in
4. uvicorn main:app --reload
5. Open http://127.0.0.1:8000 and sign in as hr or it


