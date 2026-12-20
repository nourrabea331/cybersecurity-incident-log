# Cybersecurity Incident Log (Flask + SQLite)

## Run it
1. Install Python 3.9 or newer.
2. In this folder run:

       pip install -r requirements.txt
       python app.py

3. Open http://127.0.0.1:5000

The first run creates `incident_log.db` from `schema.sql` and adds three demo accounts.
To start over, stop the app and delete `incident_log.db`.

## Demo accounts (change or replace them before showing anyone else)
| Role    | Email               | Password   |
|---------|---------------------|------------|
| Admin   | admin@example.com   | admin123   |
| Analyst | analyst@example.com | analyst123 |
| Manager | manager@example.com | manager123 |

## The four functions
1. Log in with roles: admin manages users, analyst and manager work on incidents.
2. Log an incident: title, description, date, detection method, source, affected assets.
3. Classify an incident: category and severity (analyst or manager).
4. Assign and update status: a manager assigns an analyst; the assigned analyst or a manager
   moves the status; only a manager can close. Closed incidents are read-only. Every change is
   saved in the status history.

## Security built in
Passwords are hashed, all SQL uses parameters, pages escape user text, every form has a CSRF
token, and each page checks the user's role on the server.

## Files
app.py (routes), schema.sql (database), templates/ (pages), static/style.css
