# Flask Web Security Lab

An analysis of SQL injection and stored cross-site scripting in an intentionally vulnerable Flask application.

## Overview

I completed this project as part of **CS 458/558: Introduction to Computer Security** at **Binghamton University**. The course provided a Flask application where users could log in, share posts, search for content, and update their profiles.

I examined how the application handled user input and analyzed four vulnerabilities affecting authentication, private posts, password updates, and profile descriptions. For each finding, I explained the cause, its effect on the application, and a possible mitigation.

## Technologies

Python, Flask, SQLite, Jinja, HTML, SQL, and JavaScript.

## Findings

| Feature | Finding and impact | Recommended mitigation |
| --- | --- | --- |
| Login | SQL injection allows the password check to be bypassed. | Use parameterized queries for authentication and session creation. |
| Post search | SQL injection removes the public-post restriction and exposes private posts. | Bind search values as parameters while keeping the visibility condition in the SQL statement. |
| Password updates | SQL injection changes the account targeted by an update, allowing another user's password to be changed. | Use a parameterized update that retains the session account and old-password checks. |
| Profile descriptions | Stored XSS causes saved JavaScript to execute when a description is displayed. A JavaScript-accessible session cookie can then be exposed. | Escape user-controlled output, sanitize any permitted HTML, and enable HttpOnly for the session cookie. |

## My Contribution

- Analyzed SQL query construction in the login, search, and password-update functions.
- Examined how Jinja template rendering allowed stored scripts to execute.
- Documented local lab inputs and explained how they affected application behavior.
- Recommended parameterized queries, output encoding, HTML sanitization, and cookie protection.

The Flask application was supplied as course starter code. My contribution was the vulnerability analysis and mitigation write-up.

## Running the Original Lab Locally

These commands assume the course starter files, including `app.py`, `templates/`, and `requirements.txt`, are available in your working directory.

```bash
python3 -m venv .venv
source .venv/bin/activate
python3 -m pip install -r requirements.txt
python3 -m flask --app app run --host 127.0.0.1 --port 5000
```

Open <http://127.0.0.1:5000> in your browser. The original application uses an in-memory SQLite database with sample accounts and posts; restarting the application resets its data.

## What I Learned

This project helped me understand how user input can change application behavior when it is interpreted as SQL or HTML. Removing a few keywords does not address the underlying problem. Parameterized queries keep input values separate from SQL instructions, while output encoding helps the browser display user content as text.

I also learned why cookie protection and safe template rendering serve different purposes: HttpOnly restricts JavaScript access to the session cookie, while output encoding addresses the script injection itself.

## Project Status

The analysis and mitigation recommendations are complete. The recommendations have not yet been implemented and regression-tested as part of this repository.

Planned improvements:

- Implement parameterized queries in the affected database operations.
- Correct the rendering of user-controlled descriptions and enable HttpOnly cookies.
- Add regression tests for the fixes and normal application behavior.

## Author

**Harry Do** — Binghamton University
