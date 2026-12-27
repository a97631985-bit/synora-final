# Synora AI — Adaptive Calm Productivity

AI study planner built with Flask, Postgres and Google Gemini. Hosted on **Vercel**.

## Features
- **Study Planner** — upload a syllabus PDF, pick exam + subject + exam date, and choose **when you study**
  (from time, until time) and **hours per day**. Gemini splits the syllabus into ordered topics, then the planner
  schedules them into real time slots inside your window, with breaks, a weekly revision day and a final revision day.
  Missed sessions are re-placed into free time before the exam. Everything is saved to the database and appears in Tasks.
- **Dashboard / Tasks / Calendar / Fix My Day**, **AI Quiz**, **Focus Mode**, **Community**, **Feedback**.
- **Accounts** — guests get a private profile tied to their browser; signing up moves their tasks and plans into the new account.

## Deploy on Vercel
1. Create a Postgres database (Neon, Supabase or Vercel Postgres) and copy its connection string.
2. Import this repo in Vercel (Framework: Other). `app.py` is detected as the Flask entry point.
3. Add the environment variables from `.env.example` (at minimum `GEMINI_API_KEY`, `SYNORA_SECRET`, `DATABASE_URL`,
   `ADMIN_KEY`, `ADMIN_EMAIL`). The app refuses to start on Vercel without `SYNORA_SECRET` and `DATABASE_URL`
   so data is never silently lost.
4. Deploy. Tables are created on first start.

## Run locally
```bash
pip install -r requirements.txt
cp .env.example .env        # or export the variables
export GEMINI_API_KEY=your_key
python app.py               # http://localhost:5001  (SQLite is used when DATABASE_URL is empty)
```

## Layout
```
app.py            Flask backend, APIs, Gemini integration
vercel.json       Vercel function settings
public/           Landing page, legal pages, logo, favicon, app icons, manifest
static/           Static assets used by templates
templates/        Jinja templates (_study_window.html = study from/until/hours fields)
```

## Notes
- Vercel limits request bodies to ~4.5 MB, so uploads are capped at 4 MB there (PDF syllabus, community images).
- Password-reset emails use Resend (`RESEND_API_KEY`, `MAIL_FROM`). Without them no reset email is sent.
- Timezone for "today" and the study window is `SYNORA_TZ` (default `Asia/Kolkata`).
