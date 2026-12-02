# Secure Login App

- Frontend: HTML + CSS + JavaScript (`public/`)
- Backend: Node.js + Express (`server.js`)
- Database: SQLite, connected to the backend (`data/app.db`, created automatically)

## Run locally
1. Install Node.js 18+ from https://nodejs.org
2. In this folder run:  `npm install`
3. Run:  `npm start`
4. Open http://localhost:3000

## Deploy free on Render
1. Push this folder to a GitHub repository (do not commit `node_modules` or `data`).
2. On https://render.com choose New > Web Service and connect the repository.
3. Build command: `npm install`   Start command: `npm start`
4. Add environment variables: `NODE_ENV=production` and `JWT_SECRET=<long random string>`.
5. Deploy. Render gives you a public https URL.

## Important notes
- GitHub Pages only hosts static files, so it cannot run this backend. Use Render (or Railway/Fly.io) for the whole app.
- Render's free plan has a temporary disk: the SQLite file resets on redeploy or restart.
  For permanent data, attach a Render persistent disk (paid) and set `DATA_DIR` to its path,
  or switch the database to a free hosted Postgres such as Neon or Supabase.
- Never commit your `.env` file or `JWT_SECRET`.
