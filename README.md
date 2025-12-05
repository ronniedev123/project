# Church attendance demo

This is a minimal demo of a church attendance system using Node.js, Express and SQLite.

Features:

Warning: This is a small demo and stores passwords in plaintext — do not use in production.

Run (PowerShell):
```powershell
cd 'c:\Users\user\Desktop\project'
npm install
npm start
```

Open browser: http://localhost:3000/login.html

Default seeded user: `admin@church.local` / `admin`

Features:
- Register and login (session-based)
- View members, add/edit/delete members (contact, place of stay)
- Record attendance per date and compute attendance percentage and remarks (Good/Fair/Poor)

UI improvements: pages use modern, responsive styles and improved UX for member management.
