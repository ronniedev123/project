const express = require('express');
const path = require('path');
const sqlite3 = require('sqlite3').verbose();
const session = require('express-session');
let SQLiteStore; // optional
try {
  SQLiteStore = require('connect-sqlite3')(session);
} catch (e) {
  // Will fall back to default MemoryStore below if module not installed.
  console.warn('connect-sqlite3 not installed — falling back to in-memory session store.\nRun `npm install` in the project folder to enable persistent sessions.');
}
const bcrypt = require('bcryptjs');

const app = express();
const PORT = process.env.PORT || 3000;

const DB_FILE = path.join(__dirname, 'church.db');
const db = new sqlite3.Database(DB_FILE);

// Use Express built-in body parsers (modern style)
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
const sessionOptions = {
  secret: process.env.SESSION_SECRET || 'change-this-secret',
  resave: false,
  saveUninitialized: false,
  cookie: { maxAge: 30 * 24 * 60 * 60 * 1000 } // 30 days
};
if (SQLiteStore) {
  sessionOptions.store = new SQLiteStore({ db: 'sessions.sqlite', dir: __dirname });
} else {
  console.warn('Using MemoryStore for sessions. Sessions will not persist across restarts.');
}
app.use(session(sessionOptions));

// Serve static files from project root
app.use(express.static(__dirname));

// Initialize DB and seed data
db.serialize(() => {
  db.run(`CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE,
    password TEXT,
    role TEXT DEFAULT 'user',
    theme TEXT DEFAULT NULL
  )`);

  // Ensure users table has role column (migration for existing DBs)
  db.all("PRAGMA table_info(users)", (err, cols) => {
    if (!err && cols) {
      const names = cols.map(c => c.name);
      if (!names.includes('role')) {
        db.run("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'", (err2) => {
          if (err2) console.error('Failed to add role column to users:', err2);
          else {
            console.log('Added role column to users table');
            // If an admin user exists by email, ensure they have admin role
            db.run("UPDATE users SET role = 'admin' WHERE email = ?", ['admin@church.local'], () => {});
          }
        });
      }
      if (!names.includes('theme')) {
        db.run("ALTER TABLE users ADD COLUMN theme TEXT DEFAULT NULL", (err3) => {
          if (err3) console.error('Failed to add theme column to users:', err3);
          else console.log('Added theme column to users table');
        });
      }
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS members (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT
  )`);

  // Ensure members table has contact and place columns (migration for existing DB)
  db.all("PRAGMA table_info(members)", (err, cols) => {
    if (!err && cols) {
      const names = cols.map(c => c.name);
      if (!names.includes('contact')) {
        db.run('ALTER TABLE members ADD COLUMN contact TEXT');
      }
      if (!names.includes('place')) {
        db.run('ALTER TABLE members ADD COLUMN place TEXT');
      }
    }
  });

  db.run(`CREATE TABLE IF NOT EXISTS attendance (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    member_id INTEGER,
    date TEXT,
    present INTEGER,
    FOREIGN KEY(member_id) REFERENCES members(id)
  )`);

  // Seed a sample admin user if none
  db.get('SELECT COUNT(*) AS cnt FROM users', (err, row) => {
    if (!err && row && row.cnt === 0) {
      const hashed = bcrypt.hashSync('admin', 10);
      db.run('INSERT INTO users (email, password, role) VALUES (?, ?, ?)', ['admin@church.local', hashed, 'admin']);
      console.log('Seeded default user: admin@church.local / admin (password hashed)');
    }
  });

  // Seed members if none
  db.get('SELECT COUNT(*) AS cnt FROM members', (err, row) => {
    if (!err && row && row.cnt === 0) {
      const members = ['John Doe', 'Mary Smith', 'Peter Johnson', 'Anna Lee'];
      const stmt = db.prepare('INSERT INTO members (name) VALUES (?)');
      members.forEach(m => stmt.run(m));
      stmt.finalize();
      console.log('Seeded members');
    }
  });
});

// Auth helpers
function requireLogin(req, res, next) {
  if (req.session && req.session.userId) return next();
  return res.status(401).json({ error: 'Unauthorized' });
}

function requireAdmin(req, res, next) {
  if (req.session && req.session.role === 'admin') return next();
  return res.status(403).json({ error: 'Forbidden' });
}

app.post('/api/register', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Missing email or password' });
  bcrypt.hash(password, 10, (err, hash) => {
    if (err) {
      console.error('Error hashing password for register:', err);
      return res.status(500).json({ error: 'Server error' });
    }
    // default role: user
    db.run('INSERT INTO users (email, password, role, theme) VALUES (?, ?, ?, ?)', [email, hash, 'user', null], function(err) {
      if (err) {
        console.error('Error inserting user during register:', err);
        return res.status(400).json({ error: 'Email already in use' });
      }
      req.session.userId = this.lastID;
      req.session.theme = null;
      res.json({ ok: true });
    });
  });
});

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: 'Missing email or password' });
  try {
    db.get('SELECT id, password, role, theme FROM users WHERE email = ?', [email], (err, row) => {
      if (err) {
        console.error('DB error on login (db.get):', err);
        return res.status(500).json({ error: 'Server error' });
      }
      if (!row) {
        return res.status(401).json({ error: 'Invalid credentials' });
      }
      bcrypt.compare(password, row.password, (err2, same) => {
        if (err2) {
          console.error('Bcrypt compare error on login:', err2);
          return res.status(500).json({ error: 'Server error' });
        }
        if (!same) return res.status(401).json({ error: 'Invalid credentials' });
        req.session.userId = row.id;
        req.session.role = row.role;
        req.session.theme = row.theme || null;
        res.json({ ok: true });
      });
    });
  } catch (ex) {
    console.error('Unexpected error in login handler:', ex);
    res.status(500).json({ error: 'Server error' });
  }
});

app.get('/api/logout', (req, res) => {
  req.session.destroy(err => {
    res.redirect('/index.html');
  });
});

// Get or set user theme preference (stored in session). GET returns { theme } if set.
app.get('/api/user/theme', (req, res) => {
  try {
    if (req.session && req.session.userId) {
      // prefer persisted value from DB
      db.get('SELECT theme FROM users WHERE id = ?', [req.session.userId], (err, row) => {
        if (err) return res.json({ theme: req.session && req.session.theme ? req.session.theme : null });
        return res.json({ theme: (row && row.theme) ? row.theme : (req.session.theme || null) });
      });
      return;
    }
    return res.json({ theme: req.session && req.session.theme ? req.session.theme : null });
  } catch (ex) {
    return res.json({ theme: null });
  }
});

app.post('/api/user/theme', requireLogin, (req, res) => {
  const theme = req.body && req.body.theme;
  if (!theme) return res.status(400).json({ error: 'Missing theme' });
  // persist to DB for the logged-in user
  db.run('UPDATE users SET theme = ? WHERE id = ?', [theme, req.session.userId], function(err) {
    if (err) {
      console.error('Failed to persist theme for user:', err);
      // still keep in session as fallback
      req.session.theme = theme;
      return res.status(500).json({ error: 'DB error' });
    }
    req.session.theme = theme;
    res.json({ ok: true, theme });
  });
});

app.get('/api/members', requireLogin, (req, res) => {
  // Return members with contact, place, attendance percent and remark
  db.all('SELECT id, name, contact, place FROM members ORDER BY name', (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    // compute total distinct attendance dates
    db.get('SELECT COUNT(DISTINCT date) AS cnt FROM attendance', (err2, row) => {
      const totalDates = (row && row.cnt) ? row.cnt : 0;
      if (totalDates === 0) {
        // no attendance recorded yet
        const out = rows.map(m => ({ id: m.id, name: m.name, contact: m.contact || '', place: m.place || '', attendancePercent: 0, remark: 'No data' }));
        return res.json(out);
      }
      // for each member compute present count
      const stmt = db.prepare('SELECT SUM(present) AS presentCount FROM attendance WHERE member_id = ?');
      const promises = rows.map(m => new Promise((resolve) => {
        db.get('SELECT SUM(present) AS presentCount FROM attendance WHERE member_id = ?', [m.id], (err3, r3) => {
          const present = (r3 && r3.presentCount) ? r3.presentCount : 0;
          const percent = Math.round((present / totalDates) * 100);
          let remark = 'Poor';
          if (percent >= 75) remark = 'Good';
          else if (percent >= 50) remark = 'Fair';
          resolve({ id: m.id, name: m.name, contact: m.contact || '', place: m.place || '', attendancePercent: percent, remark });
        });
      }));
      Promise.all(promises).then(results => res.json(results));
    });
  });
});

// Create member
app.post('/api/members', requireLogin, (req, res) => {
  const { name, contact, place } = req.body;
  if (!name) return res.status(400).json({ error: 'Missing name' });
  db.run('INSERT INTO members (name, contact, place) VALUES (?, ?, ?)', [name, contact || '', place || ''], function(err) {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json({ ok: true, id: this.lastID });
  });
});

// Update member
app.put('/api/members/:id', requireLogin, (req, res) => {
  const id = req.params.id;
  const { name, contact, place } = req.body;
  if (!name) return res.status(400).json({ error: 'Missing name' });
  db.run('UPDATE members SET name = ?, contact = ?, place = ? WHERE id = ?', [name, contact || '', place || '', id], function(err) {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json({ ok: true });
  });
});

// Delete member
app.delete('/api/members/:id', requireLogin, (req, res) => {
  const id = req.params.id;
  db.run('DELETE FROM members WHERE id = ?', [id], function(err) {
    if (err) return res.status(500).json({ error: 'DB error' });
    // also delete attendance
    db.run('DELETE FROM attendance WHERE member_id = ?', [id], () => {
      res.json({ ok: true });
    });
  });
});

// Admin-only: change a user's role
app.post('/api/users/:id/role', requireLogin, requireAdmin, (req, res) => {
  const id = req.params.id;
  const { role } = req.body;
  if (!role) return res.status(400).json({ error: 'Missing role' });
  db.run('UPDATE users SET role = ? WHERE id = ?', [role, id], function(err) {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json({ ok: true });
  });
});

// Get member details including contact/place
app.get('/api/members/:id', requireLogin, (req, res) => {
  const id = req.params.id;
  db.get('SELECT id, name, contact, place FROM members WHERE id = ?', [id], (err, row) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    if (!row) return res.status(404).json({ error: 'Not found' });
    res.json(row);
  });
});

// Helper: list Sundays in a given year/month (month: 1-12)
function listSundays(year, month) {
  const dates = [];
  // JS month is 0-based
  const m = month - 1;
  let d = new Date(Date.UTC(year, m, 1));
  // find first Sunday
  while (d.getUTCDay() !== 0) d.setUTCDate(d.getUTCDate() + 1);
  while (d.getUTCFullYear() === year && d.getUTCMonth() === m) {
    dates.push(d.toISOString().slice(0,10));
    d.setUTCDate(d.getUTCDate() + 7);
  }
  return dates;
}

// Monthly Sunday attendance report for a member
// GET /api/members/:id/report?year=YYYY&month=MM
app.get('/api/members/:id/report', requireLogin, (req, res) => {
  const id = req.params.id;
  const year = parseInt(req.query.year, 10) || new Date().getFullYear();
  const month = parseInt(req.query.month, 10) || (new Date().getMonth() + 1);
  const sundays = listSundays(year, month);
  if (!sundays.length) return res.json({ member_id: id, year, month, sundays: [] });
  const placeholders = sundays.map(() => '?').join(',');
  const sql = `SELECT date, present FROM attendance WHERE member_id = ? AND date IN (${placeholders})`;
  db.all(sql, [id, ...sundays], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    const map = {};
    rows.forEach(r => { map[r.date] = r.present === 1; });
    const list = sundays.map(d => ({ date: d, present: !!map[d] }));
    const presentCount = list.filter(x => x.present).length;
    const percent = Math.round((presentCount / (list.length || 1)) * 100);
    let remark = 'Poor';
    if (percent >= 75) remark = 'Good';
    else if (percent >= 50) remark = 'Fair';
    res.json({ member_id: id, year, month, sundays: list, presentCount, total: list.length, percent, remark });
  });
});

// Aggregated monthly report for all members
// GET /api/reports/month?year=YYYY&month=MM
app.get('/api/reports/month', requireLogin, (req, res) => {
  const year = parseInt(req.query.year, 10) || (new Date()).getFullYear();
  const month = parseInt(req.query.month, 10) || ((new Date()).getMonth() + 1);
  const sundays = listSundays(year, month);
  if (!sundays.length) return res.json([]);
  const placeholders = sundays.map(() => '?').join(',');
  const sql = `SELECT m.id AS member_id, m.name, SUM(a.present) AS presentCount FROM members m LEFT JOIN attendance a ON a.member_id = m.id AND a.date IN (${placeholders}) GROUP BY m.id, m.name ORDER BY m.name`;
  db.all(sql, sundays, (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    const out = rows.map(r => {
      const total = sundays.length;
      const present = r.presentCount ? r.presentCount : 0;
      const percent = Math.round((present / total) * 100);
      let remark = 'Poor';
      if (percent >= 75) remark = 'Good';
      else if (percent >= 50) remark = 'Fair';
      return { member_id: r.member_id, name: r.name, present, total, percent, remark };
    });
    res.json(out);
  });
});

// Export CSV for aggregated monthly report
app.get('/api/reports/month/export.csv', requireLogin, (req, res) => {
  const year = parseInt(req.query.year, 10) || (new Date()).getFullYear();
  const month = parseInt(req.query.month, 10) || ((new Date()).getMonth() + 1);
  const sundays = listSundays(year, month);
  if (!sundays.length) { res.setHeader('Content-Type', 'text/csv'); return res.send(''); }
  const placeholders = sundays.map(() => '?').join(',');
  // get attendance rows
  const sql = `SELECT m.id AS member_id, m.name, a.date, a.present FROM members m LEFT JOIN attendance a ON a.member_id = m.id AND a.date IN (${placeholders}) ORDER BY m.name, a.date`;
  db.all(sql, sundays, (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    const header = ['Member', ...sundays, 'PresentCount', 'Percent', 'Remark'];
    const map = new Map();
    rows.forEach(r => {
      if (!map.has(r.member_id)) map.set(r.member_id, { name: r.name, data: {} });
      map.get(r.member_id).data[r.date] = r.present === 1 ? '1' : '0';
    });
    const lines = [header.join(',')];
    for (const [id, val] of map) {
      const row = ["\"" + val.name.replace(/\"/g, '""') + "\""];
      let presentCount = 0;
      sundays.forEach(d => { const v = val.data[d] || '0'; row.push(v); if (v === '1') presentCount++; });
      const percent = Math.round((presentCount / sundays.length) * 100);
      let remark = 'Poor'; if (percent >= 75) remark = 'Good'; else if (percent >= 50) remark = 'Fair';
      row.push(String(presentCount)); row.push(String(percent)); row.push(remark);
      lines.push(row.join(','));
    }
    res.setHeader('Content-Type', 'text/csv');
    res.setHeader('Content-Disposition', `attachment; filename="monthly_report_${year}-${month}.csv"`);
    res.send(lines.join('\n'));
  });
});

app.get('/api/attendance', requireLogin, (req, res) => {
  const date = req.query.date;
  if (!date) return res.status(400).json({ error: 'Missing date' });
  const sql = `SELECT a.id, a.member_id, a.date, a.present, m.name
    FROM attendance a
    JOIN members m ON m.id = a.member_id
    WHERE a.date = ?`;
  db.all(sql, [date], (err, rows) => {
    if (err) return res.status(500).json({ error: 'DB error' });
    res.json(rows);
  });
});

// Get attendance for a member over recent N Sundays or by explicit date range
app.get('/api/attendance/report', requireLogin, (req, res) => {
  // params: ?n=4 (last N distinct dates) or ?from=YYYY-MM-DD&to=YYYY-MM-DD
  const n = parseInt(req.query.n, 10);
  const from = req.query.from;
  const to = req.query.to;

  function buildAndSend(dates) {
    if (!dates || dates.length === 0) return res.json({ dates: [], rows: [] });
    const placeholders = dates.map(() => '?').join(',');
    const sql = `SELECT m.id AS member_id, m.name, a.date, a.present FROM members m LEFT JOIN attendance a ON a.member_id = m.id AND a.date IN (${placeholders}) ORDER BY m.name, a.date`;
    db.all(sql, dates, (err, rows) => {
      if (err) return res.status(500).json({ error: 'DB error' });
      res.json({ dates, rows });
    });
  }

  if (from && to) {
    // collect distinct dates between from and to
    db.all('SELECT DISTINCT date FROM attendance WHERE date BETWEEN ? AND ? ORDER BY date DESC', [from, to], (err, rows) => {
      if (err) return res.status(500).json({ error: 'DB error' });
      const dates = rows.map(r => r.date);
      buildAndSend(dates);
    });
    return;
  }

  if (n && n > 0) {
    db.all('SELECT DISTINCT date FROM attendance ORDER BY date DESC LIMIT ?', [n], (err, rows) => {
      if (err) return res.status(500).json({ error: 'DB error' });
      const dates = rows.map(r => r.date).reverse(); // oldest -> newest
      buildAndSend(dates);
    });
    return;
  }

  res.status(400).json({ error: 'Specify ?n= or ?from=&to=' });
});

// Export CSV for a report (last N Sundays or range) - returns text/csv
app.get('/api/attendance/export.csv', requireLogin, (req, res) => {
  const n = parseInt(req.query.n, 10);
  const from = req.query.from;
  const to = req.query.to;

  function sendCsv(dates) {
    if (!dates || dates.length === 0) {
      res.setHeader('Content-Type', 'text/csv');
      res.send('');
      return;
    }
    const placeholders = dates.map(() => '?').join(',');
    const sql = `SELECT m.id AS member_id, m.name, a.date, a.present FROM members m LEFT JOIN attendance a ON a.member_id = m.id AND a.date IN (${placeholders}) ORDER BY m.name, a.date`;
    db.all(sql, dates, (err, rows) => {
      if (err) return res.status(500).json({ error: 'DB error' });
      // build CSV header
      const header = ['Member', ...dates];
      const map = new Map();
      rows.forEach(r => {
        if (!map.has(r.member_id)) map.set(r.member_id, { name: r.name, data: {} });
        map.get(r.member_id).data[r.date] = r.present === 1 ? '1' : '0';
      });
      const lines = [header.join(',')];
      for (const [id, val] of map) {
        const row = ["\"" + val.name.replace(/\"/g, '""') + "\""];
        dates.forEach(d => row.push(val.data[d] || '0'));
        lines.push(row.join(','));
      }
      res.setHeader('Content-Type', 'text/csv');
      res.setHeader('Content-Disposition', `attachment; filename="attendance_${Date.now()}.csv"`);
      res.send(lines.join('\n'));
    });
  }

  if (from && to) {
    db.all('SELECT DISTINCT date FROM attendance WHERE date BETWEEN ? AND ? ORDER BY date DESC', [from, to], (err, rows) => {
      if (err) return res.status(500).json({ error: 'DB error' });
      const dates = rows.map(r => r.date).reverse();
      sendCsv(dates);
    });
    return;
  }
  if (n && n > 0) {
    db.all('SELECT DISTINCT date FROM attendance ORDER BY date DESC LIMIT ?', [n], (err, rows) => {
      if (err) return res.status(500).json({ error: 'DB error' });
      const dates = rows.map(r => r.date).reverse();
      sendCsv(dates);
    });
    return;
  }

  res.status(400).json({ error: 'Specify ?n= or ?from=&to=' });
});

app.post('/api/attendance', requireLogin, (req, res) => {
  const { date, records } = req.body; // records: [{ member_id, present }]
  if (!date || !Array.isArray(records)) return res.status(400).json({ error: 'Invalid payload' });

  db.serialize(() => {
    // Remove existing attendance for date
    db.run('DELETE FROM attendance WHERE date = ?', [date], function(err) {
      if (err) return res.status(500).json({ error: 'DB error' });
      const stmt = db.prepare('INSERT INTO attendance (member_id, date, present) VALUES (?, ?, ?)');
      records.forEach(r => stmt.run(r.member_id, date, r.present ? 1 : 0));
      stmt.finalize(err2 => {
        if (err2) return res.status(500).json({ error: 'DB error' });
        res.json({ ok: true });
      });
    });
  });
});

// Serve the new introduction page at site root
app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

// Global error handler to catch unexpected errors
app.use((err, req, res, next) => {
  console.error('Unhandled server error:', err);
  res.status(500).json({ error: 'Server error' });
});

app.listen(PORT, () => console.log(`Server listening on http://localhost:${PORT}`));
