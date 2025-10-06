import fs from 'fs';
import path from 'path';
import express from 'express';
import cors from 'cors';
import helmet from 'helmet';
import bcrypt from 'bcryptjs';

// Load env if present (do not fail if missing)
try { await import('dotenv').then(m => m.default.config()); } catch (_) {}

const app = express();
const PORT = process.env.PORT ? Number(process.env.PORT) : 3001;
const ADMIN_KEY = process.env.ADMIN_KEY || 'dev-admin-key';
const DB_FILE = process.env.DB_FILE || path.join(process.cwd(), 'data', 'auth.db');

// Ensure data directory exists
const dataDir = path.dirname(DB_FILE);
if (!fs.existsSync(dataDir)) {
    fs.mkdirSync(dataDir, { recursive: true });
}

// Initialize DB using better-sqlite3
import Database from 'better-sqlite3';
const db = new Database(DB_FILE);

db.exec(`
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    email TEXT UNIQUE,
    password_hash TEXT NOT NULL,
    country_code TEXT,
    phone_number TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP,
    last_login_at TEXT,
    last_ip TEXT,
    user_agent TEXT
);

CREATE TABLE IF NOT EXISTS login_attempts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_identifier TEXT,
    success INTEGER NOT NULL,
    ip TEXT,
    user_agent TEXT,
    created_at TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

app.use(helmet());
app.use(cors({ origin: true, credentials: true }));
app.use(express.json());

// Helpers
function getClientIp(req) {
    return (
        req.headers['x-forwarded-for']?.toString().split(',')[0].trim() ||
        req.socket.remoteAddress ||
        ''
    );
}

function toPublicUser(row) {
    if (!row) return null;
    return {
        id: row.id,
        username: row.username,
        email: row.email,
        countryCode: row.country_code,
        phoneNumber: row.phone_number
    };
}

// Routes
app.post('/api/auth/signup', (req, res) => {
    const { username, email, password, countryCode, phoneNumber } = req.body || {};
    if (!username || !password) {
        return res.status(400).json({ success: false, error: 'username and password required' });
    }

    const ip = getClientIp(req);
    const userAgent = req.headers['user-agent'] || '';

    try {
        const passwordHash = bcrypt.hashSync(password, 10);
        const stmt = db.prepare(`
            INSERT INTO users (username, email, password_hash, country_code, phone_number, last_ip, user_agent)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        `);
        const info = stmt.run(username, email || null, passwordHash, countryCode || null, phoneNumber || null, ip, userAgent);
        const user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
        return res.json({ success: true, user: toPublicUser(user) });
    } catch (err) {
        if (String(err.message).includes('UNIQUE')) {
            return res.status(409).json({ success: false, error: 'username or email already exists' });
        }
        return res.status(500).json({ success: false, error: 'internal_error' });
    }
});

app.post('/api/auth/login', (req, res) => {
    const { usernameOrEmail, password } = req.body || {};
    if (!usernameOrEmail || !password) {
        return res.status(400).json({ success: false, error: 'credentials required' });
    }

    const ip = getClientIp(req);
    const userAgent = req.headers['user-agent'] || '';

    const user = db
        .prepare('SELECT * FROM users WHERE username = ? OR email = ?')
        .get(usernameOrEmail, usernameOrEmail);

    const ok = !!user && bcrypt.compareSync(password, user.password_hash);
    db.prepare('INSERT INTO login_attempts (user_identifier, success, ip, user_agent) VALUES (?, ?, ?, ?)')
        .run(usernameOrEmail, ok ? 1 : 0, ip, userAgent);

    if (!ok) {
        return res.status(401).json({ success: false, error: 'invalid_credentials' });
    }

    db.prepare('UPDATE users SET last_login_at = CURRENT_TIMESTAMP, last_ip = ?, user_agent = ? WHERE id = ?')
        .run(ip, userAgent, user.id);

    return res.json({ success: true, user: toPublicUser(user) });
});

// Admin: list users (no UI auth; protected via header key)
app.get('/api/admin/users', (req, res) => {
    const key = req.headers['x-admin-key'];
    if (key !== ADMIN_KEY) {
        return res.status(403).json({ success: false, error: 'forbidden' });
    }
    const users = db.prepare('SELECT * FROM users ORDER BY id DESC').all().map(toPublicUser);
    return res.json({ success: true, users });
});

app.listen(PORT, () => {
    // eslint-disable-next-line no-console
    console.log(`Auth backend listening on http://localhost:${PORT}`);
});


