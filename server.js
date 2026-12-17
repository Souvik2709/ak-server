const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');
const session = require('express-session');

const app = express();
app.use(express.json());
app.use(express.urlencoded({ extended: true }));

// Session for Web Admin / Reseller Panel
app.use(session({
    secret: 'aimking_secret_key_98765',
    resave: false,
    saveUninitialized: false,
    cookie: { maxAge: 24 * 60 * 60 * 1000 }
}));

// 1. Database Initialization
const dbPath = path.join(__dirname, 'database.db');
const db = new sqlite3.Database(dbPath, (err) => {
    if (err) console.error("Database connection error:", err.message);
    else console.log("Connected to SQLite Database at", dbPath);
});

db.serialize(() => {
    // Users Table
    db.run(`CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        email TEXT UNIQUE,
        password TEXT,
        license_key TEXT,
        device_id TEXT,
        token TEXT,
        expires_at INTEGER
    )`);

    // Keys Table
    db.run(`CREATE TABLE IF NOT EXISTS keys (
        key_code TEXT PRIMARY KEY,
        duration_days INTEGER DEFAULT 30,
        created_by TEXT DEFAULT 'Admin',
        is_used INTEGER DEFAULT 0,
        used_by TEXT DEFAULT '',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Migration for existing database files (add missing columns safely if upgrading from older DB)
    db.run(`ALTER TABLE keys ADD COLUMN duration_days INTEGER DEFAULT 30`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN created_by TEXT DEFAULT 'Admin'`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN used_by TEXT DEFAULT ''`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN created_at DATETIME DEFAULT CURRENT_TIMESTAMP`, () => {});

    // Resellers Table
    db.run(`CREATE TABLE IF NOT EXISTS resellers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        balance REAL DEFAULT 0,
        role TEXT DEFAULT 'reseller',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Default Admin User (username: admin, password: admin123)
    db.run(`INSERT OR IGNORE INTO resellers (id, username, password, balance, role) VALUES (1, 'admin', 'admin123', 999999, 'admin')`);

    // Seed Initial Keys
    db.run(`INSERT OR IGNORE INTO keys (key_code, duration_days, created_by, is_used) VALUES ('AKA-VIP-2025', 365, 'Admin', 0)`);
    db.run(`INSERT OR IGNORE INTO keys (key_code, duration_days, created_by, is_used) VALUES ('AKA-TEST-7D', 7, 'Admin', 0)`);
});

// Helper: Token Generator
function generateToken() {
    return crypto.randomBytes(32).toString('hex');
}

// Helper: Key Generator
function generateKeyString() {
    const part1 = crypto.randomBytes(2).toString('hex').toUpperCase();
    const part2 = crypto.randomBytes(2).toString('hex').toUpperCase();
    return `AKA-${part1}-${part2}`;
}

// Key Duration Cost Mapping (Credits)
const DURATION_COSTS = {
    1: 1,      // 1 Day = 1 credit
    3: 2.5,    // 3 Days = 2.5 credits
    7: 5,      // 7 Days = 5 credits
    15: 10,    // 15 Days = 10 credits
    30: 18,    // 30 Days = 18 credits
    60: 32,    // 60 Days = 32 credits
    90: 45,    // 90 Days = 45 credits
    365: 120   // 365 Days = 120 credits
};

// Middleware: Check Panel Auth
function requireAuth(req, res, next) {
    if (req.session && req.session.user) {
        return next();
    }
    res.redirect('/panel/login');
}

// Middleware: Check Admin Only
function requireAdmin(req, res, next) {
    if (req.session && req.session.user && req.session.user.role === 'admin') {
        return next();
    }
    res.status(403).send("Access denied. Admin rights required.");
}

// ============================================================================
// 2. ANDROID CLIENT API ENDPOINT (`/aimking/andr/api.php`)
// ============================================================================
app.post('/aimking/andr/api.php', (req, res) => {
    const { action, email, username, password, key, device_id, token } = req.body;
    const userEmail = (email || username || "").toLowerCase().trim();

    // REGISTER ACTION
    if (action === 'register') {
        const uppercaseKey = (key || "").toUpperCase().trim();

        if (!userEmail || !password || !uppercaseKey) {
            return res.json({ ok: false, message: "Email, password, and key are required." });
        }

        db.get(`SELECT * FROM keys WHERE key_code = ? AND is_used = 0`, [uppercaseKey], (err, keyRow) => {
            if (err || !keyRow) {
                return res.json({ ok: false, message: "Invalid or already used License Key!" });
            }

            const durationDays = keyRow.duration_days || 30;
            const expiresAt = Math.floor(Date.now() / 1000) + (durationDays * 24 * 60 * 60);

            db.run(
                `INSERT INTO users (email, password, license_key, device_id, expires_at) VALUES (?, ?, ?, ?, ?)`,
                [userEmail, password, uppercaseKey, device_id || "", expiresAt],
                function (err) {
                    if (err) {
                        return res.json({ ok: false, message: "Email is already registered!" });
                    }

                    // Mark Key as Used
                    db.run(`UPDATE keys SET is_used = 1, used_by = ? WHERE key_code = ?`, [userEmail, uppercaseKey]);

                    return res.json({
                        ok: true,
                        email: userEmail,
                        key: uppercaseKey,
                        message: "Registration successful! Please log in."
                    });
                }
            );
        });
        return;
    }

    // LOGIN ACTION
    if (action === 'login' || !action) {
        if (!userEmail || !password) {
            return res.json({ ok: false, message: "Please enter registered Email and Password." });
        }

        db.get(`SELECT * FROM users WHERE email = ? AND password = ?`, [userEmail, password], (err, user) => {
            if (err || !user) {
                return res.json({ ok: false, message: "Invalid email or password." });
            }

            if (user.device_id && device_id && user.device_id !== device_id) {
                return res.json({ ok: false, message: "Account locked to another device!" });
            }

            const now = Math.floor(Date.now() / 1000);
            if (user.expires_at < now) {
                return res.json({ ok: false, message: "Your license has expired. Please renew." });
            }

            const newToken = generateToken();
            const boundDeviceId = user.device_id || device_id || "";

            db.run(`UPDATE users SET token = ?, device_id = ? WHERE id = ?`, [newToken, boundDeviceId, user.id]);

            return res.json({
                ok: true,
                token: newToken,
                key: user.license_key,
                email: user.email,
                expires_at: user.expires_at,
                message: "Login successful!"
            });
        });
        return;
    }

    // HEARTBEAT ACTION
    if (action === 'heartbeat') {
        if (!token) {
            return res.json({ ok: false, message: "Session expired." });
        }

        db.get(`SELECT * FROM users WHERE token = ?`, [token], (err, user) => {
            if (err || !user) {
                return res.json({ ok: false, message: "Session expired." });
            }

            const now = Math.floor(Date.now() / 1000);
            if (user.expires_at < now) {
                return res.json({ ok: false, message: "License expired." });
            }

            return res.json({ ok: true, message: "Session active" });
        });
        return;
    }

    return res.json({ ok: false, message: "Unknown action." });
});

// ============================================================================
// 3. ADMIN & RESELLER WEB PANEL ROUTES
// ============================================================================

// Panel Redirect
app.get('/', (req, res) => res.redirect('/panel'));
app.get('/panel', requireAuth, (req, res) => res.redirect('/panel/dashboard'));

// Login Page
app.get('/panel/login', (req, res) => {
    res.send(`
    <!DOCTYPE html>
    <html>
    <head>
        <title>AimKing Admin & Reseller Panel</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
        <style>
            body { background: #121212; color: #fff; display: flex; align-items: center; justify-content: center; min-height: 100vh; }
            .card { background: #1e1e1e; border: 1px solid #333; width: 100%; max-width: 400px; padding: 20px; border-radius: 12px; }
            .btn-primary { background: #6200ee; border: none; }
            .btn-primary:hover { background: #3700b3; }
        </style>
    </head>
    <body>
        <div class="card shadow">
            <h3 class="text-center mb-4 text-warning">AimKing Control Panel</h3>
            ${req.query.error ? `<div class="alert alert-danger py-2">${req.query.error}</div>` : ''}
            <form action="/panel/login" method="POST">
                <div class="mb-3">
                    <label class="form-label">Username</label>
                    <input type="text" name="username" class="form-control bg-dark text-white border-secondary" required>
                </div>
                <div class="mb-3">
                    <label class="form-label">Password</label>
                    <input type="password" name="password" class="form-control bg-dark text-white border-secondary" required>
                </div>
                <button type="submit" class="btn btn-primary w-100 py-2">Sign In</button>
            </form>
        </div>
    </body>
    </html>
    `);
});

// Process Login
app.post('/panel/login', (req, res) => {
    const { username, password } = req.body;
    db.get(`SELECT * FROM resellers WHERE username = ? AND password = ?`, [username, password], (err, user) => {
        if (err || !user) {
            return res.redirect('/panel/login?error=Invalid username or password');
        }
        req.session.user = {
            id: user.id,
            username: user.username,
            role: user.role,
            balance: user.balance
        };
        res.redirect('/panel/dashboard');
    });
});

// Logout
app.get('/panel/logout', (req, res) => {
    req.session.destroy();
    res.redirect('/panel/login');
});

// Dashboard Main Page
app.get('/panel/dashboard', requireAuth, (req, res) => {
    const sessionUser = req.session.user;

    // Refresh balance from DB
    db.get(`SELECT balance FROM resellers WHERE id = ?`, [sessionUser.id], (err, row) => {
        if (row) sessionUser.balance = row.balance;

        // Fetch Stats
        db.all(`SELECT * FROM keys ORDER BY created_at DESC`, [], (err, keysList) => {
            db.all(`SELECT * FROM resellers`, [], (err, resellersList) => {
                db.all(`SELECT * FROM users`, [], (err, usersList) => {
                    const isAdmin = sessionUser.role === 'admin';
                    const displayKeys = isAdmin ? keysList : keysList.filter(k => k.created_by === sessionUser.username);

                    res.send(`
                    <!DOCTYPE html>
                    <html>
                    <head>
                        <title>AimKing Panel - Dashboard</title>
                        <meta name="viewport" content="width=device-width, initial-scale=1">
                        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
                        <style>
                            body { background: #0f172a; color: #f8fafc; font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif; }
                            .navbar { background: #1e293b; border-bottom: 1px solid #334155; }
                            .card { background: #1e293b; border: 1px solid #334155; border-radius: 10px; margin-bottom: 20px; }
                            .table-dark { --bs-table-bg: #1e293b; }
                            .badge-used { background-color: #ef4444; }
                            .badge-unused { background-color: #10b981; }
                        </style>
                    </head>
                    <body>
                        <nav class="navbar navbar-expand-lg navbar-dark px-4">
                            <a class="navbar-brand font-weight-bold text-warning" href="#">AimKing Panel</a>
                            <div class="ms-auto d-flex align-items-center gap-3">
                                <span class="badge bg-primary px-3 py-2">Role: ${sessionUser.role.toUpperCase()}</span>
                                <span class="badge bg-success px-3 py-2">Balance: ${sessionUser.balance} Credits</span>
                                <span class="text-light font-weight-bold">${sessionUser.username}</span>
                                <a href="/panel/logout" class="btn btn-outline-danger btn-sm">Logout</a>
                            </div>
                        </nav>

                        <div class="container-fluid px-4 py-4">

                            ${req.query.msg ? `<div class="alert alert-success alert-dismissible fade show">${req.query.msg}</div>` : ''}
                            ${req.query.err ? `<div class="alert alert-danger alert-dismissible fade show">${req.query.err}</div>` : ''}

                            <!-- Summary Cards -->
                            <div class="row">
                                <div class="col-md-4">
                                    <div class="card p-3 text-center">
                                        <h5 class="text-secondary">Generated Keys</h5>
                                        <h2 class="text-warning">${displayKeys.length}</h2>
                                    </div>
                                </div>
                                <div class="col-md-4">
                                    <div class="card p-3 text-center">
                                        <h5 class="text-secondary">Registered Users</h5>
                                        <h2 class="text-info">${usersList.length}</h2>
                                    </div>
                                </div>
                                <div class="col-md-4">
                                    <div class="card p-3 text-center">
                                        <h5 class="text-secondary">${isAdmin ? 'Total Resellers' : 'Your Balance'}</h5>
                                        <h2 class="text-success">${isAdmin ? resellersList.length : sessionUser.balance + ' Cr'}</h2>
                                    </div>
                                </div>
                            </div>

                            <div class="row">
                                <!-- Generate Key Section -->
                                <div class="col-md-5">
                                    <div class="card p-4">
                                        <h4 class="text-warning mb-3">🔑 Generate License Key</h4>
                                        <form action="/panel/generate-key" method="POST">
                                            <div class="mb-3">
                                                <label class="form-label">Select Key Duration</label>
                                                <select name="duration" class="form-select bg-dark text-white border-secondary" required>
                                                    <option value="1">1 Day (1 Credit)</option>
                                                    <option value="3">3 Days (2.5 Credits)</option>
                                                    <option value="7">7 Days (5 Credits)</option>
                                                    <option value="15">15 Days (10 Credits)</option>
                                                    <option value="30" selected>30 Days (18 Credits)</option>
                                                    <option value="60">60 Days (32 Credits)</option>
                                                    <option value="90">90 Days (45 Credits)</option>
                                                    <option value="365">365 Days (120 Credits)</option>
                                                </select>
                                            </div>
                                            <button type="submit" class="btn btn-warning w-100 py-2 font-weight-bold">Generate Key</button>
                                        </form>
                                    </div>

                                    ${isAdmin ? `
                                    <!-- Admin: Create & Manage Resellers -->
                                    <div class="card p-4">
                                        <h4 class="text-info mb-3">👤 Create New Reseller</h4>
                                        <form action="/panel/create-reseller" method="POST">
                                            <div class="mb-2">
                                                <input type="text" name="username" placeholder="Reseller Username" class="form-control bg-dark text-white border-secondary" required>
                                            </div>
                                            <div class="mb-2">
                                                <input type="password" name="password" placeholder="Password" class="form-control bg-dark text-white border-secondary" required>
                                            </div>
                                            <div class="mb-3">
                                                <input type="number" step="0.1" name="initial_balance" placeholder="Initial Balance (Credits)" class="form-control bg-dark text-white border-secondary" required>
                                            </div>
                                            <button type="submit" class="btn btn-info w-100 py-2">Create Reseller</button>
                                        </form>
                                    </div>
                                    ` : ''}
                                </div>

                                <!-- Resellers List (Admin Only) -->
                                ${isAdmin ? `
                                <div class="col-md-7">
                                    <div class="card p-4">
                                        <h4 class="text-info mb-3">👥 Manage Resellers & Balances</h4>
                                        <div class="table-responsive">
                                            <table class="table table-dark table-hover">
                                                <thead>
                                                    <tr>
                                                        <th>ID</th>
                                                        <th>Username</th>
                                                        <th>Role</th>
                                                        <th>Balance</th>
                                                        <th>Add / Deduct Balance</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    ${resellersList.map(r => `
                                                    <tr>
                                                        <td>${r.id}</td>
                                                        <td><b>${r.username}</b></td>
                                                        <td><span class="badge ${r.role === 'admin' ? 'bg-danger' : 'bg-primary'}">${r.role}</span></td>
                                                        <td><span class="text-success fw-bold">${r.balance} Cr</span></td>
                                                        <td>
                                                            <form action="/panel/update-balance" method="POST" class="d-flex gap-1">
                                                                <input type="hidden" name="reseller_id" value="${r.id}">
                                                                <input type="number" step="0.5" name="amount" placeholder="+/- Cr" class="form-control form-control-sm bg-dark text-white border-secondary" style="width: 90px;" required>
                                                                <button type="submit" class="btn btn-sm btn-outline-success">Update</button>
                                                            </form>
                                                        </td>
                                                    </tr>
                                                    `).join('')}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>
                                </div>
                                ` : ''}

                                <!-- License Keys Table -->
                                <div class="col-md-12">
                                    <div class="card p-4">
                                        <h4 class="text-warning mb-3">📜 Generated License Keys</h4>
                                        <div class="table-responsive">
                                            <table class="table table-dark table-striped">
                                                <thead>
                                                    <tr>
                                                        <th>Key Code</th>
                                                        <th>Duration</th>
                                                        <th>Created By</th>
                                                        <th>Status</th>
                                                        <th>Used By</th>
                                                        <th>Created At</th>
                                                        <th>Action</th>
                                                    </tr>
                                                </thead>
                                                <tbody>
                                                    ${displayKeys.map(k => `
                                                    <tr>
                                                        <td><code class="fs-6 text-warning">${k.key_code}</code></td>
                                                        <td>${k.duration_days} Days</td>
                                                        <td>${k.created_by}</td>
                                                        <td>
                                                            <span class="badge ${k.is_used ? 'badge-used' : 'badge-unused'}">
                                                                ${k.is_used ? 'USED' : 'UNUSED'}
                                                            </span>
                                                        </td>
                                                        <td>${k.used_by || '-'}</td>
                                                        <td>${k.created_at}</td>
                                                        <td>
                                                            <form action="/panel/delete-key" method="POST" onsubmit="return confirm('Delete this key?');">
                                                                <input type="hidden" name="key_code" value="${k.key_code}">
                                                                <button type="submit" class="btn btn-sm btn-danger py-0 px-2">Delete</button>
                                                            </form>
                                                        </td>
                                                    </tr>
                                                    `).join('')}
                                                </tbody>
                                            </table>
                                        </div>
                                    </div>
                                </div>

                            </div>
                        </div>
                    </body>
                    </html>
                    `);
                });
            });
        });
    });
});

// Generate Key Route
app.post('/panel/generate-key', requireAuth, (req, res) => {
    const sessionUser = req.session.user;
    const durationDays = parseInt(req.body.duration) || 30;
    const cost = DURATION_COSTS[durationDays] || 18;

    db.get(`SELECT balance, role FROM resellers WHERE id = ?`, [sessionUser.id], (err, row) => {
        if (!row) return res.redirect('/panel/dashboard?err=User not found');

        const isAdmin = row.role === 'admin';
        const currentBalance = row.balance;

        if (!isAdmin && currentBalance < cost) {
            return res.redirect(`/panel/dashboard?err=Insufficient balance! Need ${cost} Credits, but you have ${currentBalance} Credits.`);
        }

        const newKey = generateKeyString();
        const newBalance = isAdmin ? currentBalance : currentBalance - cost;

        db.run(`INSERT INTO keys (key_code, duration_days, created_by, is_used) VALUES (?, ?, ?, 0)`,
            [newKey, durationDays, sessionUser.username],
            (err) => {
                if (err) return res.redirect('/panel/dashboard?err=Failed to generate key');

                // Deduct Balance if not admin
                if (!isAdmin) {
                    db.run(`UPDATE resellers SET balance = ? WHERE id = ?`, [newBalance, sessionUser.id]);
                }

                res.redirect(`/panel/dashboard?msg=Key Generated: ${newKey} (${durationDays} Days, ${cost} Credits Deducted)`);
            }
        );
    });
});

// Create Reseller Route (Admin Only)
app.post('/panel/create-reseller', requireAuth, requireAdmin, (req, res) => {
    const { username, password, initial_balance } = req.body;
    const balance = parseFloat(initial_balance) || 0;

    db.run(`INSERT INTO resellers (username, password, balance, role) VALUES (?, ?, ?, 'reseller')`,
        [username.trim(), password.trim(), balance],
        (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Username already exists!');
            res.redirect(`/panel/dashboard?msg=Reseller '${username}' created with ${balance} credits.`);
        }
    );
});

// Update Reseller Balance Route (Admin Only)
app.post('/panel/update-balance', requireAuth, requireAdmin, (req, res) => {
    const { reseller_id, amount } = req.body;
    const creditChange = parseFloat(amount);

    if (isNaN(creditChange)) return res.redirect('/panel/dashboard?err=Invalid amount');

    db.run(`UPDATE resellers SET balance = balance + ? WHERE id = ?`, [creditChange, reseller_id], (err) => {
        if (err) return res.redirect('/panel/dashboard?err=Failed to update balance');
        res.redirect('/panel/dashboard?msg=Reseller balance updated successfully.');
    });
});

// Delete Key Route
app.post('/panel/delete-key', requireAuth, (req, res) => {
    const { key_code } = req.body;
    const sessionUser = req.session.user;

    const query = sessionUser.role === 'admin'
        ? `DELETE FROM keys WHERE key_code = ?`
        : `DELETE FROM keys WHERE key_code = ? AND created_by = ?`;

    const params = sessionUser.role === 'admin' ? [key_code] : [key_code, sessionUser.username];

    db.run(query, params, (err) => {
        res.redirect('/panel/dashboard?msg=Key deleted.');
    });
});

// Server Start
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`==================================================`);
    console.log(`AimKing Server & Admin/Reseller Panel Running`);
    console.log(`Web Panel URL: http://localhost:${PORT}/panel`);
    console.log(`Android API Endpoint: http://localhost:${PORT}/aimking/andr/api.php`);
    console.log(`Default Admin Login: username="admin", password="admin123"`);
    console.log(`==================================================`);
});
