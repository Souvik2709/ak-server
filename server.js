const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const crypto = require('crypto');
const path = require('path');
const session = require('express-session');

const app = express();

// Disable X-Powered-By Header
app.disable('x-powered-by');

// 1. HARDENING: Request Body Payload Limit
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: true, limit: '10kb' }));

// 2. HARDENING: HTTP Security Headers
app.use((req, res, next) => {
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('X-XSS-Protection', '1; mode=block');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
    next();
});

// 3. HARDENING: Anti-DDoS Rate Limiter (In-Memory IP Request Tracking)
const rateLimitMap = new Map();

function createRateLimiter(maxRequests, windowMs, errorMessage) {
    return (req, res, next) => {
        const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress || '127.0.0.1';
        const now = Date.now();

        if (!rateLimitMap.has(ip)) {
            rateLimitMap.set(ip, []);
        }

        const timestamps = rateLimitMap.get(ip).filter(t => now - t < windowMs);
        timestamps.push(now);
        rateLimitMap.set(ip, timestamps);

        if (timestamps.length > maxRequests) {
            console.warn(`[Anti-DDoS] Rate limit exceeded for IP: ${ip} on path: ${req.url}`);
            if (req.xhr || (req.headers.accept && req.headers.accept.includes('json'))) {
                return res.status(429).json({ ok: false, message: errorMessage || "Too many requests. Please slow down." });
            }
            return res.status(429).send(`
                <!DOCTYPE html>
                <html><head><title>429 Too Many Requests</title></head>
                <body style="background:#070709;color:#ef4444;font-family:sans-serif;display:flex;align-items:center;justify-content:center;height:100vh;">
                    <div style="text-align:center;">
                        <h2>⚠️ 429 - Rate Limit Exceeded</h2>
                        <p style="color:#aaa">${errorMessage || "Too many requests from your IP. Please wait a minute and try again."}</p>
                    </div>
                </body></html>
            `);
        }
        next();
    };
}

// Memory Cleanup for Rate Limiter every 10 minutes
setInterval(() => {
    const now = Date.now();
    for (const [ip, timestamps] of rateLimitMap.entries()) {
        const valid = timestamps.filter(t => now - t < 15 * 60 * 1000);
        if (valid.length === 0) rateLimitMap.delete(ip);
        else rateLimitMap.set(ip, valid);
    }
}, 10 * 60 * 1000);

// Global Anti-DDoS Limiter (Max 120 requests per minute per IP)
app.use(createRateLimiter(120, 60 * 1000, "Global rate limit exceeded. Please slow down."));

// Strict Login Limiter (Max 10 login attempts per 15 minutes per IP)
const loginLimiter = createRateLimiter(10, 15 * 60 * 1000, "Too many login attempts. Please try again after 15 minutes.");

// Android API Limiter (Max 40 requests per minute per IP)
const apiLimiter = createRateLimiter(40, 60 * 1000, "API rate limit exceeded.");

// Session Security Configuration
app.use(session({
    secret: 'aimking_secret_key_98765_crypto_secure',
    resave: false,
    saveUninitialized: false,
    cookie: {
        httpOnly: true,
        sameSite: 'strict',
        maxAge: 24 * 60 * 60 * 1000
    }
}));

// 4. Database Initialization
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
        device_model TEXT DEFAULT '',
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
        device_limit INTEGER DEFAULT 1,
        bound_devices TEXT DEFAULT '[]',
        device_model TEXT DEFAULT '',
        reset_count INTEGER DEFAULT 0,
        last_reset_at INTEGER DEFAULT 0,
        first_used_at INTEGER DEFAULT 0,
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Resellers Table
    db.run(`CREATE TABLE IF NOT EXISTS resellers (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        username TEXT UNIQUE,
        password TEXT,
        balance REAL DEFAULT 0,
        role TEXT DEFAULT 'reseller',
        security_question TEXT DEFAULT '',
        security_answer TEXT DEFAULT '',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Reseller Secret Invitation Codes Table
    db.run(`CREATE TABLE IF NOT EXISTS reseller_codes (
        code TEXT PRIMARY KEY,
        created_by TEXT DEFAULT 'Admin',
        is_used INTEGER DEFAULT 0,
        used_by TEXT DEFAULT '',
        created_at DATETIME DEFAULT CURRENT_TIMESTAMP
    )`);

    // Safe DB Migrations
    db.run(`ALTER TABLE keys ADD COLUMN duration_days INTEGER DEFAULT 30`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN created_by TEXT DEFAULT 'Admin'`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN used_by TEXT DEFAULT ''`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN device_limit INTEGER DEFAULT 1`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN bound_devices TEXT DEFAULT '[]'`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN device_model TEXT DEFAULT ''`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN reset_count INTEGER DEFAULT 0`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN last_reset_at INTEGER DEFAULT 0`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN first_used_at INTEGER DEFAULT 0`, () => {});
    db.run(`ALTER TABLE keys ADD COLUMN created_at DATETIME DEFAULT CURRENT_TIMESTAMP`, () => {});
    db.run(`ALTER TABLE users ADD COLUMN device_model TEXT DEFAULT ''`, () => {});
    db.run(`ALTER TABLE resellers ADD COLUMN security_question TEXT DEFAULT ''`, () => {});
    db.run(`ALTER TABLE resellers ADD COLUMN security_answer TEXT DEFAULT ''`, () => {});

    // Default Admin User (username: Admin, password: Admin123)
    db.run(`INSERT OR IGNORE INTO resellers (id, username, password, balance, role, security_question, security_answer)
        VALUES (1, 'Admin', 'Admin123', 999999, 'admin', 'What is your favorite color?', 'red')`);
    db.run(`UPDATE resellers SET password = 'Admin123', username = 'Admin', role = 'admin' WHERE id = 1`);

    // Seed Initial Keys and Reseller Codes
    db.run(`INSERT OR IGNORE INTO keys (key_code, duration_days, created_by, is_used, device_limit) VALUES ('AKA-365DAY-VIP2025X', 365, 'Admin', 0, 1)`);
    db.run(`INSERT OR IGNORE INTO keys (key_code, duration_days, created_by, is_used, device_limit) VALUES ('AKR-365DAY-ROOTVIP99', 365, 'Admin', 0, 1)`);
    db.run(`INSERT OR IGNORE INTO keys (key_code, duration_days, created_by, is_used, device_limit) VALUES ('AKA-7DAY-TEST7DAY', 7, 'Admin', 0, 1)`);
    db.run(`INSERT OR IGNORE INTO reseller_codes (code, created_by, is_used) VALUES ('RSL-CODE8888', 'Admin', 0)`);
});

// Helper: Validation Functions
function isValidUsername(username) {
    if (typeof username !== 'string') return false;
    return /^[a-zA-Z]{3,30}$/.test(username.trim());
}

function isValidAlphabetsOnly(text) {
    if (typeof text !== 'string') return false;
    return /^[a-zA-Z\s]{2,50}$/.test(text.trim());
}

function isValidPassword(password) {
    if (typeof password !== 'string') return false;
    return /^[A-Z][a-zA-Z0-9]{5,49}$/.test(password);
}

function sanitizeString(str) {
    if (typeof str !== 'string') return '';
    return str.replace(/[<>'"]/g, '').trim();
}

// Helper: Format Expiry Date String (YYYY-MM-DD HH:MM:SS)
function formatExpiryDate(timestampSec) {
    if (!timestampSec) return "2026-12-31 23:59:59";
    const d = new Date(timestampSec * 1000);
    const pad = (n) => n.toString().padStart(2, '0');
    return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())}`;
}

// Helper: Token Generator
function generateToken() {
    return crypto.randomBytes(32).toString('hex');
}

// Helper: Custom Key Generator (Format: AKA-<DURATION>DAY-<8_CHAR_ALPHANUMERIC>)
function generateKeyString(durationDays = 30) {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let randomPart = '';
    for (let i = 0; i < 8; i++) {
        randomPart += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return `AKA-${durationDays}DAY-${randomPart}`;
}

// Helper: 8-Digit Reseller Invitation Secret Code Generator (Format: RSL-<8_CHAR_ALPHANUMERIC>)
function generateResellerCodeString() {
    const chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789';
    let randomPart = '';
    for (let i = 0; i < 8; i++) {
        randomPart += chars.charAt(Math.floor(Math.random() * chars.length));
    }
    return `RSL-${randomPart}`;
}

// Key Duration Cost Mapping in $ (USD Base Rate per device)
const DURATION_COSTS = {
    1: 1,      // 1 Day = $1
    3: 2.5,    // 3 Days = $2.5
    7: 5,      // 7 Days = $5
    15: 10,    // 15 Days = $10
    30: 18,    // 30 Days = $18
    60: 32,    // 60 Days = $32
    90: 45,    // 90 Days = $45
    365: 120   // 365 Days = $120
};

// Helper: Device Reset Eligibility Rule Engine
function getResetPolicyInfo(keyRow) {
    const duration = keyRow.duration_days || 30;
    const resetCount = keyRow.reset_count || 0;
    const lastResetAt = keyRow.last_reset_at || 0;
    const firstUsedAt = keyRow.first_used_at || 0;
    const now = Math.floor(Date.now() / 1000);
    const FIFTY_HOURS_SEC = 50 * 3600;

    let maxAllowedResets = 0;
    if (duration === 1) maxAllowedResets = 0;
    else if (duration === 3) maxAllowedResets = 1;
    else if (duration === 7) maxAllowedResets = 1;
    else if (duration === 15) maxAllowedResets = 2;
    else if (duration === 30) maxAllowedResets = 3;
    else if (duration === 60) maxAllowedResets = 5;
    else if (duration === 90) maxAllowedResets = 7;
    else if (duration === 365) maxAllowedResets = 15;
    else maxAllowedResets = 3;

    if (duration === 1) {
        return { allowed: false, maxResets: 0, count: resetCount, reason: "1 Day keys cannot reset device." };
    }

    if (resetCount >= maxAllowedResets) {
        return { allowed: false, maxResets: maxAllowedResets, count: resetCount, reason: `Max reset limit reached (${resetCount}/${maxAllowedResets}).` };
    }

    if (duration === 3) {
        const timeSinceFirstUse = now - firstUsedAt;
        if (firstUsedAt > 0 && timeSinceFirstUse < FIFTY_HOURS_SEC) {
            const hoursLeft = Math.ceil((FIFTY_HOURS_SEC - timeSinceFirstUse) / 3600);
            return { allowed: false, maxResets: maxAllowedResets, count: resetCount, reason: `3D Reset available in ${hoursLeft}h (50h gap from first use).` };
        }
    }

    if (lastResetAt > 0) {
        const timeSinceLastReset = now - lastResetAt;
        if (timeSinceLastReset < FIFTY_HOURS_SEC) {
            const hoursLeft = Math.ceil((FIFTY_HOURS_SEC - timeSinceLastReset) / 3600);
            return { allowed: false, maxResets: maxAllowedResets, count: resetCount, reason: `Cooldown: Next reset in ${hoursLeft}h (50h gap required).` };
        }
    }

    return { allowed: true, maxResets: maxAllowedResets, count: resetCount, reason: "" };
}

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
// 2. UNIFIED ANDROID CLIENT API ENDPOINT (`AKRoot` & Standard AimKing Client API)
// ============================================================================
const handleClientApi = (req, res) => {
    const action = sanitizeString(req.body.action);
    const email = sanitizeString(req.body.email || req.body.username);
    const password = req.body.password || "";
    const key = sanitizeString(req.body.key);
    const device_id = sanitizeString(req.body.device_id);
    const device_model = sanitizeString(req.body.device_model || req.body.device_name);
    const token = sanitizeString(req.body.token);

    const nonce = req.body.request_nonce || "";
    const edition = req.body.edition || "akroot";
    const product = req.body.product || "aimking_andr";

    const userEmail = email.toLowerCase().trim();
    const modelName = device_model || "Android Device";
    const now = Math.floor(Date.now() / 1000);

    const makeResponse = (isOk, extraObj, messageStr) => {
        return Object.assign({
            v: 1,
            product: product,
            edition: edition,
            platform: "android",
            ok: isOk,
            code: isOk ? "OK" : "ERROR",
            request_nonce: nonce,
            message: messageStr || (isOk ? "OK" : "Error")
        }, extraObj || {});
    };

    // REGISTER ACTION
    if (action === 'register') {
        const uppercaseKey = key.toUpperCase().trim();

        if (!userEmail || !password || !uppercaseKey) {
            return res.json(makeResponse(false, null, "Email, password, and key are required."));
        }

        db.get(`SELECT * FROM keys WHERE key_code = ? AND is_used = 0`, [uppercaseKey], (err, keyRow) => {
            if (err || !keyRow) {
                return res.json(makeResponse(false, null, "Invalid or already used License Key!"));
            }

            const durationDays = keyRow.duration_days || 30;
            const expiresAt = now + (durationDays * 24 * 60 * 60);
            const initialDevices = device_id ? JSON.stringify([device_id]) : JSON.stringify([]);
            const newToken = generateToken();

            db.run(
                `INSERT INTO users (email, password, license_key, device_id, device_model, token, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?)`,
                [userEmail, password, uppercaseKey, device_id || "", modelName, newToken, expiresAt],
                function (err) {
                    if (err) {
                        return res.json(makeResponse(false, null, "Email is already registered!"));
                    }

                    db.run(
                        `UPDATE keys SET is_used = 1, used_by = ?, bound_devices = ?, device_model = ?, first_used_at = ? WHERE key_code = ?`,
                        [userEmail, initialDevices, modelName, now, uppercaseKey]
                    );

                    return res.json(makeResponse(true, {
                        email: userEmail,
                        username: userEmail,
                        key: uppercaseKey,
                        device_id: device_id || "",
                        server_time: now,
                        lease_until: now + 300,
                        expires_at: expiresAt,
                        expiryTime: formatExpiryDate(expiresAt),
                        autoQueue: "1",
                        cpm: "0",
                        lifetime: durationDays >= 3650,
                        heartbeat_after: 120,
                        token: newToken
                    }, "OK"));
                }
            );
        });
        return;
    }

    // LOGIN ACTION
    if (action === 'login' || !action) {
        if (!userEmail || !password) {
            return res.json(makeResponse(false, null, "Please enter registered Email and Password."));
        }

        db.get(`SELECT * FROM users WHERE email = ? AND password = ?`, [userEmail, password], (err, user) => {
            if (err || !user) {
                return res.json(makeResponse(false, null, "Invalid email or password."));
            }

            if (user.expires_at < now) {
                return res.json(makeResponse(false, null, "Your license has expired. Please renew."));
            }

            db.get(`SELECT * FROM keys WHERE key_code = ?`, [user.license_key], (err, keyRow) => {
                const maxDevices = keyRow ? (keyRow.device_limit || 1) : 1;
                let boundDevices = [];
                try {
                    boundDevices = JSON.parse(keyRow ? keyRow.bound_devices : '[]');
                } catch (e) {
                    boundDevices = [];
                }

                if (device_id) {
                    if (!boundDevices.includes(device_id)) {
                        if (boundDevices.length >= maxDevices) {
                            return res.json(makeResponse(false, null, `Device limit reached! (Max allowed: ${maxDevices} device${maxDevices > 1 ? 's' : ''})`));
                        }
                        boundDevices.push(device_id);
                        db.run(`UPDATE keys SET bound_devices = ?, device_model = ? WHERE key_code = ?`,
                            [JSON.stringify(boundDevices), modelName, user.license_key]
                        );
                    }
                }

                const newToken = generateToken();
                db.run(`UPDATE users SET token = ?, device_id = ?, device_model = ? WHERE id = ?`,
                    [newToken, device_id || "", modelName, user.id]
                );

                return res.json(makeResponse(true, {
                    email: user.email,
                    username: user.email,
                    key: user.license_key,
                    device_id: device_id || user.device_id || "",
                    server_time: now,
                    lease_until: now + 300,
                    expires_at: user.expires_at,
                    expiryTime: formatExpiryDate(user.expires_at),
                    autoQueue: "1",
                    cpm: "0",
                    lifetime: (user.expires_at - now) > (3000 * 86400),
                    heartbeat_after: 120,
                    token: newToken
                }, "OK"));
            });
        });
        return;
    }

    // HEARTBEAT ACTION
    if (action === 'heartbeat') {
        if (!token) {
            return res.json(makeResponse(false, null, "Session expired."));
        }

        db.get(`SELECT * FROM users WHERE token = ?`, [token], (err, user) => {
            if (err || !user) {
                return res.json(makeResponse(false, null, "Session expired."));
            }

            if (user.expires_at < now) {
                return res.json(makeResponse(false, null, "License expired."));
            }

            return res.json(makeResponse(true, {
                email: user.email,
                username: user.email,
                key: user.license_key,
                device_id: user.device_id || "",
                server_time: now,
                lease_until: now + 300,
                expires_at: user.expires_at,
                expiryTime: formatExpiryDate(user.expires_at),
                autoQueue: "1",
                cpm: "0",
                heartbeat_after: 120,
                token: user.token
            }, "OK"));
        });
        return;
    }

    return res.json(makeResponse(false, null, "Unknown action."));
};

// Endpoints for both Standard AimKing and AKRoot Edition
app.post('/aimking/andr/api.php', apiLimiter, handleClientApi);
app.post('/aimking/andr/akroot/api.php', apiLimiter, handleClientApi);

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
    <html lang="en">
    <head>
        <title>AimKing Control Panel - Sign In</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
        <style>
            body { background: #070709; color: #f8fafc; font-family: 'Plus Jakarta Sans', system-ui, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; overflow-x: hidden; }
            .bg-glow { position: absolute; width: 400px; height: 400px; background: radial-gradient(circle, rgba(239, 68, 68, 0.25) 0%, rgba(0,0,0,0) 70%); top: 50%; left: 50%; transform: translate(-50%, -50%); z-index: 0; pointer-events: none; }
            .auth-card { position: relative; z-index: 1; background: rgba(18, 18, 24, 0.85); backdrop-filter: blur(20px); border: 1px solid rgba(239, 68, 68, 0.2); width: 100%; max-width: 440px; padding: 36px 32px; border-radius: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6); }
            .brand-logo { font-size: 1.8rem; font-weight: 800; background: linear-gradient(135deg, #ff3344, #ef4444); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
            .form-control, .form-select { background-color: rgba(10, 10, 14, 0.8) !important; color: #ffffff !important; border: 1px solid rgba(255, 255, 255, 0.1) !important; padding: 12px 16px; border-radius: 10px; }
            .form-control:focus, .form-select:focus { border-color: #ef4444 !important; box-shadow: 0 0 0 0.25rem rgba(239, 68, 68, 0.25) !important; }
            .btn-red { background: linear-gradient(135deg, #ef4444, #b91c1c); border: none; color: #ffffff; font-weight: 700; padding: 12px; border-radius: 10px; transition: all 0.3s ease; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.3); }
            .btn-red:hover { transform: translateY(-2px); box-shadow: 0 10px 25px rgba(239, 68, 68, 0.45); color: #fff; }
            a { text-decoration: none; color: #ef4444; }
            a:hover { color: #ff6666; text-decoration: underline; }
        </style>
    </head>
    <body>
        <div class="bg-glow"></div>
        <div class="auth-card">
            <div class="text-center mb-4">
                <div class="brand-logo mb-1">🔥 AIMKING</div>
                <div class="text-secondary small fw-medium">CONTROL & RESELLER PORTAL</div>
            </div>
            ${req.query.msg ? `<div class="alert alert-success py-2 small rounded-3">${req.query.msg}</div>` : ''}
            ${req.query.error ? `<div class="alert alert-danger py-2 small rounded-3">${req.query.error}</div>` : ''}
            <form action="/panel/login" method="POST">
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">USERNAME</label>
                    <input type="text" name="username" class="form-control" required placeholder="Enter username">
                </div>
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">PASSWORD</label>
                    <input type="password" name="password" class="form-control" required placeholder="Enter password">
                </div>
                <div class="d-flex justify-content-end mb-3">
                    <a href="/panel/forgot-password" class="small fw-semibold">Forgot Password?</a>
                </div>
                <button type="submit" class="btn btn-red w-100 fs-6 mb-3">Sign In to Dashboard</button>
                <div class="text-center small text-secondary">
                    Don't have a reseller account? <a href="/panel/register" class="fw-bold">Register Now</a>
                </div>
            </form>
        </div>
    </body>
    </html>
    `);
});

// Process Login (Anti-Brute Force Protection)
app.post('/panel/login', loginLimiter, (req, res) => {
    const { username, password } = req.body;
    const cleanUsername = sanitizeString(username);
    const cleanPassword = (password || "").trim();

    db.get(
        `SELECT * FROM resellers WHERE LOWER(username) = LOWER(?) AND (password = ? OR password = ? OR password = ?)`,
        [cleanUsername, cleanPassword, cleanPassword.toLowerCase(), cleanPassword.toUpperCase()],
        (err, user) => {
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
        }
    );
});

// Register Page
app.get('/panel/register', (req, res) => {
    const prefilledCode = sanitizeString(req.query.code || "").toUpperCase().trim();
    res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <title>AimKing Control Panel - Register Account</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
        <style>
            body { background: #070709; color: #f8fafc; font-family: 'Plus Jakarta Sans', system-ui, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px 0; }
            .bg-glow { position: absolute; width: 450px; height: 450px; background: radial-gradient(circle, rgba(239, 68, 68, 0.22) 0%, rgba(0,0,0,0) 70%); top: 50%; left: 50%; transform: translate(-50%, -50%); z-index: 0; pointer-events: none; }
            .auth-card { position: relative; z-index: 1; background: rgba(18, 18, 24, 0.9); backdrop-filter: blur(20px); border: 1px solid rgba(239, 68, 68, 0.2); width: 100%; max-width: 460px; padding: 36px 32px; border-radius: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6); }
            .brand-logo { font-size: 1.8rem; font-weight: 800; background: linear-gradient(135deg, #ff3344, #ef4444); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
            .form-control, .form-select { background-color: rgba(10, 10, 14, 0.8) !important; color: #ffffff !important; border: 1px solid rgba(255, 255, 255, 0.1) !important; padding: 11px 15px; border-radius: 10px; }
            .form-control:focus, .form-select:focus { border-color: #ef4444 !important; box-shadow: 0 0 0 0.25rem rgba(239, 68, 68, 0.25) !important; }
            .btn-red { background: linear-gradient(135deg, #ef4444, #b91c1c); border: none; color: #ffffff; font-weight: 700; padding: 12px; border-radius: 10px; transition: all 0.3s ease; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.3); }
            .btn-red:hover { transform: translateY(-2px); box-shadow: 0 10px 25px rgba(239, 68, 68, 0.45); color: #fff; }
            a { text-decoration: none; color: #ef4444; }
            a:hover { color: #ff6666; text-decoration: underline; }
            .hint-text { font-size: 0.75rem; color: #94a3b8; margin-top: 4px; }
        </style>
    </head>
    <body>
        <div class="bg-glow"></div>
        <div class="auth-card">
            <div class="text-center mb-4">
                <div class="brand-logo mb-1">📝 REGISTER ACCOUNT</div>
                <div class="text-secondary small fw-medium">Create New Reseller Portal Account</div>
            </div>
            ${req.query.error ? `<div class="alert alert-danger py-2 small rounded-3">${req.query.error}</div>` : ''}
            <form action="/panel/register" method="POST">
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">SECRET RESELLER CODE (REQUIRED)</label>
                    <input type="text" name="secret_code" class="form-control" value="${prefilledCode}" required placeholder="Ex: RSL-8A3F9K2L">
                    <div class="hint-text">Enter 8-digit secret invitation code provided by Admin.</div>
                </div>
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">USERNAME (ALPHABETS ONLY)</label>
                    <input type="text" name="username" class="form-control" required placeholder="Ex: JohnDoe" pattern="[a-zA-Z]+" title="Only alphabets (a-z, A-Z) allowed">
                    <div class="hint-text">Only letters allowed (A-Z, a-z). No numbers or symbols.</div>
                </div>
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">PASSWORD (FIRST LETTER CAPITAL)</label>
                    <input type="password" name="password" class="form-control" required placeholder="Ex: Admin123" minlength="6">
                    <div class="hint-text">Min 6 chars. First char MUST be Capital letter (A-Z). Allowed: A-Z, a-z, 0-9.</div>
                </div>
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">SECURITY QUESTION</label>
                    <select name="security_question" class="form-select" required>
                        <option value="What is your favorite color?">What is your favorite color?</option>
                        <option value="What is your pet name?">What is your pet name?</option>
                        <option value="What city were you born in?">What city were you born in?</option>
                        <option value="What is your favorite food?">What is your favorite food?</option>
                    </select>
                </div>
                <div class="mb-4">
                    <label class="form-label text-secondary small fw-bold">SECURITY ANSWER (ALPHABETS ONLY)</label>
                    <input type="text" name="security_answer" class="form-control" required placeholder="Ex: Blue" pattern="[a-zA-Z\s]+" title="Only alphabets allowed">
                    <div class="hint-text">Only letters allowed (A-Z, a-z). Used to reset password.</div>
                </div>
                <button type="submit" class="btn btn-red w-100 fs-6 mb-3">Create Reseller Account</button>
                <div class="text-center small text-secondary">
                    Already have an account? <a href="/panel/login" class="fw-bold">Sign In</a>
                </div>
            </form>
        </div>
    </body>
    </html>
    `);
});

// Process Register Account (With Mandatory Secret Reseller Code Verification)
app.post('/panel/register', (req, res) => {
    const { username, password, security_question, security_answer, secret_code } = req.body;
    const cleanUsername = sanitizeString(username);
    const cleanAnswer = sanitizeString(security_answer);
    const cleanCode = sanitizeString(secret_code).toUpperCase().trim();

    if (!cleanCode) {
        return res.redirect('/panel/register?error=Secret Reseller Code is required!');
    }

    if (!isValidUsername(cleanUsername)) {
        return res.redirect('/panel/register?error=Invalid Username! Username must contain ONLY alphabets (a-z, A-Z).');
    }

    if (!isValidPassword(password)) {
        return res.redirect('/panel/register?error=Invalid Password! Must be min 6 characters, first character MUST be Capital letter (A-Z), allowed 0-9 and letters.');
    }

    if (!isValidAlphabetsOnly(cleanAnswer)) {
        return res.redirect('/panel/register?error=Invalid Security Answer! Security Answer must contain ONLY alphabets.');
    }

    // Verify Secret Reseller Code in Database
    db.get(`SELECT * FROM reseller_codes WHERE code = ? AND is_used = 0`, [cleanCode], (err, codeRow) => {
        if (err || !codeRow) {
            return res.redirect('/panel/register?error=Invalid or already used Secret Reseller Code!');
        }

        db.get(`SELECT id FROM resellers WHERE LOWER(username) = LOWER(?)`, [cleanUsername], (err, row) => {
            if (row) {
                return res.redirect('/panel/register?error=Username is already taken. Please choose another.');
            }

            db.run(
                `INSERT INTO resellers (username, password, balance, role, security_question, security_answer) VALUES (?, ?, 0, 'reseller', ?, ?)`,
                [cleanUsername, password, security_question || "What is your favorite color?", cleanAnswer.toLowerCase()],
                function (err) {
                    if (err) return res.redirect('/panel/register?error=Registration failed. Please try again.');

                    // Mark Reseller Code as USED
                    db.run(`UPDATE reseller_codes SET is_used = 1, used_by = ? WHERE code = ?`, [cleanUsername, cleanCode]);

                    res.redirect(`/panel/login?msg=Account registered successfully! Please sign in with '${cleanUsername}'.`);
                }
            );
        });
    });
});

// Forgot Password Page - Step 1: Verification
app.get('/panel/forgot-password', (req, res) => {
    res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <title>AimKing Control Panel - Forgot Password</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
        <style>
            body { background: #070709; color: #f8fafc; font-family: 'Plus Jakarta Sans', system-ui, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px 0; }
            .bg-glow { position: absolute; width: 450px; height: 450px; background: radial-gradient(circle, rgba(239, 68, 68, 0.22) 0%, rgba(0,0,0,0) 70%); top: 50%; left: 50%; transform: translate(-50%, -50%); z-index: 0; pointer-events: none; }
            .auth-card { position: relative; z-index: 1; background: rgba(18, 18, 24, 0.9); backdrop-filter: blur(20px); border: 1px solid rgba(239, 68, 68, 0.2); width: 100%; max-width: 440px; padding: 36px 32px; border-radius: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6); }
            .brand-logo { font-size: 1.8rem; font-weight: 800; background: linear-gradient(135deg, #ff3344, #ef4444); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
            .form-control, .form-select { background-color: rgba(10, 10, 14, 0.8) !important; color: #ffffff !important; border: 1px solid rgba(255, 255, 255, 0.1) !important; padding: 11px 15px; border-radius: 10px; }
            .form-control:focus, .form-select:focus { border-color: #ef4444 !important; box-shadow: 0 0 0 0.25rem rgba(239, 68, 68, 0.25) !important; }
            .btn-red { background: linear-gradient(135deg, #ef4444, #b91c1c); border: none; color: #ffffff; font-weight: 700; padding: 12px; border-radius: 10px; transition: all 0.3s ease; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.3); }
            .btn-red:hover { transform: translateY(-2px); box-shadow: 0 10px 25px rgba(239, 68, 68, 0.45); color: #fff; }
            a { text-decoration: none; color: #ef4444; }
            a:hover { color: #ff6666; text-decoration: underline; }
        </style>
    </head>
    <body>
        <div class="bg-glow"></div>
        <div class="auth-card">
            <div class="text-center mb-4">
                <div class="brand-logo mb-1">🔐 FORGOT PASSWORD</div>
                <div class="text-secondary small fw-medium">Verify Security Question & Answer</div>
            </div>
            ${req.query.error ? `<div class="alert alert-danger py-2 small rounded-3">${req.query.error}</div>` : ''}
            <form action="/panel/forgot-password" method="POST">
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">USERNAME</label>
                    <input type="text" name="username" class="form-control" required placeholder="Enter your username">
                </div>
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">SECURITY QUESTION</label>
                    <select name="security_question" class="form-select" required>
                        <option value="What is your favorite color?">What is your favorite color?</option>
                        <option value="What is your pet name?">What is your pet name?</option>
                        <option value="What city were you born in?">What city were you born in?</option>
                        <option value="What is your favorite food?">What is your favorite food?</option>
                    </select>
                </div>
                <div class="mb-4">
                    <label class="form-label text-secondary small fw-bold">SECURITY ANSWER (ALPHABETS ONLY)</label>
                    <input type="text" name="security_answer" class="form-control" required placeholder="Enter security answer">
                </div>
                <button type="submit" class="btn btn-red w-100 fs-6 mb-3">Verify & Continue</button>
                <div class="text-center small text-secondary">
                    Remembered password? <a href="/panel/login" class="fw-bold">Back to Sign In</a>
                </div>
            </form>
        </div>
    </body>
    </html>
    `);
});

// Process Forgot Password Verification
app.post('/panel/forgot-password', loginLimiter, (req, res) => {
    const { username, security_question, security_answer } = req.body;
    const cleanUsername = sanitizeString(username);
    const cleanAnswer = sanitizeString(security_answer).toLowerCase();

    db.get(
        `SELECT * FROM resellers WHERE LOWER(username) = LOWER(?) AND security_question = ? AND LOWER(security_answer) = ?`,
        [cleanUsername, security_question, cleanAnswer],
        (err, user) => {
            if (err || !user) {
                return res.redirect('/panel/forgot-password?error=Verification failed! Username, question, or answer is incorrect.');
            }

            req.session.reset_user_id = user.id;
            res.redirect('/panel/reset-password');
        }
    );
});

// Reset Password Page - Step 2: Set New Password
app.get('/panel/reset-password', (req, res) => {
    if (!req.session || !req.session.reset_user_id) {
        return res.redirect('/panel/forgot-password?error=Session expired. Please verify again.');
    }

    res.send(`
    <!DOCTYPE html>
    <html lang="en">
    <head>
        <title>AimKing Control Panel - Reset Password</title>
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
        <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
        <style>
            body { background: #070709; color: #f8fafc; font-family: 'Plus Jakarta Sans', system-ui, sans-serif; display: flex; align-items: center; justify-content: center; min-height: 100vh; margin: 0; padding: 20px 0; }
            .bg-glow { position: absolute; width: 450px; height: 450px; background: radial-gradient(circle, rgba(239, 68, 68, 0.22) 0%, rgba(0,0,0,0) 70%); top: 50%; left: 50%; transform: translate(-50%, -50%); z-index: 0; pointer-events: none; }
            .auth-card { position: relative; z-index: 1; background: rgba(18, 18, 24, 0.9); backdrop-filter: blur(20px); border: 1px solid rgba(239, 68, 68, 0.2); width: 100%; max-width: 440px; padding: 36px 32px; border-radius: 20px; box-shadow: 0 20px 50px rgba(0, 0, 0, 0.6); }
            .brand-logo { font-size: 1.8rem; font-weight: 800; background: linear-gradient(135deg, #ff3344, #ef4444); -webkit-background-clip: text; -webkit-text-fill-color: transparent; }
            .form-control { background-color: rgba(10, 10, 14, 0.8) !important; color: #ffffff !important; border: 1px solid rgba(255, 255, 255, 0.1) !important; padding: 11px 15px; border-radius: 10px; }
            .form-control:focus { border-color: #ef4444 !important; box-shadow: 0 0 0 0.25rem rgba(239, 68, 68, 0.25) !important; }
            .btn-red { background: linear-gradient(135deg, #ef4444, #b91c1c); border: none; color: #ffffff; font-weight: 700; padding: 12px; border-radius: 10px; transition: all 0.3s ease; box-shadow: 0 6px 20px rgba(239, 68, 68, 0.3); }
            .btn-red:hover { transform: translateY(-2px); box-shadow: 0 10px 25px rgba(239, 68, 68, 0.45); color: #fff; }
            .hint-text { font-size: 0.75rem; color: #94a3b8; margin-top: 4px; }
        </style>
    </head>
    <body>
        <div class="bg-glow"></div>
        <div class="auth-card">
            <div class="text-center mb-4">
                <div class="brand-logo mb-1">🔑 SET NEW PASSWORD</div>
                <div class="text-secondary small fw-medium">Create a New Password for Your Account</div>
            </div>
            ${req.query.error ? `<div class="alert alert-danger py-2 small rounded-3">${req.query.error}</div>` : ''}
            <form action="/panel/reset-password" method="POST">
                <div class="mb-3">
                    <label class="form-label text-secondary small fw-bold">NEW PASSWORD</label>
                    <input type="password" name="new_password" class="form-control" required placeholder="Ex: Admin123" minlength="6">
                    <div class="hint-text">Min 6 chars. First char MUST be Capital letter (A-Z). Allowed: A-Z, a-z, 0-9.</div>
                </div>
                <div class="mb-4">
                    <label class="form-label text-secondary small fw-bold">CONFIRM NEW PASSWORD</label>
                    <input type="password" name="confirm_password" class="form-control" required placeholder="Re-enter new password">
                </div>
                <button type="submit" class="btn btn-red w-100 fs-6 mb-3">Save New Password</button>
            </form>
        </div>
    </body>
    </html>
    `);
});

// Process Reset Password
app.post('/panel/reset-password', (req, res) => {
    const userId = req.session ? req.session.reset_user_id : null;
    const { new_password, confirm_password } = req.body;

    if (!userId) {
        return res.redirect('/panel/forgot-password?error=Session expired. Please verify again.');
    }

    if (new_password !== confirm_password) {
        return res.redirect('/panel/reset-password?error=Passwords do not match!');
    }

    if (!isValidPassword(new_password)) {
        return res.redirect('/panel/reset-password?error=Invalid Password! Must be min 6 characters, first character MUST be Capital letter (A-Z), allowed 0-9 and letters.');
    }

    db.run(`UPDATE resellers SET password = ? WHERE id = ?`, [new_password, userId], (err) => {
        if (err) return res.redirect('/panel/reset-password?error=Failed to update password.');

        delete req.session.reset_user_id;
        res.redirect('/panel/login?msg=Password reset successful! Please sign in with your new password.');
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

    db.get(`SELECT balance FROM resellers WHERE id = ?`, [sessionUser.id], (err, row) => {
        if (row) sessionUser.balance = row.balance;

        db.all(`SELECT * FROM keys ORDER BY created_at DESC`, [], (err, keysList) => {
            db.all(`SELECT * FROM resellers`, [], (err, resellersList) => {
                db.all(`SELECT * FROM users`, [], (err, usersList) => {
                    db.all(`SELECT * FROM reseller_codes ORDER BY created_at DESC`, [], (err, resellerCodesList) => {
                        const isAdmin = sessionUser.role === 'admin';
                        const displayKeys = isAdmin ? keysList : keysList.filter(k => k.created_by === sessionUser.username);

                        res.send(`
                        <!DOCTYPE html>
                        <html lang="en" data-theme="dark">
                        <head>
                            <title>AimKing Dashboard</title>
                            <meta name="viewport" content="width=device-width, initial-scale=1">
                            <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@400;500;600;700;800&display=swap" rel="stylesheet">
                            <link href="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/css/bootstrap.min.css" rel="stylesheet">
                            <style>
                                :root {
                                    --bg-body: #070709;
                                    --bg-card: #111116;
                                    --bg-nav: rgba(17, 17, 22, 0.85);
                                    --text-main: #f8fafc;
                                    --text-sub: #94a3b8;
                                    --border-color: rgba(239, 68, 68, 0.15);
                                    --input-bg: #09090c;
                                    --input-text: #ffffff;
                                    --placeholder-color: #64748b;
                                    --table-stripe: rgba(239, 68, 68, 0.03);
                                    --accent-red: #ef4444;
                                }
                                [data-theme="light"] {
                                    --bg-body: #fcf8f8;
                                    --bg-card: #ffffff;
                                    --bg-nav: rgba(255, 255, 255, 0.9);
                                    --text-main: #0f172a;
                                    --text-sub: #64748b;
                                    --border-color: #fecaca;
                                    --input-bg: #ffffff;
                                    --input-text: #0f172a;
                                    --placeholder-color: #94a3b8;
                                    --table-stripe: rgba(239, 68, 68, 0.02);
                                    --accent-red: #dc2626;
                                }
                                body {
                                    background: var(--bg-body);
                                    color: var(--text-main);
                                    font-family: 'Plus Jakarta Sans', system-ui, sans-serif;
                                    transition: all 0.3s ease;
                                    min-height: 100vh;
                                }
                                .navbar {
                                    background: var(--bg-nav);
                                    backdrop-filter: blur(16px);
                                    border-bottom: 1px solid var(--border-color);
                                    sticky: top;
                                    z-index: 1000;
                                }
                                .brand-title {
                                    font-weight: 800;
                                    background: linear-gradient(135deg, #ff3344, #ef4444);
                                    -webkit-background-clip: text;
                                    -webkit-text-fill-color: transparent;
                                    font-size: 1.4rem;
                                }
                                .card {
                                    background: var(--bg-card);
                                    border: 1px solid var(--border-color);
                                    border-radius: 16px;
                                    margin-bottom: 24px;
                                    box-shadow: 0 10px 30px rgba(0, 0, 0, 0.25);
                                    color: var(--text-main);
                                }
                                .stat-card {
                                    position: relative;
                                    overflow: hidden;
                                    transition: transform 0.3s ease;
                                }
                                .stat-card:hover {
                                    transform: translateY(-4px);
                                }
                                .form-control, .form-select {
                                    background-color: var(--input-bg) !important;
                                    color: var(--input-text) !important;
                                    border: 1px solid var(--border-color) !important;
                                    border-radius: 10px;
                                    padding: 10px 14px;
                                }
                                .form-control::placeholder {
                                    color: var(--placeholder-color) !important;
                                }
                                .form-control:focus, .form-select:focus {
                                    border-color: var(--accent-red) !important;
                                    box-shadow: 0 0 0 0.25rem rgba(239, 68, 68, 0.2) !important;
                                }
                                .text-red { color: var(--accent-red) !important; }
                                .btn-red {
                                    background: linear-gradient(135deg, #ef4444, #b91c1c);
                                    border: none;
                                    color: #ffffff !important;
                                    font-weight: 700;
                                    border-radius: 10px;
                                    transition: all 0.3s ease;
                                    box-shadow: 0 4px 15px rgba(239, 68, 68, 0.25);
                                }
                                .btn-red:hover {
                                    background: linear-gradient(135deg, #dc2626, #991b1b);
                                    box-shadow: 0 8px 20px rgba(239, 68, 68, 0.4);
                                    transform: translateY(-1px);
                                }
                                .table-red-theme {
                                    color: var(--text-main) !important;
                                    border-color: var(--border-color) !important;
                                }
                                .table-red-theme th {
                                    background: rgba(239, 68, 68, 0.08) !important;
                                    color: #ef4444 !important;
                                    border-bottom: 2px solid var(--border-color) !important;
                                    font-weight: 700;
                                    text-transform: uppercase;
                                    font-size: 0.78rem;
                                    letter-spacing: 0.8px;
                                    padding: 14px 16px;
                                }
                                .table-red-theme td {
                                    background-color: transparent !important;
                                    border-bottom: 1px solid var(--border-color) !important;
                                    vertical-align: middle;
                                    padding: 14px 16px;
                                    color: var(--text-main) !important;
                                }
                                .table-red-theme tbody tr:hover td {
                                    background-color: rgba(239, 68, 68, 0.05) !important;
                                }
                                .code-key-red {
                                    color: #ff3344 !important;
                                    font-weight: 700;
                                    font-family: 'JetBrains Mono', monospace;
                                    font-size: 0.95rem;
                                    background: rgba(239, 68, 68, 0.1);
                                    border: 1px solid rgba(239, 68, 68, 0.25);
                                    padding: 4px 10px;
                                    border-radius: 8px;
                                    white-space: nowrap !important;
                                    word-break: keep-all !important;
                                    display: inline-block !important;
                                }
                                .badge-used { background-color: #ef4444; color: #fff; font-weight: 600; border-radius: 50px; }
                                .badge-unused { background-color: #10b981; color: #fff; font-weight: 600; border-radius: 50px; }

                                /* Settings Gear Dropdown */
                                .dropdown-menu {
                                    background: #111116 !important;
                                    border: 1px solid rgba(239, 68, 68, 0.2) !important;
                                    border-radius: 12px;
                                    box-shadow: 0 15px 35px rgba(0, 0, 0, 0.5);
                                    padding: 8px;
                                }
                                .dropdown-item {
                                    color: #f8fafc !important;
                                    border-radius: 8px;
                                    padding: 10px 14px;
                                    font-weight: 500;
                                    transition: all 0.2s;
                                }
                                .dropdown-item:hover {
                                    background: rgba(239, 68, 68, 0.15) !important;
                                    color: #ef4444 !important;
                                }
                                .dropdown-toggle-no-caret::after { display: none !important; }
                                .gear-icon { transition: transform 0.4s ease; }
                                .gear-btn:hover .gear-icon { transform: rotate(90deg); }

                                /* Mobile Responsive Auto-Scaling & Touch Scroll */
                                @media (max-width: 768px) {
                                    body { font-size: 13px; }
                                    .navbar { padding: 10px 12px !important; }
                                    .brand-title { font-size: 1.1rem !important; }
                                    .nav-user-container { flex-wrap: wrap !important; gap: 6px !important; justify-content: flex-end; }
                                    .nav-user-container .badge { font-size: 0.7rem !important; padding: 4px 8px !important; }
                                    .card { padding: 14px !important; border-radius: 12px !important; margin-bottom: 16px !important; }
                                    .stat-card { padding: 14px !important; }
                                    .stat-card h2 { font-size: 1.4rem !important; }
                                    .stat-card h6 { font-size: 0.75rem !important; }
                                    .table-responsive { width: 100% !important; overflow-x: auto !important; -webkit-overflow-scrolling: touch; display: block; }
                                    .table-red-theme th, .table-red-theme td { white-space: nowrap !important; font-size: 0.78rem !important; padding: 10px 12px !important; }
                                    .code-key-red { font-size: 0.78rem !important; padding: 3px 6px !important; white-space: nowrap !important; display: inline-block !important; word-break: keep-all !important; }
                                    .alert { font-size: 0.8rem !important; padding: 10px 12px !important; flex-wrap: wrap; gap: 8px; }
                                    .container-fluid { padding-left: 12px !important; padding-right: 12px !important; }
                                }
                            </style>
                            <script>
                                function initTheme() {
                                    const savedTheme = localStorage.getItem('theme') || 'dark';
                                    document.documentElement.setAttribute('data-theme', savedTheme);
                                }
                                function toggleTheme() {
                                    const current = document.documentElement.getAttribute('data-theme');
                                    const next = current === 'dark' ? 'light' : 'dark';
                                    document.documentElement.setAttribute('data-theme', next);
                                    localStorage.setItem('theme', next);
                                }
                                initTheme();
                            </script>
                        </head>
                        <body>
                            <nav class="navbar navbar-expand-lg px-4 py-3 sticky-top">
                                <a class="navbar-brand brand-title d-flex align-items-center gap-2" href="#">
                                    <span>🔥</span> AIMKING PANEL
                                </a>
                                <div class="ms-auto d-flex align-items-center gap-3 nav-user-container">
                                    <span class="badge bg-danger text-white px-3 py-2 rounded-pill fw-bold shadow-sm">
                                        ROLE: ${sessionUser.role.toUpperCase()}
                                    </span>
                                    <span class="badge bg-dark border border-danger text-red px-3 py-2 rounded-pill fs-6 fw-bold">
                                        BALANCE: $${sessionUser.balance}
                                    </span>
                                    <span class="fw-bold text-light">${sessionUser.username}</span>

                                    <!-- Red Gear Icon Dropdown (Settings) -->
                                    <div class="dropdown">
                                        <button class="btn btn-link text-red p-1 text-decoration-none dropdown-toggle-no-caret gear-btn" type="button" data-bs-toggle="dropdown" aria-expanded="false" style="box-shadow: none;" title="Settings">
                                            <svg xmlns="http://www.w3.org/2000/svg" width="26" height="26" fill="#ef4444" class="bi bi-gear-fill gear-icon" viewBox="0 0 16 16">
                                                <path d="M9.405 1.05c-.413-1.4-2.397-1.4-2.81 0l-.1.34a1.464 1.464 0 0 1-2.105.872l-.31-.17c-1.283-.698-2.686.705-1.987 1.987l.169.311c.446.82.023 1.841-.872 2.105l-.34.1c-1.4.413-1.4 2.397 0 2.81l.34.1a1.464 1.464 0 0 1 .872 2.105l-.17.31c-.698 1.283.705 2.686 1.987 1.987l.311-.169a1.464 1.464 0 0 1 2.105.872l.1.34c.413 1.4 2.397 1.4 2.81 0l.1-.34a1.464 1.464 0 0 1 2.105-.872l.31.17c1.283.698 2.686-.705 1.987-1.987l-.169-.311a1.464 1.464 0 0 1 .872-2.105l.34-.1c1.4-.413 1.4-2.397 0-2.81l-.34-.1a1.464 1.464 0 0 1-.872-2.105l.17-.31c.698-1.283-.705-2.686-1.987-1.987l-.311.169a1.464 1.464 0 0 1-2.105-.872l-.1-.34zM8 10.93a2.929 2.929 0 1 1 0-5.86 2.929 2.929 0 0 1 0 5.86z"/>
                                            </svg>
                                        </button>
                                        <ul class="dropdown-menu dropdown-menu-end shadow-lg mt-2">
                                            <li><a class="dropdown-item" href="#" data-bs-toggle="modal" data-bs-target="#changeUsernameModal">👤 Change Username</a></li>
                                            <li><a class="dropdown-item" href="#" data-bs-toggle="modal" data-bs-target="#changePasswordModal">🔑 Change Password</a></li>
                                            <li><a class="dropdown-item" href="#" onclick="toggleTheme(); return false;">🌓 Toggle Theme</a></li>
                                            <li><hr class="dropdown-divider border-secondary my-1"></li>
                                            <li><a class="dropdown-item text-danger fw-bold" href="/panel/logout">🚪 Logout</a></li>
                                        </ul>
                                    </div>
                                </div>
                            </nav>

                            <div class="container-fluid px-4 py-4">

                                ${req.query.msg ? `<div class="alert alert-success alert-dismissible fade show rounded-3 shadow">${req.query.msg}</div>` : ''}
                                ${req.query.new_key ? `
                                <div class="alert alert-danger border-danger d-flex align-items-center justify-content-between p-3 mb-4 rounded-3 shadow">
                                    <div>
                                        <span class="fs-6 fw-bold">🎉 Newly Generated Key: </span>
                                        <code class="fs-5 font-monospace text-white bg-dark px-3 py-1 rounded ms-2">${req.query.new_key}</code>
                                    </div>
                                    <button onclick="copyToClipboard('${req.query.new_key}', this)" class="btn btn-red btn-sm px-3">📋 Copy Key</button>
                                </div>
                                ` : ''}
                                ${req.query.new_reseller_code ? `
                                <div class="alert alert-danger border-danger d-flex align-items-center justify-content-between p-3 mb-4 rounded-3 shadow">
                                    <div>
                                        <span class="fs-6 fw-bold">🎉 New Reseller Secret Invitation Code: </span>
                                        <code class="fs-5 font-monospace text-white bg-dark px-3 py-1 rounded ms-2">${req.query.new_reseller_code}</code>
                                    </div>
                                    <div class="d-flex gap-2">
                                        <button onclick="copyToClipboard('${req.query.new_reseller_code}', this)" class="btn btn-red btn-sm px-3">📋 Copy Code</button>
                                        <button onclick="copyToClipboard(window.location.origin + '/panel/register?code=${req.query.new_reseller_code}', this)" class="btn btn-outline-light btn-sm px-3">🔗 Copy Invite Link</button>
                                    </div>
                                </div>
                                ` : ''}
                                ${req.query.err ? `<div class="alert alert-danger alert-dismissible fade show rounded-3 shadow">${req.query.err}</div>` : ''}

                                <!-- Summary Cards -->
                                <div class="row">
                                    <div class="col-md-4">
                                        <div class="card stat-card p-4">
                                            <div class="d-flex align-items-center justify-content-between">
                                                <div>
                                                    <h6 class="text-secondary fw-semibold mb-1">Generated Keys</h6>
                                                    <h2 class="text-red fw-bold mb-0">${displayKeys.length}</h2>
                                                </div>
                                                <div class="fs-1 text-danger opacity-50">🔑</div>
                                            </div>
                                        </div>
                                    </div>
                                    <div class="col-md-4">
                                        <div class="card stat-card p-4">
                                            <div class="d-flex align-items-center justify-content-between">
                                                <div>
                                                    <h6 class="text-secondary fw-semibold mb-1">Registered Users</h6>
                                                    <h2 class="text-info fw-bold mb-0">${usersList.length}</h2>
                                                </div>
                                                <div class="fs-1 text-info opacity-50">📱</div>
                                            </div>
                                        </div>
                                    </div>
                                    <div class="col-md-4">
                                        <div class="card stat-card p-4">
                                            <div class="d-flex align-items-center justify-content-between">
                                                <div>
                                                    <h6 class="text-secondary fw-semibold mb-1">${isAdmin ? 'Total Resellers' : 'Your Balance'}</h6>
                                                    <h2 class="text-success fw-bold mb-0">${isAdmin ? resellersList.length : '$' + sessionUser.balance}</h2>
                                                </div>
                                                <div class="fs-1 text-success opacity-50">💼</div>
                                            </div>
                                        </div>
                                    </div>
                                </div>

                                <div class="row">
                                    <!-- Generate Key Section -->
                                    <div class="col-md-5">
                                        <div class="card p-4">
                                            <h4 class="text-red mb-3 fw-bold">🔑 Generate License Key</h4>
                                            <form action="/panel/generate-key" method="POST">
                                                <div class="mb-3">
                                                    <label class="form-label fw-semibold">Key Duration (Base Price)</label>
                                                    <select name="duration" id="durationSelect" class="form-select" onchange="updateTotalCost()" required>
                                                        <option value="1" data-price="1">1 Day ($1)</option>
                                                        <option value="3" data-price="2.5">3 Days ($2.5)</option>
                                                        <option value="7" data-price="5">7 Days ($5)</option>
                                                        <option value="15" data-price="10">15 Days ($10)</option>
                                                        <option value="30" selected data-price="18">30 Days ($18)</option>
                                                        <option value="60" data-price="32">60 Days ($32)</option>
                                                        <option value="90" data-price="45">90 Days ($45)</option>
                                                        <option value="365" data-price="120">365 Days ($120)</option>
                                                    </select>
                                                </div>

                                                <div class="mb-3">
                                                    <label class="form-label fw-semibold">Device Limit per Key</label>
                                                    <select name="device_limit" id="deviceSelect" class="form-select" onchange="updateTotalCost()" required>
                                                        <option value="1" selected>1 Device (1x)</option>
                                                        <option value="2">2 Devices (2x)</option>
                                                        <option value="3">3 Devices (3x)</option>
                                                        <option value="5">5 Devices (5x)</option>
                                                    </select>
                                                </div>

                                                <!-- Live Cost Display Badge -->
                                                <div class="alert alert-dark border border-danger text-center mb-3 rounded-3">
                                                    <span class="text-secondary small fw-medium">TOTAL DEDUCTION: </span>
                                                    <b class="text-red fs-5" id="totalCostDisplay">$18 ($18 x 1 Device)</b>
                                                </div>

                                                <button type="submit" class="btn btn-red w-100 py-2.5 fs-6">Generate Key</button>
                                            </form>
                                        </div>

                                        ${isAdmin ? `
                                        <!-- Admin: Generate Reseller Secret Code -->
                                        <div class="card p-4">
                                            <h4 class="text-red mb-3 fw-bold">🎟️ Generate Secret Reseller Code</h4>
                                            <p class="text-secondary small mb-3">Generate an 8-digit secret invitation code for new reseller registration.</p>
                                            <form action="/panel/generate-reseller-code" method="POST">
                                                <button type="submit" class="btn btn-red w-100 py-2.5 fs-6">Generate Secret Code (8-Digit)</button>
                                            </form>
                                        </div>

                                        <!-- Admin: Create New Reseller Directly -->
                                        <div class="card p-4">
                                            <h4 class="text-red mb-3 fw-bold">👤 Create New Reseller Directly</h4>
                                            <form action="/panel/create-reseller" method="POST">
                                                <div class="mb-2">
                                                    <input type="text" name="username" placeholder="Reseller Username (Alphabets Only)" class="form-control" required pattern="[a-zA-Z]+" title="Only alphabets allowed">
                                                </div>
                                                <div class="mb-2">
                                                    <input type="password" name="password" placeholder="Password (Starts with Capital)" class="form-control" required minlength="6">
                                                </div>
                                                <div class="mb-3">
                                                    <input type="number" step="0.1" name="initial_balance" placeholder="Initial Balance ($)" class="form-control" required>
                                                </div>
                                                <button type="submit" class="btn btn-red w-100 py-2.5 fs-6">Create Reseller Account</button>
                                            </form>
                                        </div>
                                        ` : ''}
                                    </div>

                                    <!-- Resellers & Reseller Secret Codes Tables (Admin Only) -->
                                    ${isAdmin ? `
                                    <div class="col-md-7">
                                        <div class="card p-4 mb-4">
                                            <h4 class="text-red mb-3 fw-bold">🎟️ Reseller Secret Invitation Codes</h4>
                                            <div class="table-responsive" style="max-height: 250px;">
                                                <table class="table table-red-theme align-middle">
                                                    <thead>
                                                        <tr>
                                                            <th>Secret Code</th>
                                                            <th>Status</th>
                                                            <th>Used By</th>
                                                            <th>Action</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        ${resellerCodesList.map(c => `
                                                        <tr>
                                                            <td>
                                                                <div class="d-flex align-items-center gap-2">
                                                                    <span class="code-key-red">${c.code}</span>
                                                                    <button onclick="copyToClipboard('${c.code}', this)" class="btn btn-sm btn-outline-danger py-0 px-2 fs-7" title="Copy Code">📋 Code</button>
                                                                    <button onclick="copyToClipboard(window.location.origin + '/panel/register?code=${c.code}', this)" class="btn btn-sm btn-outline-secondary py-0 px-2 fs-7 text-white" title="Copy Registration Link">🔗 Link</button>
                                                                </div>
                                                            </td>
                                                            <td>
                                                                <span class="badge ${c.is_used ? 'badge-used' : 'badge-unused'} px-2.5 py-1">
                                                                    ${c.is_used ? 'USED' : 'UNUSED'}
                                                                </span>
                                                            </td>
                                                            <td>${c.used_by || '-'}</td>
                                                            <td>
                                                                <form action="/panel/delete-reseller-code" method="POST" onsubmit="return confirm('Delete secret reseller code?');" class="d-inline">
                                                                    <input type="hidden" name="code" value="${c.code}">
                                                                    <button type="submit" class="btn btn-sm btn-danger py-0 px-2">Delete</button>
                                                                </form>
                                                            </td>
                                                        </tr>
                                                        `).join('')}
                                                    </tbody>
                                                </table>
                                            </div>
                                        </div>

                                        <div class="card p-4">
                                            <h4 class="text-red mb-3 fw-bold">👥 Manage Resellers & Actions</h4>
                                            <div class="table-responsive">
                                                <table class="table table-red-theme align-middle">
                                                    <thead>
                                                        <tr>
                                                            <th>ID</th>
                                                            <th>Username</th>
                                                            <th>Role</th>
                                                            <th>Balance</th>
                                                            <th>Add/Deduct</th>
                                                            <th>Actions</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        ${resellersList.map(r => `
                                                        <tr>
                                                            <td>${r.id}</td>
                                                            <td><b>${r.username}</b></td>
                                                            <td><span class="badge ${r.role === 'admin' ? 'bg-danger text-white' : 'bg-primary text-white'} rounded-pill px-3 py-1.5 fw-bold">${r.role.toUpperCase()}</span></td>
                                                            <td><span class="text-red fw-bold">$${r.balance}</span></td>
                                                            <td>
                                                                <form action="/panel/update-balance" method="POST" class="d-flex gap-1">
                                                                    <input type="hidden" name="reseller_id" value="${r.id}">
                                                                    <input type="number" step="0.5" name="amount" placeholder="+/- $" class="form-control form-control-sm" style="width: 80px;" required>
                                                                    <button type="submit" class="btn btn-sm btn-outline-danger px-2">Update</button>
                                                                </form>
                                                            </td>
                                                            <td>
                                                                ${r.role === 'admin' ?
                                                                    `<span class="badge bg-secondary">System Admin</span>` :
                                                                    `<div class="d-flex gap-1">
                                                                        <button data-bs-toggle="modal" data-bs-target="#resetResellerPassModal${r.id}" class="btn btn-sm btn-outline-warning py-1 px-2" title="Reset Password">
                                                                            🔑 Reset Pass
                                                                        </button>
                                                                        <form action="/panel/delete-reseller" method="POST" onsubmit="return confirm('Are you sure you want to delete reseller account \\'${r.username}\\'?');" class="d-inline">
                                                                            <input type="hidden" name="reseller_id" value="${r.id}">
                                                                            <button type="submit" class="btn btn-sm btn-danger py-1 px-2">🗑️ Delete</button>
                                                                        </form>
                                                                    </div>`
                                                                }
                                                            </td>
                                                        </tr>
                                                        `).join('')}
                                                    </tbody>
                                                </table>
                                            </div>
                                        </div>
                                    </div>

                                    <!-- Modals for Reseller Pass Resets -->
                                    ${resellersList.filter(r => r.role !== 'admin').map(r => `
                                    <div class="modal fade" id="resetResellerPassModal${r.id}" tabindex="-1">
                                        <div class="modal-dialog modal-dialog-centered">
                                            <div class="modal-content" style="background: #111116; color: #ffffff; border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 16px;">
                                                <div class="modal-header border-bottom-0 pb-0">
                                                    <h5 class="modal-title text-red fw-bold">🔑 Reset Password for '${r.username}'</h5>
                                                    <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                                                </div>
                                                <form action="/panel/reset-reseller-password" method="POST">
                                                    <input type="hidden" name="reseller_id" value="${r.id}">
                                                    <div class="modal-body">
                                                        <div class="mb-3">
                                                            <label class="form-label text-secondary small fw-bold">NEW PASSWORD (FIRST LETTER CAPITAL)</label>
                                                            <input type="password" name="new_password" class="form-control" required placeholder="Ex: Reseller123" minlength="6">
                                                            <div class="hint-text text-muted" style="font-size:0.75rem;">Min 6 chars. First char MUST be Capital letter (A-Z). Allowed: A-Z, a-z, 0-9.</div>
                                                        </div>
                                                    </div>
                                                    <div class="modal-footer border-top-0 pt-0">
                                                        <button type="button" class="btn btn-secondary rounded-3" data-bs-dismiss="modal">Cancel</button>
                                                        <button type="submit" class="btn btn-red px-4">Save Password</button>
                                                    </div>
                                                </form>
                                            </div>
                                        </div>
                                    </div>
                                    `).join('')}
                                    ` : ''}

                                    <!-- License Keys Table -->
                                    <div class="col-md-12">
                                        <div class="card p-4">
                                            <h4 class="text-red mb-3 fw-bold">📜 Generated License Keys & Device Info</h4>
                                            <div class="table-responsive">
                                                <table class="table table-red-theme align-middle">
                                                    <thead>
                                                        <tr>
                                                            <th>Key Code</th>
                                                            <th>Duration</th>
                                                            <th>Device Model</th>
                                                            <th>Created By</th>
                                                            <th>Status</th>
                                                            <th>Used By</th>
                                                            <th>Reset Stats</th>
                                                            <th>Actions</th>
                                                        </tr>
                                                    </thead>
                                                    <tbody>
                                                        ${displayKeys.map(k => {
                                                            const resetPolicy = getResetPolicyInfo(k);
                                                            return `
                                                            <tr>
                                                                <td>
                                                                    <div class="d-flex align-items-center gap-2">
                                                                        <span class="code-key-red">${k.key_code}</span>
                                                                        <button onclick="copyToClipboard('${k.key_code}', this)" class="btn btn-sm btn-outline-danger py-0 px-2 fs-7">📋 Copy</button>
                                                                    </div>
                                                                </td>
                                                                <td><b>${k.duration_days} Days</b></td>
                                                                <td>
                                                                    ${k.device_model ?
                                                                        `<span class="badge bg-dark text-white border border-secondary px-2.5 py-1">📱 ${k.device_model}</span>` :
                                                                        `<span class="badge bg-secondary">Not Bound Yet</span>`
                                                                    }
                                                                    <br><small class="text-muted">Limit: ${k.device_limit || 1} Device(s)</small>
                                                                </td>
                                                                <td><b>${k.created_by}</b></td>
                                                                <td>
                                                                    <span class="badge ${k.is_used ? 'badge-used' : 'badge-unused'} px-3 py-1">
                                                                        ${k.is_used ? 'USED' : 'UNUSED'}
                                                                    </span>
                                                                </td>
                                                                <td>${k.used_by || '-'}</td>
                                                                <td>
                                                                    <span class="badge bg-dark border border-danger text-red px-2.5 py-1">
                                                                        Resets: ${k.reset_count || 0}/${resetPolicy.maxResets}
                                                                    </span>
                                                                </td>
                                                                <td>
                                                                    <div class="d-flex gap-1 flex-wrap">
                                                                        ${k.is_used ?
                                                                            `<form action="/panel/reset-device" method="POST" onsubmit="return confirm('Reset device binding for this key?');">
                                                                                <input type="hidden" name="key_code" value="${k.key_code}">
                                                                                <button type="submit" class="btn btn-sm btn-outline-warning py-1 px-2 fw-semibold" ${!resetPolicy.allowed ? 'disabled' : ''} title="${resetPolicy.reason}">
                                                                                    📱 Reset HWID
                                                                                </button>
                                                                            </form>` :
                                                                            `<form action="/panel/delete-key" method="POST" onsubmit="return confirm('Delete unused key? Amount will be refunded.');">
                                                                                <input type="hidden" name="key_code" value="${k.key_code}">
                                                                                <button type="submit" class="btn btn-sm btn-danger py-1 px-2 fw-semibold">Delete & Refund</button>
                                                                            </form>`
                                                                        }
                                                                    </div>
                                                                    ${!resetPolicy.allowed && k.is_used ? `<small class="text-danger d-block mt-1" style="font-size:0.75rem;">${resetPolicy.reason}</small>` : ''}
                                                                </td>
                                                            </tr>
                                                            `;
                                                        }).join('')}
                                                    </tbody>
                                                </table>
                                            </div>
                                        </div>
                                    </div>

                                </div>
                            </div>

                            <!-- Change Username Modal -->
                            <div class="modal fade" id="changeUsernameModal" tabindex="-1">
                                <div class="modal-dialog modal-dialog-centered">
                                    <div class="modal-content" style="background: #111116; color: #ffffff; border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 16px;">
                                        <div class="modal-header border-bottom-0 pb-0">
                                            <h5 class="modal-title text-red fw-bold">👤 Change Username</h5>
                                            <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                                        </div>
                                        <form action="/panel/change-username" method="POST">
                                            <div class="modal-body">
                                                <div class="mb-3">
                                                    <label class="form-label text-secondary small fw-bold">CURRENT USERNAME</label>
                                                    <input type="text" class="form-control" value="${sessionUser.username}" disabled>
                                                </div>
                                                <div class="mb-3">
                                                    <label class="form-label text-secondary small fw-bold">NEW USERNAME (ALPHABETS ONLY)</label>
                                                    <input type="text" name="new_username" class="form-control" required placeholder="Ex: JohnDoe" pattern="[a-zA-Z]+" title="Only alphabets allowed">
                                                </div>
                                            </div>
                                            <div class="modal-footer border-top-0 pt-0">
                                                <button type="button" class="btn btn-secondary rounded-3" data-bs-dismiss="modal">Cancel</button>
                                                <button type="submit" class="btn btn-red px-4">Update Username</button>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            </div>

                            <!-- Change Password Modal -->
                            <div class="modal fade" id="changePasswordModal" tabindex="-1">
                                <div class="modal-dialog modal-dialog-centered">
                                    <div class="modal-content" style="background: #111116; color: #ffffff; border: 1px solid rgba(239, 68, 68, 0.2); border-radius: 16px;">
                                        <div class="modal-header border-bottom-0 pb-0">
                                            <h5 class="modal-title text-red fw-bold">🔑 Change Password</h5>
                                            <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal"></button>
                                        </div>
                                        <form action="/panel/change-password" method="POST">
                                            <div class="modal-body">
                                                <div class="mb-3">
                                                    <label class="form-label text-secondary small fw-bold">CURRENT PASSWORD</label>
                                                    <input type="password" name="old_password" class="form-control" required>
                                                </div>
                                                <div class="mb-3">
                                                    <label class="form-label text-secondary small fw-bold">NEW PASSWORD (FIRST LETTER CAPITAL)</label>
                                                    <input type="password" name="new_password" class="form-control" required placeholder="Ex: Admin123" minlength="6">
                                                    <div class="hint-text text-muted" style="font-size:0.75rem;">Min 6 chars. First char MUST be Capital letter (A-Z). Allowed: A-Z, a-z, 0-9.</div>
                                                </div>
                                            </div>
                                            <div class="modal-footer border-top-0 pt-0">
                                                <button type="button" class="btn btn-secondary rounded-3" data-bs-dismiss="modal">Cancel</button>
                                                <button type="submit" class="btn btn-red px-4">Update Password</button>
                                            </div>
                                        </form>
                                    </div>
                                </div>
                            </div>

                            <script src="https://cdn.jsdelivr.net/npm/bootstrap@5.3.0/dist/js/bootstrap.bundle.min.js"></script>
                            <script>
                                function updateTotalCost() {
                                    const durationEl = document.getElementById('durationSelect');
                                    const deviceEl = document.getElementById('deviceSelect');
                                    const displayEl = document.getElementById('totalCostDisplay');

                                    if (!durationEl || !deviceEl || !displayEl) return;

                                    const basePrice = parseFloat(durationEl.options[durationEl.selectedIndex].getAttribute('data-price')) || 18;
                                    const devices = parseInt(deviceEl.value) || 1;
                                    const total = basePrice * devices;

                                    displayEl.innerHTML = '$' + total.toFixed(2) + ' ($' + basePrice + ' x ' + devices + ' Device' + (devices > 1 ? 's' : '') + ')';
                                }
                                updateTotalCost();

                                function copyToClipboard(text, btn) {
                                    if (navigator.clipboard && window.isSecureContext) {
                                        navigator.clipboard.writeText(text).then(() => showCopied(btn)).catch(() => fallbackCopy(text, btn));
                                    } else {
                                        fallbackCopy(text, btn);
                                    }
                                }
                                function fallbackCopy(text, btn) {
                                    const textArea = document.createElement('textarea');
                                    textArea.value = text;
                                    document.body.appendChild(textArea);
                                    textArea.select();
                                    try {
                                        document.execCommand('copy');
                                        showCopied(btn);
                                    } catch (err) {
                                        console.error('Copy fallback failed', err);
                                    }
                                    document.body.removeChild(textArea);
                                }
                                function showCopied(btn) {
                                    const oldText = btn.innerText;
                                    btn.innerText = '✅ Copied!';
                                    btn.classList.add('bg-success', 'text-white');
                                    setTimeout(() => {
                                        btn.innerText = oldText;
                                        btn.classList.remove('bg-success', 'text-white');
                                    }, 1500);
                                }
                            </script>
                        </body>
                        </html>
                        `);
                });
            });
        });
    });
});
});

// Admin Route: Generate Reseller Secret Invitation Code
app.post('/panel/generate-reseller-code', requireAuth, requireAdmin, (req, res) => {
    const newCode = generateResellerCodeString();
    db.run(
        `INSERT INTO reseller_codes (code, created_by, is_used) VALUES (?, ?, 0)`,
        [newCode, req.session.user.username],
        (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Failed to generate secret code');
            res.redirect(`/panel/dashboard?new_reseller_code=${newCode}&msg=Secret Reseller Code generated: ${newCode}`);
        }
    );
});

// Admin Route: Delete Reseller Secret Code
app.post('/panel/delete-reseller-code', requireAuth, requireAdmin, (req, res) => {
    const { code } = req.body;
    db.run(`DELETE FROM reseller_codes WHERE code = ?`, [code], (err) => {
        if (err) return res.redirect('/panel/dashboard?err=Failed to delete reseller code');
        res.redirect(`/panel/dashboard?msg=Secret reseller code deleted.`);
    });
});

// Reset HWID / Device Binding Route
app.post('/panel/reset-device', requireAuth, (req, res) => {
    const { key_code } = req.body;
    const sessionUser = req.session.user;

    db.get(`SELECT * FROM keys WHERE key_code = ?`, [key_code], (err, keyRow) => {
        if (err || !keyRow) {
            return res.redirect('/panel/dashboard?err=Key not found!');
        }

        if (sessionUser.role !== 'admin' && keyRow.created_by !== sessionUser.username) {
            return res.redirect('/panel/dashboard?err=Access denied.');
        }

        const policy = getResetPolicyInfo(keyRow);
        if (!policy.allowed) {
            return res.redirect(`/panel/dashboard?err=${encodeURIComponent(policy.reason)}`);
        }

        const now = Math.floor(Date.now() / 1000);
        const newResetCount = (keyRow.reset_count || 0) + 1;

        db.run(
            `UPDATE keys SET bound_devices = '[]', device_model = '', reset_count = ?, last_reset_at = ? WHERE key_code = ?`,
            [newResetCount, now, key_code],
            (err) => {
                if (err) return res.redirect('/panel/dashboard?err=Failed to reset device binding.');

                if (keyRow.used_by) {
                    db.run(`UPDATE users SET device_id = '', device_model = '' WHERE email = ?`, [keyRow.used_by]);
                }

                res.redirect(`/panel/dashboard?msg=Device reset successful for key ${key_code}! (${newResetCount}/${policy.maxResets} resets used)`);
            }
        );
    });
});

// Delete Reseller Route (Admin Only)
app.post('/panel/delete-reseller', requireAuth, requireAdmin, (req, res) => {
    const { reseller_id } = req.body;

    db.get(`SELECT * FROM resellers WHERE id = ?`, [reseller_id], (err, resellerRow) => {
        if (err || !resellerRow) {
            return res.redirect('/panel/dashboard?err=Reseller not found!');
        }

        if (resellerRow.role === 'admin') {
            return res.redirect('/panel/dashboard?err=System Admin account cannot be deleted!');
        }

        db.run(`DELETE FROM resellers WHERE id = ?`, [reseller_id], (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Failed to delete reseller.');
            res.redirect(`/panel/dashboard?msg=Reseller '${resellerRow.username}' deleted successfully.`);
        });
    });
});

// Reset Reseller Password Route (Admin Only)
app.post('/panel/reset-reseller-password', requireAuth, requireAdmin, (req, res) => {
    const { reseller_id, new_password } = req.body;

    if (!isValidPassword(new_password)) {
        return res.redirect('/panel/dashboard?err=Invalid Password! Must be min 6 characters, first character MUST be Capital letter (A-Z), allowed 0-9 and letters.');
    }

    db.get(`SELECT username FROM resellers WHERE id = ?`, [reseller_id], (err, resellerRow) => {
        if (err || !resellerRow) return res.redirect('/panel/dashboard?err=Reseller not found!');

        db.run(`UPDATE resellers SET password = ? WHERE id = ?`, [new_password.trim(), reseller_id], (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Failed to reset reseller password.');
            res.redirect(`/panel/dashboard?msg=Password updated for reseller '${resellerRow.username}' successfully.`);
        });
    });
});

// Change Username Route
app.post('/panel/change-username', requireAuth, (req, res) => {
    const { new_username } = req.body;
    const sessionUser = req.session.user;
    const trimmedUsername = (new_username || "").trim();

    if (!isValidUsername(trimmedUsername)) {
        return res.redirect('/panel/dashboard?err=Invalid Username! Must contain ONLY alphabets (a-z, A-Z).');
    }

    if (trimmedUsername.toLowerCase() === sessionUser.username.toLowerCase()) {
        return res.redirect('/panel/dashboard?err=New username is same as current username.');
    }

    db.get(`SELECT id FROM resellers WHERE LOWER(username) = LOWER(?)`, [trimmedUsername], (err, existingRow) => {
        if (existingRow) {
            return res.redirect('/panel/dashboard?err=Username is already taken by another reseller!');
        }

        const oldUsername = sessionUser.username;

        db.run(`UPDATE resellers SET username = ? WHERE id = ?`, [trimmedUsername, sessionUser.id], (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Failed to update username.');

            db.run(`UPDATE keys SET created_by = ? WHERE created_by = ?`, [trimmedUsername, oldUsername]);

            req.session.user.username = trimmedUsername;

            res.redirect(`/panel/dashboard?msg=Username updated to '${trimmedUsername}' successfully!`);
        });
    });
});

// Generate Key Route
app.post('/panel/generate-key', requireAuth, (req, res) => {
    const sessionUser = req.session.user;
    const durationDays = parseInt(req.body.duration) || 30;
    const deviceLimit = parseInt(req.body.device_limit) || 1;
    const baseCost = DURATION_COSTS[durationDays] || 18;
    const totalCost = baseCost * deviceLimit;

    db.get(`SELECT balance, role FROM resellers WHERE id = ?`, [sessionUser.id], (err, row) => {
        if (!row) return res.redirect('/panel/dashboard?err=User not found');

        const isAdmin = row.role === 'admin';
        const currentBalance = row.balance;

        if (!isAdmin && currentBalance < totalCost) {
            return res.redirect(`/panel/dashboard?err=Insufficient balance! Need $${totalCost}, but you have $${currentBalance}.`);
        }

        const newKey = generateKeyString(durationDays);
        const newBalance = isAdmin ? currentBalance : currentBalance - totalCost;

        db.run(
            `INSERT INTO keys (key_code, duration_days, created_by, is_used, device_limit, bound_devices) VALUES (?, ?, ?, 0, ?, '[]')`,
            [newKey, durationDays, sessionUser.username, deviceLimit],
            (err) => {
                if (err) return res.redirect('/panel/dashboard?err=Failed to generate key');

                if (!isAdmin) {
                    db.run(`UPDATE resellers SET balance = ? WHERE id = ?`, [newBalance, sessionUser.id]);
                }

                res.redirect(`/panel/dashboard?new_key=${newKey}&msg=Key Generated: ${newKey} (${durationDays} Days, ${deviceLimit} Device Limit, $${totalCost} Deducted)`);
            }
        );
    });
});

// Delete Key Route (Unused Key Delete with Credit Refund)
app.post('/panel/delete-key', requireAuth, (req, res) => {
    const { key_code } = req.body;
    const sessionUser = req.session.user;

    db.get(`SELECT * FROM keys WHERE key_code = ?`, [key_code], (err, keyRow) => {
        if (err || !keyRow) {
            return res.redirect('/panel/dashboard?err=Key not found!');
        }

        if (keyRow.is_used === 1) {
            return res.redirect('/panel/dashboard?err=Cannot delete a USED key!');
        }

        const creatorName = keyRow.created_by;
        const durationDays = keyRow.duration_days || 30;
        const deviceLimit = keyRow.device_limit || 1;
        const refundAmount = (DURATION_COSTS[durationDays] || 18) * deviceLimit;

        db.run(`DELETE FROM keys WHERE key_code = ?`, [key_code], (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Failed to delete key');

            db.get(`SELECT id, role FROM resellers WHERE username = ?`, [creatorName], (err, resellerRow) => {
                if (resellerRow && resellerRow.role !== 'admin') {
                    db.run(`UPDATE resellers SET balance = balance + ? WHERE id = ?`, [refundAmount, resellerRow.id]);
                    return res.redirect(`/panel/dashboard?msg=Unused key ${key_code} deleted. $${refundAmount} refunded to ${creatorName}.`);
                }
                res.redirect(`/panel/dashboard?msg=Unused key ${key_code} deleted.`);
            });
        });
    });
});

// Change Password Route
app.post('/panel/change-password', requireAuth, (req, res) => {
    const { old_password, new_password } = req.body;
    const sessionUser = req.session.user;

    if (!isValidPassword(new_password)) {
        return res.redirect('/panel/dashboard?err=Invalid Password! Must be min 6 characters, first character MUST be Capital letter (A-Z), allowed 0-9 and letters.');
    }

    db.get(`SELECT password FROM resellers WHERE id = ?`, [sessionUser.id], (err, row) => {
        if (err || !row || row.password !== old_password) {
            return res.redirect('/panel/dashboard?err=Incorrect current password!');
        }

        db.run(`UPDATE resellers SET password = ? WHERE id = ?`, [new_password.trim(), sessionUser.id], (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Failed to change password.');
            res.redirect('/panel/dashboard?msg=Password updated successfully!');
        });
    });
});

// Create Reseller Route (Admin Only)
app.post('/panel/create-reseller', requireAuth, requireAdmin, (req, res) => {
    const { username, password, initial_balance } = req.body;
    const cleanUsername = (username || "").trim();
    const balance = parseFloat(initial_balance) || 0;

    if (!isValidUsername(cleanUsername)) {
        return res.redirect('/panel/dashboard?err=Invalid Username! Username must contain ONLY alphabets (a-z, A-Z).');
    }

    if (!isValidPassword(password)) {
        return res.redirect('/panel/dashboard?err=Invalid Password! Must be min 6 characters, first character MUST be Capital letter (A-Z), allowed 0-9 and letters.');
    }

    db.run(`INSERT INTO resellers (username, password, balance, role, security_question, security_answer) VALUES (?, ?, ?, 'reseller', 'What is your favorite color?', 'blue')`,
        [cleanUsername, password, balance],
        (err) => {
            if (err) return res.redirect('/panel/dashboard?err=Username already exists!');
            res.redirect(`/panel/dashboard?msg=Reseller '${cleanUsername}' created with $${balance} balance.`);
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

// Server Start
const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
    console.log(`==================================================`);
    console.log(`AimKing Server & Admin/Reseller Panel Running`);
    console.log(`Web Panel URL: http://localhost:${PORT}/panel`);
    console.log(`Android API Endpoint: http://localhost:${PORT}/aimking/andr/api.php`);
    console.log(`Default Admin Login: username="Admin", password="Admin123"`);
    console.log(`Default Secret Reseller Code: "RSL-CODE8888"`);
    console.log(`==================================================`);
});
