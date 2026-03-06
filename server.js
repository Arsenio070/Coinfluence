/**
 * Secure Access Gateway — Node.js/Express
 * ----------------------------------------
 * - Serves the HTML login page
 * - Verifies access code against .env
 * - Returns redirect URL ONLY after successful auth
 * - Redirect URL is never present in any HTML or client-side code
 */

require('dotenv').config();
const express    = require('express');
const rateLimit  = require('express-rate-limit');
const helmet     = require('helmet');
const crypto     = require('crypto');
const path       = require('path');

const app  = express();
const PORT = process.env.PORT || 3000;

// ============================================================
// VALIDATE REQUIRED ENV VARS ON STARTUP
// ============================================================
const SECRET_CODE     = process.env.SECRET_CODE;
const DESTINATION_URL = process.env.DESTINATION_URL;
const CSRF_SECRET     = process.env.CSRF_SECRET;

if (!SECRET_CODE || !DESTINATION_URL || !CSRF_SECRET) {
  console.error('[FATAL] Missing required environment variables: SECRET_CODE, DESTINATION_URL, CSRF_SECRET');
  process.exit(1);
}

// Validate destination is a real URL at startup — fail fast
try {
  const parsed = new URL(DESTINATION_URL);
  if (!['http:', 'https:'].includes(parsed.protocol)) throw new Error('Bad protocol');
} catch {
  console.error('[FATAL] DESTINATION_URL is not a valid http/https URL.');
  process.exit(1);
}

// ============================================================
// MIDDLEWARE
// ============================================================
app.use(express.json());
app.use(express.urlencoded({ extended: false }));

// Helmet sets security headers (CSP, X-Frame-Options, etc.)
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc:  ["'self'"],
      scriptSrc:   ["'self'", "'unsafe-inline'"], // inline JS in served HTML
      styleSrc:    ["'self'", "'unsafe-inline'"],
      imgSrc:      ["'self'", "data:", "https://logos-world.net"],
      connectSrc:  ["'self'"],
      frameSrc:    ["'none'"],
      objectSrc:   ["'none'"],
    },
  },
  referrerPolicy: { policy: 'no-referrer' },
}));

// No caching on any route
app.use((req, res, next) => {
  res.set('Cache-Control', 'no-store, no-cache, must-revalidate, private');
  res.set('Pragma', 'no-cache');
  next();
});

// Rate limiter: 10 attempts per IP per 15 minutes
const limiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  handler: (req, res) => {
    logFailure(req, 'Rate limit exceeded');
    return res.status(429).json({ success: false, message: 'Too many attempts. Please wait 15 minutes.' });
  },
});

// ============================================================
// CSRF TOKEN HELPERS (stateless HMAC + timestamp)
// ============================================================
const CSRF_TTL_SECONDS = 600; // Token valid for 10 minutes

function generateCsrfToken() {
  const timestamp = Math.floor(Date.now() / 1000).toString();
  const sig       = crypto.createHmac('sha256', CSRF_SECRET).update(timestamp).digest('hex');
  return `${timestamp}.${sig}`;
}

function validateCsrfToken(token) {
  if (!token || typeof token !== 'string') return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;

  const [timestamp, sig] = parts;
  const age = Math.floor(Date.now() / 1000) - parseInt(timestamp, 10);
  if (isNaN(age) || age < 0 || age > CSRF_TTL_SECONDS) return false;

  const expected = crypto.createHmac('sha256', CSRF_SECRET).update(timestamp).digest('hex');
  return crypto.timingSafeEqual(Buffer.from(sig), Buffer.from(expected));
}

// ============================================================
// LOGGING HELPER
// ============================================================
function logFailure(req, reason) {
  const ip = req.ip || req.connection.remoteAddress || 'unknown';
  const ua = (req.headers['user-agent'] || 'unknown').substring(0, 100);
  console.warn(`[${new Date().toISOString()}] FAIL | ${reason} | IP: ${ip} | UA: ${ua}`);
}

// ============================================================
// ROUTES
// ============================================================


app.get('/', (req, res) => {
  const csrfToken = generateCsrfToken();

  // Read and inject CSRF token into the HTML at request time
  const html = buildHtml(csrfToken);
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.send(html);
});

/**
 * GET /csrf-token
 * Issues a fresh CSRF token (used if JS fetches it separately).
 */
app.get('/csrf-token', (req, res) => {
  res.json({ token: generateCsrfToken() });
});

/**
 * POST /verify
 * Validates CSRF token + access code.
 */
app.post('/verify', limiter, (req, res) => {
  const { code, csrf_token } = req.body;

  // 1. CSRF validation
  if (!validateCsrfToken(csrf_token)) {
    logFailure(req, 'Invalid or expired CSRF token');
    return res.status(403).json({ success: false, message: 'Invalid request. Please reload the page.' });
  }

  // 2. Input format validation — exactly N digits
  const codeLength = String(SECRET_CODE).length;
  const codeRegex  = new RegExp(`^\\d{${codeLength}}$`);
  if (!code || typeof code !== 'string' || !codeRegex.test(code.trim())) {
    logFailure(req, 'Invalid code format');
    return res.status(400).json({ success: false, message: `Invalid format. Please enter exactly ${codeLength} digits.` });
  }

  // 3. Uniform delay (100–300ms) to neutralise timing attacks
  const delay = crypto.randomInt(100, 300);
  setTimeout(() => {

    // 4. Constant-time comparison
    const submitted = Buffer.from(code.trim());
    const correct   = Buffer.from(SECRET_CODE);

    // Pad to equal length before comparison to avoid length leaks
    const maxLen    = Math.max(submitted.length, correct.length);
    const paddedSub = Buffer.concat([submitted, Buffer.alloc(maxLen - submitted.length)]);
    const paddedCor = Buffer.concat([correct,   Buffer.alloc(maxLen - correct.length)]);

    if (crypto.timingSafeEqual(paddedSub, paddedCor) && submitted.length === correct.length) {
      // ✅ SUCCESS — return destination URL now (only now)
      console.log(`[${new Date().toISOString()}] SUCCESS | Auth granted | IP: ${req.ip}`);
      return res.json({ success: true, url: DESTINATION_URL });
    } else {
      // ❌ FAIL
      logFailure(req, 'Wrong access code');
      return res.status(401).json({ success: false, message: 'Incorrect access code. Please try again.' });
    }

  }, delay);
});

// Block all other routes — no enumeration
app.use((req, res) => {
  res.status(404).send('Not found.');
});

// ============================================================
// START
// ============================================================
app.listen(PORT, () => {
  console.log(`[ACCESS GATEWAY] Running on http://localhost:${PORT}`);
});


// ============================================================
// ============================================================
function buildHtml(csrfToken) {
  return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Confluence Access</title>
  <style>
    :root {
      --blue:      #0078d4;
      --blue-dark: #106ebe;
      --dark:      #201f1e;
      --white:     #ffffff;
      --gray:      #f3f2f1;
      --shadow:    0 10px 25px rgba(0,0,0,0.15);
      --radius:    12px;
    }
    *, *::before, *::after { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
      background: linear-gradient(135deg, #f3f2f1, #e1dfdd);
      background-image:
        radial-gradient(circle at 20% 20%, rgba(0,120,212,0.1) 0%, transparent 50%),
        radial-gradient(circle at 80% 80%, rgba(0,120,212,0.05) 0%, transparent 50%);
      display: flex;
      justify-content: center;
      align-items: center;
      min-height: 100vh;
      color: var(--dark);
    }
    .container {
      background: var(--white);
      padding: 40px;
      border-radius: var(--radius);
      box-shadow: var(--shadow);
      text-align: center;
      max-width: 480px;
      width: 90%;
      border: 1px solid rgba(0,0,0,0.05);
      position: relative;
      overflow: hidden;
    }
    .container::before {
      content: '';
      position: absolute;
      top: 0; left: 0; right: 0;
      height: 4px;
      background: linear-gradient(90deg, var(--blue), var(--blue-dark));
    }
    .logo-container {
      display: flex;
      justify-content: center;
      margin-bottom: 15px;
    }
    .atlassian-logo {
      width: 40px; height: 40px;
      border-radius: 8px;
      box-shadow: 0 4px 8px rgba(0,0,0,0.1);
      overflow: hidden;
    }
    .atlassian-logo img { width: 100%; height: 100%; object-fit: contain; }
    h1 { font-size: 22px; font-weight: 600; margin-bottom: 6px; }
    .subtitle { color: #605e5c; font-size: 14px; margin-bottom: 10px; }
    .code-input {
      display: flex;
      justify-content: center;
      gap: 15px;
      margin: 30px 0;
    }
    .digit {
      width: 55px; height: 55px;
      text-align: center;
      font-size: 24px;
      font-weight: 600;
      border: 2px solid #e1dfdd;
      border-radius: 8px;
      outline: none;
      background: #faf9f8;
      color: var(--dark);
      transition: all 0.3s cubic-bezier(0.4,0,0.2,1);
    }
    .digit:focus {
      border-color: var(--blue);
      box-shadow: 0 0 0 3px rgba(0,120,212,0.1);
      transform: translateY(-1px);
    }
    .digit.error {
      border-color: #d13438;
      background: #fff4f4;
      color: #d13438;
    }
    button {
      background: linear-gradient(135deg, var(--blue), var(--blue-dark));
      color: #fff;
      border: none;
      padding: 14px 32px;
      border-radius: 8px;
      font-size: 16px;
      font-weight: 600;
      cursor: pointer;
      text-transform: uppercase;
      letter-spacing: 0.5px;
      box-shadow: 0 4px 12px rgba(0,120,212,0.3);
      transition: all 0.3s cubic-bezier(0.4,0,0.2,1);
    }
    button:hover { transform: translateY(-2px); box-shadow: 0 6px 16px rgba(0,120,212,0.4); }
    button:active { transform: translateY(0); }
    button:disabled { background: #a19f9d; cursor: not-allowed; transform: none; box-shadow: none; }
    .security-badge {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      background: #f3f2f1;
      border: 1px solid #e1dfdd;
      border-radius: 20px;
      padding: 6px 12px;
      font-size: 12px;
      color: #605e5c;
      margin-top: 15px;
    }
    .security-dot { width: 10px; height: 10px; background: #107c10; border-radius: 50%; }
    .message {
      margin-top: 20px;
      min-height: 20px;
      font-weight: 600;
      font-size: 14px;
    }
    .message.error   { color: #d13438; }
    .message.success { color: #107c10; }
    .instructions {
      font-size: 12px;
      color: #605e5c;
      margin-top: 15px;
      line-height: 1.6;
      text-align: left;
    }
    .footer-note {
      margin-top: 25px;
      font-size: 11px;
      color: #8c8884;
      border-top: 1px solid #e1dfdd;
      padding-top: 15px;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="logo-container">
      <div class="atlassian-logo">
        <img src="https://logos-world.net/wp-content/uploads/2023/03/Atlassian-Logo.png" alt="Atlassian">
      </div>
    </div>
    <h1>📂 Confluence Access</h1>
    <p class="subtitle">Team Confluence Cloud</p>

    <div class="code-input">
      <input class="digit" type="text" maxlength="1" inputmode="numeric" autocomplete="off">
      <input class="digit" type="text" maxlength="1" inputmode="numeric" autocomplete="off">
      <input class="digit" type="text" maxlength="1" inputmode="numeric" autocomplete="off">
      <input class="digit" type="text" maxlength="1" inputmode="numeric" autocomplete="off">
    </div>

    <button id="submitBtn" onclick="submitCode()">Authenticate</button>
    <div id="message" class="message"></div>

    <div class="security-badge">
      <span class="security-dot"></span>
      Enterprise-grade security
    </div>

    <div class="instructions">
      • Enter your 4-digit access code to authenticate<br>
      • This gateway provides secure access to your Confluence resources<br>
      • All connections are encrypted and monitored for security
    </div>

    <div class="footer-note">
      Powered by Microsoft Azure Active Directory • Enterprise Access Control
    </div>
  </div>

  <script>
    // CSRF token injected server-side — never the destination URL
    const CSRF_TOKEN = ${JSON.stringify(csrfToken)};

    const digits  = document.querySelectorAll('.digit');
    const message = document.getElementById('message');
    const btn     = document.getElementById('submitBtn');

    document.addEventListener('DOMContentLoaded', () => digits[0].focus());

    digits.forEach((input, i) => {
      input.addEventListener('input', e => {
        e.target.value = e.target.value.replace(/[^0-9]/g, '');
        if (e.target.value && i < digits.length - 1) digits[i + 1].focus();
      });
      input.addEventListener('keydown', e => {
        if (e.key === 'Backspace' && !e.target.value && i > 0) digits[i - 1].focus();
        if (e.key === 'Enter') submitCode();
      });
    });

    async function submitCode() {
      const code = Array.from(digits).map(d => d.value).join('');

      if (!/^\\d{4}$/.test(code)) {
        showError('Please enter all 4 digits.');
        return;
      }

      btn.disabled = true;
      setMessage('Verifying\u2026', '');
      digits.forEach(d => d.classList.remove('error'));

      try {
        const res  = await fetch('/verify', {
          method:  'POST',
          headers: { 'Content-Type': 'application/json' },
          body:    JSON.stringify({ code, csrf_token: CSRF_TOKEN }),
        });
        const data = await res.json();

        if (data.success && data.url) {
          setMessage('✓ Access granted. Redirecting\u2026', 'success');
          // URL only arrives here after server confirms auth — never in the HTML source
          setTimeout(() => { window.location.href = data.url; }, 700);
        } else {
          showError(data.message || 'Incorrect access code.');
          btn.disabled = false;
        }
      } catch {
        showError('Connection error. Please try again.');
        btn.disabled = false;
      }
    }

    function setMessage(text, cls) {
      message.className = 'message' + (cls ? ' ' + cls : '');
      message.textContent = text;
    }

    function showError(msg) {
      setMessage(msg, 'error');
      digits.forEach(d => { d.classList.add('error'); d.value = ''; });
      digits[0].focus();
    }
  </script>
</body>
</html>`;
}
