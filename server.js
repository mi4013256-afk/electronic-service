const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const PORT = Number(process.env.PORT) || 3000;
const HOST = process.env.HOST || '0.0.0.0';
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';

const ROOT_DIR = __dirname;
const DATA_FILE = path.join(ROOT_DIR, 'data', 'content.json');
const UPLOAD_DIR = path.join(ROOT_DIR, 'images', 'uploads');
const MAX_UPLOAD_BYTES = 10 * 1024 * 1024; // 10 MB

fs.mkdirSync(path.dirname(DATA_FILE), { recursive: true });
fs.mkdirSync(UPLOAD_DIR, { recursive: true });

// In-memory sessions: token -> expiresAt (ms)
const sessions = new Map();
const SESSION_TTL = 24 * 60 * 60 * 1000; // 24 hours
setInterval(() => {
  const now = Date.now();
  for (const [token, exp] of sessions) {
    if (exp < now) sessions.delete(token);
  }
}, 60 * 60 * 1000).unref();

// In-memory login rate limiter: ip -> { count, resetAt }
const loginAttempts = new Map();
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_MAX_ATTEMPTS = 10;

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim();
  }
  return req.socket?.remoteAddress || 'unknown';
}

function isHttps(req) {
  return req.headers['x-forwarded-proto'] === 'https' || Boolean(req.socket?.encrypted);
}

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.png': 'image/png',
  '.jpg': 'image/jpeg',
  '.jpeg': 'image/jpeg',
  '.webp': 'image/webp',
  '.gif': 'image/gif',
  '.svg': 'image/svg+xml',
  '.ico': 'image/x-icon',
  '.otf': 'font/otf',
  '.ttf': 'font/ttf',
  '.woff': 'font/woff',
  '.woff2': 'font/woff2'
};

const ALLOWED_IMAGE_EXT = new Set(['.png', '.jpg', '.jpeg', '.webp', '.gif', '.svg']);

function sendJson(res, status, data, extraHeaders = {}) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    ...extraHeaders
  });
  res.end(body);
}

function parseCookies(req) {
  const header = req.headers.cookie || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx > 0) {
      out[part.slice(0, idx).trim()] = decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return out;
}

function isAuthenticated(req) {
  const cookies = parseCookies(req);
  const token = cookies.admin_token;
  if (!token) return false;
  const exp = sessions.get(token);
  if (!exp || exp < Date.now()) {
    sessions.delete(token);
    return false;
  }
  return true;
}

function readBody(req, limitBytes = 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let total = 0;
    let settled = false;
    req.on('data', (chunk) => {
      if (settled) return;
      total += chunk.length;
      if (total > limitBytes) {
        settled = true;
        req.pause();
        reject(new Error('PAYLOAD_TOO_LARGE'));
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (!settled) {
        settled = true;
        resolve(Buffer.concat(chunks));
      }
    });
    req.on('error', (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

function serveFile(res, filePath, cacheControl = 'no-cache') {
  fs.stat(filePath, (err, stat) => {
    if (err || !stat.isFile()) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Not Found');
      return;
    }
    const ext = path.extname(filePath).toLowerCase();
    const headers = {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Content-Length': stat.size,
      'Cache-Control': cacheControl,
      'X-Content-Type-Options': 'nosniff'
    };
    if (ext === '.svg') {
      headers['Content-Security-Policy'] = "default-src 'none'; style-src 'unsafe-inline'";
    }
    res.writeHead(200, headers);
    fs.createReadStream(filePath).pipe(res);
  });
}

function validateContentPayload(data) {
  if (!data || typeof data !== 'object' || Array.isArray(data)) return false;
  if (!data.prices || typeof data.prices !== 'object' || Array.isArray(data.prices)) return false;
  for (const cat of Object.values(data.prices)) {
    if (!cat || typeof cat !== 'object' || typeof cat.title !== 'string' || !Array.isArray(cat.rows)) {
      return false;
    }
    for (const row of cat.rows) {
      if (!Array.isArray(row) || row.length < 2 || typeof row[0] !== 'string' || typeof row[1] !== 'string') {
        return false;
      }
    }
  }
  if (data.heroImage !== undefined && typeof data.heroImage !== 'string') return false;
  if (!Array.isArray(data.gallery) || !Array.isArray(data.promos)) return false;
  return true;
}

const server = http.createServer(async (req, res) => {
  let pathname;
  try {
    const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    pathname = decodeURIComponent(url.pathname);
  } catch {
    return sendJson(res, 400, { error: 'Некорректный URL' });
  }

  // API routes
  if (pathname === '/api/content' && req.method === 'GET') {
    fs.readFile(DATA_FILE, 'utf8', (err, raw) => {
      if (err) return sendJson(res, 500, { error: 'Не удалось прочитать данные' });
      res.writeHead(200, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
      });
      res.end(raw);
    });
    return;
  }

  if (pathname === '/api/auth' && req.method === 'GET') {
    return sendJson(res, 200, { authenticated: isAuthenticated(req) });
  }

  if (pathname === '/api/login' && req.method === 'POST') {
    const ip = getClientIp(req);
    const now = Date.now();
    const rec = loginAttempts.get(ip);
    if (rec && rec.resetAt > now && rec.count >= LOGIN_MAX_ATTEMPTS) {
      return sendJson(res, 429, { error: 'Слишком много попыток входа. Попробуйте позже.' });
    }
    try {
      const buf = await readBody(req, 16 * 1024);
      const { password } = JSON.parse(buf.toString('utf8') || '{}');
      if (typeof password !== 'string' || password !== ADMIN_PASSWORD) {
        const next = rec && rec.resetAt > now ? { count: rec.count + 1, resetAt: rec.resetAt } : { count: 1, resetAt: now + LOGIN_WINDOW_MS };
        loginAttempts.set(ip, next);
        return sendJson(res, 401, { error: 'Неверный пароль' });
      }
      loginAttempts.delete(ip);
      const token = crypto.randomBytes(24).toString('hex');
      sessions.set(token, Date.now() + SESSION_TTL);
      const secureFlag = isHttps(req) ? '; Secure' : '';
      return sendJson(
        res,
        200,
        { ok: true },
        { 'Set-Cookie': `admin_token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_TTL / 1000}${secureFlag}` }
      );
    } catch {
      return sendJson(res, 400, { error: 'Некорректный запрос' });
    }
  }

  if (pathname === '/api/logout' && req.method === 'POST') {
    const cookies = parseCookies(req);
    if (cookies.admin_token) sessions.delete(cookies.admin_token);
    const secureFlag = isHttps(req) ? '; Secure' : '';
    return sendJson(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': `admin_token=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0${secureFlag}` }
    );
  }

  if (pathname === '/api/content' && req.method === 'PUT') {
    if (!isAuthenticated(req)) return sendJson(res, 401, { error: 'Требуется авторизация' });
    try {
      const buf = await readBody(req, 512 * 1024);
      const data = JSON.parse(buf.toString('utf8'));
      if (!validateContentPayload(data)) {
        return sendJson(res, 400, { error: 'Неверная структура данных' });
      }
      const tmpFile = `${DATA_FILE}.${crypto.randomBytes(6).toString('hex')}.tmp`;
      await fs.promises.writeFile(tmpFile, JSON.stringify(data, null, 2), 'utf8');
      await fs.promises.rename(tmpFile, DATA_FILE);
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      const status = e.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
      return sendJson(res, status, { error: e.message === 'PAYLOAD_TOO_LARGE' ? 'Слишком большой размер данных' : 'Ошибка сохранения' });
    }
  }

  if (pathname === '/api/upload' && req.method === 'POST') {
    if (!isAuthenticated(req)) return sendJson(res, 401, { error: 'Требуется авторизация' });
    let rawName = String(req.headers['x-filename'] || 'image.png');
    try {
      rawName = decodeURIComponent(rawName);
    } catch {}
    const ext = path.extname(rawName).toLowerCase();
    if (!ALLOWED_IMAGE_EXT.has(ext)) {
      return sendJson(res, 400, { error: 'Допустимы только PNG, JPG, WEBP, GIF, SVG' });
    }
    const base = path.basename(rawName, ext).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 40) || 'img';
    const fileName = `${Date.now()}-${base}${ext}`;
    const destPath = path.join(UPLOAD_DIR, fileName);

    try {
      const buf = await readBody(req, MAX_UPLOAD_BYTES);
      if (!buf.length) {
        return sendJson(res, 400, { error: 'Пустой файл' });
      }
      await fs.promises.writeFile(destPath, buf);
      return sendJson(res, 200, { src: `images/uploads/${fileName}` });
    } catch (e) {
      const status = e.message === 'PAYLOAD_TOO_LARGE' ? 413 : 400;
      return sendJson(res, status, { error: e.message === 'PAYLOAD_TOO_LARGE' ? 'Файл больше 10 МБ' : 'Ошибка загрузки' });
    }
  }

  if (pathname === '/api/upload' && req.method === 'DELETE') {
    if (!isAuthenticated(req)) return sendJson(res, 401, { error: 'Требуется авторизация' });
    try {
      const buf = await readBody(req, 16 * 1024);
      const { src } = JSON.parse(buf.toString('utf8') || '{}');
      if (typeof src !== 'string' || !src.startsWith('images/uploads/')) {
        return sendJson(res, 400, { error: 'Можно удалять только загруженные файлы из images/uploads/' });
      }
      const target = path.resolve(ROOT_DIR, src);
      if (!target.startsWith(UPLOAD_DIR + path.sep)) {
        return sendJson(res, 403, { error: 'Запрещено' });
      }
      await fs.promises.unlink(target).catch(() => {});
      return sendJson(res, 200, { ok: true });
    } catch {
      return sendJson(res, 400, { error: 'Ошибка удаления' });
    }
  }

  // Page & static file routes
  if (pathname === '/' || pathname === '/index.html') {
    return serveFile(res, path.join(ROOT_DIR, 'index.html'), 'no-cache');
  }
  if (pathname === '/admin' || pathname === '/admin.html') {
    return serveFile(res, path.join(ROOT_DIR, 'admin.html'), 'no-cache');
  }

  const relUrl = pathname.replace(/\\/g, '/').replace(/^\/+/, '');
  const fullPath = path.resolve(ROOT_DIR, relUrl);
  const relToRoot = path.relative(ROOT_DIR, fullPath);
  if (!relToRoot || relToRoot.startsWith('..') || path.isAbsolute(relToRoot)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  const normRel = relToRoot.replace(/\\/g, '/').toLowerCase();
  const segments = normRel.split('/');
  const blockedFiles = new Set(['server.js', 'package.json', 'package-lock.json', 'render.yaml']);
  if (
    segments.some(s => s.startsWith('.')) ||
    segments[0] === 'data' ||
    segments[0] === 'node_modules' ||
    blockedFiles.has(normRel)
  ) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  const isAsset = normRel.startsWith('images/') || normRel.startsWith('svg/') || normRel.startsWith('fonts/');
  return serveFile(res, fullPath, isAsset ? 'public, max-age=86400' : 'no-cache');
});

server.listen(PORT, HOST, () => {
  console.log(`Server running at http://${HOST}:${PORT} (admin: /admin)`);
});
