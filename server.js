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
    req.on('data', (chunk) => {
      total += chunk.length;
      if (total > limitBytes) {
        reject(new Error('PAYLOAD_TOO_LARGE'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => resolve(Buffer.concat(chunks)));
    req.on('error', reject);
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
    res.writeHead(200, {
      'Content-Type': MIME[ext] || 'application/octet-stream',
      'Content-Length': stat.size,
      'Cache-Control': cacheControl
    });
    fs.createReadStream(filePath).pipe(res);
  });
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
  const pathname = decodeURIComponent(url.pathname);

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
    try {
      const buf = await readBody(req, 16 * 1024);
      const { password } = JSON.parse(buf.toString('utf8') || '{}');
      if (typeof password !== 'string' || password !== ADMIN_PASSWORD) {
        return sendJson(res, 401, { error: 'Неверный пароль' });
      }
      const token = crypto.randomBytes(24).toString('hex');
      sessions.set(token, Date.now() + SESSION_TTL);
      return sendJson(
        res,
        200,
        { ok: true },
        { 'Set-Cookie': `admin_token=${token}; HttpOnly; Path=/; SameSite=Lax; Max-Age=${SESSION_TTL / 1000}` }
      );
    } catch {
      return sendJson(res, 400, { error: 'Некорректный запрос' });
    }
  }

  if (pathname === '/api/logout' && req.method === 'POST') {
    const cookies = parseCookies(req);
    if (cookies.admin_token) sessions.delete(cookies.admin_token);
    return sendJson(
      res,
      200,
      { ok: true },
      { 'Set-Cookie': 'admin_token=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0' }
    );
  }

  if (pathname === '/api/content' && req.method === 'PUT') {
    if (!isAuthenticated(req)) return sendJson(res, 401, { error: 'Требуется авторизация' });
    try {
      const buf = await readBody(req, 512 * 1024);
      const data = JSON.parse(buf.toString('utf8'));
      if (!data || typeof data !== 'object' || !data.prices || !Array.isArray(data.gallery) || !Array.isArray(data.promos)) {
        return sendJson(res, 400, { error: 'Неверная структура данных' });
      }
      await fs.promises.writeFile(DATA_FILE, JSON.stringify(data, null, 2), 'utf8');
      return sendJson(res, 200, { ok: true });
    } catch (e) {
      return sendJson(res, 400, { error: e.message === 'PAYLOAD_TOO_LARGE' ? 'Слишком большой размер данных' : 'Ошибка сохранения' });
    }
  }

  if (pathname === '/api/upload' && req.method === 'POST') {
    if (!isAuthenticated(req)) return sendJson(res, 401, { error: 'Требуется авторизация' });
    const rawName = String(req.headers['x-filename'] || 'image.png');
    const ext = path.extname(rawName).toLowerCase();
    if (!ALLOWED_IMAGE_EXT.has(ext)) {
      return sendJson(res, 400, { error: 'Допустимы только PNG, JPG, WEBP, GIF, SVG' });
    }
    const base = path.basename(rawName, ext).replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 40) || 'img';
    const fileName = `${Date.now()}-${base}${ext}`;
    const destPath = path.join(UPLOAD_DIR, fileName);

    try {
      const buf = await readBody(req, MAX_UPLOAD_BYTES);
      await fs.promises.writeFile(destPath, buf);
      return sendJson(res, 200, { src: `images/uploads/${fileName}` });
    } catch (e) {
      return sendJson(res, 400, { error: e.message === 'PAYLOAD_TOO_LARGE' ? 'Файл больше 10 МБ' : 'Ошибка загрузки' });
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

  const safePath = path.normalize(pathname).replace(/^(\.\.[/\\])+/, '');
  const fullPath = path.join(ROOT_DIR, safePath);
  if (!fullPath.startsWith(ROOT_DIR)) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }
  // Block direct access to server.js, package.json, data/
  if (safePath.startsWith(`${path.sep}data`) || safePath === `${path.sep}server.js` || safePath === `${path.sep}package.json`) {
    res.writeHead(403);
    res.end('Forbidden');
    return;
  }

  const isAsset = pathname.startsWith('/images/') || pathname.startsWith('/SVG/') || pathname.startsWith('/fonts/');
  return serveFile(res, fullPath, isAsset ? 'public, max-age=86400' : 'no-cache');
});

server.listen(PORT, HOST, () => {
  console.log(`Server running at http://${HOST}:${PORT} (admin: /admin)`);
});
