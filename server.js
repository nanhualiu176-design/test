const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const HOST = process.env.HOST || '0.0.0.0';
const PORT = Number(process.env.PORT || 3000);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'admin123';
const TOKEN_SECRET = process.env.TOKEN_SECRET || crypto.randomBytes(32).toString('hex');
const TOKEN_TTL_MS = 12 * 60 * 60 * 1000;

const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, 'data');
const DATA_FILE = path.join(DATA_DIR, 'submissions.json');
const VALID_OPTIONS = new Set(['①', '②']);

function ensureDataFile() {
    if (!fs.existsSync(DATA_DIR)) {
        fs.mkdirSync(DATA_DIR, { recursive: true });
    }
    if (!fs.existsSync(DATA_FILE)) {
        fs.writeFileSync(DATA_FILE, '[]', 'utf8');
    }
}

function readSubmissions() {
    ensureDataFile();
    try {
        const raw = fs.readFileSync(DATA_FILE, 'utf8');
        const list = JSON.parse(raw);
        return Array.isArray(list) ? list : [];
    } catch (err) {
        console.error('[Server] 读取数据失败:', err);
        return [];
    }
}

function writeSubmissions(list) {
    ensureDataFile();
    fs.writeFileSync(DATA_FILE, JSON.stringify(list, null, 2), 'utf8');
}

function sendJSON(res, statusCode, data) {
    res.writeHead(statusCode, {
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store'
    });
    res.end(JSON.stringify(data));
}

function sendText(res, statusCode, text) {
    res.writeHead(statusCode, { 'Content-Type': 'text/plain; charset=utf-8' });
    res.end(text);
}

function readBody(req) {
    return new Promise((resolve, reject) => {
        let body = '';
        req.on('data', chunk => {
            body += chunk;
            if (body.length > 1024 * 1024) {
                reject(new Error('请求体过大'));
                req.destroy();
            }
        });
        req.on('end', () => {
            if (!body) {
                resolve({});
                return;
            }
            try {
                resolve(JSON.parse(body));
            } catch (err) {
                reject(new Error('JSON格式错误'));
            }
        });
        req.on('error', reject);
    });
}

function signToken(payload) {
    const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
    const signature = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
    return `${body}.${signature}`;
}

function verifyToken(token) {
    if (!token || !token.includes('.')) return false;
    const [body, signature] = token.split('.');
    const expected = crypto.createHmac('sha256', TOKEN_SECRET).update(body).digest('base64url');
    if (Buffer.byteLength(signature) !== Buffer.byteLength(expected)) return false;
    if (!crypto.timingSafeEqual(Buffer.from(signature), Buffer.from(expected))) return false;

    try {
        const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
        return payload.role === 'admin' && Date.now() < payload.exp;
    } catch (err) {
        return false;
    }
}

function requireAdmin(req, res) {
    const header = req.headers.authorization || '';
    const token = header.startsWith('Bearer ') ? header.slice(7) : '';
    if (!verifyToken(token)) {
        sendJSON(res, 401, { success: false, message: '未登录或登录已过期' });
        return false;
    }
    return true;
}

function normalizeSubmission(data) {
    const q1 = String(data.q1 || '').trim();
    const q2 = String(data.q2 || '').trim();
    const q3 = String(data.q3 || '').trim();
    const province = String(data.province || '').trim();
    const clientId = String(data.clientId || '').trim();

    if (!VALID_OPTIONS.has(q1) || !VALID_OPTIONS.has(q2) || !VALID_OPTIONS.has(q3)) {
        throw new Error('请完成所有题目');
    }
    if (!province) {
        throw new Error('请选择省份');
    }

    return {
        id: crypto.randomUUID(),
        clientId,
        q1,
        q2,
        q3,
        province,
        timestamp: new Date().toISOString()
    };
}

function buildStats(list) {
    const stats = {
        success: true,
        total: list.length,
        questions: {
            q1: { '①': 0, '②': 0 },
            q2: { '①': 0, '②': 0 },
            q3: { '①': 0, '②': 0 }
        },
        provinces: {},
        cross: {},
        raw: list
    };

    list.forEach(item => {
        ['q1', 'q2', 'q3'].forEach(q => {
            if (stats.questions[q][item[q]] !== undefined) {
                stats.questions[q][item[q]] += 1;
            }
        });

        stats.provinces[item.province] = (stats.provinces[item.province] || 0) + 1;
        if (!stats.cross[item.province]) {
            stats.cross[item.province] = {
                count: 0,
                q1: { '①': 0, '②': 0 },
                q2: { '①': 0, '②': 0 },
                q3: { '①': 0, '②': 0 }
            };
        }
        stats.cross[item.province].count += 1;
        stats.cross[item.province].q1[item.q1] += 1;
        stats.cross[item.province].q2[item.q2] += 1;
        stats.cross[item.province].q3[item.q3] += 1;
    });

    return stats;
}

async function handleApi(req, res) {
    try {
        if (req.method === 'POST' && req.url === '/api/submit') {
            const data = await readBody(req);
            const item = normalizeSubmission(data);
            const list = readSubmissions();

            if (item.clientId && list.some(row => row.clientId === item.clientId)) {
                sendJSON(res, 409, { success: false, message: '您已经提交过，请勿重复提交' });
                return;
            }

            list.push(item);
            writeSubmissions(list);
            sendJSON(res, 200, { success: true });
            return;
        }

        if (req.method === 'POST' && req.url === '/api/verify') {
            const data = await readBody(req);
            const password = String(data.password || '');
            if (password !== ADMIN_PASSWORD) {
                sendJSON(res, 200, { success: true, authenticated: false });
                return;
            }

            const token = signToken({ role: 'admin', exp: Date.now() + TOKEN_TTL_MS });
            sendJSON(res, 200, { success: true, authenticated: true, token });
            return;
        }

        if (req.method === 'GET' && req.url === '/api/stats') {
            if (!requireAdmin(req, res)) return;
            sendJSON(res, 200, buildStats(readSubmissions()));
            return;
        }

        sendJSON(res, 404, { success: false, message: '接口不存在' });
    } catch (err) {
        sendJSON(res, 400, { success: false, message: err.message || '请求处理失败' });
    }
}

function getContentType(filePath) {
    const ext = path.extname(filePath).toLowerCase();
    const map = {
        '.html': 'text/html; charset=utf-8',
        '.css': 'text/css; charset=utf-8',
        '.js': 'application/javascript; charset=utf-8',
        '.json': 'application/json; charset=utf-8',
        '.png': 'image/png',
        '.jpg': 'image/jpeg',
        '.jpeg': 'image/jpeg',
        '.svg': 'image/svg+xml; charset=utf-8',
        '.ico': 'image/x-icon'
    };
    return map[ext] || 'application/octet-stream';
}

function serveStatic(req, res) {
    const urlPath = decodeURIComponent((req.url || '/').split('?')[0]);
    const relativePath = urlPath === '/'
        ? 'survey.html'
        : path.normalize(urlPath).replace(/^[/\\]+/, '').replace(/^(\.\.[/\\])+/, '');
    const filePath = path.join(ROOT_DIR, relativePath);

    if (!filePath.startsWith(ROOT_DIR) || !fs.existsSync(filePath) || fs.statSync(filePath).isDirectory()) {
        sendText(res, 404, 'Not Found');
        return;
    }

    res.writeHead(200, {
        'Content-Type': getContentType(filePath),
        'Cache-Control': 'no-cache'
    });
    fs.createReadStream(filePath).pipe(res);
}

const server = http.createServer((req, res) => {
    if ((req.url || '').startsWith('/api/')) {
        handleApi(req, res);
        return;
    }
    serveStatic(req, res);
});

ensureDataFile();
server.listen(PORT, HOST, () => {
    console.log(`[Server] 调查投票服务已启动：http://${HOST}:${PORT}`);
    console.log('[Server] 后台地址：/admin.html');
});
