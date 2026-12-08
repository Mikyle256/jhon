/* =========================================================================
   远航刷题帮 · 本地服务端
   Node 24+ 内置 http + node:sqlite，无需安装任何 npm 依赖。
   功能：注册/登录、按账号保存学习数据、题库审核、公共题库、动态、排行榜。
   ========================================================================= */
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import net from 'node:net';
import tls from 'node:tls';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { DatabaseSync } from 'node:sqlite';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'yuanhang.db');
const INDEX_FILE = path.join(__dirname, 'index.html');
const PORT = Number(process.env.PORT) || 8787;
const SESSION_DAYS = 30;
const COOKIE = 'yh_session';

fs.mkdirSync(DATA_DIR, { recursive: true });
const db = new DatabaseSync(DB_FILE);
db.exec(`
  PRAGMA journal_mode = WAL;
  PRAGMA foreign_keys = ON;

  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE COLLATE NOCASE,
    pass_hash TEXT NOT NULL,
    pass_salt TEXT NOT NULL,
    nickname TEXT NOT NULL,
    avatar TEXT NOT NULL DEFAULT '',
    is_admin INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS user_state (
    user_id INTEGER PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    json TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS banks (
    id TEXT PRIMARY KEY,
    owner_id INTEGER REFERENCES users(id) ON DELETE SET NULL,
    name TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'private',
    review_note TEXT NOT NULL DEFAULT '',
    questions TEXT NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_banks_status ON banks(status);
  CREATE INDEX IF NOT EXISTS idx_banks_owner ON banks(owner_id);

  CREATE TABLE IF NOT EXISTS posts (
    id TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_posts_time ON posts(created_at);

  CREATE TABLE IF NOT EXISTS post_likes (
    post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    PRIMARY KEY (post_id, user_id)
  );

  CREATE TABLE IF NOT EXISTS comments (
    id TEXT PRIMARY KEY,
    post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    content TEXT NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_comments_post ON comments(post_id, created_at);

  CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    updated_at INTEGER NOT NULL
  );

  CREATE TABLE IF NOT EXISTS email_codes (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    attempts INTEGER NOT NULL DEFAULT 0,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS idx_email_codes_email ON email_codes(email, created_at);
`);
const userColumns = db.prepare('PRAGMA table_info(users)').all();
if (!userColumns.some((col) => col.name === 'email')) {
  db.exec('ALTER TABLE users ADD COLUMN email TEXT');
}
db.exec('CREATE UNIQUE INDEX IF NOT EXISTS idx_users_email ON users(email) WHERE email IS NOT NULL');

/* ---------------- 基础工具 ---------------- */
const now = () => Date.now();
const uid = (prefix) => prefix + '_' + crypto.randomBytes(8).toString('hex');
const DAY = 86400000;

class HttpError extends Error {
  constructor(status, message) {
    super(message);
    this.status = status;
  }
}

function sendJson(res, status, data) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'cache-control': 'no-store',
    'content-length': Buffer.byteLength(body)
  });
  res.end(body);
}

function parseCookies(req) {
  const out = {};
  String(req.headers.cookie || '').split(';').forEach((part) => {
    const i = part.indexOf('=');
    if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim());
  });
  return out;
}

function requestIsSecure(req) {
  const proto = String(req.headers['x-forwarded-proto'] || '').split(',')[0].trim().toLowerCase();
  if (proto) return proto === 'https';
  return Boolean(req.socket && req.socket.encrypted);
}

function setSessionCookie(res, token, req) {
  const maxAge = SESSION_DAYS * 86400;
  const secure = requestIsSecure(req) ? '; Secure' : '';
  res.setHeader('set-cookie', COOKIE + '=' + token + '; HttpOnly; Path=/; SameSite=Lax; Max-Age=' + maxAge + secure);
}

function clearSessionCookie(res, req) {
  const secure = requestIsSecure(req) ? '; Secure' : '';
  res.setHeader('set-cookie', COOKIE + '=; HttpOnly; Path=/; SameSite=Lax; Max-Age=0' + secure);
}

function readBody(req, limit = 3 * 1024 * 1024) {
  return new Promise((resolve, reject) => {
    const chunks = [];
    let size = 0;
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > limit) {
        reject(new HttpError(413, '请求内容过大'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      const raw = Buffer.concat(chunks).toString('utf8');
      if (!raw) return resolve({});
      try {
        resolve(JSON.parse(raw));
      } catch (err) {
        reject(new HttpError(400, '请求格式不是有效的 JSON'));
      }
    });
    req.on('error', reject);
  });
}

function str(value, max, fallback = '') {
  const s = String(value == null ? '' : value).trim();
  return (s || fallback).slice(0, max);
}

/* ---------------- 邮箱验证码 / SMTP ---------------- */
const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const EMAIL_DEFAULTS = { port: 465, fromName: '远航刷题帮' };

function emailDevMode() {
  return /^(1|true|yes)$/i.test(String(process.env.EMAIL_DEV_MODE || ''));
}

function normalizeEmail(value) {
  return String(value || '').trim().toLowerCase();
}

function validEmail(email) {
  return email.length >= 6 && email.length <= 254 && EMAIL_RE.test(email);
}

function getEmailConfig() {
  const port = Number(getSetting('smtp_port') || process.env.SMTP_PORT || EMAIL_DEFAULTS.port);
  const secureRaw = getSetting('smtp_secure') || process.env.SMTP_SECURE || '';
  const user = (getSetting('smtp_user') || process.env.SMTP_USER || '').trim();
  const from = (getSetting('smtp_from') || process.env.SMTP_FROM || '').trim();
  return {
    host: (getSetting('smtp_host') || process.env.SMTP_HOST || '').trim(),
    port: Number.isFinite(port) && port > 0 && port < 65536 ? port : EMAIL_DEFAULTS.port,
    secure: secureRaw ? /^(1|true|yes)$/i.test(secureRaw) : port === 465,
    user,
    pass: getSetting('smtp_pass') || process.env.SMTP_PASS || '',
    from: from || user,
    fromName: (getSetting('smtp_from_name') || process.env.SMTP_FROM_NAME || EMAIL_DEFAULTS.fromName).trim()
  };
}

function emailPublic(cfg = getEmailConfig()) {
  return {
    configured: Boolean(cfg.host && (cfg.from || cfg.user)),
    host: cfg.host,
    port: cfg.port,
    secure: cfg.secure,
    user: cfg.user,
    from: cfg.from || cfg.user,
    fromName: cfg.fromName,
    hasPass: Boolean(cfg.pass),
    devMode: emailDevMode()
  };
}

function emailCodeSecret() {
  let secret = getSetting('email_code_secret');
  if (!secret) {
    secret = crypto.randomBytes(32).toString('hex');
    setSetting('email_code_secret', secret);
  }
  return secret;
}

function hashEmailCode(email, code) {
  return crypto.createHash('sha256').update(email + '|' + code + '|' + emailCodeSecret()).digest('hex');
}

function safeEqualHex(a, b) {
  try {
    const left = Buffer.from(String(a), 'hex');
    const right = Buffer.from(String(b), 'hex');
    return left.length === right.length && crypto.timingSafeEqual(left, right);
  } catch (err) {
    return false;
  }
}

function emailSendGuard(email, ip) {
  const last = db.prepare('SELECT created_at FROM email_codes WHERE email = ? ORDER BY id DESC LIMIT 1').get(email);
  if (last && now() - last.created_at < 60_000) {
    throw new HttpError(429, '发送太频繁，请 ' + Math.ceil((60_000 - (now() - last.created_at)) / 1000) + ' 秒后再试');
  }
  const hourAgo = now() - 3_600_000;
  const byEmail = db.prepare('SELECT COUNT(*) AS n FROM email_codes WHERE email = ? AND created_at > ?').get(email, hourAgo).n;
  if (byEmail >= 5) throw new HttpError(429, '这个邮箱一小时内获取次数过多，请稍后再试');
  const byIp = db.prepare('SELECT COUNT(*) AS n FROM email_codes WHERE ip = ? AND created_at > ?').get(ip, hourAgo).n;
  if (byIp >= 20) throw new HttpError(429, '当前网络获取验证码次数过多，请稍后再试');
}

function issueEmailCode(email, ip) {
  emailSendGuard(email, ip);
  db.prepare('UPDATE email_codes SET expires_at = 0 WHERE email = ?').run(email);
  const code = String(crypto.randomInt(100000, 1000000));
  db.prepare(
    'INSERT INTO email_codes (email, code_hash, ip, attempts, expires_at, created_at) VALUES (?, ?, ?, 0, ?, ?)'
  ).run(email, hashEmailCode(email, code), ip, now() + 10 * 60 * 1000, now());
  return code;
}

function verifyEmailCode(email, code) {
  const row = db.prepare('SELECT * FROM email_codes WHERE email = ? ORDER BY id DESC LIMIT 1').get(email);
  if (!row) throw new HttpError(400, '请先获取邮箱验证码');
  if (row.expires_at < now()) throw new HttpError(400, '验证码已过期，请重新获取');
  if (row.attempts >= 5) throw new HttpError(400, '验证码错误次数过多，请重新获取');
  if (!safeEqualHex(hashEmailCode(email, code), row.code_hash)) {
    db.prepare('UPDATE email_codes SET attempts = attempts + 1 WHERE id = ?').run(row.id);
    throw new HttpError(400, '验证码不正确');
  }
  db.prepare('DELETE FROM email_codes WHERE email = ?').run(email);
}

function usernameFromEmail(email) {
  const local = email.split('@')[0].replace(/[^\w\u4e00-\u9fa5.-]/gu, '').slice(0, 16);
  const base = local.length >= 3 ? local : 'u_' + crypto.randomBytes(3).toString('hex');
  let candidate = base;
  let suffix = 1;
  while (db.prepare('SELECT 1 AS ok FROM users WHERE username = ?').get(candidate)) {
    suffix += 1;
    candidate = base.slice(0, 16) + '_' + suffix;
    if (suffix > 999) {
      candidate = 'u_' + crypto.randomBytes(4).toString('hex');
      break;
    }
  }
  return candidate.slice(0, 20);
}

class SmtpReader {
  constructor(socket) {
    this.socket = socket;
    this.buffer = '';
    this.waiters = [];
    this.error = null;
    this.onData = (chunk) => { this.buffer += chunk.toString('utf8'); this.flush(); };
    this.onError = (err) => this.fail(err);
    this.onClose = () => this.fail(new Error('SMTP 连接被服务器关闭'));
    socket.on('data', this.onData);
    socket.on('error', this.onError);
    socket.on('close', this.onClose);
  }

  flush() {
    while (this.waiters.length) {
      const idx = this.buffer.indexOf('\n');
      if (idx < 0) return;
      const line = this.buffer.slice(0, idx).replace(/\r$/, '');
      this.buffer = this.buffer.slice(idx + 1);
      const waiter = this.waiters.shift();
      waiter.resolve(line);
    }
  }

  read(timeout = 15_000) {
    if (this.error) return Promise.reject(this.error);
    return new Promise((resolve, reject) => {
      const waiter = {
        resolve: (value) => { clearTimeout(timer); resolve(value); },
        reject: (err) => { clearTimeout(timer); reject(err); }
      };
      const timer = setTimeout(() => {
        const index = this.waiters.indexOf(waiter);
        if (index >= 0) this.waiters.splice(index, 1);
        reject(new Error('SMTP 响应超时'));
      }, timeout);
      this.waiters.push(waiter);
      this.flush();
    });
  }

  fail(err) {
    if (this.error) return;
    this.error = err;
    this.waiters.splice(0).forEach((waiter) => waiter.reject(err));
  }

  detach() {
    this.socket.removeListener('data', this.onData);
    this.socket.removeListener('error', this.onError);
    this.socket.removeListener('close', this.onClose);
  }
}

function smtpOpen(cfg) {
  return new Promise((resolve, reject) => {
    const socket = cfg.secure
      ? tls.connect({ host: cfg.host, port: cfg.port, servername: cfg.host }, () => resolve(socket))
      : net.connect({ host: cfg.host, port: cfg.port }, () => resolve(socket));
    socket.setTimeout(20_000, () => socket.destroy(new Error('SMTP 连接超时')));
    socket.once('error', reject);
  });
}

function smtpUpgrade(socket, host) {
  return new Promise((resolve, reject) => {
    const upgraded = tls.connect({ socket, servername: host }, () => resolve(upgraded));
    upgraded.once('error', reject);
  });
}

async function smtpReply(reader) {
  const first = await reader.read();
  if (!/^\d{3}/.test(first)) throw new Error('SMTP 响应格式异常：' + first);
  const code = Number(first.slice(0, 3));
  const lines = [first];
  let line = first;
  while (line[3] === '-') {
    line = await reader.read();
    lines.push(line);
  }
  return { code, text: lines.join('\n') };
}

async function smtpCommand(reader, socket, text, expected, label) {
  socket.write(text + '\r\n');
  const reply = await smtpReply(reader);
  if (reply.code !== expected) throw new Error((label || text) + ' 失败：' + reply.text);
  return reply;
}

function encodeMailHeader(value) {
  return '=?UTF-8?B?' + Buffer.from(String(value), 'utf8').toString('base64') + '?=';
}

function buildMail(cfg, to, subject, text) {
  const fromName = cfg.fromName ? encodeMailHeader(cfg.fromName) + ' ' : '';
  const body = Buffer.from(text, 'utf8').toString('base64').replace(/.{1,76}/g, '$&\r\n').trim();
  return [
    'From: ' + fromName + '<' + cfg.from + '>',
    'To: <' + to + '>',
    'Subject: ' + encodeMailHeader(subject),
    'Date: ' + new Date().toUTCString(),
    'MIME-Version: 1.0',
    'Content-Type: text/plain; charset=UTF-8',
    'Content-Transfer-Encoding: base64',
    '',
    body
  ].join('\r\n');
}

async function sendMail(cfg, to, subject, text) {
  let socket = null;
  let reader = null;
  try {
    socket = await smtpOpen(cfg);
    reader = new SmtpReader(socket);
    const greeting = await smtpReply(reader);
    if (greeting.code !== 220) throw new Error('SMTP 未就绪：' + greeting.text);
    const ehlo = await smtpCommand(reader, socket, 'EHLO yuanhang.local', 250, 'EHLO');
    if (!cfg.secure && /STARTTLS/i.test(ehlo.text)) {
      await smtpCommand(reader, socket, 'STARTTLS', 220, 'STARTTLS');
      reader.detach();
      socket = await smtpUpgrade(socket, cfg.host);
      reader = new SmtpReader(socket);
      await smtpCommand(reader, socket, 'EHLO yuanhang.local', 250, 'EHLO');
    }
    if (cfg.user) {
      try {
        await smtpCommand(reader, socket, 'AUTH LOGIN', 334, 'AUTH LOGIN');
        await smtpCommand(reader, socket, Buffer.from(cfg.user, 'utf8').toString('base64'), 334, '用户名认证');
        await smtpCommand(reader, socket, Buffer.from(cfg.pass, 'utf8').toString('base64'), 235, '密码认证');
      } catch (loginErr) {
        if (!reader.error) {
          const plain = Buffer.from('\0' + cfg.user + '\0' + cfg.pass, 'utf8').toString('base64');
          await smtpCommand(reader, socket, 'AUTH PLAIN ' + plain, 235, 'SMTP 认证');
        } else {
          throw loginErr;
        }
      }
    }
    await smtpCommand(reader, socket, 'MAIL FROM:<' + cfg.from + '>', 250, '发件人');
    await smtpCommand(reader, socket, 'RCPT TO:<' + to + '>', 250, '收件人');
    await smtpCommand(reader, socket, 'DATA', 354, 'DATA');
    socket.write(buildMail(cfg, to, subject, text) + '\r\n.\r\n');
    const sent = await smtpReply(reader);
    if (sent.code !== 250) throw new Error('邮件发送失败：' + sent.text);
    try { await smtpCommand(reader, socket, 'QUIT', 221, 'QUIT'); } catch (err) { /* 已发送成功，忽略退出错误 */ }
  } finally {
    if (reader) reader.detach();
    if (socket) socket.destroy();
  }
}

/* ---------------- AI 智能识别 ---------------- */
const AI_DEFAULTS = {
  baseUrl: 'https://api.deepseek.com/v1',
  model: 'deepseek-chat'
};

function getSetting(key) {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get(key);
  return row ? row.value : '';
}

function setSetting(key, value) {
  db.prepare(
    'INSERT INTO settings (key, value, updated_at) VALUES (?, ?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at'
  ).run(key, value, now());
}

function deleteSetting(key) {
  db.prepare('DELETE FROM settings WHERE key = ?').run(key);
}

function getAiConfig() {
  const baseUrl = (getSetting('ai_base_url') || process.env.AI_BASE_URL || AI_DEFAULTS.baseUrl)
    .trim().replace(/\/+$/, '');
  const model = (getSetting('ai_model') || process.env.AI_MODEL || AI_DEFAULTS.model).trim();
  const visionModel = (getSetting('ai_vision_model') || process.env.AI_VISION_MODEL || '').trim();
  const apiKey = (getSetting('ai_api_key') || process.env.AI_API_KEY || '').trim();
  return { baseUrl, model, visionModel, apiKey };
}

function aiPublic(cfg = getAiConfig()) {
  return {
    configured: Boolean(cfg.apiKey && cfg.baseUrl && cfg.model),
    baseUrl: cfg.baseUrl,
    model: cfg.model,
    visionModel: cfg.visionModel,
    hasVision: Boolean(cfg.apiKey && cfg.visionModel),
    hasKey: Boolean(cfg.apiKey)
  };
}

function aiEndpoint(baseUrl) {
  const base = String(baseUrl || '').replace(/\/+$/, '');
  if (/\/chat\/completions$/i.test(base)) return base;
  return base + '/chat/completions';
}

function stripOptionPrefix(option) {
  return String(option == null ? '' : option)
    .replace(/^\s*[A-Ha-h][.、．:：)）]\s*/, '')
    .replace(/^\s*[（(][A-Ha-h][)）]\s*/, '')
    .trim();
}

function normalizeAiQuestion(raw) {
  if (!raw || typeof raw !== 'object') return null;
  const stem = str(raw.stem || raw.question || raw.title, 2000);
  if (!stem) return null;
  let options = Array.isArray(raw.options)
    ? raw.options.map(stripOptionPrefix).filter(Boolean).slice(0, 8)
    : [];
  if (options.length < 2) return null;
  const answerRaw = raw.answer != null ? raw.answer : raw.correct;
  const tokens = Array.isArray(answerRaw)
    ? answerRaw
    : String(answerRaw == null ? '' : answerRaw).split(/[\s,，、;；]+/);
  const answer = [];
  const judgeMap = { '正确': 0, '对': 0, '是': 0, '√': 0, '错误': 1, '错': 1, '否': 1, '×': 1, 'x': 1 };
  tokens.forEach((token) => {
    const s = String(token == null ? '' : token).trim();
    if (!s) return;
    const exact = options.indexOf(s);
    if (exact >= 0) { answer.push(exact); return; }
    if (/^[A-Ha-h]$/.test(s)) { answer.push(s.toUpperCase().charCodeAt(0) - 65); return; }
    if (/^\d{1,2}$/.test(s)) { answer.push(Number(s) - 1); return; }
    if (Object.prototype.hasOwnProperty.call(judgeMap, s) && options.length === 2) answer.push(judgeMap[s]);
  });
  const unique = Array.from(new Set(answer)).filter((i) => i >= 0 && i < options.length).sort((a, b) => a - b);
  if (!unique.length) return null;
  const isJudge = options.length === 2 && options[0] === '正确' && options[1] === '错误';
  const type = isJudge
    ? 'judge'
    : (['single', 'multiple'].includes(raw.type) ? raw.type : (unique.length > 1 ? 'multiple' : 'single'));
  return {
    id: uid('q'),
    type: unique.length > 1 && !isJudge ? 'multiple' : type,
    stem,
    options: options.slice(0, 8),
    answer: unique,
    explanation: str(raw.explanation || raw.analysis, 4000)
  };
}

function extractJsonObject(content) {
  let text = String(content || '').trim();
  text = text.replace(/^```(?:json)?\s*/i, '').replace(/\s*```$/i, '').trim();
  const first = text.indexOf('{');
  const last = text.lastIndexOf('}');
  if (first >= 0 && last > first) text = text.slice(first, last + 1);
  return JSON.parse(text);
}

const AI_SYSTEM_PROMPT = [
  '你是题库结构化助手。把用户给出的题目内容整理成 JSON，只输出 JSON，不要 markdown、不要解释。',
  'JSON 结构：{"title":"题库名称","questions":[{"type":"single|multiple|judge","stem":"题干","options":["选项1","选项2"],"answer":["A"],"explanation":"解析"}]}',
  '规则：',
  '1. 完整识别所有题目，不遗漏、不编造；看不清或没有答案的题不要输出。',
  '2. options 去掉 A. B. C. 等前缀，按原顺序保留选项文字；不要额外添加选项。',
  '3. 单选 answer 只放一个字母；多选放多个大写字母；判断题 options 用 ["正确","错误"]，answer 用 ["A"] 或 ["B"]（正确=A，错误=B）。',
  '4. 题干保留完整，公式用可读文本表示；解析缺失时填 ""。',
  '5. 最多 200 道题，标题 title 不超过 30 个字。',
  '6. 答案必须能从原文确定，不要猜。'
].join('\n');

const aiRate = new Map();
function checkAiRate(userId) {
  const nowTs = now();
  const arr = (aiRate.get(userId) || []).filter((t) => nowTs - t < 60_000);
  if (arr.length >= 8) throw new HttpError(429, 'AI 识别太频繁了，请等一分钟再试');
  arr.push(nowTs);
  aiRate.set(userId, arr);
}

async function requestAiCompletion(cfg, { model, text, image, jsonMode }) {
  const userContent = image
    ? [
        { type: 'text', text: (text ? '补充说明：' + text + '\n\n' : '') + '请识别这张图片里的题目并整理成 JSON。' },
        { type: 'image_url', image_url: { url: image, detail: 'high' } }
      ]
    : text;
  const payload = {
    model,
    messages: [
      { role: 'system', content: AI_SYSTEM_PROMPT },
      { role: 'user', content: userContent }
    ],
    temperature: 0.1,
    max_tokens: 8000,
    stream: false
  };
  if (jsonMode) payload.response_format = { type: 'json_object' };
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 120_000);
  try {
    const resp = await fetch(aiEndpoint(cfg.baseUrl), {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        authorization: 'Bearer ' + cfg.apiKey
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
    if (!resp.ok) {
      let detail = '';
      try {
        const bodyText = await resp.text();
        try {
          const parsed = JSON.parse(bodyText);
          detail = (parsed.error && (parsed.error.message || parsed.error.code)) || parsed.message || '';
        } catch (e) { detail = bodyText; }
      } catch (e) {}
      const err = new Error(String(detail || '').slice(0, 220) || ('HTTP ' + resp.status));
      err.status = resp.status;
      throw err;
    }
    const data = await resp.json();
    const content = data && data.choices && data.choices[0] && data.choices[0].message
      ? data.choices[0].message.content
      : '';
    const textOut = Array.isArray(content)
      ? content.map((part) => (part && (part.text || part.content)) || '').join('')
      : String(content || '');
    if (!textOut.trim()) throw new Error('AI 没有返回内容');
    return textOut;
  } catch (err) {
    if (err.name === 'AbortError') throw new HttpError(504, 'AI 识别超时了，请减少题量或稍后再试');
    if (err instanceof HttpError) throw err;
    const e = new Error('AI 服务调用失败：' + (err.message || '网络错误'));
    e.status = err.status || 502;
    throw e;
  } finally {
    clearTimeout(timer);
  }
}

function hashPassword(password, salt) {
  return crypto.scryptSync(password, salt, 64).toString('hex');
}

function verifyPassword(password, salt, expected) {
  try {
    const actual = Buffer.from(hashPassword(password, salt), 'hex');
    const target = Buffer.from(expected, 'hex');
    return actual.length === target.length && crypto.timingSafeEqual(actual, target);
  } catch (err) {
    return false;
  }
}

function publicUser(row) {
  return {
    id: row.id,
    username: row.username,
    email: row.email || '',
    nickname: row.nickname,
    avatar: row.avatar || '',
    isAdmin: Boolean(row.is_admin),
    createdAt: row.created_at
  };
}

function currentUser(req) {
  const token = parseCookies(req)[COOKIE];
  if (!token) return null;
  const row = db.prepare(
    'SELECT u.*, s.expires_at AS session_expires FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token = ?'
  ).get(token);
  if (!row) return null;
  if (row.session_expires < now()) {
    db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    return null;
  }
  return row;
}

function requireUser(req) {
  const user = currentUser(req);
  if (!user) throw new HttpError(401, '请先登录');
  return user;
}

function requireAdmin(req) {
  const user = requireUser(req);
  if (!user.is_admin) throw new HttpError(403, '只有管理员可以进行审核');
  return user;
}

function createSession(userId, res, req) {
  const token = crypto.randomBytes(32).toString('hex');
  db.prepare('INSERT INTO sessions (token, user_id, expires_at) VALUES (?, ?, ?)')
    .run(token, userId, now() + SESSION_DAYS * DAY);
  setSessionCookie(res, token, req);
}

/* ---------------- 登录限流 ---------------- */
const attempts = new Map();
function checkRate(ip) {
  const item = attempts.get(ip);
  const t = now();
  if (!item || t > item.reset) {
    attempts.set(ip, { count: 1, reset: t + 10 * 60 * 1000 });
    return;
  }
  item.count += 1;
  if (item.count > 20) throw new HttpError(429, '尝试次数过多，请 10 分钟后再试');
}

/* ---------------- 示例题库 ---------------- */
function demoBanks() {
  const q = (id, type, stem, options, answer, explanation) => ({ id, type, stem, options, answer, explanation });
  return [
    {
      id: 'demo_math',
      name: '高等数学 · 极限与导数',
      subject: '高等数学',
      questions: [
        q('dm1', 'single', '函数 f(x) = x² 的导数是？', ['x', '2x', 'x²', '2'], [1], '根据幂函数求导公式：(xⁿ)′ = n·xⁿ⁻¹，所以 (x²)′ = 2x。'),
        q('dm2', 'single', '极限 lim(x→0) sin x / x 等于？', ['0', '1', '∞', '-1'], [1], '这是重要极限之一：当 x→0 时，sin x / x → 1。'),
        q('dm3', 'multiple', '下列函数在 x = 0 处连续的是？', ['sin x', '1/x', 'eˣ', '|x|'], [0, 2, 3], 'sin x、eˣ、|x| 在 x = 0 处都有定义且极限等于函数值；1/x 无定义。'),
        q('dm4', 'judge', '若在区间内 f′(x) > 0，则 f(x) 在该区间内单调递增。', ['正确', '错误'], [0], '导数大于零说明函数单调递增。'),
        q('dm5', 'single', '不定积分 ∫ 2x dx 的结果是？', ['x² + C', '2x + C', 'x³/3 + C', '2 + C'], [0], '∫ 2x dx = x² + C。')
      ]
    },
    {
      id: 'demo_english',
      name: '大学英语 · 核心词汇',
      subject: '大学英语',
      questions: [
        q('de1', 'single', 'The word "abandon" most nearly means ______.', ['give up', 'pick up', 'look after', 'turn on'], [0], 'abandon 意为“放弃、抛弃”。'),
        q('de2', 'single', 'Choose the correct form: She ______ to school every day.', ['go', 'goes', 'going', 'gone'], [1], '一般现在时第三人称单数用 goes。'),
        q('de3', 'multiple', 'Which of the following are nouns?', ['decision', 'decide', 'freedom', 'free'], [0, 2], 'decision 与 freedom 是名词；decide 是动词，free 是形容词。'),
        q('de4', 'judge', 'The past tense of "write" is "wrote".', ['正确', '错误'], [0], 'write – wrote – written。'),
        q('de5', 'single', 'He is interested ______ music.', ['on', 'at', 'in', 'for'], [2], '固定搭配 be interested in。')
      ]
    },
    {
      id: 'demo_cs',
      name: '计算机网络 · 基础概念',
      subject: '计算机网络',
      questions: [
        q('dc1', 'single', 'HTTP 状态码 404 表示？', ['请求成功', '资源未找到', '服务器错误', '重定向'], [1], '404 Not Found 表示服务器找不到请求的资源。'),
        q('dc2', 'single', 'TCP 建立连接需要几次握手？', ['1 次', '2 次', '3 次', '4 次'], [2], 'TCP 通过三次握手建立连接。'),
        q('dc3', 'multiple', '下列属于传输层协议的是？', ['TCP', 'UDP', 'IP', 'HTTP'], [0, 1], 'TCP、UDP 属于传输层；IP 属于网络层，HTTP 属于应用层。'),
        q('dc4', 'judge', 'UDP 是面向连接的可靠传输协议。', ['正确', '错误'], [1], 'UDP 是无连接、不可靠的传输协议。'),
        q('dc5', 'single', 'IP 地址 192.168.1.1 属于哪一类地址？', ['A 类', 'B 类', 'C 类', 'D 类'], [2], '192–223 开头的 IPv4 地址属于 C 类。')
      ]
    }
  ];
}

function seedDemos() {
  const exists = db.prepare('SELECT COUNT(*) AS n FROM banks WHERE owner_id IS NULL').get().n;
  if (exists) return;
  const insert = db.prepare('INSERT INTO banks (id, owner_id, name, subject, status, review_note, questions, created_at, updated_at) VALUES (?, NULL, ?, ?, ?, ?, ?, ?, ?)');
  const t = now();
  demoBanks().forEach((bank) => {
    insert.run(bank.id, bank.name, bank.subject, 'approved', '系统示例题库', JSON.stringify(bank.questions), t, t);
  });
}
seedDemos();

/* ---------------- 题库序列化 ---------------- */
function serializeBank(row, userId) {
  let questions = [];
  try { questions = JSON.parse(row.questions); } catch (err) { questions = []; }
  return {
    id: row.id,
    name: row.name,
    subject: row.subject || '',
    status: row.status,
    reviewNote: row.review_note || '',
    questions,
    createdAt: row.created_at,
    updatedAt: row.updated_at,
    mine: row.owner_id != null && row.owner_id === userId,
    sample: row.owner_id == null,
    ownerName: row.owner_name || (row.owner_id == null ? '远航刷题帮' : '同学'),
    ownerId: row.owner_id
  };
}

function cleanQuestions(input) {
  if (!Array.isArray(input) || !input.length) throw new HttpError(400, '题库里至少要有 1 道题');
  if (input.length > 2000) throw new HttpError(400, '单个题库最多 2000 道题');
  return input.map((raw) => {
    if (!raw || typeof raw !== 'object') throw new HttpError(400, '题目格式不正确');
    const stem = str(raw.stem, 2000);
    const options = Array.isArray(raw.options) ? raw.options.map((o) => str(o, 500)).filter(Boolean).slice(0, 8) : [];
    if (!stem) throw new HttpError(400, '有题目缺少题干');
    if (options.length < 2) throw new HttpError(400, '每道题至少需要 2 个选项');
    const answer = Array.isArray(raw.answer) ? raw.answer.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n < options.length) : [];
    const unique = Array.from(new Set(answer)).sort((a, b) => a - b);
    if (!unique.length) throw new HttpError(400, '有题目缺少有效答案');
    const type = ['single', 'multiple', 'judge'].includes(raw.type) ? raw.type : (unique.length > 1 ? 'multiple' : 'single');
    return {
      id: String(raw.id || uid('q')).slice(0, 60),
      type,
      stem,
      options,
      answer: unique,
      explanation: str(raw.explanation, 4000)
    };
  });
}

/* ---------------- 状态 ---------------- */
function defaultState(user) {
  return {
    version: 1,
    profile: { nickname: user.nickname, avatar: user.avatar || '' },
    theme: 'auto',
    dailyGoal: 20,
    records: {},
    activity: {},
    createdAt: user.created_at
  };
}

function loadUserState(user) {
  const row = db.prepare('SELECT json FROM user_state WHERE user_id = ?').get(user.id);
  if (!row) return defaultState(user);
  try {
    const parsed = JSON.parse(row.json);
    return Object.assign(defaultState(user), parsed, {
      profile: { nickname: user.nickname, avatar: user.avatar || '' }
    });
  } catch (err) {
    return defaultState(user);
  }
}

function cleanStatePayload(input) {
  if (!input || typeof input !== 'object') throw new HttpError(400, '状态数据格式不正确');
  const out = {};
  if (['auto', 'light', 'dark'].includes(input.theme)) out.theme = input.theme;
  const goal = Number(input.dailyGoal);
  if (Number.isFinite(goal)) out.dailyGoal = Math.min(200, Math.max(5, Math.round(goal)));
  if (input.records && typeof input.records === 'object') {
    const records = {};
    Object.keys(input.records).slice(0, 50000).forEach((key) => {
      const r = input.records[key];
      if (!r || typeof r !== 'object' || !/^[\w-]{1,60}::[\w-]{1,60}$/.test(key)) return;
      const attempts = Math.max(0, Number(r.attempts) || 0);
      if (!attempts) return;
      records[key] = {
        attempts,
        correct: Math.min(attempts, Math.max(0, Number(r.correct) || 0)),
        wrong: Math.min(attempts, Math.max(0, Number(r.wrong) || 0)),
        lastCorrect: Boolean(r.lastCorrect),
        lastAnswer: Array.isArray(r.lastAnswer) ? r.lastAnswer.map(Number).filter((n) => Number.isInteger(n) && n >= 0 && n < 8).slice(0, 8) : [],
        lastAt: Number(r.lastAt) || now()
      };
    });
    out.records = records;
  }
  if (input.activity && typeof input.activity === 'object') {
    const activity = {};
    Object.keys(input.activity).slice(0, 800).forEach((key) => {
      if (!/^\d{4}-\d{2}-\d{2}$/.test(key)) return;
      const a = input.activity[key];
      if (!a || typeof a !== 'object') return;
      activity[key] = {
        answered: Math.max(0, Number(a.answered) || 0),
        correct: Math.max(0, Number(a.correct) || 0),
        seconds: Math.max(0, Number(a.seconds) || 0)
      };
    });
    out.activity = activity;
  }
  const json = JSON.stringify(out);
  if (json.length > 2.5 * 1024 * 1024) throw new HttpError(413, '学习数据过大，无法保存');
  return out;
}

function mergedState(user, patch) {
  const current = loadUserState(user);
  return {
    version: 1,
    profile: { nickname: user.nickname, avatar: user.avatar || '' },
    theme: patch.theme || current.theme || 'auto',
    dailyGoal: patch.dailyGoal || current.dailyGoal || 20,
    records: patch.records || current.records || {},
    activity: patch.activity || current.activity || {},
    createdAt: user.created_at
  };
}

/* ---------------- 排行榜 ---------------- */
function localDateKey(date) {
  const y = date.getFullYear();
  const m = String(date.getMonth() + 1).padStart(2, '0');
  const d = String(date.getDate()).padStart(2, '0');
  return y + '-' + m + '-' + d;
}

function leaderboard(me) {
  const users = db.prepare('SELECT id, username, nickname, avatar FROM users').all();
  const rows = users.map((u) => {
    const state = loadUserState(u);
    let answered = 0;
    let correct = 0;
    for (let i = 0; i < 7; i += 1) {
      const key = localDateKey(new Date(Date.now() - i * DAY));
      const item = state.activity && state.activity[key];
      if (item) {
        answered += Number(item.answered) || 0;
        correct += Number(item.correct) || 0;
      }
    }
    return {
      id: u.id,
      name: u.nickname || u.username,
      avatar: u.avatar || '',
      score: correct,
      answered,
      accuracy: answered ? Math.round(correct / answered * 100) : 0,
      isMe: u.id === me.id
    };
  }).filter((item) => item.answered > 0 || item.isMe);
  rows.sort((a, b) => b.score - a.score || b.accuracy - a.accuracy || a.name.localeCompare(b.name, 'zh'));
  rows.forEach((row, index) => { row.rank = index + 1; });
  const my = rows.find((row) => row.isMe) || { rank: rows.length + 1, score: 0, accuracy: 0 };
  return { list: rows.slice(0, 50), myRank: my.rank, myScore: my.score, total: rows.length };
}

/* ---------------- 动态 ---------------- */
function serializePost(row, me) {
  const likes = db.prepare('SELECT COUNT(*) AS n FROM post_likes WHERE post_id = ?').get(row.id).n;
  const liked = db.prepare('SELECT 1 AS ok FROM post_likes WHERE post_id = ? AND user_id = ?').get(row.id, me.id);
  const comments = db.prepare(
    'SELECT c.id, c.content, c.created_at, u.nickname, u.avatar FROM comments c JOIN users u ON u.id = c.user_id WHERE c.post_id = ? ORDER BY c.created_at ASC LIMIT 100'
  ).all(row.id).map((c) => ({
    id: c.id,
    content: c.content,
    createdAt: c.created_at,
    nickname: c.nickname,
    avatar: c.avatar || ''
  }));
  return {
    id: row.id,
    content: row.content,
    createdAt: row.created_at,
    author: { id: row.user_id, nickname: row.nickname, avatar: row.avatar || '' },
    mine: row.user_id === me.id,
    likes,
    liked: Boolean(liked),
    comments
  };
}

/* 跨站请求防护：有 Origin 时必须与当前站点同源。
   兼容 HTTPS 反向代理：代理可能改写 Host，此时浏览器会带 Sec-Fetch-Site: same-origin。 */
function sameOriginRequest(req) {
  const site = String(req.headers['sec-fetch-site'] || '').toLowerCase();
  if (site === 'cross-site') return false;
  const origin = req.headers.origin;
  if (!origin) return true;
  let originHost;
  try {
    originHost = new URL(origin).host;
  } catch {
    return false;
  }
  const hosts = [req.headers.host, req.headers['x-forwarded-host']]
    .flatMap((value) => String(value || '').split(','))
    .map((value) => value.trim())
    .filter(Boolean);
  if (hosts.includes(originHost)) return true;
  /* 反向代理把 Host 改成内网地址时，浏览器仍会标记为同源请求 */
  return site === 'same-origin';
}

/* ---------------- 路由 ---------------- */
async function route(req, res) {
  const url = new URL(req.url, 'http://' + (req.headers.host || 'localhost'));
  const pathname = url.pathname;
  const method = req.method || 'GET';

  /* 静态页 */
  if (method === 'GET' && (pathname === '/' || pathname === '/index.html')) {
    let html;
    try {
      html = fs.readFileSync(INDEX_FILE);
    } catch (err) {
      res.writeHead(500, { 'content-type': 'text/plain; charset=utf-8' });
      res.end('index.html 不存在，请确认文件和 server.mjs 在同一目录。');
      return;
    }
    res.writeHead(200, {
      'content-type': 'text/html; charset=utf-8',
      'cache-control': 'no-store',
      'content-length': html.length
    });
    res.end(html);
    return;
  }
  if (method === 'GET' && pathname === '/favicon.ico') {
    res.writeHead(204);
    res.end();
    return;
  }

  if (!pathname.startsWith('/api/')) {
    sendJson(res, 404, { error: '页面不存在' });
    return;
  }

  /* 跨站请求防护：有 Origin 时必须同源 */
  if (method !== 'GET' && !sameOriginRequest(req)) throw new HttpError(403, '请求来源不合法');

  /* ---- 部署自检：浏览器直接打开 /api/health 应返回 JSON ---- */
  if (method === 'GET' && pathname === '/api/health') {
    const users = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
    sendJson(res, 200, {
      ok: true,
      app: 'yuanhang-review',
      version: '2.1.0',
      users,
      needsSetup: users === 0,
      time: new Date().toISOString()
    });
    return;
  }

  /* ---- 邮箱验证码注册 / 登录 ---- */
  if (method === 'GET' && pathname === '/api/email/status') {
    sendJson(res, 200, emailPublic());
    return;
  }

  if (method === 'GET' && pathname === '/api/setup/status') {
    const needsSetup = db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0;
    sendJson(res, 200, { needsSetup });
    return;
  }

  if (method === 'POST' && pathname === '/api/email/send-code') {
    const ip = req.socket.remoteAddress || 'unknown';
    const body = await readBody(req);
    const email = normalizeEmail(body.email);
    if (!validEmail(email)) throw new HttpError(400, '请输入正确的邮箱地址');
    if (db.prepare('SELECT 1 AS ok FROM users WHERE email = ?').get(email)) {
      throw new HttpError(409, '这个邮箱已经注册过了，请直接登录');
    }
    const cfg = getEmailConfig();
    if (!emailPublic(cfg).configured && !emailDevMode()) {
      throw new HttpError(503, '邮箱服务还没配置，请管理员到「我的 → 邮箱验证」填写 SMTP 信息');
    }
    const code = issueEmailCode(email, ip);
    if (emailDevMode()) {
      console.log('[邮箱验证码·开发模式] ' + email + ' → ' + code);
    } else {
      try {
        await sendMail(
          cfg,
          email,
          '远航刷题帮 · 注册验证码',
          '你的注册验证码是：' + code + '\n\n10 分钟内有效。如果不是你本人操作，请忽略这封邮件。\n\n—— 远航刷题帮'
        );
      } catch (err) {
        db.prepare('UPDATE email_codes SET expires_at = 0 WHERE email = ?').run(email);
        console.error('[邮件发送失败]', err);
        throw new HttpError(502, '验证码邮件发送失败，请管理员检查 SMTP 配置');
      }
    }
    sendJson(res, 200, {
      ok: true,
      expiresIn: 600,
      devMode: emailDevMode(),
      devCode: emailDevMode() ? code : undefined
    });
    return;
  }

  if (method === 'POST' && pathname === '/api/register') {
    const ip = req.socket.remoteAddress || 'unknown';
    checkRate(ip);
    const body = await readBody(req);
    const email = normalizeEmail(body.email);
    const code = str(body.code, 6);
    const password = String(body.password || '');
    if (!validEmail(email)) throw new HttpError(400, '请输入正确的邮箱地址');
    const first = db.prepare('SELECT COUNT(*) AS n FROM users').get().n === 0;
    if (!first && !/^\d{6}$/.test(code)) throw new HttpError(400, '请输入 6 位邮箱验证码');
    if (password.length < 6 || password.length > 72) throw new HttpError(400, '密码长度需为 6–72 位');
    if (db.prepare('SELECT 1 AS ok FROM users WHERE email = ?').get(email)) {
      throw new HttpError(409, '这个邮箱已经注册过了，请直接登录');
    }
    if (!first) verifyEmailCode(email, code);
    const nickname = str(body.nickname, 20) || email.split('@')[0].slice(0, 20) || '同学';
    const username = usernameFromEmail(email);
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = hashPassword(password, salt);
    let info;
    try {
      info = db.prepare(
        'INSERT INTO users (username, email, pass_hash, pass_salt, nickname, avatar, is_admin, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
      ).run(username, email, hash, salt, nickname, '', first ? 1 : 0, now());
    } catch (err) {
      throw new HttpError(409, '这个邮箱已经注册过了，请直接登录');
    }
    const user = db.prepare('SELECT * FROM users WHERE id = ?').get(info.lastInsertRowid);
    db.prepare('INSERT INTO user_state (user_id, json, updated_at) VALUES (?, ?, ?)')
      .run(user.id, JSON.stringify(defaultState(user)), now());
    createSession(user.id, res, req);
    sendJson(res, 201, { user: publicUser(user), firstAdmin: first });
    return;
  }

  if (method === 'POST' && pathname === '/api/login') {
    const ip = req.socket.remoteAddress || 'unknown';
    checkRate(ip);
    const body = await readBody(req);
    const account = str(body.account || body.username || body.email, 254);
    const email = normalizeEmail(account);
    const password = String(body.password || '');
    const row = db.prepare(
      'SELECT * FROM users WHERE (email IS NOT NULL AND email = ?) OR username = ? COLLATE NOCASE'
    ).get(email, account);
    if (!row || !verifyPassword(password, row.pass_salt, row.pass_hash)) {
      throw new HttpError(401, '邮箱/用户名或密码不正确');
    }
    createSession(row.id, res, req);
    sendJson(res, 200, { user: publicUser(row) });
    return;
  }

  if (method === 'POST' && pathname === '/api/logout') {
    const token = parseCookies(req)[COOKIE];
    if (token) db.prepare('DELETE FROM sessions WHERE token = ?').run(token);
    clearSessionCookie(res, req);
    sendJson(res, 200, { ok: true });
    return;
  }

  /* ---- 当前账号与初始化数据 ---- */
  if (method === 'GET' && pathname === '/api/bootstrap') {
    const user = requireUser(req);
    const own = db.prepare(
      "SELECT b.*, u.nickname AS owner_name FROM banks b LEFT JOIN users u ON u.id = b.owner_id WHERE b.owner_id = ? ORDER BY b.created_at DESC"
    ).all(user.id).map((row) => serializeBank(row, user.id));
    const pub = db.prepare(
      "SELECT b.*, u.nickname AS owner_name FROM banks b LEFT JOIN users u ON u.id = b.owner_id WHERE b.owner_id IS NULL OR (b.status = 'approved' AND b.owner_id <> ?) ORDER BY b.created_at ASC"
    ).all(user.id).map((row) => serializeBank(row, user.id));
    const pending = user.is_admin
      ? db.prepare(
          "SELECT b.*, u.nickname AS owner_name FROM banks b JOIN users u ON u.id = b.owner_id WHERE b.status = 'pending' ORDER BY b.created_at ASC"
        ).all().map((row) => serializeBank(row, user.id))
      : [];
    sendJson(res, 200, {
      user: publicUser(user),
      state: loadUserState(user),
      banks: own.concat(pub),
      pendingReviews: pending
    });
    return;
  }

  if (method === 'GET' && pathname === '/api/me') {
    const user = requireUser(req);
    sendJson(res, 200, { user: publicUser(user) });
    return;
  }

  /* ---- AI 智能识别 ---- */
  if (method === 'GET' && pathname === '/api/ai/status') {
    requireUser(req);
    sendJson(res, 200, aiPublic());
    return;
  }

  if (method === 'GET' && pathname === '/api/admin/ai') {
    requireAdmin(req);
    sendJson(res, 200, aiPublic());
    return;
  }

  if (method === 'PUT' && pathname === '/api/admin/ai') {
    requireAdmin(req);
    const body = await readBody(req);
    let baseUrl = str(body.baseUrl, 300);
    if (baseUrl) {
      try {
        const parsed = new URL(baseUrl);
        if (!/^https?:$/.test(parsed.protocol)) throw new Error('protocol');
      } catch (err) {
        throw new HttpError(400, '接口地址需要是 http(s) 开头的完整 URL');
      }
      baseUrl = baseUrl.replace(/\/+$/, '');
      setSetting('ai_base_url', baseUrl);
    }
    if (Object.prototype.hasOwnProperty.call(body, 'model')) {
      setSetting('ai_model', str(body.model, 80) || AI_DEFAULTS.model);
    }
    if (Object.prototype.hasOwnProperty.call(body, 'visionModel')) {
      setSetting('ai_vision_model', str(body.visionModel, 80));
    }
    if (body.clearKey) {
      deleteSetting('ai_api_key');
    } else {
      const apiKey = str(body.apiKey, 400);
      if (apiKey) setSetting('ai_api_key', apiKey);
    }
    sendJson(res, 200, aiPublic());
    return;
  }

  if (method === 'GET' && pathname === '/api/admin/email') {
    requireAdmin(req);
    sendJson(res, 200, emailPublic());
    return;
  }

  if (method === 'PUT' && pathname === '/api/admin/email') {
    requireAdmin(req);
    const body = await readBody(req);
    if (Object.prototype.hasOwnProperty.call(body, 'host')) setSetting('smtp_host', str(body.host, 200));
    if (Object.prototype.hasOwnProperty.call(body, 'port')) {
      const port = Number(body.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new HttpError(400, 'SMTP 端口需为 1–65535');
      setSetting('smtp_port', String(port));
    }
    if (Object.prototype.hasOwnProperty.call(body, 'secure')) setSetting('smtp_secure', body.secure ? '1' : '0');
    if (Object.prototype.hasOwnProperty.call(body, 'user')) setSetting('smtp_user', str(body.user, 200));
    if (Object.prototype.hasOwnProperty.call(body, 'from')) {
      const from = normalizeEmail(body.from);
      if (from && !validEmail(from)) throw new HttpError(400, '发件邮箱格式不正确');
      setSetting('smtp_from', from);
    }
    if (Object.prototype.hasOwnProperty.call(body, 'fromName')) setSetting('smtp_from_name', str(body.fromName, 60));
    if (body.clearPass) {
      deleteSetting('smtp_pass');
    } else {
      const pass = str(body.pass, 400);
      if (pass) setSetting('smtp_pass', pass);
    }
    sendJson(res, 200, emailPublic());
    return;
  }

  if (method === 'POST' && pathname === '/api/admin/email/test') {
    requireAdmin(req);
    const body = await readBody(req);
    const to = normalizeEmail(body.to);
    if (!validEmail(to)) throw new HttpError(400, '请输入正确的收件邮箱');
    const cfg = getEmailConfig();
    if (!emailPublic(cfg).configured) throw new HttpError(503, '请先填写 SMTP 服务器和发件邮箱并保存');
    try {
      await sendMail(cfg, to, '远航刷题帮 · SMTP 测试', '这是一封测试邮件。看到它说明邮箱验证码服务已经配置成功。\n\n—— 远航刷题帮');
    } catch (err) {
      console.error('[SMTP 测试失败]', err);
      throw new HttpError(502, '测试邮件发送失败：' + (err.message || '请检查 SMTP 配置'));
    }
    sendJson(res, 200, { ok: true });
    return;
  }

  if (method === 'POST' && pathname === '/api/ai/parse') {
    const user = requireUser(req);
    checkAiRate(user.id);
    const body = await readBody(req, 8 * 1024 * 1024);
    const text = str(body.text, 120_000);
    const image = typeof body.image === 'string' ? body.image.trim() : '';
    if (!text && !image) throw new HttpError(400, '请先粘贴题目文字或上传题目截图');
    if (image && !/^data:image\/(png|jpe?g|webp|gif);base64,/i.test(image)) {
      throw new HttpError(400, '图片格式不支持，请用 PNG/JPG/WebP 截图');
    }
    if (image.length > 7 * 1024 * 1024) throw new HttpError(413, '图片太大了，请压缩或截小一点');

    const cfg = getAiConfig();
    if (!(cfg.apiKey && cfg.baseUrl && cfg.model)) {
      throw new HttpError(503, 'AI 还没有配置，请管理员到「我的 → AI 智能识别」填写接口地址和 API Key');
    }
    if (image && !cfg.visionModel) {
      throw new HttpError(400, '当前只配置了文本模型，识别图片需要管理员再填一个支持图片的模型');
    }
    const model = image ? cfg.visionModel : cfg.model;
    let content;
    try {
      content = await requestAiCompletion(cfg, { model, text, image, jsonMode: true });
    } catch (err) {
      if (err.status === 400 || err.status === 422) {
        content = await requestAiCompletion(cfg, { model, text, image, jsonMode: false });
      } else {
        throw err;
      }
    }

    let parsed;
    try {
      parsed = extractJsonObject(content);
    } catch (err) {
      throw new HttpError(422, 'AI 返回的内容不是有效 JSON，请换个模型或重试');
    }
    const rawList = Array.isArray(parsed)
      ? parsed
      : (parsed && Array.isArray(parsed.questions) ? parsed.questions : null);
    if (!rawList) throw new HttpError(422, 'AI 没有返回题目列表，请重试');
    const questions = [];
    let dropped = 0;
    rawList.slice(0, 200).forEach((raw) => {
      const q = normalizeAiQuestion(raw);
      if (q) questions.push(q);
      else dropped += 1;
    });
    if (!questions.length) {
      throw new HttpError(422, 'AI 没有识别出完整题目，请检查图片清晰度或补充答案后重试');
    }
    const title = parsed && !Array.isArray(parsed) ? str(parsed.title, 60) : '';
    sendJson(res, 200, { title, questions, dropped });
    return;
  }

  /* ---- 学习数据 ---- */
  if (method === 'PUT' && pathname === '/api/state') {
    const user = requireUser(req);
    const body = await readBody(req);
    const patch = cleanStatePayload(body);
    const next = mergedState(user, patch);
    const json = JSON.stringify(next);
    db.prepare(
      'INSERT INTO user_state (user_id, json, updated_at) VALUES (?, ?, ?) ON CONFLICT(user_id) DO UPDATE SET json = excluded.json, updated_at = excluded.updated_at'
    ).run(user.id, json, now());
    sendJson(res, 200, { ok: true, savedAt: now() });
    return;
  }

  if (method === 'PATCH' && pathname === '/api/profile') {
    const user = requireUser(req);
    const body = await readBody(req);
    const nickname = str(body.nickname, 20);
    if (!nickname) throw new HttpError(400, '昵称不能为空');
    let avatar = String(body.avatar == null ? '' : body.avatar);
    if (avatar && !/^(https?:\/\/|data:image\/(png|jpe?g|webp|gif);base64,|local:)/i.test(avatar)) {
      throw new HttpError(400, '头像格式不正确');
    }
    if (avatar.length > 400000) throw new HttpError(413, '头像图片过大');
    db.prepare('UPDATE users SET nickname = ?, avatar = ? WHERE id = ?').run(nickname, avatar, user.id);
    const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
    sendJson(res, 200, { user: publicUser(fresh) });
    return;
  }

  /* ---- 题库 ---- */
  if (method === 'POST' && pathname === '/api/banks') {
    const user = requireUser(req);
    const body = await readBody(req);
    const name = str(body.name, 60) || '未命名题库';
    const subject = str(body.subject, 30);
    const publish = Boolean(body.publish);
    const questions = cleanQuestions(body.questions);
    const id = uid('bank');
    const status = publish ? 'pending' : 'private';
    db.prepare(
      'INSERT INTO banks (id, owner_id, name, subject, status, review_note, questions, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)'
    ).run(id, user.id, name, subject, status, publish ? '' : '仅自己可见，未提交公开审核', JSON.stringify(questions), now(), now());
    const row = db.prepare('SELECT b.*, u.nickname AS owner_name FROM banks b LEFT JOIN users u ON u.id = b.owner_id WHERE b.id = ?').get(id);
    sendJson(res, 201, { bank: serializeBank(row, user.id) });
    return;
  }

  const bankMatch = pathname.match(/^\/api\/banks\/([\w-]+)$/);
  if (bankMatch && method === 'DELETE') {
    const user = requireUser(req);
    const row = db.prepare('SELECT * FROM banks WHERE id = ?').get(bankMatch[1]);
    if (!row) throw new HttpError(404, '题库不存在');
    if (row.owner_id !== user.id && !user.is_admin) throw new HttpError(403, '只能删除自己的题库');
    if (row.owner_id == null) throw new HttpError(403, '系统示例题库不能删除');
    db.prepare('DELETE FROM banks WHERE id = ?').run(row.id);
    sendJson(res, 200, { ok: true });
    return;
  }

  /* ---- 管理员审核 ---- */
  if (method === 'GET' && pathname === '/api/admin/banks') {
    const user = requireAdmin(req);
    const status = str(url.searchParams.get('status'), 20) || 'pending';
    const rows = db.prepare(
      'SELECT b.*, u.nickname AS owner_name FROM banks b JOIN users u ON u.id = b.owner_id WHERE b.status = ? ORDER BY b.created_at ASC'
    ).all(status).map((row) => serializeBank(row, user.id));
    sendJson(res, 200, { banks: rows });
    return;
  }

  const reviewMatch = pathname.match(/^\/api\/admin\/banks\/([\w-]+)\/review$/);
  if (reviewMatch && method === 'POST') {
    requireAdmin(req);
    const body = await readBody(req);
    const action = body.action === 'approve' ? 'approved' : body.action === 'reject' ? 'rejected' : '';
    if (!action) throw new HttpError(400, '审核动作不正确');
    const row = db.prepare('SELECT * FROM banks WHERE id = ?').get(reviewMatch[1]);
    if (!row) throw new HttpError(404, '题库不存在');
    const note = str(body.note, 200);
    db.prepare('UPDATE banks SET status = ?, review_note = ?, updated_at = ? WHERE id = ?')
      .run(action, note, now(), row.id);
    sendJson(res, 200, {
      ok: true,
      status: action,
      bank: serializeBank(db.prepare('SELECT b.*, u.nickname AS owner_name FROM banks b LEFT JOIN users u ON u.id = b.owner_id WHERE b.id = ?').get(row.id), 0)
    });
    return;
  }

  /* ---- 排行榜 ---- */
  if (method === 'GET' && pathname === '/api/leaderboard') {
    const user = requireUser(req);
    sendJson(res, 200, leaderboard(user));
    return;
  }

  /* ---- 动态 ---- */
  if (method === 'GET' && pathname === '/api/feed') {
    const user = requireUser(req);
    const rows = db.prepare(
      'SELECT p.*, u.nickname, u.avatar FROM posts p JOIN users u ON u.id = p.user_id ORDER BY p.created_at DESC LIMIT 50'
    ).all();
    sendJson(res, 200, { posts: rows.map((row) => serializePost(row, user)) });
    return;
  }

  if (method === 'POST' && pathname === '/api/feed') {
    const user = requireUser(req);
    const body = await readBody(req);
    const content = str(body.content, 500);
    if (!content) throw new HttpError(400, '说点什么再发布吧');
    const id = uid('post');
    db.prepare('INSERT INTO posts (id, user_id, content, created_at) VALUES (?, ?, ?, ?)')
      .run(id, user.id, content, now());
    const row = db.prepare('SELECT p.*, u.nickname, u.avatar FROM posts p JOIN users u ON u.id = p.user_id WHERE p.id = ?').get(id);
    sendJson(res, 201, { post: serializePost(row, user) });
    return;
  }

  const postMatch = pathname.match(/^\/api\/feed\/([\w-]+)$/);
  if (postMatch && method === 'DELETE') {
    const user = requireUser(req);
    const row = db.prepare('SELECT * FROM posts WHERE id = ?').get(postMatch[1]);
    if (!row) throw new HttpError(404, '动态不存在');
    if (row.user_id !== user.id && !user.is_admin) throw new HttpError(403, '只能删除自己的动态');
    db.prepare('DELETE FROM posts WHERE id = ?').run(row.id);
    sendJson(res, 200, { ok: true });
    return;
  }

  const likeMatch = pathname.match(/^\/api\/feed\/([\w-]+)\/like$/);
  if (likeMatch && method === 'POST') {
    const user = requireUser(req);
    const row = db.prepare('SELECT id FROM posts WHERE id = ?').get(likeMatch[1]);
    if (!row) throw new HttpError(404, '动态不存在');
    const liked = db.prepare('SELECT 1 AS ok FROM post_likes WHERE post_id = ? AND user_id = ?').get(row.id, user.id);
    if (liked) db.prepare('DELETE FROM post_likes WHERE post_id = ? AND user_id = ?').run(row.id, user.id);
    else db.prepare('INSERT INTO post_likes (post_id, user_id) VALUES (?, ?)').run(row.id, user.id);
    const count = db.prepare('SELECT COUNT(*) AS n FROM post_likes WHERE post_id = ?').get(row.id).n;
    sendJson(res, 200, { liked: !liked, likes: count });
    return;
  }

  const commentMatch = pathname.match(/^\/api\/feed\/([\w-]+)\/comments$/);
  if (commentMatch && method === 'POST') {
    const user = requireUser(req);
    const body = await readBody(req);
    const content = str(body.content, 300);
    if (!content) throw new HttpError(400, '评论不能为空');
    const post = db.prepare('SELECT id FROM posts WHERE id = ?').get(commentMatch[1]);
    if (!post) throw new HttpError(404, '动态不存在');
    const id = uid('c');
    db.prepare('INSERT INTO comments (id, post_id, user_id, content, created_at) VALUES (?, ?, ?, ?, ?)')
      .run(id, post.id, user.id, content, now());
    sendJson(res, 201, {
      comment: { id, content, createdAt: now(), nickname: user.nickname, avatar: user.avatar || '' }
    });
    return;
  }

  /* ---- 重置自己的数据 ---- */
  if (method === 'POST' && pathname === '/api/account/reset') {
    const user = requireUser(req);
    db.prepare('DELETE FROM banks WHERE owner_id = ?').run(user.id);
    db.prepare('DELETE FROM user_state WHERE user_id = ?').run(user.id);
    db.prepare('UPDATE users SET nickname = username, avatar = ? WHERE id = ?').run('', user.id);
    const fresh = db.prepare('SELECT * FROM users WHERE id = ?').get(user.id);
    db.prepare('INSERT INTO user_state (user_id, json, updated_at) VALUES (?, ?, ?)')
      .run(user.id, JSON.stringify(defaultState(fresh)), now());
    sendJson(res, 200, { ok: true });
    return;
  }

  sendJson(res, 404, { error: '接口不存在' });
}

/* ---------------- 启动 ---------------- */
const server = http.createServer((req, res) => {
  route(req, res).catch((err) => {
    if (res.headersSent) { res.end(); return; }
    const status = err instanceof HttpError ? err.status : 500;
    if (!(err instanceof HttpError)) console.error(err);
    sendJson(res, status, { error: err.message || '服务器开小差了' });
  });
});

function lanAddresses() {
  const out = [];
  const nets = os.networkInterfaces();
  Object.keys(nets).forEach((name) => {
    (nets[name] || []).forEach((net) => {
      if (net.family === 'IPv4' && !net.internal) out.push(net.address);
    });
  });
  return out;
}

db.prepare('DELETE FROM sessions WHERE expires_at < ?').run(now());

server.listen(PORT, '0.0.0.0', () => {
  console.log('');
  console.log('  远航刷题帮 · 服务已启动');
  console.log('  本机访问：http://localhost:' + PORT);
  lanAddresses().forEach((ip) => console.log('  同一 Wi-Fi：http://' + ip + ':' + PORT));
  console.log('  注册需要邮箱验证码；空库首个账号免验证码，自动成为管理员');
  console.log('  数据文件：' + DB_FILE);
  console.log('  按 Ctrl+C 停止服务');
  console.log('');
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error('端口 ' + PORT + ' 已被占用。可以设置环境变量 PORT 换一个端口，例如：set PORT=8788 && node server.mjs');
  } else {
    console.error(err);
  }
  process.exit(1);
});