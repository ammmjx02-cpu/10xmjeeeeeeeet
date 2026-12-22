/**
 * 10X SERVER v6.0 — Supabase PostgreSQL Edition
 * ─────────────────────────────────────────────
 * Features:
 *   - Auto-generated user access codes + device locking (/register)
 *   - Refer & Earn: +50 coins bonus per invited friend (configurable)
 *   - 5% commission on every approved coin purchase (from platform, no deduction from friend)
 *   - Referral earnings fully withdrawable & playable
 *   - Zero hardcoded server URLs, UPI IDs, Telegram links, or passwords
 *   - Safe timing-constant admin authentication & atomic status guards
 *
 * Render ENV vars:
 *   SUPABASE_URL          = your supabase project url
 *   SUPABASE_SERVICE_KEY  = your supabase service_role key (server only!)
 *   ADMIN_PASS            = strong admin password (required for admin panel)
 *   PORT                  = 10000 (Render sets automatically)
 *   CORS_ORIGIN           = optional comma-separated allowed origins (Cloudflare URLs)
 *   UPI_ID                = optional fallback UPI ID (normally managed in Admin Panel)
 */

const crypto = require('crypto');
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.set('trust proxy', 1);

const PORT = process.env.PORT || 10000;
const ADMIN_PASS = (process.env.ADMIN_PASS || '').trim();
const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim();
const SUPABASE_SERVICE_KEY = (process.env.SUPABASE_SERVICE_KEY || '').trim();
const ALLOWED_ORIGINS = (process.env.CORS_ORIGIN || '')
  .split(',')
  .map((o) => o.trim().replace(/\/$/, ''))
  .filter(Boolean);

const supa = createClient(SUPABASE_URL, SUPABASE_SERVICE_KEY, {
  auth: { autoRefreshToken: false, persistSession: false },
});

app.use(
  cors({
    origin: function (origin, cb) {
      if (!origin || !ALLOWED_ORIGINS.length) return cb(null, true);
      const clean = origin.replace(/\/$/, '');
      if (ALLOWED_ORIGINS.includes(clean)) return cb(null, true);
      return cb(new Error('Origin not allowed'));
    },
  })
);
app.use(express.json({ limit: '2mb' }));

// ─── PAYMENT SCREENSHOT CONFIG (36-HOUR AUTO-DELETE) ────
const PROOF_TTL_MS = 36 * 60 * 60 * 1000; // 36 hours
const MAX_PROOF_BYTES = 350 * 1024; // 350 KB decoded (client compresses to ~40-80 KB)
let _lastProofCleanupAt = 0;

function validateProofImage(raw) {
  if (!raw || typeof raw !== 'string') return { ok: false, msg: 'Screenshot empty hai' };
  const m = raw.match(/^data:image\/(jpeg|jpg|png|webp);base64,([A-Za-z0-9+/=\s]+)$/);
  if (!m) return { ok: false, msg: 'Sirf JPG, PNG ya WebP screenshot allowed hai' };
  const ext = m[1] === 'jpg' ? 'jpeg' : m[1];
  const b64 = m[2].replace(/\s+/g, '');
  const buf = Buffer.from(b64, 'base64');
  if (buf.length < 500) return { ok: false, msg: 'Screenshot file bahut chhoti ya corrupt hai' };
  if (buf.length > MAX_PROOF_BYTES) {
    return { ok: false, msg: 'Screenshot bahut bada hai — dobara select karo (auto-compress)' };
  }
  // Verify real image magic bytes (blocks fake/HTML/SVG payloads)
  const isJpeg = buf.length >= 3 && buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff;
  const isPng =
    buf.length >= 8 &&
    buf[0] === 0x89 && buf[1] === 0x50 && buf[2] === 0x4e && buf[3] === 0x47 &&
    buf[4] === 0x0d && buf[5] === 0x0a && buf[6] === 0x1a && buf[7] === 0x0a;
  const isWebp =
    buf.length >= 12 &&
    buf.slice(0, 4).toString('ascii') === 'RIFF' &&
    buf.slice(8, 12).toString('ascii') === 'WEBP';
  if ((ext === 'jpeg' && !isJpeg) || (ext === 'png' && !isPng) || (ext === 'webp' && !isWebp)) {
    return { ok: false, msg: 'Valid screenshot image upload karo' };
  }
  return { ok: true, dataUrl: `data:image/${ext};base64,${b64}`, bytes: buf.length };
}

async function cleanupExpiredScreenshots(force = false) {
  const now = Date.now();
  if (!force && now - _lastProofCleanupAt < 10 * 60 * 1000) return 0;
  _lastProofCleanupAt = now;
  try {
    const cutoff = now - PROOF_TTL_MS;
    // Delete rows where proof_expires_at has passed
    const { data: d1, error: e1 } = await supa
      .from('coin_requests')
      .update({ proof_image: null, proof_deleted_at: now })
      .not('proof_image', 'is', null)
      .lte('proof_expires_at', now)
      .select('id');
    // Also clean legacy rows with proof_expires_at NULL older than 36h
    const { data: d2, error: e2 } = await supa
      .from('coin_requests')
      .update({ proof_image: null, proof_deleted_at: now })
      .not('proof_image', 'is', null)
      .is('proof_expires_at', null)
      .lte('created_at', cutoff)
      .select('id');
    if (e1 || e2) {
      // Columns may not be migrated yet — fail silently without crashing
      return 0;
    }
    const count = (d1?.length || 0) + (d2?.length || 0);
    if (count > 0) console.log(`[PROOF CLEANUP] Deleted ${count} expired screenshot(s) (>36h old)`);
    return count;
  } catch (e) {
    console.warn('[PROOF CLEANUP]', e.message);
    return 0;
  }
}

// Schedule automatic 36h screenshot cleanup: on startup (15s) + every 30 minutes
setTimeout(() => cleanupExpiredScreenshots(true), 15000);
setInterval(() => cleanupExpiredScreenshots(true), 30 * 60 * 1000).unref();

// ─── IN-MEMORY CACHE ─────────────────────────────────────
const _cache = {};
const _cacheTs = {};
const TTL = { s: 5000, m: 10000, l: 30000 };

function cGet(k, ttl) {
  return _cache[k] !== undefined && Date.now() - (_cacheTs[k] || 0) < ttl ? _cache[k] : undefined;
}
function cSet(k, v) {
  _cache[k] = v;
  _cacheTs[k] = Date.now();
}
function cDel(...keys) {
  keys.forEach((k) => {
    delete _cache[k];
    delete _cacheTs[k];
  });
}

// ─── HELPERS ─────────────────────────────────────────────
function uid() {
  return Date.now().toString(36) + crypto.randomBytes(4).toString('hex').toUpperCase();
}
function genCode() {
  const chars = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
  const bytes = crypto.randomBytes(8);
  let out = '';
  for (let i = 0; i < 8; i++) {
    if (i === 4) out += '-';
    out += chars[bytes[i] % chars.length];
  }
  return out;
}
function cleanCode(val) {
  const raw = String(val || '')
    .toUpperCase()
    .replace(/[^A-Z0-9]/g, '');
  if (raw.length === 8) return raw.slice(0, 4) + '-' + raw.slice(4);
  return '';
}
function cleanText(val, maxLen) {
  return String(val || '')
    .trim()
    .replace(/[\u0000-\u001f\u007f]/g, '')
    .slice(0, maxLen);
}
function getIP(req) {
  const fwd = req.headers['x-forwarded-for'];
  const raw = Array.isArray(fwd) ? fwd[0] : String(fwd || req.ip || '');
  return raw.split(',')[0].trim().slice(0, 45) || 'unknown';
}
function auth(req) {
  if (!ADMIN_PASS) return false;
  const given = String(req.headers['x-pass'] || '');
  const a = Buffer.from(given, 'utf8');
  const b = Buffer.from(ADMIN_PASS, 'utf8');
  if (a.length !== b.length) return false;
  return crypto.timingSafeEqual(a, b);
}

async function dbQ(query) {
  const { data, error } = await query;
  if (error) throw new Error(error.message);
  return data;
}

// ─── SETTINGS (cached) ───────────────────────────────────
async function getSettings() {
  const hit = cGet('settings', TTL.m);
  if (hit) return hit;
  const rows = await dbQ(supa.from('settings').select('key,value'));
  const s = {};
  (rows || []).forEach((r) => {
    s[r.key] = r.value;
  });
  const out = {
    minBet: Math.max(1, parseInt(s.minBet, 10) || 10),
    maxBet: Math.max(10, parseInt(s.maxBet, 10) || 5000),
    multiplier: Math.max(1, parseInt(s.multiplier, 10) || 9),
    tgLink: cleanText(s.tgLink || '', 200),
    helpLink: cleanText(s.helpLink || '', 200),
    minWithdraw: Math.max(1, parseInt(s.minWithdraw, 10) || 300),
    coinRate: Math.max(0.01, parseFloat(s.coinRate) || 1),
    maxDailyCoins: Math.max(100, parseInt(s.maxDailyCoins, 10) || 50000),
    refJoinBonus: Math.max(0, parseInt(s.refJoinBonus, 10) || 50),
    refCommissionPct: Math.min(50, Math.max(0, parseFloat(s.refCommissionPct) || 10)),
  };
  if (s.refJoinBonus === '0') out.refJoinBonus = 0;
  if (s.refCommissionPct === '0') out.refCommissionPct = 0;
  cSet('settings', out);
  return out;
}
async function saveSettings(updates) {
  await dbQ(supa.from('settings').upsert(updates, { onConflict: 'key' }));
  cDel('settings');
}

// ─── PAYMENT LINKS (cached) ──────────────────────────────
async function getPaymentLinks() {
  const hit = cGet('paylinks', TTL.l);
  if (hit) return hit;
  const rows = await dbQ(supa.from('payment_links').select('*').order('sort_order'));
  cSet('paylinks', rows || []);
  return rows || [];
}

// ─── UPI IDs (cached) ────────────────────────────────────
async function getUpiIds() {
  const hit = cGet('upiIds', TTL.l);
  if (hit) return hit;
  const rows = await dbQ(supa.from('upi_ids').select('*').eq('enabled', true));
  let ids = (rows || []).map((r) => ({ id: r.id, upiId: r.upi_id, label: r.label || r.upi_id }));
  if (!ids.length && process.env.UPI_ID) {
    const fallback = cleanText(process.env.UPI_ID, 80);
    if (fallback) ids = [{ id: 'env', upiId: fallback, label: fallback }];
  }
  cSet('upiIds', ids);
  return ids;
}

// ─── AUTO MODE (cached short) ────────────────────────────
async function getAutoMode() {
  const hit = cGet('autoMode', TTL.s);
  if (hit) return hit;
  const rows = await dbQ(supa.from('auto_mode').select('*').eq('id', 1).limit(1));
  const row = rows?.[0];
  if (!row) {
    const def = { enabled: false, betDuration: 40, gapBetweenRounds: 2, lastAction: null };
    cSet('autoMode', def);
    return def;
  }
  const out = {
    enabled: !!row.enabled,
    betDuration: row.bet_duration || 40,
    gapBetweenRounds: row.gap_between || 2,
    lastAction: row.last_action || null,
  };
  cSet('autoMode', out);
  return out;
}
async function saveAutoMode(am) {
  await dbQ(
    supa.from('auto_mode').upsert(
      {
        id: 1,
        enabled: !!am.enabled,
        bet_duration: am.betDuration,
        gap_between: am.gapBetweenRounds,
        last_action: am.lastAction || null,
      },
      { onConflict: 'id' }
    )
  );
  cDel('autoMode');
}

// ─── CURRENT ROUND POINTER (cached 5s) ───────────────────
async function getCurrentRoundId() {
  const hit = cGet('currentRoundId', TTL.s);
  if (hit !== undefined) return hit;
  const rows = await dbQ(supa.from('current_round').select('round_id').eq('id', 1).limit(1));
  const val = rows?.[0]?.round_id || null;
  cSet('currentRoundId', val);
  return val;
}
async function setCurrentRoundId(roundId) {
  await dbQ(supa.from('current_round').upsert({ id: 1, round_id: roundId || null }, { onConflict: 'id' }));
  cDel('currentRoundId', 'currentRound');
}

// ─── ROUND HELPERS ───────────────────────────────────────
function dbRowToRound(row) {
  return {
    id: row.id,
    status: row.status,
    betDuration: row.bet_duration,
    betEndsAt: row.bet_ends_at,
    startedAt: row.started_at,
    closedAt: row.closed_at,
    resultAt: row.result_at,
    winNum: row.win_num,
    autoResult: !!row.auto_result,
    autoStarted: !!row.auto_started,
    bets: Array.isArray(row.bets) ? row.bets : [],
  };
}
function roundToDbRow(r) {
  return {
    id: r.id,
    status: r.status,
    bet_duration: r.betDuration,
    bet_ends_at: r.betEndsAt,
    started_at: r.startedAt,
    closed_at: r.closedAt || null,
    result_at: r.resultAt || null,
    win_num: r.winNum ?? null,
    auto_result: !!r.autoResult,
    auto_started: !!r.autoStarted,
    bets: r.bets || [],
  };
}
async function getCurrentRound() {
  const hit = cGet('currentRound', TTL.s);
  if (hit !== undefined) return hit;
  const rid = await getCurrentRoundId();
  if (!rid) {
    cSet('currentRound', null);
    return null;
  }
  const rows = await dbQ(supa.from('rounds').select('*').eq('id', rid).limit(1));
  const round = rows?.[0] ? dbRowToRound(rows[0]) : null;
  cSet('currentRound', round);
  return round;
}
async function saveRound(round) {
  await dbQ(supa.from('rounds').upsert(roundToDbRow(round), { onConflict: 'id' }));
  cDel('currentRound');
}
function makeRoundInfo(round) {
  if (!round) return null;
  const bd = round.betDuration || 40;
  const bea = round.betEndsAt || round.startedAt + bd * 60000;
  return {
    id: round.id,
    status: round.status,
    startedAt: round.startedAt,
    betEndsAt: bea,
    betDuration: bd,
    roundEndsAt: bea + 20 * 60000,
    winNum: round.status === 'result' ? round.winNum : null,
    autoResult: !!round.autoResult,
  };
}

// ─── USER HELPERS ────────────────────────────────────────
function dbRowToUser(row) {
  return {
    code: row.code,
    name: row.name,
    coins: row.coins || 0,
    deviceId: row.device_id,
    banned: !!row.banned,
    bannedAt: row.banned_at,
    referredBy: row.referred_by || null,
    refCount: row.ref_count || 0,
    refBonusEarned: row.ref_bonus_earned || 0,
    refCommEarned: row.ref_comm_earned || 0,
    createdAt: row.created_at,
    firstLoginAt: row.first_login_at,
    lastLoginAt: row.last_login_at,
    lastLoginIP: row.last_login_ip,
  };
}
async function getUser(code) {
  const rows = await dbQ(supa.from('users').select('*').eq('code', code).limit(1));
  return rows?.[0] ? dbRowToUser(rows[0]) : null;
}
async function saveUser(u) {
  await dbQ(
    supa.from('users').upsert(
      {
        code: u.code,
        name: u.name,
        coins: u.coins || 0,
        device_id: u.deviceId || null,
        banned: !!u.banned,
        banned_at: u.bannedAt || null,
        referred_by: u.referredBy || null,
        ref_count: u.refCount || 0,
        ref_bonus_earned: u.refBonusEarned || 0,
        ref_comm_earned: u.refCommEarned || 0,
        created_at: u.createdAt || Date.now(),
        first_login_at: u.firstLoginAt || null,
        last_login_at: u.lastLoginAt || null,
        last_login_ip: u.lastLoginIP || null,
      },
      { onConflict: 'code' }
    )
  );
}
async function updateUserCoins(code, coins) {
  await dbQ(supa.from('users').update({ coins: Math.max(0, Math.floor(coins)) }).eq('code', code));
}
async function addCoinsToUser(code, delta) {
  const u = await getUser(code);
  if (!u) return null;
  const next = Math.max(0, (u.coins || 0) + Math.floor(delta));
  await updateUserCoins(code, next);
  return next;
}

// ─── SECURITY LOG ────────────────────────────────────────
async function secLog(type, data) {
  try {
    await supa.from('security_log').insert({ type, data, at: Date.now() });
    const { data: old } = await supa
      .from('security_log')
      .select('id')
      .order('at', { ascending: false })
      .range(500, 999);
    if (old?.length) {
      await supa.from('security_log').delete().in('id', old.map((r) => r.id));
    }
  } catch (_) {}
}

// ─── LAST COIN REQUEST ───────────────────────────────────
async function getLastCoinReq(userCode) {
  const rows = await dbQ(
    supa
      .from('coin_requests')
      .select('*')
      .eq('user_code', userCode)
      .order('created_at', { ascending: false })
      .limit(1)
  );
  if (!rows?.length) return null;
  const r = rows[0];
  return {
    id: r.id,
    status: r.status,
    amount: r.amount,
    coins: r.coins,
    utr: (typeof r.utr === 'string' && r.utr.startsWith('SS-')) ? 'Screenshot Proof' : r.utr,
    createdAt: r.created_at,
    seen: !!r.seen,
  };
}

// ─── PUBLIC EXTRAS ───────────────────────────────────────
async function getExtras() {
  const [settings, paymentLinks, upiIds] = await Promise.all([
    getSettings(),
    getPaymentLinks(),
    getUpiIds(),
  ]);
  return { settings, paymentLinks: paymentLinks.filter((p) => p.enabled), upiIds };
}

// ─── RATE LIMITING ───────────────────────────────────────
const rl = {};
function checkRate(key, limit, windowMs) {
  const now = Date.now();
  if (!rl[key]) rl[key] = [];
  rl[key] = rl[key].filter((t) => now - t < windowMs);
  if (rl[key].length >= limit) return false;
  rl[key].push(now);
  return true;
}
setInterval(() => {
  const now = Date.now();
  Object.keys(rl).forEach((k) => {
    rl[k] = rl[k].filter((t) => now - t < 3600000);
    if (!rl[k].length) delete rl[k];
  });
}, 600000);

// ─── SETTLE ROUND WINNERS ────────────────────────────────
async function settleRound(round, winNum, isAuto) {
  const settings = await getSettings();
  const mult = settings.multiplier || 9;
  const bets = round.bets || [];
  round.status = 'result';
  round.winNum = winNum;
  round.resultAt = Date.now();
  if (isAuto) round.autoResult = true;

  const winners = [];
  for (const b of bets) {
    if (b.status !== 'approved') continue;
    b.won = b.number === winNum;
    b.winAmount = b.won ? b.amount * mult : 0;
    if (b.won) {
      const next = await addCoinsToUser(b.userCode, b.winAmount);
      if (next !== null) winners.push({ name: b.userName, code: b.userCode, coins: b.winAmount });
    }
  }
  await saveRound(round);
  await setCurrentRoundId(null);
  return winners;
}

// ─── AUTO-CLOSE & AUTO-MODE INTERVALS ────────────────────
setInterval(async () => {
  try {
    const round = await getCurrentRound();
    if (!round || round.status !== 'open') return;
    const endsAt = round.betEndsAt || round.startedAt + (round.betDuration || 40) * 60000;
    if (Date.now() >= endsAt) {
      round.status = 'closed';
      round.closedAt = Date.now();
      await saveRound(round);
    }
  } catch (e) {
    console.error('[AUTO-CLOSE]', e.message);
  }
}, 10000);

setInterval(async () => {
  try {
    const am = await getAutoMode();
    if (!am.enabled) return;
    const round = await getCurrentRound();
    const betDur = am.betDuration || 40;
    const gapMs = (am.gapBetweenRounds || 2) * 60000;

    if (round && round.status === 'closed') {
      const bets = (round.bets || []).filter((b) => b.status === 'approved');
      const totals = {};
      for (let i = 0; i <= 9; i++) totals[i] = 0;
      bets.forEach((b) => {
        totals[b.number] += b.amount;
      });
      const winNum = parseInt(Object.entries(totals).sort((a, b) => a[1] - b[1])[0][0], 10);
      const winners = await settleRound(round, winNum, true);
      am.lastAction = { type: 'auto_result', at: Date.now(), winNum, winners: winners.length };
      await saveAutoMode(am);
      await secLog('AUTO_RESULT', { winNum, winners: winners.length });
      return;
    }

    if (!round) {
      const rows = await dbQ(
        supa.from('rounds').select('result_at').eq('status', 'result').order('result_at', { ascending: false }).limit(1)
      );
      const lastAt = rows?.[0]?.result_at || 0;
      if (Date.now() - lastAt >= gapMs) {
        const now = Date.now();
        const nr = {
          id: uid(),
          status: 'open',
          betDuration: betDur,
          betEndsAt: now + betDur * 60000,
          startedAt: now,
          closedAt: null,
          resultAt: null,
          winNum: null,
          autoResult: false,
          autoStarted: true,
          bets: [],
        };
        await saveRound(nr);
        await setCurrentRoundId(nr.id);
        am.lastAction = { type: 'auto_start', at: Date.now(), betDuration: betDur };
        await saveAutoMode(am);
        await secLog('AUTO_ROUND_START', { id: nr.id, betDuration: betDur });
      }
    }
  } catch (e) {
    console.error('[AUTO-LOOP]', e.message);
  }
}, 15000);

// ═══════════════════════════════════════════════════════════
//  HEALTH
// ═══════════════════════════════════════════════════════════
app.get('/health', (req, res) => {
  res.json({ ok: true, app: '10X', configured: !!(SUPABASE_URL && SUPABASE_SERVICE_KEY) });
});

// ═══════════════════════════════════════════════════════════
//  PUBLIC ROUTES
// ═══════════════════════════════════════════════════════════

// Auto-generate unique account code, save, lock to device; friend gets +50 welcome bonus (referrer earns 10% on coin purchases only)
app.post('/register', async (req, res) => {
  try {
    const ip = getIP(req);
    if (!checkRate('register:' + ip, 12, 3600000)) {
      return res.json({ ok: false, msg: 'Bahut zyada accounts try kiye. Thodi der baad try karo.' });
    }
    const deviceId = cleanText(req.body.deviceId, 80);
    if (!deviceId || deviceId.length < 8) {
      return res.json({ ok: false, msg: 'Device ID invalid hai. Page reload karo.' });
    }

    // Check blocked device
    const brows = await dbQ(
      supa.from('blocked_devices').select('device_id').eq('device_id', deviceId).limit(1)
    );
    if (brows?.length) {
      await secLog('BLOCKED_DEVICE_REGISTER', { deviceId });
      return res.json({ ok: false, msg: 'Yeh device block hai.' });
    }

    // If this device already has a locked account, return it instead of creating a duplicate (prevents fake referral farming)
    const existingRows = await dbQ(
      supa.from('users').select('*').eq('device_id', deviceId).limit(1)
    );
    if (existingRows?.length) {
      const existing = dbRowToUser(existingRows[0]);
      if (existing.banned) return res.json({ ok: false, msg: 'Yeh account suspend hai.' });
      const ex = await getExtras();
      return res.json({
        ok: true,
        alreadyExists: true,
        user: {
          code: existing.code,
          name: existing.name,
          coins: existing.coins,
          referredBy: existing.referredBy,
        },
        ...ex,
      });
    }

    // Generate unique code
    let code = '';
    for (let i = 0; i < 8; i++) {
      const candidate = genCode();
      const dup = await getUser(candidate);
      if (!dup) {
        code = candidate;
        break;
      }
    }
    if (!code) return res.json({ ok: false, msg: 'Code generate nahi hua, dobara try karo.' });

    const playerName = cleanText(req.body.name, 28) || 'Player ' + code.slice(0, 4);
    const settings = await getSettings();
    const joinBonus = settings.refJoinBonus;

    // Validate referral code (optional)
    const refInput = cleanCode(req.body.refCode);
    let referrer = null;
    if (refInput && refInput !== code) {
      const found = await getUser(refInput);
      if (found && !found.banned) {
        referrer = found;
      }
    }

    const now = Date.now();
    await dbQ(
      supa.from('users').insert({
        code,
        name: playerName,
        coins: 0,
        device_id: deviceId,
        banned: false,
        referred_by: referrer ? referrer.code : null,
        ref_count: 0,
        ref_bonus_earned: 0,
        ref_comm_earned: 0,
        created_at: now,
        first_login_at: now,
        last_login_at: now,
        last_login_ip: null,
      })
    );

    let bonusAwarded = 0;
    if (referrer) {
      const { error: refErr } = await supa.from('referrals').insert({
        id: uid(),
        referrer_code: referrer.code,
        referred_code: code,
        referred_name: playerName,
        bonus_coins: joinBonus > 0 ? joinBonus : 0,
        comm_earned: 0,
        created_at: now,
      });
      if (!refErr) {
        const tasks = [
          dbQ(
            supa
              .from('users')
              .update({
                ref_count: (referrer.refCount || 0) + 1,
              })
              .eq('code', referrer.code)
          ),
        ];
        // Give Welcome Bonus (+50) to the NEW FRIEND (not referrer) to prevent fake-phone farming
        if (joinBonus > 0) {
          bonusAwarded = joinBonus;
          tasks.push(
            dbQ(
              supa
                .from('users')
                .update({
                  coins: joinBonus,
                  ref_bonus_earned: joinBonus,
                })
                .eq('code', code)
            ),
            dbQ(
              supa.from('referral_earnings').insert({
                id: uid(),
                referrer_code: code,
                from_code: referrer.code,
                from_name: referrer.name,
                type: 'join_bonus',
                base_coins: 0,
                pct: 0,
                earned_coins: joinBonus,
                coin_req_id: null,
                created_at: now,
              })
            )
          );
        }
        await Promise.all(tasks);
        await secLog('REF_WELCOME_BONUS', {
          referrer: referrer.code,
          newUser: code,
          friendBonus: bonusAwarded,
        });
      }
    }

    await secLog('USER_REGISTER', { code, referredBy: referrer ? referrer.code : null, bonusAwarded });
    const ex = await getExtras();
    return res.json({
      ok: true,
      alreadyExists: false,
      bonusAwarded,
      user: {
        code,
        name: playerName,
        coins: bonusAwarded,
        referredBy: referrer ? referrer.code : null,
      },
      ...ex,
    });
  } catch (e) {
    console.error('/register', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/login', async (req, res) => {
  try {
    const ip = getIP(req);
    const clean = cleanCode(req.body.code);
    const deviceId = cleanText(req.body.deviceId, 80);
    if (!clean) return res.json({ ok: false, msg: 'Poora code daalo (XXXX-XXXX)' });
    if (!checkRate('login:' + ip, 12, 60000)) {
      return res.json({ ok: false, msg: 'Bahut zyada attempts. 1 minute baad try karo.' });
    }
    const user = await getUser(clean);
    if (!user) {
      await secLog('LOGIN_FAIL', { code: clean });
      return res.json({ ok: false, msg: 'Galat code — apna sahi 10X code daalo.' });
    }
    if (deviceId) {
      const brows = await dbQ(
        supa.from('blocked_devices').select('device_id').eq('device_id', deviceId).limit(1)
      );
      if (brows?.length) {
        await secLog('BLOCKED_DEVICE_LOGIN', { code: clean, deviceId });
        return res.json({ ok: false, msg: 'Yeh device block hai.' });
      }
    }
    if (user.banned) {
      await secLog('BANNED_USER_LOGIN', { code: clean });
      return res.json({ ok: false, msg: 'Aapka account suspend hai.' });
    }
    if (!user.deviceId && deviceId) {
      await saveUser({
        ...user,
        deviceId,
        firstLoginAt: user.firstLoginAt || Date.now(),
        lastLoginAt: Date.now(),
        lastLoginIP: null,
      });
    } else if (user.deviceId && deviceId && user.deviceId !== deviceId) {
      await secLog('DEVICE_MISMATCH', { code: clean });
      return res.json({ ok: false, msg: 'Yeh code doosre phone par locked hai.' });
    } else {
      await dbQ(supa.from('users').update({ last_login_at: Date.now(), last_login_ip: null }).eq('code', clean));
    }
    const ex = await getExtras();
    return res.json({
      ok: true,
      user: { code: user.code, name: user.name, coins: user.coins, referredBy: user.referredBy },
      ...ex,
    });
  } catch (e) {
    console.error('/login', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/verify', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    const deviceId = cleanText(req.body.deviceId, 80);
    if (!clean) return res.json({ ok: false });
    const user = await getUser(clean);
    if (!user || user.banned) return res.json({ ok: false, msg: 'Session expire — dobara login karo' });
    if (user.deviceId && deviceId && user.deviceId !== deviceId) {
      return res.json({ ok: false, msg: 'Device mismatch — dobara login karo' });
    }
    const ex = await getExtras();
    return res.json({
      ok: true,
      user: { code: user.code, name: user.name, coins: user.coins, referredBy: user.referredBy },
      ...ex,
    });
  } catch (e) {
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/round', async (req, res) => {
  try {
    const [round, ex] = await Promise.all([getCurrentRound(), getExtras()]);
    return res.json({ ok: true, round: makeRoundInfo(round), ...ex });
  } catch (e) {
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/mybetStatus', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    if (!clean) return res.json({ ok: false });
    const [user, settings, paymentLinks, upiIds] = await Promise.all([
      getUser(clean),
      getSettings(),
      getPaymentLinks(),
      getUpiIds(),
    ]);
    if (!user || user.banned) return res.json({ ok: false, msg: 'Account inactive' });
    let round = await getCurrentRound();
    if (!round) {
      const rows = await dbQ(
        supa.from('rounds').select('*').eq('status', 'result').order('result_at', { ascending: false }).limit(1)
      );
      round = rows?.[0] ? dbRowToRound(rows[0]) : null;
    }
    const bet = round ? (round.bets || []).find((b) => b.userCode === clean) || null : null;
    const lastCoinReq = await getLastCoinReq(clean);
    return res.json({
      ok: true,
      bet,
      round: makeRoundInfo(round),
      settings,
      paymentLinks: paymentLinks.filter((p) => p.enabled),
      upiIds,
      coins: user.coins,
      refCount: user.refCount || 0,
      refEarned: (user.refBonusEarned || 0) + (user.refCommEarned || 0),
      lastCoinReq,
    });
  } catch (e) {
    console.error('/mybetStatus', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/refer/info', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    if (!clean) return res.json({ ok: false, msg: 'Login karo' });
    const [user, settings, refsR, earnR] = await Promise.all([
      getUser(clean),
      getSettings(),
      supa.from('referrals').select('*').eq('referrer_code', clean).order('created_at', { ascending: false }).limit(50),
      supa
        .from('referral_earnings')
        .select('*')
        .eq('referrer_code', clean)
        .order('created_at', { ascending: false })
        .limit(50),
    ]);
    if (!user || user.banned) return res.json({ ok: false, msg: 'User nahi mila' });
    const referrals = (refsR.data || []).map((r) => ({
      code: r.referred_code,
      name: r.referred_name,
      bonusCoins: r.bonus_coins,
      commEarned: r.comm_earned || 0,
      createdAt: r.created_at,
    }));
    const earnings = (earnR.data || []).map((e) => ({
      type: e.type,
      fromName: e.from_name,
      fromCode: e.from_code,
      baseCoins: e.base_coins,
      pct: Number(e.pct || 0),
      earnedCoins: e.earned_coins,
      createdAt: e.created_at,
    }));
    return res.json({
      ok: true,
      code: user.code,
      joinBonus: settings.refJoinBonus,
      commissionPct: settings.refCommissionPct,
      stats: {
        totalFriends: user.refCount || referrals.length,
        bonusEarned: user.refBonusEarned || 0,
        commEarned: user.refCommEarned || 0,
        totalEarned: (user.refBonusEarned || 0) + (user.refCommEarned || 0),
      },
      referrals,
      earnings,
    });
  } catch (e) {
    console.error('/refer/info', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/myhistory', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    if (!clean) return res.json({ ok: false });
    const rows = await dbQ(
      supa
        .from('rounds')
        .select('id,bets,win_num,result_at')
        .eq('status', 'result')
        .order('result_at', { ascending: false })
        .limit(100)
    );
    const history = (rows || [])
      .flatMap((row) => {
        const bet = (row.bets || []).find((b) => b.userCode === clean);
        if (!bet || bet.status === 'rejected') return [];
        return [
          {
            roundId: row.id,
            resultAt: row.result_at,
            winNum: row.win_num,
            myNumber: bet.number,
            myAmount: bet.amount,
            won: bet.won,
            winAmount: bet.winAmount || 0,
            status: bet.status,
          },
        ];
      })
      .slice(0, 50);
    return res.json({ ok: true, history });
  } catch (e) {
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/public/history', async (req, res) => {
  try {
    const rows = await dbQ(
      supa
        .from('rounds')
        .select('id,bets,win_num,result_at')
        .eq('status', 'result')
        .order('result_at', { ascending: false })
        .limit(50)
    );
    const rounds = (rows || []).map((row) => {
      const bets = Array.isArray(row.bets) ? row.bets.filter((b) => b.status !== 'rejected') : [];
      const winners = bets.filter((b) => b.won);
      const payout = winners.reduce((s, b) => s + (b.winAmount || 0), 0);
      return {
        id: row.id,
        winNum: row.win_num,
        resultAt: row.result_at,
        totalBets: bets.length,
        winnerCount: winners.length,
        payout,
      };
    });
    return res.json({ ok: true, rounds });
  } catch (e) {
    return res.json({ ok: false, rounds: [] });
  }
});

app.post('/bet', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    const { number, amount } = req.body;
    if (!clean || number === undefined || !amount) return res.json({ ok: false, msg: 'Saari details daalo' });
    const [user, round, settings] = await Promise.all([getUser(clean), getCurrentRound(), getSettings()]);
    if (!user || user.banned) return res.json({ ok: false, msg: 'Invalid code' });
    if (!round) return res.json({ ok: false, msg: 'Koi round nahi chal raha abhi' });
    if (round.status !== 'open') return res.json({ ok: false, msg: 'Betting band ho gayi' });
    const num = parseInt(number, 10);
    const amt = parseInt(amount, 10);
    if (isNaN(num) || num < 0 || num > 9) return res.json({ ok: false, msg: 'Number 0-9 ke beech chuno' });
    if (isNaN(amt) || amt < settings.minBet || amt > settings.maxBet) {
      return res.json({ ok: false, msg: `Amount ${settings.minBet}-${settings.maxBet} coins ke beech hona chahiye` });
    }
    if (user.coins < amt) {
      return res.json({ ok: false, msg: `Aapke paas sirf ${user.coins} coins hain. Pehle coins add karo.` });
    }
    const existing = (round.bets || []).find((b) => b.userCode === clean && b.status !== 'rejected');
    if (existing) return res.json({ ok: false, msg: 'Aapki bet pehle se hai is round mein' });

    // Atomic deduction guard
    const { data: updatedUser, error: uErr } = await supa
      .from('users')
      .update({ coins: user.coins - amt })
      .eq('code', clean)
      .gte('coins', amt)
      .select('coins')
      .single();
    if (uErr || !updatedUser) return res.json({ ok: false, msg: 'Coins kam hain — refresh karke try karo.' });

    const bet = {
      id: uid(),
      userCode: clean,
      userName: user.name,
      number: num,
      amount: amt,
      status: 'approved',
      placedAt: Date.now(),
      won: null,
      winAmount: null,
    };
    round.bets.push(bet);
    await saveRound(round);
    return res.json({ ok: true, bet: { id: bet.id, number: num, amount: amt, status: 'approved' }, coins: updatedUser.coins });
  } catch (e) {
    console.error('/bet', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/coins/buy', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    const { utr, amount, proofImage } = req.body;
    if (!clean || !amount) return res.json({ ok: false, msg: 'Saari details daalo' });
    const rawUtr = utr ? String(utr).replace(/\D/g, '') : '';
    const hasProofInput = typeof proofImage === 'string' && proofImage.trim().length > 0;
    if (!rawUtr && !hasProofInput) {
      return res.json({ ok: false, msg: 'Payment screenshot lagao ya 12-digit UTR daalo' });
    }
    const user = await getUser(clean);
    if (!user || user.banned) return res.json({ ok: false, msg: 'Invalid code' });
    if (!checkRate('coinbuy:' + clean, 8, 3600000)) {
      await secLog('RATE_LIMIT', { code: clean, action: 'coins/buy' });
      return res.json({ ok: false, msg: '1 ghante mein max 8 requests bhej sakte ho.' });
    }

    let cleanUTR = '';
    let proofDataUrl = null;
    let proofType = 'utr';

    if (rawUtr) {
      if (!/^\d{6,20}$/.test(rawUtr)) return res.json({ ok: false, msg: 'UTR sirf 6–20 digits hona chahiye' });
      const bUTR = await dbQ(supa.from('blocked_utrs').select('utr').eq('utr', rawUtr).limit(1));
      if (bUTR?.length) {
        await secLog('BLOCKED_UTR_ATTEMPT', { code: clean, utr: rawUtr });
        return res.json({ ok: false, msg: 'Yeh UTR permanently block hai.' });
      }
      const dupUTR = await dbQ(supa.from('coin_requests').select('id').eq('utr', rawUtr).limit(1));
      if (dupUTR?.length) {
        await secLog('DUPLICATE_UTR', { code: clean, utr: rawUtr });
        return res.json({ ok: false, msg: 'Yeh UTR pehle use ho chuka hai.' });
      }
      cleanUTR = rawUtr;
    }

    if (hasProofInput) {
      const check = validateProofImage(proofImage.trim());
      if (!check.ok) return res.json({ ok: false, msg: check.msg });
      proofDataUrl = check.dataUrl;
      proofType = cleanUTR ? 'both' : 'screenshot';
    }

    if (!cleanUTR) {
      // Unique internal ref for screenshot-only request so UNIQUE constraint stays intact
      cleanUTR = 'SS-' + Date.now() + '-' + crypto.randomBytes(2).toString('hex').toUpperCase();
    }

    const amt = parseInt(amount, 10);
    if (isNaN(amt) || amt < 10) return res.json({ ok: false, msg: 'Minimum ₹10 ka coin add karo' });
    const settings = await getSettings();
    const coinsToAdd = Math.floor(amt * settings.coinRate);
    if (coinsToAdd < 1) return res.json({ ok: false, msg: 'Invalid coin amount' });
    const todayStart = new Date();
    todayStart.setHours(0, 0, 0, 0);
    const { data: todayRows } = await supa
      .from('coin_requests')
      .select('coins')
      .eq('user_code', clean)
      .eq('status', 'approved')
      .gte('created_at', todayStart.getTime());
    const todayCoins = (todayRows || []).reduce((s, r) => s + r.coins, 0);
    if (todayCoins + coinsToAdd > settings.maxDailyCoins) {
      return res.json({ ok: false, msg: `Aaj ki daily limit ${settings.maxDailyCoins} coins hai.` });
    }
    const now = Date.now();
    await dbQ(
      supa.from('coin_requests').insert({
        id: uid(),
        user_code: clean,
        user_name: user.name,
        utr: cleanUTR,
        amount: amt,
        coins: coinsToAdd,
        status: 'pending',
        seen: false,
        ip: null,
        proof_image: proofDataUrl,
        proof_type: proofType,
        proof_expires_at: proofDataUrl ? now + PROOF_TTL_MS : null,
        proof_deleted_at: null,
        created_at: now,
      })
    );
    await secLog('COIN_REQUEST', { code: clean, utr: cleanUTR, proofType, amount: amt, coins: coinsToAdd });
    return res.json({
      ok: true,
      proofType,
      msg: proofDataUrl
        ? 'Screenshot mil gaya! Approval ke baad coins add honge (36h baad screenshot auto-delete).'
        : 'Request bhej di! Approval ke baad coins add ho jayenge.',
    });
  } catch (e) {
    console.error('/coins/buy', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/coins/seen', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    const reqId = cleanText(req.body.reqId, 60);
    if (!clean || !reqId) return res.json({ ok: false });
    await dbQ(supa.from('coin_requests').update({ seen: true }).eq('id', reqId).eq('user_code', clean));
    return res.json({ ok: true });
  } catch (e) {
    return res.json({ ok: false });
  }
});

app.post('/withdraw', async (req, res) => {
  try {
    const clean = cleanCode(req.body.code);
    const { coins, upiId } = req.body;
    if (!clean || !coins || !upiId) return res.json({ ok: false, msg: 'Saari details daalo' });
    const user = await getUser(clean);
    if (!user || user.banned) return res.json({ ok: false, msg: 'Invalid code' });
    if (!checkRate('withdraw:' + clean, 3, 3600000)) {
      return res.json({ ok: false, msg: '1 ghante mein max 3 withdraw requests bhej sakte ho.' });
    }
    const settings = await getSettings();
    const c = parseInt(coins, 10);
    if (isNaN(c) || c < settings.minWithdraw) {
      return res.json({ ok: false, msg: `Minimum ${settings.minWithdraw} coins withdraw kar sakte ho` });
    }
    if (user.coins < c) return res.json({ ok: false, msg: `Aapke paas sirf ${user.coins} coins hain` });

    // Balance provenance check (now INCLUDES Referral Join Bonuses + 5% Referral Commissions!)
    const [boughtR, withdrawnR, roundRows, refEarnR] = await Promise.all([
      supa.from('coin_requests').select('coins').eq('user_code', clean).eq('status', 'approved'),
      supa.from('withdraw_requests').select('coins').eq('user_code', clean).eq('status', 'paid'),
      supa.from('rounds').select('bets').eq('status', 'result'),
      supa.from('referral_earnings').select('earned_coins').eq('referrer_code', clean),
    ]);
    const totalBought = (boughtR.data || []).reduce((s, r) => s + r.coins, 0);
    const totalWithdrawn = (withdrawnR.data || []).reduce((s, r) => s + r.coins, 0);
    const totalRefEarned = (refEarnR.data || []).reduce((s, r) => s + (r.earned_coins || 0), 0);
    let totalWon = 0;
    (roundRows.data || []).forEach((row) => {
      (row.bets || []).forEach((b) => {
        if (b.userCode === clean && b.won) totalWon += b.winAmount || 0;
      });
    });
    const maxCan = totalBought + totalWon + totalRefEarned - totalWithdrawn;
    if (c > maxCan + 1 && user.coins < c) {
      await secLog('WITHDRAW_FRAUD_ATTEMPT', { code: clean, attempted: c, maxAllowed: maxCan });
      return res.json({ ok: false, msg: 'Invalid withdraw amount.' });
    }
    const cleanUpi = cleanText(upiId, 80);
    if (!cleanUpi || !cleanUpi.includes('@')) return res.json({ ok: false, msg: 'Sahi UPI ID daalo (jaise name@upi)' });

    // Atomic deduction
    const { data: updatedUser, error: uErr } = await supa
      .from('users')
      .update({ coins: user.coins - c })
      .eq('code', clean)
      .gte('coins', c)
      .select('coins')
      .single();
    if (uErr || !updatedUser) return res.json({ ok: false, msg: 'Coins kam hain — refresh karke try karo.' });

    await dbQ(
      supa.from('withdraw_requests').insert({
        id: uid(),
        user_code: clean,
        user_name: user.name,
        coins: c,
        upi_id: cleanUpi,
        status: 'pending',
        ip: null,
        created_at: Date.now(),
      })
    );
    await secLog('WITHDRAW_REQUEST', { code: clean, coins: c, upiId: cleanUpi });
    return res.json({ ok: true, msg: `${c} coins withdraw request bhej di!`, coins: updatedUser.coins });
  } catch (e) {
    console.error('/withdraw', e.message);
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/winners/today', async (req, res) => {
  try {
    const todayStart = new Date();
    todayStart.setHours(0, 0, 0, 0);
    const rows = await dbQ(
      supa.from('rounds').select('id,bets,result_at,win_num').eq('status', 'result').gte('result_at', todayStart.getTime())
    );
    const winners = [];
    const losers = [];
    (rows || []).forEach((row) => {
      (row.bets || []).forEach((b) => {
        if (b.status === 'rejected') return;
        const e = {
          name: b.userName || 'Player',
          number: b.number,
          amount: b.amount,
          won: b.won,
          winAmount: b.winAmount || 0,
          roundId: row.id,
          resultAt: row.result_at,
          winNum: row.win_num,
        };
        if (b.won) winners.push(e);
        else losers.push(e);
      });
    });
    return res.json({ ok: true, winners, losers, totalRounds: (rows || []).length });
  } catch (e) {
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/paylinks', async (req, res) => {
  try {
    const [links, upiIds] = await Promise.all([getPaymentLinks(), getUpiIds()]);
    return res.json({ ok: true, links: links.filter((p) => p.enabled), upiIds });
  } catch (e) {
    return res.json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

// ═══════════════════════════════════════════════════════════
//  ADMIN ROUTES (protected by ADMIN_PASS)
// ═══════════════════════════════════════════════════════════

app.get('/admin/data', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false, msg: 'Invalid admin password' });
    const [round, settings, am, paymentLinks, upiIds] = await Promise.all([
      getCurrentRound(),
      getSettings(),
      getAutoMode(),
      getPaymentLinks(),
      getUpiIds(),
    ]);
    const [usersR, pendingC, pendingW, totalU, totalR, totalRef] = await Promise.all([
      supa.from('users').select('*').order('created_at', { ascending: false }).limit(500),
      supa.from('coin_requests').select('*', { count: 'exact', head: true }).eq('status', 'pending'),
      supa.from('withdraw_requests').select('*', { count: 'exact', head: true }).eq('status', 'pending'),
      supa.from('users').select('*', { count: 'exact', head: true }),
      supa.from('rounds').select('*', { count: 'exact', head: true }).eq('status', 'result'),
      supa.from('referrals').select('*', { count: 'exact', head: true }),
    ]);
    const users = (usersR.data || []).map(dbRowToUser);
    let numStats = null;
    if (round?.bets?.length) {
      numStats = {};
      for (let i = 0; i <= 9; i++) numStats[i] = { count: 0, total: 0, bets: [] };
      round.bets
        .filter((b) => b.status === 'approved')
        .forEach((b) => {
          numStats[b.number].count++;
          numStats[b.number].total += b.amount;
          numStats[b.number].bets.push({ name: b.userName, code: b.userCode, amount: b.amount });
        });
    }
    const ri = round ? { ...makeRoundInfo(round), bets: round.bets } : null;
    return res.json({
      ok: true,
      users,
      round: ri,
      numStats,
      settings,
      paymentLinks,
      upiAvailable: upiIds.length > 0,
      pendingCoins: pendingC.count || 0,
      pendingWithdraw: pendingW.count || 0,
      autoMode: am,
      stats: {
        totalUsers: totalU.count || 0,
        totalRounds: totalR.count || 0,
        totalReferrals: totalRef.count || 0,
        currentBets: round ? (round.bets || []).filter((b) => b.status === 'approved').length : 0,
        currentAmount: round
          ? (round.bets || []).filter((b) => b.status === 'approved').reduce((s, b) => s + b.amount, 0)
          : 0,
      },
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/referrals', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const [refsR, earnR] = await Promise.all([
      supa.from('referrals').select('*').order('created_at', { ascending: false }).limit(100),
      supa.from('referral_earnings').select('*').order('created_at', { ascending: false }).limit(100),
    ]);
    const referrals = (refsR.data || []).map((r) => ({
      referrerCode: r.referrer_code,
      referredCode: r.referred_code,
      referredName: r.referred_name,
      bonusCoins: r.bonus_coins,
      commEarned: r.comm_earned || 0,
      createdAt: r.created_at,
    }));
    const earnings = (earnR.data || []).map((e) => ({
      referrerCode: e.referrer_code,
      fromCode: e.from_code,
      fromName: e.from_name,
      type: e.type,
      baseCoins: e.base_coins,
      pct: Number(e.pct || 0),
      earnedCoins: e.earned_coins,
      createdAt: e.created_at,
    }));
    const totalBonusPaid = earnings
      .filter((e) => e.type === 'join_bonus')
      .reduce((s, e) => s + (e.earnedCoins || 0), 0);
    const totalCommPaid = earnings
      .filter((e) => e.type === 'commission')
      .reduce((s, e) => s + (e.earnedCoins || 0), 0);
    return res.json({
      ok: true,
      summary: { totalReferrals: referrals.length, totalBonusPaid, totalCommPaid },
      referrals,
      earnings,
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/round/start', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    if (await getCurrentRound()) return res.json({ ok: false, msg: 'Pehle current round finish karo' });
    const allowed = [1, 3, 5, 10, 20, 30, 40, 60];
    const parsedDur = parseInt(req.body.betDuration, 10);
    const betDuration = allowed.includes(parsedDur) ? parsedDur : 40;
    const now = Date.now();
    const round = {
      id: uid(),
      status: 'open',
      betDuration,
      betEndsAt: now + betDuration * 60000,
      startedAt: now,
      closedAt: null,
      resultAt: null,
      winNum: null,
      autoResult: false,
      autoStarted: false,
      bets: [],
    };
    await saveRound(round);
    await setCurrentRoundId(round.id);
    await secLog('ROUND_START', { id: round.id, betDuration });
    return res.json({ ok: true, round });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/round/close', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const round = await getCurrentRound();
    if (!round || round.status !== 'open') return res.json({ ok: false, msg: 'Koi open round nahi' });
    round.status = 'closed';
    round.closedAt = Date.now();
    await saveRound(round);
    await secLog('ROUND_CLOSE', { id: round.id });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/round/result', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const num = parseInt(req.body.winNum, 10);
    if (isNaN(num) || num < 0 || num > 9) return res.json({ ok: false, msg: '0-9 mein se number daalo' });
    const round = await getCurrentRound();
    if (!round || round.status === 'result') return res.json({ ok: false, msg: 'Round result ke liye ready nahi' });
    const winners = await settleRound(round, num, false);
    await secLog('ROUND_RESULT', { winNum: num, winners: winners.length });
    return res.json({ ok: true, winNum: num, winners });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/round/auto-result', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const round = await getCurrentRound();
    if (!round) return res.json({ ok: false, msg: 'Koi active round nahi' });
    if (round.status === 'result') return res.json({ ok: false, msg: 'Result pehle se aa gaya' });
    const bets = (round.bets || []).filter((b) => b.status === 'approved');
    const totals = {};
    for (let i = 0; i <= 9; i++) totals[i] = 0;
    bets.forEach((b) => {
      totals[b.number] += b.amount;
    });
    const winNum = parseInt(Object.entries(totals).sort((a, b) => a[1] - b[1])[0][0], 10);
    const winners = await settleRound(round, winNum, true);
    await secLog('MANUAL_AUTO_RESULT', { winNum, totals, winners: winners.length });
    return res.json({
      ok: true,
      winNum,
      winners,
      totals,
      msg: `Smart result: ${winNum} (lowest coins: ${totals[winNum]})`,
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/coins', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    await cleanupExpiredScreenshots(false);
    // Do NOT transfer heavy base64 proof_image inside the list response
    const rows = await dbQ(
      supa
        .from('coin_requests')
        .select('id,user_code,user_name,utr,amount,coins,status,seen,ip,proof_type,proof_expires_at,proof_deleted_at,created_at,processed_at')
        .order('created_at', { ascending: false })
        .limit(200)
    );
    const { data: activeProofRows } = await supa
      .from('coin_requests')
      .select('id')
      .not('proof_image', 'is', null);
    const activeSet = new Set((activeProofRows || []).map((p) => p.id));
    return res.json({
      ok: true,
      proofStats: { activeCount: activeSet.size, retentionHours: 36 },
      requests: (rows || []).map((r) => ({
        id: r.id,
        userCode: r.user_code,
        userName: r.user_name,
        utr: r.utr,
        isInternalUtr: typeof r.utr === 'string' && r.utr.startsWith('SS-'),
        amount: r.amount,
        coins: r.coins,
        status: r.status,
        seen: r.seen,
        ip: r.ip || null,
        proofType: r.proof_type || (activeSet.has(r.id) ? 'screenshot' : 'utr'),
        hasProof: activeSet.has(r.id),
        proofExpiresAt: r.proof_expires_at || null,
        proofDeletedAt: r.proof_deleted_at || null,
        createdAt: r.created_at,
        processedAt: r.processed_at,
      })),
    });
  } catch (e) {
    console.error('/admin/coins', e.message);
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

// Fetch a single payment screenshot on-demand (admin only, auto-cleans expired first)
app.get('/admin/coins/proof/:id', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    await cleanupExpiredScreenshots(false);
    const reqId = cleanText(req.params.id, 60);
    if (!reqId) return res.json({ ok: false, msg: 'ID missing' });
    const row = (
      await dbQ(
        supa
          .from('coin_requests')
          .select('id,user_code,user_name,utr,amount,coins,status,proof_image,proof_type,proof_expires_at,proof_deleted_at,created_at')
          .eq('id', reqId)
          .limit(1)
      )
    )?.[0];
    if (!row) return res.json({ ok: false, msg: 'Request nahi mili' });
    if (!row.proof_image) {
      return res.json({
        ok: false,
        expired: !!row.proof_deleted_at || (!!row.proof_expires_at && row.proof_expires_at <= Date.now()),
        msg: 'Screenshot 36 ghante poore hone par database se auto-delete ho chuka hai.',
      });
    }
    return res.json({
      ok: true,
      id: row.id,
      userCode: row.user_code,
      userName: row.user_name,
      utr: row.utr,
      isInternalUtr: typeof row.utr === 'string' && row.utr.startsWith('SS-'),
      amount: row.amount,
      coins: row.coins,
      status: row.status,
      proofImage: row.proof_image,
      proofType: row.proof_type,
      proofExpiresAt: row.proof_expires_at,
      createdAt: row.created_at,
    });
  } catch (e) {
    console.error('/admin/coins/proof', e.message);
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

// Manual trigger for Admin "Clean Expired" button
app.post('/admin/coins/cleanup-proofs', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const deleted = await cleanupExpiredScreenshots(true);
    const { data: activeProofRows } = await supa
      .from('coin_requests')
      .select('id')
      .not('proof_image', 'is', null);
    return res.json({ ok: true, deleted, activeCount: activeProofRows?.length || 0 });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

// Approve coin request + credit 5% referral commission to referrer (from platform, no deduction from friend!)
app.post('/admin/coins/approve', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const reqId = cleanText(req.body.reqId, 60);
    if (!reqId) return res.json({ ok: false, msg: 'Request ID missing' });

    // Atomic transition from pending -> approved prevents double credit
    const { data: claimed, error: cErr } = await supa
      .from('coin_requests')
      .update({ status: 'approved', processed_at: Date.now() })
      .eq('id', reqId)
      .eq('status', 'pending')
      .select('*')
      .single();
    if (cErr || !claimed) return res.json({ ok: false, msg: 'Request already processed ya nahi mili' });

    const user = await getUser(claimed.user_code);
    if (!user) return res.json({ ok: false, msg: 'User nahi mila' });

    const newCoins = (user.coins || 0) + claimed.coins;
    await updateUserCoins(user.code, newCoins);

    // 10% Referral Commission on every coin purchase (paid by platform!)
    let commCoins = 0;
    if (user.referredBy) {
      const settings = await getSettings();
      const pct = settings.refCommissionPct || 0;
      if (pct > 0) {
        commCoins = Math.floor((claimed.coins * pct) / 100);
        if (commCoins > 0) {
          const referrer = await getUser(user.referredBy);
          if (referrer && !referrer.banned) {
            const { error: eErr } = await supa.from('referral_earnings').insert({
              id: uid(),
              referrer_code: referrer.code,
              from_code: user.code,
              from_name: user.name,
              type: 'commission',
              base_coins: claimed.coins,
              pct,
              earned_coins: commCoins,
              coin_req_id: claimed.id,
              created_at: Date.now(),
            });
            if (!eErr) {
              await dbQ(
                supa
                  .from('users')
                  .update({
                    coins: (referrer.coins || 0) + commCoins,
                    ref_comm_earned: (referrer.refCommEarned || 0) + commCoins,
                  })
                  .eq('code', referrer.code)
              );
              const { data: refRow } = await supa
                .from('referrals')
                .select('id,comm_earned')
                .eq('referred_code', user.code)
                .limit(1);
              if (refRow?.[0]) {
                await supa
                  .from('referrals')
                  .update({ comm_earned: (refRow[0].comm_earned || 0) + commCoins })
                  .eq('id', refRow[0].id);
              }
              await secLog('REF_COMMISSION', {
                referrer: referrer.code,
                from: user.code,
                baseCoins: claimed.coins,
                pct,
                commCoins,
              });
            }
          }
        }
      }
    }

    await secLog('COIN_APPROVED', { code: user.code, utr: claimed.utr, coins: claimed.coins, commCoins });
    return res.json({ ok: true, coins: newCoins, commCoins });
  } catch (e) {
    console.error('/admin/coins/approve', e.message);
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/coins/reject', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const reqId = cleanText(req.body.reqId, 60);
    const blockUTR = !!req.body.blockUTR;
    const row = (await dbQ(supa.from('coin_requests').select('*').eq('id', reqId).limit(1)))?.[0];
    if (!row) return res.json({ ok: false, msg: 'Request nahi mili' });
    await dbQ(supa.from('coin_requests').update({ status: 'rejected', processed_at: Date.now() }).eq('id', reqId));
    if (blockUTR && row.utr && !String(row.utr).startsWith('SS-')) await supa.from('blocked_utrs').upsert({ utr: row.utr }, { onConflict: 'utr' });
    await secLog('COIN_REJECTED', { code: row.user_code, utr: row.utr, blocked: blockUTR });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/withdraw', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const rows = await dbQ(supa.from('withdraw_requests').select('*').order('created_at', { ascending: false }).limit(200));
    return res.json({
      ok: true,
      requests: (rows || []).map((r) => ({
        id: r.id,
        userCode: r.user_code,
        userName: r.user_name,
        coins: r.coins,
        upiId: r.upi_id,
        status: r.status,
        createdAt: r.created_at,
        paidAt: r.paid_at,
      })),
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/withdraw/done', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const reqId = cleanText(req.body.reqId, 60);
    const { data: claimed } = await supa
      .from('withdraw_requests')
      .update({ status: 'paid', paid_at: Date.now() })
      .eq('id', reqId)
      .eq('status', 'pending')
      .select('*')
      .single();
    if (!claimed) return res.json({ ok: false, msg: 'Request already processed ya nahi mili' });
    await secLog('WITHDRAW_PAID', { code: claimed.user_code, coins: claimed.coins, upiId: claimed.upi_id });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/withdraw/reject', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const reqId = cleanText(req.body.reqId, 60);
    const { data: claimed } = await supa
      .from('withdraw_requests')
      .update({ status: 'rejected', processed_at: Date.now() })
      .eq('id', reqId)
      .eq('status', 'pending')
      .select('*')
      .single();
    if (!claimed) return res.json({ ok: false, msg: 'Request already processed ya nahi mili' });
    await addCoinsToUser(claimed.user_code, claimed.coins);
    await secLog('WITHDRAW_REJECTED', { code: claimed.user_code, coins: claimed.coins });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/user', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = genCode();
    const name = cleanText(req.body.name, 28) || 'Player';
    await dbQ(
      supa.from('users').insert({
        code,
        name,
        coins: 0,
        banned: false,
        ref_count: 0,
        ref_bonus_earned: 0,
        ref_comm_earned: 0,
        created_at: Date.now(),
      })
    );
    return res.json({ ok: true, code, name });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.delete('/admin/user/:code', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = cleanCode(req.params.code);
    if (!code) return res.json({ ok: false, msg: 'Invalid code' });
    await dbQ(supa.from('users').delete().eq('code', code));
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/user/resetdevice', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = cleanCode(req.body.code);
    if (!code) return res.json({ ok: false, msg: 'Invalid code' });
    await dbQ(supa.from('users').update({ device_id: null }).eq('code', code));
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/user/coins', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = cleanCode(req.body.code);
    const c = Math.max(0, parseInt(req.body.coins, 10) || 0);
    if (!code || !(await getUser(code))) return res.json({ ok: false, msg: 'User nahi mila' });
    await updateUserCoins(code, c);
    return res.json({ ok: true, coins: c });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/user/ban', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = cleanCode(req.body.code);
    const blockDevice = !!req.body.blockDevice;
    const user = code ? await getUser(code) : null;
    if (!user) return res.json({ ok: false, msg: 'User nahi mila' });
    await dbQ(supa.from('users').update({ banned: true, banned_at: Date.now() }).eq('code', code));
    if (blockDevice && user.deviceId) {
      await supa.from('blocked_devices').upsert({ device_id: user.deviceId }, { onConflict: 'device_id' });
    }
    await secLog('USER_BANNED', { code, blockDevice });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/user/unban', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = cleanCode(req.body.code);
    if (!code) return res.json({ ok: false });
    await dbQ(supa.from('users').update({ banned: false, banned_at: null }).eq('code', code));
    await secLog('USER_UNBANNED', { code });
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/user/:code', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const code = cleanCode(req.params.code);
    if (!code) return res.json({ ok: false, msg: 'Invalid code' });
    const user = await getUser(code);
    if (!user) return res.json({ ok: false, msg: 'User nahi mila' });

    const [coinR, wdR, roundR, refR, secR] = await Promise.all([
      supa.from('coin_requests').select('*').eq('user_code', code).order('created_at', { ascending: false }),
      supa.from('withdraw_requests').select('*').eq('user_code', code).order('created_at', { ascending: false }),
      supa.from('rounds').select('bets,win_num,result_at,id').eq('status', 'result'),
      supa.from('referrals').select('*').eq('referrer_code', code).order('created_at', { ascending: false }),
      supa.from('security_log').select('type,data,at').order('at', { ascending: false }).limit(200),
    ]);

    const coinH = (coinR.data || []).map((r) => ({
      id: r.id,
      utr: r.utr,
      amount: r.amount,
      coins: r.coins,
      status: r.status,
      createdAt: r.created_at,
      processedAt: r.processed_at,
    }));
    const wdH = (wdR.data || []).map((r) => ({
      id: r.id,
      coins: r.coins,
      upiId: r.upi_id,
      status: r.status,
      createdAt: r.created_at,
      paidAt: r.paid_at,
    }));
    const totalBought = coinH.filter((r) => r.status === 'approved').reduce((s, r) => s + r.coins, 0);
    const totalSpent = coinH.filter((r) => r.status === 'approved').reduce((s, r) => s + r.amount, 0);
    const totalWithdrawn = wdH.filter((r) => r.status === 'paid').reduce((s, r) => s + r.coins, 0);
    let totalWon = 0;
    let totalLost = 0;
    let wins = 0;
    let losses = 0;
    let totalBet = 0;
    const betH = [];
    (roundR.data || []).forEach((row) => {
      const bet = (row.bets || []).find((b) => b.userCode === code);
      if (!bet || bet.status === 'rejected') return;
      totalBet += bet.amount;
      if (bet.won) {
        totalWon += bet.winAmount || 0;
        wins++;
      } else if (bet.won === false) {
        totalLost += bet.amount;
        losses++;
      }
      betH.push({ ...bet, roundWinNum: row.win_num, resultAt: row.result_at, roundId: row.id });
    });

    const flagTypes = ['DUPLICATE_UTR', 'BLOCKED_UTR_ATTEMPT', 'WITHDRAW_FRAUD_ATTEMPT', 'DEVICE_MISMATCH'];
    const fraudLogs = (secR.data || []).filter((r) => {
      if (!flagTypes.includes(r.type)) return false;
      const d = r.data || {};
      return d.code === code || d.referrer === code || d.from === code;
    });

    let riskScore = 0;
    const riskReasons = [];
    if (coinH.filter((r) => r.status === 'rejected').length > 2) {
      riskScore += 30;
      riskReasons.push('Multiple rejected coin requests');
    }
    if (coinH.filter((r) => r.status === 'pending').length > 3) {
      riskScore += 20;
      riskReasons.push('Many pending coin requests');
    }
    if (totalBought > 0 && totalWithdrawn / (totalBought + (user.refBonusEarned || 0) + (user.refCommEarned || 0)) > 2) {
      riskScore += 40;
      riskReasons.push('Withdraw >> Added/Earned');
    }
    if (fraudLogs.length > 0) {
      riskScore += fraudLogs.length * 25;
      riskReasons.push(`${fraudLogs.length} security flags`);
    }

    return res.json({
      ok: true,
      user: {
        code: user.code,
        name: user.name,
        coins: user.coins,
        banned: user.banned,
        deviceId: user.deviceId,
        referredBy: user.referredBy,
        refCount: user.refCount || 0,
        refBonusEarned: user.refBonusEarned || 0,
        refCommEarned: user.refCommEarned || 0,
        createdAt: user.createdAt,
        firstLoginAt: user.firstLoginAt,
        lastLoginAt: user.lastLoginAt,
      },
      coins: {
        current: user.coins,
        totalBought,
        totalSpentReal: totalSpent,
        totalWithdrawn,
        totalBetCoins: totalBet,
        totalWonCoins: totalWon,
        totalLostCoins: totalLost,
        pendingCoinReqs: coinH.filter((r) => r.status === 'pending').length,
        rejectedCoinReqs: coinH.filter((r) => r.status === 'rejected').length,
        pendingWd: wdH.filter((r) => r.status === 'pending').length,
        rejectedWd: wdH.filter((r) => r.status === 'rejected').length,
      },
      bets: { total: wins + losses, wins, losses },
      referrals: (refR.data || []).map((r) => ({
        code: r.referred_code,
        name: r.referred_name,
        bonusCoins: r.bonus_coins,
        commEarned: r.comm_earned || 0,
        createdAt: r.created_at,
      })),
      coinHistory: coinH.slice(0, 20),
      withdrawHistory: wdH.slice(0, 20),
      betHistory: betH.slice(-20).reverse(),
      securityFlags: fraudLogs.slice(0, 20),
      risk: { score: Math.min(riskScore, 100), reasons: riskReasons },
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/search', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const q = cleanText(req.query.q, 40).replace(/[,()%]/g, '');
    if (!q) return res.json({ ok: true, results: [] });
    const rows = await dbQ(
      supa
        .from('users')
        .select('code,name,coins,device_id,banned,last_login_at,ref_count')
        .or(`code.ilike.%${q}%,name.ilike.%${q}%`)
        .limit(20)
    );
    return res.json({
      ok: true,
      results: (rows || []).map((r) => ({
        code: r.code,
        name: r.name,
        coins: r.coins,
        banned: r.banned,
        deviceId: r.device_id,
        refCount: r.ref_count || 0,
        lastLoginAt: r.last_login_at,
      })),
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/settings', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const {
      minBet,
      maxBet,
      multiplier,
      tgLink,
      helpLink,
      minWithdraw,
      coinRate,
      maxDailyCoins,
      refJoinBonus,
      refCommissionPct,
    } = req.body;
    const upd = [];
    if (minBet !== undefined && minBet !== '') upd.push({ key: 'minBet', value: String(Math.max(1, parseInt(minBet, 10) || 10)) });
    if (maxBet !== undefined && maxBet !== '') upd.push({ key: 'maxBet', value: String(Math.max(10, parseInt(maxBet, 10) || 5000)) });
    if (multiplier !== undefined && multiplier !== '') upd.push({ key: 'multiplier', value: String(Math.max(1, parseInt(multiplier, 10) || 9)) });
    if (tgLink !== undefined) {
      const link = cleanText(tgLink, 200);
      if (!link || /^https?:\/\//i.test(link)) upd.push({ key: 'tgLink', value: link });
    }
    if (helpLink !== undefined) {
      const hlink = cleanText(helpLink, 200);
      if (!hlink || /^https?:\/\//i.test(hlink)) upd.push({ key: 'helpLink', value: hlink });
    }
    if (minWithdraw !== undefined && minWithdraw !== '') upd.push({ key: 'minWithdraw', value: String(Math.max(1, parseInt(minWithdraw, 10) || 300)) });
    if (coinRate !== undefined && coinRate !== '') upd.push({ key: 'coinRate', value: String(Math.max(0.01, parseFloat(coinRate) || 1)) });
    if (maxDailyCoins !== undefined && maxDailyCoins !== '') upd.push({ key: 'maxDailyCoins', value: String(Math.max(100, parseInt(maxDailyCoins, 10) || 50000)) });
    if (refJoinBonus !== undefined && refJoinBonus !== '') upd.push({ key: 'refJoinBonus', value: String(Math.max(0, parseInt(refJoinBonus, 10) || 0)) });
    if (refCommissionPct !== undefined && refCommissionPct !== '') upd.push({ key: 'refCommissionPct', value: String(Math.min(50, Math.max(0, parseFloat(refCommissionPct) || 0))) });
    if (upd.length) await saveSettings(upd);
    return res.json({ ok: true, settings: await getSettings() });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/history', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const rows = await dbQ(supa.from('rounds').select('*').eq('status', 'result').order('result_at', { ascending: false }).limit(100));
    return res.json({ ok: true, history: (rows || []).map(dbRowToRound) });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.delete('/admin/history/:roundId', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const rid = cleanText(req.params.roundId, 60);
    const { error } = await supa.from('rounds').delete().eq('id', rid).eq('status', 'result');
    return res.json({ ok: !error });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.delete('/admin/history', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    await dbQ(supa.from('rounds').delete().eq('status', 'result'));
    return res.json({ ok: true });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/automode', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const am = await getAutoMode();
    const { enabled, betDuration, gapBetweenRounds } = req.body;
    if (enabled !== undefined) am.enabled = !!enabled;
    if (betDuration !== undefined) {
      const allowed = [1, 3, 5, 10, 20, 30, 40, 60];
      const d = parseInt(betDuration, 10);
      am.betDuration = allowed.includes(d) ? d : 40;
    }
    if (gapBetweenRounds !== undefined) {
      const g = parseInt(gapBetweenRounds, 10);
      am.gapBetweenRounds = g >= 1 && g <= 30 ? g : 2;
    }
    await saveAutoMode(am);
    await secLog('AUTO_MODE_CHANGED', { enabled: am.enabled, betDuration: am.betDuration, gap: am.gapBetweenRounds });
    return res.json({ ok: true, autoMode: am });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/automode', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    return res.json({ ok: true, autoMode: await getAutoMode() });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/paylinks', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const [links, upiIds] = await Promise.all([getPaymentLinks(), dbQ(supa.from('upi_ids').select('*'))]);
    return res.json({
      ok: true,
      paymentLinks: links,
      upiIds: (upiIds || []).map((r) => ({ id: r.id, upiId: r.upi_id, label: r.label, enabled: r.enabled })),
      upiAvailable: (upiIds || []).filter((u) => u.enabled).length > 0,
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/paylinks', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const { paymentLinks } = req.body;
    if (!Array.isArray(paymentLinks)) return res.json({ ok: false, msg: 'paymentLinks array chahiye' });
    await dbQ(supa.from('payment_links').delete().neq('id', '__none__'));
    if (paymentLinks.length) {
      await dbQ(
        supa.from('payment_links').insert(
          paymentLinks.map((pl, i) => ({
            id: cleanText(pl.id || 'p_' + i, 40),
            label: cleanText(pl.label || '₹' + pl.amount, 20),
            amount: Math.max(1, parseInt(pl.amount, 10) || 10),
            enabled: pl.enabled !== false,
            sort_order: i,
          }))
        )
      );
    }
    cDel('paylinks');
    return res.json({ ok: true, paymentLinks: await getPaymentLinks() });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/upiids', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const rows = await dbQ(supa.from('upi_ids').select('*'));
    return res.json({
      ok: true,
      upiIds: (rows || []).map((r) => ({ id: r.id, upiId: r.upi_id, label: r.label, enabled: r.enabled })),
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.post('/admin/upiids', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const { upiIds } = req.body;
    if (!Array.isArray(upiIds)) return res.json({ ok: false, msg: 'upiIds array chahiye' });
    await dbQ(supa.from('upi_ids').delete().neq('id', '__none__'));
    const valid = upiIds
      .map((u, i) => ({
        id: cleanText(u.id || 'upi_' + Date.now() + '_' + i, 40),
        upi_id: cleanText(u.upiId, 80).toLowerCase(),
        label: cleanText(u.label || u.upiId, 40),
        enabled: u.enabled !== false,
      }))
      .filter((u) => u.upi_id && u.upi_id.includes('@'));
    if (valid.length) await dbQ(supa.from('upi_ids').insert(valid));
    cDel('upiIds');
    await secLog('UPIIDS_UPDATED', { count: valid.length });
    return res.json({
      ok: true,
      upiIds: valid.map((r) => ({ id: r.id, upiId: r.upi_id, label: r.label, enabled: r.enabled })),
    });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.get('/admin/seclog', async (req, res) => {
  try {
    if (!auth(req)) return res.status(401).json({ ok: false });
    const rows = await dbQ(supa.from('security_log').select('type,data,at').order('at', { ascending: false }).limit(200));
    return res.json({ ok: true, log: rows || [] });
  } catch (e) {
    return res.status(500).json({ ok: false, msg: 'Kuch dikkat aa gayi — dobara try karo' });
  }
});

app.listen(PORT, '0.0.0.0', () => {
  console.log(`✅ 10X Server v6 | Port:${PORT} | AdminPass:${ADMIN_PASS ? 'SET' : 'MISSING'}`);
});
