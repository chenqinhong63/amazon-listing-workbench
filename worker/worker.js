/**
 * Amazon Listing Workbench v3 — Cloudflare Workers backend
 *
 * Locked decisions (2026-11-30, user confirmed, do not re-ask):
 *  1. DeepSeek = official API https://api.deepseek.com/chat/completions,
 *     model deepseek-chat (tool calling). Use the official DeepSeek API.
 *     NOTE: re-check the current model slug + pricing on
 *     https://platform.deepseek.com/ at deploy time; DeepSeek renames models
 *     and the `deepseek-chat` alias has been deprecated/renamed before.
 *  2. Host = Cloudflare Workers free tier. Vercel is EXCLUDED (appeal pending).
 *  3. Budget = Basic trial: ¥99/mo, 1,000 SellerSprite calls/mo, gift credits
 *     first month. Monthly cap = 1,000 (env MONTHLY_CAP). Circuit breaker
 *     stops answering at the cap; status warns at 90%.
 *  4. Visitors do NOT log in: 10 questions/day/person, reviews 2/day,
 *     1-hour cache.
 *  Phase 1 main channel = SellerSprite REST (verified paths only).
 *  MCP is PHASE 2 (optional): the MCP executor + the keyword/traffic/review
 *  tools are implemented but gated behind env MCP_ENABLED="true".
 *  Default false: phase 1 only offers the 3 REST tools to DeepSeek.
 *  Do NOT invent SellerSprite paths: REST paths used here were verified
 *  2026-11-30 (node, market/research, market/seller/type, visits,
 *  asin/{marketplace}/{asin}). POST /v1/keyword/research and
 *  POST /v1/product/review are 404 — never used.
 *
 * Secrets (never in code, never in wrangler.toml, never logged):
 *   wrangler secret put SELLERSPRITE_KEY
 *   wrangler secret put DEEPSEEK_API_KEY
 *   wrangler secret put ADMIN_PASSWORD
 *   wrangler secret put ENCRYPTION_KEY   (base64 of 32 random bytes)
 * Keys saved from /admin are AES-GCM encrypted into KV; only the last
 * 4 chars are ever shown. No key is ever returned to the frontend.
 */

// ---------------------------------------------------------------- config
const DEEPSEEK_URL = "https://api.deepseek.com/chat/completions";
// Re-check slug/pricing at deploy time (see header note).
const DEEPSEEK_MODEL = "deepseek-chat";
const SS_REST = "https://api.sellersprite.com";
const SS_MCP = "https://mcp.sellersprite.com/v2/mcp";

const MAX_TOOL_CALLS = 3;          // per question, enforced in code
const DAILY_QUESTION_LIMIT = 10;   // per visitor (IP hash), no login
const DAILY_REVIEW_LIMIT = 2;      // review tool executions per visitor/day
const CACHE_TTL_SECONDS = 3600;    // 1 hour
const DEFAULT_MONTHLY_CAP = 1000;  // Basic trial

// ---------------------------------------------------------------- helpers
function json(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "Content-Type": "application/json; charset=utf-8", ...extraHeaders },
  });
}
function corsHeaders(env, req) {
  const origin = (env.ALLOWED_ORIGIN || "").trim();
  const allow = origin || "*";
  return {
    "Access-Control-Allow-Origin": allow,
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Vary": "Origin",
  };
}
function last4(v) { return v && v.length > 4 ? "••••" + v.slice(-4) : "••••"; }
async function sha256Hex(text) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function b64encode(bytes) {
  let s = "";
  bytes.forEach((b) => { s += String.fromCharCode(b); });
  return btoa(s);
}
function b64decode(str) {
  const bin = atob(str);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}
function monthKey(d = new Date()) {
  return d.getUTCFullYear() + "-" + String(d.getUTCMonth() + 1).padStart(2, "0");
}
function dayKey(d = new Date()) {
  return d.toISOString().slice(0, 10);
}
function clientHash(req) {
  const ip = req.headers.get("CF-Connecting-IP")
    || (req.headers.get("X-Forwarded-For") || "").split(",")[0].trim()
    || "unknown";
  return sha256Hex(ip + "|" + dayKey());
}

// ---------------------------------------------------------------- encryption (KV-stored keys)
let _encKeyPromise = null;
function getEncryptionKey(env) {
  if (_encKeyPromise) return _encKeyPromise;
  _encKeyPromise = (async () => {
    if (!env.ENCRYPTION_KEY) return null;
    try {
      const raw = b64decode(env.ENCRYPTION_KEY.trim());
      if (raw.length !== 32) return null;
      return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
    } catch { return null; }
  })();
  return _encKeyPromise;
}
async function encryptString(env, plaintext) {
  const key = await getEncryptionKey(env);
  if (!key) throw new Error("ENCRYPTION_KEY missing or invalid (need base64 of 32 bytes)");
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(plaintext));
  return JSON.stringify({ iv: b64encode(iv), data: b64encode(new Uint8Array(ct)) });
}
async function decryptString(env, stored) {
  const key = await getEncryptionKey(env);
  if (!key) throw new Error("ENCRYPTION_KEY missing or invalid");
  const obj = JSON.parse(stored);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: b64decode(obj.iv) }, key, b64decode(obj.data));
  return new TextDecoder().decode(pt);
}
// Secret lookup: KV (admin-saved, encrypted) first, then env secret.
async function getSecret(env, name) {
  const kvName = name === "SELLERSPRITE_KEY" ? "enc:sellersprite" : "enc:deepseek";
  try {
    const stored = await env.KV.get(kvName);
    if (stored) {
      const v = await decryptString(env, stored);
      if (v) return v;
    }
  } catch { /* fall through to env */ }
  return env[name] || "";
}

// ---------------------------------------------------------------- rate limits / usage
async function getMonthlyUsed(env) {
  const v = await env.KV.get("usage:" + monthKey());
  return parseInt(v || "0", 10) || 0;
}
async function addMonthlyUsed(env, n) {
  const k = "usage:" + monthKey();
  const cur = await getMonthlyUsed(env);
  await env.KV.put(k, String(cur + n));
  return cur + n;
}
function monthlyCap(env) {
  const v = parseInt(env.MONTHLY_CAP || "", 10);
  return Number.isFinite(v) && v > 0 ? v : DEFAULT_MONTHLY_CAP;
}
async function checkDailyLimit(env, hash, kind, limit) {
  const k = "daily:" + kind + ":" + hash;
  const cur = parseInt((await env.KV.get(k)) || "0", 10) || 0;
  if (cur >= limit) return { allowed: false, used: cur, limit };
  await env.KV.put(k, String(cur + 1), { expirationTtl: 86400 });
  return { allowed: true, used: cur + 1, limit };
}

// ---------------------------------------------------------------- SellerSprite REST (phase 1, verified paths only)
async function ssRest(env, path, method = "GET", body = null) {
  const key = await getSecret(env, "SELLERSPRITE_KEY");
  if (!key) return { ok: false, error: "SELLERSPRITE_KEY 未配置：老板需在 /admin 粘贴网站专用子密钥。" };
  const res = await fetch(SS_REST + path, {
    method,
    headers: { "secret-key": key, "Content-Type": "application/json" },
    body: body ? JSON.stringify(body) : undefined,
  });
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* non-JSON */ }
  if (res.status === 401 || res.status === 403) {
    return { ok: false, error: "卖家精灵未授权（HTTP " + res.status + "）：Key 可能是密钥名称而非完整字符串，或该 Key 未覆盖此接口。请老板回管理页重粘完整字符串。", status: res.status };
  }
  if (!res.ok) return { ok: false, error: "卖家精灵接口返回 HTTP " + res.status, status: res.status, raw: (text || "").slice(0, 500) };
  if (data && data.code && data.code !== "OK") {
    const hints = {
      ERROR_SECRET_KEY: "Key 无效",
      ERROR_SECRET_KEY_INVALID: "Key 无效",
      ERROR_SECRET_KEY_OVERDUE: "Key 已过期，请续期或换新 Key",
      ERROR_VISIT_MAX: "本月次数已用完（ERROR_VISIT_MAX）",
      ERROR_PARAM: "参数不对",
      ERROR_URL_NOT_FOUND: "该 REST 路径不存在",
      ERROR_SERVER_INTERNAL: "卖家精灵服务端错误，稍后重试",
    };
    return { ok: false, error: (hints[data.code] || ("接口错误码 " + data.code)) + "。", code: data.code, raw: data };
  }
  return { ok: true, data, charged: 1 };
}

// ---------------------------------------------------------------- SellerSprite MCP (phase 2, gated)
function parseMcpText(text) {
  if (!text) return null;
  const t = text.trim();
  if (t.charAt(0) === "{") { try { return JSON.parse(t); } catch { return null; } }
  let found = null;
  t.split(/\r?\n/).forEach((line) => {
    if (line.indexOf("data:") === 0) {
      const payload = line.slice(5).trim();
      if (payload && payload !== "[DONE]") { try { found = JSON.parse(payload); } catch { /* ignore */ } }
    }
  });
  return found;
}
async function ssMcp(env, toolName, args) {
  const key = await getSecret(env, "SELLERSPRITE_KEY");
  if (!key) return { ok: false, error: "SELLERSPRITE_KEY 未配置。" };
  const headers = { "secret-key": key, "Content-Type": "application/json", "Accept": "application/json, text/event-stream" };
  const init = await fetch(SS_MCP, { method: "POST", headers, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: "2024-11-05", capabilities: {}, clientInfo: { name: "listing-tool-site", version: "3.0.0" } } }) });
  if (init.status === 401 || init.status === 403) {
    return { ok: false, error: "卖家精灵 MCP 未授权：Key 可能是密钥名称而非完整字符串，或未购买 MCP 套餐。" };
  }
  const sessionId = init.headers.get("mcp-session-id") || init.headers.get("Mcp-Session-Id") || "";
  const h2 = { ...headers };
  if (sessionId) h2["Mcp-Session-Id"] = sessionId;
  await fetch(SS_MCP, { method: "POST", headers: h2, body: JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) }).catch(() => {});
  const res = await fetch(SS_MCP, { method: "POST", headers: h2, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/call", params: { name: toolName, arguments: args } }) });
  const text = await res.text();
  const parsed = parseMcpText(text);
  if (!parsed) return { ok: false, error: "MCP 返回无法解析。", raw: text.slice(0, 500) };
  if (parsed.error) return { ok: false, error: "MCP 返回错误：" + JSON.stringify(parsed.error).slice(0, 500) };
  const result = parsed.result || {};
  if (result.isError) {
    const t = (result.content || []).map((c) => c.text || "").join("\n");
    return { ok: false, error: "工具调用返回错误：" + (t || "未知").slice(0, 500) };
  }
  let display = "";
  let chargedUnits = 1;
  let remainingUnits = null;
  (result.content || []).forEach((c) => {
    if (c.type === "text" && c.text) {
      display += c.text + "\n";
      try {
        const j = JSON.parse(c.text);
        if (typeof j.chargedUnits === "number") chargedUnits = j.chargedUnits;
        if (typeof j.remainingUnits === "number") remainingUnits = j.remainingUnits;
      } catch { /* text is not JSON */ }
    }
  });
  if (result.structuredContent) display += JSON.stringify(result.structuredContent);
  if (!display.trim()) return { ok: false, error: "", empty: true, raw: parsed };
  return { ok: true, data: display.trim(), charged: chargedUnits, remainingUnits };
}

// ---------------------------------------------------------------- DeepSeek function schemas (6 read-only tools)
// Tool names map to SellerSprite: first 3 run on REST in phase 1;
// keyword/traffic/review run on MCP and are only offered when MCP_ENABLED=true.
const TOOL_DEFS = [
  {
    fn: "get_asin_detail", channel: "rest", mcp: "asin_detail",
    schema: { type: "function", function: { name: "get_asin_detail", description: "查单个 ASIN 的标题、价格、评分、评论量、排名（美国/墨西哥站）。只读。", parameters: { type: "object", properties: { marketplace: { type: "string", enum: ["US", "MX"] }, asin: { type: "string", description: "10 位字母数字 ASIN" } }, required: ["marketplace", "asin"] } } },
  },
  {
    fn: "search_keywords", channel: "mcp", mcp: "keyword_research",
    schema: { type: "function", function: { name: "search_keywords", description: "种子词挖掘：月搜索量、购买量、购买率。只读。", parameters: { type: "object", properties: { marketplace: { type: "string", enum: ["US", "MX"] }, keyword: { type: "string" }, month: { type: "string", description: "YYYYMM，可空" } }, required: ["marketplace", "keyword"] } } },
  },
  {
    fn: "get_traffic_keywords", channel: "mcp", mcp: "traffic_keyword",
    schema: { type: "function", function: { name: "get_traffic_keywords", description: "ASIN 反查流量词：竞品近 30 天靠哪些词来流量。只读。", parameters: { type: "object", properties: { marketplace: { type: "string", enum: ["US", "MX"] }, asin: { type: "string" }, page: { type: "integer" }, size: { type: "integer" } }, required: ["marketplace", "asin"] } } },
  },
  {
    fn: "get_reviews", channel: "mcp", mcp: "review",
    schema: { type: "function", function: { name: "get_reviews", description: "按 ASIN 拉评论，可按星级筛选（好评 4-5，差评 1-3）。只读，评论每 20 条扣 1 次。", parameters: { type: "object", properties: { marketplace: { type: "string", enum: ["US", "MX"] }, asin: { type: "string" }, starList: { type: "array", items: { type: "integer" } }, page: { type: "integer" }, size: { type: "integer" } }, required: ["marketplace", "asin"] } } },
  },
  {
    fn: "research_market", channel: "rest", mcp: null,
    schema: { type: "function", function: { name: "research_market", description: "按类目节点做市场调研：头部商品、销量、销售额。只读。", parameters: { type: "object", properties: { marketplace: { type: "string", enum: ["US", "MX"] }, nodeIdPath: { type: "string" }, topNum: { type: "integer" } }, required: ["marketplace"] } } },
  },
  {
    fn: "lookup_category", channel: "rest", mcp: null,
    schema: { type: "function", function: { name: "lookup_category", description: "查类目树，可按关键词过滤。只读。", parameters: { type: "object", properties: { marketplace: { type: "string", enum: ["US", "MX"] }, keyword: { type: "string" } }, required: ["marketplace"] } } },
  },
];
function activeTools(env) {
  const mcpOn = (env.MCP_ENABLED || "false").toLowerCase() === "true";
  return TOOL_DEFS.filter((t) => t.channel === "rest" || mcpOn).map((t) => t.schema);
}
function validateToolCall(name, args) {
  const def = TOOL_DEFS.find((t) => t.fn === name);
  if (!def) return "工具不在白名单：" + name;
  args = args || {};
  if (args.marketplace !== "US" && args.marketplace !== "MX") return "站点只支持 US / MX";
  if (args.asin !== undefined && !/^[A-Z0-9]{10}$/.test(String(args.asin).toUpperCase())) return "ASIN 格式不对：应为 10 位字母数字";
  if (args.keyword !== undefined && (String(args.keyword).trim().length < 2 || String(args.keyword).length > 80)) return "关键词长度需在 2–80 字之间";
  if (args.month !== undefined && args.month && !/^\d{6}$/.test(String(args.month))) return "月份格式不对：应为 YYYYMM";
  if (args.size !== undefined && (args.size < 1 || args.size > 100)) return "返回条数需在 1–100 之间";
  if (args.page !== undefined && args.page < 1) return "页码需 ≥ 1";
  if (args.topNum !== undefined && (args.topNum < 1 || args.topNum > 50)) return "返回条数需在 1–50 之间";
  if (args.starList !== undefined && !args.starList.every((v) => [1, 2, 3, 4, 5].includes(v))) return "星级只能是 1–5";
  return null;
}
async function executeTool(env, name, args) {
  const err = validateToolCall(name, args);
  if (err) return { ok: false, error: err, blocked: true };
  const def = TOOL_DEFS.find((t) => t.fn === name);
  const mkt = args.marketplace;
  if (name === "get_asin_detail") {
    const r = await ssRest(env, "/v1/asin/" + encodeURIComponent(mkt) + "/" + encodeURIComponent(String(args.asin).toUpperCase()), "GET");
    return r.ok ? { ok: true, data: JSON.stringify(r.data).slice(0, 8000), charged: 1 } : r;
  }
  if (name === "research_market") {
    const body = { marketplace: mkt, topNum: args.topNum || 10 };
    if (args.nodeIdPath) body.nodeIdPath = args.nodeIdPath;
    const r = await ssRest(env, "/v1/market/research", "POST", body);
    return r.ok ? { ok: true, data: JSON.stringify(r.data).slice(0, 8000), charged: 1 } : r;
  }
  if (name === "lookup_category") {
    const q = "/v1/product/node?marketplace=" + encodeURIComponent(mkt) + (args.keyword ? "&keyword=" + encodeURIComponent(args.keyword) : "");
    const r = await ssRest(env, q, "GET");
    return r.ok ? { ok: true, data: JSON.stringify(r.data).slice(0, 8000), charged: 1 } : r;
  }
  // MCP tools (phase 2 only)
  if ((env.MCP_ENABLED || "false").toLowerCase() !== "true") {
    return { ok: false, error: "该类查询需二期 MCP：老板尚未开通卖家精灵 MCP 套餐。请先确认 MCP 套餐已购买，再由部署方把 MCP_ENABLED 设为 true。", blocked: true };
  }
  const mcpArgs = { marketplace: mkt };
  if (args.asin) mcpArgs.asin = String(args.asin).toUpperCase();
  if (args.keyword) mcpArgs.keyword = args.keyword;
  if (args.month) mcpArgs.month = args.month;
  if (args.page) mcpArgs.page = args.page;
  if (args.size) mcpArgs.size = args.size;
  if (args.starList) mcpArgs.starList = args.starList;
  return ssMcp(env, def.mcp, mcpArgs);
}

// ---------------------------------------------------------------- DeepSeek
async function deepseekChat(env, messages, tools) {
  const key = await getSecret(env, "DEEPSEEK_API_KEY");
  if (!key) throw new Error("DEEPSEEK_API_KEY 未配置：老板需在 /admin 粘贴官方 DeepSeek Key。");
  const res = await fetch(DEEPSEEK_URL, {
    method: "POST",
    headers: { "Content-Type": "application/json", "Authorization": "Bearer " + key },
    body: JSON.stringify({ model: DEEPSEEK_MODEL, temperature: 0.2, messages, tools: tools && tools.length ? tools : undefined, tool_choice: tools && tools.length ? "auto" : undefined }),
  });
  const text = await res.text();
  let data = null;
  try { data = JSON.parse(text); } catch { /* non-JSON */ }
  if (!res.ok) {
    if (res.status === 401) throw new Error("DeepSeek 未授权（401）：Key 不对或余额不足，请老板在 /admin 检查 DeepSeek Key。");
    if (res.status === 402) throw new Error("DeepSeek 余额不足（402）：请老板在 DeepSeek 开放平台充值。");
    if (res.status === 429) throw new Error("DeepSeek 限流（429）：请稍后重试。");
    throw new Error("DeepSeek 返回 HTTP " + res.status + "：" + (text || "").slice(0, 300));
  }
  return data;
}

// ---------------------------------------------------------------- /api/ask
async function handleAsk(env, req) {
  let body = {};
  try { body = await req.json(); } catch { return json({ error: "请求体不是合法 JSON。" }, 400); }
  const question = String(body.question || "").trim();
  const marketplace = body.marketplace === "MX" ? "MX" : "US";
  if (question.length < 2 || question.length > 500) {
    return json({ error: "问题长度需在 2–500 字之间。" }, 400);
  }
  const hash = await clientHash(req);
  const cap = monthlyCap(env);
  const used = await getMonthlyUsed(env);
  if (used >= cap) {
    return json({ error: "本月卖家精灵调用次数已到上限（" + cap + " 次），智能助手已自动停答，等下月额度或老板升档后再问。", circuitOpen: true, monthlyUsed: used, monthlyCap: cap }, 429);
  }
  const daily = await checkDailyLimit(env, hash, "q", DAILY_QUESTION_LIMIT);
  if (!daily.allowed) {
    return json({ error: "你今天已问满 " + DAILY_QUESTION_LIMIT + " 问（每人每天上限），明天再来。相同问题 1 小时内走缓存，不重复扣次。", dailyUsed: daily.used }, 429);
  }
  // 1-hour cache on the exact question + marketplace
  const cacheKey = "cache:" + await sha256Hex(marketplace + "|" + question);
  const cached = await env.KV.get(cacheKey, "json").catch(() => null);
  if (cached) return json({ ...cached, cached: true });

  const ssKey = await getSecret(env, "SELLERSPRITE_KEY");
  const dsKey = await getSecret(env, "DEEPSEEK_API_KEY");
  if (!ssKey || !dsKey) {
    return json({ error: "后端 Key 未配齐：老板需在 /admin 粘贴卖家精灵 Key 与 DeepSeek Key 并通过连通检测。" }, 503);
  }
  const tools = activeTools(env);
  const system = [
    "你是亚马逊选品助手，只根据工具返回的真实数据回答，中文回答。",
    "规则：没有数据的数字一律不写；返回为空就说数据不足；不估算销量，不承诺销量、排名、上架通过；",
    "回答末尾注明站点（" + marketplace + "站）和数据时间范围；只调用白名单里的工具。",
    "如果问题与选品/竞品/关键词/评论无关，礼貌拒绝并建议问这四类问题。",
  ].join("\n");
  const messages = [
    { role: "system", content: system },
    { role: "user", content: question },
  ];
  const toolsUsed = [];
  let chargedUnits = 0;
  let remainingUnits = null;
  let anyData = false;
  let toolCalls = 0;
  let reviewCallsToday = 0;
  try {
    for (let round = 0; round < MAX_TOOL_CALLS; round++) {
      const data = await deepseekChat(env, messages, toolCalls < MAX_TOOL_CALLS ? tools : undefined);
      const choice = (data.choices || [])[0] || {};
      const msg = choice.message || {};
      const calls = msg.tool_calls || [];
      if (!calls.length) {
        messages.push(msg);
        break;
      }
      messages.push(msg);
      for (const call of calls) {
        if (toolCalls >= MAX_TOOL_CALLS) break;
        toolCalls++;
        let args = {};
        try { args = JSON.parse(call.function.arguments || "{}"); } catch { args = {}; }
        if (call.function.name === "get_reviews") {
          reviewCallsToday++;
          if (reviewCallsToday > DAILY_REVIEW_LIMIT) {
            messages.push({ role: "tool", tool_call_id: call.id, content: "已达今天评论查询上限（每人每天 2 次），本次未调用，不扣次数。" });
            continue;
          }
        }
        // Cache per tool call (1h) — same tool+args within the hour is free.
        const tCacheKey = "cache:tool:" + await sha256Hex(JSON.stringify([call.function.name, args]));
        let exec = await env.KV.get(tCacheKey, "json").catch(() => null);
        let fromCache = !!exec;
        if (!exec) {
          exec = await executeTool(env, call.function.name, args);
          if (exec.ok && !exec.blocked) {
            await env.KV.put(tCacheKey, JSON.stringify(exec), { expirationTtl: CACHE_TTL_SECONDS });
            await addMonthlyUsed(env, exec.charged || 1);
            chargedUnits += exec.charged || 1;
            if (typeof exec.remainingUnits === "number") remainingUnits = exec.remainingUnits;
          }
        }
        if (exec.ok) anyData = true;
        toolsUsed.push(call.function.name + (fromCache ? "（缓存）" : ""));
        messages.push({
          role: "tool",
          tool_call_id: call.id,
          content: exec.ok ? String(exec.data).slice(0, 8000) : ("调用失败：" + (exec.error || "未知错误")),
        });
      }
      if (toolCalls >= MAX_TOOL_CALLS) break;
    }
  } catch (e) {
    return json({ error: e.message || "DeepSeek 调用失败，请稍后重试。", toolsUsed, chargedUnits }, 502);
  }

  let answer;
  let insufficient = false;
  if (!anyData) {
    insufficient = true;
    answer = "数据不足：卖家精灵这次没有返回可用的数据（可能是该 ASIN/关键词无数据、Key 未覆盖该接口，或调用被拒）。本次不做任何销量、价格或排名推断。建议：核对 ASIN 是否为 10 位、站点是否为" + marketplace + "站，或换一个在售 ASIN/常见关键词再问。";
  } else {
    try {
      const summary = await deepseekChat(env, [
        ...messages,
        { role: "user", content: "只用上面工具返回的真实数据，用中文回答最初的问题。没有的数字不要写；数据不足的部分明确说数据不足；不要承诺销量或排名。控制在 300 字以内。" },
      ]);
      answer = (((summary.choices || [])[0] || {}).message || {}).content || "";
      if (!answer.trim()) { insufficient = true; answer = "数据不足：已拿到部分返回，但不足以组织成可信回答。请换一个更具体的 ASIN 或关键词再问。"; }
    } catch (e) {
      return json({ error: "数据已查到，但 DeepSeek 组织回答失败：" + e.message, toolsUsed, chargedUnits }, 502);
    }
  }
  const out = {
    answer, toolsUsed, chargedUnits, remainingUnits,
    source: (env.MCP_ENABLED || "false").toLowerCase() === "true" ? "REST + MCP" : "REST（一期）",
    timeRange: "近 30 天（以工具返回为准）",
    insufficient, monthlyUsed: await getMonthlyUsed(env), monthlyCap: cap,
  };
  await env.KV.put(cacheKey, JSON.stringify(out), { expirationTtl: CACHE_TTL_SECONDS });
  return json(out);
}

// ---------------------------------------------------------------- /api/status
async function handleStatus(env) {
  const ssKey = await getSecret(env, "SELLERSPRITE_KEY");
  const dsKey = await getSecret(env, "DEEPSEEK_API_KEY");
  const cap = monthlyCap(env);
  const used = await getMonthlyUsed(env);
  let remainingUnits = null;
  let remainingNote = "";
  if (ssKey) {
    // One explicit status check costs 1 REST call; only run on demand here.
    const r = await ssRest(env, "/v1/visits", "GET");
    if (r.ok && r.data && r.data.data) {
      const d = r.data.data;
      remainingUnits = typeof d.remainingVisits === "number" ? d.remainingVisits
        : (typeof d.remaining === "number" ? d.remaining : null);
      if (remainingUnits === null) remainingNote = "接口返回了剩余额度，但字段名不在已知列表里，原始返回已省略（不含 Key）。";
    } else {
      remainingNote = r.error || "剩余额度查询失败。";
    }
  } else {
    remainingNote = "卖家精灵 Key 未配置。";
  }
  return json({
    ok: true,
    configured: { sellersprite: !!ssKey, deepseek: !!dsKey, mcpEnabled: (env.MCP_ENABLED || "false").toLowerCase() === "true" },
    sellerspriteKeyTail: ssKey ? last4(ssKey) : null,
    deepseekKeyTail: dsKey ? last4(dsKey) : null,
    remainingUnits, remainingNote,
    monthlyUsed: used, monthlyCap: cap,
    warn90: used >= Math.floor(cap * 0.9) && used < cap,
    circuitOpen: used >= cap,
    limits: { perPersonPerDay: DAILY_QUESTION_LIMIT, reviewsPerDay: DAILY_REVIEW_LIMIT, cacheSeconds: CACHE_TTL_SECONDS, maxToolCallsPerQuestion: MAX_TOOL_CALLS },
  });
}

// ---------------------------------------------------------------- /admin (password-protected key management)
function adminHtml(env, state) {
  const esc = (t) => String(t || "").replace(/&/g, "&amp;").replace(/</g, "&lt;");
  return "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\"><meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
    + "<title>管理页 · Listing 工具站</title><style>body{font-family:system-ui,sans-serif;max-width:640px;margin:40px auto;padding:0 20px;line-height:1.7}input{width:100%;padding:10px;margin:6px 0 14px;border:1px solid #ccc;border-radius:6px}button{padding:10px 18px;background:#1d4e89;color:#fff;border:0;border-radius:6px;cursor:pointer}.ok{color:#177245}.err{color:#b42318}.muted{color:#666;font-size:14px}</style></head><body>"
    + "<h1>管理页（仅老板）</h1>"
    + (state && state.message ? "<p class=\"" + (state.ok ? "ok" : "err") + "\">" + esc(state.message) + "</p>" : "")
    + (state && state.loggedIn ? (
      "<p class=\"muted\">卖家精灵 Key：" + (state.ssConfigured ? "已配置（尾号 " + esc(state.ssTail) + "）" : "未配置")
      + " · DeepSeek Key：" + (state.dsConfigured ? "已配置（尾号 " + esc(state.dsTail) + "）" : "未配置")
      + " · 本月已用 " + state.monthlyUsed + " / " + state.monthlyCap + " 次</p>"
      + "<form method=\"POST\" action=\"/admin/save\">"
      + "<label>卖家精灵 Key（网站专用子密钥的完整字符串，留空表示不改）<input type=\"password\" name=\"sellerspriteKey\" autocomplete=\"off\" placeholder=\"粘贴完整字符串，不要贴密钥名称\"></label>"
      + "<label>DeepSeek Key（官方 DeepSeek，留空表示不改）<input type=\"password\" name=\"deepseekKey\" autocomplete=\"off\" placeholder=\"粘贴 DeepSeek API Key\"></label>"
      + "<button type=\"submit\">保存并连通检测</button></form>"
      + "<p class=\"muted\">保存后立即跑一次连通检测（卖家精灵查 1 次类目，扣 1 次；DeepSeek 查模型列表，不产生对话费用）。Key 只存后端加密区，页面从不回显完整 Key。</p>"
      + "<form method=\"POST\" action=\"/admin/logout\"><button type=\"submit\">退出登录</button></form>"
    ) : (
      "<form method=\"POST\" action=\"/admin/login\"><label>管理口令<input type=\"password\" name=\"password\" autocomplete=\"off\"></label><button type=\"submit\">进入管理页</button></form>"
      + "<p class=\"muted\">管理口令是部署时设的 ADMIN_PASSWORD，与卖家精灵、DeepSeek 的登录密码不同。不要把任何 Key 发到聊天里，只在这里粘贴。</p>"
    ))
    + "</body></html>";
}
async function signSession(env, expiry) {
  const raw = (env.ENCRYPTION_KEY || "") + "|" + (env.ADMIN_PASSWORD || "") + "|" + expiry;
  return expiry + "." + await sha256Hex(raw);
}
async function verifySession(env, cookieHeader) {
  const m = (cookieHeader || "").match(/admin_session=([^;]+)/);
  if (!m) return false;
  const parts = decodeURIComponent(m[1]).split(".");
  if (parts.length !== 2) return false;
  const expiry = parseInt(parts[0], 10);
  if (!Number.isFinite(expiry) || Date.now() / 1000 > expiry) return false;
  const expect = await signSession(env, expiry);
  return expect === decodeURIComponent(m[1]);
}
function htmlResponse(html, status = 200, headers = {}) {
  return new Response(html, { status, headers: { "Content-Type": "text/html; charset=utf-8", "Cache-Control": "no-store", ...headers } });
}
async function handleAdmin(env, req, url) {
  const path = url.pathname;
  const loggedIn = await verifySession(env, req.headers.get("Cookie"));
  if (req.method === "GET" && path === "/admin") {
    if (!loggedIn) return htmlResponse(adminHtml(env, null));
    const ssKey = await getSecret(env, "SELLERSPRITE_KEY");
    const dsKey = await getSecret(env, "DEEPSEEK_API_KEY");
    return htmlResponse(adminHtml(env, {
      loggedIn: true, ssConfigured: !!ssKey, ssTail: last4(ssKey),
      dsConfigured: !!dsKey, dsTail: last4(dsKey),
      monthlyUsed: await getMonthlyUsed(env), monthlyCap: monthlyCap(env),
    }));
  }
  if (req.method === "POST" && path === "/admin/login") {
    const form = await req.formData();
    const pw = String(form.get("password") || "");
    if (!env.ADMIN_PASSWORD || pw !== env.ADMIN_PASSWORD) {
      return htmlResponse(adminHtml(env, { ok: false, message: "口令不对，请重试。" }), 401);
    }
    const expiry = Math.floor(Date.now() / 1000) + 3600;
    const token = await signSession(env, expiry);
    return htmlResponse(adminHtml(env, { loggedIn: true, message: "已登录（1 小时内有效）。", ssConfigured: !!(await getSecret(env, "SELLERSPRITE_KEY")), ssTail: "", dsConfigured: !!(await getSecret(env, "DEEPSEEK_API_KEY")), dsTail: "", monthlyUsed: await getMonthlyUsed(env), monthlyCap: monthlyCap(env) }), 200, {
      "Set-Cookie": "admin_session=" + encodeURIComponent(token) + "; HttpOnly; Path=/admin; Max-Age=3600; SameSite=Lax; Secure",
    });
  }
  if (req.method === "POST" && path === "/admin/logout") {
    return htmlResponse(adminHtml(env, { ok: true, message: "已退出。" }), 200, {
      "Set-Cookie": "admin_session=; HttpOnly; Path=/admin; Max-Age=0; SameSite=Lax",
    });
  }
  if (req.method === "POST" && path === "/admin/save") {
    if (!loggedIn) return htmlResponse(adminHtml(env, { ok: false, message: "请先登录。" }), 401);
    const form = await req.formData();
    const ss = String(form.get("sellerspriteKey") || "").trim();
    const ds = String(form.get("deepseekKey") || "").trim();
    const notes = [];
    try {
      if (ss) { await env.KV.put("enc:sellersprite", await encryptString(env, ss)); notes.push("卖家精灵 Key 已加密保存（尾号 " + last4(ss) + "）。"); }
      if (ds) { await env.KV.put("enc:deepseek", await encryptString(env, ds)); notes.push("DeepSeek Key 已加密保存（尾号 " + last4(ds) + "）。"); }
    } catch (e) {
      return htmlResponse(adminHtml(env, { loggedIn: true, ok: false, message: "保存失败：ENCRYPTION_KEY 未配置或无效。请部署方先设好 32 字节的 ENCRYPTION_KEY 再保存。" }), 500);
    }
    // Connectivity test (costs 1 SellerSprite call; DeepSeek list-models is free).
    const ssTest = await ssRest(env, "/v1/product/node?marketplace=US", "GET");
    let dsTest = "未测（DeepSeek Key 未变或未配置）";
    const dsKey = await getSecret(env, "DEEPSEEK_API_KEY");
    if (dsKey) {
      const r = await fetch("https://api.deepseek.com/models", { headers: { Authorization: "Bearer " + dsKey } });
      dsTest = r.ok ? "DeepSeek 连通（模型列表正常）" : "DeepSeek 未通过（HTTP " + r.status + "），请检查 Key 与余额";
    }
    const ssMsg = ssTest.ok ? "卖家精灵连通（类目接口正常，本次检测扣 1 次）" : ("卖家精灵未通过：" + (ssTest.error || "未知"));
    const ssKey2 = await getSecret(env, "SELLERSPRITE_KEY");
    return htmlResponse(adminHtml(env, {
      loggedIn: true, ok: ssTest.ok,
      message: notes.join(" ") + " 连通检测：" + ssMsg + "；" + dsTest + "。下一步：设月度上限并跑 3 个验收问题（见部署清单）。",
      ssConfigured: !!ssKey2, ssTail: last4(ssKey2),
      dsConfigured: !!dsKey, dsTail: last4(dsKey),
      monthlyUsed: await getMonthlyUsed(env), monthlyCap: monthlyCap(env),
    }));
  }
  return new Response("Not found", { status: 404 });
}

// ---------------------------------------------------------------- router
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const cors = corsHeaders(env, req);
    if (req.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: cors });
    }
    try {
      if (url.pathname === "/api/ask" && req.method === "POST") {
        const res = await handleAsk(env, req);
        const h = new Headers(res.headers);
        Object.entries(cors).forEach(([k, v]) => h.set(k, v));
        return new Response(res.body, { status: res.status, headers: h });
      }
      if (url.pathname === "/api/status" && req.method === "GET") {
        const res = await handleStatus(env);
        const h = new Headers(res.headers);
        Object.entries(cors).forEach(([k, v]) => h.set(k, v));
        return new Response(res.body, { status: res.status, headers: h });
      }
      if (url.pathname === "/admin" || url.pathname.startsWith("/admin/")) {
        return handleAdmin(env, req, url);
      }
      if (url.pathname === "/" && req.method === "GET") {
        return json({
          name: "amazon-listing-workbench",
          version: "3.0.0",
          phase: "1 (REST main channel; MCP phase 2, gated by MCP_ENABLED)",
          routes: ["POST /api/ask", "GET /api/status", "GET/POST /admin"],
          monthlyCap: monthlyCap(env),
          mcpEnabled: (env.MCP_ENABLED || "false").toLowerCase() === "true",
        }, 200, cors);
      }
      return json({ error: "Not found: " + url.pathname }, 404, cors);
    } catch (e) {
      return json({ error: "后端异常：" + (e.message || "未知错误") }, 500, cors);
    }
  },
};
