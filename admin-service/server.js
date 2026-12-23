const express = require("express");
const crypto = require("crypto");
const app = express();
app.disable("x-powered-by");
app.use(express.urlencoded({ extended: false, limit: "10kb" }));
const PORT = process.env.PORT || 3000;
const PASSWORD = process.env.ADMIN_PASSWORD;
const SECRET = process.env.SESSION_SECRET;
const COOKIE = "lino_admin_session";
const attempts = new Map();

function safeEqual(a,b) {
  const aa=Buffer.from(String(a)); const bb=Buffer.from(String(b));
  return aa.length===bb.length && crypto.timingSafeEqual(aa,bb);
}
function sign(value) {
  return crypto.createHmac("sha256", SECRET).update(value).digest("base64url");
}
function sessionToken() {
  const payload=Buffer.from(JSON.stringify({ exp: Date.now()+8*60*60*1000 })).toString("base64url");
  return payload+"."+sign(payload);
}
function validSession(req) {
  const token=(req.headers.cookie||"").split(";").map(x=>x.trim()).find(x=>x.startsWith(COOKIE+"="))?.slice(COOKIE.length+1);
  if(!token) return false;
  const [payload,signature]=token.split(".");
  if(!payload||!signature||!safeEqual(sign(payload),signature)) return false;
  try { return JSON.parse(Buffer.from(payload,"base64url").toString()).exp>Date.now(); } catch { return false; }
}
function page(body) {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><title>LINO FX Admin</title><style>
  *{box-sizing:border-box}body{margin:0;background:#090909;color:#f5f5f2;font:16px/1.6 Arial,sans-serif;min-height:100vh;display:grid;place-items:center;padding:22px}
  main{width:min(540px,100%);padding:clamp(26px,6vw,44px);background:#151515;border:1px solid #333}small{color:#aaa;letter-spacing:.2em}h1{font-size:clamp(2.5rem,8vw,4rem);line-height:1;margin:20px 0}p{color:#bbb}
  input{width:100%;padding:15px;background:#080808;border:1px solid #555;color:#fff;font-size:17px;margin:10px 0 18px}button,.btn{display:inline-block;border:0;background:#f2f2ed;color:#111;padding:14px 20px;font-weight:bold;font-size:15px;text-decoration:none;cursor:pointer}label{display:block;color:#ddd}a{color:#fff} .error{color:#ff9d9d}
  </style></head><body><main><small>LINO FX · PRIVATE CONTROL</small>${body}</main></body></html>`;
}
app.get("/healthz",(req,res)=>res.status(200).send("ok"));
app.get("/",(req,res)=>res.redirect("/login"));
app.get("/login",(req,res)=>{
 if(!PASSWORD||!SECRET) return res.status(503).send(page("<h1>Setup pending</h1><p>Admin credentials have not been configured yet.</p>"));
 res.send(page('<h1>Admin login</h1><p>Enter your private password to access the LINO FX website dashboard.</p><form method="post" action="/login"><label for="password">Password</label><input id="password" name="password" type="password" autocomplete="current-password" required><button type="submit">Sign in</button></form>'));
});
app.post("/login",(req,res)=>{
 const ip=req.ip; const now=Date.now(); const state=attempts.get(ip)||{n:0,until:0};
 if(state.until>now) return res.status(429).send(page('<h1>Try again later</h1><p>Too many login attempts. Please wait 15 minutes.</p>'));
 if(!PASSWORD||!SECRET||!safeEqual(req.body.password||"",PASSWORD)){
  state.n++; if(state.n>=6){state.n=0;state.until=now+15*60*1000;} attempts.set(ip,state);
  return res.status(401).send(page('<h1>Login failed</h1><p class="error">Incorrect password. Please try again.</p><a href="/login">Back to login</a>'));
 }
 attempts.delete(ip);
 res.setHeader("Set-Cookie",COOKIE+"="+sessionToken()+"; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800");
 res.redirect(303,"/dashboard");
});
app.get("/dashboard",(req,res)=>{
 if(!validSession(req)) return res.redirect(303,"/login");
 res.send(page('<h1>Welcome, LINO FX</h1><p>Your admin session is active. View your private website traffic and visitor reports in Google Analytics.</p><p><a class="btn" href="https://analytics.google.com/analytics/web/">Open Analytics reports</a></p><form method="post" action="/logout"><button type="submit">Log out</button></form><p><small>Session expires after 8 hours.</small></p>'));
});
app.post("/logout",(req,res)=>{res.setHeader("Set-Cookie",COOKIE+"=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0");res.redirect(303,"/login");});
app.listen(PORT,"0.0.0.0",()=>console.log("LINO FX admin service listening"));
