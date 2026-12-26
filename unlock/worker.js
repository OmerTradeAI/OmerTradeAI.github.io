// OmerTradeAI automatic unlock — Cloudflare Worker prototype
// Secrets (wrangler secret put): PAYPAL_CLIENT_ID, PAYPAL_CLIENT_SECRET,
//   UNLOCK_SIGNING_SECRET, STOCK_NAMES_JSON, MANAGER_APPROVAL_SECRET
// Optional email sending: RESEND_API_KEY (secret) + TRIAL_FROM_EMAIL (var).
// Without it, the authorized manager receives the code once and sends it
// from omertradeai@gmail.com. No trial code ever lives in the site source.
// Vars: PAYPAL_ENV=sandbox|live, ALLOWED_ORIGIN=https://omertradeai.github.io
// KV binding: ORDERS (idempotency + entitlement records)
// STOCK_NAMES_JSON example (server only, never in site/repo):
// {"scanner":"TICKER","trend":"TICKER",...}

const SLOTS = ["scanner","trend","spreads","finance","momentum","diagonal","omer","greek","backtest","vcp"];
const PRICES = { one:"0.25", two:"0.50", three:"0.75", all:"1.00" }; // 4 opens all 10

function cors(env){return {"Access-Control-Allow-Origin":env.ALLOWED_ORIGIN||"https://omertradeai.github.io","Access-Control-Allow-Methods":"POST,GET,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization","Content-Type":"application/json"};}
function json(env,obj,status=200){return new Response(JSON.stringify(obj),{status,headers:cors(env)});}
function apiBase(env){return env.PAYPAL_ENV==="live"?"https://api-m.paypal.com":"https://api-m.sandbox.paypal.com";}

async function paypalToken(env){
  const r=await fetch(apiBase(env)+"/v1/oauth2/token",{method:"POST",
    headers:{Authorization:"Basic "+btoa(env.PAYPAL_CLIENT_ID+":"+env.PAYPAL_CLIENT_SECRET),"Content-Type":"application/x-www-form-urlencoded"},
    body:"grant_type=client_credentials"});
  if(!r.ok) throw new Error("paypal_auth_failed");
  return (await r.json()).access_token;
}

function entitlementFor(plan,slot,slots){
  if(plan==="all") return SLOTS;
  const want={one:1,two:2,three:3}[plan];
  const picked=Array.isArray(slots)?[...new Set(slots)]:[slot];
  if(picked.length!==want||picked.some(x=>!SLOTS.includes(x))) throw new Error("bad_slots");
  return picked;
}

async function sign(env,payload){
  const enc=new TextEncoder();
  const key=await crypto.subtle.importKey("raw",enc.encode(env.UNLOCK_SIGNING_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const body=btoa(JSON.stringify(payload)).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  const sig=await crypto.subtle.sign("HMAC",key,enc.encode(body));
  const s=btoa(String.fromCharCode(...new Uint8Array(sig))).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  return body+"."+s;
}
async function verify(env,token){
  const [body,sig]=String(token||"").split("."); if(!body||!sig) return null;
  const enc=new TextEncoder();
  const key=await crypto.subtle.importKey("raw",enc.encode(env.UNLOCK_SIGNING_SECRET),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  const raw=await crypto.subtle.sign("HMAC",key,enc.encode(body));
  const expect=btoa(String.fromCharCode(...new Uint8Array(raw))).replaceAll("+","-").replaceAll("/","_").replaceAll("=","");
  if(expect!==sig) return null;
  const p=JSON.parse(atob(body.replaceAll("-","+").replaceAll("_","/")));
  return p.exp>Date.now()?p:null;
}

// ---- Trial code: unique per registration, valid one month from registration ----
const TRIAL_DAYS=30;
async function sha256(text){
  const buf=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map(b=>b.toString(16).padStart(2,"0")).join("");
}
function newTrialCode(){
  const alphabet="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes=crypto.getRandomValues(new Uint8Array(12));
  const raw=[...bytes].map(b=>alphabet[b%alphabet.length]).join("");
  return `OTA-${raw.slice(0,4)}-${raw.slice(4,8)}-${raw.slice(8,12)}`;
}
function validEmail(email){return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email||"").trim());}
async function sendTrialEmail(env,to,code,expiresAt){
  if(!env.RESEND_API_KEY||!env.TRIAL_FROM_EMAIL) return {sent:false,reason:"email_provider_not_configured"};
  const expiry=new Date(expiresAt).toLocaleDateString("he-IL",{timeZone:"Asia/Jerusalem"});
  const r=await fetch("https://api.resend.com/emails",{method:"POST",
    headers:{Authorization:"Bearer "+env.RESEND_API_KEY,"Content-Type":"application/json"},
    body:JSON.stringify({from:env.TRIAL_FROM_EMAIL,to:[to],
      subject:"OmerTradeAI — אישור הרשמה וקוד ניסיון לחודש",
      text:`שלום,\n\nהרשמתך אושרה. קוד הפתיחה האישי שלך לתקופת הניסיון:\n\n${code}\n\nהקוד תקף לחודש מרגע הרישום, עד ${expiry}.\nהזינו אותו באתר: https://omertradeai.github.io/\n\nהקוד אישי, נא לא להעבירו. מידע לימודי וכללי בלבד — לא ייעוץ השקעות ולא הבטחת רווח.\nOmerTradeAI`})});
  return {sent:r.ok,reason:r.ok?"sent":"email_provider_error"};
}

export default {
  async fetch(req,env){
    const url=new URL(req.url);
    if(req.method==="OPTIONS") return new Response(null,{headers:cors(env)});
    try{
      if(url.pathname==="/api/orders"&&req.method==="POST"){
        const {plan="all",slot,slots:pickedSlots}=await req.json();
        if(!PRICES[plan]) return json(env,{error:"bad_plan"},400);
        const slots=entitlementFor(plan,slot,pickedSlots);
        const token=await paypalToken(env);
        const r=await fetch(apiBase(env)+"/v2/checkout/orders",{method:"POST",
          headers:{Authorization:"Bearer "+token,"Content-Type":"application/json"},
          body:JSON.stringify({intent:"CAPTURE",purchase_units:[{
            amount:{currency_code:"USD",value:PRICES[plan]},
            custom_id:JSON.stringify({plan,slots}),
            description:"OmerTradeAI signals unlock"}]})});
        const order=await r.json();
        if(!r.ok) return json(env,{error:"create_failed"},502);
        await env.ORDERS.put("order:"+order.id,JSON.stringify({plan,slots,amount:PRICES[plan],status:"created"}),{expirationTtl:86400});
        return json(env,{id:order.id});
      }
      const cap=url.pathname.match(/^\/api\/orders\/([\w-]+)\/capture$/);
      if(cap&&req.method==="POST"){
        const orderId=cap[1];
        const saved=JSON.parse(await env.ORDERS.get("order:"+orderId)||"null");
        if(!saved) return json(env,{error:"unknown_order"},404);
        if(saved.status==="paid") return json(env,{token:saved.token,slots:saved.slots});
        const token=await paypalToken(env);
        const r=await fetch(`${apiBase(env)}/v2/checkout/orders/${orderId}/capture`,{method:"POST",
          headers:{Authorization:"Bearer "+token,"Content-Type":"application/json","PayPal-Request-Id":orderId}});
        const data=await r.json();
        const unit=data.purchase_units?.[0], capture=unit?.payments?.captures?.[0];
        const ok=r.ok&&data.status==="COMPLETED"&&capture?.status==="COMPLETED"
          &&capture.amount.currency_code==="USD"&&capture.amount.value===saved.amount;
        if(!ok) return json(env,{error:"payment_not_verified"},402);
        const unlock=await sign(env,{slots:saved.slots,order:orderId,exp:Date.now()+30*864e5});
        await env.ORDERS.put("order:"+orderId,JSON.stringify({...saved,status:"paid",token:unlock,capture:capture.id}));
        return json(env,{token:unlock,slots:saved.slots});
      }

      // 1) Registration request (site form or a request Muse finds in
      //    omertradeai@gmail.com). One trial per email address.
      if(url.pathname==="/api/trial/request"&&req.method==="POST"){
        const {email,name=""}=await req.json();
        const clean=String(email||"").trim().toLowerCase();
        if(!validEmail(clean)) return json(env,{error:"bad_email"},400);
        const emailKey="trial-email:"+await sha256(clean);
        if(await env.ORDERS.get(emailKey)) return json(env,{error:"trial_already_registered"},409);
        const registeredAt=Date.now();
        const requestId=crypto.randomUUID();
        const record={email:clean,name:String(name).slice(0,80),registeredAt,
          expiresAt:registeredAt+TRIAL_DAYS*864e5,status:"pending"};
        await env.ORDERS.put("trial-request:"+requestId,JSON.stringify(record),{expirationTtl:TRIAL_DAYS*86400});
        await env.ORDERS.put(emailKey,requestId,{expirationTtl:TRIAL_DAYS*86400});
        return json(env,{requestId,status:"pending",expiresAt:record.expiresAt});
      }
      // 2) Manager approval. Muse approves herself with the manager secret
      //    (never in chat/site): worker generates the unique code, stores
      //    only its hash, and emails the confirmation + code to requester.
      if(url.pathname==="/api/trial/approve"&&req.method==="POST"){
        if(!env.MANAGER_APPROVAL_SECRET||
           (req.headers.get("Authorization")||"")!=="Bearer "+env.MANAGER_APPROVAL_SECRET)
          return json(env,{error:"unauthorized"},401);
        const {requestId}=await req.json();
        const record=JSON.parse(await env.ORDERS.get("trial-request:"+requestId)||"null");
        if(!record) return json(env,{error:"unknown_request"},404);
        if(record.status==="approved") return json(env,{status:"already_approved",expiresAt:record.expiresAt});
        if(Date.now()>record.expiresAt) return json(env,{error:"trial_expired"},410);
        const code=newTrialCode();
        const codeKey="trial-code:"+await sha256(code);
        await env.ORDERS.put(codeKey,JSON.stringify({email:record.email,registeredAt:record.registeredAt,expiresAt:record.expiresAt}),
          {expirationTtl:Math.max(60,Math.floor((record.expiresAt-Date.now())/1000))});
        record.status="approved"; record.approvedAt=Date.now();
        await env.ORDERS.put("trial-request:"+requestId,JSON.stringify(record),
          {expirationTtl:Math.max(60,Math.floor((record.expiresAt-Date.now())/1000))});
        const mail=await sendTrialEmail(env,record.email,code,record.expiresAt);
        // If no email provider is configured, return the code once to the
        // authorized manager only, so Muse can send it from Gmail herself.
        return json(env,{status:"approved",email:record.email,expiresAt:record.expiresAt,
          emailSent:mail.sent,...(mail.sent?{}:{codeForManagerToEmail:code,mailReason:mail.reason})});
      }
      // 3) Redeem on site: code -> signed token opening all 10 names until
      //    one month from registration (not from first use).
      if(url.pathname==="/api/trial/redeem"&&req.method==="POST"){
        const {code}=await req.json();
        const clean=String(code||"").trim().toUpperCase();
        if(!clean) return json(env,{error:"bad_code"},400);
        const record=JSON.parse(await env.ORDERS.get("trial-code:"+await sha256(clean))||"null");
        if(!record||Date.now()>record.expiresAt) return json(env,{error:"invalid_or_expired_code"},401);
        const token=await sign(env,{slots:SLOTS,trial:true,exp:record.expiresAt});
        return json(env,{token,slots:SLOTS,expiresAt:record.expiresAt});
      }
      if(url.pathname==="/api/unlock"&&req.method==="GET"){
        const p=await verify(env,(req.headers.get("Authorization")||"").replace("Bearer ",""));
        if(!p) return json(env,{error:"locked"},401);
        const names=JSON.parse(env.STOCK_NAMES_JSON||"{}");
        const out={}; for(const s of p.slots) if(names[s]) out[s]=names[s];
        return json(env,{names:out});
      }
      return json(env,{error:"not_found"},404);
    }catch(e){return json(env,{error:String(e.message||e)},500);}
  }
};
