// Warning signs for fake student jobs. Each rule has a weight: 3 strong, 2 medium, 1 weak.
// Patterns come from scam alerts published by UWM, Brown, Cornell, Berkeley, Binghamton and the FTC.
(function (root) {
  const FREE = /@(gmail|googlemail|yahoo|ymail|outlook|hotmail|live|aol|icloud|proton|protonmail|gmx|mail)\.(com|net|me|co\.\w+)$/i;
  const EMAIL = /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g;
  const ORG = /\b(university|college|department|professor|prof\.|dean|faculty|inc\b|llc|corporation|company|hiring manager|human resources|hr team|recruit)/i;

  // A rough test for "names an employer": an organization word, or "at/with/join Somename"
  const NAMED = /\b(?:University|College|Library|Department|Inc|LLC|Ltd|Corp|Corporation|Hospital|School)\b|\b(?:at|with|join|from|behalf of) (?!(?:Mon|Tues|Wednes|Thurs|Fri|Satur|Sun)day|Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec|I\b)[A-Z][a-zA-Z&]+/;

  const RULES = [
    { id: "check", w: 3, name: "Sends you a check to deposit",
      why: "The check looks real and the money may show in your account, then the bank finds out it's fake. You owe the bank everything you spent.",
      re: [/\b(?:deposit|cash)\s+(?:(?:the|a|this|our|your|that)\s+)?(?:\w+\s+)?che(?:ck|que)s?\b/gi,
           /\b(?:send|mail|issue|email|receive|get|sending|mailing)\b[^.\n]{0,30}\b(?:a|the|your)\s+(?!background|credit|reference|security|safety|pay|first|status)(?:\w+\s+)?(?:check|cheque)\b(?![\s-]*(?:in|out|list)\b)/gi,
           /\b(?:cashier'?s|certified|electronic|e-?)\s?che(?:ck|que)\b/gi, /\bmobile deposit\b/gi] },
    { id: "gift", w: 3, name: "Wants gift cards",
      why: "No real employer pays or gets paid in gift cards. Once someone has the code, the money is gone.",
      re: [/\b(?:buy|purchase|get|pick up|send|scratch)\b[^.\n]{0,60}\bgift cards?\b/gi,
           /\bgift cards?\b[^.\n]{0,60}\b(?:codes?|pins?|photos?|pictures?|scratch)\b/gi] },
    { id: "back", w: 3, name: "Asks you to send money on",
      why: "This is how the fake check scam ends: you send on real money before the fake payment bounces.",
      re: [/\b(?:send|wire|transfer|return|refund|forward)\b[^.\n]{0,40}\b(?:balance|remaining|remainder|excess|difference|rest of the (?:money|funds)|left ?over|funds back|money back)\b/gi] },
    { id: "fee", w: 3, name: "You have to pay to get the job",
      why: "Honest employers don't charge you to apply, train or start.",
      re: [/\b(?:registration|application|training|processing|onboarding|activation|enrollment|equipment|background check)\s+(?:fee|deposit)s?\b/gi,
           /\bpay\b[^.\n]{0,30}\bfor (?:your|the) (?:training|equipment|background check|certification|starter kit|laptop)\b/gi,
           /\brefundable (?:fee|deposit)\b/gi] },
    { id: "private", w: 3, name: "Asks for ID, bank or password details",
      why: "Employers need some of this after you're hired, through a proper form. Asking in an email or text points to identity theft.",
      re: [/\bsocial security (?:number|no\b|#)/gi, /\bSSN\b/g, /\bbank(?:ing)? (?:login|password|account (?:number|details|info\w*)|details|info\w*|name)\b/gi,
           /\b(?:account|routing) number\b/gi, /\bonline banking\b/gi, /\b(?:your|email) password\b/gi,
           /\b(?:send|provide|attach|photo|picture|copy|front and back)\b[^.\n]{0,40}\b(?:driver'?s licen[sc]e|passport|valid id|id card)\b/gi] },
    { id: "ship", w: 3, name: "Packages sent to your home",
      why: "Reshipping jobs often move goods bought with stolen cards, and the first paycheck never comes.",
      re: [/\bre-?ship(?:ping|ment)?\b/gi, /\bpackages?\b[^.\n]{0,30}\b(?:to|at) your (?:home|house|address|residence|apartment)\b/gi] },
    { id: "task", w: 3, name: "Paid to like, rate or boost things online",
      why: "Task scams show you fake earnings, then ask you to put in your own money to unlock them.",
      re: [/\b(?:optimi[sz]e|optimi[sz]ing|rate|rating|boost|boosting|like|liking|review|reviewing)\b[^.\n]{0,30}\b(?:apps?|products?|hotels?|videos?|merchants?|listings?)\b[^.\n]{0,60}(?:\bearn|\bcommission|\$)/gi,
           /\bearn\b[^.\n]{0,60}\b(?:liking|rating|boosting|optimi[sz]ing)\b/gi] },
    { id: "payapp", w: 2, name: "Money through an app, wire or crypto",
      why: "These payments are fast and hard to get back, which is why scammers like them.",
      re: [/\b(?:pay|paid|payment|send|sent|deposit|transfer|receive)\b[^.\n]{0,40}\b(?:zelle|cash ?app|venmo|western union|moneygram|bitcoin|usdt|crypto(?:currency)?)\b/gi] },
    { id: "text", w: 2, name: "Moves you to text or a chat app",
      why: "Getting you off school email means your school can't spot or block what comes next.",
      re: [/\b(?:text|message|contact|reach|add|write|chat|continue|interview)\b[^.\n]{0,60}\b(?:whats ?app|telegram|signal|google chat|hangouts?|wechat)\b/gi,
           /\b(?:text|sms)\s+(?:me|us|him|her|the|your|prof\w*|dr|mr|ms|mrs)\b/gi, /\btext\s+\(?\d{3}/gi,
           /\b(?:via|by|through)\s+(?:text|sms)\b/gi, /\bsend (?:a|an|your)\b[^.\n]{0,50}\btext\b(?: message)?/gi] },
    { id: "details", w: 2, name: "Collects your details before any interview",
      why: "Fake research jobs nearly always ask for this same list: name, email, phone, department, year of study.",
      re: [/\bfull name\b[\s\S]{0,140}?\b(?:year of study|years? of study|department|age|sex|gender|phone(?: number)?|mobile|cell|home address|contact address)\b/gi,
           /\b(?:personal|alternat(?:e|ive)|private|non-?school|non-?edu)\s+e-?mail\b/gi] },
    { id: "nointerview", w: 2, name: "You're hired before they've met you",
      why: "Real employers interview people. An instant yes means they want something other than your work.",
      re: [/\b(?:no interview|without (?:an |any )?interview|selected candidate)\b/gi,
           /\byou(?:'ve| have| are| were)(?: been)? (?:selected|hired|chosen|shortlisted|accepted)\b(?![^.\n]{0,25}\b(?:interview|phone|next (?:step|round|stage)))/gi] },
    { id: "gotyou", w: 2, name: "Vague about how they found you",
      why: "Scammers say a school office passed on your address to sound trusted.",
      re: [/\b(?:got|received|obtained)\s+your\s+(?:e-?mail|contact|info\w*|name|details|number|r[eé]sum[eé])\b[^.\n]{0,50}/gi] },
    { id: "replyyes", w: 2, name: "Just wants any reply",
      why: "Replying shows your number or address is active. The FTC warns about job texts that ask for a quick YES.",
      re: [/\b(?:reply|respond|text|answer)\b[^.\n]{0,20}["'“”‘’]?\b(?:YES|INTERESTED)\b/g, /\breply (?:with )?["'“‘](?:yes|interested)/gi] },
    { id: "away", w: 2, name: "The boss can't meet you",
      why: "Being away is the excuse for why everything happens by message and with your money.",
      re: [/\b(?:I am|I'm|am|is|he is|she is)\s+(?:currently\s+)?(?:out of (?:town|state|the country)|away on|travell?ing|overseas|abroad)\b/gi] },
    { id: "link", w: 2, name: "Shortened link",
      why: "A short link hides where it really goes.",
      re: [/\b(?:https?:\/\/)?(?:bit\.ly|tinyurl\.com|t\.co|cutt\.ly|rb\.gy|is\.gd|shorturl\.at)\/\S+/gi] },
    { id: "flatter", w: 1, name: "Praise that fits anyone",
      why: "If they'd really read your profile, they'd say what stood out. This line can go to thousands of people.",
      re: [/\byour (?:profile|background|resume|cv|experience)\b[^.\n]{0,25}\b(?:relevant|match(?:es)?|(?:good|great|perfect|strong) fit|impress(?:ed|ive)|stood out|caught)\b/gi] },
    { id: "urgent", w: 1, name: "Rushes you",
      why: "Pressure stops you from checking.",
      re: [/\burgent(?:ly)?\b/gi, /\b(?:act|respond|reply|apply) (?:now|fast|immediately|asap)\b/gi, /\blimited (?:slots?|spots?|positions?)\b/gi, /\bslots? (?:is|are) limited\b/gi, /\bfirst[- ]come,? first[- ]served?\b/gi] },
    { id: "generic", w: 1, name: "Doesn't know your name",
      why: "The same message probably went to thousands of students.",
      re: [/^[ \t]*(?:dear|hello|hi|hey|attention|greetings)[ ,]+(?:dear )?(?:students?|candidates?|applicants?|selected candidate|sir|madam|friend|job seeker)\b/gim] },
    { id: "anyone", w: 1, name: "Anyone can do it",
      why: "Good pay with no skills needed is the bait. Some real jobs say this too, so it counts for little by itself.",
      re: [/\bno (?:prior |previous )?(?:experience|skills?|qualifications?)\b(?: (?:is |are )?(?:needed|required|necessary))?/gi, /\b(?:any|all) (?:departments?|majors?)\b/gi] }
  ];

  // "We will never ask you to buy gift cards" is advice, not a request.
  const negated = (t, i) => {
    const clause = t.slice(Math.max(0, i - 60), i).split(/[.,;:!?\n]/).pop();
    return /\b(?:never|not|don't|doesn't|won't|no|without|avoid)\b/i.test(clause.replace(/’/g, "'"));
  };

  const num = s => parseFloat(s.replace(/,/g, ""));

  function payRule(t) {
    const out = [], per = [];
    for (const m of t.matchAll(/\$\s?([\d,]+(?:\.\d+)?)(?:\s*(?:-|–|to)\s*\$?[\d,]+(?:\.\d+)?)?\s*(?:usd\s*)?(?:\/|per|a|an|every|each|in)?\s*(week(?:ly)?|wk|day|daily)\b/gi))
      per.push({ m, amt: num(m[1]), day: /^da/i.test(m[2]) });
    if (!per.length) for (const m of t.matchAll(/\b(weekly|daily)\b[^.\n$]{0,25}\$\s?([\d,]+(?:\.\d+)?)/gi))
      per.push({ m, amt: num(m[2]), day: /^d/i.test(m[1]) });
    const h = /(\d{1,2})(?:\s*(?:-|–|to)\s*(\d{1,2}))?\s*(?:hours?|hrs?)\b(?:\s*(?:\/|per|a|each|every)?\s*(day|daily))?/i.exec(t);
    for (const p of per) {
      let hours = h ? +(h[2] || h[1]) : 0;
      if (hours && h[3] && !p.day) hours *= 5;
      const rate = hours ? p.amt / hours : 0;
      if (rate >= 30) out.push({ w: 3, m: p.m, name: `Pay works out to about $${Math.round(rate)} an hour`, why: `That's for ${hours} hours${p.day ? "" : " a week"}. Most student jobs pay by the hour, and nowhere near that much.` });
      else if (!rate && p.amt >= (p.day ? 100 : 200)) out.push({ w: 2, m: p.m, name: "Flat pay with no hours given", why: "Campus jobs normally list an hourly rate. A round weekly figure with no hours is common in fake ones." });
    }
    return out;
  }

  function checkMessage(text, sender) {
    const t = String(text || "").replace(/[’‘]/g, "'"), from = String(sender || "").trim(); // same length, so positions still match
    const signs = [], marks = [];
    const add = (id, w, name, why, ms) => {
      let s = signs.find(x => x.id === id);
      if (!s) signs.push(s = { id, w, name, why });
      ms.forEach(m => marks.push({ id, a: m.index, b: m.index + m[0].length }));
    };
    for (const r of RULES) {
      const ms = r.re.flatMap(re => [...t.matchAll(re)]).filter(m => r.id === "nointerview" || r.id === "anyone" || !negated(t, m.index));
      if (ms.length) add(r.id, r.w, r.name, r.why, ms);
    }
    const pay = payRule(t);
    if (pay.length) { const p = pay.sort((a, b) => b.w - a.w)[0]; add("pay", p.w, p.name, p.why, [p.m]); }

    const inBody = [...t.matchAll(EMAIL)].filter(m => FREE.test(m[0]));
    const fromFree = (from.match(EMAIL) || []).some(e => FREE.test(e));
    if (fromFree || inBody.length) {
      const claims = ORG.test(t + " " + from);
      add("free", claims ? 3 : 2, claims ? "Claims an organization, uses a free email" : "Uses a free email address",
        "Professors and companies write from their own domain, such as uwm.edu. Anyone can open a Gmail account in any name.", inBody);
      if (fromFree) signs.find(s => s.id === "free").sender = true;
    }
    // Cold recruiter messages: what matters is what they leave out
    const pitch = [...t.matchAll(/\b(?:I am|I'm|we are|we're) (?:currently |urgently )?(?:hiring|recruiting|looking for)\b/gi)];
    const workDomain = (from.match(EMAIL) || []).some(e => !FREE.test(e));
    if ((pitch.length || signs.some(s => s.id === "flatter")) && !workDomain && !NAMED.test(t)) {
      add("nocompany", 1, "Doesn't say which company", "A real recruiter can tell you who the job is with. Without a name, you have nothing to check.", pitch);
      const cv = [...t.matchAll(/\b(?:share|send|forward|provide)\b[^.\n]{0,30}\b(?:cv|resume|r\u00e9sum\u00e9)\b/gi)];
      if (cv.length) add("cvfirst", 1, "Wants your resume before saying who they are", "A resume has your phone, email and work history. Find out who's asking first.", cv);
    }

    signs.sort((a, b) => b.w - a.w);
    const score = signs.reduce((n, s) => n + s.w, 0);
    const level = signs.some(s => s.w === 3) || score >= 4 ? "high" : score >= 2 ? "some" : score ? "low" : "none";
    return { level, score, signs, marks: marks.sort((a, b) => a.a - b.a || b.b - a.b) };
  }

  root.checkMessage = checkMessage;
  if (typeof module !== "undefined") module.exports = { checkMessage };
})(typeof window !== "undefined" ? window : globalThis);
