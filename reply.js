// Writes a safe reply to a job message, using what rules.js found and what the message leaves out.
// Strong scams get no reply: answering only tells the sender that the address works.
(function (root) {
  function makeReply(text, result, opts) {
    const o = opts || {}, t = String(text || ""), has = id => result.signs.some(s => s.id === id);
    if (result.level === "high") return { send: false, text: "" };
    const end = "\n\nThank you" + (o.name ? ",\n" + o.name : "");
    if (o.kind === "no") return { send: true, text: "Hi,\n\nThanks for getting in touch. I'm not interested in this role, so please take me off your list." + end };

    const invite = /\binterview\b/i.test(t) && !has("nointerview");
    const ask = [], say = [];
    if (has("nocompany")) ask.push("Which company is this job with?");
    if (has("free")) ask.push("Could you write to me from your company or school email address?");
    if (has("link")) ask.push("Could you send the full web address instead of a short link?");
    else if (!/\bhandshake\b|\bposting\b|https?:\/\/|\bportal\b|\bwebsite\b/i.test(t)) ask.push("Could you send me a link to the official job posting?");
    if (!/\$\s?\d/.test(t)) ask.push("What does the job pay, and how many hours a week is it?");
    if (has("gotyou")) ask.push("Who gave you my contact details?");
    if (has("payapp")) ask.push("How are employees normally paid?");
    if (invite) ask.push("Could you confirm the time, the place and who I'll be meeting?");
    else if (has("nointerview") || has("away")) ask.push("Could we set up a video call before I decide?");
    if (has("text")) say.push("I'd like to keep this on email for now.");
    if (has("cvfirst") || has("details")) say.push("I'm happy to share more about myself once I've seen those details.");

    const open = invite ? "Thanks for the interview invitation. I'm interested." : "Thanks for reaching out about this job.";
    const student = o.student && !invite ? " I'm currently a college student, so I'd like to check that it's a good fit." : "";
    const body = ask.length === 1 ? "\n\n" + ask[0]
      : ask.length ? "\n\nBefore we go further, could you help me with a few questions?\n\n" + ask.map(q => "- " + q).join("\n")
      : invite ? "" : "\n\nI'm interested. What are the next steps?";
    return { send: true, text: "Hi,\n\n" + open + student + body + (say.length ? "\n\n" + say.join(" ") : "") + end };
  }
  root.makeReply = makeReply;
  if (typeof module !== "undefined") module.exports = { makeReply };
})(typeof window !== "undefined" ? window : globalThis);
