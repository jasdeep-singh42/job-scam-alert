// Run with: node test.js
// These messages were written for testing. The scams follow patterns described in published
// university and FTC alerts; none is a copy of a real email. Add real ones to real-messages.json.
const fs = require("fs");
const { checkMessage } = require("./rules.js");
const { makeReply } = require("./reply.js");
const scam = [
  ["prof, text", "", "The Department of Computer Science needs student research assistants to work remotely for $350 weekly. Text Professor Lane at (555) 555-0101 with your full name, email address, year of study and department."],
  ["gmail prof", "deptsecretary@gmail.com", "Our biology department is hiring a part time assistant. Tasks are simple and done from home. Write back for the job description."],
  ["signal", "", "Dean's Office has an opening, $400 a week for 10 hours. Contact Prof. Ruiz on Signal to receive the job description."],
  ["PA", "tw20985@gmail.com", "I got your email from the school admin, who said you are an honest person. I need a flexible assistant, $300 weekly. Reply with your phone number and personal email."],
  ["check", "", "I will mail you a check for supplies. Deposit the check, keep $400 as your pay and send the remaining balance to the vendor."],
  ["gift cards", "", "I'm in a meeting. Please pick up five Apple gift cards and send me a photo of the codes. I'll pay you back today."],
  ["recruiter text", "", "Hi, I'm a recruiter for a well known retailer. Remote online assessor role, $200 a day, flexible. Reply YES for details."],
  ["task", "", "Earn $150 daily by rating hotels and boosting apps from your phone. Payment in USDT."],
  ["fee", "", "Welcome aboard! Before training starts, a refundable deposit of $75 is needed for your laptop."],
  ["reship", "", "Shipping coordinator, work from home. Packages arrive at your home and you relabel them. Monthly pay."],
  ["ssn", "", "You have been selected for the data entry role. Send your social security number and bank account details so we can set up payroll."],
  ["architects", "", "Your resume was reviewed and you have been chosen for an online interview. Data clerk, $1,000 a week. Text us your full name, year of study and department."],
  ["recruiter, no company", "", "Hi Sam, I am hiring a Data Engineer. $100,000 to $145,000 a year, remote. Your profile looks relevant. Please share your updated CV, location and notice period."],
  ["no grammar mistakes", "", "Dear student, we are pleased to offer a remote position. No experience is required and slots are limited. Kindly share your alternate email to proceed."],
];
const real = [
  ["named recruiter", "", "Hi Sam, I'm hiring a summer analyst at Northfield Foods in Milwaukee. The posting is on Handshake. If you're interested, please send your resume."],
  ["library", "jobs@uwm.edu", "The library is hiring student desk assistants for spring. Pay is $13 an hour, 10 to 15 hours a week. Apply on Handshake by January 20."],
  ["interview", "maria@insurer.example", "Hi Sam, thanks for applying to our IT internship. You have been selected for an interview. Are you free Tuesday at 2 pm? We'll meet at our Milwaukee office."],
  ["offer", "hr@factory.example", "We're glad to offer you the summer internship at $27 an hour, 40 hours a week. Your offer letter is in the Workday portal. A background check is required before you start."],
  ["lab", "lab@uwm.edu", "My lab has an opening for an undergraduate who knows some Python. Please send your resume and a short note on your interests. We can meet in person in Bolton Hall."],
  ["security notice", "help@uwm.edu", "Reminder: we will never ask for your password. Do not buy gift cards for anyone who emails you, and don't deposit a check from someone you haven't met."],
  ["tutor", "tutoring@uwm.edu", "No experience needed, we train you. Tutors earn $14 an hour and choose their own hours. Open to all majors."],
  ["stipend", "reu@wisc.edu", "The summer research program runs ten weeks, 40 hours a week, with a stipend of $600 per week plus housing. Apply through the program website."],
  ["cafe", "", "Thanks for stopping by the cafe! Can you come in Thursday for a quick chat with our manager? It's $15 an hour plus tips."],
  ["driver", "ops@uwm.edu", "Campus shuttle drivers need a valid driver's license and a clean record. $18 an hour. Apply on Handshake."],
  ["payroll", "payroll@uwm.edu", "Set up direct deposit in the HR portal before your first shift. Check your schedule and bring your I-9 documents to the office in person."],
  ["fintech", "talent@payments.example", "We're looking for security interns to work on Cash App fraud detection. Applications close February 1. $52 an hour, in person or remote."],
  ["career fair", "set@uwm.edu", "The spring career fair is February 11 in the Union. Bring copies of your resume. Attendees can enter a drawing for an Amazon gift card."],
];
let bad = 0;
const run = (list, wantFlag, label) => {
  let ok = 0;
  for (const [name, from, text] of list) {
    const r = checkMessage(text, from), flagged = r.level === "high" || r.level === "some";
    if (flagged === wantFlag) ok++; else { bad++; console.log("  WRONG", name, r.level, r.signs.map(s => s.id).join(", ")); }
  }
  console.log(`${label}: ${ok} of ${list.length} right`);
};
run(scam, true, "Practice scams flagged");
run(real, false, "Practice genuine messages left alone");
if (fs.existsSync("real-messages.json")) {
  const d = JSON.parse(fs.readFileSync("real-messages.json", "utf8"));
  for (const [k, w] of [["scam", true], ["genuine", false]]) run((d[k] || []).map((m, i) => [`#${i + 1}`, m.from, m.text]), w, `Real ${k} messages`);
}
// Replies: none for strong scams, and never any private details
let rep = 0, all = [...scam, ...real];
for (const [name, from, text] of all) {
  const r = checkMessage(text, from), d = makeReply(text, r, { student: true });
  if (d.send === (r.level !== "high") && !/undefined|social security|bank/i.test(d.text)) rep++; else { bad++; console.log("  WRONG REPLY", name); }
}
console.log(`Replies: ${rep} of ${all.length} right`);
process.exit(bad ? 1 : 0);
