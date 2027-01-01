# Job scam checker

Paste a job email or text and see the warning signs of a scam, explained in plain words, with what to do next. If the message might be real, it also drafts a safe reply. Made for college students, who are often sent fake research assistant and personal assistant jobs.

- Runs fully in the browser. Messages are never sent or saved.
- No login, no AI key, no build step.
- Ignores spelling and grammar on purpose: honest people make mistakes, and scammers can write perfectly.

## Files
- `index.html`: the page
- `rules.js`: the warning signs, their weights and the scoring
- `reply.js`: writes the reply from what the rules found and what the message leaves out
- `test.js`: practice messages, run with `node test.js`

## How it scores
Each sign is strong (3), medium (2) or weak (1). One strong sign, or a total of 4 or more, gives "Strong signs of a scam". A total of 2 or 3 gives "Be careful".

## Replies
Strong scams get no reply, because answering shows the address works. Other messages get a draft that asks for what is missing, such as the company name or the official posting. The site never sends anything: you copy the reply and send it yourself.

## Testing
The practice messages were written for this project from patterns in published alerts. They are not real emails, so passing them does not measure real-world accuracy. To measure that, add real messages with personal details removed to `real-messages.json`:

    {"scam": [{"from": "", "text": ""}], "genuine": [{"from": "", "text": ""}]}

## Limits
It only knows patterns in `rules.js`. It can miss new tricks and can flag real jobs.

## Sources
UWM, Brown, Cornell, UC Berkeley and Binghamton scam alerts, and the FTC's job scam guidance. Independent student project, not affiliated with any of them.
