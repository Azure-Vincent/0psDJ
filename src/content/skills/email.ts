import type { Skill } from '../types';

// Core skills of the email lesson. Lab: mail01 (10.0.20.25) is the corp.lab mail server (MX 10
// mail01.corp.lab.). Postfix delivers into ~/Maildir/, sends outside mail through the relay ext01
// (relayhost = [203.0.113.80]) and borrows Dovecot's auth socket (private/auth) for logins on 587.
// Dovecot serves IMAP (143) and IMAPS (993) with mail_location = maildir:~/Maildir. ws01
// (10.0.10.25) sends with swaks and reads with curl imaps://. Alias: sales -> dana, alice.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'email-reply-codes',
    title: 'Read an SMTP reply code and say what the sender will do next',
    why: 'Every step of an SMTP conversation ends in a reply code, and the first digit decides whether mail is delivered, retried for days, or bounced. Reading it is how you tell a delay from a loss.',
    teach: `
An SMTP server answers every command with a three-digit code and some text. Read it in this order:

1. **The first digit is the outcome.**
   - **2xx**: done. 220 is the greeting banner, 250 means the command succeeded, 235 means the login succeeded.
   - **3xx**: go on, I need more. 354 after DATA means "send the message now, end it with a line containing only a dot".
   - **4xx**: temporary failure. The sending server **keeps the message and retries later**.
   - **5xx**: permanent failure. The sender **gives up** and, for a server, returns the message to its author (a bounce).
2. **The enhanced status code** after it (such as 5.1.1 or 4.7.1) gives more detail. Its first digit repeats the class (2, 4 or 5); 5.1.1 is "bad destination mailbox", x.7.x codes are about security and policy.
3. **The text** is for humans. Postfix puts the useful part there: "User unknown in local recipient table", "Relay access denied".

A dash after the code, as in \`250-STARTTLS\`, means "more lines follow"; the last line of the reply has a space after the code instead. That's how an EHLO reply lists the server's extensions.

The point to remember: a message is the receiving server's responsibility only after the **250 that follows the final dot** ("250 2.0.0 Ok: queued as 3F2A81C0D4"). A 250 after RCPT TO only accepts that one recipient; nothing has been stored yet.

Why does Postfix use 454 (temporary) for "Relay access denied" by default? Its default relay rule is defer_unauth_destination, so a misconfiguration delays mail instead of bouncing it, which gives you time to fix it.
`,
    example: {
      problem: 'A partner\'s server sends to corp.lab and its log shows this exchange with mail01. What happens to each recipient?\n```\n-> RCPT TO:<dana@corp.lab>\n<- 250 2.1.5 Ok\n-> RCPT TO:<dnaa@corp.lab>\n<- 550 5.1.1 <dnaa@corp.lab>: Recipient address rejected: User unknown in local recipient table\n-> DATA\n<- 354 End data with <CR><LF>.<CR><LF>\n-> (message) .\n<- 250 2.0.0 Ok: queued as 7C21D0A3F2\n```',
      steps: [
        'RCPT TO dana: 250, so dana is accepted as a recipient.',
        'RCPT TO dnaa: 550, a 5xx code. That recipient is refused permanently: the address doesn\'t exist (enhanced code 5.1.1).',
        'DATA: 354 means mail01 is waiting for the message content.',
        'After the final dot: 250 … queued as 7C21D0A3F2. mail01 has stored the message and is now responsible for delivering it, to dana only.',
        'The sending server will not retry dnaa (5xx is permanent); it tells its own user that this one address failed.',
      ],
      answer: 'dana gets the message (queued as 7C21D0A3F2). dnaa@corp.lab was rejected permanently and the sender is told; nothing is retried for it.',
    },
    drills: [
      {
        id: 'email-reply-codes-d1', kind: 'text', level: 'beginner', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'Which **first digit** of an SMTP reply code means a permanent failure, after which the sender gives up?',
        accept: ['5', '5xx', 'five'], placeholder: 'digit',
        explanation: '5xx is permanent: the sending server stops trying and bounces the message. 4xx would be retried.',
      },
      {
        id: 'email-reply-codes-d2', kind: 'single', level: 'beginner', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'The client sent `DATA` and the server answered `354 End data with <CR><LF>.<CR><LF>`. What does the server expect now?',
        options: [
          { text: 'The headers and body of the message, ended by a line with a single dot', correct: true },
          { text: 'Nothing: the message has been accepted', misconception: '3xx means "go on". Acceptance comes as a 250 after the final dot.' },
          { text: 'A new RCPT TO for the next recipient', misconception: 'Recipients are given before DATA. Once DATA is accepted, only the message content follows.' },
        ],
        explanation: '354 is an intermediate reply: the server is ready for the content. It answers 250 … queued once it has the whole message.',
      },
      {
        id: 'email-reply-codes-d3', kind: 'single', level: 'intermediate', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'mail01 tries to hand a message to a remote server, which answers the recipient with `451 4.3.0 Temporary lookup failure`. What does mail01 do?',
        options: [
          { text: 'Keeps the message in its queue as deferred and retries later', correct: true },
          { text: 'Bounces the message to the sender at once', misconception: 'Only 5xx replies cause an immediate bounce. 4xx means "try again later".' },
          { text: 'Deletes the message silently', misconception: 'Postfix never drops accepted mail silently. A 4xx keeps it in the queue.' },
        ],
        explanation: '4xx is temporary. The message stays in mail01\'s queue (mailq shows it with the reason) and is retried; only after days of failure is it returned.',
      },
      {
        id: 'email-reply-codes-d4', kind: 'single', level: 'intermediate', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'At which reply has the receiving server taken responsibility for delivering the message?',
        options: [
          { text: '`250 2.0.0 Ok: queued as 3F2A81C0D4` after the final dot', correct: true },
          { text: '`250 2.1.5 Ok` after RCPT TO', misconception: 'That accepts one recipient. No message content has been sent or stored yet.' },
          { text: '`354 End data with <CR><LF>.<CR><LF>`', misconception: '354 only says "send the content now".' },
          { text: '`220 mail01.corp.lab ESMTP Postfix`', misconception: 'That is the greeting when the connection opens.' },
        ],
        explanation: 'Postfix writes the message to its queue on disk before it sends that 250. From then on a crash or outage only delays delivery.',
      },
    ],
  },
  {
    id: 'email-relay-decision',
    title: 'Predict whether Postfix accepts a recipient or refuses to relay',
    why: '"Relay access denied" is the most reported mail error, and it is usually correct behaviour. You need to tell a working relay check from a broken setup, and spot settings that would make the server an open relay.',
    teach: `
For each RCPT TO, Postfix asks a short series of questions. Go through them in order:

1. **Is the recipient's domain one of ours?** That's \`mydestination\` (for mail01: \`$myhostname, $mydomain, localhost.$mydomain, localhost\`, so corp.lab). If yes, the mail is for **local delivery** and anyone may send it, from anywhere, without logging in. That's how the rest of the Internet delivers to you on port 25.
   - Then the address must exist: a Unix account, or an alias in /etc/aliases.db. Otherwise: **550 5.1.1 User unknown in local recipient table**.
2. **Otherwise the mail is to be relayed** (passed on to another domain). Postfix only relays if:
   - the client's address is in \`mynetworks\` (trusted, in the lab only localhost), or
   - the client **logged in** (permit_sasl_authenticated).
3. **Anything else**: **454 4.7.1 Relay access denied**.

Now add the port. Port 25 runs with the rules above. Port 587 (submission) has its own overrides in master.cf: TLS is required before anything else ("530 5.7.0 Must issue a STARTTLS command first"), and relaying is \`permit_sasl_authenticated,reject\`, so only logged-in users send there.

What turns a server into an **open relay**? Anything that lets unauthenticated strangers through step 2: \`mynetworks\` that covers addresses you don't control, or relay restrictions that end in \`permit\`. Spammers find such servers within hours.

\`relayhost\` is not part of this decision. It only says where outgoing mail goes after it has been accepted.
`,
    example: {
      problem: 'mail01 has mynetworks = localhost only. Predict the answer to each RCPT TO.\n1. A server on the Internet, port 25, no login: `RCPT TO:<dana@corp.lab>`\n2. ws01, port 25, no login: `RCPT TO:<partner@example.net>`\n3. alice on ws01, port 587, STARTTLS and logged in: `RCPT TO:<partner@example.net>`\n4. alice, port 587, logged in: `RCPT TO:<nobody@corp.lab>` (no such account or alias)',
      steps: [
        '1: corp.lab is in mydestination, so it\'s local delivery and needs no login. dana exists: **250 2.1.5 Ok**.',
        '2: example.net is not ours, so it\'s relaying. ws01 (10.0.10.25) is not in mynetworks and hasn\'t logged in: **454 4.7.1 Relay access denied**. Correct behaviour.',
        '3: relaying again, but alice is logged in, so permit_sasl_authenticated applies: **250 2.1.5 Ok**.',
        '4: corp.lab is local, but nobody is neither an account nor an alias: **550 5.1.1 User unknown in local recipient table**. Logging in doesn\'t create addresses.',
      ],
      answer: '1 accepted, 2 Relay access denied (454), 3 accepted, 4 User unknown (550).',
    },
    drills: [
      {
        id: 'email-relay-decision-d1', kind: 'single', level: 'beginner', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'A mail server at a partner company connects to mail01 on port 25 without logging in and sends `RCPT TO:<alice@corp.lab>`. What does mail01 answer?',
        options: [
          { text: '250: corp.lab is mail01\'s own domain, so no login is needed', correct: true },
          { text: '454 Relay access denied: the partner is not logged in', misconception: 'A login is only needed to send to other domains. Mail for mail01\'s own domains is accepted from anyone.' },
          { text: '530 Must issue a STARTTLS command first', misconception: 'That is port 587\'s rule. Port 25 does not require TLS.' },
        ],
        explanation: 'corp.lab is in mydestination, so this is local delivery. Port 25 must accept it, or no one outside could send you mail.',
      },
      {
        id: 'email-relay-decision-d2', kind: 'single', level: 'beginner', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'From ws01, `swaks --to bob@example.org --server mail01.corp.lab` (port 25, no login) ends with `454 4.7.1 <bob@example.org>: Relay access denied`. What should the user do?',
        options: [
          { text: 'Send through port 587 with STARTTLS and a login', correct: true },
          { text: 'Ask for ws01\'s network to be added to mynetworks', misconception: 'That would let every machine on that network send anywhere without a login: a step towards an open relay.' },
          { text: 'Ask for example.org to be added to mydestination', misconception: 'mydestination lists domains delivered on this server. mail01 would then try to deliver bob locally and reject him as unknown.' },
        ],
        explanation: 'mail01 is correctly refusing to relay for an unauthenticated client. Users send on 587, where logging in permits relaying.',
      },
      {
        id: 'email-relay-decision-d3', kind: 'text', level: 'intermediate', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/troubleshoot'],
        prompt: 'alice, logged in on 587, sends to **salse@corp.lab** (a typo for sales). Which **three-digit code** does mail01 answer to that RCPT TO?',
        accept: ['550'], placeholder: 'code',
        explanation: 'corp.lab is local, so Postfix looks up salse: no account and no alias. It answers 550 5.1.1 User unknown in local recipient table.',
      },
      {
        id: 'email-relay-decision-d4', kind: 'multi', level: 'advanced', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/config'],
        prompt: 'Someone sets `mynetworks = 127.0.0.0/8 10.0.0.0/16` on mail01 "to make printers work". Which consequences follow? Select all that apply.',
        options: [
          { text: 'Any host in 10.0.0.0/16 can relay through port 25 to any domain without logging in', correct: true },
          { text: 'An infected workstation inside the network can send spam through mail01 without credentials', correct: true },
          { text: 'Any host on the Internet can now relay through mail01', misconception: 'Only addresses in mynetworks are trusted. Internet addresses are outside 10.0.0.0/16 and are still refused.' },
          { text: 'Logged-in users on 587 can no longer relay', misconception: 'mynetworks adds trust; it doesn\'t remove permit_sasl_authenticated for logged-in users.' },
        ],
        explanation: 'mynetworks is "trusted to relay without a login". Widening it to the whole internal range makes every internal host, compromised or not, a trusted sender. Prefer a login for the printers, or list only their addresses.',
      },
    ],
  },
  {
    id: 'email-follow-queue-id',
    title: 'Follow one message through mail.log by its queue ID',
    why: '"I sent it, they never got it" is answered in mail.log. One grep for the queue ID gives the message\'s whole history: who sent it, where it went and whether it arrived.',
    teach: `
When Postfix accepts a message it gives it a **queue ID** (such as 3F2A81C0D4) and quotes it in the final 250 reply. Every log line about that message starts with the same ID, so \`grep 3F2A81C0D4 /var/log/mail.log\` collects its history. Read the lines in order:

1. **smtpd** (or \`postfix/submission/smtpd\` on 587): \`client=…\`, who connected, and \`sasl_username=…\` if they logged in.
2. **cleanup**: \`message-id=<…>\`, the message's own ID, which you can also find in the recipient's copy.
3. **qmgr**: \`from=<…>, size=…, nrcpt=… (queue active)\`: the envelope sender and number of recipients.
4. **local** or **smtp**: one line **per recipient**, the delivery attempt:
   - \`to=<…>\` is the final address. \`orig_to=<…>\` appears when an alias expanded it.
   - \`relay=\` is where it went: \`local\`, or a host and port for smtp, or \`none\` if no connection was made.
   - \`status=\` is the outcome: **sent** (delivered), **deferred** (still in the queue, will retry; the reason follows in brackets) or **bounced** (returned to the sender).
   - For local delivery the bracket says **delivered to maildir** (~/Maildir) or **delivered to mailbox** (mbox, /var/mail/USER).
5. **qmgr: removed**: the message has left the queue, delivered or bounced.

Two cases where grep for an ID finds nothing: the message was **rejected** before it was queued (search for \`NOQUEUE: reject\` and the address instead), or it was never sent to this server at all.
`,
    example: {
      problem: 'alice says her mail to sales@corp.lab was "probably lost". You run `grep 3F2A81C0D4 /var/log/mail.log`:\n```\npostfix/submission/smtpd[901]: 3F2A81C0D4: client=ws01.corp.lab[10.0.10.25], sasl_method=PLAIN, sasl_username=alice\npostfix/cleanup[903]: 3F2A81C0D4: message-id=<20251019090211.000901@ws01.corp.lab>\npostfix/qmgr[640]: 3F2A81C0D4: from=<alice@corp.lab>, size=612, nrcpt=1 (queue active)\npostfix/local[905]: 3F2A81C0D4: to=<dana@corp.lab>, orig_to=<sales@corp.lab>, relay=local, delay=0.05, dsn=2.0.0, status=sent (delivered to maildir)\npostfix/local[905]: 3F2A81C0D4: to=<alice@corp.lab>, orig_to=<sales@corp.lab>, relay=local, delay=0.05, dsn=2.0.0, status=sent (delivered to maildir)\npostfix/qmgr[640]: 3F2A81C0D4: removed\n```\nWhat happened?',
      steps: [
        'smtpd: alice connected from ws01 through submission (587) and logged in as alice.',
        'qmgr: envelope sender alice@corp.lab, one recipient as sent (nrcpt=1).',
        'local: two delivery lines, both with orig_to=<sales@corp.lab>, so the alias expanded sales into dana and alice.',
        'Both say status=sent (delivered to maildir): the message is in ~dana/Maildir and ~alice/Maildir.',
        'qmgr: removed. Nothing is waiting. If dana says she can\'t see it, the next place to look is the reading side (IMAP and mail_location), not Postfix.',
      ],
      answer: 'Delivered: sales@ expanded to dana and alice, and both copies went into their Maildirs. Nothing was lost on the sending side.',
    },
    drills: [
      {
        id: 'email-follow-queue-id-d1', kind: 'text', level: 'beginner', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/operate'],
        prompt: 'swaks ended with `250 2.0.0 Ok: queued as 4B9C02D11E`. Type the command that shows every mail.log line about that message.',
        accept: [
          'grep 4B9C02D11E /var/log/mail.log',
          /^(sudo\s+)?grep\s+(-\w+\s+)?["']?4b9c02d11e["']?\s+\/var\/log\/mail\.log$/,
          /^(sudo\s+)?journalctl\s+.*-g\s+["']?4b9c02d11e["']?.*$/,
        ],
        placeholder: 'command',
        explanation: 'Every Postfix line about a message carries its queue ID, so `grep 4B9C02D11E /var/log/mail.log` returns its whole history.',
      },
      {
        id: 'email-follow-queue-id-d2', kind: 'single', level: 'intermediate', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/troubleshoot'],
        prompt: 'The delivery line for a message to partner@example.net ends like this. Where is the message, and what will happen?',
        exhibit: 'postfix/smtp[815]: 4B9C02D11E: to=<partner@example.net>, relay=none, delay=30, dsn=4.4.1, status=deferred (connect to 203.0.113.80[203.0.113.80]:25: Connection timed out)',
        options: [
          { text: 'Still in mail01\'s queue; Postfix retries it, and postqueue -f retries now once the relay is reachable', correct: true },
          { text: 'Bounced to the sender, because the relay did not answer', misconception: 'status=deferred, not bounced. A timeout is temporary, and the message waits in the queue.' },
          { text: 'Delivered to example.net, but late', misconception: 'relay=none means no connection was made at all. Nothing left mail01.' },
        ],
        explanation: 'deferred means the message stays queued and is retried (for up to 5 days). Here the relay 203.0.113.80 doesn\'t answer on 25: check that it is up and that outgoing 25 is allowed.',
      },
      {
        id: 'email-follow-queue-id-d3', kind: 'multi', level: 'intermediate', concepts: ['mail.smtp', 'mail.imap'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'Read this line. Which statements are true? Select all that apply.',
        exhibit: 'postfix/local[812]: 9D0E1F2A3B: to=<dana@corp.lab>, orig_to=<helpdesk@corp.lab>, relay=local, delay=0.04, dsn=2.0.0, status=sent (delivered to mailbox)',
        options: [
          { text: 'The message was addressed to helpdesk@corp.lab, an alias that includes dana', correct: true },
          { text: 'It was written to the mbox file /var/mail/dana', correct: true },
          { text: 'It was written to ~dana/Maildir', misconception: '"delivered to mailbox" is mbox delivery. Maildir delivery says "delivered to maildir".' },
          { text: 'It was passed to the relay for delivery', misconception: 'relay=local means the local delivery agent handled it on mail01.' },
        ],
        explanation: 'orig_to shows the address before alias expansion, and "delivered to mailbox" means mbox. If Dovecot reads Maildir, dana won\'t see it: home_mailbox = Maildir/ is missing.',
      },
      {
        id: 'email-follow-queue-id-d4', kind: 'single', level: 'advanced', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/operate'],
        prompt: 'A user forwards you the error "454 4.7.1 … Relay access denied" from a send attempt this morning. Which search in mail.log finds the event?',
        options: [
          { text: '`grep "NOQUEUE: reject" /var/log/mail.log` and look for the recipient address', correct: true },
          { text: '`grep` for the message\'s queue ID', misconception: 'A rejected message was never queued, so it never got a queue ID.' },
          { text: '`mailq`', misconception: 'mailq lists messages waiting in the queue. A rejected message was never in it.' },
        ],
        explanation: 'Rejections happen before queuing and are logged as "NOQUEUE: reject: RCPT from …" with the addresses and the reason.',
      },
    ],
  },
  {
    id: 'email-failing-step',
    title: 'Locate the failing step of a submission from swaks and the server log',
    why: 'A mail client only says "cannot send". swaks prints the whole dialogue, and the last line before it stops points at one component: the listener, TLS, the Dovecot link, the password, or the recipient.',
    teach: `
Sending on 587 and reading on 993 pass these steps in order. Find the first one that fails.

1. **Connect.** \`swaks --server mail01.corp.lab:587 --quit-after banner\`. "Connection refused" means nothing listens on that address: check \`ss -tlnp\` and \`postconf inet_interfaces\` (loopback-only listens on 127.0.0.1 only). A timeout means a firewall.
2. **TLS.** The EHLO reply must list STARTTLS. If it doesn't, Postfix couldn't load its certificate and key, and mail.log says "cannot get RSA private key … disabling TLS support". If you skip STARTTLS on 587, you get "530 5.7.0 Must issue a STARTTLS command first".
3. **Login.** After STARTTLS, smtpd connects to Dovecot's socket private/auth. If the socket is missing, smtpd logs "SASL: Connect to private/auth failed" and **exits**: swaks shows the connection closing right after TLS. "535 5.7.8 authentication failed" means the socket works and the password was wrong: test it with \`doveadm auth test USER\`.
4. **Recipient.** 550 User unknown (not an account, not in aliases.db) or 454 Relay access denied (not logged in).
5. **Delivery.** 250 queued, but nothing arrived: \`mailq\` and the delivery line in mail.log.
6. **Reading.** Delivered but invisible: home_mailbox and mail_location disagree. curl's IMAP "Login denied" without TLS: Dovecot refuses plaintext passwords on an unencrypted connection.

Why this order? Each step needs the one before it. Postfix only offers AUTH inside TLS (smtpd_tls_auth_only), so a TLS fault looks like "no AUTH" too. Fix the earliest failure first and test again.
`,
    example: {
      problem: 'After an upgrade, nobody can send. swaks from ws01 shows:\n```\n$ swaks --to dana@corp.lab --server mail01.corp.lab:587 --tls --auth-user alice --auth-password Mail-alice-26\n=== Connected to mail01.corp.lab.\n<-  220 mail01.corp.lab ESMTP Postfix (Debian/GNU)\n -> EHLO ws01.corp.lab\n<-  250-mail01.corp.lab … 250-STARTTLS … 250-ENHANCEDSTATUSCODES …\n -> STARTTLS\n<-  220 2.0.0 Ready to start TLS\n=== TLS started with cipher TLSv1.3:TLS_AES_256_GCM_SHA384:256\n ~> EHLO ws01.corp.lab\n*** Remote host closed connection unexpectedly.\n```\nWhich component do you look at?',
      steps: [
        'Connect works (220 banner) and TLS works (TLS started), so the listener, the certificate and the key are fine.',
        'The connection dies right after the EHLO inside TLS, before any AUTH reply. No 535, so the password was never checked.',
        'That is the moment smtpd sets up SASL by connecting to Dovecot\'s private/auth socket. When it can\'t, it exits and the client loses the connection.',
        'On mail01: `grep SASL /var/log/mail.log` for "Connect to private/auth failed", `ls -l /var/spool/postfix/private/` for the socket, and `doveconf -n` for the unix_listener in service auth.',
      ],
      answer: 'The SASL link to Dovecot: the private/auth socket is missing, so smtpd exits after STARTTLS. Restore the unix_listener in Dovecot\'s 10-master.conf and restart Dovecot.',
    },
    drills: [
      {
        id: 'email-failing-step-d1', kind: 'single', level: 'beginner', concepts: ['mail.smtp', 'tls.pki'], learn: ['lesson/email/skills', 'lesson/email/troubleshoot'],
        prompt: 'swaks to mail01:587 without `--tls` gets `530 5.7.0 Must issue a STARTTLS command first` after MAIL FROM. What is wrong?',
        options: [
          { text: 'Nothing on the server: 587 requires TLS, so the client must use STARTTLS (--tls)', correct: true },
          { text: 'The certificate and key on mail01 don\'t match', misconception: 'Then STARTTLS would be missing from the EHLO reply. Here the server is demanding it.' },
          { text: 'alice\'s password is wrong', misconception: 'No login was attempted. The server refuses to go on until TLS is in place.' },
        ],
        explanation: 'master.cf sets smtpd_tls_security_level=encrypt for submission. The server is enforcing its policy; the client has to start TLS first.',
      },
      {
        id: 'email-failing-step-d2', kind: 'text', level: 'intermediate', concepts: ['mail.imap'], learn: ['lesson/email/skills', 'lesson/email/operate'],
        prompt: 'swaks shows `535 5.7.8 Error: authentication failed` for dana. On mail01, type the Dovecot command that checks dana\'s password directly.',
        accept: ['doveadm auth test dana', /^(sudo\s+)?doveadm\s+auth\s+test\s+dana(\s+\S+)?$/], placeholder: 'command',
        explanation: '`doveadm auth test dana` asks Dovecot\'s auth service (the one Postfix uses) to check the password, without SMTP in between.',
      },
      {
        id: 'email-failing-step-d3', kind: 'single', level: 'intermediate', concepts: ['mail.smtp', 'svc.listening'], learn: ['lesson/email/skills', 'lesson/email/troubleshoot'],
        prompt: 'swaks from ws01 to mail01:587 gets `Connection refused`. On mail01, `ss -tlnp` shows master listening on 127.0.0.1:25 and 127.0.0.1:587 only. What fixes it?',
        options: [
          { text: '`postconf -e inet_interfaces=all`, then stop and start Postfix', correct: true },
          { text: 'Open 587 in mail01\'s firewall', misconception: 'A firewall drop gives a timeout. "Refused" with a 127.0.0.1-only listener means nothing listens on the network address.' },
          { text: '`postconf -e inet_interfaces=all` and `postfix reload`', misconception: 'master binds its sockets only at start. A reload leaves it on 127.0.0.1.' },
        ],
        explanation: 'inet_interfaces = loopback-only makes Postfix listen on 127.0.0.1. Change it to all and restart (stop/start); then ss shows 0.0.0.0:25 and :587.',
      },
      {
        id: 'email-failing-step-d4', kind: 'order', level: 'advanced', concepts: ['mail.smtp', 'mail.imap'], learn: ['lesson/email/skills', 'lesson/email/troubleshoot'],
        prompt: 'Put the checks in the order a message from alice to dana passes them.',
        items: [
          'TCP connection to mail01:587',
          'STARTTLS offered and TLS started',
          'AUTH checked by Dovecot through private/auth',
          'RCPT TO accepted (account or alias exists)',
          'Delivered into ~dana/Maildir (status=sent)',
          'dana reads it over IMAPS (993)',
        ],
        explanation: 'Connect, TLS, login, recipient, delivery, reading. Each needs the one before it, so the first failure is where to work.',
      },
    ],
  },
  {
    id: 'email-next-hop',
    title: 'Work out where Postfix sends a message next: mailbox, relay or MX',
    why: 'Mail that was accepted but never arrived is stuck at the next hop. Knowing which hop Postfix chose, and how it found it, tells you whether to check DNS, the relay, or the mailbox location.',
    teach: `
After a message is queued, Postfix picks a delivery route for each recipient:

1. **Recipient domain in mydestination?** It goes to the **local** delivery agent:
   - first the aliases (aliases.db), which may turn one address into several;
   - then the account's mailbox: with \`home_mailbox = Maildir/\`, into ~USER/Maildir/new/ (one file per message); without it, into the mbox file **/var/mail/USER**.
2. **Otherwise** it goes to the **smtp** agent, which needs a next-hop server:
   - If \`relayhost\` is set, **all** outside mail goes there. Square brackets matter: \`[203.0.113.80]\` or \`[smtp.example.net]\` means "connect to this host directly". Without brackets, Postfix first looks up the **MX** records of that name.
   - If relayhost is empty, Postfix looks up the **MX records of the recipient's domain** and tries them in order of **preference: lowest number first**. A domain with no MX record falls back to its address (A) record.

MX records look like \`example.net. IN MX 10 mx1.example.net.\` The number is the preference. \`dig +short MX example.net\` lists them.

If the next hop can't be reached, the message is **deferred**: it stays in the queue, \`mailq\` shows why, and Postfix retries for up to 5 days before bouncing it. After you fix the cause, \`postqueue -f\` retries everything at once.
`,
    example: {
      problem: 'mail01 has `relayhost = [203.0.113.80]` and `home_mailbox = Maildir/`. Where does each of these recipients\' copy go?\n1. dana@corp.lab\n2. sales@corp.lab (alias: dana, alice)\n3. partner@example.net',
      steps: [
        '1: corp.lab is in mydestination, so local delivery. No alias for dana; home_mailbox = Maildir/, so the file lands in ~dana/Maildir/new/.',
        '2: local as well. aliases.db expands sales into dana and alice, so two copies: ~dana/Maildir/new/ and ~alice/Maildir/new/.',
        '3: example.net is not local, so the smtp agent handles it. relayhost is set, so it goes to the relay, not to example.net\'s MX.',
        'The relay is in brackets, so Postfix connects straight to 203.0.113.80 port 25 (ext01), with no MX lookup.',
      ],
      answer: 'dana: her Maildir. sales: copies in dana\'s and alice\'s Maildirs. partner@example.net: handed to ext01 at 203.0.113.80:25.',
    },
    drills: [
      {
        id: 'email-next-hop-d1', kind: 'single', level: 'beginner', concepts: ['mail.smtp', 'dns.zone'], learn: ['lesson/email/skills', 'lesson/email/what'],
        prompt: 'A server without a relayhost delivers to example.org, whose MX records are below. Which host does it try first?',
        exhibit: 'example.org.  IN MX 20 mx2.example.org.\nexample.org.  IN MX 10 mx1.example.org.',
        options: [
          { text: 'mx1.example.org', correct: true },
          { text: 'mx2.example.org', misconception: 'A higher number is a lower preference. The lowest number is tried first.' },
          { text: 'example.org itself', misconception: 'The domain\'s own address is only used when it has no MX records at all.' },
        ],
        explanation: 'MX preference: lowest number first. mx2 (20) is the fallback if mx1 (10) can\'t be reached.',
      },
      {
        id: 'email-next-hop-d2', kind: 'text', level: 'beginner', concepts: ['dns.zone', 'dns.resolution'], learn: ['lesson/email/skills', 'lesson/email/operate'],
        prompt: 'Type the `dig` command that prints only the MX records of **corp.lab**, one per line.',
        accept: ['dig +short MX corp.lab', /^dig\s+(\+short\s+(mx|-t\s+mx)\s+corp\.lab\.?|(mx|-t\s+mx)\s+corp\.lab\.?\s+\+short|\+short\s+corp\.lab\.?\s+(mx|-t\s+mx)|corp\.lab\.?\s+(mx|-t\s+mx)\s+\+short)$/],
        placeholder: 'command',
        explanation: '`dig +short MX corp.lab` prints "10 mail01.corp.lab.": preference and host, nothing else.',
      },
      {
        id: 'email-next-hop-d3', kind: 'text', level: 'intermediate', concepts: ['mail.smtp', 'mail.imap'], learn: ['lesson/email/skills', 'lesson/email/internals'],
        prompt: 'On a new server `home_mailbox` is not set at all. Into which **file** does local delivery write mail for the user **erin**?',
        accept: ['/var/mail/erin', '/var/spool/mail/erin'], placeholder: 'path',
        explanation: 'Without home_mailbox, Postfix\'s local agent appends to the mbox file /var/mail/erin. Dovecot must then read mbox there, or Postfix must be set to Maildir/.',
      },
      {
        id: 'email-next-hop-d4', kind: 'single', level: 'intermediate', concepts: ['mail.smtp', 'dns.resolution'], learn: ['lesson/email/skills', 'lesson/email/config'],
        prompt: 'An admin writes `relayhost = smtp.provider.example` (no brackets). What does Postfix do with outside mail?',
        options: [
          { text: 'Looks up the MX records of smtp.provider.example and delivers to those', correct: true },
          { text: 'Connects directly to the address of smtp.provider.example', misconception: 'That is what the brackets do. Without them, Postfix treats the name as a domain and looks up its MX first.' },
          { text: 'Ignores the relayhost and uses each recipient domain\'s MX', misconception: 'A set relayhost is used for all outside mail, bracketed or not.' },
        ],
        explanation: 'Without brackets, a relayhost name goes through an MX lookup. For a relay you mean to contact directly, write [smtp.provider.example].',
      },
      {
        id: 'email-next-hop-d5', kind: 'single', level: 'advanced', concepts: ['mail.smtp'], learn: ['lesson/email/skills', 'lesson/email/troubleshoot'],
        prompt: 'ext01 (the relay) is down for six hours. alice sends three messages to partner@example.net in that time. What happens to them?',
        options: [
          { text: 'They wait in mail01\'s queue as deferred and are delivered when ext01 is back (or at once with postqueue -f)', correct: true },
          { text: 'They are bounced to alice after the first failed attempt', misconception: 'A connection failure is temporary. Postfix retries for up to 5 days before it bounces anything.' },
          { text: 'mail01 sends them directly to example.net\'s MX instead', misconception: 'With a relayhost set, Postfix does not fall back to MX delivery. All outside mail waits for the relay.' },
        ],
        explanation: 'An unreachable next hop means status=deferred. The messages stay queued and are retried; a six-hour outage only delays them.',
      },
    ],
  },
];
