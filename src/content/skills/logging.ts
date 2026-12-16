import type { Skill } from '../types';

// Core skills of the central logging lesson. Lab: log01 (10.0.20.50) receives on TCP and UDP 514
// and files remote messages under /var/log/remote/HOST/PROGRAM.log; rtr01, ns1, srv01 and dock01
// forward everything over TCP with a memory queue (/etc/rsyslog.d/50-central.conf).

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'logging-classify-pri',
    title: 'Classify a message by facility and priority, and decode its PRI number',
    why: 'Every rsyslog rule selects on facility and priority, and a capture or raw log line only shows you the PRI number. You need to go both ways to predict which rule a message hits.',
    teach: `
Every syslog message carries two labels, chosen by the program that logs it.

- The **facility** says what kind of program sent it. The numbers are fixed by the standard: kern 0, user 1, mail 2, daemon 3, auth 4, syslog 5, lpr 6, news 7, uucp 8, cron 9, authpriv 10, ftp 11, and local0 to local7 are 16 to 23.
- The **priority** (severity) says how serious it is, from 0 (most severe) to 7: emerg 0, alert 1, crit 2, err 3, warning 4, notice 5, info 6, debug 7.

Notice that a **lower** severity number means **more** serious. That matters when you read selectors later: "warning or more severe" means numbers 0 to 4.

On the wire both labels travel as one number in angle brackets at the start of the message, the **PRI**:

1. To encode: PRI = facility × 8 + severity. auth.info is 4 × 8 + 6 = 38, written \`<38>\`.
2. To decode: divide the PRI by 8. The whole-number result is the facility, the remainder is the severity. \`<38>\`: 38 ÷ 8 = 4 remainder 6, so facility 4 (auth), severity 6 (info).

Why multiply by 8? There are exactly 8 severities (0 to 7), so the severity fits in the lowest three bits and the facility sits above them. That's also why decoding never gives a remainder above 7.

Which facility does a program use? sshd logs to auth, sudo and PAM to authpriv, the kernel to kern, cron to cron, most daemons to daemon. \`logger\` uses user.notice unless you pass \`-p\`.
`,
    example: {
      problem: 'A capture on log01 shows a datagram that starts with `<86>`. Which facility and priority is it, and which program family probably sent it?',
      steps: [
        'Divide by 8: 86 ÷ 8 = 10, remainder 6 (because 10 × 8 = 80, and 86 − 80 = 6).',
        'Facility 10 is **authpriv**.',
        'Severity 6 is **info**.',
        'authpriv is where sudo and PAM log, so this is most likely a sudo or PAM session message.',
      ],
      answer: '`<86>` is authpriv.info: an authentication message such as a sudo or PAM session line.',
    },
    drills: [
      {
        id: 'logging-classify-pri-d1', kind: 'text', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'What PRI value does a message of **authpriv.notice** carry?',
        accept: ['85', '<85>'], placeholder: 'number',
        explanation: 'authpriv is facility 10 and notice is severity 5. PRI = 10 × 8 + 5 = 85, written <85>.',
      },
      {
        id: 'logging-classify-pri-d2', kind: 'text', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'A script runs `logger -t backup "done"` with no `-p`. What PRI value does the message carry?',
        accept: ['13', '<13>'], placeholder: 'number',
        explanation: 'logger defaults to user.notice. user is facility 1 and notice is severity 5, so PRI = 1 × 8 + 5 = 13.',
      },
      {
        id: 'logging-classify-pri-d3', kind: 'text', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills'],
        prompt: 'A raw message starts with `<134>`. Write its facility and priority in selector form (for example `mail.err`).',
        accept: ['local0.info'], placeholder: 'facility.priority',
        explanation: '134 ÷ 8 = 16 remainder 6. Facility 16 is local0, severity 6 is info, so local0.info.',
      },
      {
        id: 'logging-classify-pri-d4', kind: 'multi', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Which of these severities count as **warning or more severe**? Select all that apply.',
        options: [
          { text: 'crit', correct: true },
          { text: 'err', correct: true },
          { text: 'notice', misconception: 'notice is severity 5, one step less severe than warning (4).' },
          { text: 'debug', misconception: 'debug is severity 7, the least severe level of all.' },
        ],
        explanation: 'Lower numbers are more severe. warning is 4, so "warning or more severe" covers 0 to 4: emerg, alert, crit, err and warning.',
      },
    ],
  },
  {
    id: 'logging-read-selector',
    title: 'Read a selector and say which messages a rule handles',
    why: 'A wrong selector is the commonest way to lose logs without any error: the rule is valid, rsyslog is running, and the messages you need are filtered out.',
    teach: `
A rule is a **selector** on the left and an **action** on the right. To read the selector, take it apart in this order:

1. **Split on semicolons.** \`*.info;mail.none\` is two parts, read left to right.
2. **In each part, the left of the dot is the facility**, or a comma list of facilities (\`auth,authpriv\`), or \`*\` for all of them.
3. **The right of the dot is the priority**, and it means **that priority or more severe**. \`kern.warning\` matches kern at warning, err, crit, alert and emerg. Two variations: \`=info\` means exactly info and nothing else, and \`none\` means no priority at all, which excludes the facility.
4. **Later parts override earlier ones for the facilities they name.** In \`*.*;auth,authpriv.none\`, the first part takes everything, then the second part takes auth and authpriv out again. Facilities the later part doesn't name keep what the earlier part gave them.

Then remember how rules combine: rsyslog runs through the rules **in order**, and **every** rule whose selector matches carries out its action. A message can land in three files and be forwarded too. Only a \`stop\` action ends processing for that message.

A practical habit: when a selector excludes something, test the exact facility with \`logger -p FACILITY.PRIORITY\`, not with logger's default user.notice, which would pass most selectors and prove nothing.
`,
    example: {
      problem: 'A RHEL server has this rule. Do **cron.err**, **daemon.debug** and **kern.notice** reach /var/log/messages?\n```\n*.info;mail.none;authpriv.none;cron.none   /var/log/messages\n```',
      steps: [
        'Split on semicolons: `*.info`, then `mail.none`, `authpriv.none`, `cron.none`.',
        '`*.info` takes every facility at info or more severe (severity 0 to 6).',
        'The three later parts remove mail, authpriv and cron entirely, whatever their priority.',
        'cron.err: cron was removed by `cron.none`, so **no**, even though err is above info.',
        'daemon.debug: daemon is not removed, but debug (7) is less severe than info (6), so **no**.',
        'kern.notice: kern is not removed and notice (5) is at least info, so **yes**.',
      ],
      answer: 'Only kern.notice is written to /var/log/messages. cron.err is excluded by cron.none and daemon.debug is below info.',
    },
    drills: [
      {
        id: 'logging-read-selector-d1', kind: 'multi', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Which messages does the selector `kern.warning` match? Select all that apply.',
        options: [
          { text: 'kern.err', correct: true },
          { text: 'kern.crit', correct: true },
          { text: 'kern.info', misconception: 'info is less severe than warning, and the selector only takes warning or more severe.' },
          { text: 'daemon.warning', misconception: 'The facility must match too: this selector only names kern.' },
        ],
        explanation: 'A plain priority means "this or more severe". err and crit are both more severe than warning; info is less severe, and daemon is another facility.',
      },
      {
        id: 'logging-read-selector-d2', kind: 'single', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'A rule is `mail.=err /var/log/mail.err`. Does a **mail.crit** message reach that file?',
        options: [
          { text: 'No: `=err` matches exactly err', correct: true },
          { text: 'Yes: crit is more severe than err', misconception: 'That is how a plain `mail.err` behaves. The `=` restricts the rule to exactly err.' },
        ],
        explanation: 'The `=` prefix turns "err or more severe" into "only err". mail.crit therefore does not match this rule (it may still match others).',
      },
      {
        id: 'logging-read-selector-d3', kind: 'text', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Write the selector that matches **cron messages at err or more severe**, and nothing else.',
        accept: ['cron.err', 'cron.error'], placeholder: 'selector',
        explanation: 'A plain priority already means "this or more severe", so `cron.err` covers err, crit, alert and emerg from cron.',
      },
      {
        id: 'logging-read-selector-d4', kind: 'text', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Write a selector that matches **every message except those of the cron facility**.',
        accept: ['*.*;cron.none', /^\*\.\*\s*;\s*cron\.none$/], placeholder: 'selector',
        explanation: 'Start with everything (`*.*`), then remove cron with a later part: `*.*;cron.none`. Later parts override earlier ones for the facilities they name.',
      },
      {
        id: 'logging-read-selector-d5', kind: 'multi', level: 'advanced', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'srv01 has these two rules, in this order. Which statements are true? Select all that apply.',
        exhibit: 'auth,authpriv.*            /var/log/auth.log\n*.*;auth,authpriv.none     -/var/log/syslog',
        options: [
          { text: 'An sshd login (auth.info) is written to /var/log/auth.log', correct: true },
          { text: 'A cron.info message is written to /var/log/syslog', correct: true },
          { text: 'The sshd login is also written to /var/log/syslog, because `*.*` comes first in that rule', misconception: 'Within one selector, later parts override earlier ones: `auth,authpriv.none` removes auth from the second rule.' },
          { text: 'cron.info never reaches /var/log/syslog because the first rule already matched something', misconception: 'cron does not match the first rule at all, and in any case every matching rule acts: rsyslog does not stop at the first match.' },
        ],
        explanation: 'The first rule takes only auth and authpriv. The second takes everything except those two. So authentication goes to auth.log only, and everything else, including cron, goes to syslog.',
      },
    ],
  },
  {
    id: 'logging-forwarding-rule',
    title: 'Write a forwarding rule with the right transport and queue',
    why: 'The forwarding rule decides whether a log server outage is a short delay or a permanent gap in the evidence. You need to write it so that failures are visible and messages survive.',
    teach: `
A forwarding rule is a selector followed by a forwarding action. There are two ways to write the action.

**Legacy form**, one line:
- \`*.* @log01.corp.lab:514\` forwards over **UDP** (one @).
- \`*.* @@log01.corp.lab:514\` forwards over **TCP** (two @).

**Modern form**, \`action(type="omfwd" ...)\`, which takes options:
\`\`\`
*.* action(type="omfwd" target="log01.corp.lab" port="514" protocol="tcp"
           queue.type="LinkedList" action.resumeRetryCount="-1")
\`\`\`

To choose the parts, work through three questions:

1. **Which messages?** Forward \`*.*\` and filter on the server. Excluding facilities on the sender usually removes exactly the authentication evidence someone will need later.
2. **Which transport?** Use TCP. UDP has no connection and no acknowledgement, so a dropped or unreceived datagram is gone and the sender never logs a problem. With TCP the sender notices a failed connection, logs it, and **suspends** the action.
3. **What happens while suspended?** By default an action has a **direct** queue, which means messages are **discarded** while it's suspended. \`queue.type="LinkedList"\` keeps them in memory and delivers the backlog after the outage. \`action.resumeRetryCount="-1"\` makes rsyslog keep retrying forever instead of giving up.

One limit to remember: a memory queue lives inside the rsyslogd process. If the sender's rsyslog restarts during an outage, whatever the queue held is lost. A disk-assisted queue (\`queue.filename=\` set) survives that.

After writing the rule, run \`rsyslogd -N1\` (rsyslog skips lines it can't parse and keeps running), restart rsyslog, and send a test with \`logger\`.
`,
    example: {
      problem: 'dock01 has `*.* @log01.corp.lab:514` in /etc/rsyslog.d/50-central.conf. log01 accepts both UDP and TCP. Rewrite it to match the other lab servers, and say what changes during a 15-minute log01 outage.',
      steps: [
        'One @ is UDP. During an outage dock01 keeps sending datagrams into nothing and never logs an error.',
        'Switch to TCP with `protocol="tcp"` so dock01 notices the failure and suspends the action.',
        'Add `queue.type="LinkedList"` so suspended messages are kept instead of discarded.',
        'Add `action.resumeRetryCount="-1"` so the action keeps retrying until log01 is back.',
        'Result: `*.* action(type="omfwd" target="log01.corp.lab" port="514" protocol="tcp" queue.type="LinkedList" action.resumeRetryCount="-1")`. Then `rsyslogd -N1`, `systemctl restart rsyslog`, and a `logger` test.',
      ],
      answer: 'Use the omfwd action with protocol="tcp", queue.type="LinkedList" and action.resumeRetryCount="-1". The 15 minutes of messages then wait in dock01\'s queue and arrive when log01 returns, instead of being lost silently.',
    },
    drills: [
      {
        id: 'logging-forwarding-rule-d1', kind: 'single', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Which of these rules forwards over **UDP**?',
        options: [
          { text: '`*.* @log01.corp.lab:514`', correct: true },
          { text: '`*.* @@log01.corp.lab:514`', misconception: 'Two @ signs mean TCP.' },
          { text: '`*.* action(type="omfwd" target="log01.corp.lab" port="514" protocol="tcp")`', misconception: 'protocol="tcp" says it plainly: this is TCP.' },
        ],
        explanation: 'In the legacy form, one @ is UDP and two are TCP. The omfwd action names the protocol directly.',
      },
      {
        id: 'logging-forwarding-rule-d2', kind: 'text', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Write the one-line legacy rule that forwards **every message** to **log01.corp.lab** over **TCP port 514**.',
        accept: ['*.* @@log01.corp.lab:514', /^\*\.\*\s+@@(log01\.corp\.lab|10\.0\.20\.50)(:514)?$/], placeholder: 'rule',
        explanation: '`*.*` selects everything and `@@host:514` forwards over TCP. (514 is the default port, so `:514` may be left out.)',
      },
      {
        id: 'logging-forwarding-rule-d3', kind: 'text', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'Which value of `action.resumeRetryCount` makes a suspended forwarding action keep retrying forever?',
        accept: ['-1', '"-1"'], placeholder: 'value',
        explanation: '`action.resumeRetryCount="-1"` means retry without limit. The default (0) gives up quickly.',
      },
      {
        id: 'logging-forwarding-rule-d4', kind: 'single', level: 'advanced', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/operate'],
        prompt: 'srv01 forwards over TCP with `queue.type="LinkedList"` and `action.resumeRetryCount="-1"`. log01 goes down for 20 minutes, and 10 minutes in, someone restarts rsyslog on srv01. Which messages from the outage reach log01 afterwards?',
        options: [
          { text: 'Only those logged after the restart: the memory queue\'s contents were lost when rsyslogd restarted', correct: true },
          { text: 'All of them: the queue keeps everything until log01 returns', misconception: 'A LinkedList queue lives in the process\'s memory. Restarting rsyslogd throws its contents away; only a disk-assisted queue survives.' },
          { text: 'None of them: TCP forwarding never delivers messages from an outage', misconception: 'With a queue and unlimited retries, TCP forwarding does deliver the backlog. Without a queue it would not.' },
        ],
        explanation: 'The first 10 minutes sat in memory and vanished with the restart. The new process queued the last 10 minutes and delivered them when log01 came back. A disk-assisted queue (queue.filename) would have kept both halves.',
      },
    ],
  },
  {
    id: 'logging-diagnose-sender',
    title: 'Find the failing hop from the sender\'s rsyslog messages',
    why: 'When messages stop arriving, the sender\'s own rsyslog log usually names the problem in one line. Reading it correctly tells you whether to look at DNS, the network, or the receiver.',
    teach: `
A message travels through hops: program → journal → rsyslog rules on the sender → network → the receiver's input → the receiver's rules and file. Each hop fails differently, and the sender's rsyslog reports some of them in its own log (\`journalctl -u rsyslog\`).

Read the sender's log and match the wording:

1. **"could not get addrinfo for hostname …"**: the target name doesn't resolve. The connection was never attempted. Check the name in the rule and \`getent hosts\`.
2. **"cannot connect to …:514: Connection timed out"**: SYNs got no answer. Something **dropped** them: usually the receiver's firewall, sometimes routing.
3. **"cannot connect to …:514: Connection refused"**: the receiver's kernel answered with a reset, because **nothing listens** on that port. Look at the receiver's input and module.
4. **"action … suspended"** follows 2 or 3: rsyslog stopped trying for now. **"resumed"** later means it recovered.
5. **No error at all, but messages missing**: the failure is somewhere the sender can't see. Either the rule uses UDP (no feedback), or the selector excludes the message, or rsyslog skipped a broken line.

Why does "refused" mean nothing listens while "timed out" means a drop? A host with no listener on a port sends back a TCP reset at once. A firewall that drops sends nothing, so the sender waits until it gives up.

To get evidence instead of guessing, create a test message with \`logger -t test probe\` (with \`-p\` if a facility matters) and follow it hop by hop: local log, sender's rsyslog log, receiver.
`,
    example: {
      problem: 'Nothing from ns1 has arrived on log01 since this morning. On ns1:\n```\n$ journalctl -u rsyslog -n 3\nrsyslogd[388]: cannot connect to log01.corp.lab:514: Connection timed out [v8.2302.0]\nrsyslogd[388]: action \'action-1-builtin:omfwd\' suspended (module \'builtin:omfwd\'), retry 0\n```\nThe other senders are fine. Where do you look?',
      steps: [
        'The error is "Connection timed out", so the name resolved (otherwise you would see "could not get addrinfo") and the SYNs went unanswered.',
        'A timeout means a drop, not a missing listener: the receiver would have answered a refusal at once.',
        'The other senders reach log01:514, so rsyslog on log01 is listening and its input works.',
        'What is different about ns1 is its path: a firewall rule on log01 that doesn\'t cover ns1\'s address, or a filter between the two networks.',
        'Check log01\'s `nft list ruleset` for the 514 accept rule and run `tcpdump -n port 514` on log01 while ns1 retries.',
      ],
      answer: 'A firewall (most likely log01\'s input rule) drops ns1\'s connections to 514. The receiver itself works, since other senders get through.',
    },
    drills: [
      {
        id: 'logging-diagnose-sender-d1', kind: 'single', level: 'beginner', concepts: ['logs.central', 'dns.resolution'], learn: ['lesson/logging/skills', 'lesson/logging/troubleshoot'],
        prompt: 'A sender logs `omfwd: could not get addrinfo for hostname \'log1.corp.lab\':\'514\': Name or service not known`. What is wrong?',
        options: [
          { text: 'The target name does not resolve: here it is misspelt (log1 instead of log01)', correct: true },
          { text: 'log01\'s firewall drops port 514', misconception: 'A drop gives "Connection timed out". This sender never got as far as connecting.' },
          { text: 'Nothing listens on log01:514', misconception: 'That gives "Connection refused", which needs a resolved address to connect to.' },
        ],
        explanation: '"could not get addrinfo" is a name lookup failure. Fix the target in the rule (or DNS), then test with logger.',
      },
      {
        id: 'logging-diagnose-sender-d2', kind: 'single', level: 'intermediate', concepts: ['logs.central', 'svc.listening'], learn: ['lesson/logging/skills', 'lesson/logging/troubleshoot'],
        prompt: 'All four senders log `cannot connect to log01.corp.lab:514: Connection refused`. Which check on log01 comes first?',
        options: [
          { text: '`ss -tulnp`: is rsyslogd listening on 514 at all?', correct: true },
          { text: '`nft list ruleset`: is 514 dropped?', misconception: 'A drop would give timeouts. "Refused" means log01 answered with a reset.' },
          { text: '`ls /var/log/remote/`: are the files there?', misconception: 'Nothing can be filed while no connection succeeds. Start with the listener.' },
        ],
        explanation: 'A refusal comes from the receiving host when no socket listens on the port. ss shows whether the input exists; rsyslogd -N1 then shows why it might be missing.',
      },
      {
        id: 'logging-diagnose-sender-d3', kind: 'multi', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/troubleshoot'],
        prompt: 'srv01\'s rsyslog log shows no errors at all, yet srv01\'s sudo messages never appear on log01. Which causes fit? Select all that apply.',
        options: [
          { text: 'The forwarding rule uses UDP and log01 doesn\'t receive the datagrams', correct: true },
          { text: 'The forwarding selector excludes authpriv', correct: true },
          { text: 'log01\'s firewall drops TCP 514', misconception: 'With TCP forwarding a drop produces "Connection timed out" and "suspended" on the sender.' },
          { text: 'log01 has no TCP input', misconception: 'A TCP sender would log "Connection refused" in that case.' },
        ],
        explanation: 'Silence on the sender means the failure is invisible to it: UDP gives no feedback, and a selector that leaves authpriv out is valid configuration. TCP failures always produce an error line.',
      },
      {
        id: 'logging-diagnose-sender-d4', kind: 'text', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/operate'],
        prompt: 'Type the `logger` command that sends a test message with facility and priority **authpriv.notice** and the tag **test** (any message text).',
        accept: [
          'logger -p authpriv.notice -t test "auth probe"',
          /^(sudo\s+)?logger\s+(-p\s+authpriv\.notice\s+-t\s+test|-t\s+test\s+-p\s+authpriv\.notice)\s+\S.*$/,
          /^(sudo\s+)?logger\s+(--priority[\s=]authpriv\.notice\s+--tag[\s=]test|--tag[\s=]test\s+--priority[\s=]authpriv\.notice)\s+\S.*$/,
        ],
        placeholder: 'command',
        explanation: '`-p` sets facility.priority and `-t` sets the tag, so `logger -p authpriv.notice -t test "auth probe"`. Testing with the facility that matters proves the selector lets it through.',
      },
      {
        id: 'logging-diagnose-sender-d5', kind: 'order', level: 'advanced', concepts: ['logs.central', 'svc.listening'], learn: ['lesson/logging/skills', 'lesson/logging/troubleshoot'],
        prompt: 'A test message from srv01 never shows up on log01. Put the checks in the order that follows the message.',
        items: [
          'logger -t test probe, then tail /var/log/syslog on srv01',
          'journalctl -u rsyslog and the forwarding rule on srv01',
          'ss -tulnp and rsyslogd -N1 on log01',
          'ls -l /var/log/remote/srv01/ on log01',
        ],
        explanation: 'Follow the message: did it reach the local log, did the sender forward it, is the receiver listening and configured, and where was it filed. The first check that fails is the broken hop.',
      },
    ],
  },
  {
    id: 'logging-receiver',
    title: 'Configure and check a log server\'s input, template and stop rule',
    why: 'The receiver is where all senders meet: one missing module line or a misplaced rule affects every host at once, and rsyslog will still report itself as running.',
    teach: `
A log server needs three things, and you check each one separately.

1. **A module, then an input.** \`module(load="imtcp")\` loads the TCP receiver code; \`input(type="imtcp" port="514")\` opens the socket. The module line must come first. An input whose module isn't loaded is an error that rsyslog reports and then **skips**: the daemon starts, logs locally, and listens on nothing. For UDP senders (pfSense, for example) you add \`imudp\` the same way.
2. **A template and a rule that uses it.** The template builds a file name from properties of the message:
\`\`\`
template(name="RemoteLogs" type="string" string="/var/log/remote/%HOSTNAME%/%PROGRAMNAME%.log")
:fromhost-ip, !isequal, "127.0.0.1" ?RemoteLogs
& stop
\`\`\`
The property filter selects messages that did **not** come from the server itself, \`?RemoteLogs\` writes them through the template, and \`& stop\` adds a second action to the same rule that ends processing.
3. **The right position.** Rules run in order and every match acts. The remote rule must come **before** the default rules, otherwise remote messages are also written into the server's own /var/log/syslog before \`stop\` is reached. On Debian, files in /etc/rsyslog.d are included above the default rules, which is why the lab puts this in 10-remote.conf.

Then check, in this order: \`rsyslogd -N1\` (does the configuration parse, are modules known?), \`ss -tulnp\` (is rsyslogd listening on 514?), the firewall (is 514 accepted from the sender networks only?), and a \`logger\` test from a sender to see the file appear.

Remember where the file name comes from: %HOSTNAME% is the host name **the sender wrote into the message**, not a verified identity.
`,
    example: {
      problem: 'After a rebuild, log01 receives nothing. Its 10-remote.conf starts like this, and `rsyslogd -N1` prints one error:\n```\ninput(type="imtcp" port="514")\nmodule(load="imtcp")\n...\nrsyslogd: input module name \'imtcp\' is unknown\n```\nExplain the symptom and the fix.',
      steps: [
        'rsyslog reads the configuration top to bottom. When it reaches `input(type="imtcp")`, the imtcp module isn\'t loaded yet.',
        'It reports "input module name \'imtcp\' is unknown" and skips that input, then carries on.',
        'So rsyslogd runs normally, but no socket is opened: `ss -tulnp` shows nothing on 514 and senders get "Connection refused".',
        'Fix: put `module(load="imtcp")` above the input, run `rsyslogd -N1` again (no errors), restart rsyslog, and confirm with `ss -tulnp`.',
      ],
      answer: 'The input comes before its module, so rsyslog skipped it and listens on nothing. Swap the two lines, validate, restart, and check the listener.',
    },
    drills: [
      {
        id: 'logging-receiver-d1', kind: 'order', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'log01\'s 10-remote.conf sets up the listener first and then the rule that files remote messages. Put its lines in order, so that each line comes after anything it depends on.',
        items: [
          'module(load="imtcp")',
          'input(type="imtcp" port="514")',
          'template(name="RemoteLogs" type="string" string="/var/log/remote/%HOSTNAME%/%PROGRAMNAME%.log")',
          ':fromhost-ip, !isequal, "127.0.0.1" ?RemoteLogs',
          '& stop',
        ],
        explanation: 'The module before its input, the template before the rule that names it, and `& stop` directly after that rule so it applies to the same messages.',
      },
      {
        id: 'logging-receiver-d2', kind: 'text', level: 'beginner', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'With log01\'s RemoteLogs template, **named** on **ns1** logs a message. Which file on log01 does it go into?',
        accept: ['/var/log/remote/ns1/named.log'], placeholder: 'path',
        explanation: 'The template is /var/log/remote/%HOSTNAME%/%PROGRAMNAME%.log. HOSTNAME is ns1 and PROGRAMNAME is named.',
      },
      {
        id: 'logging-receiver-d3', kind: 'text', level: 'intermediate', concepts: ['logs.central', 'svc.listening'], learn: ['lesson/logging/skills', 'lesson/logging/operate'],
        prompt: 'On log01, type the `ss` command that lists **listening TCP and UDP** sockets, numerically, with the owning process.',
        accept: ['ss -tulnp', /^(sudo\s+)?ss\s+-(?=[tulnp]{5}$)(?=[a-z]*t)(?=[a-z]*u)(?=[a-z]*l)(?=[a-z]*n)(?=[a-z]*p)[tulnp]{5}$/], placeholder: 'command',
        explanation: '`ss -tulnp`: t for TCP, u for UDP, l for listening, n for numbers, p for the process. You should see rsyslogd on 514.',
      },
      {
        id: 'logging-receiver-d4', kind: 'single', level: 'intermediate', concepts: ['logs.central'], learn: ['lesson/logging/skills', 'lesson/logging/internals'],
        prompt: 'An admin moved the remote rule (the `?RemoteLogs` line and `& stop`) to the very end of /etc/rsyslog.conf, after Debian\'s default rules. Where do messages from srv01 end up now?',
        options: [
          { text: 'In /var/log/remote/srv01/ and also in log01\'s own /var/log/syslog', correct: true },
          { text: 'Only in /var/log/remote/srv01/, because `& stop` prevents everything else', misconception: '`stop` only ends processing from that point on. The default rules earlier in the file have already written the message.' },
          { text: 'Only in log01\'s /var/log/syslog, because the first matching rule wins', misconception: 'rsyslog does not stop at the first match: every matching rule acts, so the remote rule still writes its file.' },
        ],
        explanation: 'Rules run in order and every match acts. The default rules come first and write remote messages into log01\'s own files; the remote rule then files them again and stops. Put it before the defaults.',
      },
      {
        id: 'logging-receiver-d5', kind: 'single', level: 'advanced', concepts: ['logs.central', 'fw.path'], learn: ['lesson/logging/skills', 'lesson/logging/deploy'],
        prompt: 'You enable remote logging on pfSense towards log01 (10.0.20.50:514). log01 only has the imtcp input, and its firewall only accepts TCP 514. What must change on log01?',
        options: [
          { text: 'Load imudp, add `input(type="imudp" port="514")`, and accept UDP 514 from the firewall\'s address', correct: true },
          { text: 'Nothing: imtcp also receives UDP on the same port', misconception: 'imtcp opens a TCP socket only. UDP datagrams need imudp.' },
          { text: 'Add `& stop` after the template rule', misconception: 'That controls where received messages are filed. Here nothing is received at all.' },
          { text: 'Restart rsyslog so it notices the new sender', misconception: 'Receivers don\'t need to know senders in advance; what is missing is a UDP listener and a firewall rule.' },
        ],
        explanation: 'pfSense sends syslog over UDP. log01 needs a UDP input (module and input) and an accept rule for UDP 514 from pfSense, otherwise the datagrams are dropped or answered with ICMP port unreachable and lost.',
      },
    ],
  },
];
