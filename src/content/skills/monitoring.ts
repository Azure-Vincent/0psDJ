import type { Skill } from '../types';

// Core skills of the monitoring lesson. Lab: mon01 (10.0.20.55) runs Prometheus (:9090) and
// Alertmanager (:9093); node_exporter (:9100) runs on srv01, db01, fs01, mail01, bak01, log01 and
// mon01; pages go to oncall@corp.lab, tickets to ops-tickets@corp.lab through mail01; mon01 polls
// rtr01 by SNMP (community corp-mon, v3 user monitor).

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'monitoring-scrape-error',
    title: 'Explain why a target is down from up and its lastError',
    why: 'An InstanceDown alert can mean the server is broken, the exporter stopped, or only the monitoring path is cut. The scrape error tells you which, before you log in anywhere.',
    teach: `
For every scrape, Prometheus records the metric **up**: 1 when the scrape worked, 0 when it failed. The targets API (\`curl -s http://localhost:9090/api/v1/targets\` on mon01) also gives each target's **health** and **lastError**, the error text of the last failed scrape.

The error comes from the HTTP client, and its wording tells you how far the scrape got:

1. **"connect: connection refused"**: the target's host answered, but nothing listens on that port. The exporter is stopped, failed to start (an unknown flag in ARGS), or listens elsewhere. A firewall rule that **rejects** (rather than drops) also answers at once, usually reported as a refusal.
2. **"context deadline exceeded"**: no answer came within scrape_timeout (10 s). The packets were silently dropped (a firewall drop rule), or the exporter accepted the connection and then hung.
3. **"server returned HTTP status 404 Not Found"**: something answered HTTP, but not with /metrics. The target names the wrong port (another web server answered) or the wrong metrics_path.

Then confirm from both ends. On the target, \`curl -s localhost:9100/metrics | head\` proves the exporter itself works. From mon01, \`curl -m 5 http://HOST:9100/metrics\` takes the same path as the scrape. If the local curl works and the remote one times out, the path is the problem, not the server.

The query \`up == 0\` lists every target that is down right now. Remember that a comparison in PromQL **filters**: it returns only the series where the comparison is true, so an empty result means every target is up.
`,
    example: {
      problem: 'After a firewall change on fs01, InstanceDown fires for fs01.corp.lab:9100. The targets API shows `"health": "down"` and lastError `Get "http://fs01.corp.lab:9100/metrics": context deadline exceeded`. fs01\'s file shares work for the users. What is wrong?',
      steps: [
        '"context deadline exceeded" means no answer at all within the scrape timeout, not a refusal. So this is not a stopped exporter: that would give "connection refused".',
        'On fs01, `curl -s localhost:9100/metrics | head` prints metrics: the exporter runs and answers locally.',
        'From mon01, `curl -m 5 http://fs01.corp.lab:9100/metrics` times out. The path from mon01 to fs01:9100 drops the packets.',
        'The firewall change removed the rule that let 10.0.20.55 reach TCP 9100. Restore `ip saddr 10.0.20.55 tcp dport 9100 accept` (mon01 only), then watch up become 1 and the alert resolve.',
      ],
      answer: 'fs01 is fine; its firewall now drops mon01\'s scrapes. Restore the rule for TCP 9100 from mon01 only.',
    },
    drills: [
      {
        id: 'monitoring-scrape-error-d1', kind: 'single', level: 'beginner', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'db01\'s target shows lastError `dial tcp 10.0.20.35:9100: connect: connection refused`. What do you check first on db01?',
        options: [
          { text: 'Whether prometheus-node-exporter is running and listening on 9100', correct: true },
          { text: 'Whether a firewall drops packets from mon01', misconception: 'A drop gives no answer at all, which shows up as "context deadline exceeded". Refused means the host answered.' },
          { text: 'The alert rule for db01', misconception: 'Rules are evaluated on stored data. They cannot make a scrape fail.' },
          { text: 'The metrics_path in prometheus.yml', misconception: 'A wrong path would reach a listening web server and return an HTTP status such as 404, not a refused connection.' },
        ],
        explanation: 'Refused means nothing accepted the TCP connection on 9100. systemctl status prometheus-node-exporter and ss -tlnp on db01 show whether it runs and where it listens.',
      },
      {
        id: 'monitoring-scrape-error-d2', kind: 'single', level: 'beginner', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/troubleshoot'],
        prompt: 'A new target was added as `srv01.corp.lab:80`. Its lastError is `server returned HTTP status 404 Not Found`. What is wrong?',
        options: [
          { text: 'The target names the web server\'s port instead of the exporter\'s 9100', correct: true },
          { text: 'The exporter on srv01 is stopped', misconception: 'Something answered with an HTTP status, so a web server is listening on that port. A stopped exporter would mean refused.' },
          { text: 'srv01\'s firewall drops the scrape', misconception: 'A drop gives no answer and times out. Here a server answered.' },
        ],
        explanation: 'nginx on port 80 has no /metrics page and answers 404. The node job\'s target should be srv01.corp.lab:9100.',
      },
      {
        id: 'monitoring-scrape-error-d3', kind: 'text', level: 'intermediate', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/operate'],
        prompt: 'Write the PromQL expression that returns only the targets of the job **node** that are down.',
        accept: [
          'up{job="node"} == 0',
          /^up\s*\{\s*job\s*=\s*("node"|'node')\s*,?\s*\}\s*==\s*0$/i,
        ],
        placeholder: 'PromQL',
        explanation: 'The selector up{job="node"} picks the node job\'s up series, and == 0 filters them to those whose last scrape failed. An empty result means none are down.',
      },
      {
        id: 'monitoring-scrape-error-d4', kind: 'multi', level: 'intermediate', concepts: ['mon.metrics', 'fw.path'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'Which of these make a scrape fail with **"context deadline exceeded"**? Select all that apply.',
        options: [
          { text: 'An nftables rule on the target that drops TCP 9100 from mon01', correct: true },
          { text: 'An exporter that accepts the connection but never sends a response', correct: true },
          { text: 'The exporter service is stopped', misconception: 'With nothing listening, the target\'s kernel refuses the connection at once: "connection refused".' },
          { text: 'An nftables rule that rejects TCP 9100 from mon01', misconception: 'reject sends an error back immediately (reported as a refused connection, or "no route to host" for some reject types), so the scrape fails at once instead of timing out.' },
        ],
        explanation: 'A timeout needs silence: packets dropped on the way, or a hung exporter. Anything that answers quickly with an error (a closed port, a reject rule) is reported as refused.',
      },
    ],
  },
  {
    id: 'monitoring-promql',
    title: 'Turn a question into a PromQL expression and work out its value',
    why: 'Alerts, dashboards and capacity planning are all PromQL. Being able to predict what an expression returns is how you write rules that fire for the right reason.',
    teach: `
Build an expression in three steps, and check each step's result before adding the next.

1. **Select** the series: a metric name plus label matchers. \`node_filesystem_avail_bytes{mountpoint="/srv/backup"}\` gives one series per machine that has that mount point. Prometheus adds **job** and **instance** to every series; the exporter adds the rest.
2. **Compute.** Know the metric's type first.
   - A **gauge** goes up and down (free bytes, node_load1). Use its value directly: \`100 * (1 - avail / size)\` is the percentage used.
   - A **counter** only grows (names ending in _total, such as node_network_receive_bytes_total) and resets at reboot. Its raw value means little. \`rate(counter[5m])\` gives the average increase **per second** over the last 5 minutes: (value now − value 5 minutes ago) ÷ 300, with resets handled.
   - \`predict_linear(gauge[6h], 24*3600)\` fits a straight line through the last 6 hours and returns the value it predicts 24 hours from now. Below 0 for free space means "full within a day".
3. **Aggregate or filter.** \`sum by (instance) (…)\` adds series together and keeps only the instance label. A comparison such as \`> 90\` filters: only series where it is true are returned.

When two series are divided, PromQL matches them by their labels, so avail / size pairs each filesystem with its own size.

Work numbers by hand the same way the query would: percentage from the two gauges, rate as difference over seconds, time to full as free space over the rate of decrease.
`,
    example: {
      problem: 'bak01\'s backup disk reports `node_filesystem_avail_bytes{mountpoint="/srv/backup"}` = 120 GB and `node_filesystem_size_bytes` = 500 GB. Over the last 6 hours free space fell steadily by 3 GB per hour. What is the usage in percent, and does `predict_linear(node_filesystem_avail_bytes{mountpoint="/srv/backup"}[6h], 24*3600) < 0` return it?',
      steps: [
        'Usage: avail / size = 120 / 500 = 0.24, so 1 − 0.24 = 0.76, and 100 × 0.76 = **76%** used.',
        'predict_linear fits the 6-hour trend: −3 GB per hour. In 24 hours: 120 − (3 × 24) = 120 − 72 = **48 GB** predicted free.',
        '48 GB is not below 0, so the comparison filters this series out: the expression returns nothing for bak01.',
        'Time to full at this rate: 120 ÷ 3 = 40 hours. A "full within a day" rule stays quiet today and starts matching once the predicted value goes negative, which gives you about a day to act.',
      ],
      answer: '76% used. The prediction is 48 GB free in 24 hours, so the rule does not match yet; at this rate the disk is full in about 40 hours.',
    },
    drills: [
      {
        id: 'monitoring-promql-d1', kind: 'text', level: 'beginner', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A filesystem has `avail` = 12 GB and `size` = 80 GB. What does `100 * (1 - node_filesystem_avail_bytes / node_filesystem_size_bytes)` return for it?',
        accept: ['85', '85%', '85.0'], placeholder: 'number',
        explanation: '12 / 80 = 0.15. 1 − 0.15 = 0.85, and 100 × 0.85 = 85: the filesystem is 85% used.',
      },
      {
        id: 'monitoring-promql-d2', kind: 'text', level: 'intermediate', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'node_network_receive_bytes_total for eth0 on srv01 was 1,200,000 five minutes ago and is 1,500,000 now, rising steadily. About what value does `rate(node_network_receive_bytes_total{device="eth0"}[5m])` return, in bytes per second?',
        accept: ['1000', '1,000', '1000 b/s', '1000 bytes/s', '1000 bytes per second'], placeholder: 'bytes per second',
        explanation: 'The counter rose by 300,000 bytes in 300 seconds. 300,000 ÷ 300 = 1,000 bytes per second.',
      },
      {
        id: 'monitoring-promql-d3', kind: 'single', level: 'beginner', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'Which of these metrics is a counter that you should wrap in rate()?',
        options: [
          { text: 'node_network_transmit_bytes_total', correct: true },
          { text: 'node_load1', misconception: 'The load average goes up and down: it is a gauge, used as it is.' },
          { text: 'node_filesystem_avail_bytes', misconception: 'Free space rises and falls: a gauge. rate() on a gauge gives meaningless results.' },
          { text: 'up', misconception: 'up is 0 or 1 per scrape: a gauge.' },
        ],
        explanation: 'Bytes sent since boot only grow, which makes it a counter (the _total suffix says so). rate() turns it into bytes per second.',
      },
      {
        id: 'monitoring-promql-d4', kind: 'single', level: 'intermediate', concepts: ['mon.metrics'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'What labels does each result of `sum by (instance) (rate(node_cpu_seconds_total{mode!="idle"}[5m]))` carry?',
        options: [
          { text: 'Only instance', correct: true },
          { text: 'instance, job, cpu and mode', misconception: 'sum by (instance) adds the series up and keeps only the labels named in by(). cpu and mode are summed away.' },
          { text: 'None: sum returns one number', misconception: 'That is sum without by(). With by (instance) you get one result per machine.' },
          { text: 'instance and mode', misconception: 'mode is not in the by() list, so the busy modes are added together.' },
        ],
        explanation: 'One result per machine, labelled only with instance: the CPU seconds per second spent in every mode except idle, across all CPUs.',
      },
      {
        id: 'monitoring-promql-d5', kind: 'text', level: 'advanced', concepts: ['mon.metrics', 'mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A log disk has 30 GB free and has been losing 1.5 GB per hour, steadily, for the last 6 hours. At this rate, in how many hours will it be full?',
        accept: ['20', '20 hours', '20h', '20 h'], placeholder: 'hours',
        explanation: '30 ÷ 1.5 = 20 hours. predict_linear(…[6h], 24*3600) would predict 30 − 36 = −6 GB, so a "full within a day" rule matches now.',
      },
    ],
  },
  {
    id: 'monitoring-alert-timing',
    title: 'Predict when an alert goes pending, fires and reaches someone',
    why: 'People ask "why did nobody get paged?" and "why did it take three minutes?". Tracing an alert through its states and timers answers both, and tells you whether for: is set right.',
    teach: `
An alert rule passes through fixed states, each with its own timer.

1. **Evaluation.** Every evaluation_interval (15 s in the lab) Prometheus runs the rule's expression. Each series it returns is an alert.
2. **Pending.** A new alert starts as pending. It stays pending while the expression keeps returning that series.
3. **Firing.** Once it has been returned continuously for the rule's **for:** duration, it becomes firing and is sent to Alertmanager (and re-sent every minute while it lasts). A rule without for: fires at the first evaluation that returns the series.
4. **Back to nothing.** If the series disappears while pending, the alert is dropped and the next occurrence starts its for: from zero. Short blips never fire: that's the point of for:.
5. **Alertmanager** waits **group_wait** (30 s) before the first notification of a new group, so related alerts arrive together. Later changes to the group are sent at most every **group_interval** (5 m), and a group that is still firing is re-sent after **repeat_interval** (4 h).
6. **Resolved.** When the expression stops returning the series, the alert resolves, and with send_resolved a [RESOLVED] message goes out.

To estimate the first notification: the moment the condition became true, plus for:, plus group_wait. The scrape and evaluation intervals add up to a few tens of seconds more, so treat the answer as "about".

The trade-off is yours to choose: a longer for: removes false alarms, but delays real pages by the same amount.
`,
    example: {
      problem: 'srv01\'s exporter stops at 10:00:00. The rule is InstanceDown (`up == 0`, for: 2m, severity page). Scrapes and evaluations run every 15 s, group_wait is 30 s. When does oncall@corp.lab get the first mail, roughly?',
      steps: [
        'The next scrape after 10:00:00 fails, so up becomes 0 within 15 s.',
        'The next rule evaluation returns the series: the alert is pending from about 10:00:15 to 10:00:30.',
        'It must stay true for 2 minutes: it fires at about 10:02:15 to 10:02:30 and is sent to Alertmanager.',
        'Alertmanager routes it to oncall and waits group_wait (30 s): the mail goes out at about 10:02:45 to 10:03:00.',
        'So "about three minutes" is the design working as configured. To page faster you would shorten for:, and accept more false alarms.',
      ],
      answer: 'About 10:03: roughly 15–30 s to detect, 2 minutes of for:, and 30 s of group_wait.',
    },
    drills: [
      {
        id: 'monitoring-alert-timing-d1', kind: 'text', level: 'beginner', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'Ignoring scrape and evaluation intervals: a condition becomes true at 14:00:00 and stays true. The rule has for: 5m and Alertmanager\'s group_wait is 30 s. At what time is the first notification sent?',
        accept: ['14:05:30', /^14[:.]05[:.]30$/], placeholder: 'hh:mm:ss',
        explanation: '14:00:00 + 5 minutes of for: = firing at 14:05:00. Alertmanager then waits group_wait: 14:05:30.',
      },
      {
        id: 'monitoring-alert-timing-d2', kind: 'single', level: 'intermediate', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A rule has for: 5m. Its condition is true for 3 minutes, false for 1 minute, then true for another 3 minutes, then false. What happens?',
        options: [
          { text: 'The alert is pending twice and never fires', correct: true },
          { text: 'It fires after 5 minutes of true in total', misconception: 'for: needs the condition to hold continuously. When the series disappears, the pending alert is dropped and the count starts again.' },
          { text: 'It fires once the second period starts, because it was pending before', misconception: 'A pending alert does not keep its time through a false evaluation.' },
        ],
        explanation: 'Each run of 3 minutes is shorter than for: 5m, and the gap resets the timer. Nobody is notified.',
      },
      {
        id: 'monitoring-alert-timing-d3', kind: 'text', level: 'intermediate', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A ticket alert keeps firing for 10 hours. The route has repeat_interval 4h. How many [FIRING] notifications does that group send in those 10 hours (not counting [RESOLVED])?',
        accept: ['3', 'three'], placeholder: 'number',
        explanation: 'The first notification after group_wait, then a repeat about 4 hours later and another about 8 hours in. The next would be due at about 12 hours, after the alert ended.',
      },
      {
        id: 'monitoring-alert-timing-d4', kind: 'single', level: 'beginner', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A new rule has no for: line. When does its alert fire?',
        options: [
          { text: 'At the first evaluation where the expression returns the series', correct: true },
          { text: 'After the default for: of 5 minutes', misconception: 'The default for: is 0. Without it there is no pending phase.' },
          { text: 'Never: for: is required', misconception: 'for: is optional. Leaving it out means fire at once, which is why such rules tend to page for every blip.' },
        ],
        explanation: 'for: defaults to 0, so the alert fires immediately. Useful for conditions that are never a blip, risky for noisy ones.',
      },
    ],
  },
  {
    id: 'monitoring-alertmanager-route',
    title: 'Trace an alert through Alertmanager\'s routes, grouping, inhibition and silences',
    why: 'An alert that fires in Prometheus can still reach the wrong person, arrive as one mail or ten, or be suppressed without any error. You need to predict what Alertmanager does with a given set of labels.',
    teach: `
Alertmanager works on the alert's **labels** only. Take them and walk through the configuration in this order.

1. **Inhibition.** For each inhibit rule: if an alert matching the **source** matchers is firing, alerts matching the **target** matchers are muted, but only when the labels listed in **equal** have the same values on both. A muted alert is not sent.
2. **Silences.** A silence mutes every alert whose labels match **all** of its matchers, until it ends. \`amtool alert query -s\` shows suppressed alerts too.
3. **Routing.** Start at the top route. Check its child routes in order; the **first child whose matchers all match** takes the alert (unless it has continue: true). If no child matches, the parent's receiver is used.
4. **Grouping.** Inside the chosen route, alerts with the same values of the **group_by** labels form one group, and each group becomes one notification. group_by [alertname] puts all InstanceDown alerts into one mail; [alertname, instance] gives one mail per machine.

Here is a configuration in the style of the lab:
\`\`\`
route:
  receiver: oncall
  group_by: [alertname, instance]
  routes:
    - matchers: ['severity="ticket"']
      receiver: tickets
inhibit_rules:
  - source_matchers: ['alertname="InstanceDown"']
    target_matchers: ['alertname="BackupTooOld"']
    equal: [instance]
\`\`\`
To check your reasoning on the real system, \`amtool config routes test severity=ticket alertname=BackupTooOld\` prints the receiver that set of labels reaches.
`,
    example: {
      problem: 'With the configuration above, three alerts are firing:\n```\nInstanceDown   instance=fs01.corp.lab:9100  severity=page\nBackupTooOld   instance=fs01.corp.lab:9100  severity=ticket\nRootFilling    instance=db01.corp.lab:9100  severity=ticket\n```\nNo silences are active. What is sent, and to whom?',
      steps: [
        'Inhibition: InstanceDown is firing for fs01, and BackupTooOld has the same instance (fs01), so BackupTooOld for fs01 is muted. RootFilling is not a target of the rule.',
        'InstanceDown: severity=page does not match the child route (severity="ticket"), so the parent receiver **oncall** takes it.',
        'RootFilling: severity=ticket matches the child, so it goes to **tickets**.',
        'Grouping by alertname and instance puts each into its own group: one mail to oncall about fs01, one mail to tickets about db01.',
      ],
      answer: 'Two notifications: InstanceDown for fs01 to oncall, RootFilling for db01 to tickets. BackupTooOld for fs01 is inhibited.',
    },
    drills: [
      {
        id: 'monitoring-alertmanager-route-d1', kind: 'single', level: 'beginner', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'With the lab-style configuration, which receiver gets an alert with the labels `alertname="CertExpiring", severity="warning"`?',
        exhibit: 'route:\n  receiver: oncall\n  group_by: [alertname, instance]\n  routes:\n    - matchers: [\'severity="ticket"\']\n      receiver: tickets',
        options: [
          { text: 'oncall', correct: true },
          { text: 'tickets', misconception: 'The child route matches only severity="ticket". warning does not match it.' },
          { text: 'None: the alert is dropped', misconception: 'An alert that matches no child route falls back to the parent route\'s receiver.' },
        ],
        explanation: 'No child matches, so the top route\'s receiver, oncall, is used. If warnings should not page, add a child route for them.',
      },
      {
        id: 'monitoring-alertmanager-route-d2', kind: 'text', level: 'beginner', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A switch fails and InstanceDown fires for **four** servers at once. The route has `group_by: [alertname, instance]`. How many notifications does oncall get first?',
        accept: ['4', 'four'], placeholder: 'number',
        explanation: 'Each server has a different instance label, so there are four groups and four mails. With group_by [alertname] they would arrive as one.',
      },
      {
        id: 'monitoring-alertmanager-route-d3', kind: 'single', level: 'intermediate', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'With the inhibit rule from the lesson (source InstanceDown, target BackupTooOld, equal [instance]), InstanceDown fires for fs01 and BackupTooOld (severity=ticket) fires for **db01**. What happens to BackupTooOld for db01?',
        options: [
          { text: 'It is sent to tickets: the instances differ, so it is not inhibited', correct: true },
          { text: 'It is inhibited because an InstanceDown is firing', misconception: 'equal: [instance] requires the same instance on source and target. fs01 being down says nothing about db01\'s backups.' },
          { text: 'It is sent to oncall together with InstanceDown', misconception: 'Its severity=ticket routes it to tickets, and grouping only joins alerts within one route.' },
        ],
        explanation: 'Inhibition applies only when the equal labels match. db01\'s old backup is a real, separate problem and must be reported.',
      },
      {
        id: 'monitoring-alertmanager-route-d4', kind: 'multi', level: 'intermediate', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/operate'],
        prompt: 'A silence was created with `amtool silence add instance=srv01.corp.lab:9100 --duration=1h --comment="kernel update"`. Which alerts does it mute while it lasts? Select all that apply.',
        options: [
          { text: 'InstanceDown for srv01.corp.lab:9100', correct: true },
          { text: 'RootFilling for srv01.corp.lab:9100', correct: true },
          { text: 'InstanceDown for db01.corp.lab:9100', misconception: 'The silence matches only alerts whose instance label is srv01.corp.lab:9100.' },
          { text: 'Every alert of job node for the next hour', misconception: 'Only alerts matching all of the silence\'s matchers are muted, and its only matcher is the srv01 instance.' },
        ],
        explanation: 'A silence matches on labels, whatever the alertname: every alert carrying instance="srv01.corp.lab:9100" is muted for one hour, and nothing else.',
      },
      {
        id: 'monitoring-alertmanager-route-d5', kind: 'text', level: 'intermediate', concepts: ['mon.alerting'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/deploy'],
        prompt: 'On mon01, type the amtool command that shows which receiver an alert with the labels **severity=ticket** and **alertname=CertExpiring** would reach.',
        accept: [
          'amtool config routes test severity=ticket alertname=CertExpiring',
          /^amtool\s+config\s+routes\s+test(\s+--config\.file[= ]\S+)?\s+(severity="?ticket"?\s+alertname="?certexpiring"?|alertname="?certexpiring"?\s+severity="?ticket"?)$/i,
        ],
        placeholder: 'command',
        explanation: 'amtool config routes test walks the routing tree with the labels you give and prints the receiver, here tickets. It checks routing without sending anything.',
      },
    ],
  },
  {
    id: 'monitoring-snmp',
    title: 'Query an SNMP agent and read its answers',
    why: 'Routers, switches and UPSs are monitored by SNMP. You need to name the right OID, choose the version and credentials, read the numeric output, and tell a refusal from a silent timeout.',
    teach: `
An SNMP **manager** (mon01) sends requests over **UDP 161** to an **agent** (snmpd on rtr01). Each value has an **OID**, a position in a tree of numbers.

1. **Pick the OID.** Under 1.3.6.1.2.1 (mib-2): \`.1.1.5.0\` sysName, \`.1.1.3.0\` sysUpTime; the interface table \`.2.2.1\` with column .2 ifDescr, .8 ifOperStatus (1 up, 2 down), .10 ifInOctets, .16 ifOutOctets. A table cell is column OID + **row index**: \`.1.3.6.1.2.1.2.2.1.8.3\` is ifOperStatus of interface 3.
2. **Pick the command.** snmpget reads one OID (a scalar ends in .0). snmpwalk reads a whole subtree, for example a table column.
3. **Give version and credentials.** v2c: \`-v2c -c COMMUNITY\`. v3: \`-v3 -l LEVEL -u USER\`, with \`-a SHA -A PASS\` for authentication and \`-x AES -X PASS\` for privacy. The levels are noAuthNoPriv, authNoPriv (authenticated, not encrypted) and authPriv (authenticated and encrypted).
4. **Read the output.** With MIB loading off (Debian's default), names are numeric and start with iso: \`iso.3.6.1.2.1.2.2.1.8.3 = INTEGER: 2\`. To link a status to an interface, walk ifDescr and match the **same last number**.
5. **Read the failures.** v2c agents **ignore** requests they won't answer, so a wrong community, a source not allowed, an agent listening on 127.0.0.1 only and a firewall drop all look the same: "Timeout: No Response". SNMPv3 is more talkative: "Authentication failure" means a wrong passphrase or protocol; "authorizationError" means the user is valid but its level or view doesn't allow the request.
`,
    example: {
      problem: 'From mon01 you walk two columns of rtr01\'s interface table:\n```\n$ snmpwalk -v2c -c corp-mon rtr01.corp.lab .1.3.6.1.2.1.2.2.1.2\niso.3.6.1.2.1.2.2.1.2.1 = STRING: "lo"\niso.3.6.1.2.1.2.2.1.2.2 = STRING: "eth0"\niso.3.6.1.2.1.2.2.1.2.3 = STRING: "eth1"\n$ snmpwalk -v2c -c corp-mon rtr01.corp.lab .1.3.6.1.2.1.2.2.1.8\niso.3.6.1.2.1.2.2.1.8.1 = INTEGER: 1\niso.3.6.1.2.1.2.2.1.8.2 = INTEGER: 1\niso.3.6.1.2.1.2.2.1.8.3 = INTEGER: 2\n```\nWhich interface is down?',
      steps: [
        'The first walk is column .2, ifDescr: the interface names by row index. Index 1 is lo, 2 is eth0, 3 is eth1.',
        'The second walk is column .8, ifOperStatus. Index 1 and 2 are 1 (up), index 3 is 2 (down).',
        'Match the last number: index 3 in ifOperStatus is index 3 in ifDescr, which is eth1.',
        'To check that one value again later: `snmpget -v2c -c corp-mon rtr01.corp.lab .1.3.6.1.2.1.2.2.1.8.3`.',
      ],
      answer: 'eth1 (interface index 3) is down; lo and eth0 are up.',
    },
    drills: [
      {
        id: 'monitoring-snmp-d1', kind: 'text', level: 'beginner', concepts: ['mon.snmp'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'A switch answers these two walks. Which interface name is down?',
        exhibit: 'iso.3.6.1.2.1.2.2.1.2.1 = STRING: "port1"\niso.3.6.1.2.1.2.2.1.2.2 = STRING: "port2"\niso.3.6.1.2.1.2.2.1.2.3 = STRING: "port3"\niso.3.6.1.2.1.2.2.1.2.4 = STRING: "uplink"\niso.3.6.1.2.1.2.2.1.8.1 = INTEGER: 1\niso.3.6.1.2.1.2.2.1.8.2 = INTEGER: 2\niso.3.6.1.2.1.2.2.1.8.3 = INTEGER: 1\niso.3.6.1.2.1.2.2.1.8.4 = INTEGER: 1',
        accept: ['port2'], placeholder: 'interface name',
        explanation: 'Column .8 (ifOperStatus) is 2 (down) only at index 2. Index 2 in column .2 (ifDescr) is port2.',
      },
      {
        id: 'monitoring-snmp-d2', kind: 'text', level: 'intermediate', concepts: ['mon.snmp'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/operate'],
        prompt: 'From mon01, type the snmpget command that reads rtr01.corp.lab\'s **sysUpTime** (OID .1.3.6.1.2.1.1.3.0) with SNMP v2c and the community **corp-mon**.',
        accept: [
          'snmpget -v2c -c corp-mon rtr01.corp.lab .1.3.6.1.2.1.1.3.0',
          /^snmpget\s+(-v\s*2c\s+-c\s*corp-mon|-c\s*corp-mon\s+-v\s*2c)\s+rtr01(\.corp\.lab)?\s+\.?1\.3\.6\.1\.2\.1\.1\.3\.0$/i,
        ],
        placeholder: 'command',
        explanation: 'snmpget for one scalar value (ending in .0), -v2c for the version, -c for the community, then the agent and the OID.',
      },
      {
        id: 'monitoring-snmp-d3', kind: 'single', level: 'beginner', concepts: ['mon.snmp'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/internals'],
        prompt: 'Which SNMPv3 security level checks who is asking but sends the data unencrypted?',
        options: [
          { text: 'authNoPriv', correct: true },
          { text: 'authPriv', misconception: 'authPriv adds privacy (encryption) on top of authentication.' },
          { text: 'noAuthNoPriv', misconception: 'noAuthNoPriv neither authenticates nor encrypts: only the user name is checked.' },
        ],
        explanation: 'auth = authentication (SHA), Priv = privacy (AES). authNoPriv has the first without the second. The lab uses authPriv.',
      },
      {
        id: 'monitoring-snmp-d4', kind: 'single', level: 'advanced', concepts: ['mon.snmp'], learn: ['lesson/monitoring/skills', 'lesson/monitoring/troubleshoot'],
        prompt: 'An snmpget as v3 user monitor with `-l authNoPriv -a SHA -A …` returns `Reason: authorizationError (access denied to that object)`. The same command with `-l authPriv -x AES -X …` works. Why?',
        options: [
          { text: 'The agent\'s rouser line for monitor requires authpriv, so a request at a lower level is refused', correct: true },
          { text: 'The authentication passphrase is wrong', misconception: 'A wrong passphrase gives "Authentication failure". Here the agent authenticated the user and then refused the request.' },
          { text: 'The agent listens on localhost only', misconception: 'Then nothing would answer at all: a timeout, not an error from the agent.' },
          { text: 'The community string is wrong', misconception: 'v3 requests use a user, not a community. And v2c agents ignore bad communities instead of answering.' },
        ],
        explanation: 'authorizationError means the user is valid but its access rule (security level or view) does not cover this request. Use the level the agent requires.',
      },
    ],
  },
];
