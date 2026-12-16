import type { Skill } from '../types';

// Core skills of the systemd lesson. Lab: Debian 12 with systemd 252 (srv01 runs ssh.service from
// /lib/systemd/system; ns1 runs the generated isc-dhcp-server unit). RHEL uses /usr/lib paths and
// sshd.service.

// journalctl filters for the previous-boot drill, in any order.
const JU = '(-u ?nginx(\\.service)?|--unit[= ]nginx(\\.service)?)';
const JB = '(-b ?-1|--boot[= ]-1)';

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'systemd-read-status',
    title: 'Read systemctl status and say what state a service is in',
    why: 'Every service problem starts with `systemctl status`. Its first three lines tell you which file is in use, whether the service starts at boot, and whether it runs, finished or failed.',
    teach: `
\`systemctl status UNIT\` packs a lot into its header. Read it line by line, in this order.

1. **The symbol and name.** \`●\` (green) running, \`○\` inactive, \`×\` failed. The text after the name is the unit's \`Description=\`.
2. **Loaded:** \`loaded (PATH; ENABLEMENT; preset: …)\`.
   - PATH is the unit file that won. \`/etc/systemd/system/\` is the administrator's own; \`/lib/systemd/system/\` (or \`/usr/lib/…\` on RHEL) is the package's. \`(/etc/init.d/NAME; generated)\` means systemd-sysv-generator built the unit from an init script.
   - ENABLEMENT is the boot behaviour: \`enabled\` (starts at boot), \`disabled\` (doesn't), \`static\` (no \`[Install]\` section, so it can't be enabled; it runs when started by hand or pulled in by another unit), \`masked\` (linked to /dev/null, nothing can start it).
   - \`preset:\` is only the distribution's recommended default. It says nothing about the current state.
3. **Active:** the state now.
   - \`active (running)\`: a process is running.
   - \`active (exited)\`: a \`Type=oneshot\` unit with \`RemainAfterExit=yes\` ran its command and finished. That's normal for nftables or networking.
   - \`inactive (dead)\`: not running, and nothing failed. Nobody started it.
   - \`failed (Result: …)\`: the last start or run failed.
   - \`activating (auto-restart)\`: it exited and \`Restart=\` will start it again after \`RestartSec=\`.
4. **Process:** and **Main PID:** lines show \`code=exited, status=N/NAME\` or \`code=killed, signal=NAME\`. Codes from the program (1/FAILURE, 255/EXCEPTION) mean "read its message". systemd's own setup codes mean the program never ran: **203/EXEC** (ExecStart can't be executed), **217/USER** (the \`User=\` account doesn't exist), **200/CHDIR** (the \`WorkingDirectory=\` is missing).
5. The last lines are the newest journal entries for the unit. For more, use \`journalctl -xeu UNIT\`.
`,
    example: {
      problem: 'You deployed a custom service on srv01. What do you know from this?\n```\n× inventory-api.service - Inventory API\n     Loaded: loaded (/etc/systemd/system/inventory-api.service; enabled; preset: enabled)\n     Active: failed (Result: exit-code) since Mon 2026-10-19 09:12:03 UTC; 2min ago\n    Process: 812 ExecStart=/opt/inventory/bin/api (code=exited, status=217/USER)\n   Main PID: 812 (code=exited, status=217/USER)\n```',
      steps: [
        'Loaded: the file is in /etc/systemd/system, so it\'s a locally written unit, and it is **enabled**: it will be started at every boot.',
        'Active: **failed** with Result exit-code, two minutes ago. Something in the start went wrong.',
        'The status is **217/USER**, one of systemd\'s own codes. The process never ran: systemd couldn\'t switch to the account in `User=`.',
        'Next check: `systemctl cat inventory-api` to read the `User=` line, then `getent passwd NAME` to confirm the account is missing. Create the account (or correct the name), then `systemctl restart inventory-api`.',
      ],
      answer: 'An enabled local unit that failed before its program ran, because the account named in User= doesn\'t exist.',
    },
    drills: [
      {
        id: 'systemd-read-status-d1', kind: 'single', level: 'beginner', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/what'],
        prompt: '`systemctl status nginx` shows `Loaded: loaded (/lib/systemd/system/nginx.service; enabled; preset: enabled)` and `Active: inactive (dead)`. What happens at the next reboot?',
        options: [
          { text: 'nginx is started, because it is enabled', correct: true },
          { text: 'Nothing: it is inactive, so it stays down', misconception: 'Active shows the state now. Enablement decides what happens at boot, and it says enabled.' },
          { text: 'It is started only because the preset is enabled', misconception: 'The preset is only the distribution\'s recommendation. The real setting is the word before it.' },
        ],
        explanation: 'Enablement (boot) and the active state (now) are independent. Someone stopped nginx, but the WantedBy symlink is still there, so it starts at the next boot.',
      },
      {
        id: 'systemd-read-status-d2', kind: 'text', level: 'beginner', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'A unit fails with `status=203/EXEC`. Name the unit file directive whose command systemd could not execute.',
        accept: ['ExecStart', 'ExecStart=', 'execstart'], placeholder: 'directive',
        explanation: '203/EXEC means systemd couldn\'t execute the ExecStart command: wrong path, not executable, a missing interpreter or an SELinux label. Check with `systemctl cat` and `ls -l` on the binary.',
      },
      {
        id: 'systemd-read-status-d3', kind: 'single', level: 'intermediate', concepts: ['svc.systemd', 'linux.fs'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'On ns1, `systemctl status isc-dhcp-server` shows `Loaded: loaded (/etc/init.d/isc-dhcp-server; generated)`. What does "generated" tell you?',
        options: [
          { text: 'systemd-sysv-generator built the unit from the init script, so changes belong in a drop-in or a real unit in /etc/systemd/system', correct: true },
          { text: 'An administrator wrote the unit with systemctl edit', misconception: 'systemctl edit creates a drop-in under /etc/systemd/system. "generated" means a generator produced the unit.' },
          { text: 'The unit file is in /etc/init.d and you should edit the [Service] section there', misconception: '/etc/init.d holds a shell script, not a unit file. The generated unit is in /run/systemd/generator.late and is rewritten at each daemon-reload.' },
          { text: 'The unit failed and systemd created a placeholder', misconception: 'Generation has nothing to do with failure. It is how init scripts become units.' },
        ],
        explanation: 'Generated units live in /run/systemd/generator.late with the lowest precedence. A drop-in in /etc/systemd/system/isc-dhcp-server.service.d/ changes them permanently.',
      },
      {
        id: 'systemd-read-status-d4', kind: 'single', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'A status shows `Active: activating (auto-restart) (Result: exit-code)`. What is going on?',
        options: [
          { text: 'The service exited with an error and systemd is waiting RestartSec= before starting it again', correct: true },
          { text: 'The service is starting for the first time after boot', misconception: '"auto-restart" and a Result mean it already ran and exited. A first start would show plain "activating (start)".' },
          { text: 'It hit the start limit and systemd gave up', misconception: 'Then the unit would be failed with "Start request repeated too quickly". It is still being restarted.' },
          { text: 'It is a oneshot unit that finished normally', misconception: 'A finished oneshot with RemainAfterExit shows active (exited), and its result would be success.' },
        ],
        explanation: 'Restart= is restarting a failing service. Read the journal for the first error before the start limit (5 starts in 10 s by default) stops the retries.',
      },
      {
        id: 'systemd-read-status-d5', kind: 'multi', level: 'advanced', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/config'],
        prompt: 'Which statements about the enablement word in the Loaded: line are true? Select all that apply.',
        options: [
          { text: '`static`: the unit has no [Install] section, so it can\'t be enabled; it runs when started by hand or pulled in by another unit', correct: true },
          { text: '`masked`: the unit is linked to /dev/null and cannot be started at all', correct: true },
          { text: '`disabled`: the unit cannot be started by hand', misconception: 'disabled only means it isn\'t started at boot. systemctl start still works.' },
          { text: '`enabled`: the unit is running now', misconception: 'Enablement is about boot. The Active: line says whether it runs now.' },
        ],
        explanation: 'enabled and disabled describe the WantedBy symlink; static means there is nothing to link; masked blocks every start, by hand or by dependency.',
      },
    ],
  },
  {
    id: 'systemd-now-vs-boot',
    title: 'Choose the systemctl commands that set a service\'s state now and at boot',
    why: 'Half of "it worked until the reboot" tickets are a service that was started but never enabled. The other half is the reverse. You need both switches set on purpose.',
    teach: `
A service has two independent switches. Decide each one separately.

1. **Now:** \`start\`, \`stop\`, \`restart\` and \`reload\` act on the running service and change nothing for the next boot.
2. **At boot:** \`enable\` and \`disable\` create or remove the symlink in \`/etc/systemd/system/<target>.wants/\` named by the unit's \`WantedBy=\`. They don't start or stop anything now.
3. **Both at once:** add \`--now\`. \`systemctl enable --now nginx\` enables and starts; \`systemctl disable --now nginx\` disables and stops.
4. **Never, by anyone:** \`mask\` links the unit to /dev/null, so neither an admin nor another unit's dependency can start it. \`disable\` alone isn't enough for that, because a disabled unit can still be started by hand or pulled in.
5. **Apply new configuration:** \`reload\` asks the running program to re-read its config (ExecReload, often a SIGHUP) without stopping it. \`restart\` stops and starts it. \`daemon-reload\` is different again: it makes systemd re-read **unit files**, and it never touches the program's own configuration.

Then verify instead of assuming: \`systemctl is-active UNIT\` prints active, inactive or failed; \`systemctl is-enabled UNIT\` prints enabled, disabled, static or masked. Both set an exit code, which makes them handy in scripts.
`,
    example: {
      problem: 'nginx was installed on srv01 for a new site. Right now it shows `Loaded: … ; disabled; …` and `Active: inactive (dead)`. It must run now and after every reboot. What do you run, and how do you prove it?',
      steps: [
        'Two switches are wrong: it isn\'t running (now) and it isn\'t enabled (boot).',
        'Run `sudo nginx -t` first, so a configuration error shows up before anything starts.',
        '`sudo systemctl enable --now nginx` creates the multi-user.target.wants symlink and starts the service in one command.',
        'Verify both switches: `systemctl is-enabled nginx` prints `enabled`, `systemctl is-active nginx` prints `active`. Then `ss -tlnp` confirms it listens on port 80.',
      ],
      answer: 'systemctl enable --now nginx, checked with is-enabled, is-active and ss -tlnp.',
    },
    drills: [
      {
        id: 'systemd-now-vs-boot-d1', kind: 'text', level: 'beginner', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/what'],
        prompt: 'Write the single command that enables `nginx` at boot **and** starts it now.',
        accept: ['systemctl enable --now nginx', /^(sudo\s+)?systemctl\s+enable\s+(--now\s+nginx(\.service)?|nginx(\.service)?\s+--now)$/],
        placeholder: 'command',
        explanation: '`--now` adds the start (or, with disable, the stop) to the boot-time change. Without it, enable only creates the symlink.',
      },
      {
        id: 'systemd-now-vs-boot-d2', kind: 'single', level: 'beginner', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/troubleshoot'],
        prompt: 'You changed /etc/nginx/nginx.conf and `nginx -t` passes. Which command applies the change **without stopping** the running nginx?',
        options: [
          { text: 'systemctl reload nginx', correct: true },
          { text: 'systemctl daemon-reload', misconception: 'daemon-reload makes systemd re-read unit files. nginx\'s own configuration is never read by it.' },
          { text: 'systemctl restart nginx', misconception: 'restart stops nginx and starts it again, which is what the question rules out.' },
          { text: 'systemctl enable nginx', misconception: 'enable only changes what happens at boot.' },
        ],
        explanation: 'reload runs the unit\'s ExecReload (for nginx, a signal to re-read its configuration). The old workers keep serving while the new configuration loads.',
      },
      {
        id: 'systemd-now-vs-boot-d3', kind: 'single', level: 'intermediate', concepts: ['svc.systemd', 'ops.recovery'], learn: ['lesson/systemd/skills', 'lesson/systemd/what'],
        prompt: 'apache2 was replaced by nginx on srv01. You ran `systemctl disable --now apache2`, but a week later apache2 is running again and holds port 80. How do you make sure it can\'t start any more?',
        options: [
          { text: 'systemctl mask apache2 (after stopping it)', correct: true },
          { text: 'systemctl disable apache2 again', misconception: 'It is already disabled. A disabled unit can still be started by hand or pulled in by another unit.' },
          { text: 'Delete /lib/systemd/system/apache2.service', misconception: 'The package puts the file back at the next upgrade, and deleting vendor files hides what you did.' },
          { text: 'systemctl daemon-reload', misconception: 'That re-reads unit files. It doesn\'t change whether apache2 may start.' },
        ],
        explanation: 'mask links the unit to /dev/null in /etc/systemd/system, so every start fails with "Unit apache2.service is masked". `unmask` reverses it.',
      },
      {
        id: 'systemd-now-vs-boot-d4', kind: 'text', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/operate'],
        prompt: 'On srv01 (Debian), write the command that prints only whether the SSH service will be started at boot.',
        accept: ['systemctl is-enabled ssh', /^(sudo\s+)?systemctl\s+is-enabled\s+ssh(\.service)?$/],
        placeholder: 'command',
        explanation: '`systemctl is-enabled ssh` prints enabled, disabled, static or masked. On Debian the unit is ssh.service; on RHEL it is sshd.service.',
      },
      {
        id: 'systemd-now-vs-boot-d5', kind: 'order', level: 'advanced', concepts: ['svc.systemd', 'logs.journal'], learn: ['lesson/systemd/skills', 'lesson/systemd/config'],
        prompt: 'You install a new service by writing its own unit file. Put the steps in order.',
        items: [
          'Write /etc/systemd/system/inventory-api.service',
          'Run systemctl daemon-reload',
          'Run systemctl enable --now inventory-api',
          'Check systemctl status inventory-api and journalctl -u inventory-api',
        ],
        explanation: 'Write the file first, then daemon-reload so systemd\'s view of the units matches what is on disk. Then enable and start it, and read status and the journal to confirm it really runs.',
      },
    ],
  },
  {
    id: 'systemd-dependencies',
    title: 'Write the dependency lines a unit needs',
    why: 'Services that work when started by hand but fail at boot nearly always have wrong or missing dependency lines. Writing them correctly is a matter of answering two separate questions.',
    teach: `
systemd keeps two kinds of relationship apart, and most mistakes come from mixing them up.

1. **Requirement: must the other unit be started too?**
   - \`Wants=X\`: start X as well; carry on if X fails. This is the usual choice.
   - \`Requires=X\`: start X as well; if X fails to start and this unit is also ordered \`After=X\`, this unit is not started ("Dependency failed for …"). Stopping X stops this unit too.
   - \`BindsTo=X\`: like Requires, and also stop when X stops or disappears (a device, for example).
2. **Ordering: must this unit wait?** \`After=X\` starts this unit after X has finished starting; \`Before=\` is the reverse. Ordering starts nothing on its own. It only applies to units that are being started anyway.
3. **So you nearly always need both.** With only \`Wants=\`, both start in parallel. With only \`After=\`, X might not be part of the boot at all, so there is nothing to wait for.
4. **Pick the network target by what the service does at start.** It binds to 0.0.0.0 (sshd, nginx): \`After=network.target\` is enough. It connects to another host the moment it starts (a remote database, an NFS mount): \`Wants=network-online.target\` and \`After=network-online.target\`. Don't add online waits everywhere, because each one can delay the boot.
5. **\`[Install] WantedBy=multi-user.target\`** is not a runtime dependency. It only tells \`systemctl enable\` where to create the symlink.

Check what you wrote with \`systemctl list-dependencies UNIT\` and, after a boot, \`systemd-analyze critical-chain UNIT\`.
`,
    example: {
      problem: 'inventory-api on srv01 connects to the database on another host the moment it starts, and it uses the local Redis cache (`redis-server.service`), but should still start if Redis is down. Write its dependency lines.',
      steps: [
        'Redis: it should be started too, but its failure mustn\'t stop the API, so **Wants=redis-server.service**. The API should start after Redis to find it ready, so **After=redis-server.service**.',
        'Remote database at start: the network must be configured first, so **Wants=network-online.target** and **After=network-online.target**.',
        'Both lists can share a line: `Wants=network-online.target redis-server.service` and `After=network-online.target redis-server.service`.',
        'For `systemctl enable` to work, add `[Install]` with `WantedBy=multi-user.target`. Then `systemctl daemon-reload` and `systemctl list-dependencies inventory-api` to check.',
      ],
      answer: '[Unit] Wants=network-online.target redis-server.service, After=network-online.target redis-server.service; [Install] WantedBy=multi-user.target.',
    },
    drills: [
      {
        id: 'systemd-dependencies-d1', kind: 'single', level: 'beginner', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/what'],
        prompt: 'Which directive only sets the order of two units and never causes the other unit to be started?',
        options: [
          { text: 'After=', correct: true },
          { text: 'Wants=', misconception: 'Wants= pulls the other unit in (starts it), without ordering.' },
          { text: 'Requires=', misconception: 'Requires= also starts the other unit, and fails this one if it fails.' },
          { text: 'WantedBy=', misconception: 'WantedBy= is read by systemctl enable to place a symlink. It is neither ordering nor a runtime requirement of this unit.' },
        ],
        explanation: 'After= and Before= are ordering only. Requirement comes from Wants=, Requires= and BindsTo=.',
      },
      {
        id: 'systemd-dependencies-d2', kind: 'single', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/what'],
        prompt: 'app.service has `Wants=redis-server.service` and no After= line. At boot, Redis fails to start. What happens to app.service?',
        options: [
          { text: 'It is started anyway, in parallel with Redis, and keeps running', correct: true },
          { text: 'It is not started: "Dependency failed for app.service"', misconception: 'Wants= tolerates the other unit failing. That message needs Requires= together with After=.' },
          { text: 'It waits until Redis has started successfully', misconception: 'Without After= there is no ordering, so nothing waits.' },
        ],
        explanation: 'Wants= only pulls Redis into the boot. With no ordering, both start at the same time, and Redis failing doesn\'t affect app.',
      },
      {
        id: 'systemd-dependencies-d3', kind: 'text', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/config'],
        prompt: 'app.service already has `Requires=redis-server.service`, but it sometimes starts before Redis is ready. Write the one line you add to its [Unit] section.',
        accept: ['After=redis-server.service', /^after\s*=\s*redis-server\.service$/],
        placeholder: 'Directive=value',
        explanation: 'Requires= pulls Redis in but doesn\'t order the two. `After=redis-server.service` makes app wait until Redis has finished starting.',
      },
      {
        id: 'systemd-dependencies-d4', kind: 'multi', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/what'],
        prompt: 'Which of these need `Wants=` and `After=network-online.target`? Select all that apply.',
        options: [
          { text: 'A backup agent that logs in to a remote server as soon as it starts', correct: true },
          { text: 'An NFS client mount of a share on another host', correct: true },
          { text: 'sshd listening on 0.0.0.0:22', misconception: 'Binding to 0.0.0.0 needs no configured address. After=network.target is enough, and an online wait would only slow the boot.' },
          { text: 'nginx listening on 0.0.0.0:80 and serving local files', misconception: 'It never reaches out at start. network.target is enough.' },
        ],
        explanation: 'network-online.target is for units that must reach another host when they start. Units that only listen on the wildcard address don\'t need it.',
      },
      {
        id: 'systemd-dependencies-d5', kind: 'single', level: 'advanced', concepts: ['svc.systemd', 'linux.fs'], learn: ['lesson/systemd/skills', 'lesson/systemd/troubleshoot'],
        prompt: 'report.service has `Requires=srv-reports.mount` and `After=srv-reports.mount`. At boot the NFS server is down and the mount fails. What do you see for report.service?',
        options: [
          { text: '"Dependency failed for …": report.service is not started', correct: true },
          { text: 'It starts and writes its reports to the empty /srv/reports directory', misconception: 'That would happen with Wants=. Requires= makes the start of report.service fail when the mount fails.' },
          { text: 'It waits forever for the mount', misconception: 'The mount job ends in failure (after its timeout), and the dependent job is then cancelled.' },
          { text: 'systemd retries the mount every 5 seconds until it works', misconception: 'Mount units have no restart loop. The failure is recorded and you find it with systemctl --failed.' },
        ],
        explanation: 'Requires= ties report to the mount: if the mount fails, report is not started. Here that is the right choice, because writing reports into the empty mount point would hide them on the local disk.',
      },
    ],
  },
  {
    id: 'systemd-dropin',
    title: 'Override a vendor unit with a drop-in and prove it took effect',
    why: 'You will often need to change how a packaged service runs. A drop-in survives package upgrades, while an edited or copied vendor file either gets overwritten or freezes the unit at an old version.',
    teach: `
1. **Know where files win.** systemd looks in \`/etc/systemd/system\` first, then \`/run/systemd/system\`, then \`/lib/systemd/system\` (the package's files; \`/usr/lib/…\` on RHEL), then \`/run/systemd/generator.late\`. The first full unit file found wins, and **drop-ins** from all of them are merged on top.
2. **Never edit the vendor file.** A package upgrade replaces it. And don't copy the whole unit into /etc either: the copy wins, so every later fix from the package is silently ignored.
3. **Write a drop-in.** \`sudo systemctl edit UNIT\` opens \`/etc/systemd/system/UNIT.d/override.conf\` and runs daemon-reload when you save. By hand, create that directory and any \`*.conf\` file in it. Only include the section headers and lines you change.
4. **Know which settings add up.** Settings that may appear several times (\`ExecStart=\`, \`ExecStartPre=\`, \`After=\`, \`Wants=\`) **accumulate**. To replace ExecStart, first write an empty \`ExecStart=\` line to clear the vendor's, then your own. Single-value settings such as \`Restart=\` replace the earlier value.
5. **Load and apply.** After a hand-written drop-in, run \`sudo systemctl daemon-reload\`. A changed unit setting reaches the running service only at its next start, so restart it.
6. **Prove it.** \`systemctl cat UNIT\` prints the main file and every drop-in, each with its path. \`systemctl show -p Restart UNIT\` prints one effective value. \`systemd-delta\` lists every overridden or extended unit on the host.
`,
    example: {
      problem: 'The package corp-agent installs `/lib/systemd/system/corp-agent.service` with `ExecStart=/usr/bin/corp-agent --listen 0.0.0.0:9100`. On srv01 it must listen only on 10.0.20.10. Change it so a package upgrade won\'t undo it.',
      steps: [
        'Don\'t edit the vendor file, because the next upgrade would replace it. Create `/etc/systemd/system/corp-agent.service.d/override.conf`.',
        'ExecStart accumulates, so the drop-in needs two lines under `[Service]`: an empty `ExecStart=` to clear the vendor\'s command, then `ExecStart=/usr/bin/corp-agent --listen 10.0.20.10:9100`. Without the empty line, the start fails with "more than one ExecStart= setting".',
        'It was written by hand, so `sudo systemctl daemon-reload`, then `sudo systemctl restart corp-agent`.',
        '`systemctl cat corp-agent` shows the vendor file followed by the override. `ss -tlnp | grep 9100` now shows 10.0.20.10:9100 instead of 0.0.0.0:9100.',
      ],
      answer: 'A drop-in in /etc/systemd/system/corp-agent.service.d/ with an empty ExecStart= followed by the new one, then daemon-reload, restart and check with systemctl cat and ss.',
    },
    drills: [
      {
        id: 'systemd-dropin-d1', kind: 'text', level: 'beginner', concepts: ['svc.systemd', 'linux.fs'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'Write the full path of the directory that holds your drop-ins for `nginx.service`.',
        accept: ['/etc/systemd/system/nginx.service.d', '/etc/systemd/system/nginx.service.d/'],
        placeholder: '/path',
        explanation: 'Drop-ins go in /etc/systemd/system/UNIT.d/, here nginx.service.d. Any *.conf file in it is merged; systemctl edit names it override.conf.',
      },
      {
        id: 'systemd-dropin-d2', kind: 'single', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'nginx.service from the package has `After=network.target`. Your drop-in adds `After=redis-server.service`. What is nginx ordered after now?',
        options: [
          { text: 'Both network.target and redis-server.service', correct: true },
          { text: 'Only redis-server.service, because the drop-in replaces the line', misconception: 'After= is a list setting and accumulates. Only an empty After= would clear it.' },
          { text: 'Only network.target, because the vendor file has precedence', misconception: 'Drop-ins are merged on top of the unit file. The vendor file doesn\'t override them.' },
        ],
        explanation: 'List-type settings add up across the unit file and its drop-ins. That is convenient for After= and a trap for ExecStart=.',
      },
      {
        id: 'systemd-dropin-d3', kind: 'order', level: 'intermediate', concepts: ['svc.systemd', 'svc.listening'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'Without `systemctl edit`, change corp-agent\'s vendor ExecStart to listen on 10.0.20.10:9100. Put the steps in order.',
        items: [
          'Create /etc/systemd/system/corp-agent.service.d/override.conf',
          'Under [Service], write an empty ExecStart= line, then the new ExecStart= line',
          'Run systemctl daemon-reload',
          'Run systemctl restart corp-agent',
          'Check with ss -tlnp that it listens on 10.0.20.10:9100',
        ],
        explanation: 'The file must exist and be complete before systemd re-reads it; the running process changes only at restart; and only then can ss show the new listen address.',
      },
      {
        id: 'systemd-dropin-d4', kind: 'single', level: 'advanced', concepts: ['svc.systemd', 'linux.fs'], learn: ['lesson/systemd/skills', 'lesson/systemd/config'],
        prompt: '`systemd-delta` prints two lines. Which one explains why a package fix to nginx.service has no effect?',
        exhibit: '[EXTENDED]   /lib/systemd/system/ssh.service → /etc/systemd/system/ssh.service.d/override.conf\n[OVERRIDDEN] /etc/systemd/system/nginx.service → /lib/systemd/system/nginx.service',
        options: [
          { text: 'The OVERRIDDEN line: a full copy of nginx.service in /etc replaces the package\'s file', correct: true },
          { text: 'The EXTENDED line: drop-ins stop package updates from applying', misconception: 'A drop-in is merged on top of the vendor file, so the package\'s other changes still apply. And it concerns ssh, not nginx.' },
          { text: 'Neither: package changes need a reboot', misconception: 'A unit change needs daemon-reload and a restart, not a reboot. The problem is which file wins.' },
        ],
        explanation: 'OVERRIDDEN means a whole unit file in a higher-precedence directory hides the vendor file. Turn the copy into a drop-in containing only your changes, then daemon-reload.',
      },
      {
        id: 'systemd-dropin-d5', kind: 'text', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/systemd/skills', 'lesson/systemd/operate'],
        prompt: 'Write the systemctl command that prints the **effective** value of `Restart` for `nginx`, after all drop-ins are merged.',
        accept: [
          'systemctl show -p Restart nginx',
          /^(sudo\s+)?systemctl\s+show\s+(-p\s*|--property[= ])restart\s+nginx(\.service)?(\s+--value)?$/,
          /^(sudo\s+)?systemctl\s+show\s+nginx(\.service)?\s+(-p\s*|--property[= ])restart(\s+--value)?$/,
          /^(sudo\s+)?systemctl\s+show\s+--value\s+(-p\s*|--property[= ])restart\s+nginx(\.service)?$/,
        ],
        placeholder: 'command',
        explanation: '`systemctl show -p Restart nginx` prints `Restart=on-failure` (or whatever is in effect). `systemctl cat` shows the files; `show` shows the merged result.',
      },
    ],
  },
  {
    id: 'systemd-journal',
    title: 'Query the journal for exactly the messages you need',
    why: 'systemctl tells you that something failed; the journal tells you why. On a busy server the answer is buried among thousands of lines unless you filter well.',
    teach: `
journald stores every message with fields: the unit, the PID, the priority, the boot ID and a timestamp. Each journalctl option filters on one field, and options you combine must **all** match.

1. **Which service?** \`-u UNIT\` (repeat it for several units). \`-t IDENT\` filters by syslog identifier, e.g. \`-t sshd\`.
2. **Which boot?** \`-b\` is the current boot, \`-b -1\` the previous one. \`--list-boots\` shows what is stored. Previous boots exist only if the journal is persistent, in \`/var/log/journal\`. With the default \`Storage=auto\`, journald uses it only if that directory exists; otherwise the journal is in /run and lost at reboot.
3. **How serious?** \`-p LEVEL\` shows that priority **and everything more severe**. The numbers are the syslog severities: 0 emerg, 1 alert, 2 crit, 3 err, 4 warning, 5 notice, 6 info, 7 debug. So \`-p err\` (or \`-p 3\`) shows 0–3.
4. **When?** \`--since "2026-10-19 07:00"\` or \`--since "10 min ago"\`, with \`--until\` for the end.
5. **Kernel only?** \`-k\` shows kernel messages (OOM kills, disk and link errors) from the current boot.
6. **How to display?** \`-n 50\` for the last 50 lines, \`-e\` to jump to the end, \`-x\` to add explanations, \`-f\` to follow live, \`-o json-pretty\` to see every field.

Run it with sudo, or as a member of \`adm\` or \`systemd-journal\`. A normal user only sees their own messages, and journalctl prints a hint saying so.
`,
    example: {
      problem: 'After yesterday\'s reboot, ssh on srv01 came up fine, but users say it failed several times **before** the reboot. Show only its error messages from that previous boot.',
      steps: [
        'Which unit: the Debian unit is ssh, so `-u ssh`.',
        'Which boot: the one before the current one, so `-b -1`. If journalctl says no persistent journal was found, previous boots are gone and /var/log/journal must be created for the future.',
        'How serious: errors and worse, so `-p err`.',
        'All filters must match together: `sudo journalctl -u ssh -b -1 -p err`. Each line shows the time, host, identifier and message, for example `systemd[1]: Failed to start ssh.service - OpenBSD Secure Shell server.`',
      ],
      answer: 'sudo journalctl -u ssh -b -1 -p err',
    },
    drills: [
      {
        id: 'systemd-journal-d1', kind: 'text', level: 'beginner', concepts: ['logs.journal'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'Which priority **number** does the level `warning` have?',
        accept: ['4', 'four'], placeholder: 'number',
        explanation: 'The syslog severities run 0 emerg, 1 alert, 2 crit, 3 err, 4 warning, 5 notice, 6 info, 7 debug.',
      },
      {
        id: 'systemd-journal-d2', kind: 'multi', level: 'beginner', concepts: ['logs.journal'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'Which of these messages does `journalctl -p err` include? Select all that apply.',
        options: [
          { text: 'A message at priority crit', correct: true },
          { text: 'A message at priority err', correct: true },
          { text: 'A message at priority emerg', correct: true },
          { text: 'A message at priority warning', misconception: 'warning is 4, less severe than err (3). -p err shows 0 to 3.' },
          { text: 'A message at priority info', misconception: 'info is 6. A priority filter only adds the more severe levels.' },
        ],
        explanation: '-p LEVEL shows that level and everything more severe (lower numbers): for err that is emerg, alert, crit and err.',
      },
      {
        id: 'systemd-journal-d3', kind: 'text', level: 'intermediate', concepts: ['logs.journal'], learn: ['lesson/systemd/skills', 'lesson/systemd/operate'],
        prompt: 'Write the command that shows all messages from the `nginx` unit during the **previous** boot.',
        accept: [
          'journalctl -u nginx -b -1',
          new RegExp('^(sudo )?journalctl (' + JU + ' ' + JB + '|' + JB + ' ' + JU + ')$'),
        ],
        placeholder: 'command',
        explanation: '`journalctl -u nginx -b -1`: -u filters the unit and -b -1 selects the boot before the current one. Both filters apply together, in any order.',
      },
      {
        id: 'systemd-journal-d4', kind: 'single', level: 'intermediate', concepts: ['logs.journal', 'linux.permissions'], learn: ['lesson/systemd/skills', 'lesson/systemd/troubleshoot'],
        prompt: 'As user alice, `journalctl -u nginx` shows nothing and prints `Hint: You are currently not seeing messages from other users and the system.` What is the cause?',
        options: [
          { text: 'alice may only read her own messages; run it with sudo or add her to adm or systemd-journal', correct: true },
          { text: 'nginx doesn\'t log to the journal', misconception: 'journald collects every service\'s stdout and stderr. The hint says the messages exist but are hidden from alice.' },
          { text: 'The journal is volatile and was lost', misconception: 'That would affect earlier boots, not the current one, and it gives a different message.' },
          { text: 'The unit name is wrong', misconception: 'The hint is about permissions. A wrong unit name gives no entries and no such hint.' },
        ],
        explanation: 'System and other users\' messages are readable by root and by the adm and systemd-journal groups. Ordinary users only see their own.',
      },
      {
        id: 'systemd-journal-d5', kind: 'text', level: 'advanced', concepts: ['logs.journal'], learn: ['lesson/systemd/skills', 'lesson/systemd/internals'],
        prompt: 'A process vanished a few minutes ago and you suspect the OOM killer. Write the journalctl command that shows only **kernel** messages from the last **10 minutes**.',
        accept: [
          'journalctl -k --since "10 min ago"',
          /^(sudo )?journalctl (-k|--dmesg) (--since[= ]?|-s ?)["']?10 ?(min|minute|minutes|m) ago["']?$/,
          /^(sudo )?journalctl (--since[= ]?|-s ?)["']?10 ?(min|minute|minutes|m) ago["']? (-k|--dmesg)$/,
          /^(sudo )?journalctl (-k|--dmesg) (--since[= ]?|-s ?)["']?-10 ?(min|minute|minutes|m)["']?$/,
        ],
        placeholder: 'command',
        explanation: '`journalctl -k` limits to kernel messages of the current boot, and `--since "10 min ago"` limits the time. Pipe it to `grep -i oom` to find the kill.',
      },
    ],
  },
];
