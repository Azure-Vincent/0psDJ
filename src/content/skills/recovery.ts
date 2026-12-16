import type { Skill } from '../types';

// Core skills of the safe infrastructure recovery lesson. Lab: Debian 12 hosts (srv01 10.0.20.10
// with nftables and sshd, rtr01, ns1 10.0.10.53), tickets ssh-monday-reboot, ssh-config-typo,
// fw-no-established, case-no-internet, case-dns-outage. Windows, pfSense and Docker steps are
// representative of the named platforms.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'recovery-runtime-persistent',
    title: 'Predict whether a change takes effect now and whether it survives a reboot',
    why: 'A change that works now and vanishes at the next reboot is the classic Monday-morning outage. A change saved but never loaded is the classic "I fixed it but nothing happened". You need to know which kind you are making before you make it.',
    teach: `
Every system keeps two copies of its configuration: the **persistent** state (files on disk, enabled units, registry) and the **runtime** state (what is loaded in memory and in the kernel right now). A reboot throws the runtime state away and rebuilds it from the persistent state.

For any change, ask two separate questions:

1. **Does it change runtime state?** Then it takes effect now.
2. **Does it change persistent state?** Then it survives a reboot.

Commands that touch only runtime state: \`nft add rule\`, \`ip addr add\`, \`ip route add\`, \`sysctl -w\`, \`systemctl start\`, \`firewall-cmd\` without \`--permanent\`, Windows \`route add\` without \`-p\`.

Changes that touch only persistent state: editing a file (/etc/nftables.conf, /etc/sysctl.d/*.conf, sshd_config), \`systemctl enable\` without \`--now\`, \`firewall-cmd --permanent\` without a reload.

Changes that do both: edit the file **and** load it (\`systemctl reload nftables\`, \`sysctl --system\`), \`systemctl enable --now\`, \`firewall-cmd --runtime-to-permanent\` after a runtime change you tested.

Two consequences follow:
- A runtime-only fix is a **workaround with a timer**: it lasts until the next reboot or reload. Record it, and follow it up with the persistent change.
- The only proof that a fix is persistent is a test **from a client after a reboot**, because only a reboot rebuilds everything from the files.
`,
    example: {
      problem: 'On Wednesday an admin made three changes on srv01: `nft add rule inet filter input tcp dport 443 accept`, `systemctl enable nginx` (nginx was stopped), and added `net.ipv4.ip_forward = 0` to /etc/sysctl.d/99-local.conf. For each, does it take effect now, and after Sunday\'s reboot?',
      steps: [
        '`nft add rule`: runtime only. HTTPS is allowed now, and the rule is gone after the reboot, because the boot loads /etc/nftables.conf.',
        '`systemctl enable nginx` without --now: persistent only. nginx stays stopped now, and starts at the next boot.',
        'Editing /etc/sysctl.d/99-local.conf: persistent only. The kernel keeps its current value until `sysctl --system` or the reboot.',
        'So on Wednesday only HTTPS changed. After Sunday the HTTPS rule disappears while nginx starts and the sysctl applies: the behaviour changes on a day nobody touched the machine.',
      ],
      answer: 'The nft rule works now but is lost on reboot. The enable and the sysctl file do nothing now and take effect only at the reboot.',
    },
    drills: [
      {
        id: 'recovery-runtime-persistent-d1', kind: 'single', level: 'beginner', concepts: ['svc.systemd', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'A unit is stopped and disabled. You run `systemctl enable ssh` (without --now). What is true?',
        options: [
          { text: 'ssh is still stopped now, and it will start at the next boot', correct: true },
          { text: 'ssh starts now and at every boot', misconception: 'enable only creates the boot-time links. Starting now needs `systemctl start` or `enable --now`.' },
          { text: 'ssh starts now but not after a reboot', misconception: 'That describes `systemctl start` on a disabled unit, the opposite case.' },
        ],
        explanation: 'enable changes persistent state (what starts at boot). start changes runtime state. `systemctl enable --now ssh` does both.',
      },
      {
        id: 'recovery-runtime-persistent-d2', kind: 'multi', level: 'intermediate', concepts: ['fw.persistence', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'Which of these take effect immediately but are **lost at the next reboot**? Select all that apply.',
        options: [
          { text: 'ip addr add 10.0.20.11/24 dev eth0', correct: true },
          { text: 'firewall-cmd --add-service=https', correct: true },
          { text: 'route add 10.0.50.0 mask 255.255.255.0 10.0.10.1 (Windows, without -p)', correct: true },
          { text: 'Editing /etc/nftables.conf without reloading', misconception: 'That changes only the file. Nothing happens now; the change appears at the next reload or reboot.' },
          { text: 'systemctl enable nginx', misconception: 'enable is persistent only: it acts at the next boot, not now.' },
        ],
        explanation: 'The first three change only the running system. firewall-cmd needs --permanent (or --runtime-to-permanent) and Windows route add needs -p to persist.',
      },
      {
        id: 'recovery-runtime-persistent-d3', kind: 'text', level: 'intermediate', concepts: ['fw.persistence'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'On a RHEL server you tested a firewalld change at runtime and it works. Type the firewall-cmd command that saves the current runtime configuration as the permanent one.',
        accept: [/^(sudo\s+)?firewall-cmd\s+--runtime-to-permanent$/], placeholder: 'command',
        explanation: '`firewall-cmd --runtime-to-permanent` writes what is running into the permanent configuration, so the tested change survives a reload and a reboot.',
      },
      {
        id: 'recovery-runtime-persistent-d4', kind: 'single', level: 'intermediate', concepts: ['fw.persistence', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'You added `tcp dport 443 accept` to the input chain in /etc/nftables.conf and saved it. Users still cannot connect to port 443. `nft list ruleset` does not show the rule. What is missing?',
        options: [
          { text: 'Loading the file: nft -c -f /etc/nftables.conf, then systemctl reload nftables', correct: true },
          { text: 'A reboot, because nftables only reads its file at boot', misconception: 'A reload loads the file at any time. Rebooting to apply a change is a large outage for no reason.' },
          { text: 'Running nft add rule with the same rule as well', misconception: 'That would load it at runtime, but the right step is to load the file you already fixed, so both copies agree.' },
        ],
        explanation: 'The file is persistent state; the kernel\'s ruleset is runtime state. Check the file, then reload it so the running ruleset matches.',
      },
    ],
  },
  {
    id: 'recovery-validate-apply',
    title: 'Validate a configuration and apply it with the gentlest action',
    why: 'Most self-inflicted outages are a typo loaded by a restart. Knowing the validator for each service, and what reload and restart do with a broken file, lets you catch the error before users do.',
    teach: `
Before any configuration is loaded, check it with the service's own validator. Each one parses the file the way the service will, without applying it:

| Service | Validate | Apply gently |
|---|---|---|
| sshd | \`sshd -t\` | \`systemctl reload ssh\` |
| nginx | \`nginx -t\` | \`systemctl reload nginx\` |
| nftables | \`nft -c -f /etc/nftables.conf\` | \`systemctl reload nftables\` |
| BIND | \`named-checkconf\`, \`named-checkzone\` | \`rndc reload\` or \`systemctl reload named\` |
| sudo | \`visudo -c\` (edit with \`visudo -f\`) | none needed |
| Netplan | \`netplan generate\` | \`netplan try\` |
| Docker Compose | \`docker compose config\` | \`docker compose up -d\` |

Then pick the smallest action that loads it:

1. **Reload** keeps the process running and asks it to read the configuration again. On Debian, \`systemctl reload ssh\` runs \`sshd -t\` first; if that fails, systemd reports "Reload failed" and the **old daemon keeps running** with the old settings. nginx also keeps its old configuration when the new one fails to load (it logs the error instead of stopping). nftables loads the whole file in **one transaction**, so an error changes nothing.
2. **Restart** stops the process first, then starts it. If the new file is broken, the start fails and **nothing is listening** any more (the ssh-config-typo ticket).
3. A failed reload is not the end: the broken file is still on disk, and the next restart or reboot will load it. Fix it now and validate again.

To record what is running before the change, many tools print the effective configuration: \`sshd -T\`, \`nginx -T\`, \`nft list ruleset\`. Save that as your baseline.
`,
    example: {
      problem: 'On srv01 you added a line to /etc/ssh/sshd_config.d/10-hardening.conf and want it live. You are connected over SSH. Which commands, in which order, and what happens if you made a typo?',
      steps: [
        'Save the baseline: `sshd -T > /root/sshd-before.txt`.',
        'Validate: `sshd -t`. A typo prints something like "Bad configuration option: PubkeyAuthentcation" with the file and line. Fix it before going on.',
        'Apply: `systemctl reload ssh`. If a typo slipped through, the reload\'s own `sshd -t` fails and the old daemon keeps serving.',
        'Test with a **new** SSH connection from a client while keeping this session open.',
      ],
      answer: 'sshd -T for a baseline, sshd -t to validate, systemctl reload ssh to apply, a new connection to test. A typo then stops at validation instead of at your users.',
    },
    drills: [
      {
        id: 'recovery-validate-apply-d1', kind: 'text', level: 'beginner', concepts: ['ops.recovery', 'linux.permissions'], learn: ['lesson/recovery/skills', 'lesson/recovery/troubleshoot'],
        prompt: 'Type the command that checks **all** sudoers files for syntax errors without changing anything.',
        accept: [/^(sudo\s+)?visudo\s+(-c|--check)$/], placeholder: 'command',
        explanation: '`visudo -c` parses /etc/sudoers and every included file. A broken sudoers file can stop sudo working for everyone, including you.',
      },
      {
        id: 'recovery-validate-apply-d2', kind: 'single', level: 'beginner', concepts: ['ops.recovery', 'docker.lifecycle'], learn: ['lesson/recovery/skills', 'lesson/recovery/config'],
        prompt: 'Which command checks a compose.yaml for errors without starting or changing any container?',
        options: [
          { text: 'docker compose config', correct: true },
          { text: 'docker compose up -d', misconception: 'That applies the file: it creates or recreates containers. An error is discovered by applying it.' },
          { text: 'docker compose ps', misconception: 'That shows the running containers, not whether the file is valid.' },
        ],
        explanation: '`docker compose config` parses and resolves the file (including .env variables) and prints the result, or the error.',
      },
      {
        id: 'recovery-validate-apply-d3', kind: 'single', level: 'intermediate', concepts: ['svc.systemd', 'ssh.config', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/config'],
        prompt: 'With a typo in sshd_config, an admin runs `systemctl restart ssh` on Debian from an SSH session. What is the state afterwards?',
        options: [
          { text: 'No sshd listens, so new connections are refused, but the admin\'s existing session survives and can fix the file', correct: true },
          { text: 'The old sshd keeps running with the old configuration', misconception: 'That is what a reload does. A restart stops the old daemon first, and the new one fails to start.' },
          { text: 'systemd restarts sshd in a loop until the file is fixed', misconception: 'Debian\'s ssh.service has RestartPreventExitStatus=255, and sshd exits 255 on a configuration error, so systemd does not loop.' },
          { text: 'The admin\'s session is closed together with the daemon', misconception: 'ssh.service uses KillMode=process: only the listener is killed. Existing sessions are separate processes and stay up.' },
        ],
        explanation: 'Use the surviving session: fix the file, run sshd -t, then systemctl start ssh. Next time, validate first and reload instead.',
      },
      {
        id: 'recovery-validate-apply-d4', kind: 'text', level: 'advanced', concepts: ['web.proxy', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'Before editing nginx, you want to save the **complete effective configuration** (every included file) as a baseline. Type the nginx command that prints it.',
        accept: [/^(sudo\s+)?nginx\s+-T(\s*>\s*\S+)?$/], placeholder: 'command',
        explanation: '`nginx -T` (capital T) validates and then dumps the full configuration with all includes. Lower-case `nginx -t` only validates.',
      },
    ],
  },
  {
    id: 'recovery-rollback',
    title: 'Arm, test and cancel an automatic rollback',
    why: 'When a change can cut off your own access, the only safe way back is one that runs without you. Arming it, testing correctly and cancelling at the right moment decides whether a bad change costs five minutes or a trip to the data centre.',
    teach: `
An **automatic rollback** is a job that restores the previous configuration at a fixed time unless you cancel it. If your change locks you out, you wait, and the job lets you back in.

1. **Make a backup that can really restore.** Copy the file with a timestamp (\`cp -a\`). For nftables, a full ruleset file must start with \`flush ruleset\`, so that \`nft -f\` replaces everything. A dump made with \`nft list ruleset > file\` lacks that line, so restoring it adds to the broken rules instead of replacing them. Add the line to the backup.
2. **Arm the job before the risky step.**
   - \`systemd-run --on-active=5min --unit=fw-rollback /usr/sbin/nft -f /root/nftables.conf.bak\` creates a transient timer **fw-rollback.timer** and its service.
   - Or with at: \`echo "/usr/sbin/nft -f /root/nftables.conf.bak" | at now + 5 minutes\`. \`atq\` lists the job number.
   - For Netplan, \`netplan try\` combines arming and applying.
3. **Apply the change.**
4. **Test with a new connection.** Your open session proves nothing: its packets match \`ct state established\` and were set up under the old rules. Only a new connection from a client tests the new configuration. Keep the old session open while you test.
5. **Cancel only after that test passes**: \`systemctl stop fw-rollback.timer\`, or \`atrm <job>\`. Cancel too early and you lose the safety net. Forget to cancel and the job undoes your good change. \`systemctl list-timers\` shows what is still pending.
`,
    example: {
      problem: 'You will replace srv01\'s firewall over SSH. Your backup is `nft list ruleset > /root/before.nft`. Arm a 5-minute rollback and describe the rest.',
      steps: [
        'Fix the backup first: it came from `nft list ruleset`, so it has no `flush ruleset` line. Insert one at the top, otherwise restoring it would not remove the new rules.',
        'Arm: `systemd-run --on-active=5min --unit=fw-rollback /usr/sbin/nft -f /root/before.nft`.',
        'Validate and load the new file: `nft -c -f /etc/nftables.conf && systemctl reload nftables`.',
        'From a client, open a **new** SSH session to srv01 while the old one stays open.',
        'It works: `systemctl stop fw-rollback.timer`. It does not: leave it, and in at most 5 minutes the old ruleset is back.',
      ],
      answer: 'Add flush ruleset to the backup, arm fw-rollback.timer, reload, test with a new session, then cancel the timer only if that test passed.',
    },
    drills: [
      {
        id: 'recovery-rollback-d1', kind: 'text', level: 'beginner', concepts: ['ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/operate'],
        prompt: 'You armed a rollback with `at`. `atq` shows it as job **7**, and your new SSH session works. Type the command that cancels it.',
        accept: [/^(sudo\s+)?atrm\s+7$/], placeholder: 'command',
        explanation: '`atrm 7` removes job 7 from the queue, so the restore never runs.',
      },
      {
        id: 'recovery-rollback-d2', kind: 'single', level: 'beginner', concepts: ['ops.recovery', 'fw.stateful'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'You reloaded a new firewall over SSH. Your session still responds. When may you cancel the armed rollback?',
        options: [
          { text: 'After a new SSH connection from a client succeeds', correct: true },
          { text: 'Now: the working session shows SSH is allowed', misconception: 'The open session matches ct state established. New connections are judged by the new rules, which you have not tested yet.' },
          { text: 'Never: let it run and re-apply the change afterwards', misconception: 'Then the rollback undoes a good change, and you repeat the risky step with no safety net.' },
        ],
        explanation: 'Only a new connection exercises the new rules. Cancel after it succeeds, not before.',
      },
      {
        id: 'recovery-rollback-d3', kind: 'single', level: 'intermediate', concepts: ['fw.persistence', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/config'],
        prompt: 'The rollback ran `nft -f /root/before.nft`, a file made with `nft list ruleset > /root/before.nft`. The broken rules are still there. Why?',
        options: [
          { text: 'The backup has no `flush ruleset` line, so nft -f did not replace the loaded ruleset', correct: true },
          { text: 'nft -f only loads files from /etc', misconception: 'nft -f loads any path. The problem is the file\'s content.' },
          { text: 'The rollback needs a reboot to take effect', misconception: 'nft -f changes the running ruleset at once. What it did depends on whether the file starts with flush ruleset.' },
        ],
        explanation: 'Without flush ruleset, nft -f adds to what is loaded (or fails on existing tables) instead of replacing it. Every ruleset backup must start with that line.',
      },
      {
        id: 'recovery-rollback-d4', kind: 'single', level: 'intermediate', concepts: ['ops.recovery', 'fw.stateful'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'After the reload, a new SSH connection from a client times out. Your old session still works, and the rollback is armed for 4 more minutes. What do you do?',
        options: [
          { text: 'Keep the old session open and use it to restore the backup (or let the rollback run); then investigate', correct: true },
          { text: 'Close the old session and wait for the rollback', misconception: 'Waiting works, but the open session is your fastest way back in. Closing it throws that away.' },
          { text: 'Cancel the rollback so it does not interfere while you debug', misconception: 'The change has failed its test. Cancelling removes the only safety net that does not depend on you.' },
        ],
        explanation: 'The established session survived because of connection tracking. Use it to restore quickly, and look at the failed rule offline.',
      },
      {
        id: 'recovery-rollback-d5', kind: 'text', level: 'advanced', concepts: ['ops.recovery', 'svc.systemd'], learn: ['lesson/recovery/skills', 'lesson/recovery/operate'],
        prompt: 'Type the systemd-run command that, in **10 minutes**, copies /root/sshd_config.bak to /etc/ssh/sshd_config and reloads ssh. Name the unit `ssh-rollback`.',
        accept: [/^(sudo\s+)?systemd-run\s+(--on-active[=\s](10\s?min|10m|600s?)\s+--unit[=\s]ssh-rollback|--unit[=\s]ssh-rollback\s+--on-active[=\s](10\s?min|10m|600s?))\s+(\/usr)?(\/bin\/)?(ba)?sh\s+-c\s+["']cp\s+\/root\/sshd_config\.bak\s+\/etc\/ssh\/sshd_config\s*(&&|;)\s*systemctl\s+reload\s+ssh(\.service)?["']$/], placeholder: 'command',
        explanation: '`systemd-run --on-active=10min --unit=ssh-rollback sh -c \'cp /root/sshd_config.bak /etc/ssh/sshd_config && systemctl reload ssh\'`. Two commands need a shell (sh -c). Cancel with `systemctl stop ssh-rollback.timer` after a new connection works.',
      },
    ],
  },
  {
    id: 'recovery-restart-reset',
    title: 'Work out what state a restart reset, and tell a workaround from a fix',
    why: 'A restart that makes a problem go away tells you the cause lives in runtime state, but not what it is. Unless you find that state, the problem returns, and an automatic restart can hide it for weeks.',
    teach: `
A restart clears a process\'s **runtime state**: memory, open files, connections, caches, a hang. So when a restart "fixes" something, ask: **which runtime state did it reset, and why did that state go bad?**

1. **Look at the pattern.** Gets worse over days and a restart helps: something builds up (memory, connections, open files).
2. **Find the state:**
   - Memory: a process killed with \`status=9/KILL\` that nobody killed by hand is usually the kernel's OOM killer. \`journalctl -k | grep -i oom\` confirms it.
   - Disk: \`df\` full but \`du\` cannot find the space means deleted files still held open. \`lsof +L1\` lists them (link count 0, "(deleted)"). The restart closes them and frees the space.
   - Automatic restarts: \`Restart=on-failure\` restarts a crashing service so quickly that monitoring shows "active". \`systemctl show app -p NRestarts\` counts the restarts. After StartLimitBurst starts inside StartLimitIntervalSec (5 in 10 s by default), systemd stops trying: "Start request repeated too quickly".
3. **Classify what was done.**
   - A **workaround** restores service but leaves the cause: restarting a leaking daemon, deleting logs, adding a firewall rule at runtime, raising a start limit.
   - A **permanent fix** removes the cause in persistent configuration and is verified after a restart: fixing the leak or the memory limit, logrotate that makes the daemon reopen its logs, the rule written into /etc/nftables.conf.
4. **Record workarounds as workarounds**, with a follow-up for the fix. They are legitimate, because users need service now, but an unrecorded workaround becomes next month's mystery.
5. After fixing the cause of a crash loop, \`systemctl reset-failed <unit>\` clears the start-limit counter so the unit can be started again.
`,
    example: {
      problem: 'Monitoring shows app.service "active" all week, yet users report short outages. You run:\n```\n$ systemctl show app -p NRestarts\nNRestarts=41\n$ journalctl -k | grep -i oom | tail -1\nOut of memory: Killed process 2214 (app) total-vm:4123456kB, anon-rss:3870112kB\n```\nWhat is happening, and what is the fix?',
      steps: [
        'NRestarts=41: systemd restarted the service 41 times. "active" only means it is running at this moment.',
        'The kernel log shows the OOM killer ending the app with about 3.7 GB resident. Each OOM kill is a short outage until Restart=on-failure brings it back.',
        'So the runtime state that each restart resets is the process\'s memory. The cause is a leak, or a memory need larger than the machine has.',
        'Restart=on-failure is the workaround keeping it alive. The fix is the leak (or a sized limit and more memory). Record both.',
      ],
      answer: 'The app is being OOM-killed and silently restarted (41 times). Automatic restarts are the workaround; fixing its memory use is the permanent fix.',
    },
    drills: [
      {
        id: 'recovery-restart-reset-d1', kind: 'text', level: 'intermediate', concepts: ['logs.journal', 'ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'A process keeps dying with `status=9/KILL` and nobody killed it by hand. Type a command that searches the **kernel** log for out-of-memory kills.',
        accept: [/^(sudo\s+)?journalctl\s+(-k|--dmesg)(\s+-b)?\s*\|\s*grep\s+-i\s+["']?oom["']?$/, /^(sudo\s+)?journalctl\s+(-k|--dmesg)(\s+-b)?\s+(-g|--grep)(=|\s+)["']?oom["']?$/, /^(sudo\s+)?dmesg(\s+-[tT])?\s*\|\s*grep\s+-i\s+["']?oom["']?$/], placeholder: 'command',
        explanation: '`journalctl -k | grep -i oom` filters kernel messages for OOM killer lines such as "Out of memory: Killed process". `dmesg | grep -i oom` works too while the ring buffer still holds them.',
      },
      {
        id: 'recovery-restart-reset-d2', kind: 'multi', level: 'intermediate', concepts: ['ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'Which of these are **workarounds** rather than permanent fixes? Select all that apply.',
        options: [
          { text: 'Restarting a daemon that leaks memory', correct: true },
          { text: 'Deleting old logs to free a full disk', correct: true },
          { text: 'Raising StartLimitBurst so a crashing service keeps being restarted', correct: true },
          { text: 'Adding the missing rule to /etc/nftables.conf, reloading and testing after a reboot', misconception: 'That changes the persistent configuration and proves it survives a reboot: a permanent fix.' },
          { text: 'Configuring logrotate to make nginx reopen its logs after rotation', misconception: 'That removes the cause of deleted logs filling the disk: a permanent fix.' },
        ],
        explanation: 'A workaround restores service and leaves the cause; a fix removes the cause in persistent configuration and is verified after a restart.',
      },
      {
        id: 'recovery-restart-reset-d3', kind: 'text', level: 'intermediate', concepts: ['svc.systemd'], learn: ['lesson/recovery/skills', 'lesson/recovery/config'],
        prompt: 'You fixed the cause of app.service\'s crash loop, but `systemctl start app` still reports "Start request repeated too quickly". Type the command that clears the unit\'s failed state and start-limit counter.',
        accept: [/^(sudo\s+)?systemctl\s+reset-failed\s+app(\.service)?$/], placeholder: 'command',
        explanation: '`systemctl reset-failed app` clears the failure and the start-limit counter, so `systemctl start app` is accepted again.',
      },
      {
        id: 'recovery-restart-reset-d4', kind: 'single', level: 'advanced', concepts: ['ops.recovery', 'linux.fs'], learn: ['lesson/recovery/skills', 'lesson/recovery/internals'],
        prompt: 'A disk is 100% full. An admin runs `rm /var/log/app/app.log` (2 GB), but `df` still shows 100%. Why?',
        options: [
          { text: 'The app still has the file open, so its blocks are not freed until the app closes it', correct: true },
          { text: 'df caches its results until the next reboot', misconception: 'df reads the filesystem\'s current counters. The space really is still in use.' },
          { text: 'rm moves files to a trash folder on servers', misconception: 'rm removes the name at once. The data stays only because a process holds the file open.' },
        ],
        explanation: 'A deleted file keeps its blocks while any process has it open (lsof +L1 shows it). Restarting the app frees them, which is a workaround; rotation that makes the app reopen its logs is the fix.',
      },
    ],
  },
  {
    id: 'recovery-incident',
    title: 'Work an incident in the right order and record it',
    why: 'Under pressure, people restart things, try unrelated fixes and forget what they changed. Following a fixed order keeps the outage short, and the record keeps the next team from repeating it.',
    teach: `
Work every incident in the same order:

1. **Stabilise and scope.** What is broken, for whom, since when? Test from a client and write the time down.
2. **Look at the most recent change first.** Changes cause most outages. Sources: change records, \`journalctl\`, \`git -C /etc log\` (if /etc is kept in git with etckeeper), pfSense Config History, on Windows event **7040** (a service's start type was changed).
3. **Prefer the action with the smallest impact** that could work: reload, then restart one component, then a dependency. A reboot is not a diagnostic step, and on a host without a persistent journal it deletes the evidence.
4. **Time-box fixing forward.** If the cause is not clear in the agreed time, roll back to the backup and investigate offline.
5. **Undo your own experiments** that did not help, and record each one. A "quick" DNS change that did not fix anything is now a second fault.
6. **Verify from the client, then after a reboot**, then cancel any pending rollback.
7. **Document.**

The incident record uses fixed headings: **Summary**, **Timeline**, **Impact**, **Detection** (how you found out, how you could have found out sooner), **Root cause** (the technical cause), **Contributing factors** (the missing safeguards that let it happen), **Workaround** (and whether it is still in place), **Permanent fix** (and how it was verified), **Follow-ups** (actions with owner and date).

Keep it **blameless**: the question is which safeguard was missing, not who typed the command. Root causes are written about systems ("the rule existed only at runtime"), not people.
`,
    example: {
      problem: 'During a DNS outage, these notes were taken. Put each under its heading: (a) "10:05 first user report, monitoring silent"; (b) "named failed to load the corp.lab zone after an edit with a syntax error"; (c) "zone edited without named-checkzone; no DNS monitoring"; (d) "10:20 pointed clients at a secondary server, still in place"; (e) "Add named-checkzone to the change checklist, owner: Kim, due Friday".',
      steps: [
        '(a) is when and how you found out: **Detection** (and the 10:05 entry also goes in the Timeline).',
        '(b) is what technically broke: **Root cause**.',
        '(c) is which safeguards were missing so it could happen and stay unnoticed: **Contributing factors**.',
        '(d) restored service without removing the cause, and is still active: **Workaround**, with a note to remove it.',
        '(e) is an action with an owner and a date: **Follow-ups**.',
      ],
      answer: 'Detection, Root cause, Contributing factors, Workaround, Follow-ups.',
    },
    drills: [
      {
        id: 'recovery-incident-d1', kind: 'order', level: 'beginner', concepts: ['ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/troubleshoot'],
        prompt: 'Put the incident steps in the order the method prescribes.',
        items: [
          'Test from a client and note what is broken, for whom, since when',
          'Check the most recent change',
          'Try the action with the smallest impact',
          'Undo experiments that did not help',
          'Verify from the client and after a reboot',
          'Write the incident record',
        ],
        explanation: 'Scope first, then the likeliest cause (the latest change), then the gentlest action (with a time box that ends in rollback). Clean up before you verify, so you verify the final state, and document last.',
      },
      {
        id: 'recovery-incident-d2', kind: 'single', level: 'beginner', concepts: ['ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/troubleshoot'],
        prompt: 'Which root-cause statement fits a blameless incident record?',
        options: [
          { text: 'The SSH allow rule existed only in the runtime ruleset and was lost at the reboot', correct: true },
          { text: 'An admin carelessly forgot to save the SSH rule', misconception: 'That names a person and a failing. A blameless record describes what the system did, and puts missing safeguards under contributing factors.' },
          { text: 'SSH was down on Monday', misconception: 'That is the symptom (summary or impact), not the cause.' },
        ],
        explanation: 'The root cause is the technical mechanism. Why it was possible (no reboot test, no review) goes under contributing factors.',
      },
      {
        id: 'recovery-incident-d3', kind: 'single', level: 'intermediate', concepts: ['ops.recovery', 'win.services'], learn: ['lesson/recovery/skills', 'lesson/recovery/troubleshoot'],
        prompt: 'A Windows service did not start after a reboot. Which System log event shows that someone changed its **start type**?',
        options: [
          { text: '7040', correct: true },
          { text: '7036', misconception: '7036 records a service entering the running or stopped state. It does not say who changed the start type.' },
          { text: '7031', misconception: '7031 records a service terminating unexpectedly and the recovery action taken.' },
        ],
        explanation: 'Event 7040 from the Service Control Manager records start-type changes, such as Automatic to Disabled: the "most recent change" for this kind of incident.',
      },
      {
        id: 'recovery-incident-d4', kind: 'text', level: 'intermediate', concepts: ['ops.recovery'], learn: ['lesson/recovery/skills', 'lesson/recovery/troubleshoot'],
        prompt: 'srv01 keeps /etc in git with etckeeper. Type a command that shows the history of changes to /etc, without changing directory.',
        accept: [/^(sudo\s+)?git\s+-C\s+\/etc\s+log(\s+(-p|--oneline|--stat|-\d+))*$/i], placeholder: 'command',
        explanation: '`git -C /etc log` runs git log in /etc. Add `-p` to see each change\'s diff. The most recent commit is the first suspect.',
      },
      {
        id: 'recovery-incident-d5', kind: 'single', level: 'advanced', concepts: ['ops.recovery', 'dns.resolution'], learn: ['lesson/recovery/skills', 'lesson/recovery/troubleshoot'],
        prompt: 'During an outage you changed a client\'s resolver to 8.8.8.8 "to test". The real cause turned out to be the default route on rtr01, now fixed. Internal names still fail on that client. What is the right next step?',
        options: [
          { text: 'Restore the client\'s original resolver (10.0.10.53) and record both the experiment and its undo', correct: true },
          { text: 'Leave 8.8.8.8: the outage is over', misconception: '8.8.8.8 does not know corp.lab. The experiment is now a second fault of its own.' },
          { text: 'Add corp.lab to 8.8.8.8\'s search list', misconception: 'A search domain only appends a suffix to short names. A public resolver still cannot answer for an internal zone.' },
        ],
        explanation: 'Experiments that did not help must be undone. Compare the final state with the baseline so only intended changes remain.',
      },
    ],
  },
];
