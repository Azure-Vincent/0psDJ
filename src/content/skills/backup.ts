import type { Skill } from '../types';

// Core skills of the backup lesson. Lab: bak01 (10.0.20.45) holds one restic repository per
// client under /srv/backup/restic; srv01 (02:30), db01 (02:45) and fs01 (03:00) run
// restic-backup.service from restic-backup.timer over SFTP as the user restic.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'backup-rpo-rto',
    title: 'Work out the data loss and restore time a backup design allows',
    why: 'Every backup design is judged by two numbers: how much work can be lost and how long the restore takes. You need to compute both for a real schedule and compare them with what the business asked for.',
    teach: `
Two objectives are agreed with the people who own the data, before any tool is chosen.

- **RPO** (recovery point objective): the most work, measured in time, that may be lost.
- **RTO** (recovery time objective): the longest the service may be down while you restore it.

To check a design against them:

1. **Worst-case data loss** is the time between the last good backup and the failure. With one backup a night, a failure just before the next run loses almost a whole day. So the **interval between backups** is the worst case, and it must not be longer than the RPO. A 4-hour RPO needs a backup at least every 4 hours.
2. **Data loss for a given failure**: count from the start of the last backup that finished to the moment of the failure. Work in minutes if the times are not on the hour.
3. **Restore time** is at least the amount of data divided by the throughput: size in MB divided by MB/s gives seconds. Use 1 GB = 1000 MB and 1 TB = 1,000,000 MB unless told otherwise. Add the time to get a machine ready, find the snapshot and check the result.
4. Compare: the restore time must fit inside the RTO. If it doesn't, you need a faster target (a local copy, a standby system): a better schedule alone does not help.

Then check the copies against **3-2-1**: 3 copies of the data (the original counts), on 2 different kinds of storage, 1 of them off-site. Add an offline or immutable copy for ransomware, which can delete anything it can reach with the stolen credentials.
`,
    example: {
      problem: 'fs01 is backed up at 03:00 every night and holds 300 GB. Its disk dies at 16:45. The business asked for an RPO of 4 hours and an RTO of 2 hours. The link from bak01 restores at 50 MB/s. Does the design meet both?',
      steps: [
        'Data lost: from 03:00 to 16:45 is 13 hours 45 minutes of changes. The RPO is 4 hours, so the design fails it. The schedule would need at least six runs a day (every 4 hours).',
        'Worst case with the current schedule: a failure just before 03:00 loses nearly 24 hours. That confirms nightly backups cannot meet a 4-hour RPO.',
        'Restore time: 300 GB = 300,000 MB. 300,000 ÷ 50 = 6,000 seconds = 100 minutes.',
        '100 minutes fits inside the 2-hour RTO, with 20 minutes left to prepare the machine and check the result. That margin is thin, so time a real restore drill to confirm it.',
      ],
      answer: 'The RTO is met (about 100 minutes of transfer against 120 allowed). The RPO is not: up to a day can be lost, and this failure lost 13 h 45 min. Back up at least every 4 hours.',
    },
    drills: [
      {
        id: 'backup-rpo-rto-d1', kind: 'text', level: 'beginner', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/what'],
        prompt: 'srv01\'s nightly backup ran successfully at 02:30. Its disk fails at 11:00 the same day. How many hours of changes are lost?',
        accept: ['8.5', '8,5', '8:30', '8.5 hours', '8.5h', '8h30', '8h 30m', '8 h 30 min', '8 hours 30 minutes'], placeholder: 'hours',
        explanation: 'From 02:30 to 11:00 is 8 hours 30 minutes. Everything written in that time exists only on the failed disk.',
      },
      {
        id: 'backup-rpo-rto-d2', kind: 'single', level: 'beginner', concepts: ['bk.operate', 'bk.schedule'], learn: ['lesson/backup/skills', 'lesson/backup/what'],
        prompt: 'The agreed RPO for the ticket database is 6 hours. Which schedule meets it?',
        options: [
          { text: 'A backup at 00:00, 06:00, 12:00 and 18:00', correct: true },
          { text: 'One backup every night at 02:00', misconception: 'Between two nightly runs there are 24 hours, so a failure just before 02:00 loses almost a day.' },
          { text: 'A full backup every Sunday and an incremental every night', misconception: 'Incrementals change how much each run stores, not how often runs happen. The interval is still 24 hours.' },
          { text: 'One backup at 06:00 and one at 18:00', misconception: 'The gap between runs is 12 hours, twice the RPO.' },
        ],
        explanation: 'The worst-case loss is the interval between backups. Four runs 6 hours apart keep it at 6 hours.',
      },
      {
        id: 'backup-rpo-rto-d3', kind: 'text', level: 'intermediate', concepts: ['bk.restore'], learn: ['lesson/backup/skills', 'lesson/backup/operate'],
        prompt: 'A full restore of **1.2 TB** runs at **200 MB/s**. How many minutes does the transfer take? (Use 1 TB = 1,000,000 MB.)',
        accept: ['100', '100 minutes', '100 min', '100min', '1:40', '1h40', '1h 40m'], placeholder: 'minutes',
        explanation: '1.2 TB = 1,200,000 MB. 1,200,000 ÷ 200 = 6,000 seconds, and 6,000 ÷ 60 = 100 minutes. With a 1-hour RTO this design cannot work, however good the schedule is.',
      },
      {
        id: 'backup-rpo-rto-d4', kind: 'single', level: 'intermediate', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/what'],
        prompt: 'The file server fs01 is backed up nightly to bak01, and bak01 also copies every repository to a second disk inside bak01. Both servers stand in the same rack. Which of these parts of 3-2-1 is missing?',
        options: [
          { text: 'The off-site copy', correct: true },
          { text: 'The third copy', misconception: 'The original on fs01, the repository on bak01 and the second disk make three copies.' },
          { text: 'Nothing: two servers count as two locations', misconception: 'A fire or a flood in that room takes all three copies. Off-site means another building or site.' },
        ],
        explanation: 'There are three copies, but all in one place. A copy in another building, or object storage elsewhere (ideally immutable), completes the rule.',
      },
    ],
  },
  {
    id: 'backup-restore-chain',
    title: 'Work out which backups a restore needs, and where restored files land',
    why: 'When a server is lost you have to know at once which backup sets to fetch and in what order. A missing link in an incremental chain is discovered at the worst possible moment.',
    teach: `
What a restore needs depends on how each run decided what to copy.

1. **Full**: everything, every time. A restore needs only that one full backup.
2. **Incremental**: changes since the **last backup of any kind**. A restore needs the last full plus **every** incremental after it, applied in order. If one incremental in the middle is lost, everything after it is useless.
3. **Differential**: changes since the **last full**. A restore needs the last full plus only the **newest** differential.
4. **Deduplicated snapshots** (restic): every snapshot is complete, because it points to all the chunks it needs. A restore needs only the snapshot you pick (and the repository it lives in). Deleting an older snapshot does not damage a newer one.

To count the sets for a chain: the full counts as one, then add one for each incremental from the day after the full up to and including the day you want.

When you restore with restic, the **original path is recreated below the target**. \`restic restore latest --target /tmp/restore --include /etc/hosts\` writes /tmp/restore/etc/hosts. Restoring to a separate target first, then copying back only what was lost (\`cp -a\` keeps owner and mode), protects the newer work on the live system.

Remember why a mirror is not on this list: rsync --delete or RAID keeps one point in time, the current one, so it copies a deletion or corruption on the next run.
`,
    example: {
      problem: 'A tape-based server gets a full backup every Sunday night and a differential every other night. It dies on Friday morning. Which sets do you need to restore Thursday night\'s state, and how would that change with incrementals?',
      steps: [
        'Differentials hold everything changed since the last full (Sunday). Thursday\'s differential already contains Monday\'s to Thursday\'s changes.',
        'So the restore needs **two** sets: Sunday\'s full, then Thursday\'s differential.',
        'With incrementals, each night holds only that night\'s changes, so you need Sunday\'s full plus Monday, Tuesday, Wednesday and Thursday: five sets, applied in that order.',
        'With restic snapshots you would restore Thursday night\'s snapshot alone: it is complete by itself.',
      ],
      answer: 'Differential: Sunday\'s full plus Thursday\'s differential (2 sets). Incremental: the full plus four incrementals (5 sets). restic: one snapshot.',
    },
    drills: [
      {
        id: 'backup-restore-chain-d1', kind: 'text', level: 'beginner', concepts: ['bk.restore'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'A server gets a full backup on Sunday night and an incremental every night from Monday to Saturday. How many backup sets does a restore of **Friday night\'s** state need?',
        accept: ['6', 'six'], placeholder: 'number',
        explanation: 'Sunday\'s full plus the incrementals of Monday, Tuesday, Wednesday, Thursday and Friday: 1 + 5 = 6 sets, applied in order.',
      },
      {
        id: 'backup-restore-chain-d2', kind: 'single', level: 'beginner', concepts: ['bk.restore'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'Full backup on Sunday, a **differential** every night from Monday to Saturday. Which sets restore Wednesday night\'s state?',
        options: [
          { text: 'Sunday\'s full and Wednesday\'s differential', correct: true },
          { text: 'Sunday\'s full and the differentials of Monday, Tuesday and Wednesday', misconception: 'That is the incremental chain. Each differential already includes all changes since the full.' },
          { text: 'Wednesday\'s differential only', misconception: 'A differential holds only changes since the full. The unchanged files are in the full.' },
        ],
        explanation: 'A differential is cumulative since the last full, so the newest one plus the full is enough.',
      },
      {
        id: 'backup-restore-chain-d3', kind: 'single', level: 'intermediate', concepts: ['bk.restore'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'srv01\'s repository on bak01 has nightly restic snapshots from Monday to Sunday. Last week someone ran `restic forget` on Monday\'s snapshot by ID and pruned. Can you still restore Thursday\'s snapshot completely?',
        options: [
          { text: 'Yes: every snapshot is complete, and prune only deleted chunks no remaining snapshot uses', correct: true },
          { text: 'No: Thursday\'s snapshot was built on Monday\'s and is now broken', misconception: 'restic snapshots are not a chain. Thursday\'s snapshot points to every chunk it needs, and those chunks are kept.' },
          { text: 'Only the files that changed since Monday', misconception: 'Unchanged files are referenced by Thursday\'s snapshot too, so prune keeps their chunks.' },
        ],
        explanation: 'Deduplication shares chunks between snapshots, but each snapshot references all of its own. prune removes only chunks that no remaining snapshot uses.',
      },
      {
        id: 'backup-restore-chain-d4', kind: 'text', level: 'intermediate', concepts: ['bk.restore'], learn: ['lesson/backup/skills', 'lesson/backup/operate'],
        prompt: 'On srv01 you run `restic restore latest --target /srv/restore --include /etc/nginx/nginx.conf`. Give the full path of the restored file.',
        accept: ['/srv/restore/etc/nginx/nginx.conf'], placeholder: 'path',
        explanation: 'restic recreates the original path below the target: /srv/restore + /etc/nginx/nginx.conf. Compare it with the live file, then copy it back with cp -a if needed.',
      },
    ],
  },
  {
    id: 'backup-oncalendar',
    title: 'Read and write OnCalendar= schedules and predict when a timer runs',
    why: 'A backup timer with the wrong schedule fails silently: nothing errors, and the newest snapshot keeps getting older. You need to read an expression, write one, and know what happens around reboots.',
    teach: `
An OnCalendar= expression has three parts: **weekday**, **date** and **time**, written \`DOW YYYY-MM-DD HH:MM:SS\`.

1. **Weekday** (optional): Mon, Tue … Sun, a list (Sat,Sun) or a range (Mon..Fri). Leave it out for every day.
2. **Date**: year-month-day, where \`*\` means any. \`*-*-*\` is every day, \`*-*-01\` the first of every month. If you leave the date out, \`*-*-*\` is implied.
3. **Time**: hour:minute:second. Seconds may be left out (\`22:00\` means 22:00:00). A comma list repeats: \`02,14:30:00\` is 02:30 and 14:30.
4. Shorthands: \`daily\` (*-*-* 00:00:00), \`hourly\`, \`weekly\` (Monday 00:00), \`monthly\` (the first at 00:00).
5. **Several OnCalendar= lines add up**: the timer fires at every time any of them names.

Always test an expression before you rely on it: \`systemd-analyze calendar "Mon..Fri 22:00"\` prints the normalised form and the next elapse. An invalid expression is ignored with only a warning in the journal, and a timer with no trigger left refuses to start, so the job never runs and no backup run ever reports a failure.

Two behaviours matter around downtime. Without **Persistent=true**, a run whose time passed while the machine was off is skipped. With it, systemd starts the job **once** right after boot, however many runs were missed, because it compares the last run time with the schedule.

After editing a unit file, run **systemctl daemon-reload**, then restart the timer, then check \`systemctl list-timers\`. Without the daemon-reload, systemd keeps using the unit as it loaded it.
`,
    example: {
      problem: 'A timer has `OnCalendar=Mon..Fri 22:00` and no Persistent= line. It is Friday 23:10. When does the job run next, and what does systemd-analyze show?',
      steps: [
        'The weekday part is Mon..Fri, the date part is left out (every date), and the time is 22:00:00.',
        'Friday\'s 22:00 has passed. Saturday and Sunday are outside Mon..Fri.',
        'So the next elapse is Monday at 22:00.',
        '`systemd-analyze calendar "Mon..Fri 22:00"` prints the normalised form `Mon..Fri *-*-* 22:00:00` and the next elapse on Monday at 22:00:00.',
        'If the machine were off on Monday evening, without Persistent=true that run would be skipped and the next would be Tuesday 22:00.',
      ],
      answer: 'Monday at 22:00. The normalised form is Mon..Fri *-*-* 22:00:00.',
    },
    drills: [
      {
        id: 'backup-oncalendar-d1', kind: 'single', level: 'beginner', concepts: ['bk.schedule'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'When does `OnCalendar=*-*-01 03:00` fire?',
        options: [
          { text: 'At 03:00 on the first day of every month', correct: true },
          { text: 'At 03:00 every day in January', misconception: 'The date is year-month-day: the 01 is in the day position, and the month is *.' },
          { text: 'At 01:03 every day', misconception: '01 is part of the date. The time is 03:00.' },
          { text: 'Every Monday at 03:00', misconception: 'A weekday would be written as Mon before the date. 01 is the day of the month.' },
        ],
        explanation: 'Year *, month *, day 01, time 03:00:00. systemd-analyze calendar "*-*-01 03:00" confirms it.',
      },
      {
        id: 'backup-oncalendar-d2', kind: 'text', level: 'intermediate', concepts: ['bk.schedule'], learn: ['lesson/backup/skills', 'lesson/backup/config'],
        prompt: 'Write the OnCalendar= value (the part after the equals sign) for a job that runs **every Sunday at 03:15**.',
        accept: [
          'Sun *-*-* 03:15:00',
          /^(oncalendar=)?sun(day)?\s+(\*-\*-\*\s+)?0?3:15(:00)?$/i,
        ],
        placeholder: 'calendar expression',
        explanation: 'Weekday Sun, any date, time 03:15. Sun 03:15 and Sun *-*-* 03:15:00 are the same expression; systemd-analyze calendar shows the normalised form.',
      },
      {
        id: 'backup-oncalendar-d3', kind: 'single', level: 'intermediate', concepts: ['bk.schedule'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'restic-backup.timer has `OnCalendar=*-*-* 02:30:00` and `Persistent=true`. srv01 is switched off on Friday evening and switched on again on Monday at 08:00, missing three nightly runs. What happens at boot?',
        options: [
          { text: 'The job runs once, right after boot, then again at 02:30 on Tuesday', correct: true },
          { text: 'The job runs three times in a row to catch up', misconception: 'Persistent=true only checks whether at least one run was missed. It starts the service once.' },
          { text: 'Nothing until Tuesday 02:30', misconception: 'That is the behaviour without Persistent=true.' },
        ],
        explanation: 'systemd compares the stored last run time with the schedule. Any missed elapse makes it start the service once after boot.',
      },
      {
        id: 'backup-oncalendar-d4', kind: 'text', level: 'beginner', concepts: ['bk.schedule'], learn: ['lesson/backup/skills', 'lesson/backup/config'],
        prompt: 'Type the command that shows when the expression `Sat,Sun 04:00` will fire next, without creating or changing any unit.',
        accept: [
          'systemd-analyze calendar "Sat,Sun 04:00"',
          /^systemd-analyze\s+calendar\s+("sat,sun 04:00"|'sat,sun 04:00')$/i,
        ],
        placeholder: 'command',
        explanation: 'systemd-analyze calendar parses the expression, prints its normalised form (Sat,Sun *-*-* 04:00:00) and the next elapse. The quotes keep it one argument.',
      },
      {
        id: 'backup-oncalendar-d5', kind: 'order', level: 'intermediate', concepts: ['bk.schedule'], learn: ['lesson/backup/skills', 'lesson/backup/config'],
        prompt: 'You are moving fs01\'s backup from 03:00 to 01:30, and you test the new expression before you touch the unit. Put the steps in order.',
        items: [
          'systemd-analyze calendar "*-*-* 01:30:00"',
          'Edit OnCalendar= in /etc/systemd/system/restic-backup.timer',
          'systemctl daemon-reload',
          'systemctl restart restic-backup.timer',
          'systemctl list-timers restic-backup.timer',
        ],
        explanation: 'Check the expression first, edit the unit, make systemd load the new file, restart the timer so it computes the new elapse, then confirm NEXT shows 01:30.',
      },
    ],
  },
  {
    id: 'backup-retention',
    title: 'Predict which snapshots a restic retention policy keeps',
    why: 'A retention policy deletes history for good. You need to know exactly what a policy keeps before running it, both to keep enough restore points and to free enough space.',
    teach: `
\`restic forget\` applies a **policy** to the snapshots of each group (by default, the same host and paths) and removes the snapshots the policy does not keep.

1. **--keep-last N** keeps the N newest snapshots, whatever their dates.
2. **--keep-daily N** looks at the last N **days that have snapshots** and keeps the newest snapshot of each such day. A day without a snapshot is skipped, so the policy then reaches further back.
3. **--keep-weekly**, **--keep-monthly** and **--keep-yearly** do the same per week, month and year.
4. **--keep-within 30d** keeps every snapshot from the last 30 days.
5. The rules are combined as a **union**: a snapshot stays if **any** rule keeps it. The output gives the reasons per snapshot ("daily snapshot, weekly snapshot").

To predict the result by hand: list the snapshots newest first, mark what each rule keeps, and take everything that has at least one mark.

Then the second step: **forget removes only the snapshot records**. The data is deleted by **prune** (or \`forget --prune\`), which removes the chunks that no remaining snapshot uses. Only prune frees disk space.

Before you apply a new policy, run it with **--dry-run**. A typo such as \`--keep-last 1\` removes almost all history, and after prune there is no way back.
`,
    example: {
      problem: 'srv01 has one nightly snapshot at 02:30 for each day from 1 to 14 December, plus a manual snapshot taken on 14 December at 15:00 before maintenance. You run `restic forget --keep-daily 7 --dry-run`. Which snapshots are kept?',
      steps: [
        'The days with snapshots, newest first: 14, 13, 12, 11, 10, 9, 8 December are the last 7 such days.',
        'For each of those days keep the newest snapshot. On 14 December that is the 15:00 manual snapshot, not the 02:30 one.',
        'So the kept snapshots are 14 Dec 15:00 and the 02:30 snapshots of 8 to 13 December: 7 in total.',
        'Removed: 14 Dec 02:30 (not the newest of its day) and the snapshots of 1 to 7 December: 8 in total. Since this was a dry run nothing changed yet.',
      ],
      answer: '7 kept: 14 Dec 15:00 and 8–13 Dec 02:30. Last night\'s 02:30 snapshot would be removed, which may surprise people.',
    },
    drills: [
      {
        id: 'backup-retention-d1', kind: 'text', level: 'beginner', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'A repository has exactly one snapshot per night for the last 30 nights. How many remain after `restic forget --keep-daily 7`?',
        accept: ['7', 'seven'], placeholder: 'number',
        explanation: 'One snapshot per day, so the newest of each of the last 7 days is 7 snapshots. The other 23 are forgotten (and their unique data is deleted only by prune).',
      },
      {
        id: 'backup-retention-d2', kind: 'text', level: 'advanced', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'A server takes two snapshots a day, at 02:30 and 14:30, and has done so for 10 days. How many snapshots remain after `restic forget --keep-last 3 --keep-daily 7`?',
        accept: ['8', 'eight'], placeholder: 'number',
        explanation: '--keep-daily 7 keeps the 14:30 snapshot of each of the last 7 days (7). --keep-last 3 keeps the three newest: today 14:30, today 02:30, yesterday 14:30. Only today 02:30 is new to the list, so the union is 8.',
      },
      {
        id: 'backup-retention-d3', kind: 'single', level: 'intermediate', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/internals'],
        prompt: 'fs01 has one nightly snapshot from 1 to 14 December, except none on 10 and 11 December (it was switched off). Which is the oldest snapshot `--keep-daily 7` keeps?',
        options: [
          { text: '6 December', correct: true },
          { text: '8 December', misconception: 'That counts calendar days. keep-daily counts the last 7 days that have a snapshot, skipping 10 and 11 December.' },
          { text: '10 December', misconception: 'There is no snapshot on 10 December to keep.' },
          { text: '7 December', misconception: 'Count the days with snapshots: 14, 13, 12, 9, 8, 7, 6. That is seven days, ending on 6 December.' },
        ],
        explanation: 'Days with snapshots, newest first: 14, 13, 12, 9, 8, 7, 6. The seventh is 6 December, so the policy reaches back past the gap.',
      },
      {
        id: 'backup-retention-d4', kind: 'multi', level: 'intermediate', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/operate'],
        prompt: 'Which statements about restic forget and prune are true? Select all that apply.',
        options: [
          { text: 'forget --dry-run shows which snapshots each rule keeps and which would be removed', correct: true },
          { text: 'A snapshot is kept if any one of the --keep rules keeps it', correct: true },
          { text: 'Disk space on bak01 is freed by prune, not by forget alone', correct: true },
          { text: '--keep-last 3 keeps the newest snapshot of each of the last 3 days', misconception: '--keep-last counts snapshots, not days: it keeps the 3 newest snapshots, whatever their dates. That is --keep-daily 3.' },
          { text: '--keep-daily 7 keeps every snapshot of the last 7 days', misconception: 'It keeps only the newest snapshot of each of those days. --keep-within 7d keeps all of them.' },
        ],
        explanation: 'forget removes records by policy (union of the rules), prune removes the unreferenced data, and --dry-run lets you check the policy first.',
      },
    ],
  },
  {
    id: 'backup-failed-run',
    title: 'Find the failing layer of a backup run from its messages',
    why: 'A backup job crosses systemd, the environment file, SSH, the repository and the backup server\'s disk. The first error line tells you which of them failed, so you fix the right machine.',
    teach: `
Follow the run in the order it happens and match the message to the layer.

1. **The timer.** No run at all, no error, and the newest snapshot keeps getting older: the timer is disabled, stopped or has an invalid OnCalendar=. Check \`systemctl list-timers\`.
2. **systemd starting the service.** \`Result: resources\` and "Failed to load environment files" with no restic output: EnvironmentFile= names a missing file. systemd gave up before restic started.
3. **The environment.** "Please specify repository location": RESTIC_REPOSITORY is not set or not exported (by hand, use \`set -a; . /etc/restic/env; set +a\`).
4. **SSH, the server's identity.** "REMOTE HOST IDENTIFICATION HAS CHANGED" and "Host key verification failed": bak01's host key differs from known_hosts. Verify the new fingerprint before trusting it.
5. **SSH, the client's key.** "Permission denied (publickey,password)": bak01 refused this key from this address. Look at authorized_keys on bak01, including the from= option.
6. **The repository.** "wrong password or no key found": the password file. "repository is already locked": another run holds a lock, or a crashed run left one behind.
7. **The backup server's disk.** sftp "Failure" (SSH_FX_FAILURE) while saving: usually /srv/backup is full.
8. **The content.** Exit code 3, "at least one source file could not be read": the snapshot was saved without some files.

To separate SSH from restic, run the SSH step alone, the way the job does: \`ssh -o BatchMode=yes restic@bak01.corp.lab true\`. BatchMode makes ssh fail instead of prompting, which is exactly how it behaves at 02:30.
`,
    example: {
      problem: 'On fs01 this morning `journalctl -u restic-backup.service -n 6` shows:\n```\nrestic-backup[1874]: restic@bak01.corp.lab: Permission denied (publickey,password).\nrestic-backup[1874]: Fatal: unable to open repository at sftp:restic@bak01.corp.lab:/srv/backup/restic/fs01: unable to start the sftp session, error: EOF\nsystemd[1]: restic-backup.service: Main process exited, code=exited, status=1/FAILURE\nsystemd[1]: restic-backup.service: Failed with result \'exit-code\'.\n```\nYesterday fs01 was moved to a new address. Where is the fault?',
      steps: [
        'systemd started restic (there is restic output), so the timer, unit and environment file are fine.',
        'The first error is "Permission denied (publickey,password)" from restic@bak01: SSH connected and bak01 answered, so the host key check passed too.',
        'bak01 refused the client key. Its authorized_keys line for fs01 starts with `restrict,from="OLD-ADDRESS"`, and requests now come from the new address.',
        'Fix it on bak01: update the from= address in /home/restic/.ssh/authorized_keys. Then test from fs01 with `ssh -o BatchMode=yes restic@bak01.corp.lab true` and run `systemctl start restic-backup.service`.',
      ],
      answer: 'The SSH key layer on bak01: the from= option in authorized_keys still names fs01\'s old address. The repository and the disk were never reached.',
    },
    drills: [
      {
        id: 'backup-failed-run-d1', kind: 'text', level: 'beginner', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/troubleshoot'],
        prompt: '`systemctl status restic-backup.service` on srv01 shows `Failed to load environment files: No such file or directory` and `Result: resources`. Which file should you look for first? Give its full path.',
        accept: ['/etc/restic/env'], placeholder: 'path',
        explanation: 'The unit loads EnvironmentFile=/etc/restic/env before it starts restic. If that file is missing, systemd stops with Result=resources and restic never runs.',
      },
      {
        id: 'backup-failed-run-d2', kind: 'single', level: 'beginner', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/troubleshoot'],
        prompt: 'A manual run prints `Fatal: wrong password or no key found`. SSH to bak01 works. What do you check?',
        options: [
          { text: 'The repository password: the file RESTIC_PASSWORD_FILE points to, and its content', correct: true },
          { text: 'The SSH key in authorized_keys on bak01', misconception: 'SSH works, and this message comes later, when restic tries to decrypt the repository keys.' },
          { text: 'Free space on /srv/backup', misconception: 'A full disk gives an sftp "Failure" when saving, not a password error when opening.' },
          { text: 'The OnCalendar= expression', misconception: 'The run started, so the schedule is not involved.' },
        ],
        explanation: 'restic reads keys/ in the repository and tries to unlock the master key with the password. If no key opens, the password (file) is wrong for this repository.',
      },
      {
        id: 'backup-failed-run-d3', kind: 'text', level: 'intermediate', concepts: ['bk.transport'], learn: ['lesson/backup/skills', 'lesson/backup/operate'],
        prompt: 'As root on a client, type the command that tests the SSH login to bak01 as the user restic the way the unattended job does it, failing instead of prompting.',
        accept: [
          'ssh -o BatchMode=yes restic@bak01.corp.lab true',
          /^(sudo\s+)?ssh\s+-o\s*batchmode=yes\s+restic@bak01(\.corp\.lab)?(\s+\S.*)?$/i,
        ],
        placeholder: 'command',
        explanation: 'BatchMode=yes disables every prompt (passwords, unknown host keys), so ssh fails the way it would at 02:30. Exit status 0 with no prompt means the key and host key are fine.',
      },
      {
        id: 'backup-failed-run-d4', kind: 'single', level: 'advanced', concepts: ['bk.operate'], learn: ['lesson/backup/skills', 'lesson/backup/troubleshoot'],
        prompt: 'A manual `restic backup` on srv01 at 10:00 says the repository is already locked exclusively by a process on srv01, created 4 minutes ago. `ps aux | grep restic` shows `restic forget --prune` running. What do you do?',
        options: [
          { text: 'Wait for the prune to finish, then run the backup', correct: true },
          { text: 'Run restic unlock to clear the lock', misconception: 'restic unlock refuses to remove locks of processes that may still run, and forcing it while a prune is running can damage the repository.' },
          { text: 'Delete the files in locks/ on bak01', misconception: 'That removes a live lock by hand, with the same risk as forcing unlock, and the repository must never be edited by hand.' },
          { text: 'Reboot srv01 to end the stuck process', misconception: 'The process is not stuck: it was started 4 minutes ago and is working. Killing a prune is what leaves stale locks behind.' },
        ],
        explanation: 'A lock held by a running process is doing its job. unlock is for stale locks, after you have checked that nothing runs.',
      },
      {
        id: 'backup-failed-run-d5', kind: 'single', level: 'intermediate', concepts: ['bk.operate', 'bk.restore'], learn: ['lesson/backup/skills', 'lesson/backup/troubleshoot'],
        prompt: 'db01\'s job ends with `Warning: at least one source file could not be read` and exit code 3. What state is the repository in?',
        options: [
          { text: 'A snapshot was saved, but without the files that could not be read', correct: true },
          { text: 'No snapshot was saved', misconception: 'Exit code 3 means restic finished and saved the snapshot. Only the unreadable files are missing from it.' },
          { text: 'The repository is damaged and needs restic check --read-data', misconception: 'The warning is about the source files on the client, not the repository.' },
        ],
        explanation: 'Read the journal lines before the warning to see which files failed (permissions, files that vanished during the run), and check with restic ls latest PATH.',
      },
    ],
  },
];
