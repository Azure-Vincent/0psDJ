import type { Skill } from '../types';

// Core skills of the database lesson. Lab: db01 (10.0.20.35) runs PostgreSQL 15 (Debian cluster
// 15/main) with the inventory database; the application on srv01 (10.0.20.10) logs in as webapp,
// the nightly dump runs as backup, invowner owns the tables, report is a read-only role.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'database-connect-error-layer',
    title: 'Name the layer that refused a connection from its error message',
    why: 'Every refused PostgreSQL connection fails at one specific check, and each check has its own message. Reading the message correctly tells you whether to look at the network, pg_hba.conf, the password or the privileges, instead of guessing.',
    teach: `
A new connection passes a fixed series of checks. The first one that fails stops the connection and produces its own message, so the message tells you how far the connection got.

1. **TCP connect.** "Connection refused" means the packet reached db01 but nothing listens on that address and port (server down, or listen_addresses = localhost). "Connection timed out" means no answer came back at all, which points at a firewall drop or the path.
2. **pg_hba.conf.** "no pg_hba.conf entry for host …" means no line matched this client address, user and database. The server refused before it asked for a password. A matching line with the method reject gives "pg_hba.conf rejects connection for host …" instead.
3. **Authentication.** "password authentication failed for user …" means a line matched and the password check failed. The client sees the same text for a wrong password, an unknown role and an MD5-stored password, so the reason is in the server log.
4. **Role.** "role … is not permitted to log in" means the role has no LOGIN attribute.
5. **Database.** "permission denied for database …" with "User does not have CONNECT privilege" means CONNECT was never granted (or was revoked from PUBLIC).
6. **Statement.** "ERROR: permission denied for table …" comes after a successful login: the session works, but the role lacks a privilege on that table.

Notice the word **FATAL** in steps 2 to 5: the connection is closed. Step 6 is an **ERROR**: only that statement failed and the session stays open.

The client only ever gets the one-line message. The server log, /var/log/postgresql/postgresql-15-main.log, adds a **DETAIL** line with the real reason and the number of the pg_hba.conf line that matched. Read it whenever authentication is involved.
`,
    example: {
      problem: 'The application on srv01 fails to connect after db01 was restored from an old server. The client prints:\n```\npsql: error: connection to server at "db01.corp.lab" (10.0.20.35), port 5432 failed: FATAL:  password authentication failed for user "webapp"\n```\nThe password in /root/.pgpass is the one the team agreed on. Where is the problem?',
      steps: [
        'The message is FATAL and mentions password authentication, so TCP worked and a pg_hba.conf line matched. The network and pg_hba.conf are not the problem.',
        'The client text is the same for three causes (wrong password, unknown role, MD5 hash), so read the server log: `tail -n 5 /var/log/postgresql/postgresql-15-main.log`.',
        'The log shows `DETAIL:  User "webapp" does not have a valid SCRAM secret.` followed by `Connection matched pg_hba.conf line 47: "host inventory webapp 10.0.20.10/32 scram-sha-256"`.',
        'So the role\'s password is stored as an old MD5 hash, which a scram-sha-256 line cannot use. The fix is to set the password again (ALTER ROLE webapp PASSWORD …) so it is stored as a SCRAM verifier, not to change the line to md5.',
      ],
      answer: 'Authentication: the role webapp has an MD5-stored password from the old server. Reset its password so it becomes a SCRAM verifier.',
    },
    drills: [
      {
        id: 'database-connect-error-layer-d1', kind: 'single', level: 'beginner', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'psql on srv01 prints `FATAL:  role "appowner" is not permitted to log in`. What is the cause?',
        options: [
          { text: 'The role exists but has no LOGIN attribute', correct: true },
          { text: 'The password is wrong', misconception: 'A wrong password gives "password authentication failed". This message comes from the role check, after authentication.' },
          { text: 'No pg_hba.conf line matches', misconception: 'That gives "no pg_hba.conf entry for host …", before any role is looked at.' },
          { text: 'The role has no SELECT on the tables', misconception: 'Table privileges are checked per statement, after login, and give "permission denied for table".' },
        ],
        explanation: 'This is the role check: the role exists but was created without LOGIN (as an owner role like appowner should be). The fix is not to give the owner LOGIN but to connect as the application role.',
      },
      {
        id: 'database-connect-error-layer-d2', kind: 'single', level: 'beginner', concepts: ['db.access', 'fw.path'], learn: ['lesson/database/skills', 'lesson/database/troubleshoot'],
        prompt: 'From srv01, `psql -h db01.corp.lab -U webapp -d inventory` waits a long time and then prints `Connection timed out`. On db01, `ss -tlnp | grep 5432` shows `0.0.0.0:5432`. Where do you look next?',
        options: [
          { text: 'The firewall on db01 or on the path: something drops the packets', correct: true },
          { text: 'listen_addresses on db01', misconception: 'ss shows the server listening on every address. A localhost-only server would give "Connection refused" quickly, not a timeout.' },
          { text: 'pg_hba.conf', misconception: 'pg_hba.conf is only consulted after TCP connects, and it answers with a FATAL message, not a timeout.' },
          { text: 'The password in ~/.pgpass', misconception: 'The connection never got as far as authentication.' },
        ],
        explanation: 'A timeout means no reply at all. The server listens, so a firewall drop (nftables on db01 or a filter on the way) is the likely cause. Refused would mean nothing listens.',
      },
      {
        id: 'database-connect-error-layer-d3', kind: 'text', level: 'beginner', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/config'],
        prompt: 'On db01, which file holds the DETAIL line that explains a failed login? Give the full path.',
        accept: ['/var/log/postgresql/postgresql-15-main.log'], placeholder: 'path',
        explanation: 'Debian writes the cluster 15/main log to /var/log/postgresql/postgresql-15-main.log. The FATAL line there is followed by DETAIL with the reason and the pg_hba.conf line that matched.',
      },
      {
        id: 'database-connect-error-layer-d4', kind: 'order', level: 'intermediate', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'Put these messages in the order of the check that produces them, from the earliest check in a connection to the latest.',
        items: [
          'Connection refused',
          'FATAL: no pg_hba.conf entry for host "10.0.10.25", user "report", database "inventory"',
          'FATAL: password authentication failed for user "report"',
          'FATAL: role "report" is not permitted to log in',
          'FATAL: permission denied for database "inventory"',
          'ERROR: permission denied for table orders',
        ],
        explanation: 'TCP first, then the pg_hba.conf match, then authentication, then the role\'s LOGIN, then CONNECT on the database, and only after login the privileges of each statement. The first failing check is the one you see.',
      },
      {
        id: 'database-connect-error-layer-d5', kind: 'single', level: 'intermediate', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/troubleshoot'],
        prompt: 'A report runs for ten minutes, then prints `ERROR:  permission denied for table suppliers`, and the next query in the same psql session works. What does that tell you?',
        options: [
          { text: 'The login is fine; the role lacks a privilege on suppliers only', correct: true },
          { text: 'The connection was closed and must be re-established', misconception: 'ERROR ends only the statement. FATAL is the level that closes the connection.' },
          { text: 'pg_hba.conf changed during the session', misconception: 'pg_hba.conf is only checked when a connection starts.' },
          { text: 'The role\'s password expired', misconception: 'Password expiry is checked at login. A running session is not affected, and the error names a table.' },
        ],
        explanation: 'ERROR, not FATAL: the session survives and only this statement failed. Check the table with \\dp suppliers and grant what is missing.',
      },
    ],
  },
  {
    id: 'database-pg-hba-match',
    title: 'Find the pg_hba.conf line that decides a connection',
    why: 'pg_hba.conf decides who may connect at all and how they prove who they are. When a client is refused or let in unexpectedly, you need to find the one line that matched it.',
    teach: `
Each pg_hba.conf line has the fields TYPE, DATABASE, USER, ADDRESS and METHOD. The server reads the lines **from the top** and the **first line that matches every field decides**. Later lines are never looked at for that connection, even if they are more specific.

To find the deciding line, take the connection's facts and test each line in turn:

1. **How does it connect?** Over the Unix socket (psql with no -h, on the server itself) only **local** lines can match. Over TCP (any -h, including -h localhost or 127.0.0.1) only **host**, **hostssl** and **hostnossl** lines can match.
2. **Database and user.** The line must name the database (or say all) and the role (or say all, or +group for members of a group role).
3. **Address.** For TCP lines, the client's source address must fall inside the CIDR. 10.0.20.10/32 is one host; 10.0.0.0/16 is every address from 10.0.0.0 to 10.0.255.255.
4. The first line that passes all three is the deciding line. Its **METHOD** says what happens: peer (OS user name must equal the role), scram-sha-256 (password), reject (refused), trust (no check at all).
5. If no line matches, the result is "no pg_hba.conf entry for host …".

Two consequences matter in practice. A broad reject line above a narrow allow line blocks the allow line completely, so put narrow lines first. And a new line only counts after a **reload**.
`,
    example: {
      problem: 'db01\'s pg_hba.conf (line numbers on the left):\n```\n1  local  all        postgres                peer\n2  local  all        all                     peer\n3  host   all        all      127.0.0.1/32   scram-sha-256\n4  host   inventory  webapp   10.0.20.10/32  scram-sha-256\n5  host   inventory  report   10.0.10.0/24   scram-sha-256\n6  host   all        all      10.0.0.0/16    reject\n```\nThe role report connects from ws01 (10.0.10.25) to inventory. Which line decides, and what happens?',
      steps: [
        'The client uses TCP, so lines 1 and 2 (local) cannot match.',
        'Line 3: the address 10.0.10.25 is not 127.0.0.1. No match.',
        'Line 4: the user is report, not webapp. No match.',
        'Line 5: database inventory, user report, and 10.0.10.25 is inside 10.0.10.0/24 (10.0.10.0 to 10.0.10.255). All fields match, so line 5 decides and the search stops.',
        'Line 6 would also match, but it is never reached. The method on line 5 is scram-sha-256, so report is asked for its password.',
      ],
      answer: 'Line 5 decides: report gets a SCRAM password check. The reject on line 6 is never reached for this connection.',
    },
    drills: [
      {
        id: 'database-pg-hba-match-d1', kind: 'text', level: 'beginner', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'Using the pg_hba.conf from the worked example, which line number decides when **webapp** connects from **10.0.20.10** to **inventory**?',
        exhibit: '1  local  all        postgres                peer\n2  local  all        all                     peer\n3  host   all        all      127.0.0.1/32   scram-sha-256\n4  host   inventory  webapp   10.0.20.10/32  scram-sha-256\n5  host   inventory  report   10.0.10.0/24   scram-sha-256\n6  host   all        all      10.0.0.0/16    reject',
        accept: ['4', 'line 4'], placeholder: 'number',
        explanation: 'TCP rules out lines 1 and 2, line 3 needs 127.0.0.1, and line 4 matches database, user and the /32 address exactly. It is the first match, so it decides.',
      },
      {
        id: 'database-pg-hba-match-d2', kind: 'text', level: 'intermediate', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'Same file. The role **report** now connects from **srv01 (10.0.20.10)** to inventory. Which line number decides?',
        exhibit: '1  local  all        postgres                peer\n2  local  all        all                     peer\n3  host   all        all      127.0.0.1/32   scram-sha-256\n4  host   inventory  webapp   10.0.20.10/32  scram-sha-256\n5  host   inventory  report   10.0.10.0/24   scram-sha-256\n6  host   all        all      10.0.0.0/16    reject',
        accept: ['6', 'line 6'], placeholder: 'number',
        explanation: 'Line 4 is for webapp only, and 10.0.20.10 is outside line 5\'s 10.0.10.0/24. Line 6 covers 10.0.0.0–10.0.255.255, so it matches first and the connection is rejected ("pg_hba.conf rejects connection for host …").',
      },
      {
        id: 'database-pg-hba-match-d3', kind: 'single', level: 'advanced', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'With the same file, `sudo -u postgres psql` works on db01, but `sudo -u postgres psql -h 127.0.0.1` fails with "password authentication failed for user "postgres"". Why?',
        options: [
          { text: '-h makes psql use TCP, so line 3 (scram-sha-256) matches instead of line 1 (peer), and postgres has no password', correct: true },
          { text: 'The postgres role lost its LOGIN attribute', misconception: 'Then the socket connection would fail too. Both connections are made as the same role.' },
          { text: 'listen_addresses does not include 127.0.0.1', misconception: 'Then TCP would be refused before any authentication. The password message proves TCP connected and a line matched.' },
          { text: 'Line 6 rejects connections from 127.0.0.1', misconception: '127.0.0.1 is not inside 10.0.0.0/16, and line 3 matches earlier anyway.' },
        ],
        explanation: 'Without -h, psql uses the Unix socket and only local lines apply: line 1 accepts by peer. Any -h address means TCP, where line 3 asks for a password that the postgres role does not have.',
      },
      {
        id: 'database-pg-hba-match-d4', kind: 'text', level: 'intermediate', concepts: ['db.access'], learn: ['lesson/database/skills', 'lesson/database/deploy'],
        prompt: 'Write the pg_hba.conf line that lets the role **backup** connect over TCP from **bak01 (10.0.20.45)** to the database **inventory** with a SCRAM password, and nothing else.',
        accept: [
          'host inventory backup 10.0.20.45/32 scram-sha-256',
          /^host(ssl)?\s+inventory\s+backup\s+10\.0\.20\.45(\/32|\s+255\.255\.255\.255)\s+scram-sha-256$/i,
        ],
        placeholder: 'TYPE DATABASE USER ADDRESS METHOD',
        explanation: 'One database, one role, one host (/32), password method scram-sha-256. Place it above any broad reject line and reload PostgreSQL so it takes effect.',
      },
    ],
  },
  {
    id: 'database-read-privileges',
    title: 'Read access privileges with \\dp and \\l, and grant exactly what is missing',
    why: '"permission denied" errors are fixed by one precise GRANT. Reading the privilege strings tells you which privilege is missing and on which object, so you grant that and nothing more.',
    teach: `
psql shows privileges as **access control entries** in the form \`grantee=privileges/grantor\`. You see them for tables with **\\dp** (in the database) and for databases with **\\l**.

1. **Find the grantee.** The text before \`=\` is the role. An empty grantee (\`=r/invowner\`) means **PUBLIC**, every role.
2. **Read the letters.** For tables: **r** SELECT (read), **a** INSERT (append), **w** UPDATE (write), **d** DELETE, **D** TRUNCATE, **x** REFERENCES, **t** TRIGGER. For databases: **c** CONNECT, **C** CREATE, **T** TEMPORARY.
3. **The grantor** after the slash is the role that granted it, usually the owner.
4. **An empty Access privileges column** means the object has its default privileges: the owner has everything and nobody else has anything.
5. **Compare with what the statement needs.** SELECT needs r, INSERT needs a, UPDATE needs w (and usually r for its WHERE clause), DELETE needs d.

Remember that grants are **per object**. CONNECT on the database and SELECT on a table are separate grants, and a table created tomorrow starts with only its owner's privileges. For future tables you set **ALTER DEFAULT PRIVILEGES FOR ROLE owner …**.

Grant the narrowest thing that fixes the error: one privilege, on one table, to one role. Avoid PUBLIC, and never make an application role the owner or a superuser to get past an error.
`,
    example: {
      problem: 'report gets `ERROR:  permission denied for table orders` when it runs an INSERT. In inventory, `\\dp orders` shows:\n```\n Schema |  Name  | Type  |     Access privileges\n--------+--------+-------+---------------------------\n public | orders | table | invowner=arwdDxt/invowner+\n        |        |       | webapp=arwd/invowner     +\n        |        |       | report=r/invowner\n```\nWhat exactly is missing?',
      steps: [
        'invowner has arwdDxt, every table privilege: it is the owner.',
        'webapp has arwd: SELECT, INSERT, UPDATE and DELETE, granted by invowner.',
        'report has only r: SELECT. An INSERT needs a, which report does not have.',
        'The narrowest fix, if report really should insert: `GRANT INSERT ON orders TO report;` run as the owner or the superuser. If report is meant to be read-only, the error is correct and the request is what needs questioning.',
      ],
      answer: 'report has only SELECT (r) on orders. INSERT (a) is missing: GRANT INSERT ON orders TO report, if that access is wanted.',
    },
    drills: [
      {
        id: 'database-read-privileges-d1', kind: 'single', level: 'beginner', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'An entry on the table items reads `webapp=ar/invowner`. What may webapp do on items?',
        options: [
          { text: 'SELECT and INSERT', correct: true },
          { text: 'SELECT and UPDATE', misconception: 'UPDATE is w. a stands for append, which is INSERT.' },
          { text: 'Everything, because invowner granted it', misconception: 'The part after the slash is only who granted the privileges. webapp has the letters before the slash.' },
          { text: 'INSERT and DELETE', misconception: 'r is SELECT (read). DELETE is d.' },
        ],
        explanation: 'r = SELECT, a = INSERT. The grantor (invowner) does not add anything to what webapp may do.',
      },
      {
        id: 'database-read-privileges-d2', kind: 'text', level: 'beginner', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'Which letter in a \\dp entry stands for the UPDATE privilege?',
        accept: ['w'], placeholder: 'letter',
        explanation: 'w (write) is UPDATE. The table letters are r SELECT, a INSERT, w UPDATE, d DELETE, D TRUNCATE, x REFERENCES, t TRIGGER.',
      },
      {
        id: 'database-read-privileges-d3', kind: 'text', level: 'intermediate', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/operate'],
        prompt: 'The role report must also be able to change existing rows in the table **suppliers**, and nothing more. Write the SQL statement.',
        accept: [
          'GRANT UPDATE ON suppliers TO report;',
          /^grant\s+update\s+on\s+(table\s+)?(public\.)?suppliers\s+to\s+report\s*;?$/i,
        ],
        placeholder: 'SQL',
        explanation: 'Changing existing rows is UPDATE. GRANT UPDATE ON suppliers TO report adds w to report\'s entry on that one table. An UPDATE with a WHERE clause also needs SELECT (r) to read the rows it matches, so check that report has r too.',
      },
      {
        id: 'database-read-privileges-d4', kind: 'single', level: 'intermediate', concepts: ['db.admin', 'db.access'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'A new role audit gets `FATAL:  permission denied for database "inventory"`. `\\l inventory` shows the access privileges `invowner=CTc/invowner`, `webapp=c/invowner`, `backup=c/invowner`. Why is audit refused?',
        options: [
          { text: 'No entry gives audit (or PUBLIC) the c privilege, CONNECT', correct: true },
          { text: 'audit has no SELECT on the tables', misconception: 'Table privileges are checked per statement after login. This FATAL comes from the database-level CONNECT check.' },
          { text: 'audit is missing from pg_hba.conf', misconception: 'That gives "no pg_hba.conf entry". This message comes later, after authentication succeeded.' },
          { text: 'Only the owner may connect to a database', misconception: 'webapp and backup connect with c alone. Any role with CONNECT may open the database.' },
        ],
        explanation: 'There is no entry with an empty grantee, so PUBLIC has no CONNECT (it was revoked). audit needs GRANT CONNECT ON DATABASE inventory TO audit, plus privileges on the tables it should read.',
      },
    ],
  },
  {
    id: 'database-reload-restart',
    title: 'Decide whether a configuration change needs a reload or a restart, and confirm it took effect',
    why: 'A restart disconnects every session, so you avoid it when a reload is enough. A reload after a restart-only change silently does nothing, so you must know which is which and how to check.',
    teach: `
Each server setting has a **context** that says when a change is picked up. You can read it in \`pg_settings.context\`.

1. **postmaster** context: read only when the server **starts**. listen_addresses, port, max_connections and shared_buffers are the ones you'll change most. They need \`systemctl restart postgresql\`, which ends every session and rolls back open transactions.
2. **sighup** context: re-read on **reload** (\`systemctl reload postgresql\` or \`SELECT pg_reload_conf();\`). Logging settings, ssl, and pg_hba.conf itself work this way. Sessions stay connected; new connections use the new rules.
3. Some settings can also be changed per session with SET.

Then make sure the change really applied:

- \`SHOW name\` gives the value **in effect** now.
- \`SELECT name, setting, sourcefile, pending_restart FROM pg_settings WHERE name = '…'\` tells you which file set it and whether a changed file is still waiting for a restart (pending_restart = t).
- After a reload with a restart-only change, the log says \`parameter "listen_addresses" cannot be changed without restarting the server\`.

Also know where a value can come from. PostgreSQL reads postgresql.conf, then conf.d/*.conf in alphabetical order, then postgresql.auto.conf (written by ALTER SYSTEM). The **last value wins**, so a forgotten ALTER SYSTEM overrides your edit to postgresql.conf.
`,
    example: {
      problem: 'You put `listen_addresses = \'*\'` and `log_connections = on` into /etc/postgresql/15/main/conf.d/local.conf and ran `systemctl reload postgresql`. srv01 still gets "Connection refused". What happened, and what do you do?',
      steps: [
        'log_connections is re-read on reload and applies to every connection that starts afterwards (its context is superuser-backend), so the reload applied it: new connections are now logged.',
        'listen_addresses has postmaster context, so the reload did not apply it. The log says it cannot be changed without restarting the server.',
        '`SELECT name, setting, pending_restart FROM pg_settings WHERE name = \'listen_addresses\'` shows setting localhost and pending_restart t.',
        'Plan a restart (every session drops), run `systemctl restart postgresql`, then check with `ss -tlnp | grep 5432` (0.0.0.0:5432) and `SHOW listen_addresses` (*).',
      ],
      answer: 'The reload applied log_connections but not listen_addresses, which needs a restart. Restart, then confirm with SHOW and ss.',
    },
    drills: [
      {
        id: 'database-reload-restart-d1', kind: 'single', level: 'beginner', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'You added a line to pg_hba.conf while the application on srv01 has 40 open sessions. Which action applies it, and what happens to the sessions?',
        options: [
          { text: 'A reload: new connections use the new rules, the 40 sessions stay connected', correct: true },
          { text: 'A restart: the sessions are moved to the new rules', misconception: 'A restart disconnects every session and rolls back their open transactions. pg_hba.conf only needs a reload.' },
          { text: 'Nothing: pg_hba.conf is read at every connection', misconception: 'The server reads the file at start and reload. An edit without a reload is not used.' },
        ],
        explanation: 'pg_hba.conf is re-read on reload. It is only consulted when a connection starts, so existing sessions are not affected either way.',
      },
      {
        id: 'database-reload-restart-d2', kind: 'text', level: 'beginner', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/config'],
        prompt: 'In psql, which command shows the value of **max_connections** that the server is using right now?',
        accept: ['SHOW max_connections;', /^show\s+max_connections\s*;?$/i, /^select\s+current_setting\(\s*'max_connections'\s*\)\s*;?$/i],
        placeholder: 'SQL',
        explanation: 'SHOW name prints the value in effect, which may differ from the file if a restart is still pending.',
      },
      {
        id: 'database-reload-restart-d3', kind: 'single', level: 'intermediate', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/config'],
        prompt: 'postgresql.conf sets `listen_addresses = \'localhost\'`, conf.d/listen.conf sets `\'*\'`, and someone once ran `ALTER SYSTEM SET listen_addresses = \'10.0.20.35\'`. After a restart, what does SHOW listen_addresses print?',
        options: [
          { text: '10.0.20.35', correct: true },
          { text: '*', misconception: 'conf.d is read after postgresql.conf, but postgresql.auto.conf (ALTER SYSTEM) is read after conf.d, and the last value wins.' },
          { text: 'localhost', misconception: 'postgresql.conf is read first, so both later files override it.' },
        ],
        explanation: 'Order: postgresql.conf, conf.d/*.conf, postgresql.auto.conf. ALTER SYSTEM writes the last file, so its value wins. pg_settings.sourcefile shows that.',
      },
      {
        id: 'database-reload-restart-d4', kind: 'text', level: 'intermediate', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/operate'],
        prompt: 'Which column of the view pg_settings is **t** when a setting was changed in a file but needs a restart to take effect?',
        accept: ['pending_restart', 'pg_settings.pending_restart'], placeholder: 'column name',
        explanation: 'pending_restart is true after a reload has seen a new value for a postmaster-context setting that it could not apply.',
      },
      {
        id: 'database-reload-restart-d5', kind: 'multi', level: 'advanced', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'Which of these changes are lost if you only reload PostgreSQL afterwards? Select all that apply.',
        options: [
          { text: 'port = 5433', correct: true },
          { text: 'shared_buffers = 1GB', correct: true },
          { text: 'log_connections = on', misconception: 'A reload applies log_connections to every connection that starts afterwards. Only sessions that were already open keep the old value.' },
          { text: 'A new hostssl line in pg_hba.conf', misconception: 'pg_hba.conf is re-read on reload.' },
        ],
        explanation: 'port and shared_buffers are postmaster settings: read only at start. A reload leaves them pending (pending_restart = t) until the next restart.',
      },
    ],
  },
  {
    id: 'database-backup-restore',
    title: 'Restore lost data from a pg_dump archive without losing newer changes',
    why: 'Most real restores are about one table or a few rows, not the whole database. Restoring the right part, in a safe place first, is what separates a recovery from a second outage.',
    teach: `
Start from what was lost, then choose the tool and the target.

1. **Know what the dump holds.** \`pg_dump -Fc\` writes one database, consistent at the moment it started, in the custom format. It does **not** hold roles: those are cluster-wide and need \`pg_dumpall --globals-only\`. It can only bring back the state at dump time.
2. **List the archive** with \`pg_restore -l FILE\`. That shows the dump time, the database and every table, and proves the file is readable. The custom format is what makes listing and selective restores possible; a plain SQL dump (-Fp) can only be replayed as a whole with psql.
3. **Restore into a scratch database**, not over the live one: \`createdb inventory_restore\`, then \`pg_restore -d inventory_restore -t orders FILE\`. Nothing live is touched.
4. **Compare** the scratch copy with the live table (counts, the missing rows).
5. **Copy back only what was lost**, for example the deleted rows. Restoring the whole database with \`--clean\` would roll back every other table to last night and lose a day of work. Loading \`--data-only\` into the live table fails with duplicate keys while some rows are still there.
6. **Drop** the scratch database.

If the requirement is "back to 10:04, one minute before the mistake", no pg_dump can do it. That needs a **physical** backup (pg_basebackup) plus archived **WAL** (point-in-time recovery).
`,
    example: {
      problem: 'At 15:20 someone ran `DELETE FROM orders` without a WHERE on db01. The other tables were changed normally all day. The last dump is /var/backups/postgresql/inventory.dump from 02:15. How do you get the orders back?',
      steps: [
        '`pg_restore -l /var/backups/postgresql/inventory.dump` confirms the archive is readable, from 02:15, and contains TABLE DATA public orders.',
        '`sudo -u postgres createdb inventory_restore`, then `sudo -u postgres pg_restore -d inventory_restore -t orders /var/backups/postgresql/inventory.dump`: the table and its rows as they were at 02:15, in a separate database.',
        '`SELECT count(*) FROM orders` in inventory_restore shows the rows; the live table has none. A whole-database restore is wrong here: it would also roll the other tables back to 02:15.',
        'Copy the rows into the live table (for example with psql\'s \\copy out of the scratch database and into inventory), check the count, then `dropdb inventory_restore`.',
        'Orders created between 02:15 and 15:20 are not in any dump. Say so: only WAL archiving with a base backup could have recovered them.',
      ],
      answer: 'Restore only the orders table into a scratch database, copy its rows back, then drop the scratch database. The day\'s orders after 02:15 cannot come from this dump.',
    },
    drills: [
      {
        id: 'database-backup-restore-d1', kind: 'text', level: 'beginner', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/operate'],
        prompt: 'Type the command that lists the tables and the dump time inside **/var/backups/postgresql/inventory.dump** without restoring anything.',
        accept: [
          'pg_restore -l /var/backups/postgresql/inventory.dump',
          /^(sudo\s+(-u\s+postgres\s+)?)?pg_restore\s+(-l|--list)\s+\/var\/backups\/postgresql\/inventory\.dump$/i,
        ],
        placeholder: 'command',
        explanation: 'pg_restore -l (--list) prints the archive\'s table of contents: the header with the dump time and database, then one line per object.',
      },
      {
        id: 'database-backup-restore-d2', kind: 'single', level: 'intermediate', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'You restore inventory.dump on the new server db02. pg_restore reports `role "invowner" does not exist` and `role "webapp" does not exist`. What did you skip?',
        options: [
          { text: 'Restoring the roles from pg_dumpall --globals-only before the database', correct: true },
          { text: 'Using -Fp instead of -Fc for the dump', misconception: 'Neither format of pg_dump contains roles. The format only changes how the dump is stored and restored.' },
          { text: 'Running pg_restore as root', misconception: 'Which OS user runs it does not create roles. Roles are cluster objects that pg_dump never includes.' },
          { text: 'Creating the database with the -O option', misconception: 'createdb -O sets the owner, which must already exist. The roles are still missing.' },
        ],
        explanation: 'pg_dump saves one database; ownership and grants refer to roles that live in the cluster. Restore globals.sql (pg_dumpall --globals-only) first, then the database.',
      },
      {
        id: 'database-backup-restore-d3', kind: 'order', level: 'intermediate', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/operate'],
        prompt: 'Put the steps of a safe single-table restore in order.',
        items: [
          'pg_restore -l on the archive to check it holds the table',
          'createdb inventory_restore',
          'pg_restore -d inventory_restore -t orders on the archive',
          'Compare the restored rows with the live table',
          'Copy back only the missing rows',
          'dropdb inventory_restore',
        ],
        explanation: 'Check the archive, restore into a scratch database, compare, copy back only what was lost, and clean up. The live database is never overwritten.',
      },
      {
        id: 'database-backup-restore-d4', kind: 'single', level: 'advanced', concepts: ['db.admin'], learn: ['lesson/database/skills', 'lesson/database/internals'],
        prompt: 'A DELETE without WHERE hit orders at 16:40. The only backups are nightly pg_dump archives. The manager asks for the table "as it was at 16:39". What is the honest answer?',
        options: [
          { text: 'The best possible is last night\'s state; 16:39 needs a base backup with archived WAL, which you do not have', correct: true },
          { text: 'pg_restore --data-only can replay the archive up to 16:39', misconception: 'A pg_dump archive holds one moment, the start of the dump. It contains no history of changes to replay.' },
          { text: 'Restoring the newest dump with --clean gives the 16:39 state', misconception: '--clean drops and recreates objects from the dump: everything returns to dump time, including the other tables.' },
          { text: 'Copy /var/lib/postgresql/15/main from a running server to get the latest state', misconception: 'A file copy of a running data directory is inconsistent, and it would contain the deletion anyway.' },
        ],
        explanation: 'Point-in-time recovery needs pg_basebackup plus archived WAL. With logical dumps you restore the dump\'s moment and accept the gap (or rebuild it from other sources).',
      },
    ],
  },
];
