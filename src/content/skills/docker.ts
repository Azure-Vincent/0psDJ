import type { Skill } from '../types';

// Core skills of the Docker lesson. Lab: dock01 (10.0.20.40, Debian 12, Docker Engine 26), the
// Compose project "inventory" (web publishes 8080 -> 8000, db is postgres:16 with the dbdata
// volume), internal DNS ns1 10.0.10.53, registry.corp.lab. Lesson output is Docker Engine 27.3.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'docker-exit-codes',
    title: 'Read a container\'s exit code and say what ended it',
    why: 'A container that stops leaves one number behind. Read it correctly and you know whether to look at the application, the image, the memory limit or the person who stopped it.',
    teach: `
A container lives exactly as long as its main process (PID 1). When that process ends, the container shows \`Exited (code)\`, and the code tells you who ended it. You read it in two halves.

1. **Get the code.** \`docker ps -a\` shows it in the STATUS column (\`Exited (137) 3 minutes ago\`). For a script, \`docker inspect --format '{{.State.ExitCode}}' NAME\` prints only the number.
2. **Codes up to 128 come from a program.** 0 means the process finished normally (a one-shot job, or a shell with no input). 1 and other small numbers mean the application reported an error, so read \`docker logs\`. Three codes are special: **125** means Docker itself could not create or start the container, **126** means the command exists but can't be executed, and **127** means the command was not found in the image.
3. **Codes above 128 mean a signal killed it.** Subtract 128 to get the signal number. Why does that work? When a process dies from a signal, the shell convention reports 128 plus the signal number. So 137 is signal 9 (**SIGKILL**), 143 is 15 (**SIGTERM**) and 139 is 11 (**SIGSEGV**, a crash).
4. **For 137, ask who sent the SIGKILL.** \`docker inspect --format '{{.State.OOMKilled}}' NAME\` prints \`true\` when the kernel's OOM killer acted because the container went over its memory limit. \`false\` means a person or Docker did it: \`docker kill\`, or \`docker stop\` after its 10-second grace period ran out.
5. **Check whether a restart policy is hiding it.** A status of \`Restarting (137)\` and a growing \`RestartCount\` mean the same failure is happening again and again. The policy doesn't fix anything.

Save \`docker logs\` before you recreate the container, because the logs are deleted with it.
`,
    example: {
      problem: 'The nightly report container on dock01 stopped. Why?\n```\n$ docker ps -a --filter name=report\nCONTAINER ID   IMAGE                COMMAND                  CREATED       STATUS                       PORTS   NAMES\n3f2a9c1d7e44   corp/inventory:1.4   "gunicorn -b 0.0.0.0…"   2 hours ago   Exited (137) 3 minutes ago           report\n$ docker inspect --format \'{{.State.OOMKilled}} {{.HostConfig.Memory}}\' report\ntrue 134217728\n```',
      steps: [
        'The code is **137**, which is above 128, so a signal ended the process: 137 − 128 = **9**, SIGKILL.',
        'SIGKILL can come from the OOM killer, `docker kill` or a `docker stop` that timed out. `OOMKilled` is **true**, so it was the kernel enforcing the memory limit.',
        'The limit is 134217728 bytes. Divide by 1024 twice: 134217728 / 1048576 = **128 MiB**. The process needed more than that.',
        'Confirm with `journalctl -k | grep -i oom` on dock01 and measure normal use with `docker stats`. Then raise `mem_limit` in compose.yaml if the need is real (or fix the memory use) and run `docker compose up -d`, because a limit is fixed when the container is created.',
      ],
      answer: 'The kernel\'s OOM killer ended it with SIGKILL (137) because it went over its 128 MiB memory limit.',
    },
    drills: [
      {
        id: 'docker-exit-codes-d1', kind: 'text', level: 'beginner', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'A container shows `Exited (139)`. Which signal **number** ended its main process?',
        accept: ['11', 'eleven', 'sigsegv'], placeholder: 'number',
        explanation: 'Codes above 128 are 128 plus the signal number: 139 − 128 = 11, SIGSEGV. The program crashed, so look at its logs and version rather than at Docker.',
      },
      {
        id: 'docker-exit-codes-d2', kind: 'single', level: 'beginner', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'You run `docker run -d --name tools busybox:1.36` (the image\'s default command is a shell) and `docker ps -a` shows `Exited (0)` a second later. What happened?',
        options: [
          { text: 'The shell had no input, reached the end of it and finished normally', correct: true },
          { text: 'The container crashed', misconception: 'A crash leaves a non-zero code, such as 139 for a segmentation fault. 0 means the process ended successfully.' },
          { text: 'Docker could not start the container', misconception: 'That is exit code 125, and the container would not have run at all.' },
          { text: 'It was killed for using too much memory', misconception: 'An OOM kill is a SIGKILL, which shows as 137 with OOMKilled true.' },
        ],
        explanation: 'A container lives as long as PID 1. A shell started with `-d` and no terminal reads end-of-input at once and exits 0. That isn\'t a crash, but it isn\'t a running service either.',
      },
      {
        id: 'docker-exit-codes-d3', kind: 'single', level: 'intermediate', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: '`docker stop web` takes about ten seconds to return. Afterwards `docker ps -a` shows `Exited (137)` and `docker inspect` shows `"OOMKilled": false`. What happened?',
        options: [
          { text: 'The process did not exit on SIGTERM, so Docker sent SIGKILL when the grace period ran out', correct: true },
          { text: 'The container ran out of memory while stopping', misconception: 'OOMKilled is false, so the kernel\'s OOM killer was not involved.' },
          { text: 'The program crashed during shutdown', misconception: 'A crash from a segmentation fault shows 139. 137 is SIGKILL.' },
          { text: 'The process handled SIGTERM and exited cleanly', misconception: 'A clean exit gives 0 (or 143 if it died from the SIGTERM itself), and it would not take the full ten seconds.' },
        ],
        explanation: '`docker stop` sends SIGTERM, waits 10 seconds and then sends SIGKILL. 137 with OOMKilled false and a ten-second wait means the application ignored SIGTERM.',
      },
      {
        id: 'docker-exit-codes-d4', kind: 'text', level: 'intermediate', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/troubleshoot'],
        prompt: 'Write the `docker inspect` command that prints **only** whether the container `worker` was killed by the OOM killer (true or false).',
        accept: [
          'docker inspect --format \'{{.State.OOMKilled}}\' worker',
          /^(sudo\s+)?docker\s+(container\s+)?inspect\s+(--format[= ]|-f\s?)(['"]?)\{\{\s*\.state\.oomkilled\s*\}\}\4\s+worker$/,
          /^(sudo\s+)?docker\s+(container\s+)?inspect\s+worker\s+(--format[= ]|-f\s?)(['"]?)\{\{\s*\.state\.oomkilled\s*\}\}\4$/,
        ],
        placeholder: 'command',
        explanation: '`docker inspect --format \'{{.State.OOMKilled}}\' worker` prints true or false. Together with the exit code 137 it tells you whether the memory limit or a person ended the container.',
      },
      {
        id: 'docker-exit-codes-d5', kind: 'multi', level: 'advanced', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'Which pairings of exit code and meaning are correct? Select all that apply.',
        options: [
          { text: '127: the command in CMD or ENTRYPOINT does not exist in the image', correct: true },
          { text: '126: the command exists but cannot be executed', correct: true },
          { text: '137 with OOMKilled false: something such as `docker kill` sent SIGKILL', correct: true },
          { text: '1: Docker could not create the container', misconception: 'That is 125. Small codes such as 1 come from the application itself, so read docker logs.' },
          { text: '143: the program crashed with a segmentation fault', misconception: '143 is 128 + 15, SIGTERM: a normal docker stop. A segmentation fault is 139.' },
        ],
        explanation: 'Below 128 the code comes from a program (125, 126 and 127 from Docker and the exec step). Above 128 subtract 128 for the signal: 9 SIGKILL, 11 SIGSEGV, 15 SIGTERM.',
      },
    ],
  },
  {
    id: 'docker-restart-recreate',
    title: 'Decide whether a change needs a restart, a recreate or a daemon restart',
    why: 'Docker reads each setting at a different moment. If you pick the wrong action, the change silently doesn\'t apply, or you take down every container on the host to fix one.',
    teach: `
Before you act, ask **when the setting you changed is read**. There are three moments.

1. **When the process starts.** A configuration file that the application reads itself, kept on the host and bind-mounted into the container, is read again whenever the process starts. A **restart** (\`docker restart web\`, \`docker compose restart web\`) stops and starts the same container, so it's enough here. The mount itself hasn't changed, only the file's contents.
2. **When the container is created.** Environment variables, published ports, mounts, networks, the command, the image and resource limits are fixed at creation. A restart reuses the old container with the old values. You need a **recreate**: \`docker compose up -d\` compares compose.yaml (after .env is filled in) with what runs and recreates only the services that changed. Named volumes, and the data in them, are kept. A new image version is the same case: change the tag, or pull the new image, and \`up -d\` recreates the service.
3. **When dockerd starts.** \`/etc/docker/daemon.json\` (DNS, log options, address pools) is read by the daemon. That needs \`systemctl restart docker\`, which stops **every** container on the host unless \`live-restore\` is on, so do it in a maintenance window. And because most of these options are defaults for new containers, the existing containers also have to be recreated before they see the change.

Two habits go with this. Check the resolved configuration with \`docker compose config\` before you recreate. And save \`docker logs\` and \`docker inspect\` output first, because a recreate deletes the old container with its logs.
`,
    example: {
      problem: 'You made three changes on dock01: (a) a fix in `/srv/inventory/conf/app.ini`, which is bind-mounted into `web` and read by the app at start; (b) a new `LOG_LEVEL: debug` line under `environment:` for `web` in compose.yaml; (c) `"log-opts": {"max-size": "10m", "max-file": "3"}` in daemon.json. What does each one need?',
      steps: [
        '(a) The file lives on the host and the mount is unchanged. The application reads it when its process starts, so `docker compose restart web` is enough.',
        '(b) Environment variables are fixed when the container is created. A restart would keep the old environment, so run `docker compose up -d`, which recreates `web` (and nothing else).',
        '(c) daemon.json is read by dockerd at start, so it needs `systemctl restart docker` in a window. Log options are defaults for **new** containers, so the existing ones keep unrotated logs until they are recreated.',
        'Since (b) already recreates web, do the daemon restart first in the window, then `docker compose up -d --force-recreate` so every service picks up the new log options. (b) and (a) are then covered too.',
      ],
      answer: '(a) restart; (b) recreate with docker compose up -d; (c) restart the daemon in a window, then recreate the containers.',
    },
    drills: [
      {
        id: 'docker-restart-recreate-d1', kind: 'single', level: 'beginner', concepts: ['docker.lifecycle', 'ops.recovery'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'You changed `image: registry.corp.lab/inventory-web:1.4.2` to `:1.4.3` in compose.yaml. Which command deploys the new version?',
        options: [
          { text: 'docker compose up -d', correct: true },
          { text: 'docker compose restart web', misconception: 'restart reuses the existing container, which was created from 1.4.2. The image is fixed at creation.' },
          { text: 'sudo systemctl restart docker', misconception: 'Restarting the daemon stops every container and restarts the same ones. It never reads compose.yaml.' },
          { text: 'docker restart web', misconception: 'Like compose restart, this starts the same container from the old image again.' },
        ],
        explanation: '`docker compose up -d` sees that the service\'s image changed, pulls 1.4.3 if needed and recreates only `web`.',
      },
      {
        id: 'docker-restart-recreate-d2', kind: 'text', level: 'beginner', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/config'],
        prompt: 'In the project directory, write the command that recreates only the services whose configuration changed and leaves them running in the background.',
        accept: ['docker compose up -d', /^(sudo\s+)?docker[\s-]compose\s+up\s+(-d|--detach)$/],
        placeholder: 'command',
        explanation: '`docker compose up -d` compares the file with the running containers and recreates only what changed. `-d` (detach) returns you to the shell.',
      },
      {
        id: 'docker-restart-recreate-d3', kind: 'single', level: 'intermediate', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/config'],
        prompt: 'You added `"log-opts": {"max-size": "10m", "max-file": "3"}` to daemon.json and restarted docker in a window. A week later, `web`\'s json log is 2 GB. Why?',
        options: [
          { text: 'Log options are defaults for containers created afterwards; web was only restarted, not recreated', correct: true },
          { text: 'You also needed systemctl daemon-reload', misconception: 'daemon-reload re-reads systemd unit files. daemon.json is read by dockerd, which you restarted.' },
          { text: 'max-size only applies to the local log driver', misconception: 'max-size and max-file are options of the json-file driver too.' },
          { text: 'The JSON was invalid, so Docker ignored it', misconception: 'Invalid daemon.json stops dockerd from starting at all. It would not run with the old settings.' },
        ],
        explanation: 'Daemon defaults are copied into a container when it is created. Recreate the containers (`docker compose up -d --force-recreate`) to give them the new log options.',
      },
      {
        id: 'docker-restart-recreate-d4', kind: 'order', level: 'intermediate', concepts: ['docker.lifecycle', 'ops.recovery'], learn: ['lesson/docker/skills', 'lesson/docker/operate'],
        prompt: '`web` needs a corrected `DATABASE_URL`. Put the steps in order.',
        items: [
          'Correct the value in compose.yaml or .env',
          'Check the resolved value with docker compose config',
          'Recreate with docker compose up -d',
          'Confirm with docker compose ps and docker compose logs web',
        ],
        explanation: 'Change the file, check what Compose will really use, recreate, then verify. Each step depends on the one before it. If you need the old container\'s logs as evidence, save them before the recreate, because it deletes them.',
      },
      {
        id: 'docker-restart-recreate-d5', kind: 'multi', level: 'advanced', concepts: ['docker.lifecycle', 'ops.recovery', 'dns.resolution'], learn: ['lesson/docker/skills', 'lesson/docker/config'],
        prompt: 'Only the `web` service on dock01 (six projects, many containers) needs to use 10.0.10.53 for DNS. Which statements are true? Select all that apply.',
        options: [
          { text: 'Setting `dns: [10.0.10.53]` on web in compose.yaml and running docker compose up -d changes only web', correct: true },
          { text: 'Setting "dns" in daemon.json needs a docker restart, which stops every container unless live-restore is enabled', correct: true },
          { text: 'After a daemon.json change, existing containers only get the new DNS once they are recreated', correct: true },
          { text: 'docker compose restart web applies a new dns: setting', misconception: 'DNS servers are written into the container when it is created. restart keeps the old container.' },
          { text: 'docker compose down -v followed by up -d is a safe way to recreate', misconception: '-v deletes the named volumes, and with them the database files.' },
        ],
        explanation: 'Match the action to the scope: a per-service setting and `up -d` touch one container, while daemon.json touches the whole host and still needs a recreate to reach existing containers.',
      },
    ],
  },
  {
    id: 'docker-published-port',
    title: 'Trace a published port from the client to the application',
    why: '"The container is up but nobody can reach it" is the most common Docker ticket. Each hop on the way has its own check, and the first one that fails is your fault.',
    teach: `
\`-p 8080:8000\` (in compose: \`"8080:8000"\`) reads **host port : container port**. A connection to dock01:8080 passes four hops.

1. **The host port.** Docker adds a **DNAT** rule in the nat table's DOCKER chain that rewrites the destination to the container's bridge address and port 8000, and it starts \`docker-proxy\` on 0.0.0.0:8080 for connections from the host itself. Check with \`docker port NAME\` (\`8000/tcp -> 0.0.0.0:8080\`) and \`sudo ss -tlnp | grep :8080\`.
2. **The firewall.** DNATed traffic is **forwarded**, not delivered to the host, so it never passes the INPUT chain where ufw and firewalld's zone rules live. That's why published ports bypass them. To restrict access, publish on one address (\`127.0.0.1:8080:8000\`) or add rules to the **DOCKER-USER** chain, which Docker creates empty and evaluates before its own accept rules. In DOCKER-USER the port has already been rewritten to 8000, so match the original with \`-m conntrack --ctorigdstport 8080\`.
3. **The container port.** The right-hand number must be the port the application really listens on. A wrong number sends traffic to a port where nothing listens.
4. **The listen address inside the container.** The application must listen on **0.0.0.0**. The container's 127.0.0.1 is its own loopback, and published traffic arrives on its eth0.

Test from the inside out: \`docker exec NAME ss -tlnp\` (port and address), then \`curl\` from the host, then from another machine. From the host, \`curl: (52) Empty reply\` or \`(56) Connection reset\` means docker-proxy accepted the connection but nothing answered behind it, so hops 3 or 4 are wrong.
`,
    example: {
      problem: 'Users can\'t load the inventory app on dock01:8080. You collect:\n```\n$ docker port inventory-web-1\n5000/tcp -> 0.0.0.0:8080\n$ curl http://127.0.0.1:8080/\ncurl: (56) Recv failure: Connection reset by peer\n$ docker exec inventory-web-1 ss -tlnp\nState  Recv-Q Send-Q Local Address:Port Peer Address:Port Process\nLISTEN 0      2048         0.0.0.0:8000      0.0.0.0:*     users:(("gunicorn",pid=1,fd=5))\n```',
      steps: [
        'Hop 1: `docker port` shows host 8080 published on all addresses, so the host side exists.',
        'The curl from the host gets a reset (56): docker-proxy took the connection but couldn\'t connect to the container port. The fault is behind the proxy, so the firewall (hop 2) isn\'t the question yet.',
        'Hop 3: the mapping sends traffic to container port **5000**. Hop 4: gunicorn listens on **0.0.0.0:8000**. The listen address is right but the port in the mapping is wrong.',
        'Fix the mapping in compose.yaml to `"8080:8000"` and run `docker compose up -d`, because ports are fixed at creation. Then curl from the host and from ws01.',
      ],
      answer: 'The port mapping points at container port 5000, but the app listens on 8000. Publish "8080:8000" and recreate.',
    },
    drills: [
      {
        id: 'docker-published-port-d1', kind: 'single', level: 'beginner', concepts: ['docker.networking', 'net.nat'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'A compose file says `ports: ["8443:443"]`. Which port do clients on the network connect to?',
        options: [
          { text: '8443 on the Docker host', correct: true },
          { text: '443 on the Docker host', misconception: 'The right-hand number is the container\'s port. The left-hand number is the host port clients use.' },
          { text: '443 on the container\'s bridge address', misconception: 'Bridge addresses are only reachable from the host. Clients use the published host port.' },
        ],
        explanation: 'The format is HOST:CONTAINER. Docker DNATs host port 8443 to port 443 in the container.',
      },
      {
        id: 'docker-published-port-d2', kind: 'text', level: 'beginner', concepts: ['docker.networking'], learn: ['lesson/docker/skills', 'lesson/docker/config'],
        prompt: 'Write the `docker run` option that publishes container port 8000 on host port 8080, reachable **only from the host itself** (for a local reverse proxy).',
        accept: ['-p 127.0.0.1:8080:8000', /^(-p\s*|--publish[= ])["']?127\.0\.0\.1:8080:8000(\/tcp)?["']?$/, /^["']?127\.0\.0\.1:8080:8000["']?$/],
        placeholder: '-p ...',
        explanation: '`-p 127.0.0.1:8080:8000` binds the published port to loopback, so only processes on the host reach it. Without an address, Docker publishes on all host addresses.',
      },
      {
        id: 'docker-published-port-d3', kind: 'single', level: 'intermediate', concepts: ['docker.networking', 'svc.listening'], learn: ['lesson/docker/skills', 'lesson/docker/troubleshoot'],
        prompt: '`docker run -d -p 8080:80 nginx:1.25` fails with `Bind for 0.0.0.0:8080 failed: port is already allocated`. What do you check next?',
        options: [
          { text: 'Who already holds host port 8080: `sudo ss -tlnp | grep :8080` and `docker ps --filter publish=8080`', correct: true },
          { text: 'Whether nginx listens on 0.0.0.0 inside the container', misconception: 'The container never started. The conflict is on the host side, before any process runs.' },
          { text: 'Whether ufw allows port 8080', misconception: 'A firewall rule doesn\'t stop Docker from binding a port. The message says something else already uses it.' },
          { text: 'Restart docker to free the port', misconception: 'That stops every container and the conflicting one comes back with its restart policy. Find the owner first.' },
        ],
        explanation: '"port is already allocated" comes from Docker\'s own port allocator, so usually another container already publishes 8080 (a host process holding the port gives "address already in use" instead). Either stop it or publish this one on a different host port.',
      },
      {
        id: 'docker-published-port-d4', kind: 'single', level: 'intermediate', concepts: ['docker.networking', 'fw.path'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'dock01 runs ufw with a default deny for incoming traffic and no rule for 8080. Yet ws01 can reach a container published with `-p 8080:8000`. Where must a rule go to restrict it?',
        options: [
          { text: 'In the DOCKER-USER chain', correct: true },
          { text: 'In the INPUT chain, before ufw\'s rules', misconception: 'Published traffic is DNATed and forwarded to the container. It never reaches INPUT.' },
          { text: 'Nowhere: remove EXPOSE 8000 from the Dockerfile', misconception: 'EXPOSE is documentation only. It doesn\'t publish or block anything.' },
          { text: 'In ufw, followed by ufw reload', misconception: 'Reloading doesn\'t change where ufw\'s rules are evaluated. Its input rules never see forwarded traffic, and in the forward path Docker\'s own rules accept the packet first.' },
        ],
        explanation: 'Docker evaluates DOCKER-USER before its own accept rules in the forward path, and creates it empty for exactly this purpose. Publishing on a specific address is the other option.',
      },
      {
        id: 'docker-published-port-d5', kind: 'multi', level: 'advanced', concepts: ['docker.networking', 'fw.path', 'net.nat'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'You want only the office network 10.0.10.0/24 to reach `-p 8080:8000` on dock01, using DOCKER-USER rules. Which statements are true? Select all that apply.',
        options: [
          { text: 'Match the original port with `-m conntrack --ctorigdstport 8080`, because the destination port is already 8000 there', correct: true },
          { text: 'Matching `--dport 8080` in DOCKER-USER catches this traffic', misconception: 'The DNAT in PREROUTING has already rewritten the destination to the container\'s port 8000 before the forward path.' },
          { text: 'A ufw rule allowing 10.0.10.0/24 to port 8080 would also work', misconception: 'ufw filters INPUT. Forwarded container traffic never passes it.' },
          { text: 'A rule that drops other sources must come in DOCKER-USER, because that chain is evaluated before Docker\'s accept rules', correct: true },
        ],
        explanation: 'By the forward path the packet is addressed to the container\'s IP and port 8000. conntrack remembers the original destination port, which is why --ctorigdstport is the way to match the published port.',
      },
    ],
  },
  {
    id: 'docker-container-dns',
    title: 'Make containers find each other and internal names',
    why: 'Most "can\'t connect to db" and "can\'t pull from registry.corp.lab inside the build" errors are name resolution. You need to know which DNS server a container really uses and why.',
    teach: `
A container's DNS depends on the network it is on. Start by reading its \`/etc/resolv.conf\`.

1. **Default bridge** (plain \`docker run\` with no \`--network\`): Docker copies the host's resolv.conf and removes loopback nameservers, because those aren't reachable from the container's network namespace. There is **no** name resolution between containers here. On a host with systemd-resolved (127.0.0.53), Docker reads the real upstream servers from \`/run/systemd/resolve/resolv.conf\` instead.
2. **User-defined bridge** (\`docker network create\`, and every Compose project's \`<project>_default\`): resolv.conf says \`nameserver 127.0.0.11\`, Docker's **embedded DNS**. It answers container and service names itself and forwards everything else to the upstream servers found as in step 1.
3. **No usable upstream left?** Docker falls back to **8.8.8.8 and 8.8.4.4**. Those can't resolve internal zones such as corp.lab, and the corporate firewall may block them.

To diagnose, ask the container itself:
- \`docker exec NAME cat /etc/resolv.conf\`: which server it asks.
- \`docker exec NAME getent hosts db\`: whether a name resolves, using the same resolver as the application.
- \`docker inspect --format '{{json .NetworkSettings.Networks}}' NAME\`: which networks it is on. Two containers resolve each other's names only if they share a user-defined network.

The fixes follow: put the containers on one user-defined network (\`--network NET\` at creation, or \`docker network connect NET NAME\`); set \`"dns": ["10.0.10.53"]\` in daemon.json (restart docker, recreate containers) or \`dns:\` for one service.
`,
    example: {
      problem: 'An admin started a one-off container with `docker run -d --name report corp/inventory:1.4`. It logs `could not translate host name "db" to address`, while the Compose service `web` reaches `db` fine.\n```\n$ docker inspect --format \'{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}\' report\nbridge\n$ docker inspect --format \'{{range $k, $v := .NetworkSettings.Networks}}{{$k}} {{end}}\' inventory-web-1\ninventory_default\n```',
      steps: [
        '`report` is on `bridge`, the default bridge, because it was started without `--network`.',
        '`web` and `db` are on `inventory_default`, the Compose project\'s user-defined network, where the embedded DNS at 127.0.0.11 resolves `db`.',
        'The default bridge has no container name resolution, and `report` isn\'t on inventory_default anyway, so `db` cannot resolve for it.',
        'Attach it to the project\'s network: `docker network connect inventory_default report` (or recreate it with `--network inventory_default`). Then check with `docker exec report getent hosts db`.',
      ],
      answer: 'report is on the default bridge, which has no name resolution. Connect it to inventory_default, where 127.0.0.11 resolves db.',
    },
    drills: [
      {
        id: 'docker-container-dns-d1', kind: 'single', level: 'beginner', concepts: ['docker.networking', 'dns.resolution'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'Inside a container, `/etc/resolv.conf` contains `nameserver 127.0.0.11`. What does that tell you?',
        options: [
          { text: 'The container is on a user-defined network and uses Docker\'s embedded DNS', correct: true },
          { text: 'The container is on the default bridge', misconception: 'The default bridge gets a filtered copy of the host\'s resolv.conf, not the embedded DNS.' },
          { text: 'The container uses the host\'s loopback resolver', misconception: '127.0.0.11 is inside the container\'s own namespace. Docker intercepts it there; the host\'s loopback isn\'t reachable.' },
          { text: 'DNS is misconfigured and nothing will resolve', misconception: 'This is the normal setting on user-defined networks. It resolves container names and forwards the rest.' },
        ],
        explanation: '127.0.0.11 is the embedded DNS server that Docker provides on user-defined bridges, including every Compose project\'s default network.',
      },
      {
        id: 'docker-container-dns-d2', kind: 'text', level: 'beginner', concepts: ['docker.networking'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'Write the command that creates a user-defined bridge network called `appnet`.',
        accept: ['docker network create appnet', /^(sudo\s+)?docker\s+network\s+create\s+((-d|--driver)[\s=]bridge\s+)?appnet(\s+(-d|--driver)[\s=]bridge)?$/],
        placeholder: 'command',
        explanation: '`docker network create appnet` creates a bridge network (bridge is the default driver). Containers started with `--network appnet` resolve each other by name.',
      },
      {
        id: 'docker-container-dns-d3', kind: 'single', level: 'intermediate', concepts: ['docker.networking', 'dns.resolution'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'A host runs a local caching resolver, and its `/etc/resolv.conf` has only `nameserver 127.0.0.1`. A container on the default bridge shows `nameserver 8.8.8.8` and `nameserver 8.8.4.4`. Why?',
        options: [
          { text: 'Docker removed the loopback nameserver, found none left and used its public fallback', correct: true },
          { text: 'The container image hard-codes Google DNS', misconception: 'Docker writes the container\'s resolv.conf when it creates the container. The image\'s copy is replaced.' },
          { text: 'dockerd queries 127.0.0.1 and it pointed at Google', misconception: 'Docker didn\'t query anything. It rewrote the file and fell back because 127.0.0.1 is unreachable from the container.' },
          { text: 'daemon.json must contain "dns": ["8.8.8.8"]', misconception: 'That is possible, but the behaviour described is exactly the default fallback when only loopback nameservers exist.' },
        ],
        explanation: 'A loopback address in the container\'s namespace is the container itself, so Docker filters it out. With nothing left, it uses 8.8.8.8 and 8.8.4.4. Set "dns" in daemon.json to a reachable internal server.',
      },
      {
        id: 'docker-container-dns-d4', kind: 'multi', level: 'intermediate', concepts: ['docker.networking', 'dns.resolution'], learn: ['lesson/docker/skills', 'lesson/docker/config'],
        prompt: 'A Compose service resolves `db` but not `registry.corp.lab`, which only ns1 (10.0.10.53) knows. Which are proper fixes? Select all that apply.',
        options: [
          { text: 'Add `dns: [10.0.10.53]` to the service and run docker compose up -d', correct: true },
          { text: 'Set "dns": ["10.0.10.53"] in daemon.json, restart docker in a window and recreate the containers', correct: true },
          { text: 'Add registry.corp.lab to the host\'s /etc/hosts', misconception: 'Containers on bridge networks don\'t read the host\'s /etc/hosts, and a static entry goes stale.' },
          { text: 'Run the service with network_mode: host', misconception: 'That removes the container\'s network isolation to work around one DNS setting.' },
        ],
        explanation: 'The embedded DNS answers `db` itself and forwards other names upstream. Point that upstream at the internal server, for one service or for the whole daemon.',
      },
      {
        id: 'docker-container-dns-d5', kind: 'text', level: 'advanced', concepts: ['docker.networking', 'dns.resolution'], learn: ['lesson/docker/skills', 'lesson/docker/troubleshoot'],
        prompt: 'Write the command that checks, from inside the container `web`, whether the name `db` resolves, using the same system resolver the application uses (`getent`).',
        accept: ['docker exec web getent hosts db', /^(sudo\s+)?docker\s+(container\s+)?exec\s+((-it|-ti|-i|-t)\s+)*web\s+getent\s+(hosts|ahosts|ahostsv4)\s+db$/],
        placeholder: 'command',
        explanation: '`docker exec web getent hosts db` asks the container\'s own resolver, so it sees exactly what the application sees: its resolv.conf and its networks.',
      },
    ],
  },
  {
    id: 'docker-data-permissions',
    title: 'Predict what data survives and fix volume permission errors',
    why: 'Recreating containers is routine, so you must know which files go with them. And "Permission denied" on a mount is the error people most often "fix" with chmod 777.',
    teach: `
A container's files live in one of three places, and each has its own lifetime.

1. **The writable layer.** Anything written outside a mount goes into the container's thin writable layer. It is **deleted when the container is removed or recreated**, including by \`docker compose up -d\`.
2. **A named volume** (\`dbdata:/var/lib/postgresql/data\`). Docker keeps it in \`/var/lib/docker/volumes/<name>/_data\`. It survives removal, recreation and \`docker compose down\`, but **not** \`docker compose down -v\`. When a new named volume is empty, Docker copies the image's files at that path, with their ownership, into it at first use.
3. **A bind mount** (\`/srv/inventory/uploads:/app/uploads\`). The host directory is mapped as it is, with the **host's** ownership. An empty host directory hides whatever the image had at that path.

For "Permission denied" on a mount, work through it in order:
1. Find the UID the process runs as: \`docker exec NAME id\`.
2. Compare with the numeric ownership on the host: \`ls -ln /host/dir\`. UIDs are plain numbers shared by host and container (unless user-namespace remapping or rootless mode is used), so the names may differ while the numbers decide.
3. Fix the ownership for that UID (\`chown 1000 /host/dir\`) and keep a restrictive mode.
4. If the modes already allow access and the host is RHEL with SELinux enforcing, look for a denial (\`ausearch -m avc -ts recent\`). Container processes may only use files labelled \`container_file_t\`: mount with \`:z\` (shared by containers) or \`:Z\` (private to one). Never relabel /home, /etc or /var.
`,
    example: {
      problem: 'After moving uploads to a bind mount, the inventory app logs `PermissionError: [Errno 13] Permission denied: \'/app/uploads/2026-10\'`.\n```\n$ docker exec inventory-web-1 id\nuid=1000(app) gid=1000(app) groups=1000(app)\n$ ls -ln /srv/inventory\ndrwxr-xr-x 2 0 0 4096 Oct 19 09:02 uploads\n```',
      steps: [
        'The process runs as UID **1000**.',
        'The host directory is owned by UID 0 (root) with mode 755: the owner may write, everyone else may only read and enter.',
        'UID 1000 is "everyone else" for this directory, so it can\'t create `2026-10`. The kernel compares numbers, so it makes no difference that UID 1000 might have another name on the host.',
        'Give the directory to that UID: `sudo chown 1000:1000 /srv/inventory/uploads`, keep mode 755, and retry. No recreate is needed, because the mount itself didn\'t change.',
      ],
      answer: 'The container runs as UID 1000 but the host directory belongs to root with 755. chown it to 1000 instead of opening it with 777.',
    },
    drills: [
      {
        id: 'docker-data-permissions-d1', kind: 'multi', level: 'beginner', concepts: ['docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'You run `docker compose down` and then `docker compose up -d` for the inventory project. What is still there afterwards? Select all that apply.',
        options: [
          { text: 'The database files in the named volume dbdata', correct: true },
          { text: 'Files in the bind-mounted host directory /srv/inventory/uploads', correct: true },
          { text: 'A file web wrote to /tmp inside the container', misconception: '/tmp there is part of the writable layer, which is deleted with the container.' },
          { text: 'The old containers\' docker logs output', misconception: 'json-file logs belong to the container and are deleted when it is removed.' },
        ],
        explanation: '`down` removes containers and networks but keeps named volumes (unless you add -v). Bind mounts are host directories and are never touched.',
      },
      {
        id: 'docker-data-permissions-d2', kind: 'text', level: 'intermediate', concepts: ['linux.permissions', 'docker.lifecycle'], learn: ['lesson/docker/skills', 'lesson/docker/troubleshoot'],
        prompt: 'The postgres container runs as UID 999 and can\'t write its bind mount `/srv/pgdata`, which is owned by root with mode 755. Write the command that fixes the ownership (without changing the mode).',
        accept: ['chown 999 /srv/pgdata', /^(sudo\s+)?chown\s+(-r\s+|--recursive\s+)?999(:999)?\s+\/srv\/pgdata\/?$/],
        placeholder: 'command',
        explanation: 'UIDs are numbers shared between host and container, so the host directory must belong to 999 (`chown 999:999 /srv/pgdata` also sets the group). chmod 777 would hide the cause and open the data to everyone.',
      },
      {
        id: 'docker-data-permissions-d3', kind: 'single', level: 'intermediate', concepts: ['linux.permissions'], learn: ['lesson/docker/skills', 'lesson/docker/config'],
        prompt: 'On a RHEL 9 host with SELinux enforcing, **two** containers must read the same bind-mounted directory /srv/shared. Which mount suffix do you use?',
        options: [
          { text: ':z', correct: true },
          { text: ':Z', misconception: ':Z labels the content private to one container, so the second container is denied.' },
          { text: ':ro on its own', misconception: ':ro makes the mount read-only but doesn\'t relabel anything. SELinux still denies container_t access.' },
          { text: 'None: run chmod -R 755 /srv/shared', misconception: 'SELinux labels are checked separately from UNIX modes. Correct modes don\'t satisfy SELinux.' },
        ],
        explanation: ':z relabels the directory as container content that several containers may share. Combine as `:ro,z` when they only read it.',
      },
      {
        id: 'docker-data-permissions-d4', kind: 'single', level: 'advanced', concepts: ['docker.lifecycle', 'linux.fs'], learn: ['lesson/docker/skills', 'lesson/docker/internals'],
        prompt: 'You start nginx:1.25 twice with `/usr/share/nginx/html` mounted: once from a **new, empty named volume**, once from an **empty host directory** as a bind mount. What does each one serve at `/`?',
        options: [
          { text: 'Volume: the image\'s default page, copied in at first use. Bind mount: nothing, the empty directory hides the image\'s files', correct: true },
          { text: 'Both serve the image\'s default page', misconception: 'Only an empty named volume is filled from the image. A bind mount shows the host directory as it is.' },
          { text: 'Both serve nothing', misconception: 'Docker copies the image\'s content into an empty named volume when it is first used.' },
          { text: 'Volume: nothing. Bind mount: the default page', misconception: 'It is the other way round: volumes are pre-filled from the image, bind mounts never are.' },
        ],
        explanation: 'This is also why a database image can initialise into a fresh named volume with the right ownership, while a fresh bind mount needs its ownership set on the host.',
      },
    ],
  },
];
