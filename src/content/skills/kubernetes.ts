import type { Skill } from '../types';

// Core skills of the Kubernetes lesson. Lab: k3s v1.30.6+k3s1 on kube01 (10.0.20.90, server) and
// kube02 (10.0.20.91, agent), 2 CPUs and about 3.9 GiB each; pods 10.42.0.0/24 (kube01) and
// 10.42.1.0/24 (kube02); Services 10.43.0.0/16, CoreDNS kube-dns 10.43.0.10; the inventory
// Deployment (gunicorn on 8000, /health) behind a NodePort Service 80:30080.

export const LESSON_SKILLS: Skill[] = [
  {
    id: 'kubernetes-pod-status',
    title: 'Read a pod\'s status and name the stage that failed',
    why: 'Every Kubernetes ticket starts with `kubectl get pods`. The STATUS and READY columns tell you which stage of a pod\'s start went wrong, and so which command to run next.',
    teach: `
A new pod passes through fixed stages, and each status names the stage it is stuck in. Work out the stage first, then look in the place that stage records its reason.

1. **Scheduling.** \`Pending\` means no node has been chosen. The scheduler's reason is the **FailedScheduling** event in \`kubectl describe pod\`: not enough free requests, a nodeSelector or taint that no node satisfies.
2. **Preparing the container on the node.** \`ContainerCreating\` for more than a few seconds is a large image pull or a volume that won't mount (FailedMount). \`ErrImagePull\` / \`ImagePullBackOff\` means the image can't be pulled; describe shows the registry's message. \`CreateContainerConfigError\` means a ConfigMap, Secret or key used for environment variables is missing in the pod's namespace.
3. **Running the process.** \`CrashLoopBackOff\` means the container keeps exiting and the kubelet waits longer before each restart (10 seconds, doubling up to 5 minutes). Read why with \`kubectl logs POD --previous\` (the last crashed container) and \`Last State\` in describe: Exit Code 1 is the application's own error, 137 with Reason OOMKilled is the memory limit.
4. **Readiness.** \`Running\` with READY \`0/1\` means the process runs but the readiness probe fails, so the pod is left out of the Service's endpoints. It is **not** restarted, so RESTARTS stays put. describe shows "Readiness probe failed".
5. **Serving.** \`1/1 Running\`: the pod is Ready and in the endpoints.

READY counts ready containers over all containers in the pod. RESTARTS counts container restarts, with the time of the last one. One more thing to check across pods: when several fail at once, look for a shared dependency (the database, a Secret) before you study each one.
`,
    example: {
      problem: 'After applying the manifests, nothing works. Which stage is each pod stuck in, and what do you run next?\n```\n$ kubectl get pods\nNAME                        READY   STATUS                       RESTARTS   AGE\ndb-5c7d9b6f4-q8mzt          0/1     CreateContainerConfigError   0          4m\ninventory-6d9f7c8b5-k2x4p   0/1     Running                      0          4m\ninventory-6d9f7c8b5-r7wq2   0/1     Running                      0          4m\nreport-7b8c9d5f6-hx2lw      0/1     Pending                      0          4m\n```',
      steps: [
        '**db**: CreateContainerConfigError is the preparation stage. A ConfigMap or Secret used for environment variables is missing. `kubectl describe pod db-5c7d9b6f4-q8mzt` will name it, for example `secret "inventory-db" not found`.',
        '**inventory**: Running, 0/1, no restarts. The process runs but readiness fails. Its probe is `/health`, which returns 503 while the database is unreachable, and the database container hasn\'t even been created. So this is very likely a consequence of db, not a second fault.',
        '**report**: Pending means the scheduler placed it nowhere. `kubectl describe pod report-7b8c9d5f6-hx2lw` shows a FailedScheduling event with the reason.',
        'Order of work: create the missing Secret (the kubelet then starts db by itself), watch inventory turn 1/1, and investigate report\'s scheduling separately.',
      ],
      answer: 'db: missing Secret or ConfigMap; inventory: not Ready because db is down; report: not scheduled. Fix db first, then check report\'s FailedScheduling event.',
    },
    drills: [
      {
        id: 'kubernetes-pod-status-d1', kind: 'single', level: 'beginner', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/troubleshoot'],
        prompt: 'A pod shows STATUS `ImagePullBackOff`. Which stage failed?',
        options: [
          { text: 'The node could not pull the container image', correct: true },
          { text: 'The scheduler found no node for it', misconception: 'That is Pending. An image pull only happens after a node has been chosen.' },
          { text: 'The application crashed after starting', misconception: 'That is CrashLoopBackOff. With ImagePullBackOff the container never started.' },
          { text: 'The readiness probe failed', misconception: 'That shows as Running 0/1. The container has to exist before any probe runs.' },
        ],
        explanation: 'ErrImagePull / ImagePullBackOff: the kubelet cannot pull the image (a tag that doesn\'t exist, an unreachable registry, missing credentials). describe shows the registry\'s exact message.',
      },
      {
        id: 'kubernetes-pod-status-d2', kind: 'text', level: 'beginner', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/troubleshoot'],
        prompt: 'The pod `inventory-6d9f7c8b5-k2x4p` is in CrashLoopBackOff. Write the command that shows the output of its **last crashed** container.',
        accept: [
          'kubectl logs inventory-6d9f7c8b5-k2x4p --previous',
          /^kubectl\s+logs\s+(pod\/)?inventory-6d9f7c8b5-k2x4p\s+(--previous|-p)(=true)?$/,
          /^kubectl\s+logs\s+(--previous|-p)(=true)?\s+(pod\/)?inventory-6d9f7c8b5-k2x4p$/,
        ],
        placeholder: 'command',
        explanation: 'Plain `kubectl logs` shows the current container, which may not have written anything yet. `--previous` (or -p) shows the one that crashed, where the reason is.',
      },
      {
        id: 'kubernetes-pod-status-d3', kind: 'single', level: 'intermediate', concepts: ['k8s.workloads', 'k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A pod has shown READY `0/1`, STATUS `Running`, RESTARTS `0` for ten minutes. What is happening?',
        options: [
          { text: 'The container runs, but its readiness probe fails, so it gets no traffic', correct: true },
          { text: 'The container keeps crashing', misconception: 'RESTARTS is 0. A crashing container would show restarts and CrashLoopBackOff.' },
          { text: 'It is still waiting for a node', misconception: 'Running means it is already on a node and its process has started.' },
          { text: 'The liveness probe is failing', misconception: 'A failing liveness probe makes the kubelet restart the container, so RESTARTS would grow.' },
        ],
        explanation: 'Readiness failures only remove the pod from the endpoints. describe shows "Readiness probe failed" with the HTTP status or error.',
      },
      {
        id: 'kubernetes-pod-status-d4', kind: 'multi', level: 'intermediate', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A pod has been `Pending` for five minutes. Which event messages could explain it? Select all that apply.',
        options: [
          { text: '0/2 nodes are available: 2 Insufficient cpu', correct: true },
          { text: '0/2 nodes are available: 2 node(s) didn\'t match Pod\'s node affinity/selector', correct: true },
          { text: 'Back-off restarting failed container', misconception: 'That needs a container that ran on a node. A Pending pod has no node yet.' },
          { text: 'Error: secret "inventory-db" not found', misconception: 'Secrets are resolved by the kubelet after scheduling. That gives CreateContainerConfigError, not Pending.' },
        ],
        explanation: 'Pending means scheduling. Only scheduler reasons (requests, selectors, taints, cordoned nodes) keep a pod there.',
      },
      {
        id: 'kubernetes-pod-status-d5', kind: 'order', level: 'advanced', concepts: ['k8s.workloads', 'k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'Put the statuses a healthy new inventory pod shows in `kubectl get pods` in order.',
        items: [
          'Pending (no node chosen yet)',
          'ContainerCreating (image, volumes and environment being prepared)',
          'Running 0/1 (process started, readiness probe not yet passed)',
          'Running 1/1 (Ready and added to the Service\'s endpoints)',
        ],
        explanation: 'The scheduler binds the pod to a node, the kubelet prepares and starts the container, and only a passing readiness probe makes it Ready and puts it into the endpoints.',
      },
    ],
  },
  {
    id: 'kubernetes-service-path',
    title: 'Find out why a Service answers nobody',
    why: 'Running pods and a refused connection is the classic Kubernetes puzzle. The answer is in three short outputs, if you know how they link together.',
    teach: `
A Service reaches pods through a chain, and each link can be checked with one command.

1. **Service → pods: the selector.** \`kubectl get svc NAME -o wide\` shows the SELECTOR column. A pod belongs to the Service only if it carries **every** label in the selector. Compare with \`kubectl get pods --show-labels\`, or list the matching pods directly with \`kubectl get pods -l app=inventory\`.
2. **Pods → endpoints: readiness.** \`kubectl get ep NAME\` lists \`IP:targetPort\` for each matching pod that is **Ready**. Pods at 0/1 are left out.
3. **Endpoints → container: targetPort.** The port in each endpoint must be the port the container listens on (gunicorn's "Listening at: http://0.0.0.0:8000").
4. **Client → Service.** The PORT(S) column reads \`80:30080/TCP\` for a NodePort Service: 80 is the Service's own \`port\` on its ClusterIP, and 30080 is the NodePort, open on **every** node's address. kube-proxy on each node DNATs to an endpoint, or installs a **reject** rule when there are none, which is why clients get "connection refused" at once instead of a timeout.

Read the endpoints and decide:
- \`<none>\` and the matching pods are 1/1 → the selector matches nothing: compare labels.
- \`<none>\` and the pods are 0/1 → readiness: describe a pod.
- Endpoints present but the wrong port → targetPort.
- Endpoints correct → test from inside the cluster (\`kubectl exec dbg -- wget -qO- http://IP:PORT/health\`), then the node's rules (\`nft list table ip kube-proxy\`).

Fix the wrong field in the manifest and \`kubectl apply\`; the endpoints update within seconds.
`,
    example: {
      problem: 'ws01 gets "connection refused" on kube01.corp.lab:30080. What is wrong?\n```\n$ kubectl get svc inventory -o wide\nNAME        TYPE       CLUSTER-IP     EXTERNAL-IP   PORT(S)        AGE   SELECTOR\ninventory   NodePort   10.43.67.69    <none>        80:30080/TCP   9m    app=inventory\n$ kubectl get pods -l app=inventory\nNAME                        READY   STATUS    RESTARTS   AGE\ninventory-6d9f7c8b5-k2x4p   0/1     Running   0          9m\ninventory-6d9f7c8b5-r7wq2   0/1     Running   0          9m\n$ kubectl get ep inventory\nNAME        ENDPOINTS   AGE\ninventory   <none>      9m\n```',
      steps: [
        'Selector: `-l app=inventory` returns both pods, so the selector does match. That link is fine.',
        'Readiness: both pods are **0/1**, so neither is listed in the endpoints, and `<none>` follows from that.',
        'No endpoints means kube-proxy rejects connections to 30080, which is the "refused" ws01 sees.',
        'Next: `kubectl describe pod inventory-6d9f7c8b5-k2x4p` and read the Unhealthy event. "HTTP probe failed with statuscode: 404" means the probe path is wrong; 503 means the app reports its database unreachable.',
      ],
      answer: 'The selector is right, but no pod is Ready, so the Service has no endpoints. Find out why the readiness probe fails.',
    },
    drills: [
      {
        id: 'kubernetes-service-path-d1', kind: 'text', level: 'beginner', concepts: ['k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A NodePort Service shows `PORT(S) 80:30080/TCP`. Which port does a browser on ws01 use with **kube02**\'s address?',
        accept: ['30080'], placeholder: 'port',
        explanation: '80 is the port on the ClusterIP, reachable inside the cluster. 30080 is the NodePort, open on every node\'s address, whichever node runs the pods.',
      },
      {
        id: 'kubernetes-service-path-d2', kind: 'single', level: 'beginner', concepts: ['k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: '`kubectl get ep inventory` shows `10.42.0.7:8000,10.42.1.5:8000`. What is each entry?',
        options: [
          { text: 'A Ready pod\'s IP and the Service\'s targetPort', correct: true },
          { text: 'A node\'s IP and the NodePort', misconception: 'The nodes are 10.0.20.90 and .91. 10.42.x.x are pod addresses from the nodes\' pod subnets.' },
          { text: 'The ClusterIP and the Service port', misconception: 'ClusterIPs come from 10.43.0.0/16. Endpoints are where traffic is DNATed to.' },
          { text: 'Every pod with the label, Ready or not', misconception: 'Only Ready pods are listed. A pod at 0/1 is left out.' },
        ],
        explanation: 'Endpoints are IP:targetPort of the Ready pods the selector matches. 10.42.0.7 runs on kube01 and 10.42.1.5 on kube02.',
      },
      {
        id: 'kubernetes-service-path-d3', kind: 'text', level: 'intermediate', concepts: ['k8s.networking', 'k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/troubleshoot'],
        prompt: 'Write the kubectl command that lists the pods carrying the label `app=inventory`.',
        accept: ['kubectl get pods -l app=inventory', /^kubectl\s+get\s+(pods?|po)\s+(-l\s*|--selector[= ])["']?app=inventory["']?$/, /^kubectl\s+get\s+(-l\s*|--selector[= ])["']?app=inventory["']?\s+(pods?|po)$/],
        placeholder: 'command',
        explanation: '`kubectl get pods -l app=inventory` uses the same label selection as the Service. If it returns no pods, the Service can\'t have endpoints either.',
      },
      {
        id: 'kubernetes-service-path-d4', kind: 'single', level: 'intermediate', concepts: ['k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A Service\'s selector is `app=inventory,tier=web`. The pods are 1/1 Running and labelled only `app=inventory`. What do the endpoints show?',
        options: [
          { text: '<none>, because a pod must carry every label in the selector', correct: true },
          { text: 'Both pods, because one label matches', misconception: 'The labels in a selector are combined with AND. A partial match selects nothing.' },
          { text: 'Nothing: the API server rejects such a Service', misconception: 'A Service selector that matches no pod is accepted without complaint. Only a Deployment\'s selector must match its own template.' },
        ],
        explanation: 'Add `tier: web` to the pod template, or remove it from the Service selector, in the manifest, and apply.',
      },
      {
        id: 'kubernetes-service-path-d5', kind: 'single', level: 'advanced', concepts: ['k8s.networking', 'net.nat', 'net.routing'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'Both inventory pods run on kube01 (10.42.0.x). Yet `curl http://kube02.corp.lab:30080/health` from ws01 works. How?',
        options: [
          { text: 'kube-proxy on kube02 DNATs NodePort 30080 to a Ready pod on kube01, and flannel\'s route sends 10.42.0.0/24 to 10.0.20.90', correct: true },
          { text: 'kube02 forwards the HTTP request at the application level to kube01', misconception: 'Nothing on kube02 reads the HTTP request. It is rewritten (DNAT) and routed at the IP level.' },
          { text: 'DNS makes kube02.corp.lab resolve to kube01', misconception: 'kube02.corp.lab is 10.0.20.91. The NodePort works on every node address by design.' },
          { text: 'It shouldn\'t work: a NodePort only answers on nodes running a pod', misconception: 'kube-proxy installs the NodePort rules on every node, whether or not it runs an endpoint.' },
        ],
        explanation: 'Every node DNATs the NodePort to an endpoint. The packet then follows ordinary routing: kube02 has 10.42.0.0/24 via 10.0.20.90, added by flannel host-gw.',
      },
    ],
  },
  {
    id: 'kubernetes-dns-names',
    title: 'Work out which DNS name reaches a Service, and from where',
    why: 'Applications in pods find their databases and APIs by name. You need to know which short names work from which namespace, and how to tell a DNS failure from a network failure.',
    teach: `
Every Service gets the name **SERVICE.NAMESPACE.svc.cluster.local**, served by CoreDNS behind the \`kube-dns\` Service at **10.43.0.10**. The kubelet writes each pod's \`/etc/resolv.conf\`. For a pod in \`shop\` in the lab:
\`\`\`
search shop.svc.cluster.local svc.cluster.local cluster.local corp.lab
nameserver 10.43.0.10
options ndots:5
\`\`\`
1. **Count the dots in the name.** \`ndots:5\` means a name with fewer than five dots is first tried with each search suffix, in order, and only then as typed. A name with five or more dots (or ending in a dot) is tried as typed first.
2. **Append the suffixes.** The first suffix is the pod's own namespace. So from \`shop\`, plain \`db\` becomes \`db.shop.svc.cluster.local\`: the Service \`db\` in **shop**, not in \`default\`.
3. **Pick the short name you need.** To reach \`db\` in \`default\` from \`shop\`, write \`db.default\`: the second suffix turns it into \`db.default.svc.cluster.local\`. The full name always works.
4. **Names CoreDNS doesn't own** (\`ns1.corp.lab\`) are forwarded to the node's resolvers after the search attempts come back empty.

To debug from a pod (a busybox pod named dbg has the tools):
- \`kubectl exec dbg -- cat /etc/resolv.conf\`: which server and search list.
- \`kubectl exec dbg -- nslookup db.default\`: does the name resolve?
- Connect to the ClusterIP directly (\`nc -zv 10.43.x.x 5432\`). If the IP works and the name doesn't, the problem is DNS. Check \`kubectl get deploy coredns -n kube-system\` and \`kubectl get ep kube-dns -n kube-system\`.
`,
    example: {
      problem: 'A pod in namespace `shop` uses `DB_HOST=db.default`. Which names does its resolver try, and which one answers? (`default` has a Service `db`; `shop` has none.)',
      steps: [
        '`db.default` has one dot, fewer than five, so the search suffixes are tried first.',
        'First suffix: `db.default.shop.svc.cluster.local`. No namespace `default` exists inside `shop`\'s zone, so CoreDNS answers NXDOMAIN.',
        'Second suffix: `db.default.svc.cluster.local`. That is the Service `db` in `default`, and CoreDNS answers with its ClusterIP.',
        'The resolver stops at the first answer. That is why one lookup can cause several queries, and why plain `db` would not work here: it would only find a `db` in `shop`.',
      ],
      answer: 'It tries db.default.shop.svc.cluster.local (NXDOMAIN), then db.default.svc.cluster.local, which returns the ClusterIP of db in default.',
    },
    drills: [
      {
        id: 'kubernetes-dns-names-d1', kind: 'text', level: 'beginner', concepts: ['k8s.networking', 'dns.resolution'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'Write the fully qualified DNS name of the Service `inventory` in the namespace `default`.',
        accept: ['inventory.default.svc.cluster.local', 'inventory.default.svc.cluster.local.'],
        placeholder: 'name',
        explanation: 'SERVICE.NAMESPACE.svc.cluster.local. It resolves from any namespace, unlike the short forms.',
      },
      {
        id: 'kubernetes-dns-names-d2', kind: 'single', level: 'beginner', concepts: ['k8s.networking', 'dns.resolution'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'Inside a pod, which address is the `nameserver` in /etc/resolv.conf in the lab?',
        options: [
          { text: '10.43.0.10, the ClusterIP of kube-dns', correct: true },
          { text: '10.0.10.53, ns1', misconception: 'ns1 is the node\'s resolver. Pods ask CoreDNS, which forwards names it doesn\'t own to the node\'s resolvers.' },
          { text: '127.0.0.11', misconception: 'That is Docker\'s embedded DNS on user-defined networks, not Kubernetes.' },
          { text: '10.42.0.1, the cni0 bridge', misconception: 'cni0 is the pods\' gateway on kube01, not a DNS server.' },
        ],
        explanation: 'The kubelet points every pod at the kube-dns Service, 10.43.0.10, which kube-proxy DNATs to the CoreDNS pods.',
      },
      {
        id: 'kubernetes-dns-names-d3', kind: 'text', level: 'intermediate', concepts: ['dns.resolution', 'k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A pod in namespace `shop` (search list `shop.svc.cluster.local svc.cluster.local cluster.local corp.lab`, `ndots:5`) looks up `ns1.corp.lab`. Which full name is queried **first**?',
        accept: ['ns1.corp.lab.shop.svc.cluster.local', 'ns1.corp.lab.shop.svc.cluster.local.'],
        placeholder: 'name',
        explanation: 'ns1.corp.lab has two dots, fewer than five, so the first search suffix is appended first. The name as typed is only tried after all suffixes fail.',
      },
      {
        id: 'kubernetes-dns-names-d4', kind: 'single', level: 'intermediate', concepts: ['k8s.networking', 'dns.resolution'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/troubleshoot'],
        prompt: '`kubectl get ep kube-dns -n kube-system` shows `<none>`. What do applications in the cluster experience?',
        options: [
          { text: 'Every lookup by name fails, while connections to ClusterIPs and pod IPs still work', correct: true },
          { text: 'Nothing, because pods fall back to the node\'s resolver', misconception: 'Pods only have 10.43.0.10 in resolv.conf. There is no fallback.' },
          { text: 'All Service traffic stops, including by IP', misconception: 'kube-proxy\'s rules for other Services are untouched. Only the DNS Service has no endpoints.' },
          { text: 'Only external names such as ns1.corp.lab fail', misconception: 'CoreDNS answers cluster names too. With no CoreDNS pod, every name fails.' },
        ],
        explanation: 'No CoreDNS pod is Ready (scaled to 0 or crashing), so kube-proxy rejects queries to 10.43.0.10 and every lookup fails. Check `kubectl get deploy coredns -n kube-system` and bring it back.',
      },
      {
        id: 'kubernetes-dns-names-d5', kind: 'multi', level: 'advanced', concepts: ['dns.resolution', 'k8s.networking'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'From a pod in `shop` (which has no Service named db), which names resolve to the Service `db` in `default`? Select all that apply.',
        options: [
          { text: 'db.default', correct: true },
          { text: 'db.default.svc.cluster.local', correct: true },
          { text: 'db.default.svc', correct: true },
          { text: 'db', misconception: 'Plain db is searched as db.shop.svc.cluster.local first, then db.svc.cluster.local and db.cluster.local. None of those is the Service in default.' },
          { text: 'db.svc.cluster.local', misconception: 'The namespace part is missing. Service names always contain the namespace.' },
        ],
        explanation: 'db.default gets .svc.cluster.local from the second suffix, and db.default.svc gets .cluster.local from the third. Both end up at db.default.svc.cluster.local.',
      },
    ],
  },
  {
    id: 'kubernetes-resources',
    title: 'Use requests and limits to predict scheduling, throttling and OOM kills',
    why: 'Pending pods, slow pods and pods killed with 137 all come from the same two numbers. Reading them correctly tells you which one to change.',
    teach: `
Each container can declare **requests** and **limits**, and they act at different moments.

1. **Read the units.** CPU: \`1\` is one CPU, \`100m\` is 100 millicores, 0.1 CPU. Memory: \`Mi\` and \`Gi\` are binary, 1Mi = 1024 × 1024 bytes.
2. **Requests decide placement.** The scheduler adds up the requests of the pods already on a node and places a new pod only where its requests still fit in the node's allocatable resources. Actual use doesn't matter here, only the reservations. If no node fits, the pod stays **Pending** with "Insufficient cpu" or "Insufficient memory". \`kubectl describe node kube02\` shows the totals under "Allocated resources".
3. **Limits are enforced while it runs.** Above the **CPU** limit, the container is throttled: slow, not killed. Above the **memory** limit, the kernel kills it: Last State OOMKilled, Exit Code 137 (128 + SIGKILL). The kubelet restarts it, and repeated kills become CrashLoopBackOff.
4. **The QoS class follows from what you set.** **Guaranteed**: requests equal limits for both CPU and memory. **Burstable**: some requests or limits, but not equal for both. **BestEffort**: none at all. BestEffort pods are the first evicted when a node runs short of memory.

So match the fix to the symptom: Pending needs a smaller request (or a bigger node); OOMKilled needs a higher memory limit (or less memory use); slowness at the CPU limit needs a higher CPU limit.
`,
    example: {
      problem: 'Treat 2 CPUs (2000m) as allocatable on each node. Pods already on kube01 request 1500m CPU in total; on kube02 they request 800m. A new pod requests `cpu: 1` and `memory: 512Mi` (memory fits on both). Where can it go?',
      steps: [
        'Convert: `cpu: 1` = **1000m**.',
        'kube01: 1500m + 1000m = 2500m, more than 2000m. It doesn\'t fit.',
        'kube02: 800m + 1000m = 1800m, within 2000m. It fits.',
        'Only kube02 passes the filter, so the scheduler places it there, whatever the CPU **use** on either node is. If kube02 were cordoned, the pod would stay Pending with "Insufficient cpu" for kube01.',
      ],
      answer: 'kube02 is the only node with 1000m of unreserved CPU left (1800m of 2000m after placement).',
    },
    drills: [
      {
        id: 'kubernetes-resources-d1', kind: 'text', level: 'beginner', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'How many CPUs is a request of `250m`? Give a decimal number.',
        accept: ['0.25', '.25', '1/4'], placeholder: 'number',
        explanation: 'm means millicores, thousandths of a CPU: 250 / 1000 = 0.25.',
      },
      {
        id: 'kubernetes-resources-d2', kind: 'text', level: 'intermediate', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A node has 2000m CPU allocatable and runs nothing else. Each copy of a pod requests `cpu: 600m`. How many copies can the scheduler place on it?',
        accept: ['3', 'three'], placeholder: 'number',
        explanation: '3 × 600m = 1800m fits; a fourth would make 2400m, more than 2000m. The scheduler counts requests, not actual use.',
      },
      {
        id: 'kubernetes-resources-d3', kind: 'single', level: 'intermediate', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A container has `requests: cpu: 100m, memory: 128Mi` and `limits: memory: 256Mi`. Which QoS class does the pod get?',
        options: [
          { text: 'Burstable', correct: true },
          { text: 'Guaranteed', misconception: 'Guaranteed needs requests equal to limits for both CPU and memory. Here memory differs and there is no CPU limit.' },
          { text: 'BestEffort', misconception: 'BestEffort means no requests or limits at all. This container declares several.' },
        ],
        explanation: 'Some requests and limits, but not equal for both resources: Burstable.',
      },
      {
        id: 'kubernetes-resources-d4', kind: 'single', level: 'intermediate', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/internals'],
        prompt: 'A report container with `limits: cpu: 500m` runs at its limit for an hour during month-end. What happens to it?',
        options: [
          { text: 'It is throttled to half a CPU and runs slowly, but keeps running', correct: true },
          { text: 'It is killed with exit code 137', misconception: 'Only exceeding the memory limit gets a container killed. CPU above the limit is throttled.' },
          { text: 'It is moved to the other node', misconception: 'Pods are never moved because of CPU use. The scheduler only acts when a pod is created.' },
          { text: 'It gets more CPU, because the limit only applies to scheduling', misconception: 'Scheduling uses requests. Limits are enforced by cgroups while the container runs.' },
        ],
        explanation: 'The CPU limit is a cgroup quota: the container waits for CPU time instead of being killed. Raise the limit if the job must finish faster.',
      },
      {
        id: 'kubernetes-resources-d5', kind: 'multi', level: 'advanced', concepts: ['k8s.workloads', 'docker.lifecycle'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/troubleshoot'],
        prompt: 'describe shows `Last State: Terminated, Reason: OOMKilled, Exit Code: 137` for a container with `requests: memory: 128Mi` and `limits: memory: 256Mi`. Which statements are true? Select all that apply.',
        options: [
          { text: 'The process tried to use more than 256Mi', correct: true },
          { text: 'If it keeps happening, the pod ends up in CrashLoopBackOff', correct: true },
          { text: 'Raising only the request to 256Mi stops the kills', misconception: 'The request only affects placement. The kernel kills at the limit, which would still be 256Mi.' },
          { text: 'The scheduler moved the pod to another node because of the kill', misconception: 'The kubelet restarts the container on the same node. An OOM kill inside the limit isn\'t a scheduling event.' },
        ],
        explanation: '137 = 128 + 9 (SIGKILL) from the kernel at the memory limit. Raise limits.memory (and the request) to the measured need, or fix the memory use.',
      },
    ],
  },
  {
    id: 'kubernetes-rollout',
    title: 'Predict a rolling update and recover from a bad one',
    why: 'Every change to a Deployment\'s pod template is a rollout. Knowing how many pods may be missing, and that nothing rolls back on its own, lets you change things without causing the outage yourself.',
    teach: `
Changing a Deployment's pod template (image, environment, probes, resources) starts a **rolling update**: a new ReplicaSet scales up while the old one scales down. Two settings bound it.

1. **maxSurge** (default 25 %, **rounded up**): how many pods above \`replicas\` may exist.
2. **maxUnavailable** (default 25 %, **rounded down**): how many pods below \`replicas\` may be unavailable.
3. **Work out the bounds.** For 4 replicas: surge = 25 % of 4 = 1, unavailable = 1. So at most 5 pods exist and at least 3 are available. For 2 replicas: surge 0.5 rounds up to 1, unavailable 0.5 rounds down to 0, so an old pod goes only when a new one is Ready.
4. **A broken version stalls.** If new pods never become Ready (ImagePullBackOff, a crash, a failing readiness probe), the rollout stops where the bounds allow and the remaining old pods keep serving. After \`progressDeadlineSeconds\` (600 s) the Deployment reports "exceeded its progress deadline". Kubernetes does **not** roll back by itself.
5. **Recover.** \`kubectl rollout undo deploy/NAME\` brings back the previous pod template as a new revision; \`kubectl rollout history\` lists revisions and \`kubectl rollout status\` waits for the result. Undo restores only the template: a ConfigMap or Secret you changed at the same time must be reverted separately.
6. **Close the loop in the manifest.** \`kubectl set image\`, \`scale\` and \`undo\` change the stored object, not your file. Correct the file too, or the next \`kubectl apply\` brings the broken version back.
`,
    example: {
      problem: 'inventory runs with `replicas: 4` and the default strategy. Someone sets the image to `corp/inventory:1.5`, a tag that doesn\'t exist. What does the Deployment end up looking like, and how much capacity is left?',
      steps: [
        'Bounds: maxSurge = 25 % of 4 = **1**, maxUnavailable = 25 % of 4 = **1**. So at most 5 pods, at least 3 available.',
        'The controller adds 1 new pod (5 in total). It may also remove 1 old pod, because 3 available is allowed: 3 old + 1 new.',
        'With 4 pods there is room for another surge pod, so a second new pod is created: 3 old + 2 new = 5. No further old pod may go, because the new ones never become Ready.',
        'Result: 3 old pods Ready and serving, 2 new pods in ImagePullBackOff, and the rollout stalled. Run `kubectl rollout undo deploy/inventory`, then fix the tag in the manifest.',
      ],
      answer: '3 old pods keep serving (75 % capacity) and 2 new pods hang in ImagePullBackOff until you undo the rollout.',
    },
    drills: [
      {
        id: 'kubernetes-rollout-d1', kind: 'text', level: 'beginner', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/config'],
        prompt: 'A Deployment has `replicas: 10` and the default rolling update strategy. What is the **maximum** number of pods that may exist during a rollout?',
        accept: ['13', 'thirteen'], placeholder: 'number',
        explanation: 'maxSurge is 25 % of 10 = 2.5, rounded up to 3. 10 + 3 = 13.',
      },
      {
        id: 'kubernetes-rollout-d2', kind: 'text', level: 'intermediate', concepts: ['k8s.workloads'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/config'],
        prompt: 'Same Deployment (`replicas: 10`, defaults). What is the **minimum** number of available pods during the rollout?',
        accept: ['8', 'eight'], placeholder: 'number',
        explanation: 'maxUnavailable is 25 % of 10 = 2.5, rounded down to 2. 10 − 2 = 8 must stay available.',
      },
      {
        id: 'kubernetes-rollout-d3', kind: 'single', level: 'intermediate', concepts: ['k8s.workloads', 'ops.recovery'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/operate'],
        prompt: '`kubectl rollout status deploy/inventory` ends with `error: deployment "inventory" exceeded its progress deadline`. What does Kubernetes do next?',
        options: [
          { text: 'Nothing more: it reports the condition, and the old pods that remain keep serving until you act', correct: true },
          { text: 'It rolls back to the previous ReplicaSet', misconception: 'Kubernetes never rolls back automatically. That is kubectl rollout undo, run by you.' },
          { text: 'It deletes the new pods and retries the rollout', misconception: 'The new pods stay, and the kubelet keeps retrying them. The Deployment only marks the rollout as not progressing.' },
          { text: 'It removes the remaining old pods so the new version can start', misconception: 'maxUnavailable still protects the old pods. Removing them would cause the outage the strategy exists to prevent.' },
        ],
        explanation: 'The progress deadline only adds a ProgressDeadlineExceeded condition. Decide yourself: describe a new pod for the reason, then undo or fix.',
      },
      {
        id: 'kubernetes-rollout-d4', kind: 'text', level: 'intermediate', concepts: ['k8s.workloads', 'ops.recovery'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/operate'],
        prompt: 'Write the command that returns the Deployment `inventory` to its previous pod template.',
        accept: ['kubectl rollout undo deploy/inventory', /^kubectl\s+rollout\s+undo\s+(deploy|deployment|deployments)(\/|\s+)inventory$/],
        placeholder: 'command',
        explanation: '`kubectl rollout undo deploy/inventory` brings back the previous template as a new revision. Follow it with `kubectl rollout status` and correct the manifest.',
      },
      {
        id: 'kubernetes-rollout-d5', kind: 'single', level: 'advanced', concepts: ['k8s.workloads', 'ops.recovery'], learn: ['lesson/kubernetes/skills', 'lesson/kubernetes/config'],
        prompt: 'You ran `kubectl rollout undo deploy/inventory` after a bad 1.5 release, and everything recovered. The next day a colleague runs `kubectl apply -f inventory.yaml` to change an unrelated label, and the pods go to ImagePullBackOff again. Why?',
        options: [
          { text: 'The file still says 1.5: apply sets the stored Deployment to what the file says, including the image', correct: true },
          { text: 'rollout undo only lasts 24 hours', misconception: 'An undo creates a normal new revision. It stays until something changes the template again.' },
          { text: 'Changing a label always rolls the image forward', misconception: 'apply doesn\'t know about "forward". It sets every field to the file\'s value, and the file holds 1.5.' },
          { text: 'The registry cached the bad tag', misconception: 'ImagePullBackOff means the tag can\'t be pulled at all. The cause is that the manifest asks for 1.5 again.' },
        ],
        explanation: 'undo, set image and scale change only the stored object. Put the working tag back into the manifest (and git) straight after an undo.',
      },
    ],
  },
];
