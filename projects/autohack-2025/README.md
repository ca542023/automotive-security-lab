# CO-SHOW AutoHack 2025 — Event Showcase

> **CO-SHOW AutoHack 2025 (Automotive Hacking & Defense Competition)**
> Preliminary CTF challenge authoring and a containerized, Kubernetes-orchestrated CTF platform.
> A **public-safe** engineering showcase: no challenge source code, flags, solutions, internal URLs, or credentials are published here.

**Venue:** BEXCO, Busan (Exhibition Hall 1, West Wing, Halls 2 & 3A) · **Finals:** 26–28 November 2025
**Scale:** 111 participants from 27 universities in the preliminary round → 40 participants from 15 universities (10 teams) in the finals

---

## 1. At a Glance

| Item | Detail |
|---|---|
| Event | CO-SHOW AutoHack 2025 (자동차 해킹·방어 경진대회) — Korea's only competition covering the full automotive hacking & defense lifecycle; 2nd edition |
| Project | Preliminary round outcomes |
| Dates | Preliminary CTF: 1 November 2025, 10:00–18:00 · Finals: 26–28 November 2025 |
| Host / Organizer | Jointly hosted by the **Future Automotive Consortium** (Kookmin University) and **Data Security Utilization Convergence Consortium** (Kangwon National University) under the **COSS** project; organized by **Kookmin University**; core operations by **KUSE** (cybersecurity club) and **MoSE** (Mobility Cybersecurity Lab) |
| Industry partners | **ETAS Korea** — preliminary CTF challenge creation & official sponsor · **Vector Korea** — final-round problem design · **Autocrypt** — financial sponsorship · **Volkswagen Group Korea** — provided a real Audi A7 vehicle |
| Preliminary format | 10 CTF challenges across **Automotive**, **Reversing**, **Pwnable** (and Misc) |
| Final round highlights | Real-vehicle CAN attack data analysis · IVI attacks · CANoe virtual-environment fuzzing · UAV attack scenarios · CAN IDS detection performance evaluation |
| Official dataset | AutoHack Competition Dataset — physically verified multi-bus CAN traffic (C-CAN / P-CAN / B-CAN) from a 2023 Hyundai vehicle |

---

## 2. Overview

**CO-SHOW AutoHack 2025** is a national automotive hacking and defense competition for university students,
held at BEXCO in Busan on 26–28 November 2025. The preliminary round was an offline **Capture-The-Flag (CTF)**
round of 10 challenges; the top 40 participants advanced to a three-day final built around a real vehicle,
virtual vehicles, and unmanned mobility platforms.

For the preliminary round, **ETAS Korea's cybersecurity team created the CTF challenges** and provided
on-site mentoring during the finals. As described in ETAS's official event post, participants explored
topics such as **CAN communication security, authentication protocols, and secure implementation practices**.

This page documents two parts of that work at a level that is safe to publish:

1. **Preliminary CTF challenge categories** — a high-level, concept-only overview.
2. **The CTF hosting architecture** — challenge services running in **Docker containers** and
   orchestrated on **Kubernetes** alongside the **CTFd** scoring platform.

---

## 3. Role (Maintainer) — ETAS Korea Cybersecurity Team

| Area | Contribution |
|---|---|
| Preliminary CTF | Co-authored challenges across the **Automotive**, **Reversing**, and **Pwnable** categories for the ETAS Korea preliminary round |
| CTF platform engineering | Containerized the challenge services and operated the contest platform on **Kubernetes** (per-challenge isolation, orchestration of multiple challenge services and the CTFd platform, resource and state management) |
| Public references | Listed in [§6 Official Sources & Links](#6-official-sources--links) |

> Everything below is a generalized engineering overview. Specific challenge implementations, flags, solve
> scripts, participant data, and operational configuration of the actual event are intentionally omitted.

---

## 4. Preliminary CTF — Challenge Categories (public-safe overview)

The preliminary round consisted of **10 CTF challenges** spanning **Pwnable, Reversing, Automotive**, and
**Misc**. Each category tests a different layer of automotive-security competence:

| Category | What it exercises | Public-safe concept examples |
|---|---|---|
| **Automotive** | Understanding of in-vehicle networks and diagnostic protocols | CAN / CAN-FD frame and ID analysis; diagnostic session concepts; **UDS 0x27 SecurityAccess (seed & key)** mechanics and why seed/key is weak; **UDS 0x29 Authentication** and certificate-based access concepts; secure implementation pitfalls |
| **Reversing** | Static and dynamic analysis of embedded and native binaries | Firmware / binary triage; recovering protocol parsers, checksums or state machines from compiled code; control-flow and data-structure reconstruction |
| **Pwnable** | Vulnerability analysis and exploit development against an isolated service | Memory-safety bugs, input-validation flaws, and building a working exploit in a sandboxed challenge container |
| **Misc** | Broader security reasoning | Supporting challenges that round out the CTF (encoding, forensics, logic) |

**What is *not* published here:** challenge titles in full detail, source code, binary artifacts, flags,
intended solutions or write-ups, per-challenge scoring, and any internal links. Those remain private to the
organizers and the former employer.

---

## 5. Architecture: Containerized & Kubernetes-Orchestrated CTF Platform

### 5.1 Design goals

- **Isolation** — every challenge runs in its own container, so a compromise or crash in one challenge cannot
  reach the scoring platform or another challenge.
- **Reproducibility** — challenge services are immutable images; the same image runs identically for every team.
- **Scale & fairness** — many teams attack the same challenge concurrently; services must scale horizontally and
  stay responsive during peak load.
- **State & resource management** — some challenges need per-instance state while others are stateless; CPU and
  memory must be bounded to prevent noisy-neighbour effects or resource abuse.
- **Clean lifecycle** — the whole environment can be provisioned before the round and torn down afterwards.

### 5.2 High-level architecture

```mermaid
flowchart TB
    subgraph Clients["Participants (browser / CLI tools)"]
        P1["Team browser → CTFd"]
        P2["Team tools → challenge endpoint"]
    end

    subgraph Edge["Edge / Ingress"]
        ING["Ingress Controller<br/>(TLS termination, routing, rate limits)"]
    end

    subgraph PlatformNS["namespace: ctf-platform"]
        CTFD["CTFd Web<br/>Deployment (replicas >= 2) + Service"]
        DB[("CTFd Database<br/>StatefulSet + PVC")]
        CACHE[("Session / Cache<br/>optional")]
        CTFD --> DB
        CTFD --> CACHE
    end

    subgraph ChalNS["namespace per challenge: chal-ID"]
        CSVC["ClusterIP Service"]
        CDEP["Challenge Deployment<br/>(pods with resource requests/limits)"]
        CCONF["ConfigMap / Secret<br/>(runtime config, per-instance flag)"]
        CPVC[("PVC - optional<br/>stateful challenges")]
        NETPOL["NetworkPolicy<br/>(default-deny, allow ingress only)"]
        CSVC --> CDEP
        CDEP --- CCONF
        CDEP --- CPVC
        CDEP --- NETPOL
    end

    REG[["Private container registry<br/>(immutable challenge images)"]]
    MON["Metrics / Logs<br/>(quota, abuse signals)"]

    P1 --> ING
    P2 --> ING
    ING --> CTFD
    ING --> CSVC
    REG -. "image pull" .-> CDEP
    PlatformNS --- MON
    ChalNS --- MON
```

<details>
<summary>ASCII fallback (if Mermaid is not rendered)</summary>

```text
                    Participants
             (browser → CTFd, tools → challenge)
                          |
                          v
               +----------------------+
               |  Ingress Controller  |  TLS, routing, rate limits
               +----------+-----------+
                          |
        +-----------------+------------------+
        v                                    v
+----------------------+        +-----------------------------+
| namespace: ctf-platform        | namespace: chal-<id>  (x N) |
|  CTFd Web (Deployment)         |  Challenge Deployment       |
|      |                         |    ├── Service (ClusterIP)  |
|      v                         |    ├── ConfigMap / Secret   |
|  CTFd DB (StatefulSet + PVC)   |    ├── PVC (optional)       |
|                                |    └── NetworkPolicy        |
+----------------------+        +-------------+---------------+
        |                                      ^
        |                                      | image pull
        |                         Private container registry
        +------------ metrics / logs ----------+
```

</details>

### 5.3 Component roles

| Layer | Kubernetes primitive | Role in the CTF platform |
|---|---|---|
| Edge | **Ingress** / Ingress Controller | Single TLS entry point; routes the scoring platform and per-challenge endpoints; enforces rate limits and request-size limits |
| Scoring | **Deployment** + **Service** | CTFd web front end — accounts, challenge list, scoreboard, flag submission |
| Platform data | **StatefulSet** + **PVC** | Persistent CTFd database and session/cache store |
| Challenges | **Deployment** per challenge (or per-team instance) | Immutable challenge container; restarts automatically on failure; horizontally scalable |
| Challenge access | **Service** (ClusterIP, or NodePort/LoadBalancer when a non-HTTP endpoint is required) | Stable virtual IP / DNS name inside the cluster; Ingress exposes only the ports a challenge needs |
| Configuration | **ConfigMap** / **Secret** | Mounted at runtime: per-deployment flags, DB credentials, challenge tuning — never baked into the image |
| State | **PVC** (and StatefulSet where an ordering/identity is needed) | Optional per-team or per-challenge persistent volume for stateful challenges; stateless challenges avoid it |
| Resource control | **requests/limits**, **ResourceQuota**, **LimitRange**, **HPA** | Bound each challenge's CPU/RAM, prevent noisy neighbours, scale on load |
| Network | **NetworkPolicy**, per-namespace isolation | Default-deny: challenges cannot talk to each other or to the CTFd database; only required ingress is opened |
| Lifecycle | Namespace-per-challenge + **CronJob** / Job | Provision the whole round declaratively; delete namespaces after the round |
| Observability | Metrics + logs | Detect abuse (resource spikes, flag brute force) and watch platform health |

### 5.4 Deployment and operation flow

1. **Build** — each challenge is packaged as a minimal container image and pushed to a private registry
   (immutable tags/digests).
2. **Generate** — flags are generated at deploy time and injected through Kubernetes **Secrets**; they never
   exist in image layers, source, or public repositories.
3. **Deploy** — a per-challenge namespace receives its Deployment, Service, Ingress rule, NetworkPolicy,
   and resource quota (typically via Helm/Kustomize or `kubectl apply`).
4. **Serve** — CTFd holds challenge metadata and validates submitted flags; teams reach challenge services
   only through the Ingress/Service boundary.
5. **Observe** — readiness/liveness probes keep services healthy; quotas and alerts flag abuse.
6. **Teardown** — namespaces for each challenge are deleted after the round; configurations are archived.

### 5.5 Illustrative (sanitized) manifest

This is a generic example only — it is **not** the event's real configuration and contains placeholders.

```yaml
# Illustrative only — generic single-challenge template
apiVersion: apps/v1
kind: Deployment
metadata:
  name: chal-example
  namespace: chal-example
spec:
  replicas: 1
  selector:
    matchLabels: { app: chal-example }
  template:
    metadata:
      labels: { app: chal-example }
    spec:
      containers:
        - name: challenge
          image: registry.example.invalid/ctf/chal-example@sha256:<digest>
          ports:
            - containerPort: 8080
          envFrom:
            - secretRef:
                name: chal-example-runtime   # per-instance flag injected at deploy time
          resources:
            requests: { cpu: "100m", memory: "128Mi" }
            limits:   { cpu: "500m", memory: "256Mi" }
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
          readinessProbe:
            httpGet: { path: /healthz, port: 8080 }
---
apiVersion: v1
kind: Service
metadata:
  name: chal-example
  namespace: chal-example
spec:
  selector: { app: chal-example }
  ports:
    - port: 80
      targetPort: 8080
```

### 5.6 Operational considerations

- **Image hygiene** — minimal base images, non-root user, read-only root filesystem, no added capabilities.
- **Flag handling** — random per deployment, stored only in Kubernetes Secrets and private CTFd configuration;
  submissions rate-limited to slow brute force.
- **Blast-radius control** — one namespace per challenge with default-deny NetworkPolicy; the scoring database
  is never reachable from challenge pods.
- **Resource-abuse control** — CPU/memory limits plus quotas; sudden sustained CPU spikes (e.g. crypto-mining)
  are flagged by monitoring.
- **Availability** — readiness/liveness probes, multiple CTFd replicas, rolling updates, and PodDisruptionBudgets
  for the scoring platform.
- **Cleanup** — full teardown by namespace deletion; stateful volumes are removed with the namespace.

---

## 6. Official Sources & Links

| Source | Link |
|---|---|
| Kookmin University — English news: "Kookmin University Successfully Hosts 'CO-SHOW AutoHack 2025'" (2025-12-16) | https://english.kookmin.ac.kr/kookmin/newsplus/616 |
| Kookmin University — Korean news: "국민대, 'CO-SHOW AutoHack 2025' 성공적 개최" (2025-12-15) | https://www.kookmin.ac.kr/comm/board/user/505778f2d4a04163de6ee5fee35d9bb9/view.do?dataSeq=1076554 |
| MoSE Lab (Mobility Cybersecurity Laboratory, Kookmin University) — AutoHack 2025 | https://mose.kookmin.ac.kr/mose/AutoHack2025.do |
| Kookmin University — call for participants / schedule (2025-09-02) | https://www.kookmin.ac.kr/user/kmuNews/notice/9/10627/view.do |
| ETAS — official LinkedIn post, "Supporting the next generation of automotive cybersecurity experts: A look back at CO-SHOW AutoHack 2025 in Busan" | https://www.linkedin.com/posts/etas_automotivecybersecurity-autohack2025-coshow-activity-7403978564854951936-7kfM |
| NewsTNT coverage (2025-12-12) | https://www.newstnt.com/news/articleView.html?idxno=565970 |
| AutoHack Competition Dataset (Zenodo, CC BY 4.0) | https://zenodo.org/records/19661007 |

> Source pages are third-party public content. Details may change; links verified 2026-12-19.

---

## 7. Related Work in This Repository

The automotive-authentication concepts exercised in the preliminary round connect directly to the hands-on
labs in this repo:

- [UDS 0x29 Authentication (APCE) — PKI-based Diagnostic Access Control Lab](../../labs/2026-12-19-uds-0x29-pki-auth-lab/README.md) —
  a self-contained simulator covering UDS 0x27 seed/key weaknesses vs. UDS 0x29 certificate-based
  authentication, role certificates, CRLs, proof-of-ownership, and a UDS intrusion detector.

---

## 8. Publication & Confidentiality Note

This showcase is intentionally restricted to material that is **publicly attributable**:

- Public statements from Kookmin University, MoSE Lab, and ETAS (linked in §6).
- Generic, well-known CTF platform architecture (Docker + Kubernetes + CTFd).
- High-level challenge category descriptions.

The following are **deliberately excluded**: challenge source code and binaries, actual flags, solutions,
write-ups, internal URLs or tickets, API tokens, infrastructure credentials, participant personal data, and
exact cluster topology or sizing. Nothing in this page is copied from any employer-owned repository.

---

*Maintained by [@ca542023](https://github.com/ca542023) · Last updated: 2026-12-19*
