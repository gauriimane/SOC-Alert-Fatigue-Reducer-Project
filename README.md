# SOC Alert Fatigue Reducer

> A rule-based security-alert triage and incident-prioritization prototype, evaluated against labelled synthetic data.

The **SOC Alert Fatigue Reducer** is a Python project that loads security alerts, standardizes them, clusters repeated alerts, correlates related events into potential incidents, assigns explainable risk scores, and presents the results through reports and an interactive Streamlit dashboard. It also **measures its own quality** against ground-truth labels, rather than only counting how much it shrinks the alert list.

> [!IMPORTANT]
> **Project boundary.** The dataset is a **synthetic educational dataset** of Wazuh-style alert records. The project is **not connected to a live Wazuh manager, a production SIEM, or a real network**. Correlation and risk scores are rule-based decision-support signals; they do not prove that an attack occurred. An analyst must validate every incident before acting on it.

---

## Table of Contents

1. [Project overview](#1-project-overview)
2. [Results at a glance](#2-results-at-a-glance)
3. [Problem statement and objectives](#3-problem-statement-and-objectives)
4. [Scope and boundaries](#4-scope-and-boundaries)
5. [Key features](#5-key-features)
6. [Technology stack](#6-technology-stack)
7. [System architecture](#7-system-architecture)
8. [End-to-end workflow](#8-end-to-end-workflow)
9. [Implementation phases](#9-implementation-phases)
10. [Dataset description](#10-dataset-description)
11. [Processing methodology](#11-processing-methodology)
12. [Risk scoring method](#12-risk-scoring-method)
13. [Evaluation method and calculations](#13-evaluation-method-and-calculations)
14. [Observed results](#14-observed-results)
15. [Design evolution: what the evaluation revealed](#15-design-evolution-what-the-evaluation-revealed)
16. [Dashboard and reports](#16-dashboard-and-reports)
17. [Project structure](#17-project-structure)
18. [Installation and setup](#18-installation-and-setup)
19. [How to run the project](#19-how-to-run-the-project)
20. [Configuration reference](#20-configuration-reference)
21. [Testing and validation](#21-testing-and-validation)
22. [Limitations](#22-limitations)
23. [Future enhancements](#23-future-enhancements)
24. [Troubleshooting](#24-troubleshooting)
25. [Responsible use](#25-responsible-use)
26. [Conclusion](#26-conclusion)

---

## 1. Project overview

### 1.1 Purpose

In a company, a **Security Operations Center (SOC)** is the team that watches for cyberattacks. Its security tools (here, a tool called Wazuh) raise an **alert** every time something looks suspicious, such as a failed login or a changed system file.

The difficulty is volume:

- The same alert repeats again and again, for example 20 failed logins within a few minutes.
- Many alerts are parts of one attack but look unrelated when read one by one.
- Analysts become overloaded and real attacks can be missed. This is called **alert fatigue**.

This project is an analyst-support tool that does three jobs:

| Job | What it means |
|---|---|
| **Remove noise** | Group repeated alerts into clusters |
| **Connect the dots** | Join related alerts into one potential incident |
| **Rank by danger** | Score each incident so the analyst knows what to open first |

It does **not** decide that an attack is real. It tells the analyst where to look first.

### 1.2 A simple example

Imagine these alerts on one server within 30 minutes: 20 failed logins by user `admin` from one IP, then a successful login by `admin` from the same IP, then `admin` gains root privileges, then a system file changes. Read separately they are 23 small alerts. Read together they tell one story: *someone guessed a password, got in, took control, and changed a file.*

```mermaid
flowchart LR
    RAW["23 raw alerts<br/>one server, 30 minutes<br/><br/>20 failed logins (admin, 203.0.113.10)<br/>1 successful login (same user and IP)<br/>1 privilege escalation (admin gains root)<br/>1 system file changed"]
    CL["4 clusters<br/>the 20 failed logins<br/>become 1 cluster"]
    INC["1 potential incident<br/>23 alerts<br/>4 event types"]
    SC["High risk score<br/>queued for analyst review"]
    RAW -->|"Deduplicate"| CL
    CL -->|"Correlate"| INC
    INC -->|"Score"| SC
```

### 1.3 Project at a glance

| Item | Description |
|---|---|
| Project name | SOC Alert Fatigue Reducer |
| Domain | Cybersecurity, Security Operations Center (SOC) |
| Main purpose | Reduce repetitive review effort and organize related alerts |
| Implementation | Python 3.11 or newer |
| Dashboard | Streamlit |
| Input | Synthetic Wazuh-style alert dataset (1,200 alerts) |
| Main output | Prioritized potential incidents with risk scores |
| Reports | CSV and HTML |
| Evaluation | Workload, coverage, ground-truth quality, charts, repeated benchmark |
| Quality assurance | 162 automated tests and a CI workflow |
| Project type | Educational research prototype |

---

## 2. Results at a glance

Results of `python main.py` on the bundled synthetic dataset:

| Measure | Result |
|---|---:|
| Input alerts | 1,200 |
| Repeated alerts identified (10-minute window) | 380 (31.67%) |
| Potential incidents generated | 20 |
| Alerts grouped into incidents | 456 (38.00% coverage) |
| Alerts not in any incident (still need review) | 744 |
| **Analyst review items** (incidents + uncorrelated alerts) | **764** (36.33% fewer than 1,200) |
| Average risk score / range | 86.0 / 75 to 100 |
| Priority split | 15 Critical, 5 High |
| True attack chains recovered (synthetic labels) | 20 of 20 |
| Pairwise precision / recall / F1 (synthetic labels) | 1.0 / 1.0 / 1.0 |
| Automated tests | 162 passing |

> [!NOTE]
> The perfect quality scores come from a clean synthetic generator whose attack chains share a host, IP and user. They show that the pipeline logic is sound on this data. They are **not** a claim of accuracy on real attacks, and the workload figure deliberately counts uncorrelated alerts as work still to be done. See [Limitations](#22-limitations).

---

## 3. Problem statement and objectives

SOC analysts receive many alerts from monitoring tools. Repeated alerts and related events make manual review slow, and alerts examined one by one hide their shared context.

> **How can a structured, explainable workflow organize repeated and related security alerts into potential incidents and help analysts prioritize their review, and how can we check that the grouping is actually correct?**

**Objectives**

1. Read alert records from JSON, NDJSON or CSV.
2. Standardize fields so later stages work on one structure.
3. Cluster repeated alerts using configurable matching rules and a time window.
4. Correlate related events into potential incidents using host, identity and time.
5. Assign explainable risk scores and priority levels.
6. Generate CSV and HTML incident reports.
7. Provide a Streamlit dashboard for incidents and raw alerts.
8. Measure workload, coverage, grouping quality and processing speed.
9. Document the method, results and limitations honestly.

---

## 4. Scope and boundaries

| Included | Not included |
|---|---|
| Offline processing of a fixed synthetic dataset | Live ingestion from a Wazuh manager or any SIEM |
| Normalization, deduplication, correlation, scoring | Continuous monitoring of a production network |
| Configuration through `config.yaml` | Automated containment, blocking or remediation |
| CSV and HTML reports, evaluation files, charts | Machine-learning detection |
| Ground-truth evaluation against dataset labels | Confirmation that an incident is a real attack |
| Streamlit dashboard and repeated benchmark | Authentication, access control, deployment hardening |
| Automated tests and CI | Validation on real, labelled production data |

---

## 5. Key features

| Feature | What it does | Why it matters |
|---|---|---|
| Alert ingestion | Loads NDJSON, JSON or CSV; skips and reports bad records | One bad line does not stop a run |
| Normalization | UTC timestamps, severity bands, host / IP / user fields | Makes alerts comparable |
| Deduplication | Clusters repeated alerts inside a time window | Turns 20 identical alerts into one cluster |
| Correlation | Groups different event types sharing host and identity | Surfaces multi-stage activity |
| Risk scoring | Weighted 0-100 score with a written explanation | Orders the queue transparently |
| Reports | CSV and HTML incident reports | Reviewable outside the dashboard |
| Dashboard | Metrics, charts, filterable queue, investigation view, raw-alert search | Easier exploration |
| Evaluation | Workload, coverage, ground-truth precision and recall | Checks quality, not just size reduction |
| Configuration | Windows, weights, asset values, identity mode in `config.yaml` | Experiments without code changes |
| Benchmark | One warm-up and five timed runs | Shows run-to-run variation |

---

## 6. Technology stack

| Technology | Use |
|---|---|
| Python 3.11 or newer | Language (the dataset's `+0000` timestamps need the 3.11 ISO parser) |
| pandas, NumPy | Data handling in the dashboard and charts |
| Matplotlib | Evaluation and benchmark charts |
| Streamlit, Plotly | Interactive dashboard |
| PyYAML | `config.yaml` support |
| pytest | Automated tests (`requirements-dev.txt`) |
| GitHub Actions | Runs the tests on every push |
| Mermaid | Diagrams in this README and in `docs/diagrams/` |

---

## 7. System architecture

### 7.1 High-level architecture

```mermaid
flowchart TD
    A[("Synthetic Wazuh-style dataset<br/>data/raw/alerts.json")] --> PIPE
    CFG[/"config.yaml<br/>windows, weights, asset values"/] --> PIPE

    subgraph PIPE["run_pipeline(): the shared processing core"]
        direction TB
        B["1. Alert ingestion<br/>alert_loader.py"] --> C["2. Normalization<br/>normalizer.py"]
        C --> D["3. Deduplication<br/>deduplicator.py"]
        D --> E["4. Correlation of clusters<br/>correlator.py"]
        E --> F["5. Explainable risk scoring<br/>risk_scorer.py"]
    end

    PIPE --> G["Prioritized incidents<br/>and stage statistics"]
    G --> H["6. CSV and HTML reports<br/>report_generator.py"]
    G --> I["7. Streamlit SOC dashboard<br/>dashboard/app.py"]
    G --> J["8. Evaluation metrics<br/>metrics.py"]
    L[("Dataset labels<br/>used for scoring only")] -.-> J
    J --> K["Evaluation JSON, TXT and CSV"]
    K --> M["Evaluation charts<br/>visualization.py"]
    PIPE -.-> N["Repeated timing runs<br/>benchmark.py"]
    N --> O["Benchmark CSV, JSON and charts"]
```

`soc_reducer.pipeline.run_pipeline()` wires the five processing stages together once. `main.py`, `benchmark.py`, `compare_configs.py` and the dashboard all call it, so they cannot drift apart.

> [!NOTE]
> In the default configuration deduplication and correlation are **chained**: the correlator receives the deduplication clusters, correlates one representative per cluster, and attaches each cluster's repeats to the incident its representative joined. Setting `correlation.use_deduplicated_clusters: false` correlates individual alerts instead.

### 7.2 Component responsibilities

| Component | File | Responsibility |
|---|---|---|
| Loader | `ingestion/alert_loader.py` | Reads the alert file and reports skipped records |
| Cleaner | `preprocessing/normalizer.py` | Standardizes timestamps, severity, host, IP, username |
| Duplicate finder | `detection/deduplicator.py` | Fingerprints alerts and clusters repeats in a time window |
| Connector | `detection/correlator.py` | Groups different event types into potential incidents |
| Scorer | `prioritization/risk_scorer.py` | Calculates risk score, breakdown and priority |
| Reports | `reporting/report_generator.py` | Writes the CSV and HTML incident reports |
| Measurement | `evaluation/metrics.py`, `evaluation/visualization.py` | Metrics, ground-truth scoring, evaluation charts |
| Controller | `pipeline.py`, `main.py` | Runs every stage in order; command-line entry point |
| Settings | `utils/config.py`, `config.yaml` | Loads and validates time windows, weights, asset values |
| Logging | `utils/logger.py` | Console logging helper |
| Dashboard | `dashboard/app.py`, `dashboard/components/` | Browser interface and its testable helpers |
| Speed test | `benchmark.py`, `benchmark_visualization.py` | Repeated timing runs and their charts |
| Comparison | `compare_configs.py` | Scores three correlation configurations against the labels |
| Tests | `tests/` | 162 automated checks |

All source paths are under `src/soc_reducer/` unless shown otherwise.

### 7.3 Main processing flow

```mermaid
flowchart TD
    S(["Start: python main.py"]) --> L1["Load configuration"]
    L1 --> V{"Configuration valid?"}
    V -- "No" --> X1(["Stop with a clear error"])
    V -- "Yes" --> B["Load alerts<br/>NDJSON, JSON or CSV"]
    B --> BQ{"Data file found?"}
    BQ -- "No" --> X1
    BQ -- "Yes" --> C["Normalize alert fields"]
    C --> D["Cluster repeated alerts<br/>10-minute window"]
    D --> E["Correlate cluster representatives<br/>30-minute window"]
    E --> R["Attach repeats to their incident"]
    R --> G["Score each incident<br/>0 to 100 and priority"]
    G --> H["Evaluate: workload, coverage,<br/>ground-truth quality, speed"]
    H --> I["Write evaluation JSON, TXT, CSV"]
    I --> J["Write CSV and HTML incident reports"]
    J --> Z(["End: exit code 0"])
```

### 7.4 Execution sequence

```mermaid
sequenceDiagram
    autonumber
    actor Analyst
    participant Main as main.py
    participant Pipe as pipeline.py
    participant Mod as Processing modules
    participant Eval as metrics.py
    participant Out as Output files

    Analyst->>Main: python main.py
    Main->>Main: load and validate config.yaml
    Main->>Pipe: run_pipeline(data, config)
    Pipe->>Mod: ingest, normalize
    Pipe->>Mod: deduplicate (10 min)
    Pipe->>Mod: correlate clusters (30 min)
    Pipe->>Mod: score incidents
    Mod-->>Pipe: scored incidents and statistics
    Pipe-->>Main: results and processing time
    Main->>Eval: evaluate_pipeline(results, labels)
    Eval-->>Main: workload, coverage, precision and recall
    Main->>Out: evaluation JSON, TXT, CSV
    Main->>Out: incident CSV and HTML reports
    Main-->>Analyst: summary and exit code 0
```

Rendered copies of every diagram (`.svg` and `.png`) are in [`docs/diagrams/`](docs/diagrams/) for viewers that do not display Mermaid.

---

## 8. End-to-end workflow

| Step | Stage | What happens |
|---|---|---|
| 1 | **Load** | The project reads 1,200 alerts. The data is synthetic: made up for learning, Wazuh-style, not from a real network. |
| 2 | **Normalize** | Messy records become one shape: UTC time, severity (Low, Medium, High, Critical), host, IP, user. |
| 3 | **Deduplicate** | Alerts with the same rule, machine, IP, user and description within 10 minutes form one cluster. The 1,200 alerts became 820 clusters; 380 alerts were repeats. |
| 4 | **Correlate** | Different event types are joined into an incident if they are within 30 minutes, on the same host, share an IP or username without contradicting each other. Repeats from step 3 are attached. Result: 20 incidents. |
| 5 | **Score** | Each incident gets a 0-100 score and a priority band. |
| 6 | **Report** | A CSV file and an HTML page list every incident with its score and the reason for the score. |
| 7 | **Evaluate** | The project measures workload saved, grouping correctness against the dataset labels, and speed. |
| 8 | **Show** | The Streamlit dashboard presents charts, a filterable incident list, a detail view and a raw-alert search. |

An uncorrelated alert is **not** harmless. It stays available for review.

---

## 9. Implementation phases

The project was built in the sequence below. Phases 1-16 are the original build, evaluation and packaging; phases 17-19 are the revision that followed a ground-truth evaluation.

```mermaid
flowchart TD
    subgraph BUILD["Build: phases 1 to 8"]
        direction LR
        P1["1 Dataset and<br/>environment"] --> P2["2 Ingestion"] --> P3["3 Normalization"] --> P4["4 Deduplication"]
        P4 --> P5["5 Correlation"] --> P6["6 Risk scoring"] --> P7["7 Reports"] --> P8["8 Dashboard"]
    end
    subgraph MEASURE["Measure: phases 9 to 12"]
        direction LR
        P9["9 Evaluation<br/>metrics"] --> P10["10 Evaluation<br/>charts"] --> P11["11 Benchmark"] --> P12["12 Benchmark<br/>charts"]
    end
    subgraph VALIDATE["Validate: phases 13 to 16"]
        direction LR
        P13["13 Pipeline<br/>testing"] --> P14["14 Report<br/>validation"] --> P15["15 Dashboard<br/>validation"] --> P16["16 Documentation<br/>and packaging"]
    end
    subgraph REVISE["Revise: phases 17 to 19"]
        direction LR
        P17["17 Ground-truth<br/>evaluation"] --> P18["18 Redesign: strict identity,<br/>cluster correlation"] --> P19["19 Tests, config, CI"]
    end
    BUILD --> MEASURE --> VALIDATE --> REVISE
```

| Phase | Purpose | Main file | Outcome |
|---|---|---|---|
| 1. Dataset and environment | Prepare the data, folders, virtual environment | `data/raw/`, `requirements.txt` | 1,200 synthetic alerts available |
| 2. Ingestion | Load records and handle file or parse errors | `ingestion/alert_loader.py` | 1,200 records loaded, 0 skipped |
| 3. Normalization | Convert records to one structure | `preprocessing/normalizer.py` | 1,200 records normalized |
| 4. Deduplication | Cluster repeated alerts in a 10-minute window | `detection/deduplicator.py` | 820 clusters, 380 duplicates (31.67%) |
| 5. Correlation | Group related event types into potential incidents | `detection/correlator.py` | 20 incidents, 456 alerts grouped, 744 uncorrelated |
| 6. Risk scoring | Explainable weighted score and priority | `prioritization/risk_scorer.py` | 20 incidents scored (average 86.0) |
| 7. Reports | Save incident information outside the dashboard | `reporting/report_generator.py` | CSV (17 columns) and HTML reports |
| 8. Dashboard | Visual interface for alerts and incidents | `dashboard/app.py` | Overview, queue, investigation, explorer, methodology |
| 9. Evaluation metrics | Quantify workload, coverage, quality, speed | `evaluation/metrics.py` | JSON, TXT and CSV result files |
| 10. Evaluation charts | Turn results into charts | `evaluation/visualization.py` | 8 charts in `output/charts/` |
| 11. Benchmark | Time the pipeline repeatedly | `benchmark.py` | One warm-up and five measured runs |
| 12. Benchmark charts | Show timing variation | `benchmark_visualization.py` | 2 benchmark charts |
| 13. Pipeline testing | Verify the command-line run end to end | `main.py` | Completes and writes all outputs |
| 14. Report validation | Check report contents | `tests/test_reporting.py` | One CSV row per incident; HTML values escaped |
| 15. Dashboard validation | Check the dashboard runs | `dashboard/app.py` | Executed end to end on the real data; manual browser review recommended |
| 16. Documentation and packaging | Document and package for review | `README.md`, `docs/` | Architecture, methodology and testing notes |
| 17. Ground-truth evaluation | Score incidents against the dataset labels | `evaluation/metrics.py` | Revealed 201 of 221 original incidents were coincidences |
| 18. Redesign | Strict identity matching and cluster-based correlation | `detection/correlator.py` | 20 incidents, 20 of 20 chains recovered |
| 19. Tests, configuration, CI | Make behaviour configurable and verifiable | `tests/`, `config.yaml`, `.github/` | 162 tests, validated configuration, CI workflow |

---

## 10. Dataset description

The bundled data is **synthetic**. It is Wazuh-style, not an export from a real Wazuh deployment.

| File | Description |
|---|---|
| `data/raw/alerts.json` | 1,200 alerts as newline-delimited JSON (one object per line) |
| `data/raw/alerts.csv` | Flattened copy for inspection |
| `data/raw/wazuh-alert-sample.json` | Example of the expected record structure |
| `data/raw/README_DATASET.md` | Provenance notes |

Because `alerts.json` is NDJSON, read it one object per line. The loader also accepts a JSON array, an object with an `alerts` list, or CSV.

Illustrative, simplified record:

```json
{
  "timestamp": "2026-10-01T08:00:00.000+0000",
  "id": "synthetic-000001",
  "full_log": "SYNTHETIC TEST EVENT: sshd: authentication failed user=admin srcip=203.0.113.10",
  "location": "synthetic-test-data"
}
```

The dataset contains **20 labelled multi-stage chains** (`event_group` values starting with `INC-`, each 21 to 25 alerts including a burst of failed SSH logins) and **744 standalone background alerts**. IP addresses use documentation-only ranges; hosts and users are fictional.

> [!WARNING]
> **No label leakage.** The `event_group` and `scenario` fields are used **only** by the evaluation step, after the pipeline has finished. A test strips every label from the file and confirms the incidents do not change.

---

## 11. Processing methodology

### 11.1 Ingestion and normalization

`load_alerts()` accepts NDJSON, a JSON array, an object with an `alerts` list, or CSV. Malformed lines are skipped and counted instead of aborting the run. Normalization produces a flat record per alert (UTC ISO timestamp, rule id, description and level, severity band, agent id, host name, source IP, username) and keeps the untouched original under `original_alert`. Severity bands: levels 0-3 Low, 4-7 Medium, 8-11 High, 12 and above Critical.

### 11.2 Deduplication

Two alerts are *repeats* when they share a **fingerprint**: the same rule id, agent id, source IP, username and (case-insensitive) description. Repeats are clustered in time order. A cluster closes when an alert arrives more than 10 minutes after the **first** alert of that cluster, so a slow stream of events cannot extend a cluster forever. Alerts with an invalid timestamp are never merged.

### 11.3 Event types

Each alert is classified from its Wazuh rule groups, falling back to description keywords, into one of: `authentication_failure`, `successful_login`, `privilege_escalation`, `file_integrity`, `malware`, `web_attack`, `persistence`, `account_activity`, `network_scan`, or `other`.

### 11.4 Correlation

Two alerts can join the same potential incident only if **every** condition in the diagram holds.

```mermaid
flowchart TD
    P(["Two alerts: A (anchor) and B (candidate)"]) --> T{"Both timestamps valid and<br/>B within 30 minutes of A?"}
    T -- "No" --> N(["Not related"])
    T -- "Yes" --> Y{"Different event types?"}
    Y -- "No" --> N
    Y -- "Yes" --> H{"Same known host?"}
    H -- "No" --> N
    H -- "Yes" --> M{"Same source IP<br/>or same username?"}
    M -- "No" --> N
    M -- "Yes" --> S{"Strict mode: do IPs or<br/>usernames contradict?"}
    S -- "Yes, they conflict" --> N
    S -- "No conflict" --> OK(["B joins A's potential incident"])
```

- **Strict mode** (default) rejects a pair whose source IPs, or usernames, are both present and different. **Lenient mode** skips that check; it was the behaviour of the first prototype and is kept for comparison.
- Sharing a host alone is never enough.
- Incidents are built outward from the earliest unassigned alert; each alert joins at most one incident.

### 11.5 Attaching repeats

`correlate_clusters()` correlates one representative per deduplication cluster, then attaches every repeat in a cluster to the incident its representative joined. A 20-alert brute-force burst therefore belongs to the incident instead of being left uncorrelated. Each incident records `alert_count` (all alerts), `unique_alert_count` (clusters) and `repeat_count`.

Further detail: [docs/methodology.md](docs/methodology.md).

---

## 12. Risk scoring method

```mermaid
flowchart LR
    I["Incident"] --> S["Severity S<br/>worst alert: 25 / 50 / 75 / 100"]
    I --> R["Repetition R<br/>alert count: 0 to 100"]
    I --> C["Correlation C<br/>25 per event type, max 100"]
    I --> A["Asset importance A<br/>most important host: 0 to 100"]
    S -- "x 0.40" --> P["Risk score P<br/>0 to 100"]
    R -- "x 0.20" --> P
    C -- "x 0.20" --> P
    A -- "x 0.20" --> P
    P --> B{"Priority band"}
    B --> B1["80 to 100: Critical"]
    B --> B2["60 to 79: High"]
    B --> B3["40 to 59: Medium"]
    B --> B4["0 to 39: Low"]
```

$$P = 0.40\,S + 0.20\,R + 0.20\,C + 0.20\,A$$

| Factor | Weight | 0-100 value |
|---|---:|---|
| Severity (S) | 40% | Highest alert severity: Low 25, Medium 50, High 75, Critical 100 |
| Repetition (R) | 20% | By alert count: 1 gives 0, 2-3 gives 25, 4-5 gives 50, 6-10 gives 75, 11+ gives 100 |
| Correlation (C) | 20% | 25 per distinct event type, capped at 100 |
| Asset importance (A) | 20% | Importance of the most important host in the incident (illustrative values in `config.yaml`) |

| Priority | Score range | Interpretation |
|---|---|---|
| Critical | 80-100 | Highest review priority |
| High | 60-79 | High review priority |
| Medium | 40-59 | Moderate review priority |
| Low | 0-39 | Lower review priority |

**Worked example (a real incident from the run).** INCIDENT-0019 has two event types (authentication failure and file integrity) across 21 alerts on `WEB-SERVER-01`:

$$P = 0.40(75) + 0.20(100) + 0.20(50) + 0.20(75) = 30 + 20 + 10 + 15 = 75$$

A score of 75 is in the High band. The score is a triage aid, not the probability of an attack, and the asset values are examples rather than real asset-criticality data.

---

## 13. Evaluation method and calculations

All values come from `python main.py` and are saved in `data/evaluation/`.

**Deduplication**

$$\text{Deduplication \%} = \frac{N_{\text{duplicates}}}{N_{\text{input}}} \times 100 = \frac{380}{1200} \times 100 = 31.67\%$$

Unique clusters: $1200 - 380 = 820$.

**Correlation coverage**

$$\text{Coverage \%} = \frac{N_{\text{correlated}}}{N_{\text{input}}} \times 100 = \frac{456}{1200} \times 100 = 38.00\%$$

Uncorrelated alerts: $1200 - 456 = 744$.

**Review workload.** After grouping, an analyst opens every incident **and** every alert that was not placed in an incident:

$$\text{Review items} = N_{\text{incidents}} + N_{\text{uncorrelated}} = 20 + 744 = 764$$

$$\text{Workload reduction \%} = \frac{1200 - 764}{1200} \times 100 = 36.33\%$$

Comparing 1,200 alerts with only the 20 incidents would suggest a 98.3% reduction. That figure is misleading because it ignores the 744 alerts still needing review, so the project reports review items instead. Average alerts per incident is $456 / 20 = 22.8$ (not $1200 / 20$).

**Grouping quality against labels.** A *pair* of alerts is **true** when both belong to the same labelled chain and **predicted** when both were placed in the same incident.

$$\text{Precision} = \frac{\text{true predicted pairs}}{\text{predicted pairs}} \qquad \text{Recall} = \frac{\text{true predicted pairs}}{\text{true pairs}} \qquad F_1 = \frac{2PR}{P+R}$$

A chain counts as *recovered* when at least 80% of its alerts sit in one incident. A *background-only incident* contains no alert from any labelled chain.

**Average risk score**

$$\bar{P} = \frac{1}{n}\sum_{i=1}^{n} P_i = 86.0 \quad (n = 20)$$

**Benchmark.** One warm-up run is excluded; five measured runs are summarized. Throughput is $T_i = N_{\text{input}} / t_i$. For run 1: $1200 / 0.082317 \approx 14{,}577.86$ alerts/second.

$$\bar{t} = \frac{0.082317 + 0.063739 + 0.058451 + 0.050214 + 0.050980}{5} \approx 0.061140 \text{ s}$$

The mean of the five per-run throughputs (20,274.25 alerts/s) differs from $1200/\bar{t}$ (19,627.09 alerts/s) because a mean of rates is not the rate of the mean time.

---

## 14. Observed results

Counts and scores are deterministic and reproduce exactly. Timings vary between machines and runs.

### 14.1 Processing

| Metric | Result |
|---|---:|
| Input alerts / normalized alerts | 1,200 / 1,200 |
| Unique deduplication clusters | 820 |
| Duplicate alerts identified | 380 (31.67%) |
| Generated incidents | 20 |
| Deduplication clusters inside incidents | 76 |
| Alerts in incidents (clusters plus attached repeats) | 456 |
| Uncorrelated alerts | 744 |
| Review items after grouping | 764 |
| Smallest / largest incident | 21 / 25 alerts |
| Average / minimum / maximum risk score | 86.0 / 75 / 100 |

### 14.2 Priority distribution

| Priority | Incidents |
|---|---:|
| Critical | 15 |
| High | 5 |
| Medium | 0 |
| Low | 0 |
| **Total** | **20** |

Every incident scores 75 or higher because each one contains a large burst of repeated alerts (repetition score 100) and at least one High or Critical alert. The Medium and Low bands are exercised by the unit tests rather than by this dataset.

### 14.3 Ground-truth quality

| Metric | Result |
|---|---:|
| True attack chains | 20 |
| Chains recovered | 20 |
| Background-only incidents | 0 |
| Pairwise precision / recall / F1 | 1.0 / 1.0 / 1.0 |

### 14.4 Single `main.py` run

Processing time 0.062 seconds (19,367.68 alerts/second) for load through scoring. This is one execution and is kept separate from the benchmark.

### 14.5 Five-run benchmark

| Run | Processing time (s) |
|---|---:|
| 1 | 0.082317 |
| 2 | 0.063739 |
| 3 | 0.058451 |
| 4 | 0.050214 |
| 5 | 0.050980 |

| Statistic | Result |
|---|---:|
| Mean time | 0.061140 s |
| Median time | 0.058451 s |
| Minimum / maximum | 0.050214 s / 0.082317 s |
| Standard deviation | 0.013087 s |
| Mean of run throughputs | 20,274.25 alerts/s |
| Throughput from mean time | 19,627.09 alerts/s |

These timings were recorded on the author's Windows machine and **will differ on yours** (an earlier run on a Linux machine took about 0.029 s per run). The counts (1,200 / 820 / 20 / 456 / 744) are identical on every machine; only the timings change. This is a local software benchmark on 1,200 records, not a production capacity figure.

### 14.6 Charts

Generated into `output/charts/` by `visualization.py` and `benchmark_visualization.py`.

| Alert volume and review workload | Quality against synthetic labels |
|---|---|
| ![Alert volume](output/charts/alert_volume_overview.png) | ![Ground truth](output/charts/ground_truth_quality.png) |

---

## 15. Design evolution: what the evaluation revealed

The first prototype correlated individual alerts and accepted any pair sharing a host plus *one* matching IP or user. It reported 221 incidents, "81.58% alert reduction" and 5.43 alerts per incident. Scoring it against the synthetic labels changed the picture.

```mermaid
flowchart LR
    subgraph BEFORE["First prototype"]
        direction TB
        B1["Per-alert correlation"] --> B2["Host plus ONE shared<br/>IP or user is enough"]
        B2 --> B3["221 incidents<br/>201 are coincidences"]
        B3 --> B4["Repeats left uncorrelated"]
    end
    subgraph AFTER["Revised project"]
        direction TB
        A1["Deduplicate first,<br/>then correlate clusters"] --> A2["Shared identity must<br/>not conflict"]
        A2 --> A3["20 incidents<br/>20 of 20 chains recovered"]
        A3 --> A4["Repeats attached<br/>to their incident"]
    end
    BEFORE -->|"labels used only to measure quality"| AFTER
```

| Configuration | Incidents | Alerts in incidents | Review items | Background-only incidents | Chains recovered | Precision | Recall |
|---|---:|---:|---:|---:|---:|---:|---:|
| Original (lenient, per alert) | 221 | 478 | 943 | 201 | 0 of 20 | 0.372 | 0.024 |
| Strict identity, per alert | 20 | 76 | 1,144 | 0 | 0 of 20 | 1.000 | 0.024 |
| **Strict identity on deduplicated clusters (default)** | **20** | **456** | **764** | **0** | **20 of 20** | **1.000** | **1.000** |

**Findings**

1. **201 of 221 original incidents were coincidences.** Hosts, IPs and users come from small pools, so unrelated events often shared a host and one identifier. Requiring that shared identifiers not *conflict* removed them without using any label.
2. **Repeats were left out.** Only one alert per event type could join an incident, so most of each brute-force burst stayed "uncorrelated". Correlating deduplication clusters and attaching the repeats fixed that.
3. **The headline reduction was overstated.** 81.58% compared raw alerts with incidents and ignored the uncorrelated alerts. The honest workload figure for the original design was $(1200 - 943)/1200 = 21.4\%$.

Reproduce the table with `python compare_configs.py` (saved to `data/evaluation/configuration_comparison.json`). The original behaviour remains available through `identity_mode: lenient` and `use_deduplicated_clusters: false`.

---

## 16. Dashboard and reports

```mermaid
flowchart TD
    D["Streamlit dashboard<br/>dashboard/app.py"] --> K["Header metrics<br/>alerts, incidents, grouped, uncorrelated, average risk,<br/>review-items line"]
    D --> T1["Tab: Overview<br/>priority chart, grouping status,<br/>risk histogram, top incidents"]
    D --> T2["Tab: Incident queue<br/>filters, search, sortable table, CSV download,<br/>investigation panel"]
    D --> T3["Tab: Alert explorer<br/>search raw alerts, CSV download"]
    D --> T4["Tab: Methodology<br/>workflow, priority bands, limitations"]
    SB["Sidebar<br/>data source, module status,<br/>window and identity settings"] --> D
```

```bash
python -m streamlit run dashboard/app.py
```

| Section | Content |
|---|---|
| Header metrics | Total alerts, incidents, grouped and uncorrelated alerts, average risk, and the review-items line |
| Overview | Priority distribution, alert grouping status, risk-score histogram, top incidents |
| Incident queue | Priority and minimum-risk filters, search, sortable table, CSV download, investigation panel for the selected incident |
| Alert explorer | Search across raw alert fields (first 500 matches displayed) and CSV download |
| Methodology | Workflow, priority bands and limitations |

The dashboard reads the local synthetic dataset through the same `run_pipeline()` as the command line. It is not a live monitoring console.

**Generated files**

| Output | Location |
|---|---|
| Incident CSV (17 columns, one row per incident) | `output/reports/soc_incident_report.csv` |
| Incident HTML | `output/reports/soc_incident_report.html` |
| Evaluation JSON | `data/evaluation/evaluation_results.json` |
| Evaluation summary | `data/evaluation/evaluation_summary.txt` |
| Evaluation metrics CSV | `data/evaluation/performance_metrics.csv` |
| Benchmark results and summary | `data/evaluation/benchmark_results.csv`, `benchmark_summary.json` |
| Configuration comparison | `data/evaluation/configuration_comparison.json` |
| Charts (8 evaluation, 2 benchmark) | `output/charts/` |

---

## 17. Project structure

```text
SOC-Alert-Fatigue-Reducer/
├── .github/workflows/tests.yml      # CI: pytest and pipeline run
├── config.yaml                      # windows, weights, asset values, paths
├── main.py                          # command-line evaluation run
├── benchmark.py                     # repeated timing runs
├── benchmark_visualization.py       # benchmark charts
├── compare_configs.py               # original vs strict vs recommended
├── requirements.txt                 # runtime dependencies
├── requirements-dev.txt             # plus pytest
├── pytest.ini
├── data/
│   ├── raw/                         # alerts.json, alerts.csv, sample, dataset README
│   └── evaluation/                  # JSON, TXT and CSV results
├── src/soc_reducer/
│   ├── pipeline.py                  # run_pipeline(): wires every stage
│   ├── ingestion/alert_loader.py
│   ├── preprocessing/normalizer.py
│   ├── detection/{deduplicator,correlator}.py
│   ├── prioritization/risk_scorer.py
│   ├── reporting/report_generator.py
│   ├── evaluation/{metrics,visualization}.py
│   └── utils/{config,logger}.py
├── dashboard/
│   ├── app.py                       # Streamlit app
│   └── components/{metrics,charts,incident_view}.py
├── tests/                           # 11 test modules, 162 tests
├── docs/                            # architecture, methodology, testing, diagrams/
└── output/{reports,charts,exports}/
```

---

## 18. Installation and setup

Requirements: Python 3.11 or newer. Run all commands from the project root (the folder containing `main.py`).

**Windows PowerShell**

```powershell
python -m venv .venv
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

**macOS / Linux**

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

To run the tests as well, install `requirements-dev.txt` instead. Confirm that `data/raw/alerts.json` exists before running.

---

## 19. How to run the project

| Goal | Command |
|---|---|
| Run the pipeline, evaluation and reports | `python main.py` |
| Use another data file or config | `python main.py --data path/to/alerts.json --config path/to/config.yaml` |
| Generate the evaluation charts | `python src/soc_reducer/evaluation/visualization.py` |
| Run the five-run benchmark | `python benchmark.py` |
| Generate the benchmark charts | `python benchmark_visualization.py` |
| Compare correlation configurations | `python compare_configs.py` |
| Open the dashboard | `python -m streamlit run dashboard/app.py` |
| Run the tests | `python -m pytest -q` |

Recommended order for a full run:

```mermaid
flowchart TD
    A["Create and activate the virtual environment"] --> B["Install requirements"]
    B --> C["Check data/raw/alerts.json exists"]
    C --> D["python main.py"]
    D --> E["python src/soc_reducer/evaluation/visualization.py"]
    E --> F["python benchmark.py"]
    F --> G["python benchmark_visualization.py"]
    G --> H["python -m streamlit run dashboard/app.py"]
    H --> I["Review reports, charts and dashboard"]
    B -.-> T["Optional: python -m pytest -q"]
    D -.-> U["Optional: python compare_configs.py"]
```

`main.py` exits with a non-zero code if anything fails. The dashboard can also be run on its own.

---

## 20. Configuration reference

Everything below lives in `config.yaml`. Missing keys fall back to built-in defaults, and invalid values stop the run with a clear message.

| Key | Default | Meaning |
|---|---|---|
| `input.path` | `data/raw/alerts.json` | Alert file |
| `deduplication.time_window_minutes` | 10 | Repeat window, measured from a cluster's first alert |
| `correlation.time_window_minutes` | 30 | Incident window, measured from its first alert |
| `correlation.identity_mode` | `strict` | `strict` rejects conflicting IPs or users; `lenient` does not |
| `correlation.use_deduplicated_clusters` | `true` | Correlate clusters and attach repeats instead of correlating single alerts |
| `prioritization.*_weight` | 0.40 / 0.20 / 0.20 / 0.20 | Must sum to 1.0 |
| `prioritization.asset_importance` | per-host values | Illustrative asset criticality (0-100) |
| `prioritization.default_asset_importance` | 50 | Host not listed above |
| `prioritization.unknown_host_importance` | 25 | Alert with no host name |
| `evaluation.label_field` | `event_group` | Label key inside each alert's `data` (evaluation only) |
| `evaluation.incident_label_prefix` | `INC-` | Labels with this prefix are true attack chains |
| `benchmark.warmup_runs` / `measured_runs` | 1 / 5 | Benchmark repetitions |
| `output.*_dir` | see file | Output folders |

---

## 21. Testing and validation

```bash
python -m pytest -q        # 162 tests, about one second
```

| Area | What is verified |
|---|---|
| Ingestion | NDJSON, JSON, CSV, malformed lines, empty and missing files |
| Normalization | Severity bands, timestamp formats, missing or wrongly typed fields |
| Deduplication | Window boundaries, fingerprint fields, invalid timestamps |
| Correlation | Host, IP and user rules, strict vs lenient, window edges, attaching repeats |
| Scoring | Each factor, the formula by hand, band boundaries, custom weights |
| Reporting | CSV rows and columns, HTML content and escaping |
| Metrics | Workload and precision/recall on small hand-built cases |
| Pipeline | End-to-end counts, determinism, **label independence**, original-vs-default comparison |
| CLI and configuration | Output files, error exit codes, validation errors |
| Dashboard helpers | KPI, incident-table and chart-layout helpers |

Writing these tests found and fixed a real bug: the normalizer treated Unix timestamp `0` as missing. The tests also guard the headline numbers in this README.

> [!NOTE]
> **Not covered by automated tests:** the Streamlit interface itself (widgets, layout, interactivity). The dashboard script was executed against stubbed Streamlit and Plotly modules to confirm it runs end to end on the real data, but its controls should be exercised manually in a browser. A visual review is not the same as a complete automated test of every control. Details: [docs/testing.md](docs/testing.md).

---

## 22. Limitations

1. **Synthetic data.** The dataset is educational. It is not a validated production alert feed, and its attack chains are cleaner than real ones.
2. **Perfect scores are not accuracy.** Precision and recall of 1.0 describe agreement with a clean generator. A real attacker may change IP or user mid-intrusion, which strict mode would not link.
3. **Strict mode trades recall for precision.** Requiring non-conflicting identifiers removes coincidental groupings but can miss genuinely related events that use different identifiers.
4. **Greedy correlation.** Incidents are built outward from the earliest unassigned alert, so results can depend on alert ordering within a window.
5. **Rule-based risk score.** It is a prioritization aid, not a calibrated probability. Asset values are illustrative.
6. **Narrow priority spread on this data.** Every incident lands in Critical or High, so the scoring's ability to separate lower-risk incidents is demonstrated only by unit tests.
7. **Uncorrelated alerts.** The 744 alerts outside incidents still need review; lack of correlation does not mean an alert is harmless.
8. **No live SIEM connection.** The project reads local files and does not perform continuous monitoring.
9. **Small local benchmark.** 1,200 records on one machine says little about production scale.
10. **No automated response.** Nothing is blocked, disabled or quarantined.
11. **Dashboard not UI-tested.** See [Testing and validation](#21-testing-and-validation).
12. **Python 3.11+.** Older versions cannot parse the dataset's `+0000` timestamps.

---

## 23. Future enhancements

| Area | Planned improvement |
|---|---|
| Live integration | Wazuh manager API or export pipeline, schema validation, secure credentials, incremental ingestion |
| Correlation | Process IDs, destination IPs, rule-pair patterns, comparison against labelled real data |
| Evaluation data | Noisier synthetic generators and public labelled datasets, with false-positive and missed-correlation rates |
| MITRE ATT&CK | Show tactic and technique as context, without claiming a technique from a weak signal |
| Asset inventory | Load real criticality data instead of illustrative values |
| Machine learning | Compare anomaly detection or classification with this rule-based baseline using precision, recall, F1 and false-positive rate |
| Dashboard operations | Authentication, incident status and analyst notes, time and host filters |
| Deployment | Containerization, schema versioning, larger-scale tests, security review |

---

## 24. Troubleshooting

| Problem | Fix |
|---|---|
| `ModuleNotFoundError: No module named 'soc_reducer'` | Run commands from the project root. `main.py`, the benchmark and the dashboard add `src/` to the path themselves. |
| `PyYAML is required to read config.yaml` or other missing packages | Activate the virtual environment and run `python -m pip install -r requirements.txt`. |
| `Dataset not found` | Check that `data/raw/alerts.json` exists and that `input.path` in `config.yaml` is correct. |
| Timestamp or `fromisoformat` errors | Use Python 3.11 or newer. |
| `streamlit` is not recognized | Use `python -m streamlit run dashboard/app.py`. |
| `Prioritization weights must sum to 1.0` | Adjust the four `*_weight` values in `config.yaml`. |
| Charts are missing | Run `main.py` first, then the chart scripts; charts are written to `output/charts/`. |
| PowerShell blocks activation | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned`, then activate again. |
| Mermaid diagrams show as code | Use GitHub, or open the rendered copies in `docs/diagrams/`. |

---

## 25. Responsible use

- Treat incidents as leads for investigation, not confirmed attacks.
- Review the source events and surrounding context before deciding anything.
- Do not block IPs or disable accounts based only on a prototype risk score.
- Keep synthetic test data clearly labelled.
- Never commit API keys, passwords or other secrets, and never commit a virtual environment (`.venv/`).
- Use real security logs only when authorized, and handle them under your organization's privacy and security policies.

---

## 26. Conclusion

The SOC Alert Fatigue Reducer demonstrates an end-to-end, explainable workflow for organizing security alerts: ingestion, normalization, deduplication, correlation, risk scoring, reporting and a dashboard, backed by an automated test suite and a ground-truth evaluation.

On the bundled synthetic dataset, 1,200 alerts become 20 potential incidents covering 456 alerts, leaving 744 alerts to review, for 764 review items in total. All 20 labelled attack chains are recovered with no background-only incident. The evaluation also showed that the first design over-grouped unrelated events and overstated its savings, which led to the strict identity rule, cluster-based correlation and the review-workload metric.

These results describe the prototype's behaviour on synthetic data. They do not establish accuracy on real attacks or readiness for an operational SOC.

| | |
|---|---|
| **Status** | Educational research prototype, implemented and locally evaluated |
| **Input source** | Synthetic Wazuh-style dataset |
| **Primary outputs** | Potential incident reports, evaluation files, dashboard views, charts |
| **Operational status** | Not connected to a live Wazuh manager or production SIEM |
