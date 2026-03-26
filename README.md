# AISec Playbook - draft v0.0.1 - March 2026

This playbook provides a practical foundation for securing AI systems across their full lifecycle, with particular attention to machine learning models, large language models, retrieval-augmented generation pipelines, and agentic or tool-enabled architectures. It is designed to help organizations translate AI security concerns into concrete, prioritized controls that can be implemented in real environments, from early governance and data handling through deployment, monitoring, incident response, and retirement.

Although many established AppSec, DevSecOps, and information security practices remain essential, AI systems introduce additional risks and attack paths that require more explicit controls. In these environments, data quality, provenance, retrieval sources, prompt structure, model behavior, and tool permissions are not only engineering concerns but also security concerns. Weak controls in one phase, such as ingestion, labeling, retrieval, or evaluation, can later appear as privacy incidents, unsafe outputs, policy failures, or exploitable runtime behavior.

This playbook organizes those concerns into a set of actionable domains that reflect the operating reality of modern AI systems:

- [Data Security](#data)
- [Model Security and Evaluation](#model)
- [RAG, Agent, and Tooling Security](#rag)
- [Runtime and Application Security](#appsec)
- [Pipeline, CI/CD, and Environment Security](#cicd)
- [Organizational Controls and Governance](#org)
- [Monitoring, Validation, and Incident Response](#ops)
- [Compliance and Security Framework Reference Material](#compliance)

Together, these sections provide a lifecycle-based structure for improving AI security maturity in a measurable and operationally useful way.

## Some background

This playbook has been strongly inspired by the excellent [**DevSecOps-Playbook**](https://github.com/6mile/DevSecOps-Playbook) created by *6mile* (Paul McCarty), available on GitHub. The 6mile playbook provides a highly practical, step‑by‑step approach to implementing security controls across the entire software delivery lifecycle, combining prescriptive guidance with clear prioritization and mapping to well‑known security frameworks. It has been recognized across the industry and was even presented at OWASP Global AppSec in 2022, where its structured and actionable methodology gained significant attention.

While the original DevSecOps-Playbook focuses on securing traditional software development pipelines, modern organizations increasingly rely on machine learning (ML), large language models (LLMs), and retrieval‑augmented generation (RAG) systems, which introduce new attack surfaces, failure modes, and operational risks that go beyond classical application security. This playbook builds upon the spirit of the 6mile project by emphasizing clear tasks, actionable steps, and a lifecycle‑based structure while adapting those principles to the unique characteristics of AI systems.

The intention of this document is not to replace existing security guidance, but to extend it with a structure better suited to AI-enabled systems.

## Scope and lifecycle

This playbook applies across the AI lifecycle:

```mermaid
flowchart TB

subgraph development
direction LR
A[Governance] --> B[Data Collection] --> C[Preparation & Labeling] --> D[Training]
end

subgraph integration_release
direction RL
E[Fine-tuning] --> F[Evaluation] --> G[Retrieval / Tool Integration] --> H[Deployment]
end

subgraph operations
direction LR
I[Runtime Protection] --> J[Monitoring] --> K[Maintenance] --> L[Incident Response] --> M[Retirement]
end

D --> H
H --> I
```

Controls should be applied proportionally to the system's risk level, access to sensitive data, autonomy, and business impact.

**Core assets to protect** include training and evaluation datasets, model weights, prompt templates and system prompts, vector databases and embeddings, logs and telemetry, API keys and service accounts, user inputs and outputs, and proprietary algorithms.

**Core security objectives** include confidentiality, integrity, availability, authentication, authorization, privacy, safety, reliability, robustness against adversarial input, resistance to jailbreaks, protection against model extraction, and protection against data leakage.

**Priority scale**
- **1** = foundational / should exist before production
- **2** = important / should be implemented as the system matures
- **3** = advanced / adopt when justified by risk, scale, or regulation

**Difficulty scale**
- **<span style="color: green">Easy</span>** = mostly process or standard security controls
- **<span style="color: orange">Medium</span>** = requires cross-team coordination or platform changes
- **<span style="color: red">Difficult</span>** = requires specialized testing, detection, or research-heavy controls

**Important note on framework mappings:** mappings below are indicative rather than exhaustive. Organizations should validate them against their internal control catalog, legal obligations, and certification scope.

# The Playbook

<h2 id="data">1. Data Security</h2>

AI systems depend on the quality, integrity, legality, and protection of their data. Weaknesses introduced during ingestion, labeling, preparation, or storage can propagate through training, evaluation, retrieval, and inference.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1.1 | Data Source Approval & Authentication | 1 | Define approved internal and external data sources, maintain allow-lists for trusted providers, and authenticate every system, partner, device, or user supplying data to reduce unauthorized or malicious data injection. | <span style="color: green">Easy</span> | NIST AI RMF, ISO/IEC 42001, NIST SP 800-53 |
| 1.2 | Data Classification & Handling Rules | 1 | Classify data by sensitivity and business criticality, including PII, PHI, secrets, regulated data, proprietary content, prompts, logs, and retrieval corpora, and define handling, storage, sharing, and retention rules for each class. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST Privacy Framework, ISO/IEC 27701 |
| 1.3 | Data Minimization | 1 | Collect only the data required for the intended use case and retain only fields necessary for training, evaluation, or inference. | <span style="color: green">Easy</span> | NIST Privacy Framework, ISO/IEC 27701 |
| 1.4 | Field and Schema Validation | 1 | Enforce schema, type, range, and format validation at ingestion. Reject malformed, unexpected, or oversized records before they enter pipelines. | <span style="color: green">Easy</span> | NIST SP 800-53, NIST AI RMF |
| 1.5 | Data Cleansing | 1 | Remove invalid, corrupt, duplicated, contradictory, or incomplete records before data is used in AI pipelines. | <span style="color: green">Easy</span> | NIST AI RMF |
| 1.6 | Data Normalization | 1 | Standardize encodings, units, timestamps, labels, and formats so models and preprocessing tools interpret data consistently. | <span style="color: green">Easy</span> | SSDF, NIST AI RMF |
| 1.7 | Secure Labeling and Enrichment | 2 | Verify identities and permissions for human annotators and enrichment services, apply quality scoring and anomaly checks, and preserve raw and labeled versions for rollback and audit. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 1.8 | Data Protection & Privacy | 1 | Protect sensitive data in collection, processing, storage, and sharing using masking, redaction, pseudonymization, anonymization where appropriate, tokenization, hashing for the right use cases, generalization/coarsening, and differential privacy where required. Use the least destructive technique that still meets the privacy objective. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST Privacy Framework, ISO/IEC 27701, NIST SP 800-53 |
| 1.9 | Data Provenance | 1 | Record origin, ownership, collection method, timestamp, licensing, consent status where applicable, and usage rights for all datasets. | <span style="color: orange">Medium</span> | ISO/IEC 42001 |
| 1.10 | Data Lineage & Chain of Custody | 1 | Track how data moves and changes across ingestion, cleaning, labeling, feature engineering, storage, training, and retrieval. Use cryptographic hashes or checksums where practical to detect unauthorized modification and preserve evidence for investigation. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST SP 800-53 |
| 1.11 | Data Inventory | 1 | Maintain an inventory of all datasets and data-like assets used by the system, including training, validation, test, telemetry, prompts, logs, embeddings, retrieval corpora, and external connectors. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 42001 |
| 1.12 | Dataset Ownership | 1 | Assign a named owner responsible for dataset quality, security, licensing, and compliance. | <span style="color: green">Easy</span> | ISO/IEC 27001, ISO/IEC 42001 |
| 1.13 | Dataset Deduplication & Balance Control | 1 | Detect duplicates and near-duplicates to reduce overfitting, poisoning amplification, and skew. Monitor class balance and representation so rare but important cases are not systematically underrepresented. | <span style="color: orange">Medium</span> | ISO/IEC 23894, NIST AI RMF |
| 1.14 | Data Access Control | 1 | Restrict dataset access to authorized users and services with least privilege, separation of duties, and time-bounded access where possible. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST SP 800-53 |
| 1.15 | Encryption at Rest | 1 | Encrypt stored datasets, logs, vector stores, backups, and model-adjacent artifacts to protect confidentiality. | <span style="color: green">Easy</span> | ISO/IEC 27001, NIST SP 800-53 |
| 1.16 | Encryption in Transit | 1 | Protect data transfers using secure protocols such as TLS and mutually authenticated channels where warranted. | <span style="color: green">Easy</span> | NIST SP 800-52, ISO/IEC 27001 |
| 1.17 | Key Management | 1 | Store encryption keys in KMS, HSM, or vault systems with rotation, access logging, separation of duties, and emergency recovery procedures. | <span style="color: orange">Medium</span> | NIST SP 800-57 |
| 1.18 | Dataset Versioning | 2 | Maintain version history for datasets, labeling rules, schemas, and preprocessing logic to support rollback, reproducibility, and auditability. | <span style="color: orange">Medium</span> | NIST AI RMF, CIS Controls |
| 1.19 | Data Poisoning Detection | 2 | Detect anomalous, malicious, or low-trust data that could alter model behavior. Use statistical checks, outlier detection, source-based trust scoring, holdout validation, and human review for suspicious samples. | <span style="color: red">Difficult</span> | MITRE ATLAS, OWASP ML Top 10 |
| 1.20 | Retrieval Corpus Validation | 1 | Apply the same validation, provenance, classification, and access controls to RAG knowledge sources, uploaded files, and connector-fed content as you do to training data. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, NIST AI RMF |
| 1.21 | Dataset Monitoring & Logging | 2 | Continuously monitor datasets for unexpected changes in size, schema, source composition, distribution, freshness, and permissions. Log access and modifications for traceability and forensic review. | <span style="color: orange">Medium</span> | NIST AI RMF, NIST SP 800-53 |
| 1.22 | Retention & Deletion Policy | 1 | Define retention periods and secure deletion requirements for raw data, labels, prompts, logs, embeddings, and backups. | <span style="color: green">Easy</span> | NIST Privacy Framework, ISO/IEC 27701 |

<h2 id="model">2. Model Security and Evaluation</h2>

AI models must be protected throughout development, training, fine-tuning, evaluation, storage, release, and retirement. Model security includes not only weight files and checkpoints, but also prompts, configurations, adapters, safety policies, evaluation harnesses, and supporting registries.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 2.1 | Secure Training Environment | 1 | Use isolated, hardened, tightly controlled training environments with strong authentication, role-based access control, network segmentation, and change monitoring. | <span style="color: orange">Medium</span> | SSDF, ISO/IEC 27001, NIST SP 800-53 |
| 2.2 | Secret and Credential Protection | 1 | Store API keys, credentials, tokens, and service accounts in secure vaults or key-management systems, never in code, notebooks, prompts, or model configs. | <span style="color: green">Easy</span> | NIST SP 800-57, ISO/IEC 27001 |
| 2.3 | Third-Party Model Validation | 1 | Verify integrity, origin, publisher reputation, license terms, dependency risk, and security posture of external or pre-trained models before use. | <span style="color: orange">Medium</span> | ISO/IEC 42001, OWASP ML Top 10, OWASP LLM Top 10 |
| 2.4 | Secure Configuration Management | 1 | Store model configuration, hyperparameters, prompts, policy files, inference settings, and deployment manifests in controlled, versioned repositories. | <span style="color: orange">Medium</span> | SSDF, ISO/IEC 27001 |
| 2.5 | Change Approval for Models | 2 | Require documented approval before modifying datasets, hyperparameters, safety settings, prompts, model weights, adapters, or deployment thresholds. | <span style="color: orange">Medium</span> | ISO/IEC 42001, ISO/IEC 27001 |
| 2.6 | Fine-Tuning Dataset Validation | 1 | Validate fine-tuning datasets for authorization, cleanliness, task fit, label quality, and policy alignment before use. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 2.7 | Training Activity Logging | 2 | Log training and fine-tuning runs, including dataset versions, code revisions, hyperparameters, operators, compute environment, approvals, and resulting artifacts. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST SP 800-53 |
| 2.8 | Model Artifact Protection | 1 | Protect checkpoints, weights, adapters, tokenizers, and training outputs from unauthorized access, tampering, and exfiltration. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 2.9 | Model Version Control | 1 | Track model versions and associated metadata to support reproducibility, rollback, and incident investigation. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 42001 |
| 2.10 | Model Registry | 1 | Store approved models in a registry with access control, approval workflow, integrity metadata, and audit logging. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 2.11 | Model Integrity | 1 | Verify model files and release packages using hashes and, where possible, signatures to detect tampering. | <span style="color: green">Easy</span> | NIST SP 800-53, SSDF |
| 2.12 | Model Export Control | 2 | Restrict download, replication, and export of model artifacts to authorized users and approved destinations only. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 2.13 | Watermarking / Fingerprinting | 3 | Use watermarking or fingerprinting where appropriate to support detection of unauthorized copying, extraction, or misuse. | <span style="color: red">Difficult</span> | NIST AI RMF |
| 2.14 | Bias, Safety, and Harm Testing | 1 | Test for bias, unsafe outputs, harmful advice, hallucinations, policy violations, and misuse scenarios before release and after major changes. | <span style="color: orange">Medium</span> | ISO/IEC 23894, NIST AI RMF |
| 2.15 | Adversarial Testing | 2 | Test resistance to malicious prompts, jailbreaks, prompt injection, adversarial examples, and abuse of tool-enabled behaviors. | <span style="color: red">Difficult</span> | MITRE ATLAS, OWASP LLM Top 10 |
| 2.16 | Privacy Leakage Testing | 2 | Verify that the model does not expose sensitive training data, hidden prompts, secrets, or private internal knowledge through direct or indirect prompts. | <span style="color: red">Difficult</span> | OWASP LLM Top 10, NIST AI RMF |
| 2.17 | Membership-Inference and Model-Inversion Testing | 2 | Assess whether attackers can infer whether specific records were in training data or reconstruct sensitive training information from outputs or gradients. | <span style="color: red">Difficult</span> | MITRE ATLAS, OWASP ML Top 10 |
| 2.18 | Golden Dataset Evaluation | 1 | Maintain curated trusted input-output sets for regression testing after model, prompt, retrieval, or policy changes. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 42001 |
| 2.19 | Counterfactual and Fairness Testing | 2 | Evaluate stability by making controlled changes to inputs where outputs should remain materially consistent, helping detect unfair or brittle behavior. | <span style="color: orange">Medium</span> | ISO/IEC 23894 |
| 2.20 | Grounding Checks | 1 | For systems expected to answer from approved sources only, verify that outputs are supported by provided context and do not invent unsupported claims. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, NIST AI RMF |
| 2.21 | Canary Prompt Testing | 2 | Use predefined prompts and abuse cases to continuously verify that guardrails, hidden-prompt protection, and response policies still behave as expected. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 2.22 | Evaluation Metrics and Thresholds | 1 | Define release thresholds appropriate to the use case, such as accuracy, precision, recall, calibration, refusal quality, groundedness, latency, cost, and safety violation rate. Avoid relying on one metric alone. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 23894 |
| 2.23 | Model Documentation | 1 | Maintain model cards or equivalent records covering intended use, limitations, data sources, known risks, evaluation results, approvals, and rollback conditions. | <span style="color: green">Easy</span> | ISO/IEC 42001, NIST AI RMF |

<h2 id="rag">3. RAG, Agent, and Tooling Security</h2>

RAG and agentic systems expand the attack surface by introducing external knowledge sources, vector stores, connectors, file ingestion, and tools capable of taking actions. These components require controls beyond standard model and API security.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 3.1 | Source Allow-Listing for Retrieval | 1 | Limit retrieval to approved domains, repositories, connectors, databases, or document stores, and define ownership for each source. | <span style="color: green">Easy</span> | NIST AI RMF, ISO/IEC 42001 |
| 3.2 | Connector Authentication and Authorization | 1 | Apply strong auth and least privilege to every connector, retriever, plugin, and tool. Scope tokens to the minimum required actions and data. | <span style="color: orange">Medium</span> | NIST SP 800-53, ISO/IEC 27001 |
| 3.3 | Retrieval Content Validation | 1 | Scan retrieved and uploaded content for malicious instructions, secrets, embedded code, and policy violations before it reaches the model context. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, MITRE ATLAS |
| 3.4 | Retrieval Poisoning Detection | 2 | Detect and mitigate malicious or manipulated content intended to steer the model toward unsafe or false outputs. Monitor sudden source changes, unusual embedding similarity patterns, and suspicious newly added documents. | <span style="color: red">Difficult</span> | MITRE ATLAS, OWASP LLM Top 10 |
| 3.5 | Vector Store and Embedding Security | 1 | Protect embeddings, vector indices, and retrieval metadata with access control, encryption, logging, and tenant isolation. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST SP 800-53 |
| 3.6 | Chunking and Index Change Control | 2 | Version chunking rules, embedding models, ranking settings, and Top-K thresholds because these materially affect security, privacy, and grounding quality. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 3.7 | Grounded Response Enforcement | 1 | Require source attribution and, where appropriate, restrict answers to retrieved context or approved sources to reduce hallucinations and unsupported claims. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, NIST AI RMF |
| 3.8 | Tool Permission Scoping | 1 | Limit which tools the model can call, what parameters it may send, and what side effects are allowed. Separate read-only tools from write-capable tools. | <span style="color: orange">Medium</span> | NIST AI RMF, MITRE ATLAS |
| 3.9 | Tool Output Validation | 1 | Validate and sanitize tool outputs before reuse in prompts or workflows to prevent tool-mediated prompt injection and malicious content propagation. | <span style="color: orange">Medium</span> | OWASP LLM Top 10 |
| 3.10 | Human Approval for High-Risk Actions | 1 | Require human review or multi-party approval before tools can send emails, change records, execute code, move funds, or perform other consequential actions. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 3.11 | Egress and Network Restrictions | 2 | Restrict outbound network access from tool-execution and retrieval components to approved destinations only. | <span style="color: orange">Medium</span> | NIST SP 800-53, ISO/IEC 27001 |
| 3.12 | File Upload Security | 1 | Scan uploaded files for malware, embedded scripts, active content, oversized payloads, and hidden instructions before processing or retrieval. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, CIS Controls |
| 3.13 | Session and Context Isolation | 1 | Isolate retrieval context, conversation memory, and tenant-specific data to prevent cross-user contamination or unauthorized data exposure. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST SP 800-53 |
| 3.14 | Source Freshness and Staleness Control | 2 | Define freshness requirements for dynamic sources and clearly mark when retrieved evidence may be outdated, incomplete, or low-confidence. | <span style="color: orange">Medium</span> | NIST AI RMF |

<h2 id="appsec">4. Runtime and Application Security</h2>

After deployment, the model and application layer must be protected from malicious inputs, unauthorized access, unsafe outputs, abuse of APIs, and unintended behavior.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 4.1 | Input Validation | 1 | Validate user input for expected format, type, structure, and length before sending it to the model or any retrieval/tool component. | <span style="color: green">Easy</span> | OWASP LLM Top 10, NIST SP 800-53 |
| 4.2 | Prompt Injection Detection | 1 | Detect and block attempts to override instructions, manipulate retrieval context, exfiltrate hidden data, or steer tools in unintended ways. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, MITRE ATLAS |
| 4.3 | Jailbreak Detection | 2 | Detect attempts to force the model to ignore policies, safety boundaries, or hidden instructions. | <span style="color: red">Difficult</span> | OWASP LLM Top 10 |
| 4.4 | Context Validation | 2 | Validate session history, memory, retrieved content, and state transitions to reduce context poisoning and unauthorized action chaining. | <span style="color: red">Difficult</span> | MITRE ATLAS |
| 4.5 | Prompt Template Enforcement | 1 | Use structured prompts to separate system instructions, user input, policies, and contextual data. Treat this as a reliability aid, not as a security boundary by itself. | <span style="color: green">Easy</span> | OWASP LLM Top 10 |
| 4.6 | Authentication and Authorization | 1 | Require authentication for users and services, and apply least privilege and role-based access to models, tools, data, and sensitive features. | <span style="color: green">Easy</span> | NIST SP 800-53, ISO/IEC 27001 |
| 4.7 | API Exposure Limitation | 1 | Restrict which endpoints, models, tools, and features are accessible to each user, service, or tenant. | <span style="color: green">Easy</span> | OWASP API Security, NIST SP 800-53 |
| 4.8 | Rate Limiting | 1 | Limit requests per user, client, and route to reduce abuse and denial-of-service risk. | <span style="color: green">Easy</span> | CIS Controls, NIST SP 800-53 |
| 4.9 | Token, Size, and Modality Limits | 1 | Restrict prompt length, file size, number of files, token usage, and allowed modalities to reduce hidden payloads, excessive cost, and abuse of high-risk inputs. | <span style="color: green">Easy</span> | OWASP LLM Top 10 |
| 4.10 | Usage Quotas | 1 | Define quotas per user, application, tenant, or time period to control cost and resource exhaustion. | <span style="color: green">Easy</span> | CIS Controls |
| 4.11 | Tool and Plugin Restrictions | 1 | Limit which external tools, APIs, or functions may be invoked, and disable unnecessary capabilities by default. | <span style="color: orange">Medium</span> | NIST AI RMF, OWASP LLM Top 10 |
| 4.12 | Output Filtering | 1 | Filter model responses for harmful, illegal, unsafe, or policy-violating content before delivery or downstream automation. | <span style="color: green">Easy</span> | NIST AI RMF, ISO/IEC 23894 |
| 4.13 | Sensitive Data Detection and Masking | 1 | Detect and mask secrets, credentials, private keys, internal URLs, regulated personal data, and other sensitive content in both inputs and outputs. | <span style="color: orange">Medium</span> | NIST Privacy Framework, ISO/IEC 27001 |
| 4.14 | Internal Prompt and CoT Protection | 2 | Prevent exposure of system prompts, hidden policies, tool instructions, and internal reasoning traces where those traces are sensitive or create new attack paths. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, NIST AI RMF |
| 4.15 | Model Extraction Detection | 3 | Detect patterns consistent with systematic probing, scraping, or reverse engineering of model behavior. | <span style="color: red">Difficult</span> | MITRE ATLAS |
| 4.16 | Model DoS Protection | 1 | Protect inference services against resource-heavy prompts, excessive context windows, repeated retries, and multi-step abuse that degrades availability or drives runaway cost. | <span style="color: orange">Medium</span> | OWASP LLM Top 10, NIST SP 800-53 |
| 4.17 | AI Gateway Enforcement | 1 | Use an AI gateway or proxy to centralize authentication, authorization, logging, policy enforcement, endpoint controls, quotas, rate limits, and feature restrictions. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 4.18 | Conversation Logging | 1 | Record prompts, retrieved context references, responses, tool calls, and policy decisions for audit and investigation, subject to privacy and retention controls. | <span style="color: orange">Medium</span> | NIST SP 800-53, ISO/IEC 27001 |
| 4.19 | Audit Traceability | 2 | Maintain request traces linked to users, keys, sessions, connectors, models, and endpoints. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST SP 800-53 |
| 4.20 | Guardrail Taxonomy | 1 | Implement layered input, output, context, tool/function, and RAG guardrails rather than relying on a single moderation check. | <span style="color: orange">Medium</span> | NIST AI RMF, OWASP LLM Top 10 |

<h2 id="cicd">5. Pipeline, CI/CD, and Environment Security</h2>

AI systems depend on development environments, repositories, build pipelines, deployment infrastructure, and supply chains. If these are not secured, attackers can alter code, training scripts, datasets, prompts, or model artifacts before production.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 5.1 | Secure Development Environment | 1 | Harden developer workstations and notebooks, enforce endpoint protection, patching, disk encryption, and strong authentication. | <span style="color: orange">Medium</span> | SSDF, ISO/IEC 27001 |
| 5.2 | Source Code Management | 1 | Use centralized repositories with access control for code, prompts, configurations, policy files, notebooks, and training scripts. | <span style="color: green">Easy</span> | SSDF, ISO/IEC 27001 |
| 5.3 | Repository Access Control | 1 | Restrict repository access using roles, branch protections, MFA, and approval workflows. | <span style="color: green">Easy</span> | NIST SP 800-53, SSDF |
| 5.4 | Commit and Release Signing | 2 | Sign commits, tags, and release artifacts to verify provenance and contributor identity. | <span style="color: green">Easy</span> | SSDF |
| 5.5 | Dependency and Library Scanning | 1 | Scan frameworks, packages, containers, and serving libraries for vulnerabilities or malicious code. | <span style="color: green">Easy</span> | SSDF, CIS Controls |
| 5.6 | Supply Chain Validation | 2 | Validate external libraries, models, datasets, container images, and tools before use; maintain provenance evidence and approved-source policies. | <span style="color: red">Difficult</span> | OWASP ML Top 10, OWASP LLM Top 10, SSDF |
| 5.7 | Static Security Testing | 1 | Perform SAST on code used for preprocessing, training, fine-tuning, inference serving, and supporting APIs. | <span style="color: green">Easy</span> | SSDF, CIS Controls, OWASP ASVS |
| 5.8 | Dynamic Security Testing | 1 | Conduct DAST against AI applications and inference endpoints, including tests for auth failures, prompt injection, insecure output handling, and unsafe tool exposure. | <span style="color: orange">Medium</span> | OWASP ASVS, NIST SP 800-53, OWASP LLM Top 10 |
| 5.9 | Model and Artifact Scanning | 2 | Scan model files, serialized objects, and checkpoints for embedded malicious code, unsafe loaders, and risky deserialization patterns before release. | <span style="color: orange">Medium</span> | OWASP ML Top 10, SSDF |
| 5.10 | Pipeline Access Control | 1 | Restrict who can modify pipeline definitions, disable checks, approve releases, or promote artifacts between environments. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 5.11 | Secret Management | 1 | Store pipeline secrets in vaults or secret managers and rotate them regularly. | <span style="color: green">Easy</span> | NIST SP 800-57 |
| 5.12 | Environment Separation | 1 | Separate development, test, staging, and production environments, and prevent uncontrolled sharing of production data into lower environments. | <span style="color: orange">Medium</span> | CIS Controls, ISO/IEC 27001 |
| 5.13 | Secure Artifact Storage | 1 | Store builds, datasets, embeddings, and model artifacts in protected storage with encryption, access control, and integrity checking. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 5.14 | Container and Orchestrator Security | 2 | Scan images, apply least privilege, restrict capabilities, and harden orchestrator settings for training and serving workloads. | <span style="color: orange">Medium</span> | CIS Benchmarks, NIST SP 800-190 |
| 5.15 | Infrastructure as Code | 2 | Define environments in IaC and scan templates for misconfigurations before deployment. | <span style="color: orange">Medium</span> | SSDF, CIS Controls |
| 5.16 | Pipeline Logging | 1 | Log pipeline execution, approvals, training jobs, deployments, artifact promotion, and failed checks. | <span style="color: orange">Medium</span> | NIST SP 800-53 |
| 5.17 | Build Integrity Verification | 2 | Verify that build outputs and deployment packages match expected source, config, dependencies, and signing metadata. | <span style="color: orange">Medium</span> | SSDF |
| 5.18 | Access Review | 2 | Periodically review access to repositories, pipelines, model registries, and environments. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 5.19 | Backup and Recovery | 1 | Maintain secure, tested backups of code, datasets, model artifacts, vector indices, prompts, and configuration files. | <span style="color: orange">Medium</span> | CIS Controls |
| 5.20 | Secure Configuration Management | 1 | Store configuration in version-controlled, protected repositories and track who changed what, when, and why. | <span style="color: orange">Medium</span> | SSDF, ISO/IEC 27001 |
| 5.21 | Release Gating | 1 | Block production release when critical security tests, golden-dataset checks, integrity checks, or approval requirements fail. | <span style="color: orange">Medium</span> | SSDF, NIST AI RMF |

<h2 id="org">6. Organizational Controls and Governance</h2>

AI security is not only technical. Organizations must define policy, accountability, risk management, oversight, and review processes so that controls are consistently applied and evidenced.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 6.1 | AI Security Policy | 1 | Define and maintain a policy describing how AI systems must be designed, developed, deployed, monitored, and retired. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 6.2 | AI System Inventory | 1 | Maintain an inventory of AI systems, models, data assets, prompts, connectors, tools, environments, owners, and risk tier. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 6.3 | Roles and Responsibilities | 1 | Define clear ownership for datasets, models, retrieval corpora, pipelines, runtime systems, and incident handling. | <span style="color: green">Easy</span> | ISO/IEC 27001, ISO/IEC 42001 |
| 6.4 | Risk Assessment | 1 | Perform AI-specific risk assessments before deployment and after major changes, covering privacy, security, safety, bias, and operational impact. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 23894 |
| 6.5 | Risk Classification | 1 | Classify AI systems by risk level and assign stronger controls to systems with sensitive data, high autonomy, or consequential decisions. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 6.6 | Threat Modeling | 1 | Perform threat modeling using traditional methods plus AI-specific frameworks such as MITRE ATLAS and, where useful, MAESTRO-style AI threat analysis. Include prompt injection, retrieval poisoning, tool abuse, model theft, privacy attacks, and supply-chain risk. | <span style="color: orange">Medium</span> | MITRE ATLAS, NIST AI RMF |
| 6.7 | Human Oversight | 1 | Define where human review is required, especially for high-risk outputs, policy exceptions, and high-impact tool actions. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |
| 6.8 | Security Training | 1 | Train developers, operators, reviewers, and business users on AI security risks, prompt abuse, retrieval risk, data handling, and incident reporting. | <span style="color: green">Easy</span> | ISO/IEC 27001 |
| 6.9 | Vulnerability Management | 1 | Track and remediate vulnerabilities in code, models, dependencies, serving stacks, connectors, and infrastructure. | <span style="color: orange">Medium</span> | CIS Controls |
| 6.10 | Penetration Testing | 2 | Perform penetration testing against AI applications, APIs, integrations, and supporting infrastructure to identify traditional technical weaknesses. | <span style="color: orange">Medium</span> | NIST SP 800-53 |
| 6.11 | AI Red Team Testing | 2 | Perform adversarial testing focused on model behavior, abuse paths, prompt injection, jailbreaks, data leakage, and tool misuse. | <span style="color: red">Difficult</span> | OWASP LLM Top 10, MITRE ATLAS |
| 6.12 | Vulnerability Disclosure | 1 | Provide a process for internal and external reporting of security issues affecting AI systems. | <span style="color: green">Easy</span> | CIS Controls |
| 6.13 | Bug Bounty Program | 3 | Allow external researchers to report vulnerabilities where appropriate to risk, maturity, and legal readiness. | <span style="color: orange">Medium</span> | CIS Controls |
| 6.14 | Licensing and IP Control | 1 | Track licenses and usage restrictions for datasets, models, code, and generated outputs, and prohibit sources with incompatible or unclear terms. | <span style="color: orange">Medium</span> | ISO/IEC 42001 |
| 6.15 | Data Sovereignty and Residency Rules | 2 | Ensure data, logs, models, and backups are stored and processed only in approved jurisdictions and hosting locations. | <span style="color: orange">Medium</span> | ISO/IEC 27001, NIST Privacy Framework |
| 6.16 | Vendor Security Review | 1 | Review security posture, privacy controls, contract terms, and incident commitments of AI providers and external services. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 27001 |
| 6.17 | Acceptable Use Policy | 1 | Define allowed and prohibited uses of AI systems, including restrictions on sensitive data submission and autonomous actions. | <span style="color: green">Easy</span> | ISO/IEC 42001 |
| 6.18 | Change Management | 1 | Require documented approval and testing for changes to models, prompts, guardrails, retrieval settings, datasets, and pipelines. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 6.19 | Audit Program | 2 | Establish periodic audits to verify that security, privacy, governance, and monitoring controls are applied in practice and supported by evidence. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 42001 |
| 6.20 | Documentation Requirements | 1 | Maintain documentation for data sources, models, risk assessments, approvals, validation results, incidents, and control exceptions. | <span style="color: green">Easy</span> | ISO/IEC 42001 |
| 6.21 | Ethics and Safety Review | 2 | Review AI systems for ethical, legal, societal, and safety risks before and during operation. | <span style="color: orange">Medium</span> | ISO/IEC 23894, NIST AI RMF |
| 6.22 | Approval Model for High-Risk Changes | 2 | Use one-person or multi-party approval depending on risk; high-impact model releases and policy exceptions should not rely on a single operator. | <span style="color: orange">Medium</span> | ISO/IEC 27001, SSDF |

<h2 id="ops">7. Monitoring, Validation, and Incident Response</h2>

AI systems require continuous monitoring because data changes, prompts change, retrieval sources change, models drift, and attacks evolve. Monitoring must cover data, models, pipelines, runtime behavior, retrieval, and tools.

| Task | Name | Priority | Description | Difficulty | Maps to security frameworks |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 7.1 | Centralized Logging | 1 | Collect logs from models, APIs, gateways, pipelines, vector stores, connectors, tools, and infrastructure in a centralized protected system. | <span style="color: orange">Medium</span> | NIST SP 800-92, ISO/IEC 27001 |
| 7.2 | Activity Monitoring | 1 | Monitor user actions, API calls, model usage, tool invocations, and admin changes to detect abnormal behavior. | <span style="color: orange">Medium</span> | NIST SP 800-53 |
| 7.3 | Prompt and Response Monitoring | 1 | Review prompts and outputs for injection attempts, unsafe output, excessive token use, latent abuse patterns, and policy violations. Protect logs with redaction and access control. | <span style="color: orange">Medium</span> | NIST AI RMF, ISO/IEC 27001 |
| 7.4 | Model Output Monitoring | 1 | Monitor responses for safety violations, hallucination indicators, refusal failures, unsupported claims, and degradation in task quality. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.5 | Data Drift Monitoring | 2 | Detect changes in input distribution, source composition, schema, freshness, or labeling that may affect behavior. | <span style="color: orange">Medium</span> | ISO/IEC 23894 |
| 7.6 | Concept and Model Drift Monitoring | 2 | Detect when the relationship between inputs and desired outputs changes over time, causing model decay even if the input distribution looks stable. | <span style="color: orange">Medium</span> | ISO/IEC 23894 |
| 7.7 | Retrieval Quality Monitoring | 2 | Track retrieval relevance, grounding rate, citation accuracy, stale-source rate, and suspicious source shifts in RAG systems. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.8 | Anomaly Detection | 2 | Detect unusual patterns in traffic, prompts, retrieval behavior, data, outputs, or tool usage. | <span style="color: red">Difficult</span> | MITRE ATLAS |
| 7.9 | Alerting | 1 | Generate alerts when suspicious activity, policy violations, integrity failures, or abnormal cost/latency patterns occur. | <span style="color: green">Easy</span> | NIST SP 800-53 |
| 7.10 | SIEM / SOC Integration | 2 | Send logs and high-value detections to SIEM or SOC workflows for correlation, triage, and response. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 7.11 | Canary Prompt Monitoring | 2 | Run scheduled canary prompts and known abuse cases to detect regressions in safety, hidden-prompt protection, and grounding behavior. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.12 | Security Metrics | 2 | Track security and quality metrics such as safety violation rate, groundedness, retrieval poisoning signals, prompt-injection hit rate, latency, token cost, and rollback frequency. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.13 | Incident Response Plan | 1 | Define procedures for responding to AI-specific incidents such as prompt injection, tool abuse, retrieval poisoning, privacy leakage, model theft, and unsafe automation. | <span style="color: orange">Medium</span> | NIST SP 800-61, NIST AI RMF |
| 7.14 | Kill Switch / Safe Degradation | 1 | Maintain the ability to disable high-risk tools, switch to read-only mode, remove a retrieval source, or fall back to a safer model or static workflow during an incident. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.15 | Model Rollback | 1 | Preserve the ability to revert to a previously approved model, prompt set, retrieval index, or policy configuration. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.16 | Key and Credential Rotation | 1 | Rotate API keys, tokens, and credentials regularly and immediately after suspected compromise. | <span style="color: green">Easy</span> | NIST SP 800-57 |
| 7.17 | Patch Management | 1 | Update frameworks, libraries, dependencies, model-serving components, and infrastructure on a defined schedule and after critical disclosures. | <span style="color: green">Easy</span> | CIS Controls |
| 7.18 | Guardrail and Policy Updates | 2 | Update filtering rules, tool policies, source restrictions, and guardrails as new threats or business requirements emerge. | <span style="color: orange">Medium</span> | NIST AI RMF |
| 7.19 | Re-evaluation After Changes | 1 | Re-run golden datasets, adversarial tests, grounding checks, and safety checks after retraining, model swaps, prompt changes, connector changes, or guardrail updates. | <span style="color: orange">Medium</span> | ISO/IEC 42001 |
| 7.20 | Access Review | 2 | Periodically review access to data, models, registries, vector stores, connectors, tools, and pipelines. | <span style="color: orange">Medium</span> | ISO/IEC 27001 |
| 7.21 | Backup and Recovery | 1 | Maintain secure backups of models, datasets, prompts, vector indices, policies, and configurations, and test restoration. | <span style="color: orange">Medium</span> | CIS Controls |
| 7.22 | Incident Investigation and Evidence Preservation | 2 | Preserve logs, prompts, retrieved documents, model versions, hashes, and approvals needed to identify root cause and support legal or audit needs. | <span style="color: orange">Medium</span> | NIST SP 800-61, NIST SP 800-53 |
| 7.23 | Continuous Security Review | 2 | Regularly review the system, threat model, monitoring coverage, and control effectiveness as data, models, tools, and attack techniques evolve. | <span style="color: orange">Medium</span> | ISO/IEC 42001, NIST AI RMF |

<h2 id="compliance">8. Compliance and Security Framework Reference Material</h2>

Although this playbook is designed for practical use, many organizations must also align with formal security, privacy, and governance frameworks. Because AI systems combine software, data, infrastructure, machine learning, and organizational oversight, no single framework fully covers every control. As a result, a multi-framework approach is usually necessary.

### NIST AI Risk Management Framework (AI RMF 1.0)

NIST AI RMF 1.0 is a voluntary framework for managing AI risk and promoting trustworthy AI. It organizes work into the functions **Govern, Map, Measure, and Manage**. This playbook aligns strongly with those functions across governance, data, evaluation, runtime controls, monitoring, and incident response. ([nvlpubs.nist.gov](https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf))

### ISO/IEC 42001

ISO/IEC 42001 defines requirements for an AI management system, emphasizing governance, lifecycle control, accountability, documentation, and monitoring. It is one of the most directly relevant standards for operating AI in a controlled and auditable way. ([iso.org](https://www.iso.org/standard/42001))

### ISO/IEC 23894

ISO/IEC 23894 focuses on AI risk management and supports structured treatment of bias, safety, reliability, lifecycle risk, and monitoring. It is particularly relevant for data quality, model evaluation, drift, and operational review. ([iso.org](https://www.iso.org/standard/77304.html))

### ISO/IEC 27001 and related privacy standards

ISO/IEC 27001 remains central for information security management, including access control, encryption, logging, incident response, supplier management, and asset protection. Privacy-related controls are further supported by privacy frameworks and standards such as ISO/IEC 27701, depending on scope and jurisdiction. ([iso.org](https://www.iso.org/isoiec-27001-information-security.html))

### NIST SP 800-218 Secure Software Development Framework (SSDF)

NIST SP 800-218 defines secure software development practices that remain directly applicable to AI systems, especially for source control, build integrity, dependency management, testing, environment separation, and release gating. ([csrc.nist.gov](https://csrc.nist.gov/pubs/sp/800/218/final))

### OWASP Top 10 for LLM Applications (2025)

OWASP's current LLM guidance covers major risks such as prompt injection, insecure output handling, training-data poisoning, model denial of service, supply-chain vulnerabilities, sensitive information disclosure, insecure plugin design, excessive agency, overreliance, and model theft. This playbook maps many runtime, RAG, tool, and evaluation controls to that guidance. ([genai.owasp.org](https://genai.owasp.org/resource/owasp-top-10-for-llm-applications-2025/))

### OWASP Machine Learning Security guidance

OWASP ML security guidance is relevant for training-data poisoning, model theft, model inversion, insecure pipelines, and other ML-specific threats that extend beyond LLM-only systems. ([owasp.org](https://owasp.org/www-project-top-10-for-large-language-model-applications/))

### MITRE ATLAS

MITRE ATLAS documents adversarial tactics and techniques targeting AI systems across the lifecycle. It is especially useful for threat modeling, adversarial testing, attack simulation, and prioritizing controls for model extraction, data poisoning, evasion, and agent/tool abuse. ([atlas.mitre.org](https://atlas.mitre.org/))

### CIS Controls

The CIS Controls provide practical baseline security controls that remain applicable to AI environments, including asset management, access control, logging, vulnerability management, backup, and recovery. These should be used alongside AI-specific guidance rather than instead of it. ([cisecurity.org](https://www.cisecurity.org/controls))
