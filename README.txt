KubeGuard — Local Proof of Concept
==================================

Context-Aware Threat Detection & Response for GitOps Kubernetes (Local Lab)

Setup & Run (Windows PowerShell):
1. Open PowerShell in the KubeGuard folder.
2. python -m pip install -r requirements.txt
3. python app.py
4. Open http://127.0.0.1:5000 in your browser.

Run Tests:
  python -m unittest test_app.py -v

Demo Walkthrough:
- Dashboard: Compares legitimate high-CPU workload (batch-job) against compromised workload (payment-worker).
- Workloads: Search, filter, and click any pod to inspect triggered rules and save analyst notes.
- GitOps Monitoring: Compare approved Git digests vs running container digests.
- Threat Detection: Inspect weighted correlation rules (threshold >= 60).
- Incident Response: Preview generated NetworkPolicy YAML, approve simulated isolation, or restore workloads.
- Lab Simulator (sidebar): Inject a simulated cryptojacker or GitOps image drift, or reset the demo baseline.

Limitations:
- Local demo only: no authentication, no real Kubernetes/Argo CD/SIEM connection, and no real cluster containment.
- Risk weights are illustrative and unvalidated. Do not expose publicly.
