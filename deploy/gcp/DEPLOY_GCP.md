# Cordon: GCP Deployment Requirements (`pycentric-cordon`)

Cordon enforces 5-gate Linux sandbox isolation (`bubblewrap`, user namespaces, AppArmor 4.0, seccomp, cgroups v2). These kernel primitives are restricted inside Cloud Run/gVisor containers, so Cordon must deploy onto a **GCE Linux VM** (or self-hosted VPS/Podman host).

## Architecture & Hosting

- **Staged Project ID:** `pycentric-cordon`
- **Region:** `africa-south1-a` (or `us-central1-a` for GCE `e2-micro` Always Free tier)
- **Compute:** 1x `e2-micro` (2 vCPU shared, 1 GB RAM, 30 GB pd-standard, Ubuntu 24.04 LTS / Debian 12 with AppArmor 4.0)
- **Control Plane Port:** `:8095` behind Caddy/TLS (`cordon.pycentric.net`)
- **Budget Cap:** `10 USD/month` (alerts at `50%`, `80%`, `100%`)

## Staged Provisioning Commands

```bash
gcloud projects create pycentric-cordon --name="PyCentric Cordon"
gcloud billing projects link pycentric-cordon --billing-account=<BILLING_ACCOUNT_ID>
gcloud services enable compute.googleapis.com billingbudgets.googleapis.com --project=pycentric-cordon
gcloud billing budgets create \
  --billing-account=<BILLING_ACCOUNT_ID> \
  --display-name="PyCentric Cordon $10/mo" \
  --filter-projects="projects/pycentric-cordon" \
  --budget-amount=10USD \
  --threshold-rule=percent=0.5 \
  --threshold-rule=percent=0.8 \
  --threshold-rule=percent=1.0
```
