# Payments service HLD

## Important business services and impact tolerance
Supports the important business service "Make a payment". Impact tolerance: no more than 2 hours of disruption.

## Recovery
RTO 1 hour, RPO 5 minutes per component. Restore tests and failover tests run quarterly as game days using fault injection; scenario testing covers region failure. Multi-region concentration risk is assessed; us-east-1 is used only for CloudFront certificates.

## Threat model
STRIDE threat model with trust boundaries is in threat-model.md and reviewed each release.

## Third parties
The card processor is in the third-party register with a materiality assessment and a tested exit plan.

## Data
Data classification: confidential personal data (name, account number). Record of processing updated. DPIA completed with the DPO; lawful basis is contract. Retention: delete after 7 years.

## Operations
Runbooks and on-call (PagerDuty) per service. Incident severity matrix includes regulatory reporting to the FCA and PRA and ICO breach notification within 72 hours.

## Performance
SLO 99.95% availability, p99 latency 300 ms at 400 TPS.
