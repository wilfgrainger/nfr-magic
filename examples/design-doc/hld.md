# Instant Payments Gateway: High-Level Design v0.3

## Context
Customers initiate Faster Payments from the mobile app. Requests go through Amazon API Gateway to a payments
orchestrator running on ECS Fargate in eu-west-2. The orchestrator validates the payment, calls the fraud scoring
service (a third-party SaaS, FraudCo) and posts the payment to the core ledger (Aurora PostgreSQL, single AZ for v1).
Confirmations are published to an SNS topic consumed by the notifications Lambda.

## Non-functional
- Availability target 99.95%. RTO 1 hour. RPO 5 minutes.
- Peak 400 TPS.
- Logs in CloudWatch, retained 30 days.

## Security
- Customers authenticate with the mobile app using OAuth2 via the bank IdP.
- Staff access via AWS SSO.
