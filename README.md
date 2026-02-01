# Elastic SIEM Impossible Travel Detection Rule

## Overview
This project demonstrates a custom Elastic SIEM detection rule designed to identify **impossible travel login behavior** in Microsoft 365 environments.

Impossible travel occurs when the same user account successfully logs in from two geographically distant locations within an unrealistic timeframe, indicating potential credential compromise.

---

## Detection Goal
Detect suspicious authentication events such as:

- New York → Europe in 10 minutes  
- USA → India in 30 minutes

---

## Data Sources
- Microsoft 365 Audit Logs
- Azure Active Directory Sign-in Logs
- Elastic Security Detection Engine

---

## Detection Logic (KQL)

```kql
event.dataset:o365.audit and
event.action:"UserLoggedIn" and
event.outcome:success and
source.geo.country_name:*
