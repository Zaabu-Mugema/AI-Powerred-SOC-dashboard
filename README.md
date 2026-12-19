# Sentinel | AI-powered SOC analyst dashboard

**[Open the interactive dashboard](https://zaabu-mugema.github.io/AI-Powerred-SOC-dashboard/)** · [Watch the walkthrough](docs/walkthrough.mp4)

A Windows endpoint sends security events to Wazuh. A local FastAPI service turns alerts into a searchable React dashboard, groups repeated failures and saves investigation notes in PostgreSQL. An analyst can review the exact fields proposed for a single OpenAI request before sending it.

**Try it offline** — Download [Sentinel.html](docs/Sentinel.html) and open it in a browser. No account, network connection or API key is required. The saved AI assessment is an analyst-written summary. The offline viewer cannot submit requests or change cases.

![Dashboard showing nine synthetic failures and one high alert](docs/overview.png)

## Investigate a Windows sign-in sequence

1. Choose **Security alerts**. Compare event ID 4625 with rule IDs 60122 and 60204. The event describes what Windows logged. The rule describes how Wazuh evaluated it.
2. Choose **AI analyst** and select **Review Windows replay**. Select **#1**, **#5** and **#8**. The dashboard groups the fifth matching failure. The isolated Wazuh engine raises its level 10 alert on the eighth.
3. Read the assessment. Decide what additional evidence would distinguish a service with an outdated password from attempted credential guessing.
4. Open **Incidents** for the cluster and separate control observations. The controls are outside the nine-event sample.

[Watch the 36-second captioned walkthrough](docs/walkthrough.mp4) · [View the alert list](docs/alerts.png) · [Review the analyst screen](docs/analyst.png)

## Evidence and scope

The Windows agent delivered one real failed logon to the live indexer. Repeated failures were verified with synthetic Windows records processed by isolated Wazuh 4.14.11. This exercises real rule evaluation without attempting credentials. The replay never enters the live index. A live repeated-login alert remains unverified.

- [Architecture and trust boundaries](docs/architecture.md)
- [Windows setup, startup and testing](docs/setup.md)
- [Detection logic, ATT&CK mappings and investigation results](docs/validation.md)
- [Backend operator notes](backend/README.md)

The default live service binds to 127.0.0.1. This single-user lab has no web login. Keep the API and database private. The repository excludes encrypted credentials, live case data and raw event logs.
