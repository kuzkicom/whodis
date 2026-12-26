# Snapshots, diffs, and checks

Snapshots preserve sanitized observations for later comparison. Request IDs, timings, raw DNS packets, API tokens, and TSIG secrets are not retained.

```text
whodis inspect example.com --save --label production
whodis snapshot list
whodis diff production --live
whodis check example.com --scrutiny strict
```

In the desktop app, choose Changes after a lookup. Use Save Active Result to keep a baseline. The next time you open Changes, Whodis selects the newest snapshot with matching settings. You can choose an older baseline. Comparing runs offline and saves nothing automatically. Copy change summary shares the outcome and counts by section.

Diffs ignore record order and TTL churn by default. A provider failure makes a section uncertain. A different target or different settings can prevent comparison. Only a complete comparison can confirm no material changes. Checks support built-in scrutiny levels and strict YAML or JSON policies.
