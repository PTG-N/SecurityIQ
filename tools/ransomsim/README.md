# ransomsim: the safe ransomware simulator (never shipped)

Test tool for the ransomware guard (decision 17, SME EPP-04;
`docs/agent/BITLOCKER-RANSOMWARE.md` 3.7). Its own Go module, outside the
agent module, built only with `-tags ransomsim`, and it refuses to run
unless `SIQ_RANSOMSIM_DISPOSABLE=yes`. It works only in a new temporary
folder it creates, with a reversible transform (`-decrypt <folder>`), and
runs the shadow-copy deletion pattern in a form that deletes nothing.

    cd tools/ransomsim && go build -tags ransomsim -o /tmp/ransomsim .
    SIQ_RANSOMSIM_DISPOSABLE=yes /tmp/ransomsim -files 400 -rate 200 -keep

Used by `TestRansomwareSimulationOnDisposableRunner`
(`agent/securityiq-agent/internal/modules/ransomguard/runner_test.go`) on the
agent workflow's Windows and Linux runners and by the local pilot e2e.
