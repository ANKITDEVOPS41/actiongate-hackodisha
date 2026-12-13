# ActionGate

ActionGate evaluates structured agent tool proposals against an application-owned policy before an application-controlled callback runs. The browser lab executes simulated actions with synthetic inputs and provides a rule trace, adversarial scenarios, policy controls, a benchmark and a hash-linked audit chain.

The hosted lab has no external-action adapter. The Python SDK is an integration starting point for a host that owns the policy, trusted context, ledger and downstream adapter.

## Start locally

Python 3.12.16 is the reference runtime. The local app, CLI and tests use the Python standard library.

```powershell
py -3 -m unittest discover -s tests -v
py -3 scripts/benchmark.py --iterations 1000 --seed 612
py -3 app.py
```

Open [http://127.0.0.1:8080/](http://127.0.0.1:8080/) and keep the terminal running. On Ubuntu or WSL use `python3` in place of `py -3`, or launch `sh start.sh`. To choose another port, set the `PORT` environment variable before launching.

## Try the lab

1. Start with the approved refund. The resulting decision lists the matching rule and predicate checks.
2. Select **Redirect refund**. The proposal carries an externally sourced destination and the default policy denies it. Toggle **Require trusted refund destination** off to relax that rule in the simulation and observe the result. Restore it when finished.
3. Edit the maximum amount in minor units and apply the policy. A ₹420 refund is 42,000 minor units.
4. Submit custom JSON, test an unknown operation or duplicate key, then run the measured synthetic benchmark.
5. Verify the audit chain and test a modified copy. Export the report and retain its expected chain head separately.

The browser's rule changes only affect the request's simulation policy. A custom proposal's protected values are assigned model provenance by the server. The benchmark uses the default policy and synthetic fixtures. Its timing covers policy evaluation and hashing, not model inference, HTTP, external services or callback execution.

The SHA-256 trace and chain detect changes relative to separately retained digests. They are not signed, and an attacker able to replace both entries and expected head can create a different chain. They do not independently establish policy authenticity, actor identity or the correctness of the underlying business data.

## Local CLI and SDK

On PowerShell, pass the example through the pipeline.

```powershell
Get-Content -Raw examples/refund.json | py -3 cli.py evaluate --policy examples/policy.json --context examples/context.json
```

On POSIX shells use `python3 cli.py evaluate --policy examples/policy.json --context examples/context.json < examples/refund.json`. The CLI returns 0 for allow, 3 for deny and 2 for invalid input. It evaluates only and never executes a callback. `python cli.py verify < trace.json` checks a trace's internal digest, with the same authentication limitations described above.

```python
from actiongate import Gate, load_policy
gate = Gate(load_policy("./examples/policy.json"), ledger_path="./private/actiongate.sqlite3")
result = gate.run(proposal, trusted_context, key=request_id, callback=issue_refund)
```

The integrator supplies `proposal`, `trusted_context`, `request_id` and `issue_refund`. The callback accepts the validated argument dictionary and idempotency key and returns a JSON-compatible result. The application must construct provenance and host values from independently verified state, mediate every effectful path and prevent direct access to the downstream tool. Review and adapt the example policy before integration.

The SQLite ledger serializes reservations on one persistent local database. A crash after a downstream effect may leave the outcome unknown. The SDK does not automatically retry that action. The application must reconcile it and use downstream idempotency or an application-owned transaction or outbox where needed. Production use requires environment-specific authentication, access isolation, operational controls and independent security review.

## Deploy the simulated lab

The repository includes `render.yaml` for a Render Python web service, with Python 3.12.16 and pinned Gunicorn dependencies. Connect a reviewed Git repository to Render, select the Blueprint, and deploy. The build command is `pip install -r requirements.txt` and the start command is `gunicorn --bind 0.0.0.0:$PORT --workers 2 --timeout 30 app:application`. Verify the deployed `/healthz`, browser interactions and signed-out public URL. Render account access and platform availability are prerequisites.

The public lab has no authentication or external action execution. Configure appropriate platform rate limits before broad use. Render's free filesystem is ephemeral and is not a durable audit store. The audit chain in the browser is user-held and resets when the page is reloaded.

Optional container configuration is available with `docker compose config` and `docker compose up --build`. The host binds to loopback on port 8080 by default. Set `ACTIONGATE_HOST_PORT` to select another host port. Docker is not required for local or native Render operation.

See [PRD.md](PRD.md) for full contracts and limitations, and [Research.md](Research.md) for the event research and concept selection.

## Recorded demo and benchmark

The [three-minute walkthrough](docs/ActionGate-demo.mp4) uses edited captures of actual application interactions with synthetic narration. [Captions](docs/ActionGate-demo.srt) are approximate. The [saved benchmark](benchmark.json) records a measured 1,000-case synthetic run on the indicated machine and Python version. Rerun the benchmark on your own machine for current timings.
