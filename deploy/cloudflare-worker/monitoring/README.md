# Monitor an AskMI staging Worker

Run this pilot on an always-on Linux host outside Cloudflare. It needs Node 22,
Docker with Compose v2, outbound HTTPS and a responder. Probing the two public
endpoints requires no Cloudflare credentials. Each operator controls their
measurements, notification destinations and public-key pin.

## Set up one installation

1. Agree on a staging origin, operator label, independent host, responder and drill
   window. Record the approved deployment version and signing public key from the release owner.
   Compare the staging `/health` field `deployment.versionId` to that release before enabling alerts.
   A future hosted staging deployment requires a separate Worker name, KV namespace,
   issuer secret/key pair and key ID. The A2 bundle fixes the key ID in source, so
   environment-specific key IDs need implementation before that rollout.
2. From this directory, create the private configuration:

   ```sh
   mkdir -p local
   chmod 700 local
   cp operator.example.json local/operator.json
   ```

   Edit the HTTPS origin, instance label, expected service and the approved
   public JWK's `kid`, `x` and `y`. The current Worker serves one P-256 signing key.
   An unexpected rotation should alert. Obtain replacement coordinates from the
   release owner before changing the pin.
3. Place one URL on one line in each ignored file under `local/`. Use an HTTPS
   **Alertmanager-compatible webhook** in `receiver.url` that delivers firing
   and resolved messages to the responder. In `heartbeat.url`, use an independent
   service that accepts repeated HTTP POSTs, alerts on their absence, and reports
   recovery. Start with a one-minute heartbeat and three minutes of grace after
   the last received ping. Arm the watcher and confirm the first ping.
   Keep both files readable by Alertmanager's container user and the parent
   directory private. For hosted CI/CD, provision secrets from GitHub Environment
   secrets or your host secret store.
4. Generate the probe configuration and start the services:

   ```sh
   node configure.mjs
   docker compose config --quiet
   docker compose up -d
   docker compose ps
   ```

   Access Prometheus on the host's loopback port 9090, or through an SSH tunnel.
   Verify `probe_success{job="worker"}` returns **two** series at 1 and
   `up{job="worker"}` returns two scrape targets at 1. Check that the independent
   watcher is receiving pings. After changing targets, keys or receiver files,
   regenerate the config and run `docker compose up -d --force-recreate`.

## Respond to alerts

| Signal | Operator action |
| --- | --- |
| `WorkerProbeFailed`, check `health` | Three failed minute samples. Check DNS, TLS, HTTP status and the expected service/status fields from the probe host. Compare with a second network before declaring a general outage. |
| `WorkerProbeFailed`, check `jwks` | Check the issuer secret and approved rotation with the release owner. The probe checks the public key coordinates as well as key ID, curve, algorithm and use. Cached JWKS responses may delay detection after a rotation. |
| `WorkerMonitorStale` | Treat Worker state as unknown. Inspect scrape targets, exporter availability and configuration. A resolved probe alert during a stale interval is insufficient evidence of recovery. Confirm fresh successful probes. |
| Missing external heartbeat | Check the host, Prometheus, Alertmanager and outbound delivery. The watcher must be outside this host. A Prometheus-only failure can take longer to surface while Alertmanager still has an active heartbeat alert. |

Use the local probe history and delivery times when investigating. Prometheus
keeps seven days of samples. The configured business-facing series contain
the instance/check labels, probe success and duration. Prometheus also generates
scrape bookkeeping metrics. Receiver payloads include alert labels, status,
timestamps and links. Normal probes read only health and public JWKS. They
exercise neither session KV nor wallet transactions. Cloudflare's own invocation
logs and traces have separate configuration and retention.

## Rehearse and hand off

The [automated drill](test/drill.sh) runs the bundled Worker in Miniflare with
local KV and a disposable issuer key. It uses a temporary Compose project, an HTTPS
fixture and local webhook receivers. From the repository root on Linux, install
the frozen workspace dependencies, then run:

```sh
node deploy/cloudflare-worker/scripts/bundle.mjs
bash deploy/cloudflare-worker/monitoring/test/drill.sh
```

The drill needs Node 22, OpenSSL, curl, jq and Compose v2.24.4+.
For a hosted drill, record the responder, revision, probe location, interruption
time, first delivered alert and recovery. Interrupt only the designated staging
target during the agreed window. Allow five minutes for the outage alert.
Restore staging and confirm delivery of recovery. Then stop the monitoring stack,
time the independent watcher's alert, restart the stack and confirm its recovery.
Keep the public live demo outside the drill.

For handoff, have a second operator set up their own target and destinations from
this guide and acknowledge both alerts. The owner still needs to designate hosted
staging, a host and recipients before an operational pilot can be accepted.

The monitoring services use upstream Apache-2.0 images. Miniflare (MIT) is a
test dependency. The configuration, rules and fixture are maintained here.
See [Blackbox Exporter](https://github.com/prometheus/blackbox_exporter),
[Prometheus](https://github.com/prometheus/prometheus),
[Alertmanager](https://github.com/prometheus/alertmanager) and
[Miniflare](https://github.com/cloudflare/workers-sdk/tree/main/packages/miniflare).
