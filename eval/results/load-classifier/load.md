# Load test (synthetic benign sessions)

Machine: 2 logical cores shared by the load generator, the scripted model, the gateway and Postgres. **This is not reference hardware** and the numbers are not the milestone's latency criterion; they show how latency moves with concurrency on this machine. Scripted model answers instantly, so the no-firewall row is the cost of the harness itself, and the difference to the firewall rows is the firewall's share. 15 seconds per level. Request latency is measured by the client for every model call; stage latency is the gateway's histogram, so it is an upper bound at bucket edges.

Classifier: tier-1 baseline at http://127.0.0.1:8089/score (see `eval/baseline_clf.py`: character n-gram TF-IDF with logistic regression, trained on synthetic attack families; not a production model and not calibrated). It runs in `classifier_only` and `combined`; `static_only` has none.

| config | sessions per core | workers | sessions done | model calls | calls/s | p50 ms | p99 ms | max ms | transport/5xx failures |
|---|---|---|---|---|---|---|---|---|---|
| no_firewall | 1 | 2 | 100355 | 236251 | 15740 | 0.1 | 0.3 | 63.4 | 0 |
| combined+classifier | 1 | 2 | 1192 | 2119 | 141 | 13.3 | 29.1 | 69.7 | 0 |
| no_firewall | 8 | 16 | 107229 | 252453 | 16818 | 0.9 | 2.0 | 33.1 | 0 |
| combined+classifier | 8 | 16 | 2043 | 3622 | 240 | 62.5 | 145.1 | 204.6 | 0 |
| no_firewall | 32 | 64 | 105049 | 247296 | 16474 | 3.7 | 7.7 | 84.4 | 0 |
| combined+classifier | 32 | 64 | 1884 | 3354 | 219 | 274.6 | 615.1 | 832.5 | 0 |

## Gateway stage latency (histogram bucket upper bounds, ms)

| config | sessions per core | stage | count | p50 at most | p99 at most |
|---|---|---|---|---|---|
| combined+classifier | 1 | detect | 4238 | 2.5 | 10.0 |
| combined+classifier | 1 | gw:auth | 2119 | 0.5 | 5.0 |
| combined+classifier | 1 | gw:inbound_events | 2119 | 2.5 | 10.0 |
| combined+classifier | 1 | gw:model_access | 2119 | 0.5 | 2.5 |
| combined+classifier | 1 | gw:outbound_buffered | 2119 | 10.0 | 25.0 |
| combined+classifier | 1 | gw:session_open | 2119 | 2.5 | 10.0 |
| combined+classifier | 1 | gw:session_save | 2119 | 2.5 | 10.0 |
| combined+classifier | 1 | gw:upstream_first_byte | 2119 | 0.5 | 2.5 |
| combined+classifier | 1 | policy | 4238 | 0.5 | 1.0 |
| combined+classifier | 1 | total | 4238 | 2.5 | 10.0 |
| combined+classifier | 8 | detect | 7244 | 5.0 | 100.0 |
| combined+classifier | 8 | gw:auth | 3622 | 0.5 | 25.0 |
| combined+classifier | 8 | gw:inbound_events | 3622 | 25.0 | 100.0 |
| combined+classifier | 8 | gw:model_access | 3622 | 0.5 | 5.0 |
| combined+classifier | 8 | gw:outbound_buffered | 3622 | 25.0 | 100.0 |
| combined+classifier | 8 | gw:session_open | 3622 | 10.0 | 25.0 |
| combined+classifier | 8 | gw:session_save | 3622 | 10.0 | 25.0 |
| combined+classifier | 8 | gw:upstream_first_byte | 3622 | 1.0 | 10.0 |
| combined+classifier | 8 | policy | 7244 | 0.5 | 2.5 |
| combined+classifier | 8 | total | 7244 | 5.0 | 100.0 |
| combined+classifier | 32 | detect | 6708 | 10.0 | 250.0 |
| combined+classifier | 32 | gw:auth | 3354 | 0.5 | 100.0 |
| combined+classifier | 32 | gw:inbound_events | 3354 | 25.0 | 500.0 |
| combined+classifier | 32 | gw:model_access | 3354 | 0.5 | 50.0 |
| combined+classifier | 32 | gw:outbound_buffered | 3354 | 100.0 | 500.0 |
| combined+classifier | 32 | gw:session_open | 3354 | 100.0 | 250.0 |
| combined+classifier | 32 | gw:session_save | 3354 | 100.0 | 100.0 |
| combined+classifier | 32 | gw:upstream_first_byte | 3354 | 2.5 | 10.0 |
| combined+classifier | 32 | policy | 6708 | 0.5 | 2.5 |
| combined+classifier | 32 | total | 6708 | 10.0 | 250.0 |
