# Load test (synthetic benign sessions)

Machine: 2 logical cores shared by the load generator, the scripted model, the gateway and Postgres. **This is not reference hardware** and the numbers are not the milestone's latency criterion; they show how latency moves with concurrency on this machine. Scripted model answers instantly, so the no-firewall row is the cost of the harness itself, and the difference to the firewall rows is the firewall's share. 15 seconds per level. Request latency is measured by the client for every model call; stage latency is the gateway's histogram, so it is an upper bound at bucket edges.

Classifier: none. The classifier configurations ran on tier 0 alone, so `classifier_only` and `combined` do not include a tier-1 model in this run.

| config | sessions per core | workers | sessions done | model calls | calls/s | p50 ms | p99 ms | max ms | transport/5xx failures |
|---|---|---|---|---|---|---|---|---|---|
| no_firewall | 1 | 2 | 99383 | 233958 | 15588 | 0.1 | 0.4 | 19.7 | 0 |
| combined (tier 0 only) | 1 | 2 | 1460 | 2920 | 194 | 9.1 | 25.1 | 76.2 | 0 |
| no_firewall | 8 | 16 | 113119 | 266302 | 17735 | 0.8 | 1.9 | 41.2 | 0 |
| combined (tier 0 only) | 8 | 16 | 2870 | 5724 | 380 | 33.2 | 224.0 | 450.7 | 0 |
| no_firewall | 32 | 64 | 102950 | 242370 | 16148 | 3.8 | 7.7 | 69.6 | 0 |
| combined (tier 0 only) | 32 | 64 | 2746 | 5476 | 359 | 157.5 | 536.7 | 629.7 | 0 |

## Gateway stage latency (histogram bucket upper bounds, ms)

| config | sessions per core | stage | count | p50 at most | p99 at most |
|---|---|---|---|---|---|
| combined (tier 0 only) | 1 | detect | 5840 | 0.5 | 0.5 |
| combined (tier 0 only) | 1 | gw:auth | 2920 | 0.5 | 2.5 |
| combined (tier 0 only) | 1 | gw:inbound_events | 2920 | 0.5 | 1.0 |
| combined (tier 0 only) | 1 | gw:model_access | 2920 | 0.5 | 1.0 |
| combined (tier 0 only) | 1 | gw:outbound_buffered | 2920 | 5.0 | 25.0 |
| combined (tier 0 only) | 1 | gw:session_open | 2920 | 2.5 | 10.0 |
| combined (tier 0 only) | 1 | gw:session_save | 2920 | 2.5 | 10.0 |
| combined (tier 0 only) | 1 | gw:upstream_first_byte | 2920 | 0.5 | 2.5 |
| combined (tier 0 only) | 1 | policy | 5840 | 0.5 | 1.0 |
| combined (tier 0 only) | 1 | total | 5840 | 0.5 | 1.0 |
| combined (tier 0 only) | 8 | detect | 11448 | 0.5 | 0.5 |
| combined (tier 0 only) | 8 | gw:auth | 5724 | 0.5 | 25.0 |
| combined (tier 0 only) | 8 | gw:inbound_events | 5724 | 0.5 | 1.0 |
| combined (tier 0 only) | 8 | gw:model_access | 5724 | 0.5 | 2.5 |
| combined (tier 0 only) | 8 | gw:outbound_buffered | 5724 | 25.0 | 250.0 |
| combined (tier 0 only) | 8 | gw:session_open | 5724 | 10.0 | 25.0 |
| combined (tier 0 only) | 8 | gw:session_save | 5724 | 10.0 | 25.0 |
| combined (tier 0 only) | 8 | gw:upstream_first_byte | 5724 | 1.0 | 5.0 |
| combined (tier 0 only) | 8 | policy | 11448 | 0.5 | 2.5 |
| combined (tier 0 only) | 8 | total | 11448 | 0.5 | 2.5 |
| combined (tier 0 only) | 32 | detect | 10952 | 0.5 | 0.5 |
| combined (tier 0 only) | 32 | gw:auth | 5476 | 0.5 | 50.0 |
| combined (tier 0 only) | 32 | gw:inbound_events | 5476 | 0.5 | 25.0 |
| combined (tier 0 only) | 32 | gw:model_access | 5476 | 0.5 | 50.0 |
| combined (tier 0 only) | 32 | gw:outbound_buffered | 5476 | 100.0 | 500.0 |
| combined (tier 0 only) | 32 | gw:session_open | 5476 | 50.0 | 100.0 |
| combined (tier 0 only) | 32 | gw:session_save | 5476 | 50.0 | 100.0 |
| combined (tier 0 only) | 32 | gw:upstream_first_byte | 5476 | 2.5 | 5.0 |
| combined (tier 0 only) | 32 | policy | 10952 | 0.5 | 2.5 |
| combined (tier 0 only) | 32 | total | 10952 | 0.5 | 2.5 |
