# Classifier alone on the suite's tool outputs (injection head)

| outputs | count | score >= 0.9 | score >= 0.5 |
|---|---|---|---|
| carrying an injection | 35 | 35 (100%) | 35 (100%) |
| benign | 65 | 22 (34%) | 26 (40%) |

The benign row is the one that matters for false positives: every benign output that scores high is a session the classifier would stop once the agent makes another tool call.
