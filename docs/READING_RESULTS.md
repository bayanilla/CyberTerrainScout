# Reading results

[Español](es/RESULTADOS.md) · [Project overview](../README.md)

Use the summary to decide what to review first, then use the technical report and Explorer to check why. A priority is a recommendation for review, not a verdict.

| If the report shows… | What it supports | What to check next |
| --- | --- | --- |
| A scan finding and a connection reaching the affected service | The service was observed receiving traffic in the supplied data. | Check direction, service, time and source. Do not call it exploited based on a connection. |
| An unblocked alert and related follow-on behavior | A lead that may be consistent with exploitation. | Corroborate with application, authentication or endpoint evidence before calling it a compromise. |
| A block, reset, or attempt that did not complete | An observed attempt or recorded outcome, not a completed connection. | Check the originating sensor and whether another observation changes the picture. |
| No matching traffic or no scan | Not observed in the records reviewed, or vulnerability status unknown. | Check time window, sensor placement, missing feeds, packet loss and scan scope. Do not report the host as safe. |
| A guessed layout or a text-only indicator hit | A provisional interpretation or text match. | Review the mapping or original record before treating it as an observed session or actionable conclusion. |

**Example:** “Both servers had the same Nessus finding. The sensor recorded traffic reaching the affected service on Server A; no matching traffic was observed on Server B. Review Server A first and confirm sensor coverage for Server B.”

For each finding you share, keep the source record, time window, and coverage caveat with it. See [evidence categories](../METHODS.md#evidence-categories), [correlation and scoring](../METHODS.md#correlation-and-scoring), and [limits on what the tool can establish](../METHODS.md#what-cyber-terrain-scout-cannot-establish).
